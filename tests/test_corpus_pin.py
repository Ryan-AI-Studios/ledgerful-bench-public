"""The committed pin records the preserved omit table and corpus hash."""

from __future__ import annotations

import json
import sys

import pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench.corpus import CONFIG_SHA256, PIN_PATH, corpus_sha256, load_pin  # noqa: E402

OMISSIONS = {
    "direct-and-downstream": [
        "beta::tests::beta_cross_dependency",
        "beta::tests::beta_zero",
        "service_cross_dependency",
    ],
    "downstream-body": ["service_cross_dependency"],
    "referenced-document": ["contracts::tests::contracts_document", "service_contract"],
    "referenced-template": ["contracts::tests::contracts_template", "service_template"],
    "shared-manifest": [],
    "unrelated-code": [],
    "benign-readme": [],
    "benign-comment": [],
}


def test_pin_omit_lists_and_headline_counts_match_the_literals() -> None:
    pin = load_pin()
    assert pin["omissions"] == OMISSIONS
    assert pin["aggregate"]["failureOccurrences"] == 14
    assert pin["aggregate"]["detectedOccurrences"] == 6
    assert pin["aggregate"]["omittedOccurrences"] == 8
    assert pin["aggregate"]["casesWithOmissions"] == 4
    assert pin["aggregate"]["faultBearingCases"] == 6
    assert pin["aggregate"]["uniqueFailingTests"] == 11
    assert pin["aggregate"]["uniqueTestsOmittedInAnyCase"] == 7
    assert pin["aggregate"]["uniqueTestsDetectedInAnyCase"] == 6
    assert pin["aggregate"]["uniqueTestsNeverDetected"] == 5
    assert pin["aggregate"]["benignCases"] == 2
    assert pin["aggregate"]["safetyVerdict"] == "unsafe"
    assert pin["configSha256"] == CONFIG_SHA256
    assert pin["claimLimit"] == "diagnostic-pilot"
    assert pin["reportSchemaVersion"] == 2
    assert pin["bundleSchemaVersion"] == 1
    assert pin["engineSchemaVersion"] == 1
    assert pin["enginePackage"] == "0.2.17"
    assert pin["corpusSha256"] == corpus_sha256()
    raw = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    assert raw["expectFailure"]["benign-readme"] is False
    assert raw["expectFailure"]["direct-and-downstream"] is True


def test_reproduce_refuses_changed_corpus_before_bundle_creation(tmp_path, monkeypatch, capsys):
    import bench.reproduce as reproduction

    monkeypatch.setattr(reproduction, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(reproduction, "load_pin", lambda: {"corpusSha256": "a" * 64})
    monkeypatch.setattr(reproduction, "corpus_sha256", lambda: "b" * 64)
    assert reproduction._reproduce(tmp_path / "binary", "0" * 64, False, False) == 2
    assert "corpus hash drifted" in capsys.readouterr().err
    assert not (tmp_path / "output").exists()


def test_copied_corpus_hash_uses_work_bytes_and_separate_config(tmp_path, monkeypatch):
    import bench.reproduce as reproduction

    source = tmp_path / "source"
    source.mkdir()
    (source / "default-config.toml").write_bytes(b"config")
    (source / "pin.json").write_bytes(b"ignored")
    (source / "module.rs").write_bytes(b"original")
    expected = corpus_sha256(source)
    monkeypatch.setattr(reproduction, "CORPUS_ROOT", source)
    work = tmp_path / "work"
    work.mkdir()
    measured = reproduction._copy_corpus(work, b"config")
    assert measured == expected
    assert (work / "module.rs").read_bytes() == b"original"
    assert not (work / "default-config.toml").exists()
    assert not (work / "pin.json").exists()
    (source / "module.rs").write_bytes(b"changed")
    assert reproduction._copy_corpus(work, b"config") != expected
    assert reproduction._copy_corpus(work, b"other config") != expected


def test_copy_drift_stops_before_any_command(tmp_path, monkeypatch, capsys):
    import bench.reproduce as reproduction

    source = tmp_path / "source"
    source.mkdir()
    config = b"fixture config"
    (source / "default-config.toml").write_bytes(config)
    cases = tmp_path / "cases.json"
    cases.write_text('[ {"id": "referenced-document"}, {"id": "referenced-template"} ]', encoding="utf-8")
    monkeypatch.setattr(reproduction, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(reproduction, "CORPUS_ROOT", source)
    monkeypatch.setattr(reproduction, "CASES_PATH", cases)
    monkeypatch.setattr(reproduction, "CONFIG_SHA256", __import__("hashlib").sha256(config).hexdigest())
    monkeypatch.setattr(reproduction, "load_pin", lambda: {"corpusSha256": "a" * 64})
    monkeypatch.setattr(reproduction, "corpus_sha256", lambda: "a" * 64)
    monkeypatch.setattr(reproduction, "_copy_corpus", lambda work, copied_config: "b" * 64)
    monkeypatch.setattr(reproduction, "_git", lambda *args: pytest.fail("command started"))
    assert reproduction._reproduce(tmp_path / "binary", "0" * 64, False, False) == 2
    assert "copied corpus hash drifted" in capsys.readouterr().err
