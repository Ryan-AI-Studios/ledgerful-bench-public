"""Read-only bundle audit. No Ledgerful binary required."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench.cli import main  # noqa: E402
from bench.corpus import load_pin  # noqa: E402
from bench.evidence import manifest_rows  # noqa: E402
from bench.metrics import CaseResult, aggregate, case_report  # noqa: E402
from bench.reproduce import inspect_binary  # noqa: E402
from bench.validate import validate_bundle  # noqa: E402

HISTORICAL_PIN_SHA256 = "031d69fdd885a6a32d1d4994f86d85d99f42b42ca71379554dd2c367b5e0dbe0"
OBSERVED_DIGEST = hashlib.sha256(b"synthetic candidate binary").hexdigest()
REPORT_NAME = "reports/ledgerful__rust-nextest.json"
MANIFEST_NAME = "artifact-sha256.json"


def _dump(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _case(case_id: str, failing: list[str], predicted: list[str]) -> dict:
    row = case_report(
        CaseResult(
            case_id,
            4,
            frozenset(failing),
            frozenset(predicted),
            disposition="scoped",
            oracle_status="complete",
            schedule_kind="",
        ),
        True,
    )
    assert row["apfd"] is None
    return row


def _report(cases: list[dict]) -> dict:
    rows = []
    for case in cases:
        rows.append(
            CaseResult(
                case["caseId"],
                case["allTests"],
                frozenset(case["failing"]),
                frozenset(case["predicted"]),
                disposition=case["disposition"],
                oracle_status=case["oracleStatus"],
                oracle_reasons=tuple(case["oracleReasons"]),
                schedule_kind=case["scheduleKind"],
                flaky=frozenset(case["flaky"]),
            )
        )
    agg = aggregate(rows, ground_truth=True, run_status="complete", requested_cases=len(rows))
    return {
        "schemaVersion": 2,
        "tool": "ledgerful",
        "target": "rust-nextest",
        "repo": "work",
        "groundTruthMeasured": True,
        "runStatus": "complete",
        "abortReason": "",
        "aggregate": agg.as_dict(),
        "cases": cases,
    }


def write_manifest(bundle: Path) -> None:
    _dump(bundle / MANIFEST_NAME, {"files": manifest_rows(bundle)})


def build_unsafe_bundle(root: Path) -> Path:
    """Two measured cases, canonical ids, omissions, aggregate agrees, exit 1."""
    bundle = root / "bundle"
    cases = [
        _case("one", ["bin alpha_one", "bin beta_one"], ["bin alpha_one"]),
        _case("two", ["bin gamma_one"], ["bin delta_one"]),
    ]
    report = _report(cases)
    assert report["aggregate"]["safetyVerdict"] == "unsafe"
    assert cases[0]["omitted"]
    _dump(bundle / REPORT_NAME, report)
    _dump(bundle / "pin-observed.json", {
        "binarySha256": "0" * 64,
        "binarySha256Matched": False,
        "bundleSchemaVersion": 1,
        "claimLimit": "diagnostic-pilot",
        "outcomeClass": "repaired-outcome",
    })
    cmd = bundle / "commands" / "0001-ledgerful"
    cmd.mkdir(parents=True)
    (cmd / "stdout").write_text("ok\n", encoding="utf-8", newline="\n")
    (cmd / "stderr").write_text("", encoding="utf-8", newline="\n")
    (cmd / "exit").write_text("0\n", encoding="utf-8", newline="\n")
    _dump(cmd / "argv.json", {
        "argv": ["ledgerful", "init"],
        "cwd": "work",
        "returncode": 0,
        "seconds": 0.1,
        "timed_out": False,
    })
    write_manifest(bundle)
    return bundle


def _load(bundle: Path, rel: str):
    return json.loads((bundle / rel).read_text(encoding="utf-8"))


def _store(bundle: Path, rel: str, obj) -> None:
    _dump(bundle / rel, obj)
    write_manifest(bundle)


def _expected_summary(verdict, detected, failures, omitted, comparison, candidate,
                      match, *, historical=HISTORICAL_PIN_SHA256, engine=True):
    package = "0.2.17" if engine else "unavailable"
    source = "f701a39c92c929aa1fbc66683822a0c6671e0e08" if engine else "unavailable"
    schema = "1" if engine else "unavailable"
    return (
        f"safetyVerdict={verdict} detectedOccurrences={detected} failureOccurrences={failures} "
        f"omittedOccurrences={omitted} claimLimit=diagnostic-pilot\n"
        f"historicalComparison={comparison}\n"
        f"candidateBinarySha256={candidate} historicalBinarySha256={historical} "
        f"recordedMatchesHistoricalPin={match} historicalEnginePackage={package} "
        f"historicalEngineSource={source} historicalEngineSchemaVersion={schema}\n"
    )


def _identity_fields(pin):
    return {key: pin[key] for key in ("enginePackage", "engineSource", "engineSchemaVersion")}


def _build_pin_oracles(bundle: Path, pin: dict) -> dict:
    selected_by_case = {
        "direct-and-downstream": ["alpha::tests::alpha_adds_one", "alpha::tests::alpha_zero"],
        "downstream-body": ["beta::tests::beta_cross_dependency", "beta::tests::beta_zero"],
        "shared-manifest": ["contracts::tests::contracts_version"],
        "unrelated-code": ["unrelated::tests::unrelated_square"],
    }
    cases = []
    for case_id, omitted in pin["omissions"].items():
        selected = [f"fixture {test}" for test in selected_by_case.get(case_id, [])]
        failures = selected + [f"fixture {test}" for test in omitted]
        cases.append(_case(case_id, failures, selected))
    _dump(bundle / REPORT_NAME, _report(cases))

    fast = {"document": "fast/document.json", "template": "fast/template.json",
            "fullDocument": "fast/full-document.json"}
    for label, payload in (
        ("document", pin["fast"]["document"]),
        ("template", pin["fast"]["template"]),
        ("fullDocument", {"exit": pin["fullDocumentExit"]}),
    ):
        _dump(bundle / fast[label], {**payload, "receipts": ["commands/0001-ledgerful"]})
    return fast


def test_cli_unsafe_with_recorded_oracle_differences(tmp_path: Path, capsys) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    assert OBSERVED_DIGEST != HISTORICAL_PIN_SHA256
    observed.update(_identity_fields(load_pin()), binarySha256=OBSERVED_DIGEST,
                    oracleDifferences=["fast:document:exit", "omitted:referenced-document"])
    _store(bundle, "pin-observed.json", observed)

    assert main(["validate", str(bundle)]) == 1
    assert capsys.readouterr() == (_expected_summary(
        "unsafe", 1, 3, 2, "recorded oracle differences (comparison not re-verified)",
        OBSERVED_DIGEST, "false",
    ), "")


@pytest.mark.parametrize("changed_fast_row", [False, True])
def test_cli_hash_only_marker_is_unverified(tmp_path: Path, capsys, changed_fast_row: bool) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    pin = load_pin()
    fast = _build_pin_oracles(bundle, pin)
    if changed_fast_row:
        payload = _load(bundle, fast["document"])
        _dump(bundle / fast["document"], {**payload, "exit": 1})
    observed = _load(bundle, "pin-observed.json")
    observed.update(_identity_fields(pin), binarySha256=OBSERVED_DIGEST, fast=fast,
                    oracleDifferences=["binarySha256Matched"])
    _store(bundle, "pin-observed.json", observed)

    assert main(["validate", str(bundle)]) == 1
    assert capsys.readouterr() == (_expected_summary(
        "unsafe", 6, 14, 8, "recorded hash-only marker (comparison not re-verified)",
        OBSERVED_DIGEST, "false",
    ), "")


def test_cli_exact_reproduction_matches_pin(tmp_path: Path, capsys, monkeypatch) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    pin = load_pin()
    calls = []

    def tracked_load_pin():
        calls.append(True)
        return pin

    monkeypatch.setattr("bench.validate.load_pin", tracked_load_pin)
    fast = _build_pin_oracles(bundle, pin)
    _store(bundle, "pin-observed.json", {
        **_identity_fields(pin), "binarySha256": HISTORICAL_PIN_SHA256,
        "binarySha256Matched": True, "bundleSchemaVersion": 1, "claimLimit": "diagnostic-pilot",
        "fast": fast, "outcomeClass": "reproduced-counterexample", "oracleDifferences": [],
    })

    assert main(["validate", str(bundle)]) == 1
    assert capsys.readouterr() == (_expected_summary(
        "unsafe", 6, 14, 8, "historical counterexample reproduced",
        HISTORICAL_PIN_SHA256, "true",
    ), "")
    assert calls == [True]


@pytest.mark.parametrize(("digest", "match", "differences", "display_digest", "display_match"), [
    (None, False, ["binarySha256Matched"], "unavailable", "false"),
    (OBSERVED_DIGEST.upper(), False, ["binarySha256Matched"], "unavailable", "false"),
    (OBSERVED_DIGEST, "false", ["binarySha256Matched"], OBSERVED_DIGEST, "unavailable"),
    (HISTORICAL_PIN_SHA256, False, ["binarySha256Matched"], HISTORICAL_PIN_SHA256, "false"),
    (None, False, ["fast:document:exit"], "unavailable", "false"),
    (OBSERVED_DIGEST.upper(), False, ["fast:document:exit"], "unavailable", "false"),
    (OBSERVED_DIGEST, None, ["fast:document:exit"], OBSERVED_DIGEST, "unavailable"),
    (OBSERVED_DIGEST, "false", ["fast:document:exit"], OBSERVED_DIGEST, "unavailable"),
    (HISTORICAL_PIN_SHA256, False, ["fast:document:exit"], HISTORICAL_PIN_SHA256, "false"),
    (OBSERVED_DIGEST, True, ["fast:document:exit"], OBSERVED_DIGEST, "true"),
    (OBSERVED_DIGEST, False, ["binarySha256Matched", "fast:document:exit"], OBSERVED_DIGEST, "false"),
    (OBSERVED_DIGEST, False, ["fast:document:exit", 1], OBSERVED_DIGEST, "false"),
    (OBSERVED_DIGEST, False, [], OBSERVED_DIGEST, "false"),
    (OBSERVED_DIGEST, False, None, OBSERVED_DIGEST, "false"),
])
def test_cli_unavailable_comparison(tmp_path: Path, capsys, digest, match, differences,
                                    display_digest, display_match) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    if match is None:
        del observed["binarySha256Matched"]
    else:
        observed["binarySha256Matched"] = match
    if digest is None:
        del observed["binarySha256"]
    else:
        observed["binarySha256"] = digest
    if differences is not None:
        observed["oracleDifferences"] = differences
    _store(bundle, "pin-observed.json", observed)

    assert main(["validate", str(bundle)]) == 1
    assert capsys.readouterr() == (_expected_summary(
        "unsafe", 1, 3, 2, "historical comparison details unavailable",
        display_digest, display_match, engine=False,
    ), "")


@pytest.mark.parametrize(("failing", "verdict", "exit_code"), [
    (["bin alpha_one"], "no-omissions-observed", 0),
    ([], "inconclusive", 3),
])
def test_cli_measured_exits(tmp_path: Path, capsys, failing, verdict, exit_code) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    observed.update(_identity_fields(load_pin()), binarySha256=OBSERVED_DIGEST,
                    outcomeClass="not-compared", enginePackage="0.2.99")
    _dump(bundle / REPORT_NAME, _report([_case("one", failing, failing)]))
    _store(bundle, "pin-observed.json", observed)

    assert main(["validate", str(bundle)]) == exit_code
    assert capsys.readouterr() == (_expected_summary(
        verdict, len(failing), len(failing), 0, "historical comparison unavailable",
        OBSERVED_DIGEST, "false", engine=False,
    ), "")


@pytest.mark.parametrize("difference", ["binarySha256Matched", "fast:document:exit"])
@pytest.mark.parametrize("malformed_pin", [False, True])
def test_cli_pin_unavailable(tmp_path: Path, capsys, monkeypatch, difference, malformed_pin) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    pin = load_pin()
    observed.update(_identity_fields(pin), binarySha256=OBSERVED_DIGEST,
                    oracleDifferences=[difference])
    _store(bundle, "pin-observed.json", observed)
    calls = []

    def unavailable_pin():
        calls.append(True)
        if malformed_pin:
            return {**pin, "binarySha256": "invalid"}
        raise FileNotFoundError("pin.json")

    monkeypatch.setattr("bench.validate.load_pin", unavailable_pin)
    assert main(["validate", str(bundle)]) == 1
    assert capsys.readouterr() == (_expected_summary(
        "unsafe", 1, 3, 2, "historical comparison details unavailable", OBSERVED_DIGEST,
        "false", historical="unavailable", engine=False,
    ), "")
    assert calls == [True]


@pytest.mark.parametrize("non_object", [False, True])
def test_cli_unreadable_evidence_has_no_stdout(tmp_path: Path, capsys, non_object: bool) -> None:
    bundle = tmp_path / "missing"
    if non_object:
        bundle = build_unsafe_bundle(tmp_path)
        _store(bundle, "pin-observed.json", ["readable", "not", "an", "object"])
    assert main(["validate", str(bundle)]) == 2
    assert capsys.readouterr() == ("", "validate: bundle cannot be read\n")


def test_cli_integrity_failure_has_no_stdout(tmp_path: Path, capsys) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    path = bundle / "commands/0001-ledgerful/stdout"
    path.write_bytes(b"changed, envelope still readable\n")
    assert main(["validate", str(bundle)]) == 4
    assert capsys.readouterr() == ("", "validate: artifact-sha256.json disagrees with the bundle files\n")


def test_missing_bundle_exits_2(tmp_path: Path) -> None:
    assert validate_bundle(tmp_path / "missing") == 2


def test_two_case_unsafe_report_exits_1(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    assert observed["outcomeClass"] != "reproduced-counterexample"
    assert validate_bundle(bundle) == 1


def test_validate_leaves_every_file_byte_identical(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    before = {p.relative_to(bundle).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in bundle.rglob("*") if p.is_file()}
    assert validate_bundle(bundle) == 1
    after = {p.relative_to(bundle).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in bundle.rglob("*") if p.is_file()}
    assert before == after


def test_missing_command_stdout_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    (bundle / "commands" / "0001-ledgerful" / "stdout").unlink()
    assert validate_bundle(bundle) == 4


def test_rewritten_aggregate_denominator_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    report = _load(bundle, REPORT_NAME)
    report["aggregate"]["failureOccurrences"] = report["aggregate"]["failureOccurrences"] + 1
    _store(bundle, REPORT_NAME, report)
    assert validate_bundle(bundle) == 4


def test_byte_flip_without_manifest_update_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    stdout = bundle / "commands" / "0001-ledgerful" / "stdout"
    stdout.write_bytes(b"no\n")
    assert validate_bundle(bundle) == 4


def test_no_omissions_observed_with_omitted_list_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    report = _load(bundle, REPORT_NAME)
    report["aggregate"]["safetyVerdict"] = "no-omissions-observed"
    assert report["cases"][0]["omitted"]
    _store(bundle, REPORT_NAME, report)
    assert validate_bundle(bundle) == 4


def test_reproduced_counterexample_with_different_omits_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    observed["outcomeClass"] = "reproduced-counterexample"
    observed["binarySha256Matched"] = True
    observed["binarySha256"] = HISTORICAL_PIN_SHA256
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 4


def test_reproduced_counterexample_rejects_a_hash_that_is_not_the_pin(tmp_path: Path, capsys) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    observed["outcomeClass"] = "reproduced-counterexample"
    observed["binarySha256Matched"] = True
    observed["binarySha256"] = "ab" * 32
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 4
    assert "binarySha256" in capsys.readouterr().err


def test_claim_limit_population_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    observed["claimLimit"] = "population"
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 4


@pytest.mark.parametrize("claim", ["qualified", "safe", "sound"])
def test_claim_limit_rejected_words_exit_4(tmp_path: Path, claim: str) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    observed["claimLimit"] = claim
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 4


@pytest.mark.parametrize("outcome", ["qualified", "safe", "sound"])
def test_outcome_class_rejected_words_exit_4(tmp_path: Path, outcome: str) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    observed = _load(bundle, "pin-observed.json")
    observed["outcomeClass"] = outcome
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 4


def test_apfd_non_null_with_omitted_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    report = _load(bundle, REPORT_NAME)
    report["cases"][0]["apfd"] = 0.5
    report["cases"][0]["scheduleKind"] = "selection"
    assert report["cases"][0]["omitted"]
    _store(bundle, REPORT_NAME, report)
    assert validate_bundle(bundle) == 4


def test_apfd_non_null_with_empty_schedule_kind_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    report = _load(bundle, REPORT_NAME)
    report["cases"][0]["apfd"] = 0.5
    report["cases"][0]["scheduleKind"] = ""
    report["cases"][0]["omitted"] = []
    _store(bundle, REPORT_NAME, report)
    assert validate_bundle(bundle) == 4


def test_bare_test_id_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    report = _load(bundle, REPORT_NAME)
    report["cases"][0]["failing"] = ["alpha_one", "bin beta_one"]
    _store(bundle, REPORT_NAME, report)
    assert validate_bundle(bundle) == 4


def test_missing_binary_exits_2(tmp_path: Path) -> None:
    assert main(["reproduce", "--binary", str(tmp_path / "missing.exe")]) == 2


def test_directory_binary_exits_2(tmp_path: Path) -> None:
    assert main(["reproduce", "--binary", str(tmp_path)]) == 2


def test_rustup_path_in_a_build_product_is_not_evidence(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("USERPROFILE", r"C:\Users\Example")
    bundle = build_unsafe_bundle(tmp_path)
    blob = r"C:\Users\Example\.rustup\toolchains\stable"
    artifact = bundle / "cargo-target" / "debug" / "deps" / "fixture_rust.exe"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(blob.encode("utf-8"))
    assert validate_bundle(bundle) == 1
    stdout = bundle / "commands" / "0001-ledgerful" / "stdout"
    stdout.write_text(blob + "\n", encoding="utf-8", newline="\n")
    write_manifest(bundle)
    assert validate_bundle(bundle) == 4


def test_operator_home_remaining_in_a_stream_exits_4(tmp_path: Path, monkeypatch) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    home = r"C:\Users\validate-home-sentinel"
    monkeypatch.setenv("USERPROFILE", home)
    stdout = bundle / "commands" / "0001-ledgerful" / "stdout"
    stdout.write_text(home + "\\.rustup\\toolchains\n", encoding="utf-8", newline="\n")
    write_manifest(bundle)
    assert validate_bundle(bundle) == 4


def test_credential_shape_exits_4(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    stdout = bundle / "commands" / "0001-ledgerful" / "stdout"
    stdout.write_text("prefix sk-abcdefghijklmnopqrstuvwxyz\n", encoding="utf-8", newline="\n")
    write_manifest(bundle)
    assert validate_bundle(bundle) == 4


def test_readable_file_under_the_profile_is_not_refused(tmp_path: Path) -> None:
    blob = tmp_path / "ledgerful.exe"
    blob.write_bytes(b"not-the-pinned-candidate")
    sha, matched = inspect_binary(blob)
    assert matched is False
    assert sha != HISTORICAL_PIN_SHA256
    home = Path.home()
    assert str(blob).lower().startswith(str(home).lower()) or "Temp" in str(blob) or "tmp" in str(blob).lower()


def test_measured_corpus_marker_is_checked_but_legacy_bundle_remains_supported(tmp_path):
    bundle = build_unsafe_bundle(tmp_path)
    assert validate_bundle(bundle) == 1
    observed = _load(bundle, "pin-observed.json")
    observed["corpusIdentity"] = "copied-bytes-v1"
    observed["corpusSha256"] = load_pin()["corpusSha256"]
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 1
    observed["corpusSha256"] = "0" * 64
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 4
    observed["corpusIdentity"] = "future-unknown"
    _store(bundle, "pin-observed.json", observed)
    assert validate_bundle(bundle) == 4


def test_current_bundle_path_in_json_argv_is_rejected(tmp_path: Path) -> None:
    bundle = build_unsafe_bundle(tmp_path)
    receipt = _load(bundle, "commands/0001-ledgerful/argv.json")
    receipt["argv"].append(str(bundle / "copy-document"))
    _store(bundle, "commands/0001-ledgerful/argv.json", receipt)
    assert validate_bundle(bundle) == 4


@pytest.mark.parametrize("relative, expected", [
    ("artifact-sha256.json", 4),
    ("reports/ledgerful__rust-nextest.json", 4),
    ("fast/document.json", 4),
    ("pin-observed.json", 2),
])
def test_invalid_utf8_evidence_is_never_unsafe_exit(tmp_path, relative, expected):
    bundle = build_unsafe_bundle(tmp_path)
    path = bundle / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\xff")
    if relative == "fast/document.json":
        observed = _load(bundle, "pin-observed.json")
        observed["fast"] = {"document": "fast/document.json"}
        _dump(bundle / "pin-observed.json", observed)
    if relative not in ("artifact-sha256.json", "pin-observed.json"):
        write_manifest(bundle)
    assert validate_bundle(bundle) == expected


def test_bundle_root_reparse_is_rejected_before_read(tmp_path, monkeypatch):
    bundle = build_unsafe_bundle(tmp_path)
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda path: path == bundle or original(path))
    assert validate_bundle(bundle) == 4


@pytest.mark.parametrize("invalid", [[], ["x"], "x", 1, None])
def test_non_object_aggregate_is_diagnostic_not_unsafe(tmp_path, capsys, invalid):
    bundle = build_unsafe_bundle(tmp_path)
    report = _load(bundle, REPORT_NAME)
    report["aggregate"] = invalid
    _store(bundle, REPORT_NAME, report)
    assert main(["validate", str(bundle)]) == 4
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("failure_read", [1, 2])
def test_unreadable_evidence_is_diagnostic_not_unsafe(tmp_path, monkeypatch, capsys, failure_read):
    bundle = build_unsafe_bundle(tmp_path)
    target = bundle / "commands" / "0001-ledgerful" / "stdout"
    real_read = Path.read_bytes
    calls = 0
    def read_bytes(path):
        nonlocal calls
        if path == target:
            calls += 1
            if calls == failure_read:
                raise PermissionError("fixture evidence inaccessible")
        return real_read(path)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    assert main(["validate", str(bundle)]) == 2
    assert capsys.readouterr().out == ""


def test_unreadable_root_is_diagnostic_and_valid_unsafe_remains_one(tmp_path, monkeypatch, capsys):
    bundle = build_unsafe_bundle(tmp_path)
    assert main(["validate", str(bundle)]) == 1
    assert "safetyVerdict=unsafe" in capsys.readouterr().out
    real_lstat = Path.lstat
    def inaccessible(path, *args, **kwargs):
        if path == bundle:
            raise PermissionError("fixture root inaccessible")
        return real_lstat(path, *args, **kwargs)
    monkeypatch.setattr(Path, "lstat", inaccessible)
    assert main(["validate", str(bundle)]) == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("field, invalid", [("aggregate", "x"), ("fast", ["x"]), ("omissions", []), ("fast", {"document": 1})])
def test_exact_comparison_rejects_malformed_nested_pin(tmp_path, monkeypatch, capsys, field, invalid):
    bundle = build_unsafe_bundle(tmp_path)
    pin = load_pin()
    fast = _build_pin_oracles(bundle, pin)
    _store(bundle, "pin-observed.json", {
        **_identity_fields(pin), "binarySha256": HISTORICAL_PIN_SHA256,
        "binarySha256Matched": True, "bundleSchemaVersion": 1, "claimLimit": "diagnostic-pilot",
        "fast": fast, "outcomeClass": "reproduced-counterexample", "oracleDifferences": [],
    })
    pin[field] = invalid
    monkeypatch.setattr("bench.validate.load_pin", lambda: pin)
    assert main(["validate", str(bundle)]) == 4
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("invalid", ["{\"x\":" + "9" * 5000 + "}", "[" * 20000 + "0" + "]" * 20000], ids=["large-integer", "deep-nesting"])
@pytest.mark.parametrize("relative, expected", [
    ("artifact-sha256.json", 4),
    ("reports/ledgerful__rust-nextest.json", 4),
    ("fast/document.json", 4),
    ("pin-observed.json", 2),
])
def test_degenerate_json_evidence_is_diagnostic(tmp_path, capsys, invalid, relative, expected):
    bundle = build_unsafe_bundle(tmp_path)
    path = bundle / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(invalid, encoding="utf-8")
    if relative == "fast/document.json":
        observed = _load(bundle, "pin-observed.json")
        observed["fast"] = {"document": "fast/document.json"}
        _dump(bundle / "pin-observed.json", observed)
    if relative not in ("artifact-sha256.json", "pin-observed.json"):
        write_manifest(bundle)
    assert main(["validate", str(bundle)]) == expected
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("invalid", ["{\"x\":" + "9" * 5000 + "}", "[" * 20000 + "0" + "]" * 20000], ids=["large-integer", "deep-nesting"])
@pytest.mark.parametrize("label", ["document", "template", "fullDocument"])
def test_exact_oracle_reread_degenerate_json_is_diagnostic(tmp_path, monkeypatch, capsys, invalid, label):
    import bench.validate as validation
    bundle = build_unsafe_bundle(tmp_path)
    pin = load_pin()
    fast = _build_pin_oracles(bundle, pin)
    _store(bundle, "pin-observed.json", {
        **_identity_fields(pin), "binarySha256": HISTORICAL_PIN_SHA256,
        "binarySha256Matched": True, "bundleSchemaVersion": 1, "claimLimit": "diagnostic-pilot",
        "fast": fast, "outcomeClass": "reproduced-counterexample", "oracleDifferences": [],
    })
    target = bundle / fast[label]
    bad = tmp_path / "invalid.json"
    bad.write_text(invalid, encoding="utf-8")
    real_read = validation._read_json
    calls = 0
    def read(path):
        nonlocal calls
        if path == target:
            calls += 1
            if calls == 2:
                return real_read(bad)
        return real_read(path)
    monkeypatch.setattr(validation, "_read_json", read)
    assert main(["validate", str(bundle)]) == 4
    assert calls == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("invalid", ["{\"x\":" + "9" * 5000 + "}", "[" * 20000 + "0" + "]" * 20000], ids=["large-integer", "deep-nesting"])
def test_exact_pin_degenerate_json_is_diagnostic(tmp_path, monkeypatch, capsys, invalid):
    import bench.corpus as corpus
    bundle = build_unsafe_bundle(tmp_path)
    pin = load_pin()
    fast = _build_pin_oracles(bundle, pin)
    _store(bundle, "pin-observed.json", {
        **_identity_fields(pin), "binarySha256": HISTORICAL_PIN_SHA256,
        "binarySha256Matched": True, "bundleSchemaVersion": 1, "claimLimit": "diagnostic-pilot",
        "fast": fast, "outcomeClass": "reproduced-counterexample", "oracleDifferences": [],
    })
    pin_path = tmp_path / "invalid-pin.json"
    pin_path.write_text(invalid, encoding="utf-8")
    monkeypatch.setattr("bench.validate.load_pin", lambda: corpus.load_pin(pin_path))
    assert main(["validate", str(bundle)]) == 4
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("label", ["document", "template", "fullDocument"])
def test_exact_oracle_reread_non_object_is_diagnostic(tmp_path, monkeypatch, capsys, label):
    import bench.validate as validation
    bundle = build_unsafe_bundle(tmp_path)
    pin = load_pin()
    fast = _build_pin_oracles(bundle, pin)
    _store(bundle, "pin-observed.json", {
        **_identity_fields(pin), "binarySha256": HISTORICAL_PIN_SHA256,
        "binarySha256Matched": True, "bundleSchemaVersion": 1, "claimLimit": "diagnostic-pilot",
        "fast": fast, "outcomeClass": "reproduced-counterexample", "oracleDifferences": [],
    })
    target = bundle / fast[label]
    real_read = validation._read_json
    calls = 0
    def read(path):
        nonlocal calls
        if path == target:
            calls += 1
            if calls == 2:
                return []
        return real_read(path)
    monkeypatch.setattr(validation, "_read_json", read)
    assert main(["validate", str(bundle)]) == 4
    assert calls == 2
    assert capsys.readouterr().out == ""


def test_deep_aggregate_comparison_is_diagnostic(tmp_path, monkeypatch, capsys):
    import bench.validate as validation
    bundle = build_unsafe_bundle(tmp_path)
    monkeypatch.setattr(validation, "_norm", lambda _value: (_ for _ in ()).throw(RecursionError("nested")))
    assert main(["validate", str(bundle)]) == 4
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("number", ["1e400", "-1e400", "Infinity", "-Infinity", "NaN"])
@pytest.mark.parametrize("exact", [False, True])
def test_nonfinite_case_count_never_reports_unsafe(tmp_path, capsys, number, exact):
    bundle = build_unsafe_bundle(tmp_path)
    if exact:
        pin = load_pin()
        fast = _build_pin_oracles(bundle, pin)
        _store(bundle, "pin-observed.json", {
            **_identity_fields(pin), "binarySha256": HISTORICAL_PIN_SHA256,
            "binarySha256Matched": True, "bundleSchemaVersion": 1, "claimLimit": "diagnostic-pilot",
            "fast": fast, "outcomeClass": "reproduced-counterexample", "oracleDifferences": [],
        })
    report = bundle / REPORT_NAME
    raw = report.read_text(encoding="utf-8")
    import re
    changed, count = re.subn(r'("allTests"\s*:\s*)\d+', lambda m: m.group(1) + number, raw, count=1)
    assert count == 1
    report.write_text(changed, encoding="utf-8", newline="\n")
    write_manifest(bundle)
    assert main(["validate", str(bundle)]) == 4
    assert capsys.readouterr().out == ""


def test_numeric_conversion_overflow_stays_diagnostic(tmp_path, monkeypatch, capsys):
    import bench.validate as validation
    bundle = build_unsafe_bundle(tmp_path)
    monkeypatch.setattr(validation, "_case_result", lambda _case: (_ for _ in ()).throw(OverflowError("overflow")))
    assert main(["validate", str(bundle)]) == 4
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("number", ["1e400", "-1e400", "Infinity", "-Infinity", "NaN"])
@pytest.mark.parametrize("relative, expected", [
    ("artifact-sha256.json", 4),
    ("reports/ledgerful__rust-nextest.json", 4),
    ("fast/document.json", 4),
    ("pin-observed.json", 2),
])
def test_nonfinite_evidence_json_is_diagnostic(tmp_path, capsys, number, relative, expected):
    bundle = build_unsafe_bundle(tmp_path)
    path = bundle / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"x":' + number + '}', encoding="utf-8")
    if relative == "fast/document.json":
        observed = _load(bundle, "pin-observed.json")
        observed["fast"] = {"document": "fast/document.json"}
        _dump(bundle / "pin-observed.json", observed)
    if relative not in ("artifact-sha256.json", "pin-observed.json"):
        write_manifest(bundle)
    assert main(["validate", str(bundle)]) == expected
    assert capsys.readouterr().out == ""
