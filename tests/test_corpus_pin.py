"""The committed pin records the preserved omit table and corpus hash."""

from __future__ import annotations

import json
import sys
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
