"""Recompute the retained pilot's headline numbers from its own records.

The committed reduced fixture (tests/fixtures/pilot-2026-10-18/selection-min.json)
carries the per-case oracle failures, selections and inventories of the retained
`selection.json` (sha256 bc11e2cd...). When BENCH_PILOT_SELECTION points at the
full file, the test first verifies its hash and re-derives the reduced rows, so a
stale fixture cannot pass silently. Without the variable the full-source check is
reported as skipped (not passed).

Pilot inventories are bare names: this exercises the METRIC engine, not canonical
identity.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from bench.metrics import (  # noqa: E402
    VERDICT_NO_OMISSIONS,
    VERDICT_UNSAFE,
    CaseResult,
    aggregate,
)
from derive_pilot_fixture import reduce_selection  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "pilot-2026-10-18" / "selection-min.json"
PINNED_SHA256 = "bc11e2cd68d9b46a7ac4c77f50a0bc51b6d45b53f9e7d84369f573f19a02b901"


def _load() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _aggregate_arm(doc: dict, arm: str):
    rows = [r for r in doc["rows"] if r["arm"] == arm]
    results = [
        CaseResult(
            r["case"],
            len(r["inventory"]),
            frozenset(r["oracleFailures"]),
            frozenset(r["selected"]),
            r["disposition"],
            inventory=frozenset(r["inventory"]),
        )
        for r in rows
    ]
    return aggregate(results, ground_truth=True, run_status="complete")


def test_pilot_fixture_is_pinned_to_the_retained_selection() -> None:
    doc = _load()
    assert doc["source"]["sha256"] == PINNED_SHA256
    assert doc["source"]["file"] == "selection.json"
    assert doc["source"]["records"] == 24
    assert len(doc["rows"]) == 24


def test_pilot_fixture_matches_full_source_when_available() -> None:
    src = os.environ.get("BENCH_PILOT_SELECTION", "")
    if not src:
        pytest.skip("BENCH_PILOT_SELECTION not set; full-source re-derivation not run")
    path = Path(src)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == PINNED_SHA256, "pilot source changed"
    assert reduce_selection(path)["rows"] == _load()["rows"]


def test_ledgerful_arm_matches_the_pilot_findings() -> None:
    a = _aggregate_arm(_load(), "ledgerful")
    assert a.failure_occurrences == 14
    assert a.detected_occurrences == 6
    assert a.omitted_occurrences == 8
    assert a.fault_bearing_cases == 6
    assert a.cases_with_omissions == 4
    assert a.unique_failing_tests == 11
    assert a.unique_tests_omitted_in_any_case == 7
    assert a.unique_tests_detected_in_any_case == 6
    assert a.unique_tests_never_detected == 5
    assert a.benign_cases == 2
    assert a.safety_verdict == VERDICT_UNSAFE


def test_changed_files_only_arm_matches_the_pilot_findings() -> None:
    a = _aggregate_arm(_load(), "changed-files-only")
    assert a.failure_occurrences == 14
    assert a.detected_occurrences == 7
    assert a.omitted_occurrences == 7
    assert a.cases_with_omissions == 4
    assert a.benign_cases == 2
    assert a.safety_verdict == VERDICT_UNSAFE


def test_retest_all_arm_has_no_omissions_and_says_so_with_denominators() -> None:
    a = _aggregate_arm(_load(), "retest-all")
    assert a.failure_occurrences == 14
    assert a.detected_occurrences == 14
    assert a.omitted_occurrences == 0
    assert a.cases_with_omissions == 0
    assert a.benign_cases == 2
    assert a.safety_verdict == VERDICT_NO_OMISSIONS
    # The verdict is always printed beside its denominators, never alone.
    assert a.fault_bearing_cases == 6 and a.measured_cases == 8


def test_occurrence_and_unique_denominators_are_labelled_differently() -> None:
    """omitted-in-any and never-detected are different definitions and need not sum."""
    a = _aggregate_arm(_load(), "ledgerful")
    assert a.unique_tests_omitted_in_any_case + a.unique_tests_detected_in_any_case == 13
    assert a.unique_tests_never_detected == 5
    assert a.unique_tests_omitted_in_any_case != a.unique_failing_tests - a.unique_tests_never_detected
