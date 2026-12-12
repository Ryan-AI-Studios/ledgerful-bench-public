"""Hand-computable controls for the fail-closed metric engine.

Every expected value below is derived by hand in the comment next to it. A control that
passes for the wrong reason is worse than none, so the arithmetic is written out.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bench.metrics import (  # noqa: E402
    VERDICT_INCONCLUSIVE,
    VERDICT_NO_OMISSIONS,
    VERDICT_UNSAFE,
    CaseResult,
    aggregate,
    apfd,
    apfd_checked,
    case_report,
    expectation_problem,
    recall,
)


def _inv(n: int) -> list[str]:
    return [f"bin t{i}" for i in range(n)]


# --- APFD ----------------------------------------------------------------------

def test_legacy_apfd_of_an_omitted_failure__is_undefined_not_0_9985() -> None:
    # 1000 tests, the only failure never ordered: the old code gave 0.9985.
    assert apfd(1000, ["fail"], ["pass"]) is None


def test_legacy_apfd_unseen_failure__is_undefined() -> None:
    # 10 tests, failure "a" absent from the 1-entry order: the old code gave 0.85.
    assert apfd(10, {"a"}, ["b"]) is None


def test_checked_apfd_of_an_omitted_failure__reports_a_reason() -> None:
    inv = _inv(1000)
    value, reason = apfd_checked(inv, {"bin t1"}, ["bin t2"])
    assert value is None
    assert reason == "order-not-complete"


def test_complete_valid_permutation__best_is_0_95_and_worst_is_0_05() -> None:
    # n=10, one failure. Best: first position -> 1 - 1/10 + 1/20 = 0.95.
    # Worst: last position -> 1 - 10/10 + 1/20 = 0.05.
    inv = _inv(10)
    best, r1 = apfd_checked(inv, {inv[0]}, inv)
    worst, r2 = apfd_checked(inv, {inv[0]}, list(reversed(inv)))
    assert (r1, r2) == (None, None)
    assert round(best, 4) == 0.95
    assert round(worst, 4) == 0.05


def test_permutation_with_a_foreign_id__is_undefined() -> None:
    inv = _inv(10)
    order = inv[:-1] + ["bin foreign"]
    value, reason = apfd_checked(inv, {inv[0]}, order)
    assert value is None
    assert reason == "order-has-foreign-ids"


def test_permutation_with_a_duplicate__is_undefined() -> None:
    inv = _inv(10)
    value, reason = apfd_checked(inv, {inv[0]}, inv[:-1] + [inv[0]])
    assert value is None and reason == "order-has-duplicates"


def test_failure_outside_inventory__is_undefined() -> None:
    inv = _inv(5)
    value, reason = apfd_checked(inv, {"bin ghost"}, inv)
    assert value is None and reason == "failure-outside-inventory"


def test_empty_failure_set__apfd_undefined_and_recall_undefined() -> None:
    inv = _inv(5)
    assert apfd_checked(inv, set(), inv) == (None, "no-failures")
    assert recall(set(), {"x"}) is None


# --- Occurrence and verdict ------------------------------------------------

def test_omitted_failure__recall_zero_one_omission_and_verdict_unsafe() -> None:
    inv = frozenset(_inv(1000))
    r = CaseResult("c", 1000, frozenset({"bin t1"}), frozenset({"bin t2"}), "scoped", inventory=inv)
    agg = aggregate([r])
    assert recall({"bin t1"}, {"bin t2"}) == 0.0
    assert agg.omitted_occurrences == 1
    assert agg.detected_occurrences == 0
    assert agg.observed_failure_recall == 0.0
    assert agg.mean_apfd is None
    assert agg.safety_verdict == VERDICT_UNSAFE


def test_legacy_case_construction_keeps_its_meaning() -> None:
    # Positional legacy construction: complete oracle, no controls failed, no expectation.
    r = CaseResult("c", 10, frozenset({"t1"}), frozenset({"t1"}), "scoped")
    assert r.oracle_status == "complete"
    assert r.oracle_reasons == () and r.flaky == frozenset()
    assert r.inventory is None and r.expect_failure is None
    assert aggregate([r]).safety_verdict == VERDICT_NO_OMISSIONS


def test_two_case_fixture__unique_and_occurrence_denominators_differ() -> None:
    # Case A fails {a,b}, selects {a}: occurrences 2, omitted 1 (b).
    # Case B fails {b,c}, selects {b,c}: occurrences 2, omitted 0.
    # Unique failing {a,b,c}=3; omitted-in-any {b}=1; detected-in-any {a,b,c}=3;
    # never-detected = unique - detected-in-any = 0. Omitted-in-any is NOT the complement
    # of never-detected (it is 1, the complement would be 2).
    a = CaseResult("A", 10, frozenset({"a", "b"}), frozenset({"a"}), "scoped")
    b = CaseResult("B", 10, frozenset({"b", "c"}), frozenset({"b", "c"}), "scoped")
    agg = aggregate([a, b])
    assert agg.failure_occurrences == 4
    assert agg.omitted_occurrences == 1
    assert agg.detected_occurrences == 3
    assert agg.unique_failing_tests == 3
    assert agg.unique_tests_omitted_in_any_case == 1
    assert agg.unique_tests_detected_in_any_case == 3
    assert agg.unique_tests_never_detected == 0
    assert agg.cases_with_omissions == 1 and agg.cases_without_omissions == 1


def test_benign_case_does_not_dilute_the_omission_ratio() -> None:
    benign = CaseResult("n", 10, frozenset(), frozenset(), "scoped")
    unsafe = CaseResult("u", 10, frozenset({"t"}), frozenset(), "scoped")
    agg = aggregate([benign, unsafe])
    assert agg.benign_cases == 1 and agg.fault_bearing_cases == 1
    assert agg.cases_with_omissions == 1


def test_duplicate_case_ids_cannot_erase_a_measured_omission() -> None:
    """A hand-written case file may repeat an id. Omissions are counted PER RESULT,
    so a later case with the same id must not overwrite (and erase) an earlier one
    and hand back `no-omissions-observed`."""
    first = CaseResult("same", 10, frozenset({"t1"}), frozenset(), "scoped")
    second = CaseResult("same", 10, frozenset({"t1"}), frozenset({"t1"}), "scoped")
    agg = aggregate([first, second])
    assert agg.omitted_occurrences == 1
    assert agg.detected_occurrences == 1
    assert agg.cases_with_omissions == 1
    assert agg.unique_tests_omitted_in_any_case == 1
    assert agg.safety_verdict == VERDICT_UNSAFE


def test_an_incomplete_oracle__is_inconclusive_never_zero_failures() -> None:
    r = CaseResult("c", 10, frozenset(), frozenset(), "scoped", oracle_status="timeout")
    agg = aggregate([r])
    assert agg.measured_cases == 0
    assert agg.safety_verdict == VERDICT_INCONCLUSIVE
    assert "oracle-timeout" in case_report(r)["unmeasuredReasons"]


def test_refused_case__counted_as_unmeasured_and_forces_inconclusive() -> None:
    ok = CaseResult("s1", 10, frozenset({"t1"}), frozenset({"t1"}), "scoped")
    refused = CaseResult("r1", 10, frozenset({"t2"}), frozenset(), "refused")
    agg = aggregate([ok, refused])
    assert agg.refused_cases == 1
    assert agg.measured_cases == 1
    assert agg.safety_verdict == VERDICT_INCONCLUSIVE
    assert "case-not-measured:r1" in agg.safety_verdict_reasons


def test_refusal_scope_rate_and_reduction__refusal_is_a_tool_decision() -> None:
    # 1 scoped (90% reduction), 1 full (0%), 1 refused (excluded from reduction, in scope denominator).
    scoped = CaseResult("s", 10, frozenset(), frozenset({"a"}), "scoped")
    full = CaseResult("f", 10, frozenset(), frozenset({f"x{i}" for i in range(10)}), "full")
    refused = CaseResult("r", 10, frozenset(), frozenset(), "refused")
    agg = aggregate([scoped, full, refused], ground_truth=False)
    assert agg.scope_rate == pytest.approx(1 / 3)
    # Reductions: scoped 0.9, full 0.0; refused excluded.
    assert agg.mean_reduction == pytest.approx(0.45)
    assert agg.mean_reduction_scoped_only == pytest.approx(0.9)


def test_expectation_bool_and_list_and_mismatch() -> None:
    base = dict(all_tests=10, predicted=frozenset(), disposition="scoped")
    assert expectation_problem(CaseResult("c", failing=frozenset(), expect_failure=False, **base)) is None
    assert expectation_problem(CaseResult("c", failing=frozenset({"bin t1"}), expect_failure=True, **base)) is None
    assert expectation_problem(CaseResult("c", failing=frozenset(), expect_failure=True, **base)) == \
        "expectation-mismatch(expected=failures,observed=none)"
    exact = ("bin t1", "bin t2")
    assert expectation_problem(CaseResult("c", failing=frozenset({"bin t1", "bin t2"}), expect_failure=exact, **base)) is None
    assert expectation_problem(CaseResult("c", failing=frozenset({"bin t1"}), expect_failure=exact, **base)) == \
        "expectation-mismatch(expected=bin t1,bin t2,observed=bin t1)"


def test_expectation_mismatch__makes_the_case_unmeasured() -> None:
    r = CaseResult("c", 10, frozenset({"bin t1"}), frozenset({"bin t1"}), "scoped",
                   inventory=frozenset(_inv(10)), expect_failure=False)
    assert "expectation-mismatch(expected=none,observed=bin t1)" in case_report(r)["unmeasuredReasons"]
    assert aggregate([r]).safety_verdict == VERDICT_INCONCLUSIVE


def test_schema_two_keys_are_camel_case_and_stable() -> None:
    d = aggregate([CaseResult("c", 10, frozenset({"t"}), frozenset(), "scoped")]).as_dict()
    for key in ("casesWithoutOmissions", "omittedOccurrences", "observedFailureRecall",
                "uniqueTestsNeverDetected", "meanAPFD", "apfdCases", "runStatus", "requestedCases",
                "executedCases", "safetyVerdict", "safetyVerdictReasons"):
        assert key in d
    assert "soundCases" not in d
