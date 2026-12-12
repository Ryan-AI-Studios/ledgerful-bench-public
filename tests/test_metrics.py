"""Unit tests for the metric engine.

Runnable two ways:
    python3 tests/test_metrics.py          (no dependency)
    python3 -m pytest tests/ -q            (if pytest is present)

These must pass before any benchmark number is believed. A metric engine that
miscounts an unsafe omission produces a confidently wrong verdict about a
tool's soundness, which is worse than no benchmark at all.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bench.metrics import (  # noqa: E402
    CaseResult,
    aggregate,
    apfd,
    precision,
    recall,
    reduction,
    unsafe_omissions,
)

FAILURES: list[str] = []


def check(name: str, got, want) -> None:
    ok = got == want
    if not ok:
        FAILURES.append(f"{name}: got {got!r}, want {want!r}")
    print(f"  {'PASS' if ok else 'FAIL'}  {name}  (got={got!r})")


try:
    import pytest

    @pytest.fixture(autouse=True)
    def _fail_on_recorded_checks():
        """`check` records instead of raising (the legacy runner must keep going); under
        pytest a recorded failure must still fail the test that recorded it."""
        FAILURES.clear()
        yield
        assert not FAILURES, FAILURES
except ImportError:  # the no-dependency runner needs no fixture
    pass


def test_core_math() -> None:
    print("core math")
    # A perfect selection: recall 1.0, no unsafe omissions.
    check("perfect recall", recall({"a", "b"}, {"a", "b", "z"}), 1.0)
    check("perfect has no omission", unsafe_omissions({"a", "b"}, {"a", "b", "z"}), frozenset())
    check("reduction excludes extras", round(reduction(10, {"a", "b", "z"}), 3), 0.7)

    # Missing ONE failing test is an unsafe omission -- the soundness failure.
    check("partial recall", round(recall({"a", "b"}, {"a"}), 4), 0.5)
    check("omission detected", unsafe_omissions({"a", "b"}, {"a"}), frozenset({"b"}))

    # Undefined when nothing failed: must be None, NOT 1.0.
    # Returning 1.0 here would let a tool buy soundness credit on cases that
    # could never have falsified it.
    check("recall undefined w/o failures", recall(set(), {"a"}), None)
    check("reduction undefined w/o tests", reduction(0, {"a"}), None)


def test_the_empty_selection_trap() -> None:
    """The docs-only path: a tool that runs ZERO tests and is 'scoped'."""
    print("empty-selection trap")
    r = recall({"t1", "t2"}, set())
    check("empty selection scores 0 recall", r, 0.0)
    check("empty selection omits everything", unsafe_omissions({"t1", "t2"}, set()), frozenset({"t1", "t2"}))
    check("empty selection is 100% reduction", reduction(10, set()), 1.0)


def test_apfd() -> None:
    print("apfd")
    # APFD = 1 - (sum of first-hit positions)/(n_fail * n_tests) + 1/(2*n_tests).
    # It therefore does NOT reach 1.0 for finite n: one failure found first in
    # 10 tests scores 1 - 1/10 + 1/20 = 0.95. Symmetrically the floor is 0.05.
    check("apfd best (1 failure, first of 10)",
          round(apfd(10, {"a"}, ["a"] + [f"x{i}" for i in range(9)]), 4), 0.95)
    check("apfd worst (1 failure, last of 10)",
          round(apfd(10, {"a"}, [f"x{i}" for i in range(9)] + ["a"]), 4), 0.05)
    # Sanity: a better ordering must score strictly higher than a worse one.
    good = apfd(10, {"a", "b"}, ["a", "b"] + [f"x{i}" for i in range(8)])
    bad = apfd(10, {"a", "b"}, [f"x{i}" for i in range(8)] + ["a", "b"])
    check("apfd orders better-ordering higher", good > bad, True)
    # A failing test that the order never contains has no defined APFD. The old answer (0.85) padded it at position n+1 and rewarded the omission.
    check("apfd unseen failure is undefined",
          apfd(10, {"a"}, ["b"]), None)
    check("apfd undefined", apfd(10, set(), ["a"]), None)


def test_aggregate_does_not_dilute() -> None:
    """A case with no failures must not improve the soundness ratio."""
    print("aggregate honesty")
    results = [
        # 3 cases with failures: 2 sound, 1 unsafe.
        CaseResult("c1", 10, frozenset({"t1"}), frozenset({"t1"}), "scoped"),
        CaseResult("c2", 10, frozenset({"t2"}), frozenset({"t2"}), "scoped"),
        CaseResult("c3", 10, frozenset({"t3"}), frozenset(), "scoped"),          # unsafe
        # 2 cases with NO failures: must be excluded from soundness counting.
        CaseResult("c4", 10, frozenset(), frozenset(), "scoped"),
        CaseResult("c5", 10, frozenset(), frozenset(), "full"),
    ]
    agg = aggregate(results)
    check("cases", agg.cases, 5)
    check("cases with failures", agg.cases_with_failures, 3)
    check("cases without omissions", agg.cases_without_omissions, 2)
    check("unsafe omissions", agg.unsafe_omission_total, 1)
    check("worst recall", round(agg.worst_case_recall, 4), 0.0)
    check("scope rate", agg.scope_rate, 0.8)


def test_refusal_is_reported_as_full() -> None:
    """A tool that declines to scope is SAFE but useless -- both must show."""
    print("refusal trade-off")
    results = [
        CaseResult("s1", 10, frozenset({"t1"}), frozenset({"t1"}), "scoped"),   # 90% reduction
        # A declining tool runs EVERYTHING, so its selection must contain the
        # failing test -- that is what makes refusal safe. (An earlier version of
        # this fixture omitted it and the engine correctly scored it unsound.)
        CaseResult("f1", 10, frozenset({"x2"}), frozenset({f"x{i}" for i in range(10)}), "full"),
    ]
    agg = aggregate(results)
    check("scope rate reflects refusal", agg.scope_rate, 0.5)
    # End-to-end reduction is halved by the refusal; scoped-only is not.
    check("mean reduction includes refusals", round(agg.mean_reduction, 4), round((0.9 + 0.0) / 2, 4))
    check("scoped-only reduction", round(agg.mean_reduction_scoped_only, 4), 0.9)
    check("a full run is not a refusal", agg.refused_cases, 0)
    check("both cases are measured", agg.measured_cases, 2)


def main() -> int:
    for t in (
        test_core_math,
        test_the_empty_selection_trap,
        test_apfd,
        test_aggregate_does_not_dilute,
        test_refusal_is_reported_as_full,
    ):
        t()
        print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S):")
        for f in FAILURES:
            print("  -", f)
        return 1
    print("all metric tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
