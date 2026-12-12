"""Embedded controls: a wrong metric is worse than no benchmark.

`python -m bench selfcheck` runs these; `run --ground-truth` runs them first and
refuses to produce a number if any fails. Every control is hand-computable and
uses only inline data -- no cargo, no files. (The recorded real-nextest
transcripts are exercised by the pytest suite.)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import metrics, nextest

_SUMMARY_FAIL = """\
────────────
 Nextest run ID 00000000-0000-0000-0000-000000000000 with nextest profile: default
    Starting 3 tests across 2 binaries
        PASS [   0.010s] pr t::ok_one
        FAIL [   0.011s] pr t::bad_one
        PASS [   0.012s] pr::it ok_one
────────────
     Summary [   0.013s] 3 tests run: 2 passed, 1 failed, 0 skipped
        PASS [   0.010s] pr t::ok_one
        PASS [   0.012s] pr::it ok_one
        FAIL [   0.011s] pr t::bad_one
error: test run failed
"""

# A passing suite that contains one slow test: the recap reprints it as `SLOW [ x]`.
_SUMMARY_SLOW = """\
────────────
 Nextest run ID 00000000-0000-0000-0000-000000000000 with nextest profile: default
    Starting 2 tests across 1 binary
        PASS [   0.010s] pr t::quick
        SLOW [>  0.500s] pr t::sleeps
        PASS [   1.040s] pr t::sleeps
────────────
     Summary [   1.041s] 2 tests run: 2 passed (1 slow), 0 skipped
        PASS [   0.010s] pr t::quick
        SLOW [   1.040s] pr t::sleeps
"""


@dataclass(frozen=True)
class Control:
    name: str
    check: Callable[[], bool]


def _omitted_failure_apfd() -> bool:
    # 1,000 tests, the only failure never selected: recall 0, APFD undefined (was 0.9985).
    return (
        metrics.apfd(1000, ["fail"], ["pass"]) is None
        and metrics.recall(["fail"], ["pass"]) == 0.0
    )


def _omitted_failure_is_unsafe() -> bool:
    inv = frozenset(f"b t{i}" for i in range(1000))
    r = metrics.CaseResult("c", 1000, frozenset({"b t1"}), frozenset({"b t2"}), "scoped", inventory=inv)
    a = metrics.aggregate([r])
    return a.safety_verdict == metrics.VERDICT_UNSAFE and a.omitted_occurrences == 1 and a.mean_apfd is None


def _incomplete_oracle_is_not_zero_failures() -> bool:
    r = metrics.CaseResult("c", 10, frozenset(), frozenset(), "scoped", oracle_status="timeout")
    a = metrics.aggregate([r])
    return a.safety_verdict == metrics.VERDICT_INCONCLUSIVE and a.measured_cases == 0


def _valid_permutation_apfd() -> bool:
    inv = ["a"] + [f"x{i}" for i in range(9)]
    best, _ = metrics.apfd_checked(inv, {"a"}, inv)
    worst, _ = metrics.apfd_checked(inv, {"a"}, list(reversed(inv)))
    return round(best, 4) == 0.95 and round(worst, 4) == 0.05


def _stderr_only_failure_is_seen() -> bool:
    out = nextest.parse_run("", _SUMMARY_FAIL, 100)
    return out.status == "complete" and out.failing == frozenset({"pr t::bad_one"})


def _same_name_in_two_binaries_is_two_ids() -> bool:
    out = nextest.parse_run("", _SUMMARY_FAIL, 100)
    return {"pr t::ok_one", "pr::it ok_one"} <= out.passed


def _failure_exit_without_identity_is_malformed() -> bool:
    ok = _SUMMARY_FAIL.replace("FAIL [", "PASS [").replace("2 passed, 1 failed", "3 passed, 0 failed")
    return nextest.parse_run("", ok, 100).status == "malformed"


def _timeout_is_a_status() -> bool:
    return nextest.parse_run("", "", None, timed_out=True).status == "timeout"


def _build_failure_is_infra() -> bool:
    return nextest.parse_run("", "error: could not compile", 101).status == "infra-error"


def _slow_pass_is_a_pass() -> bool:
    """A slow test that passed is reprinted in the recap as `SLOW [ x]`, not `SLOW [> x]`.

    Treating it as an unknown token made every run containing a slow test malformed
    (captured 2026-10-20 from real 0.9.140: `2 tests run: 2 passed (1 slow)`).
    """
    out = nextest.parse_run("", _SUMMARY_SLOW, 0)
    return out.status == "complete" and out.failing == frozenset() and "pr t::sleeps" in out.passed


CONTROLS = (
    Control("apfd of an omitted failure is undefined (was 0.9985)", _omitted_failure_apfd),
    Control("an omitted failure yields verdict unsafe", _omitted_failure_is_unsafe),
    Control("an incomplete oracle is never read as zero failures", _incomplete_oracle_is_not_zero_failures),
    Control("a valid full permutation scores 0.95 / 0.05", _valid_permutation_apfd),
    Control("a stderr-only nextest failure is detected", _stderr_only_failure_is_seen),
    Control("the same test name in two binaries stays two ids", _same_name_in_two_binaries_is_two_ids),
    Control("exit 100 without a failing id is malformed", _failure_exit_without_identity_is_malformed),
    Control("a harness timeout is a status, not zero failures", _timeout_is_a_status),
    Control("a build failure is an infrastructure error", _build_failure_is_infra),
    Control("a slow passing test is a pass, not malformed", _slow_pass_is_a_pass),
)


def run_controls() -> list[tuple[str, bool]]:
    results = []
    for c in CONTROLS:
        try:
            ok = bool(c.check())
        except Exception:  # a crashing control is a failed control
            ok = False
        results.append((c.name, ok))
    return results
