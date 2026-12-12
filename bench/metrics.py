"""Impact-recall metrics for test-selection tools.

Definitions (all sets are test identifiers; see bench.nextest for the canonical
``"<binary-id> <test>"`` form):

    T = all tests in the suite at the evaluated revision
    F = ground-truth FAILING tests at that revision  (F subset-of T)
    P = tests the tool under test predicts as impacted (P subset-of T)

    recall        = |P & F| / |F|      -- the defining claim, over OBSERVED failures
    precision     = |P & F| / |P|      -- utility, measured against failures
    reduction     = 1 - |P| / |T|      -- cost saved
    unsafe_omissions = |F \\ P|        -- tests that failed and were NOT selected

Why recall is measured against F (failures) and not against some notion of
"affected":

    A test can be affected by a change without failing. F is therefore a SUBSET of
    the truly-affected set -- but this metric is recall over OBSERVED FAILURES only.
    It does NOT bound recall over the affected set in either direction: a tool can
    score 1.0 here while missing affected tests that happen to pass, and 0.0 here
    while catching an affected test that passed. Failure is the denominator because
    it is unambiguous, not because it is conservative.

    This also sidesteps the ground-truth problem that breaks naive benchmarks:
    dynamic coverage traces UNDER-approximate reachability (ISSTA 2024; ICSE
    2026 found 313 of 348 "false" call-graph edges were actually true). A sound
    static tool correctly includes edges that coverage misses, and a
    coverage-based precision metric would punish it for being right.

    Failure is unambiguous. If a test fails, it was affected. No approximation.

precision is the metric that DOES inherit the under-approximation problem,
because its denominator is what the tool selected rather than what failed. It
is reported but must be read as a conservative floor, never as a headline.

Fail-closed rules:

    * A case is MEASURED only when its oracle (the full-suite execution that
      defines F) completed, the run's controls were green, and any declared
      ``expect_failure`` held. Every other case is counted and listed, never
      dropped, and a run containing one cannot report a reassuring verdict.
    * APFD is defined only for a complete ordering of the whole inventory.
    * The harness never emits the word "sound"/"safe". ``no-omissions-observed``
      is a statement about the observed cases, printed with its denominators.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Iterable, Sequence

# Case dispositions (what the TOOL did).
DISPOSITIONS = ("scoped", "full", "refused", "error", "skipped")
# Oracle statuses (what the ground-truth execution did). "not-run" = predict-only.
ORACLE_STATUSES = ("complete", "incomplete", "timeout", "infra-error", "malformed", "unqualified", "not-run")

VERDICT_UNSAFE = "unsafe"
VERDICT_INCONCLUSIVE = "inconclusive"
VERDICT_NO_OMISSIONS = "no-omissions-observed"
VERDICT_NOT_MEASURED = "not-measured"


@dataclass(frozen=True)
class CaseResult:
    """One evaluated change (commit, mutation, or PR).

    The trailing fields default so that legacy construction (positional
    ``CaseResult(id, n, failing, predicted, disposition)``) keeps its meaning:
    a complete oracle, no controls failed, no expectation declared.
    """

    case_id: str
    all_tests: int
    failing: frozenset[str]
    predicted: frozenset[str]
    # `scoped` = the tool narrowed the suite. `full` = it declined to narrow and
    # ran everything. `refused` = it declined to answer. `error` = it could not
    # answer. `skipped` = the case itself could not be applied.
    disposition: str = "scoped"
    predicted_order: Sequence[str] = field(default_factory=tuple)
    duration_secs: float | None = None
    note: str = ""
    oracle_status: str = "complete"
    oracle_reasons: tuple[str, ...] = ()
    flaky: frozenset[str] = frozenset()
    # Canonical ids of the whole inventory, when known (enables checked APFD).
    inventory: frozenset[str] | None = None
    # None = not declared; True/False = failures expected / not; tuple = exact ids.
    expect_failure: bool | tuple[str, ...] | None = None
    # Set by the runner when parent/repair control failed (reason string).
    control_failure: str = ""
    # Label of the schedule in `predicted_order` ("inventory-order", ...), "" = none.
    schedule_kind: str = ""


# --------------------------------------------------------------------------- #
# Elementary metrics
# --------------------------------------------------------------------------- #


def recall(failing: Iterable[str], predicted: Iterable[str]) -> float | None:
    """|P & F| / |F|. Returns None when there are no failing tests (undefined)."""
    f = set(failing)
    if not f:
        return None
    return len(f & set(predicted)) / len(f)


def precision(failing: Iterable[str], predicted: Iterable[str]) -> float | None:
    """|P & F| / |P|. Conservative floor -- see module docstring."""
    p = set(predicted)
    if not p:
        return None
    return len(p & set(failing)) / len(p)


def reduction(all_tests: int, predicted: Iterable[str]) -> float | None:
    """1 - |P|/|T|. Positive = fewer tests run."""
    if all_tests <= 0:
        return None
    return 1.0 - (len(set(predicted)) / all_tests)


def unsafe_omissions(failing: Iterable[str], predicted: Iterable[str]) -> frozenset[str]:
    """Failing tests that were NOT selected. Any non-empty result is a soundness failure."""
    return frozenset(set(failing) - set(predicted))


def _apfd_formula(n: int, failing: set[str], order: Sequence[str]) -> float:
    positions = {t: i + 1 for i, t in enumerate(order)}
    first_hits = [positions[t] for t in failing]
    return 1.0 - (sum(first_hits) / (len(failing) * n)) + (1.0 / (2 * n))


def apfd(all_tests: int, failing: Iterable[str], order: Sequence[str]) -> float | None:
    """Average Percentage of Faults Detected for a COMPLETE prioritised ordering.

    Standard definition (Elbaum/Rothermel):
        APFD = 1 - (sum(position of first failing test) / (n_fail * total_tests))
               + 1 / (2 * total_tests)
    Higher is better; 1.0 = every failure found first, 0.0 = all failures last.

    Returns None whenever the value would not be meaningful: no failures, no
    tests, an order that is not exactly ``all_tests`` unique entries, or a
    failing test that the order does not contain. (Earlier versions padded
    un-ordered failures at ``len(order)+1``, which scored 0.9985 for a suite in
    which the only failure was never run.)
    """
    f = set(failing)
    if not f or all_tests <= 0 or not order:
        return None
    if len(order) != all_tests or len(set(order)) != len(order):
        return None
    if not f <= set(order):
        return None
    return _apfd_formula(all_tests, f, order)


def apfd_checked(
    inventory: Iterable[str], failing: Iterable[str], order: Sequence[str]
) -> tuple[float | None, str | None]:
    """APFD with identity checks. Returns (value, None) or (None, reason).

    Defined only when ``order`` is a permutation of the whole ``inventory`` and
    every failing id belongs to it.
    """
    inv = set(inventory)
    f = set(failing)
    order = list(order)
    if not inv:
        return None, "empty-inventory"
    if not f:
        return None, "no-failures"
    if not f <= inv:
        return None, "failure-outside-inventory"
    if not order:
        return None, "no-schedule"
    if len(set(order)) != len(order):
        return None, "order-has-duplicates"
    if len(order) != len(inv):
        return None, "order-not-complete"
    if set(order) != inv:
        return None, "order-has-foreign-ids"
    return _apfd_formula(len(inv), f, order), None


# --------------------------------------------------------------------------- #
# Case classification
# --------------------------------------------------------------------------- #


def expectation_problem(r: CaseResult) -> str | None:
    """Reason string when a declared `expect_failure` does not match the oracle."""
    exp = r.expect_failure
    if exp is None:
        return None
    observed = sorted(r.failing)
    if exp is True and not r.failing:
        return "expectation-mismatch(expected=failures,observed=none)"
    if exp is False and r.failing:
        return f"expectation-mismatch(expected=none,observed={','.join(observed)})"
    if isinstance(exp, tuple) and set(exp) != set(r.failing):
        return (
            f"expectation-mismatch(expected={','.join(sorted(exp))},"
            f"observed={','.join(observed)})"
        )
    return None


def unmeasured_reasons(r: CaseResult, ground_truth: bool = True) -> tuple[str, ...]:
    """Why this case contributes no recall/soundness evidence ( () = measured )."""
    if not ground_truth:
        return ("ground-truth-not-requested",)
    reasons: list[str] = []
    if r.disposition not in ("scoped", "full"):
        reasons.append(f"disposition-{r.disposition}")
    if r.oracle_status != "complete":
        reasons.append(f"oracle-{r.oracle_status}")
        reasons.extend(f"oracle:{x}" for x in r.oracle_reasons)
    if r.control_failure:
        reasons.append(r.control_failure)
    if not reasons:
        problem = expectation_problem(r)
        if problem:
            reasons.append(problem)
    return tuple(sorted(set(reasons)))


def is_measured(r: CaseResult, ground_truth: bool = True) -> bool:
    return not unmeasured_reasons(r, ground_truth)


def case_report(r: CaseResult, ground_truth: bool = True) -> dict:
    """Deterministic per-case record for the report (all collections sorted)."""
    reasons = unmeasured_reasons(r, ground_truth)
    measured = not reasons
    value, apfd_reason = (None, "not-measured")
    if measured and r.failing:
        if r.inventory is None:
            value, apfd_reason = None, "inventory-unavailable"
        else:
            value, apfd_reason = apfd_checked(r.inventory, r.failing, r.predicted_order)
            if value is not None and not r.schedule_kind:
                value, apfd_reason = None, "schedule-unlabelled"
    elif measured:
        apfd_reason = "no-failures"
    omitted = sorted(unsafe_omissions(r.failing, r.predicted)) if measured else []
    return {
        "caseId": r.case_id,
        "allTests": r.all_tests,
        "disposition": r.disposition,
        "oracleStatus": r.oracle_status,
        "oracleReasons": sorted(r.oracle_reasons),
        "measured": measured,
        "unmeasuredReasons": list(reasons),
        "failing": sorted(r.failing),
        "flaky": sorted(r.flaky),
        "predicted": sorted(r.predicted),
        "omitted": omitted,
        "recall": recall(r.failing, r.predicted) if measured else None,
        "apfd": value,
        "apfdReason": apfd_reason,
        "scheduleKind": r.schedule_kind,
        "durationSecs": r.duration_secs,
        "note": r.note,
    }


# --------------------------------------------------------------------------- #
# Aggregation
# --------------------------------------------------------------------------- #


@dataclass
class Aggregate:
    cases: int
    scoped_cases: int
    full_cases: int
    refused_cases: int
    error_cases: int
    skipped_cases: int
    measured_cases: int
    inconclusive_cases: int
    benign_cases: int
    fault_bearing_cases: int
    cases_with_failures: int
    cases_without_omissions: int
    cases_with_omissions: int
    unsafe_omission_total: int
    failure_occurrences: int
    detected_occurrences: int
    omitted_occurrences: int
    observed_failure_recall: float | None
    unique_failing_tests: int
    unique_tests_omitted_in_any_case: int
    unique_tests_detected_in_any_case: int
    unique_tests_never_detected: int
    worst_case_recall: float | None
    mean_recall: float | None
    mean_precision: float | None
    mean_reduction: float | None
    mean_reduction_scoped_only: float | None
    mean_apfd: float | None
    apfd_cases: int
    scope_rate: float
    ground_truth_measured: bool
    run_status: str
    requested_cases: int
    executed_cases: int
    safety_verdict: str
    safety_verdict_reasons: list[str]

    def as_dict(self) -> dict:
        out: dict = {}
        for f in fields(self):
            key = _camel(f.name)
            out[key] = getattr(self, f.name)
        return out


def _camel(name: str) -> str:
    if name == "mean_apfd":
        return "meanAPFD"
    head, *rest = name.split("_")
    return head + "".join(p.capitalize() for p in rest)


def _mean(xs: list[float]) -> float | None:
    return sum(xs) / len(xs) if xs else None


def aggregate(
    results: Sequence[CaseResult],
    ground_truth: bool = True,
    run_status: str = "complete",
    requested_cases: int | None = None,
) -> Aggregate:
    """Fold per-case results into the benchmark's headline numbers.

    Decisions worth stating plainly:

    1. Recall, precision, omission and APFD figures are computed over MEASURED
       cases only (complete oracle, green controls, expectation held). Every
       other case is counted (`inconclusive/refused/error/skipped`) and forces
       the verdict to `inconclusive`; none is silently dropped.

    2. A case with no failing tests cannot falsify anything: it is `benign` and
       does not dilute the omission ratio.

    3. `mean_reduction` includes `full` cases (reduction 0, the honest
       end-to-end cost) and excludes refused/error/skipped; `scope_rate` is
       scoped / (scoped + full + refused) -- a refusal is a tool decision.
       `mean_reduction_scoped_only` is also reported, because a tool that
       refuses often is safe AND useless and the two numbers expose that trade.

    4. Occurrence counts repeat a test name across cases; they are NOT
       independent samples. Unique-test counts are reported beside them.
    """
    requested = len(results) if requested_cases is None else requested_cases
    by_disp = {d: [r for r in results if r.disposition == d] for d in DISPOSITIONS}
    decided = by_disp["scoped"] + by_disp["full"]
    measured = [r for r in results if is_measured(r, ground_truth)]
    fault_bearing = [r for r in measured if r.failing]
    benign = [r for r in measured if not r.failing]
    unmeasured = [r for r in results if not is_measured(r, ground_truth)] if ground_truth else []
    inconclusive = [r for r in unmeasured if r.disposition in ("scoped", "full")]

    recalls = [x for x in (recall(r.failing, r.predicted) for r in fault_bearing) if x is not None]
    precisions = [x for x in (precision(r.failing, r.predicted) for r in fault_bearing) if x is not None]
    reductions = [x for x in (reduction(r.all_tests, r.predicted) for r in decided) if x is not None]
    reductions_scoped = [
        x for x in (reduction(r.all_tests, r.predicted) for r in by_disp["scoped"]) if x is not None
    ]
    apfds = []
    for r in fault_bearing:
        v = case_report(r, ground_truth)["apfd"]
        if v is not None:
            apfds.append(v)

    # Omissions are kept PER RESULT, never keyed by case id: two cases may share an
    # `id` in a hand-written case file, and a dict keyed by it would let the later
    # case overwrite (and so erase) an earlier measured omission.
    omissions = [unsafe_omissions(r.failing, r.predicted) for r in fault_bearing]
    with_omissions = [r for r, o in zip(fault_bearing, omissions) if o]

    occurrences = sum(len(r.failing) for r in fault_bearing)
    omitted_occ = sum(len(o) for o in omissions)
    detected_occ = occurrences - omitted_occ
    unique_failing = set().union(*(r.failing for r in fault_bearing)) if fault_bearing else set()
    unique_omitted = set().union(*omissions) if omissions else set()
    unique_detected = (
        set().union(*(set(r.failing) & set(r.predicted) for r in fault_bearing)) if fault_bearing else set()
    )

    reasons: set[str] = set()
    if not ground_truth:
        verdict = VERDICT_NOT_MEASURED
        reasons.add("ground-truth-not-requested")
    else:
        if with_omissions:
            reasons.add("omissions-observed")
        for r in unmeasured:
            reasons.add(f"case-not-measured:{r.case_id}")
        if not fault_bearing:
            reasons.add("no-measured-fault-bearing-cases")
        if run_status != "complete":
            reasons.add(f"run-truncated:{run_status}")
        if with_omissions:
            verdict = VERDICT_UNSAFE
        elif unmeasured or not fault_bearing or run_status != "complete":
            verdict = VERDICT_INCONCLUSIVE
        else:
            verdict = VERDICT_NO_OMISSIONS

    denom = len(by_disp["scoped"]) + len(by_disp["full"]) + len(by_disp["refused"])
    return Aggregate(
        cases=len(results),
        scoped_cases=len(by_disp["scoped"]),
        full_cases=len(by_disp["full"]),
        refused_cases=len(by_disp["refused"]),
        error_cases=len(by_disp["error"]),
        skipped_cases=len(by_disp["skipped"]),
        measured_cases=len(measured),
        inconclusive_cases=len(inconclusive),
        benign_cases=len(benign),
        fault_bearing_cases=len(fault_bearing),
        cases_with_failures=len(fault_bearing),
        cases_without_omissions=len(fault_bearing) - len(with_omissions),
        cases_with_omissions=len(with_omissions),
        unsafe_omission_total=omitted_occ,
        failure_occurrences=occurrences,
        detected_occurrences=detected_occ,
        omitted_occurrences=omitted_occ,
        observed_failure_recall=(detected_occ / occurrences) if occurrences else None,
        unique_failing_tests=len(unique_failing),
        unique_tests_omitted_in_any_case=len(unique_omitted),
        unique_tests_detected_in_any_case=len(unique_detected),
        unique_tests_never_detected=len(unique_failing - unique_detected),
        worst_case_recall=min(recalls) if recalls else None,
        mean_recall=_mean(recalls),
        mean_precision=_mean(precisions),
        mean_reduction=_mean(reductions),
        mean_reduction_scoped_only=_mean(reductions_scoped),
        mean_apfd=_mean(apfds),
        apfd_cases=len(apfds),
        scope_rate=(len(by_disp["scoped"]) / denom) if denom else 0.0,
        ground_truth_measured=ground_truth,
        run_status=run_status,
        requested_cases=requested,
        executed_cases=len(results),
        safety_verdict=verdict,
        safety_verdict_reasons=sorted(reasons),
    )
