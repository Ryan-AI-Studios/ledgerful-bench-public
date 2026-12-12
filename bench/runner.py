"""Runner: apply a case, ask the tool, optionally establish ground truth, score it.

Two modes, deliberately separated because they differ in cost by orders of
magnitude:

  predict-only  -> seconds per case. Yields scope-rate and reduction.
  full          -> suite-run per case. Yields recall/precision (the safety half).

Publishing the cheap half is legitimate and immediate. The safety half is the
one that actually settles a soundness claim, and it needs real suite executions.

Fail-closed contract for ground truth:

  * the repository must be clean before anything runs, and again after the
    parent control -- a build-generated file is a contaminated baseline;
  * the unmodified tree is run once (parent control); if it is not green no
    mutation is applied and every case is recorded unmeasured;
  * every oracle execution yields a RunOutcome; only `complete` contributes a
    failing set;
  * every revert is verified against the whole-repository status; a tree left
    modified aborts the run (partial results are kept, verdict inconclusive).
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Sequence

from . import adapters as adapters_mod
from . import metrics, nextest, selfcheck
from . import targets as targets_mod
from .execution import ExecResult, exec_argv
from .metrics import CaseResult, aggregate, case_report
from .targets import InventoryError

SCHEMA_VERSION = 2


class CaseError(RuntimeError):
    """The run cannot start (nothing was measured)."""


class RepositoryNotClean(CaseError):
    """Ground truth needs a clean tree; the offending paths are listed."""


class RepositoryLeftModified(RuntimeError):
    """The tree changed in a way the harness did not intend; the run must stop."""

    def __init__(self, message: str, paths: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.paths = tuple(paths)


def _git(repo: str, *args: str, timeout: int = 300) -> ExecResult:
    return exec_argv(["git", "-c", "core.quotePath=false", *args], repo, timeout)


def repo_status(repo: str) -> list[str]:
    """`git status --porcelain` lines for the WHOLE repository (incl. untracked)."""
    r = _git(repo, "status", "--porcelain")
    if r.timed_out or r.error or r.returncode != 0:
        raise RepositoryLeftModified(
            f"cannot read repository status ({r.error or 'timeout' if r.timed_out else r.stderr.strip()[:200]})"
        )
    return [ln for ln in r.stdout.splitlines() if ln.strip()]


def require_clean(repo: str, when: str) -> None:
    dirty = repo_status(repo)
    if dirty:
        raise RepositoryNotClean(
            f"repository-not-clean ({when}): ground truth needs a clean clone; {len(dirty)} path(s): "
            + "; ".join(dirty[:10])
        )


def apply_mutation(repo: str, case: dict) -> tuple[bool, str]:
    """Apply a literal text substitution. Returns (ok, note).

    SAFETY: refuses to touch a file with uncommitted changes. Reverting a case
    is a `git checkout --`, which would silently destroy the owner's work if the
    mutation landed on a dirty file. A benchmark must never be able to destroy
    the repository it is measuring.
    """
    path = Path(repo) / case["file"]
    if not path.exists():
        return False, f"missing file {case['file']}"
    r = _git(repo, "status", "--porcelain", "--", case["file"])
    if r.returncode != 0:
        return False, f"git status failed for {case['file']}"
    if r.stdout.strip():
        return False, f"REFUSED: {case['file']} has uncommitted changes"
    original = path.read_bytes().decode("utf-8", errors="surrogateescape")
    find, replace = case["find"], case.get("replace", "")
    if find not in original:
        return False, f"anchor not found in {case['file']}"
    path.write_bytes(original.replace(find, replace, 1).encode("utf-8", errors="surrogateescape"))
    return True, ""


def _status_path(line: str) -> str:
    body = line[3:] if len(line) > 3 else line
    if " -> " in body:
        body = body.split(" -> ", 1)[1]
    return body.strip().strip('"').replace("\\", "/")


def _manifest_version_mirror(diff: str) -> bool:
    """The lockfile package version moved from 0.1.0 to 0.1.1 and nothing else did."""
    if "checksum" in diff or "dependencies" in diff:
        return False
    removed: list[str] = []
    added: list[str] = []
    hunks = 0
    for line in diff.splitlines():
        if line.startswith("@@"):
            hunks += 1
            continue
        if line.startswith("---") or line.startswith("+++"):
            continue
        if line.startswith("-"):
            removed.append(line[1:])
        elif line.startswith("+"):
            added.append(line[1:])
    return (
        hunks == 1
        and removed == ['version = "0.1.0"']
        and added == ['version = "0.1.1"']
    )


def revert_mutation(repo: str, case: dict) -> None:
    """Restore the mutated file and PROVE the repository is clean again.

    Cargo rewrites ``Cargo.lock``'s package version when the named mutation is
    ``Cargo.toml`` ``version="0.1.0"`` to ``version="0.1.1"``. That single line
    is restored. Any other lockfile diff still stops the run.
    """
    r = _git(repo, "checkout", "--", case["file"])
    if r.returncode != 0:
        raise RepositoryLeftModified(
            f"git checkout failed for {case['file']}: {(r.stderr or r.error or 'timeout').strip()[:200]}",
            [case["file"]],
        )
    dirty = repo_status(repo)
    if not dirty:
        return
    paths = [_status_path(line) for line in dirty]
    case_file = str(case.get("file") or "").replace("\\", "/")
    if paths == ["Cargo.lock"] and case_file == "Cargo.toml":
        diff = _git(repo, "diff", "--", "Cargo.lock")
        mirror = (
            diff.returncode == 0
            and not diff.timed_out
            and not diff.error
            and _manifest_version_mirror(diff.stdout)
        )
        if mirror:
            restored = _git(repo, "checkout", "--", "Cargo.lock")
            if restored.returncode != 0 or restored.timed_out or restored.error:
                raise RepositoryLeftModified(
                    "git checkout failed for Cargo.lock: "
                    + (restored.stderr or restored.error or "timeout").strip()[:200],
                    ["Cargo.lock"],
                )
            dirty = repo_status(repo)
            if not dirty:
                return
    raise RepositoryLeftModified(
        f"repository not clean after reverting {case['file']}: " + "; ".join(dirty[:10]), dirty
    )


def parse_expect_failure(case: dict) -> bool | tuple[str, ...] | None:
    """`expectFailure`: absent | true | false | list of CANONICAL test ids (exact set)."""
    if "expectFailure" not in case:
        return None
    v = case["expectFailure"]
    if isinstance(v, bool):
        return v
    if isinstance(v, list) and v and all(isinstance(x, str) and nextest.is_canonical(x) for x in v):
        return tuple(sorted(set(v)))
    raise CaseError(
        f"case {case.get('id', '?')!r}: expectFailure must be true, false, or a non-empty list of "
        "canonical '<binary-id> <test>' ids"
    )


class WorktreeCase:
    """A case evaluated in an isolated git worktree (for historical commits).

    KNOWN LIMITATION (stated, not hidden): Ledgerful's scoped selection needs a
    `test_mapping` index, and `.ledgerful/` is gitignored -- so a fresh worktree
    has no index and the tool will decline to scope. Evaluating historical
    commits therefore requires re-indexing per commit. Prefer mutation cases on
    a single indexed checkout until that is solved.
    """

    def __init__(self, repo: str, ref: str, base: str | None = None) -> None:
        self.repo = repo
        self.ref = ref
        self.base = base or f"{ref}~1"
        self.path = str(Path(repo).parent / f".bench-wt-{ref[:12]}")

    def __enter__(self) -> str:
        _git(self.repo, "worktree", "add", "--detach", self.path, self.ref, timeout=600)
        return self.path

    def __exit__(self, *exc) -> None:
        _git(self.repo, "worktree", "remove", "--force", self.path, timeout=600)


def _green(outcome: nextest.RunOutcome) -> bool:
    return outcome.status == "complete" and not outcome.failing


def run_case(
    repo: str,
    target: targets_mod.Target,
    adapter: adapters_mod.ToolAdapter,
    case: dict,
    all_tests: Sequence[str],
    ground_truth: bool,
    timeout: int,
    repair_control: bool = False,
) -> CaseResult:
    case_id = case.get("id") or case.get("file") or "case"
    expect = parse_expect_failure(case)
    inventory = frozenset(all_tests)
    t0 = time.time()

    ok, note = True, ""
    mutation = case.get("kind") == "mutation"
    if mutation:
        ok, note = apply_mutation(repo, case)
        if not ok:
            return CaseResult(case_id, len(all_tests), frozenset(), frozenset(),
                              disposition="skipped", note=note, oracle_status="not-run",
                              inventory=inventory, expect_failure=expect)

    outcome: nextest.RunOutcome | None = None
    repair: nextest.RunOutcome | None = None
    revert_error: RepositoryLeftModified | None = None
    try:
        pred = adapter.predict(repo, all_tests)
        if ground_truth:
            outcome = target.run(repo, None, timeout, expected=all_tests)
    finally:
        if mutation:
            try:
                revert_mutation(repo, case)
            except RepositoryLeftModified as exc:
                revert_error = exc
    if revert_error is None and ground_truth and repair_control and mutation:
        repair = target.run(repo, None, timeout, expected=all_tests)

    control = ""
    if revert_error is not None:
        control = "revert-failed"
    elif repair is not None and not _green(repair):
        control = "repair-not-green"

    result = CaseResult(
        case_id=case_id,
        all_tests=len(all_tests),
        failing=frozenset(outcome.failing) if outcome else frozenset(),
        predicted=frozenset(pred.tests),
        disposition=pred.disposition,
        predicted_order=tuple(pred.order),
        duration_secs=round(time.time() - t0, 2),
        note=(note + " | " + pred.note).strip(" |"),
        oracle_status=(outcome.status if outcome else "not-run"),
        oracle_reasons=tuple(outcome.reasons) if outcome else (),
        flaky=frozenset(outcome.flaky) if outcome else frozenset(),
        inventory=inventory,
        expect_failure=expect,
        control_failure=control,
        schedule_kind=pred.schedule_kind,
    )
    if revert_error is not None:
        raise _AbortWithResult(revert_error, result)
    return result


class _AbortWithResult(RuntimeError):
    def __init__(self, cause: RepositoryLeftModified, result: CaseResult) -> None:
        super().__init__(str(cause))
        self.cause = cause
        self.result = result


def _resolve_inventory(
    target: targets_mod.Target, target_name: str, repo: str, tests_file: str | None, ground_truth: bool,
) -> targets_mod.LoadedInventory:
    if tests_file:
        try:
            loaded = targets_mod.load_inventory_file(tests_file)
        except InventoryError as exc:
            raise CaseError(str(exc)) from exc
        if ground_truth and loaded.identity != "canonical":
            raise CaseError(
                "ground truth refused: the cached inventory uses legacy bare test names, which cannot "
                "tell the same test in two binaries apart. Regenerate it with "
                "`python -m bench inventory --repo REPO --target rust-nextest --write FILE`."
            )
        return loaded
    try:
        if hasattr(target, "list_inventory"):
            inv = target.list_inventory(repo)
            return targets_mod.LoadedInventory(inv.tests, inv.ignored, inv.nextest, "canonical")
        ids = target.list_tests(repo)
        return targets_mod.LoadedInventory(tuple(ids), (), None, "pytest-nodeid")
    except InventoryError as exc:
        raise CaseError(f"inventory failed: {exc}") from exc


def run_benchmark(
    repo: str,
    target_name: str,
    tool_name: str,
    cases: Sequence[dict],
    ground_truth: bool,
    timeout: int,
    tool_kwargs: dict | None = None,
    tests_file: str | None = None,
    repair_control: bool = False,
    allow_unqualified_nextest: bool = False,
    requested_cases: int | None = None,
) -> dict:
    target = targets_mod.get(
        target_name, **({"allow_unqualified": True} if allow_unqualified_nextest and target_name == "rust-nextest" else {})
    )
    adapter = adapters_mod.get(tool_name, **(tool_kwargs or {}))

    if not getattr(target, "available", lambda _r: True)(repo):
        raise CaseError(f"target {target_name} is not available in {repo}")

    controls = selfcheck.run_controls()
    controls_passed = sum(1 for _, ok in controls if ok)
    if ground_truth and controls_passed != len(controls):
        failed = [n for n, ok in controls if not ok]
        raise CaseError("self-check failed; refusing to produce a ground-truth number: " + "; ".join(failed))

    if ground_truth:
        if target_name != "rust-nextest":
            raise CaseError(
                f"ground truth for target {target_name!r} is not qualified; "
                "only rust-nextest can produce a failing set"
            )
        bad = [c.get("id", c.get("file", "?")) for c in cases if c.get("kind") != "mutation"]
        if bad:
            raise CaseError(
                "ground truth needs mutation cases (kind=mutation) so the change can be attributed and "
                f"reverted; not mutation: {bad[:5]}"
            )
        for c in cases:
            parse_expect_failure(c)  # validate the whole file before spending any suite runs

    # The inventory is expensive (measured ~90s on a warm 82GB target dir) and
    # stable across commits, so allow a cached copy.
    loaded = _resolve_inventory(target, target_name, repo, tests_file, ground_truth)
    all_tests = list(loaded.tests)

    nextest_version = target.version(repo) if hasattr(target, "version") else None
    parser_qualified = (
        nextest.is_qualified_version(nextest_version) if target_name == "rust-nextest" else False
    )

    results: list[CaseResult] = []
    parent_outcome: nextest.RunOutcome | None = None
    run_status = "complete"
    abort_reason = ""
    n_requested = len(cases) if requested_cases is None else requested_cases
    if requested_cases is not None and requested_cases > len(cases):
        run_status = "limited"

    try:
        if ground_truth:
            require_clean(repo, "before the parent control")
            parent_outcome = target.run(repo, None, timeout, expected=all_tests)
            dirty = repo_status(repo)
            if dirty:
                raise RepositoryLeftModified(
                    "the parent control left the tree modified (e.g. a generated lockfile); commit or "
                    "ignore it and re-run: " + "; ".join(dirty[:10]), dirty,
                )
        if parent_outcome is not None and not _green(parent_outcome):
            why = "parent-not-green"
            for case in cases:
                cid = case.get("id") or case.get("file") or "case"
                results.append(CaseResult(
                    cid, len(all_tests), frozenset(), frozenset(), disposition="skipped",
                    note=f"{why}: oracle {parent_outcome.status} {'; '.join(parent_outcome.reasons)}"
                         f" failing={len(parent_outcome.failing)}",
                    oracle_status=parent_outcome.status, oracle_reasons=tuple(parent_outcome.reasons),
                    inventory=frozenset(all_tests), control_failure=why,
                ))
        else:
            for case in cases:
                results.append(run_case(repo, target, adapter, case, all_tests, ground_truth, timeout,
                                        repair_control))
    except _AbortWithResult as exc:
        results.append(exc.result)
        run_status, abort_reason = "aborted", str(exc.cause)
    except RepositoryLeftModified as exc:
        run_status, abort_reason = "aborted", str(exc)

    agg = aggregate(results, ground_truth=ground_truth, run_status=run_status, requested_cases=n_requested)
    return {
        "schemaVersion": SCHEMA_VERSION,
        "tool": adapter.name,
        "target": target.name,
        "repo": os.path.abspath(repo),
        "groundTruthMeasured": ground_truth,
        "totalTests": len(all_tests),
        "ignoredTests": len(loaded.ignored),
        "inventory": {"identity": loaded.identity, "nextest": loaded.nextest},
        "qualification": {
            "controlsRun": len(controls),
            "controlsPassed": controls_passed,
            "nextest": nextest_version,
            "parserQualified": parser_qualified,
            # Record the profile governing this suite, and whether a repo config (whose
            # `default-filter` narrows BOTH the inventory and the run) is present.
            **nextest.profile_info(repo),
        },
        "controls": {
            "parent": parent_outcome.as_dict() if parent_outcome else None,
            "repairControl": bool(repair_control and ground_truth),
        },
        "runStatus": run_status,
        "abortReason": abort_reason,
        "aggregate": agg.as_dict(),
        "cases": [case_report(r, ground_truth) for r in results],
    }
