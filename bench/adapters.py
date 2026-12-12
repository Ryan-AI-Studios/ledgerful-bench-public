"""Tool adapters: how the harness asks a test-selection tool what it would run.

Contract
--------
An adapter receives a *change context* (a repo directory whose working tree
already contains the change under evaluation, plus the baseline ref) and returns
a `Prediction`:

    disposition = "scoped"  -> narrowed the suite; `tests` is what it would run
    disposition = "full"    -> declined to narrow; `tests` is the whole suite
    disposition = "refused" -> declined to answer (the tool chose not to scope)
    disposition = "error"   -> could not answer (crash, timeout, unparseable)

Baselines are adapters too. That is deliberate: `RetestAll` is the recall=1.0 /
reduction=0 anchor, and `ChangedOnly` is the naive strategy that most
LLM-and-diff tools approximate. A tool that cannot beat `ChangedOnly` on
safety has no story.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Protocol, Sequence

from .execution import exec_argv
from .jsonio import loads_json
from .nextest import split_id

NEXTEST_FILTERSET = re.compile(r"-E\s+'([^']*)'|nextest\s+run[^|]*?-E\s+\"([^\"]*)\"")
TEST_PRED = re.compile(r"test\(([^)]*)\)")


@dataclass(frozen=True)
class Prediction:
    disposition: str
    tests: frozenset[str] = frozenset()
    order: Sequence[str] = field(default_factory=tuple)
    note: str = ""
    raw: dict | None = None
    # Label for `order` when it is a defined schedule ("inventory-order"); "" = none.
    schedule_kind: str = ""


class ToolAdapter(Protocol):
    name: str

    def predict(self, repo: str, all_tests: Sequence[str]) -> Prediction: ...


def _test_name(test_id: str) -> str:
    """The test-name part of a canonical id; a legacy bare name is its own name."""
    if " " in test_id:
        return split_id(test_id)[1]
    return test_id


def expand_nextest_stems(stems: Sequence[str], all_tests: Sequence[str]) -> frozenset[str]:
    """Expand nextest filterset stems into concrete test ids.

    nextest's `test(X)` matches any test whose NAME CONTAINS X (the binary id is
    not part of the name), so this mirrors that semantics exactly rather than
    guessing at a prefix rule. Matching the binary id too would select every
    test of a binary whose name merely contains the stem.
    """
    out: set[str] = set()
    for t in all_tests:
        name = _test_name(t)
        for s in stems:
            if s and s in name:
                out.add(t)
                break
    return frozenset(out)


class LedgerfulAdapter:
    """Drives `ledgerful verify --dry-run --json --scope fast`.

    The dry-run is the whole reason this benchmark is affordable: it returns the
    selection in seconds without executing the suite.

    Disposition mapping (source-verified against src/verify/plan/*.rs):
      scopeExecuted == "fast"  -> scoped
      scopeExecuted == "full"  -> full   (SharedInfra, or refusal + --allow-full-fallback)
      refused == true          -> refused (declined rather than surprise-running full)
      no nextest step          -> scoped with an EMPTY set (the docs-only /
                                  NonCodeCheap path runs fmt+clippy and zero tests)
    """

    name = "ledgerful"

    def __init__(self, binary: str = "ledgerful", extra_args: str = "") -> None:
        self.binary = binary
        self.extra_args = extra_args

    def predict(self, repo: str, all_tests: Sequence[str]) -> Prediction:
        argv = [self.binary, "verify", "--dry-run", "--json", "--scope", "fast", *self.extra_args.split()]
        r = exec_argv(argv, repo, 300)
        if r.timed_out:
            return Prediction("error", note="timeout")
        if r.error:
            return Prediction("error", note=f"could not start: {r.error}")
        out, err, rc = r.stdout, r.stderr, r.returncode

        # ledgerful logs warnings to stderr; stdout must be pure JSON.
        payload = None
        start = out.find("{")
        if start >= 0:
            try:
                payload = loads_json(out[start:])
            except ValueError:
                payload = None

        if not isinstance(payload, dict):
            return Prediction("error", note=f"unparseable stdout (rc={rc}): {err.strip()[:200]}")

        # A missing or unknown `scopeExecuted`, malformed `steps`, or non-zero exit
        # with parseable JSON is an error. Assuming `full` could report
        # `no-omissions-observed` for a selection that was never established.
        if payload.get("refused") is True:
            return Prediction("refused", note="refused (mapping could not scope)", raw=payload)
        if rc != 0:
            return Prediction("error", note=f"ledgerful exited {rc}: {(err.strip() or out.strip())[:200]}",
                              raw=payload)
        scope = payload.get("scopeExecuted")
        if scope == "full":
            reason = payload.get("fallbackReason")
            if reason is not None and not isinstance(reason, str):
                return Prediction("error", note="payload 'fallbackReason' is not a string", raw=payload)
            reason = reason or ""
            return Prediction("full", tests=frozenset(all_tests),
                              note=f"ran full: {reason[:120]}", raw=payload)
        if scope != "fast":
            return Prediction("error",
                              note=f"unrecognised scopeExecuted={scope!r}: no valid selection", raw=payload)
        steps = payload.get("steps")
        if not isinstance(steps, list):
            return Prediction("error", note="payload 'steps' is missing or not a list", raw=payload)

        # Scoped. Find the nextest step and recover its filterset predicates.
        stems: list[str] = []
        saw_nextest = False
        for step in steps:
            command = step.get("command") if isinstance(step, dict) else None
            if not isinstance(command, str):
                return Prediction("error", note="payload step has no string command", raw=payload)
            if "nextest" not in command:
                continue
            saw_nextest = True
            m = NEXTEST_FILTERSET.search(command)
            if m:
                expr = m.group(1) or m.group(2) or ""
                stems.extend(TEST_PRED.findall(expr))

        if not saw_nextest:
            # Docs/CHANGELOG-only path: fmt + clippy, zero nextest.
            return Prediction("scoped", tests=frozenset(),
                              note="no nextest step (docs-only / NonCodeCheap path runs zero tests)",
                              raw=payload)

        tests = expand_nextest_stems(stems, all_tests)
        return Prediction("scoped", tests=tests, order=sorted(tests),
                          note=f"{len(stems)} stem(s): {', '.join(stems[:5])}", raw=payload)


class RetestAllAdapter:
    """Baseline anchor: run everything. recall == 1.0 by construction, reduction == 0.

    Its order is the inventory order -- a defined schedule, but NOT a
    prioritisation claim, hence the explicit schedule label.
    """

    name = "retest-all"

    def predict(self, repo: str, all_tests: Sequence[str]) -> Prediction:
        return Prediction("full", tests=frozenset(all_tests), order=tuple(all_tests),
                          note="baseline", schedule_kind="inventory-order")


def parse_porcelain_z(raw: str) -> list[str]:
    """Paths from `git status --porcelain -z` (NUL-separated, never quoted).

    Entry format is ``XY <path>``; for a rename or copy the *destination* comes
    first and the source follows as its own NUL-terminated entry (which is also
    a changed path).
    """
    parts = raw.split("\0")
    changed: list[str] = []
    i = 0
    while i < len(parts):
        entry = parts[i]
        i += 1
        if len(entry) < 4:
            continue
        xy, path = entry[:2], entry[3:]
        changed.append(path)
        if ("R" in xy or "C" in xy) and i < len(parts) and parts[i]:
            changed.append(parts[i])
            i += 1
    return changed


class ChangedOnlyAdapter:
    """Baseline: select tests whose FILE the diff touched. The naive strategy.

    This is the honest straw man most diff-scoped tools approximate: if you only
    changed src/foo.rs, you run foo's own tests. It looks cheap and it silently
    misses every failure caused through a dependency edge.
    """

    name = "changed-files-only"

    def __init__(self, base_ref: str = "HEAD~1") -> None:
        self.base_ref = base_ref

    def predict(self, repo: str, all_tests: Sequence[str]) -> Prediction:
        # The change under evaluation lives in the WORKING TREE (a mutation or an
        # edit), not necessarily in the last commit -- so diff against HEAD and
        # include untracked paths. Using `HEAD~1` here measured the wrong change.
        r = exec_argv(["git", "-c", "core.quotePath=false", "status", "--porcelain", "-z"], repo, 300)
        if r.timed_out or r.error or r.returncode != 0:
            return Prediction("error", note="git status failed")
        changed = parse_porcelain_z(r.stdout)

        def stem(path: str) -> str:
            base = path.rsplit("/", 1)[-1]
            return base[:-3] if base.endswith(".rs") else base

        wanted = {stem(p) for p in changed}
        tests = frozenset(t for t in all_tests if any(w and w in _test_name(t) for w in wanted))
        return Prediction("scoped", tests=tests, order=sorted(tests),
                          note=f"{len(changed)} changed file(s)")


class PerfectAdapter:
    """Oracle: returns exactly the failing set. Used only to self-test the metric engine."""

    name = "perfect-oracle"

    def __init__(self, failing: Sequence[str]) -> None:
        self.failing = frozenset(failing)

    def predict(self, repo: str, all_tests: Sequence[str]) -> Prediction:
        return Prediction("scoped", tests=self.failing, order=tuple(sorted(self.failing)), note="oracle")


def get(name: str, **kw) -> ToolAdapter:
    registry = {
        "ledgerful": LedgerfulAdapter,
        "retest-all": RetestAllAdapter,
        "changed-files-only": ChangedOnlyAdapter,
    }
    if name not in registry:
        raise KeyError(f"unknown adapter {name!r}; have {sorted(registry)}")
    return registry[name](**kw)
