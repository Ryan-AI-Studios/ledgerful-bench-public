"""cargo-nextest: argv builders, inventory reader and run (oracle) reader.

Nextest reader contract:

    * Test identity is the canonical ``"<binary-id> <test>"`` -- the two tokens
      nextest prints and the list JSON keys. A bare name collapses the same test
      in two binaries into one.
    * The run reader parses the HUMAN status lines of stdout+stderr (nextest
      0.9.140 writes them to stderr; stdout is empty), because that is the
      stable shipped surface. libtest-json is experimental and "not
      full-fidelity"; JUnit needs a config edit in the repository under test.
    * Nothing is trusted: the final recap (after ``Summary``) is authoritative
      and must agree with the live stream, the Summary clauses, the exit code and
      the expected id set. Any disagreement is ``malformed`` -- never "zero
      failures".
    * Reporter levels are PINNED on the command line because profile/user
      configuration can lower them (a profile with ``status-level = "fail"``
      removes every PASS line).

Status tokens below were captured from REAL nextest 0.9.140 runs
(tests/fixtures/nextest/*). A token this host could not produce (EXECFAIL,
POSIX signal names, setup-script failure) is deliberately absent: seeing it
makes the run ``malformed`` so it is investigated, not guessed.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .jsonio import loads_json

QUALIFIED_NEXTEST = ("0.9.140",)

# Windows CreateProcessW limit is 32,767 characters for the whole command line.
MAX_FILTERSET_CHARS = 30_000

PINNED_RUN_FLAGS = (
    "--no-fail-fast",
    "--status-level", "all",
    "--final-status-level", "all",
    "--color", "never",
    "--show-progress", "none",
    "--user-config-file", "none",
    "--failure-output", "never",
    "--success-output", "never",
)

WORKSPACE_FLAGS = ("--workspace", "--all-features")


class InventoryError(RuntimeError):
    """The test inventory could not be established reliably."""


class SelectionTooLarge(RuntimeError):
    """A selection filterset would exceed the safe command-line length."""


# --------------------------------------------------------------------------- #
# Identity
# --------------------------------------------------------------------------- #


def canonical_id(binary_id: str, name: str) -> str:
    return f"{binary_id} {name}"


def split_id(cid: str) -> tuple[str, str]:
    binary, _, name = cid.partition(" ")
    return binary, name


def is_canonical(cid: str) -> bool:
    binary, name = split_id(cid)
    return bool(binary) and bool(name) and " " not in name


# --------------------------------------------------------------------------- #
# Version
# --------------------------------------------------------------------------- #

_VERSION_RES = (
    re.compile(r"cargo-nextest\s+(\d+\.\d+\.\d+)"),
    re.compile(r"^release:\s*(\d+\.\d+\.\d+)", re.M),
)


def parse_version(text: str) -> str | None:
    for rx in _VERSION_RES:
        m = rx.search(text or "")
        if m:
            return m.group(1)
    return None


def is_qualified_version(version: str | None) -> bool:
    return version in QUALIFIED_NEXTEST


# --------------------------------------------------------------------------- #
# Argv builders
# --------------------------------------------------------------------------- #


def _escape_matcher(value: str) -> str:
    """Escape a literal for a filterset ``=value`` matcher (``\\``, ``)`` and ``,``)."""
    return value.replace("\\", "\\\\").replace(")", "\\)").replace(",", "\\,")


def build_filterset(selection: Iterable[str]) -> str:
    """Exact filterset for canonical ids, factored by binary.

    ``binary_id(=B) & (test(=T1) | test(=T2))`` joined with `` | `` per binary.
    ``(=...)`` is required: the default matchers are glob/contains.
    """
    by_binary: dict[str, list[str]] = {}
    for cid in sorted(set(selection)):
        if not is_canonical(cid):
            raise ValueError(f"not a canonical test id (want '<binary-id> <test>'): {cid!r}")
        binary, name = split_id(cid)
        by_binary.setdefault(binary, []).append(name)
    parts = []
    for binary in sorted(by_binary):
        tests = " | ".join(f"test(={_escape_matcher(n)})" for n in by_binary[binary])
        parts.append(f"(binary_id(={_escape_matcher(binary)}) & ({tests}))")
    expr = " | ".join(parts)
    if len(expr) > MAX_FILTERSET_CHARS:
        raise SelectionTooLarge(
            f"selection filterset is {len(expr)} characters (limit {MAX_FILTERSET_CHARS}); "
            "refusing rather than risking a truncated or failed command line"
        )
    return expr


def run_argv(selection: Sequence[str] | None = None) -> list[str]:
    argv = ["cargo", "nextest", "run", *WORKSPACE_FLAGS, *PINNED_RUN_FLAGS]
    if selection is not None:
        argv += ["-E", build_filterset(selection)]
    return argv


def list_argv() -> list[str]:
    return ["cargo", "nextest", "list", *WORKSPACE_FLAGS, "--message-format", "json"]


VERSION_ARGV = ["cargo", "nextest", "--version"]


def profile_info(repo: str) -> dict:
    """The nextest profile that governs this repository's suite.

    nextest intersects every filterset -- and every ``list`` -- with the profile's
    ``default-filter``, and reads ``NEXTEST_PROFILE`` from the environment, so a
    repository config can silently redefine "the whole suite" (Ledgerful's own
    profile excludes ``__slow`` tests). The harness does not override that: the
    repository's profile is the honest target. It RECORDS what governed the run, so
    a report never implies a tier it did not execute.
    """
    name = os.environ.get("NEXTEST_PROFILE") or "default"
    cfg = Path(repo) / ".config" / "nextest.toml"
    present = cfg.is_file()
    default_filter = False
    if present:
        try:
            text = cfg.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        default_filter = any(ln.strip().startswith("default-filter") for ln in text.splitlines())
    return {"profile": name, "profileConfigPresent": present, "defaultFilterPresent": default_filter}


# --------------------------------------------------------------------------- #
# Inventory
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Inventory:
    """Runnable test ids (sorted, canonical) plus ignored ids and the nextest version."""

    tests: tuple[str, ...]
    ignored: tuple[str, ...] = ()
    nextest: str | None = None

    def as_dict(self) -> dict:
        return {
            "schemaVersion": 2,
            "nextest": self.nextest,
            "tests": list(self.tests),
            "ignoredIds": list(self.ignored),
        }


def parse_list_json(stdout: str, returncode: int | None, nextest: str | None = None) -> Inventory:
    """Strict ``cargo nextest list --message-format json`` reader.

    Inventory = ``kind == "test"`` and not ignored and
    ``filter-match.status == "matches"``. ``test-count`` is the UNFILTERED count
    and is never used as the inventory size.
    """
    if returncode != 0:
        raise InventoryError(f"nextest list exited {returncode!r}; refusing to infer an inventory")
    try:
        doc = loads_json(stdout)
    except ValueError as exc:
        raise InventoryError(f"invalid nextest list JSON: {exc}") from exc
    suites = doc.get("rust-suites") if isinstance(doc, dict) else None
    if not isinstance(suites, dict):
        raise InventoryError("nextest list JSON has no 'rust-suites' object")
    tests: list[str] = []
    ignored: list[str] = []
    for binary_id, suite in suites.items():
        if not isinstance(suite, dict):
            raise InventoryError(f"list JSON suite {binary_id!r} is not an object")
        cases = suite.get("testcases")
        if not isinstance(cases, dict):
            raise InventoryError(f"list JSON suite {binary_id!r} has no usable testcases object")
        for name, meta in cases.items():
            cid = canonical_id(binary_id, name)
            if not isinstance(meta, dict) or not isinstance(meta.get("kind"), str):
                raise InventoryError(f"list JSON testcase {cid!r} has no usable kind")
            if meta["kind"] != "test":
                continue
            is_ignored = meta.get("ignored", False)
            if not isinstance(is_ignored, bool):
                raise InventoryError(f"list JSON testcase {cid!r} has a non-boolean ignored flag")
            if is_ignored:
                ignored.append(cid)
                continue
            # Require an explicit filter-match status. Missing or unknown metadata is
            # refused rather than assumed runnable: guessing would admit (or silently drop)
            # tests the reader never established as part of the suite.
            match = meta.get("filter-match")
            status = match.get("status") if isinstance(match, dict) else None
            if status not in ("matches", "mismatch"):
                raise InventoryError(
                    f"list JSON testcase {cid!r} has no usable filter-match.status "
                    f"(got {status!r}); refusing to guess whether it is runnable"
                )
            if status != "matches":
                continue
            tests.append(cid)
    return make_inventory(tests, ignored, nextest)


def make_inventory(tests: Iterable[str], ignored: Iterable[str] = (), nextest: str | None = None) -> Inventory:
    tests = list(tests)
    dupes = sorted({t for t in tests if tests.count(t) > 1})
    if dupes:
        raise InventoryError(f"duplicate canonical test ids: {dupes[:5]}")
    if not tests:
        raise InventoryError("no tests discovered -- refusing to report over an empty suite")
    return Inventory(tuple(sorted(tests)), tuple(sorted(set(ignored))), nextest)


# --------------------------------------------------------------------------- #
# Run reader
# --------------------------------------------------------------------------- #

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# `[TRY k ]STATUS [ elapsed] [(n/N)|(---)] <binary-id> <test>`  (counter optional)
STATUS_RE = re.compile(
    r"^\s*(?:TRY (?P<try>\d+) )?(?P<status>[A-Z][A-Z-]*(?: \d+/\d+)?)\s+"
    r"\[(?P<elapsed>[^\]]*)\]\s+"
    r"(?:\(\s*\d+/\d+\)\s+|\(\S{1,5}\)\s+)?"
    r"(?P<binary>\S+)\s+(?P<test>\S+)\s*$"
)
SUMMARY_RE = re.compile(r"^\s*Summary\s+\[[^\]]*\]\s+(?P<n>\d+) tests? run:\s*(?P<rest>.*?)\s*$")
CLAUSE_RE = re.compile(r"^(?P<n>\d+) (?P<label>[a-z][a-z ]*?)(?: \((?P<paren>[^)]*)\))?$")
PAREN_RE = re.compile(r"^(?P<n>\d+)(?: due to being)? (?P<what>flaky|leaky|slow)$")

KNOWN_CLAUSES = ("passed", "failed", "timed out", "skipped")

# Terminal classes by status token (captured from real runs).
# `SLOW` appears twice in a transcript: `SLOW [> x]` while the test is still running
# (in-progress, skipped by the elapsed rule) and `SLOW [ x]` in the final recap of a
# test that PASSED slowly. Both the live `PASS` and the recap `SLOW` are a pass; the
# recap is cross-checked against the Summary's `(N slow)` clause.
_PASS_TOKENS = {"PASS": "pass", "LEAK": "leaky", "SLOW": "pass"}

_FAIL_TOKENS = {"FAIL": "fail", "LEAK-FAIL": "leakfail", "ABORT": "fail", "TIMEOUT": "timeout", "TMT": "timeout"}

FAILING_CLASSES = ("fail", "leakfail", "timeout")


@dataclass(frozen=True)
class RunOutcome:
    """The oracle's verdict about one nextest execution.

    ``status`` is one of complete | incomplete | timeout | infra-error |
    malformed | unqualified. ``failing`` is only trustworthy when complete.
    """

    status: str
    exit_code: int | None
    failing: frozenset[str] = frozenset()
    passed: frozenset[str] = frozenset()
    flaky: frozenset[str] = frozenset()
    leaky: frozenset[str] = frozenset()
    skipped: frozenset[str] = frozenset()
    reasons: tuple[str, ...] = ()
    summary: dict = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        return self.status == "complete"

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "exitCode": self.exit_code,
            "failing": sorted(self.failing),
            "flaky": sorted(self.flaky),
            "leaky": sorted(self.leaky),
            "skippedCount": len(self.skipped),
            "reasons": sorted(self.reasons),
            "summary": dict(sorted(self.summary.items())),
        }


def _outcome(status: str, code: int | None, reasons: Iterable[str], **kw) -> RunOutcome:
    return RunOutcome(status, code, reasons=tuple(sorted(set(reasons))), **kw)


def _class_of(status: str, try_n: str | None) -> str | None:
    """Terminal class of a status token, or None when the token is not recognised."""
    if status in _PASS_TOKENS:
        base = _PASS_TOKENS[status]
        # `TRY k PASS` (k>1) is the live-stream form of a flaky pass. `SLOW`/`LEAK`
        # keep their own class regardless of the attempt number.
        return "flaky" if (status == "PASS" and try_n and int(try_n) > 1) else base
    if status in _FAIL_TOKENS:
        return _FAIL_TOKENS[status]
    if status.startswith("FLAKY "):
        return "flaky"
    return None


def _parse_summary_clauses(rest: str) -> tuple[dict, list[str]]:
    clauses: dict[str, int] = {}
    problems: list[str] = []
    parens = {"flaky": 0, "leaky": 0, "leaky_fail": 0, "slow": 0}
    for raw in [c.strip() for c in rest.split(",") if c.strip()]:
        m = CLAUSE_RE.match(raw)
        if not m or m["label"] not in KNOWN_CLAUSES:
            problems.append(f"unknown-summary-clause:{raw}")
            continue
        clauses[m["label"]] = int(m["n"])
        if m["paren"]:
            pm = PAREN_RE.match(m["paren"])
            if not pm:
                problems.append(f"unknown-summary-clause:{raw}")
            else:
                key = pm["what"]
                if "due to being" in m["paren"]:
                    key = "leaky_fail"
                parens[key] += int(pm["n"])
    clauses.update({f"({k})": v for k, v in parens.items() if v})
    return clauses, problems


def parse_run(
    stdout: str,
    stderr: str,
    exit_code: int | None,
    timed_out: bool = False,
    expected: Iterable[str] | None = None,
    qualified: bool = True,
) -> RunOutcome:
    """Classify one nextest run. See module docstring for the contract."""
    if timed_out:
        return _outcome("timeout", exit_code, ["harness-timeout"])
    if exit_code is None:
        return _outcome("infra-error", None, ["no-exit-code"])
    if not qualified:
        return _outcome("unqualified", exit_code, ["nextest-version-unqualified"])
    if exit_code not in (0, 100):
        names = {4: "no-tests-to-run", 95: "config-or-usage-error", 101: "build-failed", 102: "setup-failed"}
        return _outcome("infra-error", exit_code, [names.get(exit_code, f"exit-{exit_code}")])

    text = ANSI_RE.sub("", (stdout or "") + "\n" + (stderr or ""))
    lines = text.splitlines()
    summary_idx = next((i for i, ln in enumerate(lines) if SUMMARY_RE.match(ln)), None)
    if summary_idx is None:
        return _outcome("incomplete", exit_code, ["no-summary-line"])

    problems: list[str] = []
    live_last: dict[str, tuple[str, str]] = {}  # id -> (class, raw status)
    live_skips: set[str] = set()
    recap_class: dict[str, str] = {}
    recap_skips: set[str] = set()
    slow_ids: set[str] = set()  # terminal `SLOW [ x]` lines (a PASS that ran slowly)

    def read(segment: Sequence[str], live: bool) -> None:
        for ln in segment:
            m = STATUS_RE.match(ln)
            if not m:
                continue
            status, elapsed = m["status"], m["elapsed"].strip()
            cid = canonical_id(m["binary"], m["test"])
            if elapsed.startswith(">"):
                continue  # in-progress (SLOW, TERMINATING, TRMNTG, ...)
            if status == "SKIP":
                (live_skips if live else recap_skips).add(cid)
                continue
            if status == "SLOW":
                slow_ids.add(cid)
            cls = _class_of(status, m["try"])
            if cls is None:
                problems.append(f"unrecognized-status:{status}")
                continue
            if live:
                live_last[cid] = (cls, status)
            else:
                # Recap form of retried failures is `TRY k FAIL`; class ignores the prefix.
                recap_class[cid] = cls

    read(lines[:summary_idx], live=True)
    read(lines[summary_idx + 1:], live=False)

    # Live stream and recap must name the same terminal ids with the same class.
    if set(live_last) != set(recap_class):
        problems.append("live-recap-id-mismatch")
    for cid, cls in recap_class.items():
        live = live_last.get(cid)
        if live and live[0] != cls:
            # `LEAK`/`FLAKY` etc. are compared by class, never by raw token.
            problems.append("live-recap-class-mismatch")
            break
    # ...and the same SKIPPED ids (a skip excuses an id from the expected set, so a
    # recap-only skip must not be able to hide a test the live stream never reported).
    if live_skips != recap_skips:
        problems.append(
            f"live-recap-skip-mismatch(live={len(live_skips)},recap={len(recap_skips)})"
        )

    m = SUMMARY_RE.match(lines[summary_idx])
    n_run = int(m["n"])
    clauses, clause_problems = _parse_summary_clauses(m["rest"])
    problems.extend(clause_problems)

    ids = set(recap_class)
    failing = {c for c, k in recap_class.items() if k in FAILING_CLASSES}
    flaky = {c for c, k in recap_class.items() if k == "flaky"}
    leaky = {c for c, k in recap_class.items() if k == "leaky"}
    leakfail = {c for c, k in recap_class.items() if k == "leakfail"}
    timeouts = {c for c, k in recap_class.items() if k == "timeout"}
    passed = ids - failing

    if not clause_problems:
        if n_run != len(ids):
            problems.append(f"summary-count-mismatch(run={n_run},ids={len(ids)})")
        got = (clauses.get("passed", 0), clauses.get("failed", 0), clauses.get("timed out", 0))
        want = (len(passed), len(failing) - len(timeouts), len(timeouts))
        if got != want:
            problems.append(f"summary-clause-mismatch(summary={got},ids={want})")
        if clauses.get("(flaky)", 0) != len(flaky):
            problems.append("summary-flaky-mismatch")
        if clauses.get("(leaky)", 0) != len(leaky):
            problems.append("summary-leaky-mismatch")
        if clauses.get("(leaky_fail)", 0) != len(leakfail):
            problems.append("summary-leakfail-mismatch")
        if clauses.get("(slow)", 0) != len(slow_ids):
            problems.append(f"summary-slow-mismatch(summary={clauses.get('(slow)', 0)},ids={len(slow_ids)})")
        if clauses.get("skipped", 0) != len(recap_skips | live_skips):
            problems.append(f"summary-skipped-mismatch(summary={clauses.get('skipped', 0)},ids={len(recap_skips | live_skips)})")

    if exit_code == 0 and failing:
        problems.append("exit-0-with-failing-ids")
    if exit_code == 100 and not failing:
        problems.append("exit-100-without-failing-ids")

    incomplete: list[str] = []
    if expected is not None:
        # Terminal IDs must equal the expected inventory/selection MINUS skippedIds
        # (a skipped test executed no assertions, so it cannot be "missing").
        exp = set(expected)
        missing, extra = (exp - ids) - recap_skips, ids - exp
        if missing:
            incomplete.append(f"missing-ids({len(missing)})")
        if extra:
            problems.append(f"unexpected-ids({len(extra)})")

    summary = dict(clauses)
    summary["testsRun"] = n_run
    base = dict(
        passed=frozenset(passed), flaky=frozenset(flaky), leaky=frozenset(leaky),
        skipped=frozenset(recap_skips | live_skips), summary=summary,
    )
    if problems:
        return _outcome("malformed", exit_code, problems + incomplete, **base)
    if incomplete:
        return _outcome("incomplete", exit_code, incomplete, **base)
    return RunOutcome("complete", exit_code, failing=frozenset(failing), reasons=(), **base)
