"""Targets: the repo's own test suite, for both inventory and ground truth.

A target knows two things:
  * list_tests()            -> the full test-id set T
  * run(selection)          -> a RunOutcome: which test ids FAILED (ground truth F),
                               or WHY that cannot be said (timeout, malformed, ...)

Ground truth has exactly one source: executing tests and observing failures.
Failure is unambiguous, so no approximation enters the safety metric -- but only
when the execution is known to have completed. Every target therefore returns an
outcome status, never a bare set.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Protocol, Sequence

from . import nextest
from .execution import exec_argv
from .jsonio import read_json
from .nextest import (  # re-exported for callers and tests
    Inventory,
    InventoryError,
    RunOutcome,
    SelectionTooLarge,
)

__all__ = ["Target", "RustTarget", "PythonTarget", "get", "Inventory", "InventoryError",
           "RunOutcome", "SelectionTooLarge"]


class Target(Protocol):
    name: str

    def list_tests(self, repo: str) -> list[str]: ...
    def run(self, repo: str, selection: Sequence[str] | None, timeout: int,
            expected: Sequence[str] | None = None) -> RunOutcome: ...


@dataclass
class RustTarget:
    """cargo nextest. Test ids are canonical ``"<binary-id> <test>"``."""

    name = "rust-nextest"
    allow_unqualified: bool = False
    _versions: dict = field(default_factory=dict, repr=False)

    def version(self, repo: str) -> str | None:
        if repo not in self._versions:
            r = exec_argv(nextest.VERSION_ARGV, repo, 120)
            ok = r.returncode == 0 and not r.timed_out
            self._versions[repo] = nextest.parse_version(r.stdout + r.stderr) if ok else None
        return self._versions[repo]

    def available(self, repo: str) -> bool:
        return self.version(repo) is not None

    def parser_qualified(self, repo: str) -> bool:
        return nextest.is_qualified_version(self.version(repo)) or self.allow_unqualified

    def list_inventory(self, repo: str) -> Inventory:
        """Strict inventory. Raises InventoryError; never returns a partial list."""
        r = exec_argv(nextest.list_argv(), repo, 1800)
        if r.timed_out or r.error or r.returncode is None:
            raise InventoryError(f"nextest list did not complete ({'timeout' if r.timed_out else r.error})")
        return nextest.parse_list_json(r.stdout, r.returncode, self.version(repo))

    def list_tests(self, repo: str) -> list[str]:
        return list(self.list_inventory(repo).tests)

    def run(self, repo: str, selection: Sequence[str] | None, timeout: int = 3600,
            expected: Sequence[str] | None = None) -> RunOutcome:
        try:
            argv = nextest.run_argv(selection)
        except SelectionTooLarge:
            return RunOutcome("infra-error", None, reasons=("selection-too-large",))
        if selection is not None and expected is None:
            expected = selection
        r = exec_argv(argv, repo, timeout)
        if r.error:
            return RunOutcome("infra-error", None, reasons=(f"could-not-start:{r.error}",))
        return nextest.parse_run(
            r.stdout, r.stderr, r.returncode, timed_out=r.timed_out, expected=expected,
            qualified=self.parser_qualified(repo),
        )


@dataclass
class PythonTarget:
    """pytest. Inventory only: ground truth is NOT qualified.

    The pytest reader has the same defects the nextest one had (stdout-only
    regex, ignored exit code, shell quoting) so it refuses
    to produce a failing set instead of producing an unqualified one.

    The interpreter is not hardcoded to ``python3``: on Windows that name is
    usually the Microsoft Store alias stub, which exits 9009 and made inventory
    (the one thing this target still claims to do) fail on the primary host.
    """

    name = "python-pytest"
    extra: str = ""
    python: str = ""

    def interpreter(self) -> str:
        if self.python:
            return self.python
        return "python3" if os.name != "nt" else sys.executable

    def available(self, repo: str) -> bool:
        r = exec_argv([self.interpreter(), "-m", "pytest", "--version"], repo, 120)
        return r.returncode == 0

    def list_tests(self, repo: str) -> list[str]:
        argv = [self.interpreter(), "-m", "pytest", "--collect-only", "-q", *self.extra.split()]
        r = exec_argv(argv, repo, 900)
        if r.timed_out or r.returncode not in (0, 5):
            raise InventoryError(f"pytest collection failed (exit {r.returncode!r})")
        ids = sorted({ln.strip() for ln in r.stdout.splitlines() if "::" in ln and not ln.startswith("<")})
        if not ids:
            raise InventoryError("no tests discovered -- refusing to report over an empty suite")
        return ids

    def run(self, repo: str, selection: Sequence[str] | None, timeout: int = 3600,
            expected: Sequence[str] | None = None) -> RunOutcome:
        return RunOutcome("unqualified", None, reasons=("python-target-ground-truth-not-qualified",))


@dataclass(frozen=True)
class LoadedInventory:
    tests: tuple[str, ...]
    ignored: tuple[str, ...]
    nextest: str | None
    identity: str  # "canonical" (v2 file or live nextest) | "legacy-bare" | "pytest-nodeid"


def load_inventory_file(path) -> LoadedInventory:
    """Read a cached inventory: v2 object, or a legacy bare list (predict-only)."""
    from pathlib import Path

    try:
        doc = read_json(Path(path))
    except (OSError, ValueError) as exc:
        raise InventoryError(f"cannot read inventory file {path}: {exc}") from exc
    if isinstance(doc, list):
        if not doc or not all(isinstance(x, str) for x in doc):
            raise InventoryError("legacy inventory file must be a non-empty list of strings")
        if len(set(doc)) != len(doc):
            raise InventoryError("legacy inventory file contains duplicate names")
        return LoadedInventory(tuple(sorted(doc)), (), None, "legacy-bare")
    schema_version = doc.get("schemaVersion") if isinstance(doc, dict) else None
    if type(schema_version) is int and schema_version == 2:
        tests = doc.get("tests")
        ignored = doc.get("ignoredIds")
        if ignored is None:
            ignored = []
        version = doc.get("nextest")
        for field, ids in (("tests", tests), ("ignoredIds", ignored)):
            if not isinstance(ids, list) or not all(isinstance(x, str) for x in ids):
                raise InventoryError(f"v2 inventory {field} must be a list of strings")
        if version is not None and not isinstance(version, str):
            raise InventoryError("v2 inventory nextest must be a string or null")
        inv = nextest.make_inventory(tests, ignored, version)
        bad = [t for t in inv.tests if not nextest.is_canonical(t)]
        if bad:
            raise InventoryError(f"v2 inventory has non-canonical ids, e.g. {bad[:3]}")
        return LoadedInventory(inv.tests, inv.ignored, inv.nextest, "canonical")
    raise InventoryError("unrecognised inventory file (want a v2 object or a legacy list)")


def write_inventory_file(path, inv: Inventory) -> None:
    import json
    from pathlib import Path

    Path(path).write_text(
        json.dumps(inv.as_dict(), indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",  # same bytes on every host: no CRLF from Windows text mode
    )


def get(name: str, **kw) -> Target:
    registry = {"rust-nextest": RustTarget, "python-pytest": PythonTarget}
    if name not in registry:
        raise KeyError(f"unknown target {name!r}; have {sorted(registry)}")
    return registry[name](**kw)
