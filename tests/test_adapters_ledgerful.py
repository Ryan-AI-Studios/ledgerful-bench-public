"""Adapter contract: only an explicit, well-formed ledgerful payload becomes a measurement.

Treating an empty payload, unknown ``scopeExecuted`` value, or non-zero exit as
a full run can yield ``no-omissions-observed`` for a selection that was never
established. Only explicit, successful results establish a selection.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import adapters  # noqa: E402
from bench.execution import ExecResult  # noqa: E402

ALL = ["pr t::alpha_one", "pr::it t::beta"]


def _predict(monkeypatch, payload, rc: int = 0, stderr: str = "") -> adapters.Prediction:
    stdout = json.dumps(payload) if not isinstance(payload, str) else payload
    result = ExecResult(("ledgerful", "verify"), rc, stdout, stderr)
    monkeypatch.setattr(adapters, "exec_argv", lambda *a, **k: result)
    return adapters.LedgerfulAdapter().predict(".", ALL)


@pytest.mark.parametrize(
    "payload",
    [
        {},                                          # no scopeExecuted at all
        {"scopeExecuted": "weird"},                  # unknown value
        {"scopeExecuted": None},
        {"scopeExecuted": "fast", "steps": "nope"},  # malformed steps
        {"scopeExecuted": "fast"},                   # steps absent
    ],
)
def test_an_unrecognised_payload_is_an_error_never_a_full_run(monkeypatch, payload) -> None:
    got = _predict(monkeypatch, payload)
    assert got.disposition == "error", (payload, got)
    assert got.tests == frozenset(), "an error must not carry a selection"


def test_nonzero_exit_with_parseable_json_is_an_error(monkeypatch) -> None:
    got = _predict(monkeypatch, {"scopeExecuted": "fast", "steps": []}, rc=1, stderr="boom")
    assert got.disposition == "error"
    assert "exited 1" in got.note


def test_an_explicit_full_scope_is_a_full_run(monkeypatch) -> None:
    got = _predict(monkeypatch, {"scopeExecuted": "full", "fallbackReason": "SharedInfra", "steps": []})
    assert got.disposition == "full"
    assert got.tests == frozenset(ALL)


def test_refused_true_is_a_refusal_not_an_error(monkeypatch) -> None:
    got = _predict(monkeypatch, {"refused": True, "scopeExecuted": "fast", "steps": []}, rc=2)
    assert got.disposition == "refused"


def test_fast_scope_expands_the_filterset_stems(monkeypatch) -> None:
    # The live ledgerful dry-run emits `test(<name>)` (substring match), e.g.
    # "cargo nextest run --workspace --all-features -E 'test(alpha_adds_one) + test(alpha_zero)'".
    command = "cargo nextest run --workspace --all-features -E 'test(alpha_one) + test(beta)'"
    got = _predict(monkeypatch, {"scopeExecuted": "fast", "steps": [{"command": command}]})
    assert got.disposition == "scoped"
    assert got.tests == frozenset(ALL)


def test_fast_scope_with_no_nextest_step_is_the_docs_only_path(monkeypatch) -> None:
    got = _predict(monkeypatch, {"scopeExecuted": "fast", "steps": [{"command": "cargo fmt --check"}]})
    assert got.disposition == "scoped"
    assert got.tests == frozenset()
    assert "no nextest step" in got.note
