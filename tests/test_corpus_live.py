"""Live parent nextest of the committed rust-service corpus (marker: live).

Skipped only when cargo or cargo-nextest 0.9.140 is absent. A missing corpus
directory is a failure, not a skip.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import nextest as nx  # noqa: E402
from bench.execution import exec_argv  # noqa: E402
from bench.targets import RustTarget  # noqa: E402

pytestmark = pytest.mark.live


def _require_qualified_nextest() -> None:
    if shutil.which("cargo") is None:
        pytest.skip("cargo is not on PATH")
    r = exec_argv(nx.VERSION_ARGV, None, 120)
    if r.returncode != 0:
        pytest.skip("cargo-nextest is not installed")
    version = nx.parse_version(r.stdout + r.stderr)
    if not nx.is_qualified_version(version):
        pytest.skip(f"cargo-nextest {version} is not the qualified version {nx.QUALIFIED_NEXTEST}")


def test_reconstructed_corpus_parent_nextest_is_twelve_distinct_passes(tmp_path: Path) -> None:
    _require_qualified_nextest()
    corpus = ROOT / "corpus" / "rust-service"
    if not corpus.is_dir():
        pytest.fail("corpus/rust-service is not committed")
    dest = tmp_path / "work"
    shutil.copytree(
        corpus,
        dest,
        ignore=shutil.ignore_patterns("pin.json", "default-config.toml"),
    )
    target = RustTarget()
    inv = target.list_inventory(str(dest))
    tokens = [nx.split_id(test_id)[1] for test_id in inv.tests]
    assert len(tokens) == 12
    assert len(set(tokens)) == 12, tokens
    out = target.run(str(dest), None, timeout=600, expected=list(inv.tests))
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset()
    assert len(out.passed) == 12
