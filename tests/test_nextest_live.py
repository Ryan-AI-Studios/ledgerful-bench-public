"""Live cargo-nextest runs in temporary crates (marker: live).

Skipped with an explicit reason unless cargo and cargo-nextest 0.9.140 (the qualified
version) are on PATH. Each crate lives under pytest's tmp_path, has no dependencies and
builds offline. Run with:  python -m pytest tests -q -m live
"""

from __future__ import annotations

import shutil
import subprocess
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


def _crate(root: Path, lib_rs: str, nextest_toml: str | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text(
        '[package]\nname = "bench_live"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "lib.rs").write_text(lib_rs, encoding="utf-8")
    if nextest_toml is not None:
        (root / ".config").mkdir(exist_ok=True)
        (root / ".config" / "nextest.toml").write_text(nextest_toml, encoding="utf-8")
    return root


PASS_AND_FAIL = """
#[test]
fn ok_one() { assert_eq!(1 + 1, 2); }

#[test]
fn bad_one() { assert_eq!(1 + 1, 3); }
"""


def test_live_failure__inventory_and_run_agree_with_the_real_failing_set(tmp_path: Path) -> None:
    _require_qualified_nextest()
    repo = _crate(tmp_path / "crate", PASS_AND_FAIL)
    target = RustTarget()
    inv = target.list_inventory(str(repo))
    assert set(inv.tests) == {"bench_live ok_one", "bench_live bad_one"}
    out = target.run(str(repo), None, timeout=600, expected=list(inv.tests))
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset({"bench_live bad_one"})
    assert out.passed == frozenset({"bench_live ok_one"})


def test_live_build_failure__is_infra_not_zero_failures(tmp_path: Path) -> None:
    _require_qualified_nextest()
    repo = _crate(tmp_path / "crate", "#[test] fn broken() { this does not compile }\n")
    out = RustTarget().run(str(repo), None, timeout=600)
    assert out.status == "infra-error"
    assert out.failing == frozenset()


def test_live_nextest_timeout__is_a_failing_terminal_status(tmp_path: Path) -> None:
    """The repository's own profile terminates a slow test; that is a failure, not a pass."""
    _require_qualified_nextest()
    repo = _crate(
        tmp_path / "crate",
        "#[test] fn sleeps() { std::thread::sleep(std::time::Duration::from_secs(60)); }\n"
        "#[test] fn quick() { assert!(true); }\n",
        nextest_toml='[profile.default]\nslow-timeout = { period = "1s", terminate-after = 2 }\n',
    )
    out = RustTarget().run(str(repo), None, timeout=600)
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset({"bench_live sleeps"})
    assert out.summary["timed out"] == 1


def test_live_slow_but_passing_test__is_complete_not_malformed(tmp_path: Path) -> None:
    """A slow test that PASSED is a pass. 0.9.140 reprints it in the recap as
    `SLOW [ <elapsed>]` (no `>`) and the Summary says `(1 slow)`; reading that line as an
    unknown token made every run containing a slow test `malformed` (fixed 2026-10-20)."""
    _require_qualified_nextest()
    repo = _crate(
        tmp_path / "crate",
        "#[test] fn sleeps() { std::thread::sleep(std::time::Duration::from_millis(1200)); }\n"
        "#[test] fn quick() { assert!(true); }\n",
        nextest_toml='[profile.default]\nslow-timeout = { period = "500ms", terminate-after = 10 }\n',
    )
    out = RustTarget().run(str(repo), None, timeout=600)
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset()
    assert out.summary["(slow)"] == 1


def test_live_harness_timeout__grandchild_is_gone_afterwards(tmp_path: Path, monkeypatch) -> None:
    """The harness kills the nextest TREE on its own timeout; the test binary's grandchild
    (a python process the test spawned) must not outlive the harness."""
    _require_qualified_nextest()
    pidfile = tmp_path / "grandchild.pid"
    monkeypatch.setenv("BENCH_LIVE_PIDFILE", str(pidfile))
    monkeypatch.setenv("BENCH_LIVE_PY", sys.executable)
    repo = _crate(
        tmp_path / "crate",
        "#[test]\n"
        "fn grandchild() {\n"
        "    let py = std::env::var(\"BENCH_LIVE_PY\").unwrap();\n"
        "    let child = std::process::Command::new(py)\n"
        "        .args([\"-c\", \"import time; time.sleep(120)\"]).spawn().unwrap();\n"
        "    std::fs::write(std::env::var(\"BENCH_LIVE_PIDFILE\").unwrap(), child.id().to_string()).unwrap();\n"
        "    std::thread::sleep(std::time::Duration::from_secs(120));\n"
        "}\n",
    )
    out = RustTarget().run(str(repo), None, timeout=20)
    assert out.status == "timeout"
    assert pidfile.exists(), "the grandchild never started; the control proves nothing"
    pid = int(pidfile.read_text(encoding="utf-8"))
    alive = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True,
                           check=False).stdout if sys.platform == "win32" else ""
    if sys.platform == "win32":
        assert str(pid) not in alive, "the grandchild survived the harness timeout"
    else:  # pragma: no cover - POSIX path, covered by the argv/start_new_session unit test
        pytest.skip("POSIX tree-kill is verified at argv level only on this host")
