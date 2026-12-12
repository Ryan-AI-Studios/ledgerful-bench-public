"""Process execution safety, porcelain parsing and stem matching."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import adapters  # noqa: E402
from bench.execution import exec_argv, popen_kwargs, windows_kill_argv  # noqa: E402


def _pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True,
                             text=True, check=False).stdout
        return str(pid) in out
    try:
        import os

        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_timeout_is_a_result_not_an_exception__and_the_grandchild_dies(tmp_path: Path) -> None:
    """subprocess.run(timeout=) kills only the direct child; nextest's test binaries are
    grandchildren. The live root tree-kill must take the grandchild down too."""
    pidfile = tmp_path / "grandchild.pid"
    script = tmp_path / "root.py"
    script.write_text(textwrap.dedent(f"""
        import subprocess, sys, time, pathlib
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        pathlib.Path({str(pidfile)!r}).write_text(str(child.pid), encoding="utf-8")
        time.sleep(120)
    """), encoding="utf-8")

    result = exec_argv([sys.executable, str(script)], cwd=tmp_path, timeout=5)

    assert result.timed_out is True
    assert result.returncode is None
    assert pidfile.exists(), "the grandchild must have started before the timeout"
    grandchild = int(pidfile.read_text(encoding="utf-8"))
    assert not _pid_alive(grandchild), "the grandchild survived the harness timeout"


def test_no_shell_is_ever_used__argv_list_and_shell_false(monkeypatch, tmp_path: Path) -> None:
    seen = []
    real = subprocess.Popen

    def spy(*args, **kwargs):
        seen.append((args, kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", spy)
    result = exec_argv([sys.executable, "-c", "print('ok')"], cwd=tmp_path, timeout=60)
    assert result.returncode == 0 and result.stdout.strip() == "ok"
    (args, kwargs), = seen
    assert isinstance(args[0], list)
    assert kwargs.get("shell", False) is False
    assert kwargs["encoding"] == "utf-8" and kwargs["errors"] == "replace"


def test_no_module_in_the_harness_passes_shell_true() -> None:
    offenders = []
    for path in sorted((ROOT / "bench").glob("*.py")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "shell=True" in line.replace(" ", ""):
                offenders.append(f"{path.name}:{lineno}")
    assert offenders == []


def test_process_group_isolation_is_posix_only_and_windows_uses_taskkill_tree() -> None:
    assert popen_kwargs("nt") == {}
    assert popen_kwargs("posix") == {"start_new_session": True}
    assert windows_kill_argv(4242) == ["taskkill", "/T", "/F", "/PID", "4242"]


def test_a_program_that_cannot_start__is_an_error_result_not_an_exception(tmp_path: Path) -> None:
    result = exec_argv(["definitely-not-a-real-bench-test-program"], cwd=tmp_path, timeout=10)
    assert result.returncode is None and result.error and result.timed_out is False


def test_porcelain_z__quoted_and_non_ascii_paths_are_taken_verbatim() -> None:
    raw = '?? "weird name.rs"\0 M src/café.rs\0'
    assert adapters.parse_porcelain_z(raw) == ['"weird name.rs"', "src/café.rs"]


def test_porcelain_z__rename_yields_destination_and_source() -> None:
    raw = "R  new/place.rs\0old/place.rs\0 M other.rs\0"
    assert adapters.parse_porcelain_z(raw) == ["new/place.rs", "old/place.rs", "other.rs"]


def test_stem_matching__only_the_test_name_part_of_a_canonical_id_is_matched() -> None:
    # "alpha" is in the BINARY id of the first test only; nextest's test(...) would not match it.
    tests = ["binalpha t::beta", "pr t::alpha_one", "pr::it t::gamma"]
    assert adapters.expand_nextest_stems(["alpha"], tests) == frozenset({"pr t::alpha_one"})


def test_stem_matching__bare_legacy_names_still_match() -> None:
    assert adapters.expand_nextest_stems(["zero"], ["alpha_zero", "beta"]) == frozenset({"alpha_zero"})


def test_recorded_fixtures_are_lf_only() -> None:
    """Recorded transcripts and argv files are repo text: `git diff --check` must stay
    clean, so no fixture may carry CR characters (the capture script writes LF)."""
    offenders = [
        str(p.relative_to(ROOT))
        for p in (ROOT / "tests" / "fixtures").rglob("*")
        if p.is_file() and b"\r" in p.read_bytes()
    ]
    assert offenders == []
