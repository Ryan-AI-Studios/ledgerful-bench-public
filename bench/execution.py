"""The one place the harness starts subprocesses.

Process execution rules:

    * argv list only, ``shell=False`` -- no quoting, no ``cmd.exe`` surprises,
      nothing a selection or a path can inject into.
    * ``Popen`` rather than ``run``: ``subprocess.run`` kills only the direct
      child on timeout, so nextest's grandchildren (the test binaries) outlive
      it. On timeout the live ROOT is tree-killed first, then reaped.
    * output decoded as UTF-8 with replacement, never the locale code page.
    * a timeout is a RESULT (``timed_out=True``), not an exception: one slow case
      must not discard every earlier case.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass
from typing import Mapping, Sequence

from .evidence import EVIDENCE, ENV_OVERLAY, EvidenceTimeout, record_exec

# Generous bound for reaping after the kill; orphans holding pipes must not hang us.
_REAP_SECS = 30


@dataclass(frozen=True)
class ExecResult:
    argv: tuple[str, ...]
    returncode: int | None  # None = never produced one (timeout / failed to start)
    stdout: str
    stderr: str
    timed_out: bool = False
    seconds: float = 0.0
    error: str | None = None  # e.g. "FileNotFoundError: ..." when the process could not start


def popen_kwargs(os_name: str | None = None) -> dict:
    """Process-group isolation so a tree kill can never signal the harness itself."""
    name = os_name or os.name
    if name == "nt":
        return {}
    return {"start_new_session": True}


def windows_kill_argv(pid: int) -> list[str]:
    return ["taskkill", "/T", "/F", "/PID", str(pid)]


def kill_tree(proc: subprocess.Popen, os_name: str | None = None) -> None:
    """Kill ``proc`` and every descendant. Call while the root is still alive."""
    name = os_name or os.name
    try:
        if name == "nt":
            subprocess.run(
                windows_kill_argv(proc.pid), capture_output=True, shell=False, check=False,
                timeout=_REAP_SECS,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)  # pragma: no cover - POSIX only
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def exec_argv(
    argv: Sequence[str],
    cwd: str | os.PathLike | None,
    timeout: float,
    env: Mapping[str, str] | None = None,
    label: str | None = None,
) -> ExecResult:
    argv = tuple(str(a) for a in argv)
    sink = EVIDENCE.get()
    if sink is not None and sink.deadline is not None and time.monotonic() >= sink.deadline:
        raise EvidenceTimeout(sink.last_label or label or "start")
    overlay = ENV_OVERLAY.get()
    if env is not None:
        child_env: dict[str, str] | None = dict(env)
    elif overlay is not None:
        child_env = dict(overlay)
    else:
        child_env = None
    wall_limited = False
    if sink is not None and sink.deadline is not None:
        remaining = sink.deadline - time.monotonic()
        if remaining <= 0:
            raise EvidenceTimeout(sink.last_label or label or "start")
        if timeout > remaining:
            timeout = remaining
            wall_limited = True

    def _finish(result: ExecResult) -> ExecResult:
        if sink is None:
            return result
        record_exec(sink, result, cwd, label)
        if wall_limited and result.timed_out:
            raise EvidenceTimeout(sink.last_label)
        return result

    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            **popen_kwargs(),
        )
    except OSError as exc:
        return _finish(ExecResult(argv, None, "", "", False, time.monotonic() - t0,
                                   f"{type(exc).__name__}: {exc}"))
    try:
        out, err = proc.communicate(timeout=timeout)
        return _finish(ExecResult(argv, proc.returncode, out, err, False, time.monotonic() - t0))
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=_REAP_SECS)
        except subprocess.TimeoutExpired:  # an orphan still holds the pipes
            out, err = "", ""
        return _finish(ExecResult(argv, None, out or "", err or "", True, time.monotonic() - t0))
