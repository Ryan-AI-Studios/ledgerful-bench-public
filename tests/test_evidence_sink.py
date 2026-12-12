"""Evidence transcripts stay off unless a sink is installed."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench.evidence import EVIDENCE, EvidenceSink, prefix_list, sanitize  # noqa: E402
from bench.execution import exec_argv  # noqa: E402


def _sink(root: Path) -> EvidenceSink:
    work = root / "work"
    work.mkdir(parents=True)
    return EvidenceSink(
        root=root,
        work_root=work,
        prefixes=prefix_list(work, {"<USERPROFILE>": r"C:\Users\Example"}),
        binary=None,
        sensitive=(),
    )


def test_sink_writes_the_four_command_files(tmp_path: Path) -> None:
    sink = _sink(tmp_path / "bundle")
    token = EVIDENCE.set(sink)
    try:
        result = exec_argv([sys.executable, "-c", "print('hi')"], sink.work_root, 30, label="python-hi")
    finally:
        EVIDENCE.reset(token)
    assert result.returncode == 0
    command = sink.root / "commands" / "0001-python-hi"
    assert (command / "stdout").read_text(encoding="utf-8") == "hi\n"
    assert (command / "stderr").read_text(encoding="utf-8") == ""
    assert (command / "exit").read_text(encoding="utf-8") == "0\n"
    payload = json.loads((command / "argv.json").read_text(encoding="utf-8"))
    assert payload["timed_out"] is False
    assert payload["returncode"] == 0
    assert payload["cwd"] == "."


def test_timeout_still_writes_the_four_files(tmp_path: Path) -> None:
    sink = _sink(tmp_path / "bundle")
    token = EVIDENCE.set(sink)
    try:
        result = exec_argv(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            sink.work_root,
            1,
            label="python-sleep",
        )
    finally:
        EVIDENCE.reset(token)
    assert result.timed_out is True
    command = sink.root / "commands" / "0001-python-sleep"
    payload = json.loads((command / "argv.json").read_text(encoding="utf-8"))
    assert payload["timed_out"] is True
    assert (command / "exit").read_text(encoding="utf-8") == "timeout\n"
    assert (command / "stdout").is_file()
    assert (command / "stderr").is_file()


def test_sanitize_replaces_profile_and_rustup_prefixes() -> None:
    text = r"C:\Users\Example\.rustup\toolchains\1.95.0 and C:\dev\work\src"
    prefixes = [
        (r"C:\dev\work", "<WORK>"),
        (r"C:\Users\Example", "<USERPROFILE>"),
    ]
    out = sanitize(text, prefixes, ())
    assert "Users" not in out
    assert ".rustup" in out
    assert out.startswith("<USERPROFILE>")
    assert "<WORK>" in out


def test_prefix_replacement_does_not_erase_a_sensitive_value() -> None:
    secret = r"C:\Users\Example\.cargo\secret-token"
    text = secret + r" and C:\Users\Example\.rustup"
    prefixes = [(r"C:\Users\Example", "<USERPROFILE>")]
    out = sanitize(text, prefixes, (secret,))
    assert secret in out
    assert r"<USERPROFILE>\.rustup" in out or "<USERPROFILE>" in out
