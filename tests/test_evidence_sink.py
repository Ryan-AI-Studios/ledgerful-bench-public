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


def test_bundle_and_build_paths_are_redacted_in_argv_and_nested_report(tmp_path: Path) -> None:
    from bench.reproduce import _store_report
    from types import SimpleNamespace
    from bench.evidence import record_exec

    bundle = tmp_path / "outside-home" / "bundle"
    work = bundle / "work"
    build = tmp_path / "outside-home" / "build"
    sink = EvidenceSink(
        root=bundle,
        work_root=work,
        prefixes=prefix_list(work, {"<BUNDLE>": str(bundle), "<BUILD>": str(build)}),
        binary=None,
        sensitive=(),
    )
    copy = bundle / "copy-document"
    result = SimpleNamespace(argv=("git", "clone", str(copy), str(build)), stdout="", stderr="",
                             returncode=0, seconds=0.1, timed_out=False)
    record_exec(sink, result, copy, "clone")
    payload = json.loads((bundle / "commands/0001-clone/argv.json").read_text())
    assert payload["argv"][2:] == ["<BUNDLE>/copy-document", "<BUILD>"] or payload["argv"][2:] == [r"<BUNDLE>\copy-document", "<BUILD>"]
    report = {"tool": "ledgerful", "target": "rust-nextest", "cases": [{"notes": [str(copy), str(build)]}]}
    stored = _store_report(bundle, report, sink)
    assert str(bundle) not in json.dumps(stored)
    assert str(build) not in json.dumps(stored)
    assert "<BUNDLE>" in stored["cases"][0]["notes"][0]
    assert stored["cases"][0]["notes"][1] == "<BUILD>"
    assert report["cases"][0]["notes"][0] == str(copy)


def test_windows_bundle_prefix_variants_and_sensitive_values() -> None:
    prefixes = prefix_list(Path(r"D:\outside\bundle\work"), {
        "<BUNDLE>": r"D:\outside\bundle", "<BUILD>": r"D:\outside\build",
    })
    secret = r"D:\outside\bundle\secret-token"
    text = r"D:\outside\bundle\copy-document and D:/outside/bundle/copy-full and D:\outside\build" + " " + secret
    out = sanitize(text, prefixes, (secret,))
    assert r"<BUNDLE>\copy-document" in out
    assert "<BUNDLE>/copy-full" in out
    assert "<BUILD>" in out
    assert secret in out


def test_windows_case_and_mixed_separators_preserve_sensitive_and_posix_case() -> None:
    prefixes = [
        (r"D:\Outside\Bundle", "<BUNDLE>"),
        (r"\\Server\Share\Work", "<UNC>"),
        ("/Case/Sensitive", "<POSIX>"),
    ]
    secret = r"d:\outside\bundle\secret-token"
    text = (r"d:/OUTSIDE\bundle\copy "
            r"//server/SHARE\work/file "
            "/case/sensitive /Case/Sensitive " + secret)
    result = sanitize(text, prefixes, (secret,))
    assert r"<BUNDLE>\copy" in result
    assert "<UNC>/file" in result
    assert "/case/sensitive <POSIX>" in result
    assert secret in result
