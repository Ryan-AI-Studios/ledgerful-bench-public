"""Opt-in command transcripts for a reproduction bundle.

The sink is unset unless ``reproduce`` installs one. ``exec_argv`` then writes
``commands/<nnnn>-<label>/{argv.json,stdout,stderr,exit}`` and replaces only
the work, bundle and build roots, operator home, ``RUSTUP_HOME``, and ``CARGO_HOME`` in the
streams. Sensitive environment values are left in place so a later scan can
still fail them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path


class EvidenceTimeout(RuntimeError):
    """The reproduction wall clock elapsed. ``label`` is the last command."""

    def __init__(self, label: str) -> None:
        self.label = label or "start"
        super().__init__(self.label)


@dataclass
class EvidenceSink:
    root: Path
    work_root: Path
    prefixes: list[tuple[str, str]]
    binary: Path | None
    sensitive: tuple[str, ...]
    deadline: float | None = None
    seq: int = 0
    last_label: str = ""
    labels: list[str] = field(default_factory=list)


EVIDENCE: ContextVar[EvidenceSink | None] = ContextVar("bench_evidence", default=None)
ENV_OVERLAY: ContextVar[dict[str, str] | None] = ContextVar("bench_env_overlay", default=None)

_SLUG = re.compile(r"[^a-z0-9._-]+")


def env_name_is_sensitive(name: str) -> bool:
    upper = name.upper()
    return (
        upper.startswith("GIT_")
        or upper.startswith("LEDGERFUL_")
        or upper.startswith("AI_BRAINS_")
        or "API_KEY" in upper
        or "ACCESS_TOKEN" in upper
        or "AUTH_TOKEN" in upper
    )


def sensitive_env_values(environ: os._Environ[str] | dict[str, str] | None = None) -> tuple[str, ...]:
    source = os.environ if environ is None else environ
    found: set[str] = set()
    for name, value in source.items():
        if not env_name_is_sensitive(name) or len(value) < 8:
            continue
        found.add(value)
    return tuple(sorted(found))


def slug(label: str) -> str:
    text = _SLUG.sub("-", label.lower()).strip("-")
    return text[:48] or "cmd"


def auto_label(argv: tuple[str, ...]) -> str:
    names: list[str] = []
    for arg in argv[:3]:
        name = Path(arg).name
        if name.lower().endswith(".exe"):
            name = name[:-4]
        if not name or name.startswith("-"):
            continue
        names.append(name)
    return slug("-".join(names) or "cmd")


def _replace_prefixes(text: str, prefixes: list[tuple[str, str]]) -> str:
    for prefix, token in prefixes:
        if not prefix:
            continue
        # Windows drive and UNC paths are case-insensitive and may mix separators.
        # POSIX paths remain case-sensitive, including on Windows hosts.
        windows_path = bool(re.match(r"^[A-Za-z]:[\\/]", prefix) or
                            re.match(r"^(?:\\\\|//)[^\\/]+[\\/][^\\/]+", prefix))
        if windows_path:
            pattern = "".join(r"[\\/]" if char in "\\/" else re.escape(char) for char in prefix)
            text = re.sub(pattern, lambda _: token, text, flags=re.IGNORECASE)
        else:
            text = text.replace(prefix, token)
    return text


def sanitize(text: str, prefixes: list[tuple[str, str]], sensitive: tuple[str, ...]) -> str:
    """Replace host prefixes. Spans equal to a sensitive value are kept."""
    if not text or not prefixes:
        return text
    spans: list[tuple[int, int]] = []
    for value in sensitive:
        if len(value) < 8:
            continue
        start = 0
        while True:
            found = text.find(value, start)
            if found < 0:
                break
            spans.append((found, found + len(value)))
            start = found + len(value)
    spans.sort()
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        parts.append(_replace_prefixes(text[cursor:start], prefixes))
        parts.append(text[start:end])
        cursor = end
    parts.append(_replace_prefixes(text[cursor:], prefixes))
    return "".join(parts)


def prefix_list(work_root: Path, homes: dict[str, str]) -> list[tuple[str, str]]:
    """Longest absolute prefix first. ``homes`` maps a token to an operator path."""
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(value: str, token: str) -> None:
        if not value or len(value) < 3:
            return
        for variant in (value, value.replace("\\", "/")):
            if variant and variant not in seen:
                seen.add(variant)
                pairs.append((variant, token))

    add(str(work_root), "<WORK>")
    for token, value in homes.items():
        add(value, token)
    pairs.sort(key=lambda item: len(item[0]), reverse=True)
    return pairs


def _rewrite_arg(arg: str, sink: EvidenceSink) -> str:
    if sink.binary is not None:
        try:
            if Path(arg).resolve() == sink.binary.resolve():
                return "ledgerful"
        except OSError:
            if arg == str(sink.binary):
                return "ledgerful"
    return sanitize(arg, sink.prefixes, sink.sensitive)


def _cwd_fields(cwd: str | os.PathLike | None, work_root: Path) -> dict:
    if cwd is None:
        return {"cwdKind": "tool"}
    try:
        relative = Path(cwd).resolve().relative_to(work_root.resolve())
    except (OSError, ValueError):
        return {"cwdKind": "tool"}
    text = relative.as_posix()
    return {"cwd": "." if text in ("", ".") else text}


def record_exec(sink: EvidenceSink, result, cwd, label: str | None) -> str:
    """Write one command directory. Returns the label that was stored."""
    stored = slug(label or auto_label(tuple(result.argv)))
    sink.seq += 1
    sink.last_label = stored
    sink.labels.append(stored)
    dest = sink.root / "commands" / f"{sink.seq:04d}-{stored}"
    dest.mkdir(parents=True, exist_ok=False)
    payload = {
        "argv": [_rewrite_arg(arg, sink) for arg in result.argv],
        "returncode": result.returncode,
        "seconds": round(result.seconds, 6),
        "timed_out": bool(result.timed_out),
    }
    payload.update(_cwd_fields(cwd, sink.work_root))
    (dest / "argv.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (dest / "stdout").write_text(
        sanitize(result.stdout or "", sink.prefixes, sink.sensitive),
        encoding="utf-8",
        newline="\n",
    )
    (dest / "stderr").write_text(
        sanitize(result.stderr or "", sink.prefixes, sink.sensitive),
        encoding="utf-8",
        newline="\n",
    )
    if result.timed_out:
        exit_text = "timeout\n"
    elif result.returncode is None:
        exit_text = "\n"
    else:
        exit_text = f"{result.returncode}\n"
    (dest / "exit").write_text(exit_text, encoding="utf-8", newline="\n")
    return stored


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(obj, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def is_evidence_path(relative: str) -> bool:
    """Include command receipts only. Build products, work trees, and the manifest are not evidence."""
    rel = relative.replace("\\", "/").lstrip("/")
    if rel == "pin-observed.json":
        return True
    return rel.startswith(("reports/", "fast/", "commands/"))


def manifest_rows(bundle: Path) -> list[dict]:
    rows = []
    for path in sorted(p for p in bundle.rglob("*") if p.is_file()):
        relative = path.relative_to(bundle).as_posix()
        if not is_evidence_path(relative):
            continue
        data = path.read_bytes()
        rows.append({
            "bytes": len(data),
            "path": relative,
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    rows.sort(key=lambda row: row["path"])
    return rows


def write_manifest(bundle: Path) -> None:
    write_json(bundle / "artifact-sha256.json", {"files": manifest_rows(bundle)})
