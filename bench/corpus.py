"""Committed corpus identity. ``pin.json`` is not part of ``corpusSha256``."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS_ROOT = REPO_ROOT / "corpus" / "rust-service"
PIN_PATH = CORPUS_ROOT / "pin.json"
CASES_PATH = REPO_ROOT / "cases" / "rust-service-cohort.json"

CANDIDATE_SHA256 = "031d69fdd885a6a32d1d4994f86d85d99f42b42ca71379554dd2c367b5e0dbe0"
CONFIG_SHA256 = "41b3f456eb2b0b9d595d4bd5468b7e56ca2bc55527ef230296736e95cdc718d2"


def corpus_sha256(root: Path | None = None) -> str:
    """sha256 of the sorted ``{file-sha256}  {relative-posix-path}`` lines, except pin.json."""
    base = CORPUS_ROOT if root is None else root
    lines: list[str] = []
    for path in base.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(base).as_posix()
        if relative == "pin.json":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {relative}\n")
    payload = "".join(sorted(lines)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def load_pin(path: Path | None = None) -> dict:
    return json.loads((PIN_PATH if path is None else path).read_text(encoding="utf-8"))
