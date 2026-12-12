"""Read JSON with one bounded diagnostic for parser nesting failures."""

from __future__ import annotations

import json
from pathlib import Path


def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds parser limit") from exc
