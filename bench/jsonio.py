"""Read JSON while rejecting unrepresentable numbers and excessive nesting."""

from __future__ import annotations

import json
import math
from pathlib import Path


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("JSON number is not finite")
    return result


def _reject_constant(_value: str):
    raise ValueError("JSON number is not finite")


def loads_json(text: str):
    try:
        return json.loads(text, parse_float=_finite_float, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds parser limit") from exc


def read_json(path: Path):
    return loads_json(path.read_text(encoding="utf-8"))
