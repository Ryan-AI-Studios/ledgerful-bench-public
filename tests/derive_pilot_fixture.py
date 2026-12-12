"""Reduce the retained pilot `selection.json` to the fields the metric regression tests need.

    python tests/derive_pilot_fixture.py PATH_TO_selection.json [--out FILE]

Read-only on the source (opened for reading, UTF-8). The output records the
source file name and SHA-256 so the recompute can refuse a different file. The
committed copy lives at tests/fixtures/pilot-2026-10-18/selection-min.json; this
script exists so a reviewer can re-derive it from the retained evidence.

Pilot inventories use BARE test names, so the reduced fixture does not exercise
canonical `"<binary-id> <test>"` identity.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

DEFAULT_OUT = Path(__file__).resolve().parent / "fixtures" / "pilot-2026-10-18" / "selection-min.json"


def reduce_selection(path: Path) -> dict:
    raw = path.read_bytes()
    records = json.loads(raw.decode("utf-8"))
    rows = []
    for rec in records:
        prediction = rec.get("prediction") or {}
        rows.append({
            "case": rec["case"],
            "arm": rec["arm"],
            "qualified": bool(rec.get("qualified")),
            "executionComplete": bool(rec.get("execution_complete")),
            "fault": bool(rec.get("fault")),
            "disposition": prediction.get("disposition", ""),
            "selected": sorted(prediction.get("selected") or []),
            "oracleFailures": sorted(rec.get("oracle_failures") or []),
            "inventory": sorted(rec.get("inventory") or []),
        })
    rows.sort(key=lambda r: (r["arm"], r["case"]))
    return {
        "source": {
            "file": path.name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "records": len(records),
        },
        "rows": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("source", type=Path)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()
    doc = reduce_selection(args.source)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                        encoding="utf-8", newline="\n")
    print(f"wrote {args.out} ({len(doc['rows'])} rows, source sha256 {doc['source']['sha256'][:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
