"""Scan open-appsec raw logs for fail-close responses that ended up as final verdicts.

A fail-close response is nginx's plain "403 Forbidden" page (the attachment got no verdict from
the agent in time), not open-appsec's own block page. Before 2026-12-04 the harness compared
canary verdicts only, so such a response could be scored as a real block if the window's canary
still matched. run.py now re-runs any window that contains one (see docs/harness.md).

  python scripts/check_fail_close.py               # every open-appsec raw log in results/raw/
  python scripts/check_fail_close.py RUN_ID ...    # specific runs

Prints, per run, how many FINAL verdicts (after window re-runs) are fail-close responses, split
into attacks and benign, and their positions. A clean run prints 0.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from metrics import final_verdicts
from run import oa_fail_close_row
from traffic_schema import MANIFEST, read_jsonl

RAW = Path(__file__).resolve().parent.parent / "results" / "raw"


def main(argv: list[str]) -> int:
    cls = {r.id: r.cls for r in read_jsonl(MANIFEST)}
    paths = [RAW / f"{a}.jsonl" for a in argv] if argv else sorted(RAW.glob("*_openappsec_*.jsonl"))
    dirty = 0
    for p in paths:
        if not p.exists():
            print(f"{p.stem}: raw log not found")
            continue
        rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l]
        fin = final_verdicts(rows)
        fc = sorted((r for r in fin.values() if oa_fail_close_row(r)), key=lambda r: r["seq"])
        att = sum(cls.get(r["id"]) == "attack" for r in fc)
        where = f"  seq {fc[0]['seq']}..{fc[-1]['seq']}" if fc else ""
        print(f"{p.stem}: {len(fc)} fail-close final verdicts ({att} attack, {len(fc) - att} benign){where}")
        dirty += bool(fc)
    print(f"\n{dirty} of {len(paths)} run(s) contain fail-close final verdicts.")
    return 1 if dirty else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
