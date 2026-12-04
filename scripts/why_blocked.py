"""Explain CRS verdicts: which rules fired, on which requests (ModSecurity; Coraza best-effort).

Sends a seeded sample of manifest records to a CRS engine, then reads the engine's JSON audit
log from `docker logs` and tabulates the rules that fired, how often, and the total inbound
anomaly scores. Diagnostic only: it does NOT produce measurement results (no raw log, no
runs.csv row), so it is allowed at any time.

  python scripts/why_blocked.py --engine modsec --source csic2010-benign --n 30
  python scripts/why_blocked.py --engine modsec --set pl=3 --source csic2010-benign --n 30
  python scripts/why_blocked.py --engine modsec --cls attack --n 50 --only-allowed   # missed attacks
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from traffic_schema import MANIFEST, read_jsonl
from wafbench_common import ENGINES, run as sh, send

CONTAINER = {"modsec": "wafbench-modsec-1", "coraza": "wafbench-coraza-1"}
SCORE_RE = re.compile(r"Total Score: (\d+)")
SKIP_RULES = {"949110", "980170", "980130", "959100"}   # evaluation/reporting rules, not detections


def audit_entries(container: str, since: str) -> list[dict]:
    out = sh(["docker", "logs", "--since", since, container], check=False, timeout=120)
    entries = []
    for line in (out.stdout + out.stderr).splitlines():
        line = line.strip()
        if not line.startswith("{") or '"transaction"' not in line:
            continue
        try:
            entries.append(json.loads(line)["transaction"])
        except (json.JSONDecodeError, KeyError):
            continue
    return entries


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engine", choices=list(CONTAINER), default="modsec")
    ap.add_argument("--set", dest="assignments", nargs="+", default=[], metavar="KNOB=VALUE",
                    help="apply via wafctl first, restore defaults afterwards")
    ap.add_argument("--source", help="only records from this source (e.g. csic2010-benign)")
    ap.add_argument("--cls", choices=["attack", "benign"], help="only this class")
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--seed", type=int, default=5)
    ap.add_argument("--ids", nargs="+", metavar="ID_OR_@FILE",
                    help="explain exactly these manifest ids (or @file with one id per line) "
                         "instead of a seeded sample; --source/--cls/--n are then ignored")
    ap.add_argument("--only-allowed", action="store_true", help="explain allowed requests only")
    ap.add_argument("--show", type=int, default=5, help="print this many example requests")
    a = ap.parse_args(argv)

    import wafctl
    if a.assignments:
        wafctl.cmd_set(a.engine, a.assignments)
    try:
        if a.ids:
            want = []
            for x in a.ids:
                want += (Path(x[1:]).read_text(encoding="utf-8").split() if x.startswith("@") else [x])
            by_id = {r.id: r for r in read_jsonl(MANIFEST)}
            unknown = [i for i in want if i not in by_id]
            if unknown:
                print(f"unknown ids: {unknown[:10]}")
                return 1
            sample = [by_id[i] for i in want]
        else:
            recs = [r for r in read_jsonl(MANIFEST)
                    if (not a.source or r.source == a.source) and (not a.cls or r.cls == a.cls)]
            if not recs:
                print("no matching records")
                return 1
            sample = random.Random(a.seed).sample(recs, min(a.n, len(recs)))
        since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        time.sleep(1.1)
        verdicts = {}
        for r in sample:
            verdicts[r.id] = send(ENGINES[a.engine], r.method, r.path, r.body, headers=r.headers or None).verdict
        time.sleep(1.5)
        entries = audit_entries(CONTAINER[a.engine], since)
    finally:
        if a.assignments:
            wafctl.cmd_defaults([a.engine])

    by_req: dict[tuple, list[dict]] = defaultdict(list)
    for t in entries:
        req = t.get("request", {})
        by_req[(req.get("method"), req.get("uri"))].append(t)

    rule_hits: Counter = Counter()
    rule_msg: dict[str, str] = {}
    scores, matched, examples = [], 0, []
    for r in sample:
        if a.only_allowed and verdicts[r.id] != "allow":
            continue
        ts = by_req.get((r.method, r.path), [])
        if not ts:
            continue
        matched += 1
        t = ts.pop(0)
        fired = []
        for m in t.get("messages", []):
            d = m.get("details", {})
            rid = d.get("ruleId", "?")
            sm = SCORE_RE.search(m.get("message", "") + " " + d.get("data", ""))
            if sm and rid in SKIP_RULES:
                scores.append(int(sm.group(1)))
            if rid in SKIP_RULES:
                continue
            rule_hits[rid] += 1
            rule_msg[rid] = m.get("message", "")[:80]
            fired.append(rid)
        if len(examples) < a.show:
            examples.append((r.id, verdicts[r.id], r.method, r.path[:90], (r.body or "")[:90], fired))

    print(f"{a.engine} {' '.join(a.assignments) or '(current setting)'}: sent {len(sample)}, "
          f"verdicts {dict(Counter(verdicts.values()))}, audit entries matched {matched}")
    if scores:
        print(f"inbound anomaly scores (blocked requests): min {min(scores)}  median "
              f"{sorted(scores)[len(scores)//2]}  max {max(scores)}")
    print("\nrule      hits  message")
    for rid, n in rule_hits.most_common(20):
        print(f"{rid:<9} {n:>4}  {rule_msg[rid]}")
    print("\nexamples:")
    for rid, v, m, p, b, fired in examples:
        print(f"  {rid} {v:<5} {m} {p}" + (f"  body={b}" if b else "") + f"\n      rules: {fired}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
