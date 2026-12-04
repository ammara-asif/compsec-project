"""CRS Host-header sensitivity check (diagnostic for RQ3; not a pre-registered measurement).

The harness connects to 127.0.0.1, so every request carries `Host: 127.0.0.1:<port>`. CRS rule
920350 ("Host header is a numeric IP address", WARNING = 3 anomaly points) then fires on EVERY
request: at threshold 3 every request is blocked, and at higher thresholds every request starts
3 points closer to the limit. A real site is reached by hostname, where 920350 does not fire.

This script replays the full frozen manifest through ModSecurity / Coraza at the CRS grid points
near the RQ3 1% FPR target with `Host: wafbench.example`, plus one same-machine numeric-Host
control, and compares the counts to the pre-registered (numeric-Host) results in
results/metrics.csv. Engines run solo. Output: results/rq3/host_sensitivity.{csv,md}.
It writes no raw log and no runs.csv row, so it never enters score.py / report_rq3.py.

  python scripts/host_sensitivity.py
  python scripts/host_sensitivity.py --engines modsec --configs pl2-t20
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import wafctl
from traffic_schema import MANIFEST, read_jsonl
from wafbench_common import ENGINES, send

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "rq3"
HOSTNAME = "wafbench.example"
CONFIGS = ["pl1-t5", "pl1-t7", "pl1-t10", "pl2-t15", "pl2-t20", "pl3-t30"]
CONTROL = ("modsec", "pl2-t20")          # also replayed with the numeric Host, on this machine
SOURCES = ("csic2010-benign", "handauthored", "nasa-benign")


def assignments(cfg: str) -> list[str]:
    pl, t = cfg.split("-")
    return [f"pl={pl[2:]}", f"threshold={t[1:]}"]


def replay(engine: str, recs, split_of: dict[str, str], host: str | None) -> dict:
    """Send every record once; return counts per (split, scope, slice)."""
    c: dict[tuple, Counter] = defaultdict(Counter)
    errors = 0
    port = ENGINES[engine]
    for r in recs:
        hdr = dict(r.headers or {})
        if host:
            hdr["Host"] = host
        v = send(port, r.method, r.path, r.body, headers=hdr or None).verdict
        if v == "error":
            errors += 1
            continue
        if r.cls == "attack":
            key = "tp" if v == "block" else "fn"
            for split in ("all", "tune", "test"):
                c[(split, "pooled", "all")][key] += 1
        else:
            key = "fp" if v == "block" else "tn"
            for split in ("all", split_of[r.id]):
                c[(split, "pooled", "all")][key] += 1
                c[(split, "benign_source", r.source)][key] += 1
    return {"counts": c, "errors": errors}


def reference(engine: str, cfg: str) -> dict[tuple, dict]:
    """Pre-registered numeric-Host counts (latest seed-1 run) from results/metrics.csv."""
    best: dict[tuple, dict] = {}
    with (ROOT / "results" / "metrics.csv").open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if (r["engine"], r["config"], r["seed"]) != (engine, cfg, "1"):
                continue
            if not r["traffic"].replace("\\", "/").endswith("data/manifest.jsonl"):
                continue
            k = (r["split"], r["scope"], r["slice"])
            if k not in best or r["run_id"] > best[k]["run_id"]:
                best[k] = r
    return best


def rates(cnt: Counter) -> tuple[float | None, float | None]:
    tp, fn, fp, tn = cnt["tp"], cnt["fn"], cnt["fp"], cnt["tn"]
    return (tp / (tp + fn) if tp + fn else None, fp / (fp + tn) if fp + tn else None)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engines", nargs="+", default=["modsec", "coraza"])
    ap.add_argument("--configs", nargs="+", default=CONFIGS)
    ap.add_argument("--no-control", action="store_true")
    a = ap.parse_args(argv)

    recs = list(read_jsonl(MANIFEST))
    split = json.loads((ROOT / "data" / "split.json").read_text(encoding="utf-8"))
    split_of = {i: "tune" for i in split["tune"]} | {i: "test" for i in split["test"]}

    out_rows = []
    for engine in a.engines:
        wafctl.cmd_down([e for e in ("modsec", "coraza", "naxsi", "safeline", "openappsec") if e != engine])
        wafctl.cmd_up([engine])
        jobs = [(cfg, HOSTNAME) for cfg in a.configs]
        if not a.no_control and engine == CONTROL[0] and CONTROL[1] in a.configs:
            jobs.append((CONTROL[1], None))
        for cfg, host in jobs:
            wafctl.cmd_set(engine, assignments(cfg))
            t0 = time.time()
            res = replay(engine, recs, split_of, host)
            ref = reference(engine, cfg)
            hl = host or "127.0.0.1 (control)"
            print(f"{engine} {cfg} Host={hl}: {time.time()-t0:.0f}s, errors {res['errors']}", flush=True)
            for k, cnt in sorted(res["counts"].items()):
                tpr, fpr = rates(cnt)
                rr = ref.get(k)
                out_rows.append({
                    "engine": engine, "config": cfg, "host": hl, "split": k[0], "scope": k[1], "slice": k[2],
                    "tp": cnt["tp"], "fn": cnt["fn"], "fp": cnt["fp"], "tn": cnt["tn"], "errors": res["errors"],
                    "tpr": tpr, "fpr": fpr,
                    "ref_tp": rr["tp"] if rr else "", "ref_fp": rr["fp"] if rr else "",
                    "ref_tpr": rr["tpr"] if rr else "", "ref_fpr": rr["fpr"] if rr else ""})
        wafctl.cmd_defaults([engine])

    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "host_sensitivity.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out_rows[0]))
        w.writeheader()
        w.writerows(out_rows)

    def pct(x): return "-" if x in (None, "") else f"{100*float(x):.2f}%"
    lines = ["# CRS Host-header sensitivity (diagnostic, not pre-registered)", "",
             f"Full frozen manifest replayed with `Host: {HOSTNAME}` instead of the numeric `127.0.0.1`",
             "(which makes CRS rule 920350 add 3 anomaly points to every request). `ref` = the",
             "pre-registered numeric-Host result (results/metrics.csv, seed 1). Pooled, per split.", "",
             "| Engine | Config | Host | Split | Detection (ref) | FPR (ref) | ΔTP | ΔFP |", "|---|---|---|---|---|---|---|---|"]
    for r in out_rows:
        if r["scope"] != "pooled":
            continue
        dtp = r["tp"] - int(r["ref_tp"]) if r["ref_tp"] != "" else ""
        dfp = r["fp"] - int(r["ref_fp"]) if r["ref_fp"] != "" else ""
        lines.append(f"| {r['engine']} | {r['config']} | {r['host']} | {r['split']} | {pct(r['tpr'])} ({pct(r['ref_tpr'])}) "
                     f"| {pct(r['fpr'])} ({pct(r['ref_fpr'])}) | {dtp:+} | {dfp:+} |" if dtp != "" else
                     f"| {r['engine']} | {r['config']} | {r['host']} | {r['split']} | {pct(r['tpr'])} | {pct(r['fpr'])} | | |")
    (OUT / "host_sensitivity.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("wrote results/rq3/host_sensitivity.csv and .md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
