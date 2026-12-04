"""Turn raw run logs into metric tables (plan.md 3.2). Definitions: docs/definitions.md.

  python scripts/score.py                       # every complete run in results/raw/
  python scripts/score.py --runs RUN_ID [...]   # specific runs
  python scripts/score.py --include-aborted     # also score aborted/partial runs (dev only)

For each run: the final verdict per request id is its LAST attempt (windows flagged by a
failing canary were re-run); canary requests are not scored. Labels come from the traffic
file recorded in the run's meta (its SHA-256 must still match). The benign tune/test split
comes from data/split.json (manifest runs only; other traffic files are scored as split=all).

Output: results/metrics.csv, one row per run x split x scope x slice.
  split : all | tune | test        (benign side filtered; attacks are never split)
  scope : pooled | benign_source | attack_type | placement
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

from integrity import canonical_sha, split_matches
from metrics import ERROR_RATE_FLAG, confusion, final_verdicts, rates
from traffic_schema import DATA, Request, read_jsonl
from wafbench_common import ROOT

RAW_DIR = ROOT / "results" / "raw"
OUT = ROOT / "results" / "metrics.csv"
SPLIT = DATA / "split.json"

FIELDS = ["run_id", "engine", "config", "seed", "status", "traffic", "split", "scope", "slice",
          "n", "tp", "fp", "tn", "fn", "errors", "err_rate", "flag_high_error",
          "tpr", "tpr_lo", "tpr_hi", "fpr", "fpr_lo", "fpr_hi", "fdr", "precision", "accuracy",
          "tpr_errblock", "fpr_errblock", "n_attack", "n_benign"]


def placement(r: Request) -> str:
    """Where the payload sits: query string (GET ...?x=) or request body (POST form)."""
    return "body" if r.body else "query"


def load_split() -> dict[str, str] | None:
    if not SPLIT.exists():
        return None
    s = json.loads(SPLIT.read_text(encoding="utf-8"))
    return {**{i: "tune" for i in s["tune"]}, **{i: "test" for i in s["test"]}}


def fmt(x):
    if isinstance(x, float):
        return "" if math.isnan(x) else round(x, 6)
    return x


def score_run(meta: dict, rows: list[dict], labels: dict[str, Request],
              split_of: dict[str, str] | None) -> list[dict]:
    final = final_verdicts(rows)
    missing = [i for i in final if i not in labels]
    if missing:
        raise ValueError(f"{meta['run_id']}: {len(missing)} logged ids not in the traffic file, e.g. {missing[:3]}")
    scored = [(labels[i], v["verdict"]) for i, v in final.items()]
    splits = ["all"] + (["tune", "test"] if split_of else [])
    out = []
    for split in splits:
        def keep(req: Request) -> bool:
            return split == "all" or req.cls == "attack" or split_of.get(req.id) == split
        sel = [(req, v) for req, v in scored if keep(req)]
        slices: dict[tuple[str, str], list] = defaultdict(list)
        for req, v in sel:
            slices[("pooled", "all")].append((req, v))
            slices[("placement", placement(req))].append((req, v))
            if req.cls == "benign":
                slices[("benign_source", req.source)].append((req, v))
            else:
                slices[("attack_type", req.attack_type)].append((req, v))
        for (scope, name), items in sorted(slices.items()):
            c = confusion((req.cls, v) for req, v in items)
            m, mb = rates(c), rates(c, errors_as_block=True)
            err_rate = c.errors / c.n if c.n else float("nan")
            out.append({"run_id": meta["run_id"], "engine": meta["engine"], "config": meta["config_slug"],
                        "seed": meta["seed"], "status": meta.get("status", ""), "traffic": meta["traffic"],
                        "split": split, "scope": scope, "slice": name, "n": c.n,
                        "tp": c.tp, "fp": c.fp, "tn": c.tn, "fn": c.fn, "errors": c.errors,
                        "err_rate": err_rate, "flag_high_error": int(err_rate > ERROR_RATE_FLAG),
                        **m, "tpr_errblock": mb["tpr"], "fpr_errblock": mb["fpr"],
                        "n_attack": c.tp + c.fn + c.err_attack, "n_benign": c.fp + c.tn + c.err_benign})
    return out


def find_runs(ids: list[str], include_aborted: bool) -> list[Path]:
    metas = sorted(RAW_DIR.glob("*.meta.json"))
    if ids:
        metas = [m for m in metas if m.name[:-len(".meta.json")] in ids]
        found = {m.name[:-len(".meta.json")] for m in metas}
        for i in ids:
            if i not in found:
                print(f"WARNING: no meta for run {i}")
    out = []
    for m in metas:
        meta = json.loads(m.read_text(encoding="utf-8"))
        if meta.get("status") == "complete" or include_aborted:
            out.append(m)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", nargs="*", default=[])
    ap.add_argument("--include-aborted", action="store_true")
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args(argv)

    metas = find_runs(a.runs, a.include_aborted)
    if not metas:
        print("no runs to score")
        return 1
    split_of = load_split()
    # Preserve already-scored rows for complete runs whose raw .jsonl is no longer on disk.
    # Some older runs' large raw logs were lost (disk incident 2026-12-03); their metrics
    # survive only in the existing metrics.csv. Rebuilding from scratch would silently drop
    # them, so carry those rows forward unchanged and only (re)score runs whose log is present.
    existing_rows: dict[str, list[dict]] = defaultdict(list)
    if a.out.exists():
        with a.out.open(encoding="utf-8") as f:
            for r in csv.DictReader(f):
                existing_rows[r["run_id"]].append(r)
    traffic_cache: dict[str, dict[str, Request]] = {}
    all_rows = []
    carried = 0
    for mpath in metas:
        meta = json.loads(mpath.read_text(encoding="utf-8"))
        rawpath = RAW_DIR / f"{meta['run_id']}.jsonl"
        if not rawpath.exists():
            if meta["run_id"] in existing_rows:
                all_rows += existing_rows[meta["run_id"]]
                carried += 1
            else:
                print(f"SKIP {meta['run_id']}: raw log missing and not in existing {a.out.name}")
            continue
        tpath = (ROOT / meta["traffic"]) if not Path(meta["traffic"]).is_absolute() else Path(meta["traffic"])
        if meta["traffic"] not in traffic_cache:
            if canonical_sha(tpath) != meta["traffic_sha256"]:
                print(f"SKIP {meta['run_id']}: traffic file {meta['traffic']} changed since the run")
                continue
            traffic_cache[meta["traffic"]] = {r.id: r for r in read_jsonl(tpath)}
        labels = traffic_cache[meta["traffic"]]
        raw = [json.loads(l) for l in rawpath.read_text(encoding="utf-8").splitlines() if l]
        use_split = split_of if meta["traffic"].replace("\\", "/") == "data/manifest.jsonl" else None
        if use_split is not None:
            ok, why = split_matches(meta["traffic_sha256"])
            if not ok:
                print(f"SKIP {meta['run_id']}: {why}")
                continue
        rows = score_run(meta, raw, labels, use_split)
        all_rows += rows
        p = next(r for r in rows if r["split"] == "all" and r["scope"] == "pooled")
        print(f"{meta['run_id']:<55} TPR {p['tpr']:.3f} [{p['tpr_lo']:.3f},{p['tpr_hi']:.3f}]  "
              f"FPR {p['fpr']:.4f} [{p['fpr_lo']:.4f},{p['fpr_hi']:.4f}]  "
              f"TP {p['tp']} FN {p['fn']} TN {p['tn']} FP {p['fp']} err {p['errors']}"
              + ("  HIGH-ERROR" if p["flag_high_error"] else ""))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in all_rows:
            w.writerow({k: fmt(r[k]) for k in FIELDS})
    print(f"wrote {a.out.relative_to(ROOT) if a.out.is_relative_to(ROOT) else a.out} "
          f"({len(all_rows)} rows; {carried} run(s) carried forward from prior output, raw log missing)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
