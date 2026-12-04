"""Exploratory (NOT pre-registered): does the RQ3 winner depend on the false-alarm budget and on
which benign traffic defines it?

RQ3 fixes one budget (pooled benign FPR = 1%) on one benign mix (CSIC + NASA + hand-authored,
size-weighted). Phase 5 showed that the ranking moves with the budget (SafeLine leads near 0.1%,
open-appsec near 1%) and that the 194 hand-authored "trigger-ish" requests hold most of the false
positives. This script varies both and asks, per engine: what is the best detection it reaches
while staying within the budget?

FPR definitions ("benign mix"), all computed from the per-source counts already in metrics.csv:

  pooled        all three sources, size-weighted                (the pre-registered definition)
  realistic     CSIC + NASA only (hand-authored excluded)       "ordinary" traffic
  handauthored  the hand-authored trigger-ish set only          "hard" benign traffic
  worst-source  the highest of the three per-source FPRs        every source held to the budget

Rule (budget cap): among an engine's grid points whose TUNE FPR is <= the budget, take the one
with the highest TEST detection; report its achieved test FPR too. A budget is a ceiling, so an
engine whose FPR is far below it is not penalised (the pre-registered nearest-FPR rule would
call it "off target"). Like report_rq3.select_best_within, this looks at attack labels to choose
and the attacks are not split, so it is an optimistic, descriptive frontier. The optimism grows
with the number of grid points (32 for each CRS engine, 6 for NAXSI, 3 per open-appsec model,
2 for SafeLine), so it favours the CRS engines. An engine with no point under the budget is
infeasible at that budget.

Also: partial AUC, the area under each engine's achievable step frontier (test split) over FPR in
[0, 2%], normalised to [0, 1]. One number per engine for the whole low-FPR curve.

Reads only results/metrics.csv (no raw logs, no WAF). Writes results/rq3/sensitivity.{md,csv}.

  python scripts/report_sensitivity.py
"""
from __future__ import annotations

import argparse
import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from report_rq1 import dedupe_latest, group, load, pct
from report_rq3 import OUT, ROOT, SOURCES, UNIT_ORDER, report_units, select_point

TARGETS = (0.001, 0.0025, 0.005, 0.01, 0.02, 0.05, 0.10, 0.20)
PAUC_MAX = 0.02         # partial AUC over FPR in [0, 2%]
EPS = 1e-12

VARIANTS: dict[str, tuple[str, tuple[str, ...] | None]] = {
    # name: (description, sources pooled; None = worst single source)
    "pooled": ("all three sources, size-weighted (pre-registered definition)", SOURCES),
    "realistic": ("CSIC + NASA only (hand-authored excluded)", ("csic2010-benign", "nasa-benign")),
    "handauthored": ("hand-authored trigger-ish set only (194 tune / 194 test)", ("handauthored",)),
    "worst-source": ("highest of the three per-source FPRs (every source held to the budget)", None),
}


def variant_fpr(counts: dict[str, tuple[int, int]], variant: str) -> float | None:
    """FPR of one run under a benign-mix variant, from per-source (fp, tn) counts.
    Pooling sums counts (errors are already excluded from fp/tn, as in the pooled row)."""
    _desc, srcs = VARIANTS[variant]
    if srcs is None:
        if any(s not in counts for s in SOURCES):
            return None
        rates = [fp / (fp + tn) for fp, tn in (counts[s] for s in SOURCES) if fp + tn]
        return max(rates) if rates else None
    if any(s not in counts for s in srcs):
        return None
    fp = sum(counts[s][0] for s in srcs)
    nb = fp + sum(counts[s][1] for s in srcs)
    return fp / nb if nb else None


def variant_groups(rows: list[dict], split: str, variant: str) -> dict[tuple, dict]:
    """Like report_rq1.group(split=...) for pooled/all, but with "fpr" replaced by the variant
    FPR (computed per run, then averaged over seeds like every other point estimate). Detection
    and its CI are unchanged: the attack side does not depend on the benign mix."""
    per_run: dict[str, dict[str, tuple[int, int]]] = defaultdict(dict)
    key_of: dict[str, tuple[str, str]] = {}
    for r in rows:
        if r["split"] == split and r["scope"] == "benign_source":
            per_run[r["run_id"]][r["slice"]] = (int(r["fp"]), int(r["tn"]))
            key_of[r["run_id"]] = (r["engine"], r["config"])
    fprs: dict[tuple[str, str], list[float]] = defaultdict(list)
    for rid, counts in per_run.items():
        f = variant_fpr(counts, variant)
        if f is not None:
            fprs[key_of[rid]].append(f)
    out = {}
    for k, m in group(rows, split=split, scope="pooled", slice="all").items():
        if fprs.get((k[0], k[1])):
            out[k] = dict(m, fpr=statistics.fmean(fprs[(k[0], k[1])]))
    return out


def select_under(g_tune: dict, g_test: dict, engine: str, candidates: list[str], budget: float):
    """Budget-cap rule: the point with the highest test detection among those whose tune FPR is
    <= budget. Ties: lower tune FPR, then grid order. Returns (cfg, tune_m, test_m) or None."""
    best = None
    for idx, cfg in enumerate(candidates):
        mt = g_tune.get((engine, cfg, "pooled", "all"))
        me = g_test.get((engine, cfg, "pooled", "all"))
        if not mt or not me or mt["fpr"] is None or me["tpr"] is None or mt["fpr"] > budget + EPS:
            continue
        key = (-me["tpr"], round(mt["fpr"], 12), idx)
        if best is None or key < best[0]:
            best = (key, cfg, mt, me)
    return None if best is None else best[1:]


def sweep(rows: list[dict]) -> list[dict]:
    """One record per (variant, budget, unit) that has a point under the budget."""
    out = []
    for variant in VARIANTS:
        g_tune = variant_groups(rows, "tune", variant)
        g_test = variant_groups(rows, "test", variant)
        for budget in TARGETS:
            for eng, label, cands in report_units():
                sel = select_under(g_tune, g_test, eng, cands, budget)
                if sel is None:
                    continue
                cfg, mt, me = sel
                out.append({"variant": variant, "budget": budget, "unit": label, "config": cfg,
                            "fpr_tune": mt["fpr"], "fpr_test": me["fpr"], "detection_test": me["tpr"],
                            "detection_lo": me["tpr_lo"], "detection_hi": me["tpr_hi"]})
    return out


def winners(records: list[dict]) -> dict[tuple[str, float], tuple[dict, dict | None]]:
    """Per (variant, budget): (best record, runner-up record or None)."""
    by: dict[tuple[str, float], list[dict]] = defaultdict(list)
    for r in records:
        by[(r["variant"], r["budget"])].append(r)
    out = {}
    for k, rs in by.items():
        rs = sorted(rs, key=lambda r: -r["detection_test"])
        out[k] = (rs[0], rs[1] if len(rs) > 1 else None)
    return out


def ci_overlap(a: dict, b: dict) -> bool:
    return not (a["detection_lo"] > b["detection_hi"] or b["detection_lo"] > a["detection_hi"])


def partial_auc(points: list[tuple[float, float]], fmax: float = PAUC_MAX) -> float:
    """Normalised area under the achievable step frontier over FPR in [0, fmax]: at FPR f the
    engine achieves the best detection among its points with FPR <= f (0 if none)."""
    pts = sorted((f, t) for f, t in points if f <= fmax)
    area, best, prev = 0.0, 0.0, 0.0
    for f, t in pts:
        area += best * (f - prev)
        best, prev = max(best, t), f
    area += best * (fmax - prev)
    return area / fmax


def pauc_table(rows: list[dict]) -> list[tuple[str, dict[str, float]]]:
    res = []
    for variant in ("pooled", "realistic"):
        g = variant_groups(rows, "test", variant)
        per_unit = {}
        for eng, label, cands in report_units():
            pts = [(g[k]["fpr"], g[k]["tpr"]) for c in cands
                   if (k := (eng, c, "pooled", "all")) in g and g[k]["tpr"] is not None]
            per_unit[label] = partial_auc(pts)
        res.append((variant, per_unit))
    return res


def preregistered_check(rows: list[dict], target: float = 0.01) -> list[tuple[str, str, str]]:
    """Regression anchor: the pre-registered nearest-FPR rule on the pooled variant must pick
    exactly what report_rq3 picks. Returns [(unit, pick via variant groups, pick via group())]."""
    vt, ve = variant_groups(rows, "tune", "pooled"), variant_groups(rows, "test", "pooled")
    gt, ge = group(rows, split="tune"), group(rows, split="test")
    out = []
    for eng, label, cands in report_units():
        a, b = select_point(vt, ve, eng, cands, target), select_point(gt, ge, eng, cands, target)
        out.append((label, a[0] if a else "-", b[0] if b else "-"))
    return out


def tgt(t: float) -> str:
    return f"{100 * t:g}%"


def render(records: list[dict], paucs, check) -> str:
    win = winners(records)
    by = {(r["variant"], r["budget"], r["unit"]): r for r in records}
    L = ["# RQ3 sensitivity: does the winner depend on the budget and the benign mix?", "",
         "**Exploratory, not pre-registered** (preregistration.md, Deviations). Generated by",
         "`scripts/report_sensitivity.py` from `results/metrics.csv`; no new WAF runs.", "",
         "**Rule (budget cap):** per engine, among its grid points whose **tune** FPR is at or under",
         "the budget, the one with the highest **test** detection (all 3,000 attacks, mean of 3",
         "seeds). This uses attack labels to choose, and attacks are not split, so it is an",
         "optimistic frontier. The optimism grows with grid size (32 points per CRS engine, 3 per",
         "open-appsec model, 2 for SafeLine), so it favours the CRS engines. An engine with no point",
         "under the budget is infeasible there (`-`).", "",
         "FPR definitions (\"benign mix\"):", ""]
    L += [f"- **{v}**: {d}" for v, (d, _s) in VARIANTS.items()]
    L += ["", "## Winner per budget and benign mix", "",
          "Cell: best engine and its test detection; `≈` = the runner-up's 95% Wilson CI overlaps",
          "(the lead is not clear at that budget).", "",
          "| Benign mix | " + " | ".join(tgt(t) for t in TARGETS) + " |",
          "|---|" + "---|" * len(TARGETS)]
    for v in VARIANTS:
        cells = []
        for t in TARGETS:
            w = win.get((v, t))
            if w is None:
                cells.append("-")
                continue
            best, second = w
            tie = f" ≈ {second['unit']}" if second and ci_overlap(best, second) else ""
            cells.append(f"{best['unit']} {pct(best['detection_test'], 1)}{tie}")
        L.append(f"| {v} | " + " | ".join(cells) + " |")
    L.append("")
    sig = lambda v: [(r["budget"], r["unit"], r["config"], r["detection_test"])  # noqa: E731
                     for r in records if r["variant"] == v]
    for v in VARIANTS:
        same = next((u for u in VARIANTS if u != v and list(VARIANTS).index(u) < list(VARIANTS).index(v)
                     and sig(u) == sig(v)), None)
        if same:
            L += [f"## {v}: {VARIANTS[v][0]}", "",
                  f"Identical selections to **{same}** at every budget (that source is the worst one for",
                  "every feasible engine), so the table is not repeated.", ""]
            continue
        L += [f"## {v}: {VARIANTS[v][0]}", "",
              "Cell: test detection (selected point; test FPR under this definition). Bold = best.", "",
              "| Budget | " + " | ".join(UNIT_ORDER) + " |", "|---|" + "---|" * len(UNIT_ORDER)]
        for t in TARGETS:
            cells = []
            best = win.get((v, t), (None, None))[0]
            for u in UNIT_ORDER:
                r = by.get((v, t, u))
                if r is None:
                    cells.append("-")
                    continue
                s = f"{pct(r['detection_test'], 1)} ({r['config']}; {pct(r['fpr_test'], 2)})"
                cells.append(f"**{s}**" if r is best else s)
            L.append(f"| {tgt(t)} | " + " | ".join(cells) + " |")
        L.append("")
    L += ["## Partial AUC over FPR 0-2% (test split, descriptive)", "",
          "Normalised area under each engine's achievable step frontier: at FPR f, the best",
          "detection among its grid points with test FPR <= f (0 below its lowest point). 1.0 would",
          "be 100% detection at 0% FPR. Uses test FPR and attack labels: a summary of the curve,",
          "not a selection rule.", "",
          "| Engine | " + " | ".join(f"pAUC ({v})" for v, _ in paucs) + " |",
          "|---|" + "---|" * len(paucs)]
    for u in UNIT_ORDER:
        L.append(f"| {u} | " + " | ".join(f"{p[u]:.3f}" for _v, p in paucs) + " |")
    L += ["", "## Consistency check", "",
          "The pre-registered nearest-FPR rule at 1%, run on this script's pooled FPR (rebuilt from",
          "per-source counts), must pick what `report_rq3.py` picks:", "",
          "| Unit | Pick here | Pick in report_rq3 | Match |", "|---|---|---|---|"]
    L += [f"| {u} | {a} | {b} | {'yes' if a == b else '**NO**'} |" for u, a, b in check]
    L.append("")
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--metrics", type=Path, default=ROOT / "results" / "metrics.csv")
    a = ap.parse_args(argv)
    rows = [r for r in load(a.metrics) if r["traffic"].replace("\\", "/").endswith("data/manifest.jsonl")]
    rows = dedupe_latest(rows)
    records = sweep(rows)
    check = preregistered_check(rows)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "sensitivity.md").write_text(render(records, pauc_table(rows), check), encoding="utf-8", newline="\n")
    with (OUT / "sensitivity.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(records[0]))
        w.writeheader()
        w.writerows(records)
    print("wrote results/rq3/sensitivity.md, sensitivity.csv")
    for (v, t), (best, second) in sorted(winners(records).items(), key=lambda kv: (list(VARIANTS).index(kv[0][0]), kv[0][1])):
        tie = f"  (~ {second['unit']} {pct(second['detection_test'], 1)})" if second and ci_overlap(best, second) else ""
        print(f"  {v:13s} {tgt(t):>6s}: {best['unit']} {pct(best['detection_test'], 1)} @ {pct(best['fpr_test'], 2)}{tie}")
    bad = [c for c in check if c[1] != c[2]]
    print("consistency check:", "OK" if not bad else f"MISMATCH {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
