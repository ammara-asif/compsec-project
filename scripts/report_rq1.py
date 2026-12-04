"""Turn results/metrics.csv into the Phase 4 (RQ1) deliverables (plan.md Phase 4).

Produces, under results/rq1/:
  baseline.md / baseline.csv   -- 4.1: every engine at its default; detection rate + FPR,
                                   pooled and broken down by attack type and benign source.
  reconciliation.md            -- 4.2: ONE run (ModSecurity default) scored under the rival
                                   definitions people publish (FPR vs FDR vs accuracy) and
                                   across benign sources -- the "18%-95%" effect, on our data.
  fig1_reconciliation.svg      -- the Figure 1 bar chart for 4.2 (stdlib SVG, no deps).
  pl_sweep.md / pl_sweep.csv   -- 4.3: CRS engines across PL1..PL4; detection/FPR trade-off.
  fig2_detection_vs_fpr.svg    -- detection-vs-FPR scatter for the PL sweep (sets up RQ3).

Reads only committed, hashed inputs: it never touches a WAF. Run `score.py` first.

  python scripts/report_rq1.py
  python scripts/report_rq1.py --metrics results/metrics.csv
"""
from __future__ import annotations

import argparse
import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "rq1"

# Each engine's vendor-default operating point, as the config slug run.py writes.
DEFAULT_CONFIG = {
    "modsec": ("pl1-t5",),
    "coraza": ("pl1-t5",),
    "naxsi": ("t8",),
    "safeline": ("sqli-default_xss-default",),
    "openappsec": ("basic-high", "advanced-high"),   # both reported (prereg)
}
ENGINE_ORDER = ["modsec", "coraza", "naxsi", "safeline", "openappsec"]
PL_CONFIGS = ["pl1-t5", "pl2-t5", "pl3-t5", "pl4-t5"]


def load(metrics: Path) -> list[dict]:
    if not metrics.exists():
        raise SystemExit(f"{metrics} not found - run scripts/score.py first.")
    with metrics.open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def fnum(s: str):
    if s == "" or s is None:
        return None
    try:
        return float(s)
    except ValueError:
        return s


def dedupe_latest(rows: list[dict]) -> list[dict]:
    """Keep only the latest run per (engine, config, seed). run_ids start with a UTC timestamp,
    so the lexicographically largest is the newest. Earlier same-seed runs (re-runs after an
    abort, accidental duplicates) must not be averaged in as if they were extra seeds."""
    latest: dict[tuple, str] = {}
    for r in rows:
        k = (r["engine"], r["config"], r["seed"])
        if r["run_id"] > latest.get(k, ""):
            latest[k] = r["run_id"]
    keep = set(latest.values())
    return [r for r in rows if r["run_id"] in keep]


def agg_seeds(rows: list[dict]) -> dict:
    """Combine one cell (same engine/config/split/scope/slice) across seeds.

    Point estimates = mean over seeds. Counts and the 95% Wilson CI come from ONE
    representative run (the lowest seed), because every seed replays the same requests:
    pooling counts would treat repeats as independent (CI far too narrow), and averaging
    CI bounds has no statistical meaning. Seed-to-seed variation is reported as a range and
    an `identical` flag instead."""
    def mean_of(col):
        xs = [fnum(r[col]) for r in rows if fnum(r[col]) is not None]
        return statistics.fmean(xs) if xs else None
    rows = sorted(rows, key=lambda r: int(r["seed"]))
    rep = rows[0]
    tprs = [fnum(r["tpr"]) for r in rows if fnum(r["tpr"]) is not None]
    fprs = [fnum(r["fpr"]) for r in rows if fnum(r["fpr"]) is not None]
    counts = {(r["tp"], r["fp"], r["tn"], r["fn"], r["errors"]) for r in rows}
    return {
        "n_seeds": len(rows), "seeds": ",".join(r["seed"] for r in rows),
        "run_id": rep["run_id"],          # the representative (lowest-seed) run, for raw-log lookups
        "identical": len(counts) == 1,
        "tpr": mean_of("tpr"), "tpr_lo": fnum(rep["tpr_lo"]), "tpr_hi": fnum(rep["tpr_hi"]),
        "tpr_range": (min(tprs), max(tprs)) if tprs else None,
        "fpr": mean_of("fpr"), "fpr_lo": fnum(rep["fpr_lo"]), "fpr_hi": fnum(rep["fpr_hi"]),
        "fpr_range": (min(fprs), max(fprs)) if fprs else None,
        "fdr": mean_of("fdr"), "precision": mean_of("precision"), "accuracy": mean_of("accuracy"),
        "n": rep["n"], "tp": rep["tp"], "fp": rep["fp"], "tn": rep["tn"],
        "fn": rep["fn"], "errors": rep["errors"], "err_rate": max(fnum(r["err_rate"]) or 0 for r in rows),
        "flag": any(r["flag_high_error"] == "1" for r in rows),
    }


def group(rows: list[dict], **where) -> dict[tuple, dict]:
    """Group rows matching `where` by (engine, config, scope, slice), aggregated across seeds."""
    buckets: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        if all(r.get(k) == v for k, v in where.items()):
            buckets[(r["engine"], r["config"], r["scope"], r["slice"])].append(r)
    return {k: agg_seeds(v) for k, v in buckets.items()}


def pct(x, nd=2):
    return "-" if x is None else f"{100 * x:.{nd}f}%"


def ci(lo, hi, nd=2):
    if lo is None or hi is None:
        return ""
    return f" [{100*lo:.{nd}f},{100*hi:.{nd}f}]"


def seeds_note(m: dict) -> str:
    if m["n_seeds"] == 1:
        return "1"
    if m["identical"]:
        return f"{m['n_seeds']} (identical)"
    lo, hi = m["tpr_range"] or (None, None)
    flo, fhi = m["fpr_range"] or (None, None)
    return f"{m['n_seeds']} (det {pct(lo)}–{pct(hi)}, FPR {pct(flo,3)}–{pct(fhi,3)})"


# ----------------------------------------------------------------- 4.1 baseline
def baseline(rows: list[dict]) -> tuple[str, list[dict]]:
    g = group(rows, split="all")
    lines = ["# RQ1 - baseline at vendor defaults (plan.md 4.1)", "",
             "Detection rate = TPR = TP/(TP+FN). FPR = FP/(FP+TN). Both over the full frozen",
             "corpus; 95% Wilson intervals in brackets (from the seed-1 run: every seed replays",
             "the same requests). Values are means over seeds; the Seeds column says how many",
             "seeds ran and whether their verdict counts were identical. Each engine at its",
             "default operating point; open-appsec reported for both models (preregistration.md).", "",
             "## Pooled", "",
             "| Engine | Config | Detection % [95% CI] | FPR % [95% CI] | Err % | n | Seeds |",
             "|---|---|---|---|---|---|---|"]
    csv_rows = []
    for eng in ENGINE_ORDER:
        for cfg in DEFAULT_CONFIG.get(eng, ()):
            m = g.get((eng, cfg, "pooled", "all"))
            if not m:
                lines.append(f"| {eng} | {cfg} | _no run_ | | | | |")
                continue
            flag = "  **HIGH-ERROR**" if m["flag"] else ""
            lines.append(f"| {eng} | {cfg} | {pct(m['tpr'])}{ci(m['tpr_lo'], m['tpr_hi'])} "
                         f"| {pct(m['fpr'],3)}{ci(m['fpr_lo'], m['fpr_hi'],3)} "
                         f"| {pct(m['err_rate'],2)}{flag} | {m['n']} | {seeds_note(m)} |")
            csv_rows.append({"engine": eng, "config": cfg, "scope": "pooled", "slice": "all",
                             "detection": m["tpr"], "fpr": m["fpr"], "fdr": m["fdr"],
                             "accuracy": m["accuracy"], "err_rate": m["err_rate"], "n": m["n"],
                             "n_seeds": m["n_seeds"], "identical_across_seeds": m["identical"]})

    for scope, title, slices in [("attack_type", "By attack type (detection rate)", ["sqli", "xss"]),
                                 ("benign_source", "By benign source (FPR)", None)]:
        lines += ["", f"## {title}", ""]
        names = slices or sorted({k[3] for k in g if k[2] == scope})
        head = "| Engine | Config | " + " | ".join(names) + " |"
        lines += [head, "|" + "---|" * (len(names) + 2)]
        for eng in ENGINE_ORDER:
            for cfg in DEFAULT_CONFIG.get(eng, ()):
                cells = []
                for nm in names:
                    m = g.get((eng, cfg, scope, nm))
                    if not m:
                        cells.append("-")
                    elif scope == "attack_type":
                        cells.append(pct(m["tpr"]))
                    else:
                        cells.append(pct(m["fpr"], 3))
                    if m:
                        csv_rows.append({"engine": eng, "config": cfg, "scope": scope, "slice": nm,
                                         "detection": m["tpr"], "fpr": m["fpr"], "fdr": m["fdr"],
                                         "accuracy": m["accuracy"], "err_rate": m["err_rate"],
                                         "n": m["n"]})
                if any(c != "-" for c in cells):
                    lines.append(f"| {eng} | {cfg} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n", csv_rows


# ----------------------------------------------------------------- 4.2 reconciliation
def reconciliation(rows: list[dict]) -> tuple[str, list[tuple[str, float]], list[tuple[str, float]]]:
    g = group(rows, split="all")
    m = g.get(("modsec", "pl1-t5", "pooled", "all"))
    lines = ["# RQ1 - metric reconciliation (plan.md 4.2)", "",
             "The SAME ModSecurity default run, scored the different ways people publish. The",
             "headline 'error' number swings wildly with the definition and the benign dataset -",
             "which is exactly why published figures range so widely. Figure 1 is the picture.", ""]
    headline: list[tuple[str, float]] = []
    if not m:
        return "\n".join(lines) + "\n_no ModSecurity default run yet._\n", [], []
    rec = [("Detection rate (TPR)", m["tpr"]),
           ("False Positive Rate (FP/(FP+TN))", m["fpr"]),
           ("False Discovery Rate (FP/(FP+TP))", m["fdr"]),
           ("Precision (TP/(TP+FP))", m["precision"]),
           ("Accuracy ((TP+TN)/all)", m["accuracy"])]
    lines += ["| Metric (same run) | Value |", "|---|---|"]
    for name, v in rec:
        lines.append(f"| {name} | {pct(v,2)} |")
    lines += ["",
              f"Confusion: TP {m['tp']}  FP {m['fp']}  TN {m['tn']}  FN {m['fn']}  "
              f"errors {m['errors']} (n={m['n']}).", "",
              "## FPR vs FDR - the headline swing", "",
              f"On this run, the FPR is **{pct(m['fpr'],2)}** but the FDR is **{pct(m['fdr'],2)}**: "
              "the same false positives, two very different numbers. Accuracy on the imbalanced "
              f"corpus reads **{pct(m['accuracy'],2)}**, flattering the engine further.", ""]
    headline = [("FPR", m["fpr"]), ("FDR", m["fdr"]), ("1 - Accuracy", 1 - m["accuracy"] if m["accuracy"] is not None else None)]

    by_src: list[tuple[str, float]] = []
    lines += ["## Same engine, different benign set -> different FPR", "",
              "| Benign source | FPR % |", "|---|---|"]
    for nm in sorted({k[3] for k in g if k[2] == "benign_source" and k[0] == "modsec" and k[1] == "pl1-t5"}):
        mm = g.get(("modsec", "pl1-t5", "benign_source", nm))
        if mm and mm["fpr"] is not None:
            lines.append(f"| {nm} | {pct(mm['fpr'],3)} |")
            by_src.append((nm, mm["fpr"]))
    return "\n".join(lines) + "\n", [(n, v) for n, v in headline if v is not None], by_src


# ----------------------------------------------------------------- 4.3 PL sweep
def pl_sweep(rows: list[dict]) -> tuple[str, list[dict], dict[str, list[tuple[float, float]]]]:
    g = group(rows, split="all")
    lines = ["# RQ1 - CRS paranoia-level sweep (plan.md 4.3)", "",
             "ModSecurity and Coraza run the same CRS; here each is swept PL1->PL4 at the default",
             "anomaly threshold. Higher PL = stricter = more detection and more false positives.",
             "This trade-off is what RQ3 then matches across all engines.", "",
             "| Engine | PL | Detection % | FPR % | n |", "|---|---|---|---|---|"]
    csv_rows, curves = [], defaultdict(list)
    for eng in ["modsec", "coraza"]:
        for cfg in PL_CONFIGS:
            m = g.get((eng, cfg, "pooled", "all"))
            if not m:
                continue
            pl = cfg[2]
            lines.append(f"| {eng} | {pl} | {pct(m['tpr'])} | {pct(m['fpr'],3)} | {m['n']} |")
            csv_rows.append({"engine": eng, "pl": pl, "detection": m["tpr"], "fpr": m["fpr"],
                             "n": m["n"]})
            if m["fpr"] is not None and m["tpr"] is not None:
                curves[eng].append((m["fpr"], m["tpr"]))
    return "\n".join(lines) + "\n", csv_rows, curves


# ----------------------------------------------------------------- tiny stdlib SVG
def svg_bars(pairs: list[tuple[str, float]], title: str, w=520, h=300) -> str:
    pad_l, pad_b, pad_t = 60, 60, 40
    plot_h = h - pad_b - pad_t
    bw = (w - pad_l - 20) / max(len(pairs), 1)
    mx = max((v for _, v in pairs), default=1) or 1
    mx = max(mx, 0.0001)
    bars = []
    for i, (name, v) in enumerate(pairs):
        bh = plot_h * (v / mx)
        x = pad_l + i * bw + bw * 0.15
        y = pad_t + plot_h - bh
        bars.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw*0.7:.1f}" height="{bh:.1f}" '
                    f'fill="#4c72b0"/>'
                    f'<text x="{x+bw*0.35:.1f}" y="{y-6:.1f}" font-size="12" text-anchor="middle" '
                    f'fill="#222">{100*v:.1f}%</text>'
                    f'<text x="{x+bw*0.35:.1f}" y="{pad_t+plot_h+18:.1f}" font-size="11" '
                    f'text-anchor="middle" fill="#222">{name}</text>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'font-family="sans-serif" viewBox="0 0 {w} {h}">'
            f'<rect width="{w}" height="{h}" fill="white"/>'
            f'<text x="{w/2}" y="24" font-size="15" text-anchor="middle" fill="#111">{title}</text>'
            f'<line x1="{pad_l}" y1="{pad_t+plot_h}" x2="{w-20}" y2="{pad_t+plot_h}" stroke="#888"/>'
            f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t+plot_h}" stroke="#888"/>'
            + "".join(bars) + "</svg>")


def svg_scatter(curves: dict[str, list[tuple[float, float]]], title: str, w=560, h=380) -> str:
    pad_l, pad_b, pad_t, pad_r = 70, 55, 40, 20
    pw, ph = w - pad_l - pad_r, h - pad_b - pad_t
    colours = {"modsec": "#4c72b0", "coraza": "#dd8452"}
    fprs = [f for pts in curves.values() for f, _ in pts]
    xmax = max(fprs + [0.01]) * 1.1
    def X(f): return pad_l + pw * (f / xmax)
    def Y(t): return pad_t + ph * (1 - t)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
             f'font-family="sans-serif" viewBox="0 0 {w} {h}"><rect width="{w}" height="{h}" fill="white"/>',
             f'<text x="{w/2}" y="22" font-size="15" text-anchor="middle" fill="#111">{title}</text>',
             f'<line x1="{pad_l}" y1="{pad_t+ph}" x2="{pad_l+pw}" y2="{pad_t+ph}" stroke="#888"/>',
             f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t+ph}" stroke="#888"/>',
             f'<text x="{pad_l+pw/2}" y="{h-12}" font-size="12" text-anchor="middle">False Positive Rate</text>',
             f'<text x="18" y="{pad_t+ph/2}" font-size="12" text-anchor="middle" '
             f'transform="rotate(-90 18 {pad_t+ph/2})">Detection rate</text>']
    for t in (0, 0.25, 0.5, 0.75, 1.0):
        parts.append(f'<text x="{pad_l-8}" y="{Y(t)+4:.1f}" font-size="10" text-anchor="end">{int(t*100)}%</text>')
    for eng, pts in curves.items():
        pts = sorted(pts)
        col = colours.get(eng, "#555")
        path = " ".join(f"{X(f):.1f},{Y(t):.1f}" for f, t in pts)
        parts.append(f'<polyline points="{path}" fill="none" stroke="{col}" stroke-width="2"/>')
        for f, t in pts:
            parts.append(f'<circle cx="{X(f):.1f}" cy="{Y(t):.1f}" r="4" fill="{col}"/>')
        parts.append(f'<text x="{X(pts[-1][0])+6:.1f}" y="{Y(pts[-1][1]):.1f}" font-size="11" fill="{col}">{eng}</text>')
    return "".join(parts) + "</svg>"


# ----------------------------------------------------------------- cross-machine check
CROSSCHECK_IN = OUT / "crosscheck_teammate.csv"
COUNT_COLS = ("tp", "fp", "tn", "fn", "errors")


def crosscheck(rows: list[dict], ref_path: Path) -> str:
    """Compare an independent machine's runs (frozen copy of their split=all rows) with ours,
    per (engine, config, seed, scope, slice). Deterministic engines on the same frozen
    traffic must give IDENTICAL counts on any machine: a reproducibility result."""
    with ref_path.open(encoding="utf-8") as f:
        ref = list(csv.DictReader(f))
    ours = {(r["engine"], r["config"], r["seed"], r["scope"], r["slice"]): r
            for r in rows if r["split"] == "all"}
    lines = ["# Cross-machine reproducibility check", "",
             f"Reference: `{ref_path.name}` (the teammate's runs on a different laptop, frozen from",
             "commit `c5c4ded`, full-corpus rows only). Ours: the same engine/config/seed on this",
             "machine. Counts must match exactly for deterministic engines.", "",
             "| Engine | Config | Seed | Slices compared | Identical | Differences |",
             "|---|---|---|---|---|---|"]
    by_cfg: dict[tuple, list] = defaultdict(list)
    for r in ref:
        by_cfg[(r["engine"], r["config"], r["seed"])].append(r)
    total_bad = 0
    for (eng, cfg, seed), refs in sorted(by_cfg.items()):
        diffs, compared = [], 0
        for r in refs:
            o = ours.get((eng, cfg, seed, r["scope"], r["slice"]))
            if o is None:
                continue
            compared += 1
            d = {c: (r[c], o[c]) for c in COUNT_COLS if r[c] != o[c]}
            if d:
                diffs.append(f"{r['scope']}/{r['slice']}: " +
                             ", ".join(f"{c} {a}→{b}" for c, (a, b) in d.items()))
        total_bad += len(diffs)
        status = "_not run here yet_" if compared == 0 else ("yes" if not diffs else "**NO**")
        lines.append(f"| {eng} | {cfg} | {seed} | {compared}/{len(refs)} | {status} | "
                     f"{'; '.join(diffs) if diffs else ''} |")
    lines += ["", f"**Result:** {'all compared slices identical' if total_bad == 0 else f'{total_bad} slice(s) differ'}."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--metrics", type=Path, default=ROOT / "results" / "metrics.csv")
    a = ap.parse_args(argv)
    rows = load(a.metrics)
    # RQ1 is defined over the frozen manifest only. Drop sanity/dev runs on other traffic
    # files so a 20-record smoke test can never be averaged into a baseline cell.
    rows = [r for r in rows if r["traffic"].replace("\\", "/").endswith("data/manifest.jsonl")]
    if not rows:
        raise SystemExit("no runs over data/manifest.jsonl in the metrics file.")
    rows = dedupe_latest(rows)
    OUT.mkdir(parents=True, exist_ok=True)

    base_md, base_csv = baseline(rows)
    (OUT / "baseline.md").write_text(base_md, encoding="utf-8", newline="\n")
    with (OUT / "baseline.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["engine", "config", "scope", "slice", "detection",
                                          "fpr", "fdr", "accuracy", "err_rate", "n",
                                          "n_seeds", "identical_across_seeds"])
        w.writeheader()
        w.writerows(base_csv)

    if CROSSCHECK_IN.exists():
        (OUT / "crosscheck.md").write_text(crosscheck(rows, CROSSCHECK_IN), encoding="utf-8", newline="\n")

    rec_md, headline, by_src = reconciliation(rows)
    (OUT / "reconciliation.md").write_text(rec_md, encoding="utf-8", newline="\n")
    if headline:
        (OUT / "fig1_reconciliation.svg").write_text(
            svg_bars(headline, "Fig 1: one ModSecurity run, three headline numbers"),
            encoding="utf-8", newline="\n")

    sweep_md, sweep_csv, curves = pl_sweep(rows)
    (OUT / "pl_sweep.md").write_text(sweep_md, encoding="utf-8", newline="\n")
    with (OUT / "pl_sweep.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["engine", "pl", "detection", "fpr", "n"])
        w.writeheader()
        w.writerows(sweep_csv)
    if any(curves.values()):
        (OUT / "fig2_detection_vs_fpr.svg").write_text(
            svg_scatter(curves, "Detection vs FPR - CRS paranoia sweep"),
            encoding="utf-8", newline="\n")

    made = [p.name for p in sorted(OUT.iterdir()) if p.is_file()]
    print(f"wrote results/rq1/: {', '.join(made)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
