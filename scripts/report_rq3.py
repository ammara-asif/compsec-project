"""Turn results/metrics.csv into the Phase 5 (RQ3) deliverables (plan.md Phase 5).

RQ3 is "robustness at equal cost": tune every engine to a common false-positive budget
(pooled benign FPR = 1%, preregistration.md Procedure §2), then compare detection. The
honesty rule (Procedure §4) is that the operating point is CHOSEN on the TUNE split and all
reported numbers come from the TEST split; the attack set is never used to choose a point.

Produces, under results/rq3/:
  matched_fpr.md / matched_fpr.csv  -- 5.3: each engine at its selected ~1%-FPR point. The
        point is picked on tune (FPR nearest 1%); detection + achieved FPR are reported on
        test, pooled and per attack type. Engines that can't reach +-0.5pp of 1% are flagged
        and compared at their nearest feasible point (Analysis rule 2) -- itself a finding.
  curve.md / fig_detection_vs_fpr.svg  -- 5.4: detection-vs-FPR over the WHOLE grid, all five
        engines on one axis (test split). The curve highest/leftmost is the more robust design.

Reads only committed, hashed inputs (metrics.csv); never touches a WAF. Run score.py first.
Reuses the seed-aggregation and SVG helpers from report_rq1.py, and the grid from phase5.py,
so there is one source of truth for each.

  python scripts/report_rq3.py
  python scripts/report_rq3.py --target 0.01 --metrics results/metrics.csv
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path

from report_rq1 import ci, dedupe_latest, group, load, pct
from phase5 import grid_for

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "rq3"
FEASIBLE_PP = 0.005   # within +-0.5 percentage points of target counts as "hit" (Analysis rule 2)


def grid_slugs(engine: str) -> list[str]:
    """The config slugs of this engine's pre-registered grid, in grid order (deduped)."""
    seen, out = set(), []
    for _assign, slug in grid_for(engine):
        if slug not in seen:
            seen.add(slug)
            out.append(slug)
    return out


def report_units() -> list[tuple[str, str, list[str]]]:
    """The things RQ3 reports one row (and one curve) for each: (engine, display label,
    candidate config slugs). open-appsec is reported as TWO configurations -- basic and
    advanced -- each tuned over its own 3 confidence levels, never pooled into one choice
    (preregistration.md Procedure §3). Every other engine is a single unit over its whole grid."""
    units: list[tuple[str, str, list[str]]] = [(e, e, grid_slugs(e))
                                                for e in ("modsec", "coraza", "naxsi", "safeline")]
    oa = grid_slugs("openappsec")
    units.append(("openappsec", "openappsec (basic)", [s for s in oa if s.startswith("basic-")]))
    units.append(("openappsec", "openappsec (advanced)", [s for s in oa if s.startswith("advanced-")]))
    return units


UNIT_ORDER = [label for _e, label, _s in report_units()]


def select_point(g_tune: dict, g_test: dict, engine: str, candidates: list[str], target: float):
    """Pick the grid point (from `candidates`) whose TUNE pooled FPR is closest to target;
    return (cfg, tune_m, test_m, achieved_on_target). Only points scored on BOTH splits count."""
    best = None
    for cfg in candidates:
        mt = g_tune.get((engine, cfg, "pooled", "all"))
        me = g_test.get((engine, cfg, "pooled", "all"))
        if not mt or not me or mt["fpr"] is None:
            continue
        dist = abs(mt["fpr"] - target)
        # tie-break: nearer FPR first, then higher tune detection
        key = (round(dist, 12), -(mt["tpr"] or 0))
        if best is None or key < best[0]:
            best = (key, cfg, mt, me)
    if best is None:
        return None
    _key, cfg, mt, me = best
    return cfg, mt, me, abs(mt["fpr"] - target) <= FEASIBLE_PP


# ----------------------------------------------------------------- 5.3 matched-FPR table
def matched_fpr(rows: list[dict], target: float) -> tuple[str, list[dict]]:
    g_tune = group(rows, split="tune")
    g_test = group(rows, split="test")
    tgt = pct(target, 1)
    lines = [f"# RQ3 - detection at a matched false-positive budget (plan.md 5.3)", "",
             f"Target pooled benign FPR = **{tgt}**. For each engine the operating point is chosen",
             "on the **tune** split (FPR nearest the target); detection and the achieved FPR below",
             "are from the held-out **test** split (preregistration.md Procedure §4). Detection =",
             "TPR = TP/(TP+FN); 95% Wilson intervals from the seed-1 run. An engine whose nearest",
             f"feasible FPR is more than 0.5pp from {tgt} is flagged and compared at that nearest",
             "point (Analysis rule 2) - itself a reportable finding.", "",
             "| Engine | Selected point | FPR test % (tune) | Detection test % [95% CI] | "
             "SQLi % | XSS % | Hit ~target? |", "|---|---|---|---|---|---|---|"]
    csv_rows = []
    for eng, label, candidates in report_units():
        sel = select_point(g_tune, g_test, eng, candidates, target)
        if sel is None:
            lines.append(f"| {label} | _no scored grid point_ | | | | | |")
            continue
        cfg, mt, me, hit = sel
        sqli = g_test.get((eng, cfg, "attack_type", "sqli"))
        xss = g_test.get((eng, cfg, "attack_type", "xss"))
        hit_s = "yes" if hit else f"**no** (nearest {pct(mt['fpr'],2)} on tune)"
        lines.append(
            f"| {label} | {cfg} | {pct(me['fpr'],3)} ({pct(mt['fpr'],3)}) "
            f"| {pct(me['tpr'])}{ci(me['tpr_lo'], me['tpr_hi'])} "
            f"| {pct(sqli['tpr']) if sqli else '-'} | {pct(xss['tpr']) if xss else '-'} | {hit_s} |")
        csv_rows.append({"engine": label, "selected_config": cfg, "target_fpr": target,
                         "fpr_tune": mt["fpr"], "fpr_test": me["fpr"], "detection_test": me["tpr"],
                         "detection_test_lo": me["tpr_lo"], "detection_test_hi": me["tpr_hi"],
                         "sqli_test": sqli["tpr"] if sqli else None,
                         "xss_test": xss["tpr"] if xss else None,
                         "hit_target_within_0.5pp": hit, "n_seeds": me["n_seeds"]})
    lines += ["",
              "**Reading it:** at the same false-alarm budget, the engine with the highest",
              "detection is the more robust design at that cost. Per-class columns show where the",
              "advantage comes from (SQLi is the harder class in RQ1).", ""]
    return "\n".join(lines) + "\n", csv_rows


# ----------------------------------------------------------------- 5.4 detection-vs-FPR curve
COLOURS = {"modsec": "#4c72b0", "coraza": "#dd8452", "naxsi": "#55a868", "safeline": "#c44e52",
           "openappsec (basic)": "#8172b3", "openappsec (advanced)": "#937860"}


def curve_points(rows: list[dict]) -> dict[str, list[tuple[float, float, str]]]:
    """Per reporting unit, the (fpr_test, detection_test, cfg) of every scored grid point."""
    g_test = group(rows, split="test")
    curves: dict[str, list[tuple[float, float, str]]] = defaultdict(list)
    for eng, label, candidates in report_units():
        for cfg in candidates:
            m = g_test.get((eng, cfg, "pooled", "all"))
            if m and m["fpr"] is not None and m["tpr"] is not None:
                curves[label].append((m["fpr"], m["tpr"], cfg))
    return curves


def svg_curve(curves: dict[str, list[tuple[float, float, str]]], title: str,
              target: float, w=680, h=440) -> str:
    """Detection-vs-FPR scatter for all engines (stdlib SVG, no deps). Points of one engine are
    joined in FPR order to trace its achievable frontier; a vertical line marks the FPR target."""
    pad_l, pad_b, pad_t, pad_r = 70, 55, 40, 110
    pw, ph = w - pad_l - pad_r, h - pad_b - pad_t
    fprs = [f for pts in curves.values() for f, _, _ in pts]
    xmax = max(fprs + [target * 2, 0.02]) * 1.08
    def X(f): return pad_l + pw * (f / xmax)
    def Y(t): return pad_t + ph * (1 - t)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
             f'font-family="sans-serif" viewBox="0 0 {w} {h}"><rect width="{w}" height="{h}" fill="white"/>',
             f'<text x="{(pad_l+pad_l+pw)/2}" y="22" font-size="15" text-anchor="middle" fill="#111">{title}</text>',
             f'<line x1="{pad_l}" y1="{pad_t+ph}" x2="{pad_l+pw}" y2="{pad_t+ph}" stroke="#888"/>',
             f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t+ph}" stroke="#888"/>',
             f'<text x="{pad_l+pw/2}" y="{h-12}" font-size="12" text-anchor="middle">False Positive Rate (test)</text>',
             f'<text x="18" y="{pad_t+ph/2}" font-size="12" text-anchor="middle" '
             f'transform="rotate(-90 18 {pad_t+ph/2})">Detection rate (test)</text>']
    # FPR target guide line
    parts.append(f'<line x1="{X(target):.1f}" y1="{pad_t}" x2="{X(target):.1f}" y2="{pad_t+ph}" '
                 f'stroke="#bbb" stroke-dasharray="4 3"/>'
                 f'<text x="{X(target)+3:.1f}" y="{pad_t+12}" font-size="10" fill="#999">FPR={pct(target,0)}</text>')
    for t in (0, 0.25, 0.5, 0.75, 1.0):
        parts.append(f'<text x="{pad_l-8}" y="{Y(t)+4:.1f}" font-size="10" text-anchor="end">{int(t*100)}%</text>'
                     f'<line x1="{pad_l}" y1="{Y(t):.1f}" x2="{pad_l+pw}" y2="{Y(t):.1f}" stroke="#eee"/>')
    for i, f in enumerate([0, xmax/2, xmax]):
        parts.append(f'<text x="{X(f):.1f}" y="{pad_t+ph+16:.1f}" font-size="10" text-anchor="middle">{100*f:.1f}%</text>')
    legend_y = pad_t + 6
    for eng in UNIT_ORDER:
        pts = sorted(curves.get(eng, []))
        col = COLOURS.get(eng, "#555")
        if pts:
            path = " ".join(f"{X(f):.1f},{Y(t):.1f}" for f, t, _ in pts)
            parts.append(f'<polyline points="{path}" fill="none" stroke="{col}" stroke-width="1.5" opacity="0.8"/>')
            for f, t, _ in pts:
                parts.append(f'<circle cx="{X(f):.1f}" cy="{Y(t):.1f}" r="3.2" fill="{col}"/>')
        # legend row (always, so missing engines are visibly absent)
        parts.append(f'<rect x="{pad_l+pw+14}" y="{legend_y-9}" width="10" height="10" fill="{col}"/>'
                     f'<text x="{pad_l+pw+28}" y="{legend_y}" font-size="11" fill="#222">{eng}{"" if pts else " (none)"}</text>')
        legend_y += 18
    return "".join(parts) + "</svg>"


def curve_report(curves: dict, target: float) -> str:
    lines = ["# RQ3 - detection-vs-FPR curves (plan.md 5.4)", "",
             "Every scored grid point, test split, all engines on one axis. Each engine's points",
             "are joined in FPR order to show its achievable detection/FPR frontier. The frontier",
             "that sits highest and leftmost is the more robust design; this subsumes the single",
             f"matched-{pct(target,0)} comparison in matched_fpr.md. See fig_detection_vs_fpr.svg.", "",
             "| Engine | Grid points scored | FPR range % | Detection range % |",
             "|---|---|---|---|"]
    for eng in UNIT_ORDER:
        pts = curves.get(eng, [])
        if not pts:
            lines.append(f"| {eng} | 0 | - | - |")
            continue
        fs = [f for f, _, _ in pts]
        ts = [t for _, t, _ in pts]
        lines.append(f"| {eng} | {len(pts)} | {pct(min(fs),2)}-{pct(max(fs),2)} "
                     f"| {pct(min(ts),1)}-{pct(max(ts),1)} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--metrics", type=Path, default=ROOT / "results" / "metrics.csv")
    ap.add_argument("--target", type=float, default=0.01, help="target pooled benign FPR (default 0.01)")
    a = ap.parse_args(argv)

    rows = load(a.metrics)
    rows = [r for r in rows if r["traffic"].replace("\\", "/").endswith("data/manifest.jsonl")]
    if not rows:
        raise SystemExit("no runs over data/manifest.jsonl in the metrics file.")
    if not any(r["split"] in ("tune", "test") for r in rows):
        raise SystemExit("metrics.csv has no tune/test split rows - re-run score.py with a current split.json.")
    rows = dedupe_latest(rows)
    OUT.mkdir(parents=True, exist_ok=True)

    table_md, table_csv = matched_fpr(rows, a.target)
    (OUT / "matched_fpr.md").write_text(table_md, encoding="utf-8", newline="\n")
    with (OUT / "matched_fpr.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["engine", "selected_config", "target_fpr", "fpr_tune",
                                          "fpr_test", "detection_test", "detection_test_lo",
                                          "detection_test_hi", "sqli_test", "xss_test",
                                          "hit_target_within_0.5pp", "n_seeds"])
        w.writeheader()
        w.writerows(table_csv)

    curves = curve_points(rows)
    (OUT / "curve.md").write_text(curve_report(curves, a.target), encoding="utf-8", newline="\n")
    (OUT / "fig_detection_vs_fpr.svg").write_text(
        svg_curve(curves, f"Detection vs FPR - matched-cost comparison (target {pct(a.target,0)})", a.target),
        encoding="utf-8", newline="\n")

    made = [p.name for p in sorted(OUT.iterdir()) if p.is_file()]
    print(f"wrote results/rq3/: {', '.join(made)}")
    n_grid = {e: len(curves.get(e, [])) for e in UNIT_ORDER}
    print(f"grid points scored per engine (test split): {n_grid}")
    print("NOTE: table/curves fill in as the sweep completes; re-run after each phase5.py batch.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
