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
        Also: per-benign-source FPR at the selected points, and a clearly labelled POST-HOC
        "best point within +-0.5pp" table (optimistic; exposes dominated nearest-FPR picks).
  paired_tests.md  -- Analysis rule 3: exact McNemar on paired per-request verdicts (seed-1
        runs, test split) between every pair of selected points, Holm-corrected, for attacks
        and for test benign. Needs the raw logs (results/raw/<run_id>.jsonl, git-ignored);
        points whose log is not on this machine are listed instead of tested.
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
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

from metrics import final_verdicts
from report_rq1 import ci, dedupe_latest, group, load, pct
from phase5 import grid_for
from traffic_schema import MANIFEST, read_jsonl

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "rq3"
RAW = ROOT / "results" / "raw"
SPLIT = ROOT / "data" / "split.json"
SOURCES = ("csic2010-benign", "handauthored", "nasa-benign")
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
    """PRE-REGISTERED rule: pick the grid point (from `candidates`) whose TUNE pooled benign FPR
    is closest to target; return (cfg, tune_m, test_m, achieved_on_target). Only points scored
    on BOTH splits count.

    The choice uses benign data only (Procedure §4: the attack set is never used to choose an
    operating point). Ties: the lower tune FPR (the more conservative point), then grid order.
    An earlier version broke ties on detection, which used the attack labels."""
    best = None
    for idx, cfg in enumerate(candidates):
        mt = g_tune.get((engine, cfg, "pooled", "all"))
        me = g_test.get((engine, cfg, "pooled", "all"))
        if not mt or not me or mt["fpr"] is None:
            continue
        key = (round(abs(mt["fpr"] - target), 12), round(mt["fpr"], 12), idx)
        if best is None or key < best[0]:
            best = (key, cfg, mt, me)
    if best is None:
        return None
    _key, cfg, mt, me = best
    return cfg, mt, me, abs(mt["fpr"] - target) <= FEASIBLE_PP


def select_best_within(g_tune: dict, g_test: dict, engine: str, candidates: list[str], target: float):
    """POST-HOC, NOT pre-registered: among points whose TUNE FPR is within +-0.5pp of target,
    the one with the highest detection. It looks at attack labels to choose, and detection is
    then read on the same attacks (attacks are not split), so it is an optimistic upper bound:
    "the best this engine's grid offers inside the budget". It exposes dominated choices made by
    the nearest-FPR rule on a coarse grid. Returns (cfg, tune_m, test_m) or None."""
    best = None
    for idx, cfg in enumerate(candidates):
        mt = g_tune.get((engine, cfg, "pooled", "all"))
        me = g_test.get((engine, cfg, "pooled", "all"))
        if not mt or not me or mt["fpr"] is None or abs(mt["fpr"] - target) > FEASIBLE_PP:
            continue
        key = (-(me["tpr"] or 0), round(mt["fpr"], 12), idx)
        if best is None or key < best[0]:
            best = (key, cfg, mt, me)
    return None if best is None else best[1:]


# ----------------------------------------------------------------- McNemar + Holm (Analysis rule 3)
def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value: binomial test of b vs c discordant pairs at p=0.5."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(min(b, c) + 1))
    return min(1.0, 2 * tail / 2 ** n)


def holm(pvals: list[float]) -> list[float]:
    """Holm-Bonferroni adjusted p-values, returned in the input order."""
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    adj, running = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvals[i]))
        adj[i] = running
    return adj


def local_run_for(run_id: str) -> str | None:
    """A run with the same engine/config/seed as `run_id` whose raw log is on this machine.

    Raw logs are git-ignored, so runs made on another machine have only their meta here. The
    preferred run is `run_id` itself; otherwise the latest other COMPLETE run of the same
    (engine, config, seed) on the frozen manifest with a local log (for the deterministic
    engines it has identical counts; for open-appsec it is another valid seed-1 sample)."""
    if (RAW / f"{run_id}.jsonl").exists():
        return run_id
    suffix = run_id.split("_", 1)[1]                  # "<engine>_<config>_s<seed>"
    for meta in sorted(RAW.glob(f"*_{suffix}.meta.json"), reverse=True):
        m = json.loads(meta.read_text(encoding="utf-8"))
        rid = m["run_id"]
        if (m.get("status") == "complete" and rid.split("_", 1)[1] == suffix
                and m["traffic"].replace("\\", "/").endswith("data/manifest.jsonl")
                and (RAW / f"{rid}.jsonl").exists()):
            return rid
    return None


def load_verdicts(run_id: str) -> dict[str, str]:
    rows = [json.loads(l) for l in (RAW / f"{run_id}.jsonl").read_text(encoding="utf-8").splitlines() if l]
    return {i: r["verdict"] for i, r in final_verdicts(rows).items()}


def paired_tests(selected: list[tuple[str, str, str]], test_ids: dict[str, str]) -> str:
    """McNemar on paired per-request verdicts between every pair of selected points (seed-1 runs),
    test split, Holm-corrected across pairs. Two families: attacks (detection) and test-split
    benign (false positives). `selected` = [(label, cfg, run_id)]; `test_ids` = id -> class."""
    lines = ["## Paired comparison: McNemar + Holm (Analysis rule 3)", "",
             "Per-request verdicts of the seed-1 run at each selected point, test split. For each",
             "pair, b = requests only the first engine got right, c = only the second; exact",
             "two-sided McNemar, Holm-corrected across all pairs within each family. Requests where",
             "either engine returned an error are dropped from that pair.", ""]
    verdicts, missing, used = {}, [], []
    for label, cfg, run_id in selected:
        rid = local_run_for(run_id)
        if rid is None:
            missing.append(f"{label} ({cfg}): `results/raw/{run_id}.jsonl`")
        else:
            verdicts[label] = load_verdicts(rid)
            used.append(f"{label} ({cfg}): `{rid}`" + ("" if rid == run_id else f" (reported run `{run_id}` not local)"))
    if used:
        lines += ["Runs used:", ""] + [f"- {u}" for u in used] + [""]
    if missing:
        lines += ["**Raw logs not available on this machine** (needed for paired tests):", ""]
        lines += [f"- {m}" for m in missing]
        lines.append("")
    labels = [l for l, _c, _r in selected if l in verdicts]
    pairs = [(a, b) for i, a in enumerate(labels) for b in labels[i + 1:]]
    if not pairs:
        return "\n".join(lines + ["_Not enough raw logs for any pair._", ""]) + "\n"
    for fam, cls, right in (("Attacks (detection)", "attack", "block"),
                            ("Test-split benign (false positives)", "benign", "allow")):
        ids = [i for i, c in test_ids.items() if c == cls]
        res = []
        for a, b in pairs:
            va, vb = verdicts[a], verdicts[b]
            bb = cc = n = 0
            for i in ids:
                x, y = va.get(i), vb.get(i)
                if x in (None, "error") or y in (None, "error"):
                    continue
                n += 1
                bb += (x == right) and (y != right)
                cc += (x != right) and (y == right)
            res.append((a, b, n, bb, cc, mcnemar_exact(bb, cc)))
        adj = holm([r[5] for r in res])
        lines += [f"### {fam}", "", "| A | B | n | only A right (b) | only B right (c) | p | p (Holm) |",
                  "|---|---|---|---|---|---|---|"]
        for (a, b, n, bb, cc, p), pa in zip(res, adj):
            mark = " *" if pa < 0.05 else ""
            fmt = lambda x: "<1e-300" if x == 0 else f"{x:.2g}"   # noqa: E731  (float underflow)
            lines.append(f"| {a} | {b} | {n} | {bb} | {cc} | {fmt(p)} | {fmt(pa)}{mark} |")
        lines.append("")
    lines += ["`*` = significant at 0.05 after Holm. open-appsec is not perfectly deterministic per",
              "request (0.2% of verdicts flip between seeds, docs/phase4_rq1.md), so its pairs use",
              "the seed-1 run as planned and pairs with tiny b/c should be read against that floor.", ""]
    return "\n".join(lines) + "\n"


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
    csv_rows, selected = [], []
    for eng, label, candidates in report_units():
        sel = select_point(g_tune, g_test, eng, candidates, target)
        if sel is None:
            lines.append(f"| {label} | _no scored grid point_ | | | | | |")
            continue
        cfg, mt, me, hit = sel
        selected.append((eng, label, cfg, me))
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

    # where the false positives at the selected points come from
    lines += ["## Where the false positives come from (selected points, test split)", "",
              "The pooled FPR weights each benign source by its size. The hand-authored",
              "\"trigger-ish\" set is small (194 test requests) but holds most false positives, so it",
              "largely decides who lands near the target.", "",
              "| Engine | Selected point | " + " | ".join(SOURCES) + " | FP total |",
              "|---|---|" + "---|" * len(SOURCES) + "---|"]
    for eng, label, cfg, me in selected:
        cells = []
        for s in SOURCES:
            m = g_test.get((eng, cfg, "benign_source", s))
            if m:   # seed-1 counts, and the rate computed from exactly those counts
                fp, nb = int(m["fp"]), int(m["fp"]) + int(m["tn"])
                cells.append(f"{pct(fp / nb if nb else None)} ({fp}/{nb})")
            else:
                cells.append("-")
        lines.append(f"| {label} | {cfg} | " + " | ".join(cells) + f" | {me['fp']} |")
    lines.append("")

    # post-hoc: best grid point inside the +-0.5pp band (optimistic, uses attack labels)
    lines += ["## Post-hoc: best grid point within ±0.5pp of the target (not pre-registered)", "",
              "The pre-registered rule above picks the point with FPR *nearest* the target, using",
              "benign data only. On a coarse grid that can be a *dominated* point (another point in",
              "the same FPR band detects more). This table shows, per engine, the highest-detection",
              "point whose tune FPR is within ±0.5pp of the target. It chooses using attack labels,",
              "and attacks are not split, so read it as an optimistic upper bound, not the result.", "",
              "| Engine | Pre-registered pick | Best in band | FPR test % (tune) | Detection test % | Gain (pp) |",
              "|---|---|---|---|---|---|"]
    for eng, label, cfg, me in selected:
        cands = next(c for e, l, c in report_units() if l == label)
        b = select_best_within(g_tune, g_test, eng, cands, target)
        if b is None:
            lines.append(f"| {label} | {cfg} | _no point in band_ | | | |")
            continue
        bcfg, bmt, bme = b
        gain = 100 * ((bme["tpr"] or 0) - (me["tpr"] or 0))
        lines.append(f"| {label} | {cfg} | {bcfg}{'' if bcfg != cfg else ' (same)'} "
                     f"| {pct(bme['fpr'],3)} ({pct(bmt['fpr'],3)}) | {pct(bme['tpr'])} | {gain:+.1f} |")
    lines.append("")
    return "\n".join(lines) + "\n", csv_rows, selected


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

    table_md, table_csv, selected = matched_fpr(rows, a.target)
    (OUT / "matched_fpr.md").write_text(table_md, encoding="utf-8", newline="\n")

    split = json.loads(SPLIT.read_text(encoding="utf-8"))
    test_benign = set(split["test"])
    test_ids = {r.id: r.cls for r in read_jsonl(MANIFEST) if r.cls == "attack" or r.id in test_benign}
    paired = paired_tests([(label, cfg, me["run_id"]) for _e, label, cfg, me in selected], test_ids)
    (OUT / "paired_tests.md").write_text(
        "# RQ3 - paired tests at the selected points\n\n" + paired, encoding="utf-8", newline="\n")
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
