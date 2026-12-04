"""RQ4 diagnostic: explain every ModSecurity/Coraza verdict difference at the given CRS points.

Not a measurement: it writes no raw log and no runs.csv row, so nothing here enters score.py.

Pass 1 (verdicts): replays the manifest through BOTH engines at each config (same request to
ModSecurity, then to Coraza), records the requests whose verdicts differ, and compares each
engine's counts with the pre-registered seed-1 counts in results/metrics.csv (a cross-machine
check for the runs made on Person B's machine). CRS is deterministic, so running the two engines
side by side does not change verdicts. CSIC is skipped by default because it never differs
(results/rq4/disagreement.md, section 1); pass --all-sources to include it.

Pass 2 (rules): every disagreeing request is re-sent alone to both engines at the same paranoia
level with threshold 3. Rule evaluation does not depend on the threshold (blocking happens after
phase 2 in 949110), and at threshold 3 every request is blocked here (920350 adds 3 points for
the numeric Host), so both engines log the full list of rules that fired plus the total inbound
anomaly score. The rules fired by only one engine explain the flip.

  python scripts/crs_diff.py                       # the configs whose counts differ in metrics.csv
  python scripts/crs_diff.py --configs pl3-t15 pl4-t30
Writes results/rq4/crs_diff.md and results/rq4/crs_diff.csv.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import wafctl
from host_sensitivity import assignments, reference
from report_rq1 import dedupe_latest, load
from report_rq4 import grid_diff
from report_rq3 import SOURCES
from traffic_schema import MANIFEST, read_jsonl
from wafbench_common import ENGINES, run as sh, send
from why_blocked import CONTAINER, SCORE_RE, SKIP_RULES, audit_entries

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results" / "rq4"
ID_RE = re.compile(r'\[id \\?"(\d+)\\?"\]')
DATA_RE = re.compile(r'\[data \\?"(.*?)\\?"\] \[severity')
MSG_RE = re.compile(r'\[msg \\?"(.*?)\\?"\]')


def differing_configs(metrics: Path) -> list[str]:
    """Configs where seed-1 TP or any per-source FP differs, excluding the thresholds 5/7 whose
    difference is fully explained by the raw-fragment requests (report_rq4)."""
    rows = [r for r in load(metrics) if r["traffic"].replace("\\", "/").endswith("data/manifest.jsonl")]
    out = []
    for g in grid_diff(dedupe_latest(rows)):
        if g["tp_modsec"] is None or g["tp_coraza"] is None:
            continue
        if g["config"].endswith(("-t5", "-t7")) or g["config"].endswith("-t3"):
            continue
        diff = g["tp_modsec"] != g["tp_coraza"] or any(
            g[f"fp_{s}_modsec"] != g[f"fp_{s}_coraza"] for s in SOURCES)
        if diff:
            out.append(g["config"])
    return out


def count(recs, verdicts: dict[str, str]) -> Counter:
    c = Counter()
    for r in recs:
        v = verdicts[r.id]
        if v == "error":
            c["errors"] += 1
        elif r.cls == "attack":
            c["tp" if v == "block" else "fn"] += 1
        else:
            c[f"fp_{r.source}" if v == "block" else f"tn_{r.source}"] += 1
    return c


def rules_modsec(since: str) -> tuple[list[tuple[str, str]], int | None]:
    fired, score = [], None
    for t in audit_entries(CONTAINER["modsec"], since):
        for m in t.get("messages", []):
            d = m.get("details", {})
            rid = d.get("ruleId", "?")
            sm = SCORE_RE.search(m.get("message", "") + " " + d.get("data", ""))
            if rid == "949110" and sm:
                score = int(sm.group(1))
            if rid not in SKIP_RULES:
                fired.append((rid, (d.get("data") or m.get("message", ""))[:120]))
    return fired, score


def rules_coraza(since: str) -> tuple[list[tuple[str, str]], int | None]:
    out = sh(["docker", "logs", "--since", since, CONTAINER["coraza"]], check=False, timeout=60)
    fired, score = [], None
    for line in (out.stdout + out.stderr).splitlines():
        mid = ID_RE.search(line)
        # the audit-log JSON line also embeds one rule message; counting it would double that rule
        if not mid or line.lstrip().startswith('{"transaction"'):
            continue
        rid = mid.group(1)
        sm = SCORE_RE.search(line)
        if rid == "949110" and sm:
            score = int(sm.group(1))
        if rid not in SKIP_RULES:
            d = DATA_RE.search(line) or MSG_RE.search(line)
            fired.append((rid, (d.group(1) if d else "")[:120]))
    return fired, score


def explain(rec) -> dict:
    """Send one record to both engines (threshold 3 already set) and collect rules + scores.

    `docker logs --since` has 1-second resolution, so the window starts at the NEXT whole second
    and the request is sent after it: earlier requests' log lines cannot leak in."""
    t = time.time()
    start = math.floor(t) + 1
    time.sleep(start - t + 0.05)
    since = datetime.fromtimestamp(start, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for eng in ("modsec", "coraza"):
        send(ENGINES[eng], rec.method, rec.path, rec.body, headers=rec.headers or None)
    time.sleep(1.2)
    fm, sm = rules_modsec(since)
    fc, sc = rules_coraza(since)
    cm, cc = Counter(r for r, _ in fm), Counter(r for r, _ in fc)
    # a rule "differs" if it fired on one engine only, or a different number of times
    only_m = sorted(f"{r}" if r not in cc else f"{r}x{cm[r]}-vs-{cc[r]}" for r in cm if cm[r] > cc.get(r, 0))
    only_c = sorted(f"{r}" if r not in cm else f"{r}x{cc[r]}-vs-{cm[r]}" for r in cc if cc[r] > cm.get(r, 0))
    diff_ids = {r for r in set(cm) | set(cc) if cm.get(r, 0) != cc.get(r, 0)}
    if not diff_ids and sm != sc:
        # same rules logged on both, different totals: score accounting, not rule matching
        only_m, only_c = ["(same rules; score only)"], ["(same rules; score only)"]
    return {"score_modsec": sm, "score_coraza": sc, "only_modsec": only_m, "only_coraza": only_c,
            "both": sorted(set(cm) & set(cc)),
            "evidence": "; ".join(f"{'M' if i < len(fm) else 'C'} {r}: {d}"
                                  for i, (r, d) in enumerate(fm + fc) if r in diff_ids)[:400]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--configs", nargs="+")
    ap.add_argument("--metrics", type=Path, default=ROOT / "results" / "metrics.csv")
    ap.add_argument("--all-sources", action="store_true")
    ap.add_argument("--reuse-pass1", action="store_true",
                    help="skip pass 1 and reuse results/rq4/crs_diff_pass1.json (re-runs pass 2 only)")
    a = ap.parse_args(argv)
    pass1_file = OUT / "crs_diff_pass1.json"

    recs = [r for r in read_jsonl(MANIFEST) if a.all_sources or r.source != "csic2010-benign"]
    by_id = {r.id: r for r in recs}
    found: dict[str, dict[str, tuple[str, str]]] = {}
    checks = []
    if a.reuse_pass1:
        saved = json.loads(pass1_file.read_text(encoding="utf-8"))
        found = {c: {i: tuple(v) for i, v in d.items()} for c, d in saved["found"].items()}
        checks, configs = saved["checks"], list(found)
        a.all_sources = saved.get("all_sources", False)
    else:
        configs = a.configs or differing_configs(a.metrics)
    print(f"configs: {configs}", flush=True)
    wafctl.cmd_down(["naxsi", "safeline", "openappsec"])
    wafctl.cmd_up(["modsec", "coraza"])

    try:
        for cfg in ([] if a.reuse_pass1 else configs):       # ---- pass 1
            for eng in ("modsec", "coraza"):
                wafctl.cmd_set(eng, assignments(cfg))
            t0 = time.time()
            vm, vc = {}, {}
            for r in recs:
                vm[r.id] = send(ENGINES["modsec"], r.method, r.path, r.body, headers=r.headers or None).verdict
                vc[r.id] = send(ENGINES["coraza"], r.method, r.path, r.body, headers=r.headers or None).verdict
            found[cfg] = {i: (vm[i], vc[i]) for i in vm if vm[i] != vc[i]}
            for eng, v in (("modsec", vm), ("coraza", vc)):
                c, ref = count(recs, v), reference(eng, cfg)
                pairs = [("tp", ref.get(("all", "pooled", "all"), {}).get("tp"), c["tp"])]
                for s in SOURCES:
                    if a.all_sources or s != "csic2010-benign":
                        pairs.append((f"fp_{s}", ref.get(("all", "benign_source", s), {}).get("fp"), c[f"fp_{s}"]))
                checks.append({"config": cfg, "engine": eng, "errors": c["errors"],
                               "match": all(r_ is not None and int(r_) == x for _k, r_, x in pairs),
                               "detail": ", ".join(f"{k} {x} (ref {r_})" for k, r_, x in pairs)})
            print(f"{cfg}: {len(found[cfg])} disagreements, {time.time()-t0:.0f}s; "
                  f"ref match modsec={checks[-2]['match']} coraza={checks[-1]['match']}", flush=True)
        if not a.reuse_pass1:
            OUT.mkdir(parents=True, exist_ok=True)
            pass1_file.write_text(json.dumps({"found": found, "checks": checks, "all_sources": a.all_sources},
                                             indent=1), encoding="utf-8", newline="\n")

        rows = []
        for pl in sorted({c.split("-")[0] for c in found}):  # ---- pass 2, one PL at a time
            ids = sorted({i for c in found if c.startswith(pl + "-") for i in found[c]})
            if not ids:
                continue
            for eng in ("modsec", "coraza"):
                wafctl.cmd_set(eng, [f"pl={pl[2:]}", "threshold=3"])
            for i in ids:
                ex = explain(by_id[i])
                for cfg in sorted(c for c in found if c.startswith(pl + "-") and i in found[c]):
                    r = by_id[i]
                    rows.append({"config": cfg, "id": i, "class": r.cls, "source": r.source,
                                 "attack_type": r.attack_type, "modsec": found[cfg][i][0],
                                 "coraza": found[cfg][i][1], **ex,
                                 "method": r.method, "path": r.path[:150], "body": (r.body or "")[:150]})
            print(f"{pl}: explained {len(ids)} requests", flush=True)
    finally:
        wafctl.cmd_defaults(["modsec", "coraza"])

    OUT.mkdir(parents=True, exist_ok=True)
    fields = ["config", "id", "class", "source", "attack_type", "modsec", "coraza", "score_modsec",
              "score_coraza", "only_modsec", "only_coraza", "both", "evidence", "method", "path", "body"]
    with (OUT / "crs_diff.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: (" ".join(v) if isinstance(v, list) else v) for k, v in r.items()})

    L = ["# RQ4 diagnostic: rules behind each ModSecurity/Coraza difference", "",
         "Generated by `scripts/crs_diff.py` (diagnostic; no raw log, no runs.csv row). Pass 1",
         "replays the manifest" + ("" if a.all_sources else " without CSIC (which never differs)") +
         " through both engines; pass 2 re-sends each disagreeing request at",
         "the same PL with threshold 3 and records the rules fired and the total inbound score.", "",
         "## Pass 1: counts vs the pre-registered seed-1 runs", "",
         "| Config | Engine | Errors | Matches metrics.csv | Counts (ref) |", "|---|---|---|---|---|"]
    L += [f"| {c['config']} | {c['engine']} | {c['errors']} | {'yes' if c['match'] else '**no**'} | {c['detail']} |"
          for c in checks]
    L += ["", "## Pass 2: rules fired by only one engine", "",
          "`RULExA-vs-B` = the rule fired on both engines but A times on this one and B on the other",
          "(CRS adds the score once per match).", "",
          "| Rule only in ModSecurity | Rule only in Coraza | Requests | Configs |", "|---|---|---|---|"]
    sig = defaultdict(lambda: [set(), set()])
    for r in rows:
        k = (" ".join(r["only_modsec"]) or "-", " ".join(r["only_coraza"]) or "-")
        sig[k][0].add(r["id"])
        sig[k][1].add(r["config"])
    for (om, oc), (ids, cfgs) in sorted(sig.items(), key=lambda kv: -len(kv[1][0])):
        L.append(f"| {om} | {oc} | {len(ids)} | {', '.join(sorted(cfgs))} |")
    L += ["", "## Every disagreement", "",
          "| Config | Id | Source | ModSec / Coraza | Score M / C | Only M | Only C | Evidence |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        ev = r["evidence"].replace("|", "\\|")[:160]
        L.append(f"| {r['config']} | {r['id']} | {r['source']} | {r['modsec']} / {r['coraza']} "
                 f"| {r['score_modsec']} / {r['score_coraza']} | {' '.join(r['only_modsec']) or '-'} "
                 f"| {' '.join(r['only_coraza']) or '-'} | {ev} |")
    (OUT / "crs_diff.md").write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote results/rq4/crs_diff.md, crs_diff.csv ({len(rows)} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
