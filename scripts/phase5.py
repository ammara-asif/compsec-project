"""Phase 5 orchestration: run the RQ3 operating-point sweep (plan.md Phase 5), then score it.

Phase 5 tunes every engine to a common false-positive budget (pooled benign FPR = 1%, per
preregistration.md Procedure §2) and asks which engine detects the most at that matched cost.
To do it honestly we sweep each engine across its full pre-registered grid (operating_points.md
"Pre-registered sweep grid" / preregistration.md Procedure §3), score every point on the frozen
manifest, then (in report_rq3.py) pick each engine's operating point on the TUNE split and report
its detection on the TEST split, plus the detection-vs-FPR curves over the whole grid.

The pre-registered grid (this driver is the single source of truth for it):
  modsec, coraza : pl in {1,2,3,4} x threshold in {3,5,7,10,15,20,30,50}   (32 points each)
  naxsi          : threshold in {4,8,12,16,24,32}                          (6 points)
  openappsec     : model in {basic,advanced} x confidence in {critical,high,medium}  (6 points)
  safeline       : {default, strict} on m_sqli + m_xss together            (2 points)
Each point is run at every seed (default 1,2,3), solo, via run.py -- identical gates, canary
protocol and raw logging to a hand-typed run or a Phase 4 run.

This driver does NOT re-implement run logic: it shells out to run.py once per (engine, config,
seed). By default it SKIPS points already completed on the frozen manifest (so the Phase 4 runs
that fall on the grid -- CRS PLx/t5, naxsi t8, safeline default, openappsec *-high -- are reused,
not repeated, and an interrupted sweep resumes where it stopped). Pass --no-skip-existing to force.

  python scripts/phase5.py --dry-run                 # print the full grid + what is still to run
  python scripts/phase5.py --only safeline            # just SafeLine (its trial expires ~2026-12-06)
  python scripts/phase5.py                            # the whole grid, seeds 1 2 3, skipping done
  python scripts/phase5.py --only modsec coraza        # the CRS sweep (the long pole)
  python scripts/phase5.py --seeds 1                   # one seed only (faster, less variance)

After the runs it calls score.py over everything in results/raw/. Use report_rq3.py (once it is
written) to turn results/metrics.csv into the matched-FPR table and the detection-vs-FPR curves.
"""
from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN = ROOT / "scripts" / "run.py"
SCORE = ROOT / "scripts" / "score.py"
MANIFEST = ROOT / "data" / "manifest.jsonl"
RUNS_CSV = ROOT / "results" / "runs.csv"

ALL_ENGINES = ("modsec", "coraza", "naxsi", "safeline", "openappsec")

# The pre-registered sweep grid. Each entry: (engine, assignments-for-run.py, config-slug).
# The slug MUST equal what run.py's config_of() derives for that operating point, so that
# --skip-existing can recognise an already-completed run in results/runs.csv.
CRS_PLS = (1, 2, 3, 4)
CRS_THRESHOLDS = (3, 5, 7, 10, 15, 20, 30, 50)
NAXSI_THRESHOLDS = (4, 8, 12, 16, 24, 32)
OA_MODELS = ("basic", "advanced")
OA_CONFIDENCE = ("critical", "high", "medium")


def grid_for(engine: str) -> list[tuple[list[str], str]]:
    if engine in ("modsec", "coraza"):
        return [(["pl=%d" % pl, "threshold=%d" % t], f"pl{pl}-t{t}")
                for pl in CRS_PLS for t in CRS_THRESHOLDS]
    if engine == "naxsi":
        return [(["threshold=%d" % t], f"t{t}") for t in NAXSI_THRESHOLDS]
    if engine == "openappsec":
        return [(["model=%s" % m, "confidence=%s" % c], f"{m}-{c}")
                for m in OA_MODELS for c in OA_CONFIDENCE]
    if engine == "safeline":
        return [(["all=default"], "sqli-default_xss-default"),
                (["sqli=strict", "xss=strict"], "sqli-strict_xss-strict")]
    raise ValueError(engine)


@dataclass
class Job:
    engine: str
    assignments: list[str]
    slug: str
    seed: int
    label: str

    def argv(self) -> list[str]:
        a = [sys.executable, str(RUN), "--engine", self.engine,
             "--traffic", str(MANIFEST), "--seed", str(self.seed), "--label", self.label]
        return a + ["--set", *self.assignments]


def completed_runs() -> set[tuple[str, str, str]]:
    """(engine, config_slug, seed) tuples already completed on the frozen manifest."""
    done: set[tuple[str, str, str]] = set()
    if not RUNS_CSV.exists():
        return done
    with RUNS_CSV.open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["status"] == "complete" and r["traffic"].replace("\\", "/").endswith("data/manifest.jsonl"):
                done.add((r["engine"], r["config"], r["seed"]))
    return done


def build_matrix(engines: list[str], seeds: list[int]) -> list[Job]:
    # Engine-major, then config-major (all seeds of one config back to back): each engine is
    # brought up once instead of once per seed, which saves the solo stop/start churn.
    # Correctness does not depend on order: every job sets its operating point explicitly.
    jobs: list[Job] = []
    for e in engines:
        for assignments, slug in grid_for(e):
            for seed in seeds:
                jobs.append(Job(e, assignments, slug, seed, f"RQ3 sweep: {slug}"))
    return jobs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    ap.add_argument("--only", nargs="+", default=list(ALL_ENGINES), metavar="ENGINE",
                    help=f"restrict to a subset of {ALL_ENGINES}")
    ap.add_argument("--dry-run", action="store_true", help="print the matrix, run nothing")
    ap.add_argument("--no-skip-existing", dest="skip_existing", action="store_false",
                    help="re-run grid points even if already completed on the manifest")
    ap.add_argument("--no-score", action="store_true", help="skip the score.py pass at the end")
    ap.add_argument("--keep-going", action="store_true",
                    help="continue after a failing run instead of stopping")
    a = ap.parse_args(argv)

    bad = sorted(set(a.only) - set(ALL_ENGINES))
    if bad:
        print(f"unknown engine(s): {', '.join(bad)}; choose from {ALL_ENGINES}")
        return 2
    engines = [e for e in ALL_ENGINES if e in set(a.only)]   # canonical order

    all_jobs = build_matrix(engines, a.seeds)
    done = completed_runs() if a.skip_existing else set()
    jobs = [j for j in all_jobs if (j.engine, j.slug, str(j.seed)) not in done]
    skipped = len(all_jobs) - len(jobs)

    print(f"Phase 5 grid: {len(all_jobs)} point-seed(s) total "
          f"(engines={engines}, seeds={a.seeds})")
    if a.skip_existing:
        print(f"  already complete on the manifest: {skipped}  ->  {len(jobs)} still to run")
    for i, j in enumerate(jobs, 1):
        print(f"  {i:>3}. {j.engine:<11} {' '.join(j.assignments):<26} seed {j.seed}")
    if not jobs:
        print("\nNothing to run: every requested grid point is already complete.")
    if a.dry_run:
        print("\n--dry-run: nothing executed.")
        return 0
    if not jobs:
        return 0

    results: list[tuple[Job, int]] = []
    for i, j in enumerate(jobs, 1):
        print(f"\n===== run {i}/{len(jobs)}: {j.engine} "
              f"{' '.join(j.assignments)} seed {j.seed} =====", flush=True)
        rc = subprocess.run(j.argv(), cwd=ROOT).returncode
        results.append((j, rc))
        if rc != 0 and not a.keep_going:
            print(f"\nrun failed (exit {rc}). Stopping. Use --keep-going to push past failures.")
            break

    ok = sum(rc == 0 for _, rc in results)
    print(f"\nPhase 5 runs this session: {ok}/{len(results)} succeeded.")
    for j, rc in results:
        if rc != 0:
            print(f"  FAILED (exit {rc}): {j.engine} {' '.join(j.assignments)} seed {j.seed}")

    if not a.no_score and ok:
        print("\n===== scoring =====", flush=True)
        subprocess.run([sys.executable, str(SCORE)], cwd=ROOT)
        print("\nNow summarise: python scripts/report_rq3.py")

    return 0 if ok == len(jobs) else 1


if __name__ == "__main__":
    sys.exit(main())
