"""Phase 4 orchestration: run the RQ1 run matrix (plan.md Phase 4), then score it.

Phase 4 has three pieces, all off the ONE frozen manifest at each engine's operating point:
  4.1 default baseline  -- every engine at its vendor default (open-appsec reported twice,
                           basic and advanced, per preregistration.md)
  4.3 CRS paranoia sweep -- ModSecurity and Coraza across PL1..PL4 (threshold at default),
                           to show the detection/FPR trade-off that sets up RQ3
(4.2 reconciliation is pure post-processing of the baseline run and lives in report_rq1.py.)

This driver does NOT re-implement any run logic: it shells out to run.py once per
(engine, config, seed) so the gates, canary protocol and raw logging are identical to a
hand-typed run. Runs are sequential because each one is solo (only the engine under test is
left running, per preregistration.md Procedure §6).

  python scripts/phase4.py --dry-run                 # print the matrix, run nothing
  python scripts/phase4.py                            # default baseline, seed 1
  python scripts/phase4.py --seeds 1 2 3              # baseline, 3 seeds (variance, §8)
  python scripts/phase4.py --pl-sweep                 # add the CRS PL2..PL4 sweep
  python scripts/phase4.py --only modsec coraza       # restrict to some engines
  python scripts/phase4.py --pl-sweep --seeds 1 2 3   # the full Phase 4 matrix

After the runs it calls score.py over everything in results/raw/. Use report_rq1.py to turn
results/metrics.csv into the baseline table, the reconciliation figure and the PL-sweep table.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN = ROOT / "scripts" / "run.py"
SCORE = ROOT / "scripts" / "score.py"
MANIFEST = ROOT / "data" / "manifest.jsonl"

# Engines at their vendor default. open-appsec is listed twice: the model (basic/advanced) is
# not a sensitivity knob, so both are "default" operating points and both are reported (prereg).
# EVERY job sets its operating point explicitly: knob state persists between runs (testbed/.env,
# SafeLine's DB), so a job without --set would silently inherit whatever the previous job left,
# e.g. seed 2's "default" ModSecurity run would start at PL4 from seed 1's sweep.
DEFAULT_BASELINE: list[tuple[str, list[str], str]] = [
    ("modsec", ["pl=1", "threshold=5"], "default PL1/threshold5"),
    ("coraza", ["pl=1", "threshold=5"], "default PL1/threshold5"),
    ("naxsi", ["threshold=8"], "default threshold8"),
    ("safeline", ["all=default"], "default (Balance)"),
    ("openappsec", ["model=basic", "confidence=high"], "default, basic model"),
    ("openappsec", ["model=advanced", "confidence=high"], "default, advanced model"),
]

# CRS paranoia sweep (4.3). PL1 is already covered by the baseline, so sweep PL2..PL4 here.
CRS_ENGINES = ("modsec", "coraza")
PL_SWEEP = (2, 3, 4)

ALL_ENGINES = ("modsec", "coraza", "naxsi", "safeline", "openappsec")


@dataclass
class Job:
    engine: str
    assignments: list[str]
    seed: int
    label: str
    extra: list[str] = field(default_factory=list)

    def argv(self) -> list[str]:
        a = [sys.executable, str(RUN), "--engine", self.engine,
             "--traffic", str(MANIFEST), "--seed", str(self.seed), "--label", self.label]
        if self.assignments:
            a += ["--set", *self.assignments]
        return a + self.extra


def build_matrix(engines: set[str], seeds: list[int], pl_sweep: bool) -> list[Job]:
    # Config-major order (all seeds of one config back to back): each engine is brought up
    # once instead of once per seed, which saves the solo stop/start churn (SafeLine ~1 min).
    # Correctness does not depend on order: every job sets its operating point explicitly.
    configs: list[tuple[str, list[str], str]] = [
        (e, a, f"RQ1 baseline: {lbl}") for e, a, lbl in DEFAULT_BASELINE if e in engines]
    if pl_sweep:
        configs += [(e, [f"pl={pl}", "threshold=5"], f"RQ1 PL sweep: PL{pl}/threshold5")
                    for e in CRS_ENGINES if e in engines for pl in PL_SWEEP]
    return [Job(e, a, seed, lbl) for e, a, lbl in configs for seed in seeds]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, nargs="+", default=[1])
    ap.add_argument("--pl-sweep", action="store_true", help="add the CRS PL2..PL4 sweep (4.3)")
    ap.add_argument("--only", nargs="+", default=list(ALL_ENGINES), metavar="ENGINE",
                    help=f"restrict to a subset of {ALL_ENGINES}")
    ap.add_argument("--dry-run", action="store_true", help="print the matrix, run nothing")
    ap.add_argument("--no-score", action="store_true", help="skip the score.py pass at the end")
    ap.add_argument("--keep-going", action="store_true",
                    help="continue after a failing run instead of stopping")
    a = ap.parse_args(argv)

    bad = sorted(set(a.only) - set(ALL_ENGINES))
    if bad:
        print(f"unknown engine(s): {', '.join(bad)}; choose from {ALL_ENGINES}")
        return 2

    jobs = build_matrix(set(a.only), a.seeds, a.pl_sweep)
    print(f"Phase 4 matrix: {len(jobs)} run(s)  "
          f"(engines={sorted(set(a.only))}, seeds={a.seeds}, pl_sweep={a.pl_sweep})")
    for i, j in enumerate(jobs, 1):
        cfg = " ".join(j.assignments) if j.assignments else "default"
        print(f"  {i:>2}. {j.engine:<11} {cfg:<28} seed {j.seed}   # {j.label}")
    if a.dry_run:
        print("\n--dry-run: nothing executed.")
        return 0

    results: list[tuple[Job, int]] = []
    for i, j in enumerate(jobs, 1):
        print(f"\n===== run {i}/{len(jobs)}: {j.engine} "
              f"{' '.join(j.assignments) or 'default'} seed {j.seed} =====", flush=True)
        rc = subprocess.run(j.argv(), cwd=ROOT).returncode
        results.append((j, rc))
        if rc != 0 and not a.keep_going:
            print(f"\nrun failed (exit {rc}). Stopping. Use --keep-going to push past failures.")
            break

    ok = sum(rc == 0 for _, rc in results)
    print(f"\nPhase 4 runs: {ok}/{len(results)} succeeded.")
    for j, rc in results:
        if rc != 0:
            print(f"  FAILED (exit {rc}): {j.engine} {' '.join(j.assignments) or 'default'} seed {j.seed}")

    if not a.no_score and ok:
        print("\n===== scoring =====", flush=True)
        subprocess.run([sys.executable, str(SCORE)], cwd=ROOT)
        print("\nNow summarise: python scripts/report_rq1.py")

    return 0 if ok == len(jobs) else 1


if __name__ == "__main__":
    sys.exit(main())
