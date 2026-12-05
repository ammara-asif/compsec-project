# Phase 5: RQ3 results (detection at a matched false-positive budget)

RQ3 asks which engine catches the most attacks when every engine is held to the same false-alarm
budget: pooled benign FPR = 1% (preregistration Procedure §2).
- Each engine is swept across its pre-registered knob grid.
- Its operating point is chosen on the **tune** half of the benign data: the FPR nearest 1%, using
  benign data only.
- Detection and the achieved FPR are reported on the held-out **test** half.

Tables and the figure are in [`results/rq3/`](../results/rq3/).

## What was run

- **Grid:** 78 configurations × 3 seeds, all on the frozen manifest (`a4dcc747…`), solo,
  through `run.py` (`scripts/phase5.py`).
  - ModSecurity and Coraza: PL1–4 × threshold {3, 5, 7, 10, 15, 20, 30, 50}
  - NAXSI: threshold {4, 8, 12, 16, 24, 32}
  - open-appsec: confidence {critical, high, medium} × model {basic, advanced}
  - SafeLine: {Balance, Strict} on `m_sqli` + `m_xss`
- **Where it ran:**
  - The 12 grid points measured in Phase 4 were reused from Person A's machine.
  - The other 66 configurations ran on Person B's machine (Docker with 10 GB and 8 CPUs) on
    2026-12-03/04.
  - Their code base was commit `430a0a2` plus uncommitted changes (`git_dirty`), committed
    afterwards in `fbb135d`.
- **Every scored run:** 11,388/11,388 requests sent, **0 errors**.
- **9 runs aborted** at startup because the engine had not yet reached a stable canary baseline
  (SafeLine Strict, open-appsec `basic-critical`). This is the harness gate working as designed.
  They were excluded from scoring and re-run to completion.
- During the sweep, Person B added `settle_canary`: the canary pair must hold unchanged for 12 s
  before a SafeLine or open-appsec run starts. It is a setup gate only. Verdict classification and
  scoring are unchanged.
- **Raw logs:**
  - Raw per-request logs are git-ignored and live on the machine that made the run. Person A's
    machine has all 58 of its runs' logs, and Person B's machine has the rest. No log is lost.
    The 52 files Person B reported "missing" were all runs made on Person A's machine.
  - `score.py` carries the scored rows of runs whose log is on the other machine forward,
    instead of dropping them.
  - Per-run provenance is in the committed `results/raw/<run_id>.meta.json`.
  - For the paired tests, the selected points were re-run on Person A's machine (see
    Reproducibility).

## Primary result (pre-registered rule; test split)

| Engine | Selected point | FPR test (tune) | Detection [95% CI] | SQLi | XSS | Within ±0.5pp of 1%? |
|---|---|---|---|---|---|---|
| open-appsec basic | confidence critical | 0.84% (0.77%) | **93.72%** [92.84, 94.58] | 88.67% | 98.78% | yes |
| open-appsec advanced | confidence medium | 0.79% (0.64%) | 92.97% [92.00, 93.83] | 87.87% | 98.07% | yes |
| Coraza | PL1 / t5 | 0.93% (1.00%) | 89.63% [88.49, 90.67] | 81.53% | 97.73% | yes |
| SafeLine | Strict | 0.12% (0.19%) | 87.87% [86.65, 88.99] | 83.20% | 92.53% | **no**, nearest feasible 0.19% |
| ModSecurity | PL3 / t30 | 0.52% (0.76%) | 79.90% [78.43, 81.30] | 73.20% | 86.60% | yes |
| NAXSI | t32 | 30.83% (32.28%) | 90.13% [89.01, 91.15] | 81.73% | 98.53% | **no**, nearest feasible 32.28% |

Rates are means over 3 seeds. Counts and Wilson CIs come from the seed-1 run. All 3,000 attacks are
in the test split, because only benign traffic is split. ModSecurity, Coraza, NAXSI and SafeLine are
identical across seeds. open-appsec varies by ≤0.1pp in detection at its selected points.

Main observations:

- **open-appsec, both models, detects the most inside the 1% budget.**
  - It leads Coraza, the best CRS engine at this budget, by about 3–4 points.
  - The two models are statistically indistinguishable at their selected points (overlapping
    CIs).
- **SQLi is still the harder class for every engine.** XSS detection is ≥92.5% everywhere.
- **SafeLine cannot be loosened up to 1%.** Its two settings both sit at about 0.1–0.2% FPR.
  - It is therefore compared at a much smaller false-alarm budget, which is conservative against
    SafeLine.
  - At that low budget it is the best engine: 87.9% detection at 0.12% FPR. The best CRS point
    near that FPR is PL2/t30 at 68.6% detection with 0.07% FPR.
  - **The ranking depends on the budget:** SafeLine leads near 0.1%, open-appsec near 1%. See the
    curves (`fig_detection_vs_fpr.svg`).
- **NAXSI cannot be brought anywhere near 1%.**
  - FPR plateaus at 31–36% from t8 to t32, and t4 goes to 71%. Most of it is CSIC: 47.5% of CSIC
    test requests are blocked at t32.
  - The threshold knob does not remove these false positives. In practice NAXSI relies on learned
    whitelists, which are outside the pre-registered protocol.
  - Its row says nothing about detection at equal cost. It is a feasibility finding (Analysis
    rule 2).
- **ModSecurity vs Coraza.** Same CRS, identical detection at 23 of 32 grid points, and within 4
  attacks at the others (RQ4, `docs/rq4_crs_engines.md`). An earlier version of this note said
  "identical at every grid point"; that was wrong. ModSecurity has about 0.6pp more FPR at
  thresholds 5 and 7, almost all on NASA traffic: 41 NASA URLs that contain a raw `#` (RQ4).
  - That pushes ModSecurity PL1/t5 to 1.60% tune FPR, outside the band. The nearest-FPR rule then
    picks PL3/t30.
  - On a coarse grid that point is **dominated**: PL2/t20 has lower FPR (0.48% test) and 5 points
    more detection (84.93%). See the post-hoc table below.
  - The 10-point ModSecurity–Coraza gap in the primary table is therefore mostly the grid and the
    selection rule. At PL1/t5 the engines differ only on 42 benign requests, 41 of them those NASA
    URLs.

### Where the false positives come from (selected points, test split, seed 1)

| Engine | CSIC (2,500) | hand-authored (194) | NASA (1,500) | FP total |
|---|---|---|---|---|
| open-appsec basic, critical | 0 | 32 (16.5%) | 3 | 35 |
| open-appsec advanced, medium | 0 | 31 (16.0%) | 2 | 33 |
| Coraza PL1/t5 | 0 | 33 (17.0%) | 6 | 39 |
| SafeLine Strict | 0 | 5 (2.6%) | 0 | 5 |
| ModSecurity PL3/t30 | 15 | 7 (3.6%) | 0 | 22 |
| NAXSI t32 | 1,188 | 34 | 71 | 1,293 |

The pooled 1% target is decided mostly by the 194-request hand-authored "trigger-ish" set. At
three of the four engines that hit the band, it holds 85–94% of the false positives. That set is
small (wide CIs) and deliberately adversarial for benign traffic, so a different benign mix would
move every engine's operating point. This is a limitation of a single pooled target, and a point
in the RQ1 reconciliation argument: the benign set decides the number.

## Post-hoc: best point within the band (not pre-registered)

The nearest-FPR rule can pick a dominated point on a coarse grid. Per engine, the highest-detection
point with tune FPR within ±0.5pp of 1% is:

| Engine | Pre-registered pick | Best in band | FPR test | Detection | Gain |
|---|---|---|---|---|---|
| ModSecurity | PL3/t30 | PL2/t20 | 0.48% | 84.93% | +5.0pp |
| Coraza | PL1/t5 | same | | | 0 |
| open-appsec basic | critical | same | | | 0 |
| open-appsec advanced | medium | same | | | 0 |
| SafeLine, NAXSI | | no point in band | | | |

This choice uses attack labels, and the attacks are not split. It is an optimistic upper bound,
reported to show the size of the selection-rule effect, **not** as the result. Even at its best
in-band point, ModSecurity (84.9%) stays below Coraza (89.6%) and open-appsec (~93–94%).

## Paired tests (Analysis rule 3)

This is an exact McNemar test on per-request verdicts of the seed-1 runs at the selected points
(test split), Holm-corrected across the 15 pairs within each family. All six runs are from Person
A's machine (see Reproducibility). Full tables: `results/rq3/paired_tests.md`. Below, "b vs c"
means requests only the first engine got right vs only the second.

| Pair | Attacks: b vs c, p(Holm) | Test benign: b vs c, p(Holm) | Reading |
|---|---|---|---|
| open-appsec basic vs Coraza | 149 vs 25, 1e-21 | 18 vs 14, 1.0 | **more detection, same false positives** |
| open-appsec advanced vs Coraza | 156 vs 56, 2.5e-11 | 20 vs 14, 1.0 | more detection, same false positives |
| open-appsec basic vs advanced | 58 vs 34, 0.032 | 7 vs 9, 1.0 | small edge for basic, near the noise floor |
| Coraza vs ModSecurity (PL3/t30) | 334 vs 42, 2e-56 | 19 vs 36, 0.18 | the dominated ModSecurity pick |
| Coraza vs SafeLine | 189 vs 136, 0.012 | 1 vs 35, 1e-8 | Coraza detects more, but at ~8× SafeLine's false positives |
| Coraza vs NAXSI | 45 vs 60, 0.17 | 1,277 vs 23, <1e-300 | no detection difference; NAXSI unusable on FPR |

- At the matched 1% budget, **open-appsec, either model, detects significantly more than the best
  CRS engine**. Their false positives are statistically indistinguishable.
- The basic-vs-advanced difference is significant after Holm, but small. open-appsec flips about
  25 verdicts per run between seeds (Phase 4), against 92 discordant attacks here, so it is not a
  robust finding.
- SafeLine and NAXSI pairs compare different budgets (Analysis rule 2). Their FPR column is the
  point.

## Sensitivity check: numeric Host header (not pre-registered)

The harness connects to `127.0.0.1`, so CRS rule 920350 ("Host header is a numeric IP", 3
anomaly points) fires on every request. That is why every PL at threshold 3 blocks 100% of
traffic. A real site is reached by hostname.

`scripts/host_sensitivity.py` replayed the full manifest with `Host: wafbench.example` through
ModSecurity and Coraza at the 6 grid points near 1% (`results/rq3/host_sensitivity.md`):

| Point | Detection numeric → hostname | FPR (test) numeric → hostname |
|---|---|---|
| Coraza PL1/t5 (selected) | 89.63% → 89.63% | 0.93% → 0.93% |
| ModSecurity PL3/t30 (selected) | 79.90% → 77.10% | 0.52% → 0.45% |
| ModSecurity / Coraza PL2/t20 | 84.93% → 83.4% | 0.48% → 0.41% |
| PL1/t7 | 89.63% → 74.7% | 1.34% → 0.33% (= numeric t10) |

- A same-machine numeric-Host control (ModSecurity PL2/t20) reproduced the sweep's counts
  exactly.
- With a hostname, each CRS point becomes slightly *more lenient*, sliding along the same
  detection/FPR trade-off. The tune-split selection lands on the same points, and Coraza's
  selected numbers do not change.
- **The numeric Host did not handicap CRS at the matched budget.** Threshold labels for CRS should
  be read as "3 points stricter than on a hostname-addressed site". The RQ1 default (PL1/t5) is
  unaffected.

## Sensitivity: budget and benign mix (not pre-registered)

The primary table uses one budget (1%) and one benign mix (all three sources, size-weighted).
`scripts/report_sensitivity.py` varies both, using only the per-source counts already in
`metrics.csv`; no new runs (`results/rq3/sensitivity.md`).
- **Rule:** per engine, the best test detection among grid points whose tune FPR is at or under
  the budget. A budget is a ceiling, so an engine far below it is not penalised.
- **Caveat:** this uses attack labels, so it is an optimistic frontier. It favours the CRS
  engines (32 grid points each, against 2–3 for SafeLine and each open-appsec model).
- **Consistency check:** the script re-derives the pre-registered picks above exactly.

| Benign traffic that defines FPR | 0.1% | 0.25% | 0.5% | 1% | 2% | 5% |
|---|---|---|---|---|---|---|
| All three sources (pre-registered) | CRS 34% | SafeLine 87.9% | open-appsec adv. 90.2% | open-appsec 93.7% | open-appsec 98.2% | open-appsec 98.9% |
| CSIC + NASA only ("ordinary") | open-appsec 93.7% | open-appsec 98.2% | open-appsec 98.2% | open-appsec 98.2% | open-appsec 98.9% | open-appsec 98.9% |
| Hand-authored only ("trigger-ish") | CRS 16% | CRS 16% | CRS 16% | CRS 34% | CRS 34% | SafeLine 87.9% |

Main observations:

- **Which benign traffic counts decides the winner more than the budget does.**
  - **On ordinary traffic (CSIC + NASA), open-appsec basic wins at every budget from 0.1% to
    20%.**
    - At `critical` it has 3 false positives on 4,000 ordinary test requests (seed 1), giving
      93.7% detection at 0.07% FPR.
    - At `high` confidence it reaches 98.2% at 0.29%.
    - Coraza's best under 1% is 89.6%; SafeLine has 87.9% at 0 FPs.
  - **On trigger-ish benign traffic, only SafeLine combines high detection with a low FPR**:
    87.9% at 2.6% (5/194).
    - open-appsec has 13–17% hand-authored FPR even at its most lenient setting (`critical`).
    - CRS under 2% catches only 16–34% of attacks.
  - "Worst source" gives the same result as hand-authored only. That set is the worst source for
    every engine that can be made feasible.
- **The pre-registered 1% result sits between these two regimes.**
  - The 194 hand-authored requests are 4.6% of benign test traffic, yet hold 85–94% of the false
    positives at three of the four in-band engines.
  - "open-appsec wins at 1%" therefore means it is best when such requests are about 5% of
    benign traffic.
  - With fewer trigger-ish requests open-appsec's lead grows. When they dominate and the budget
    is tight (≤5%), SafeLine leads. open-appsec only wins that regime again at a 10–20% budget.
- **A whole-curve summary flips with the benign mix too.** Partial AUC over FPR 0–2% (test,
  normalised):
  - all sources: SafeLine 0.836, Coraza 0.824, ModSecurity 0.814, open-appsec advanced 0.629,
    basic 0.546
  - CSIC + NASA only: open-appsec basic 0.945, advanced 0.906, Coraza 0.892, ModSecurity 0.883,
    SafeLine 0.879

  open-appsec's low pooled pAUC comes from its coarse knob: it has no setting below 0.64% pooled
  FPR.
- **Practitioner reading:** pick by the traffic you expect.
  - Mostly ordinary forms and pages: open-appsec.
  - Many legitimate requests that mention SQL or HTML (developer forums, CMS editors, code
    snippets): SafeLine.
  - CRS needs a looser budget to match either.
- **Limits:**
  - The hand-authored set is small: its per-engine FPR CIs are about ±5pp, and its tune
    granularity is 1/194 ≈ 0.5%.
  - The ordinary-traffic budgets rest on only a handful of false positives per engine.
  - Treat the table as a description of how the ranking behaves, not as new primary results.

## Reproducibility

- **Across seeds:** ModSecurity, Coraza, NAXSI and SafeLine are identical on all 3 seeds at every
  grid point. open-appsec seed spread at the selected points: detection ≤0.07pp, test FPR ≤0.12pp.
- **Across machines:**
  - The Phase 4 cross-check showed Person B's CRS runs match Person A's exactly.
  - The Host-header control reproduces Person B's ModSecurity PL2/t20 exactly on Person A's
    machine.
  - Step 4 re-ran the other selected points on Person A's machine (seed 1), so the paired tests
    use one machine:
    - ModSecurity PL3/t30, NAXSI t32 and SafeLine Strict match Person B's runs **exactly on all
      24 slices**. The SafeLine match also re-confirms SafeLine detection on Person A's install
      on 2026-12-04, before its trial ends.
    - open-appsec matches within its seed noise: basic-critical detection 93.70 → 93.77%, test FPR
      0.835 → 0.835%; advanced-medium 92.97 → 92.97%, FPR 0.835 → 0.787%.
- **Fail-close blocks hidden from the canary (found and fixed in step 4).**
  - The first two open-appsec re-runs had 16 and 31 final verdicts that were nginx's plain 403
    page, all in the first 50 requests. That is the attachment failing closed while the agent
    warmed up, not an inspection verdict. It inflated test FPR to about 1.1%.
  - The canary compares verdicts only, so it could not tell these from real blocks.
  - `run.py` now re-runs any open-appsec window containing such a response, and refuses a
    baseline built from one (`docs/harness.md` › Gotchas). Those two runs were superseded by clean
    re-runs (0 fail-close verdicts).
  - All scored open-appsec runs from Phase 4 have 0 (`scripts/check_fail_close.py`).
  - Person B's 16 open-appsec logs: 6 contain fail-close final verdicts (1–46 each, mostly benign,
    mostly in the first ~200 requests). Only 3 of them were the runs actually scored:
    - advanced-medium seed 2: 24
    - basic-medium seed 2: 46
    - basic-critical seed 3: 1

    The rest were aborted or already superseded. Those 3 were re-run on Person A's machine with
    the guard. All three re-runs are clean: the guard caught and re-ran 3 windows. The effect on
    the reported numbers was small:
    - The selected points did not change, and detection is unchanged.
    - advanced-medium mean test FPR went from 0.83% to 0.79%, and basic-critical from 0.84% to
      0.835%.
    - The basic-medium curve point went from 4.15% to 4.01% FPR.
  - `settle_canary` (Person B's start-up gate) reduces warm-up fail-close but does not prevent it.
    Person A's first step 4 runs used it and still had fail-close in window 0. The `run.py`
    window guard is what keeps such responses out of the scores.
- open-appsec's grid mixes machines: `high` is from Person A, `critical`/`medium` from Person B.
  The step 4 comparison above shows the selected points agree across machines within seed noise.

## Caveats

- **SafeLine CE** runs on a 7-day trial. Person A's install expires around 2026-12-06. Person B's
  Strict runs (2026-12-03/04) ran on Person B's own install, which had not expired (confirmed
  by Person B). Person A's step 4 re-run of Strict (2026-12-04) matched Person B's counts exactly.
- **Attacks are not split.** "Test-split detection" uses the same 3,000 attacks for every point.
  Only the benign side is held out, so the attack set never chooses the pre-registered points.
- **Grid coarseness.** The pre-registered CRS thresholds are far apart around 1%. PL1 jumps from
  1.6% to 0.4% FPR between t7 and t10. Finer thresholds (e.g. PL2 t16–19) would likely put both
  CRS engines closer to 1%. That would be a post-hoc extension.
- Deviations for this phase are logged in `preregistration.md`.
