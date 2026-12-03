# Phase 4: RQ1 results (baseline at vendor defaults, metric reconciliation, CRS PL sweep)

Run 2026-12-02 on Person A's laptop (Windows 11, Docker Desktop with 6 GB), against the frozen
manifest (`a4dcc747…`, 11,388 requests: 3,000 attacks, 8,388 benign) and pre-registration
commit `3682c6f`. All tables and figures are in [`results/rq1/`](../results/rq1/). Per-run
provenance (image digests, git commit, canary baseline, replay rate) is in
`results/raw/<run_id>.meta.json`.

## What was run

- **12 configurations × 3 seeds = 36 solo runs:**
  - the 6 default operating points: ModSecurity, Coraza, NAXSI, SafeLine, open-appsec basic,
    open-appsec advanced
  - ModSecurity and Coraza at PL2, PL3 and PL4 (threshold 5)
- Command: `python scripts/phase4.py --pl-sweep --seeds 1 2 3 --keep-going`.
- Every job sets its operating point explicitly, so knob state can't leak from one job into the
  next.
- Pre-flight checks:
  - backend dry run: 11,388/11,388 sent, 0 errors
  - sanity file: TP=10/TN=10 on all 6 default configs
- **Every one of the 36 runs:** 11,388/11,388 sent, **0 errors, 0 canary failures**. No
  errors-as-block variant is needed, because the error rate is 0% < 0.5%.
- **open-appsec re-run.** The 6 open-appsec runs crashed in the first pass on a harness bug:
  a truncated ~270 KB block page raised `IncompleteRead` (see `docs/harness.md` › Gotchas).
  After the fix they were re-run with the same seeds and settings. The fix classifies from the
  status and headers, which were already complete, so the verdict rule did not change. It
  applied to 10 of 19,175 open-appsec blocks across the 6 runs. No other engine was affected:
  any truncation would have crashed its run too.

## Baseline (pooled, full corpus; mean over 3 seeds; 95% Wilson CI from seed 1)

| Engine (default) | Detection % [CI] | FPR % [CI] | Seeds |
|---|---|---|---|
| ModSecurity PL1/t5 | 89.63 [88.49, 90.67] | 1.466 [1.230, 1.747] | identical |
| Coraza PL1/t5 | 89.63 [88.49, 90.67] | 0.966 [0.778, 1.199] | identical |
| NAXSI threshold 8 | 94.37 [93.48, 95.14] | 35.467 [34.450, 36.498] | identical |
| SafeLine Balance | 83.10 [81.72, 84.40] | 0.131 [0.073, 0.235] | identical |
| open-appsec basic, high | 98.18 [97.58, 98.56] | 1.999 [1.713, 2.313] | det 98.13–98.23, FPR 1.991–2.003 |
| open-appsec advanced, high | 92.32 [91.33, 93.23] | 0.632 [0.483, 0.826] | det 92.30–92.33, FPR 0.632 |

Breakdowns by attack type (SQLi vs XSS) and by benign source are in `results/rq1/baseline.md`.
Main observations:

- **No engine dominates at its defaults.**
  - SafeLine has the lowest FPR, 0.13%, but the lowest detection, 83%.
  - open-appsec basic detects the most, 98%, at 2% FPR.
  - NAXSI's out-of-box rules block about a third of legitimate traffic: 52.7% of CSIC
    and 51.8% of hand-authored requests. Without learned whitelists, NAXSI's default is not
    a deployable operating point. That is the intended design (learning mode first), but it is
    what "default" means.
- **SQLi is the harder class for every engine.** Detection is 75–97% for SQLi against 91–99.5%
  for XSS.
- **The hand-authored "trigger-ish" benign set is the discriminator.** Its FPR is 2.8%
  (SafeLine) to 51.8% (NAXSI), while CSIC/NASA FPR is about 0–2% for every engine except
  NAXSI.
- **ModSecurity vs Coraza** run the same CRS and have identical detection at every PL. They
  differ only in false positives, almost all of them on NASA (1.73% vs 0.37% at PL1, about 41
  extra FPs at every PL). That is an RQ4 lead: same rules, different engine behaviour on real
  access-log traffic.

## Metric reconciliation (plan 4.2, `results/rq1/reconciliation.md`, Fig. 1)

| ModSecurity default, one run, scored different ways | Value |
|---|---|
| Detection rate | 89.63% |
| FPR, FP/(FP+TN) | 1.47% |
| FDR, FP/(FP+TP) | 4.37% |
| Accuracy | 96.19% |

- **Definition:** the same 123 false positives read as 1.47% or 4.37% depending on the
  definition. Accuracy (96%) flatters the engine on an imbalanced corpus.
- **Benign set:** the same engine and run give a different FPR on each benign source: CSIC
  0.02%, NASA 1.73%, hand-authored 18.04%.

The spread of published "false positive" figures is explained by these two choices, the
definition and the benign set, before any real engine difference.

## CRS paranoia sweep (plan 4.3, `results/rq1/pl_sweep.md`, Fig. 2)

| PL | Detection % (both engines) | FPR %, ModSecurity | FPR %, Coraza |
|---|---|---|---|
| 1 | 89.63 | 1.47 | 0.97 |
| 2 | 97.63 | 12.20 | 11.70 |
| 3 | 99.47 | 46.52 | 46.02 |
| 4 | 99.97 | 60.49 | 60.00 |

Going from PL1 to PL2 buys 8 points of detection for about 11 points of FPR. Above PL2 the FPR
explodes, driven by CSIC. **Why CSIC fails at PL3** (from `scripts/why_blocked.py`, ModSecurity
PL3, 40 CSIC requests):

- **920272**, "invalid character in request" (bytes outside printable ASCII): the accented
  Spanish characters in CSIC form values. Fired on 25 of 40.
- **932350**, Unix command injection: CSIC forms have a parameter named `pwd`, which matches a
  Unix command name. Fired on 20 of 40.
- **942200**, SQLi comment/space obfuscation. Fired on 3 of 40.
- Inbound anomaly scores of the blocked requests: min 8, median 18, max 28. So no threshold
  near the default rescues PL3 on this traffic.

This is genuine CRS behaviour, not an artifact of how the harness sends bodies:
- Rule 920350 ("Host header is a numeric IP") fires on every request, because the harness
  connects to `127.0.0.1`.
- Re-sending with `Host: wafbench.example` gave **identical verdicts**: all 11,388 requests at
  PL1, and 300 CSIC requests at PL3.

## Reproducibility

- **Across seeds:** ModSecurity, Coraza, NAXSI and SafeLine gave identical per-slice counts on
  all 3 shuffled orders.
- **open-appsec is not perfectly deterministic per request:**
  - basic: 25 requests (0.22%) changed verdict between seeds
  - advanced: 2 requests changed
  - The totals barely move (FPR range 1.991–2.003%).
  - It is **not** a source-reputation effect. The share of attacks in the 10 or 30 requests
    before a flipped benign request is the same whether it was blocked or allowed (0.21–0.29
    against a corpus base of 0.26).
  - It is consistent with requests whose ML confidence sits near the threshold.
  - **RQ3 consequence:** McNemar's paired test uses per-request verdicts. For open-appsec,
    pair on the seed-1 run as planned, and report the flip rate as the noise floor.
- **Across machines:** Person B's 8 runs from a different laptop (ModSecurity/Coraza PL1–PL4,
  seed 1, commit `c5c4ded`) match ours **exactly on all 8 configs × 8 slices**
  (`results/rq1/crosscheck.md`).
- **Transient canary flags:** in the crashed first pass, one open-appsec run flagged canary
  windows (attack allowed at windows 4, 10, 16, …). The harness re-ran them as designed. The
  clean re-runs had 0 canary failures.

## State and caveats

- **SafeLine CE** was installed 2026-11-29 with a "7-day trial" banner. All SafeLine runs were
  done 2026-12-02, inside the trial, and detection was confirmed working that day. Whether
  detection changes when the trial lapses (around 2026-12-06) is unknown. Phase 5 SafeLine
  runs should be finished before then, or re-checked after.
- **open-appsec** ran fail-**close** with longer timeouts (pre-registered deviation, §7).
  Vendor-default fail-open numbers would depend on machine load.
- **NAXSI defaults** have no whitelist, so its RQ1 FPR measures the bare core rules. RQ3 tunes
  only the pre-registered threshold knob.
- RQ1 uses the full corpus (`split=all`). Tune/test rows in `results/metrics.csv` are for Phase
  5 and use the regenerated `data/split.json`.
- Deviations logged for this phase (`preregistration.md`):
  - RQ1 at 3 seeds
  - single-machine runs, with Person B's runs kept as replication
