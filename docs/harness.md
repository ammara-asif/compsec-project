# Replay harness and scorer (Phase 3)

Two scripts turn the frozen traffic into numbers: `run.py` replays a traffic file through one
engine and logs every verdict raw, and `score.py` turns raw logs into metric tables. Every
metric follows `definitions.md` exactly (implemented once, in `scripts/metrics.py`; the
blocked/allowed rule is implemented once, in `wafbench_common.send`).

## Quick reference

```powershell
python scripts/make_split.py                      # freeze the benign tune/test split (once)
python scripts/run.py --engine modsec --traffic data/manifest.jsonl --seed 1
python scripts/run.py --engine modsec --traffic data/manifest.jsonl --seed 1 --set pl=2 threshold=7
python scripts/run.py --engine openappsec --traffic data/manifest.jsonl --set model=advanced confidence=medium
python scripts/run.py --engine backend --traffic data/manifest.jsonl   # client dry run, no WAF
python scripts/score.py                            # -> results/metrics.csv
python -m unittest discover tests                  # harness unit tests (no Docker needed)

# Phase 4 (RQ1) on top of the same harness
python scripts/phase4.py --pl-sweep --seeds 1 2 3 --dry-run   # list the 36-run matrix
python scripts/phase4.py --pl-sweep --seeds 1 2 3 --keep-going # run it (run.py per job), then score.py
python scripts/report_rq1.py                       # -> results/rq1/ (baseline, reconciliation, PL sweep, crosscheck)
python scripts/why_blocked.py --engine modsec --set pl=3 --source csic2010-benign --n 30  # which CRS rules fired
```

Phase 5 (RQ3): `phase5.py` runs the pre-registered grid (skipping points already complete);
`report_rq3.py` picks each engine's point on the tune split and writes `results/rq3/`,
including exact McNemar + Holm on paired per-request verdicts (needs the selected runs' raw
logs on this machine); `report_sensitivity.py` (exploratory) re-reads `metrics.csv` to show how
the winner moves with the budget and the benign mix; `host_sensitivity.py` is a diagnostic (no raw
log, no `runs.csv` row).

`phase4.py` sets every job's operating point explicitly (`--set`), because knob state persists
between runs. `report_rq1.py` keeps the latest run per (engine, config, seed) and reports the
mean over seeds, with counts and Wilson CIs from the seed-1 run. `why_blocked.py` is diagnostic
only: it writes no raw log or `runs.csv` row.

## What `run.py` does

1. **Gates** (it refuses to run, with exit code 3):
   - every record is valid: unique `id`, class `attack|benign`, `attack_type` is `na` iff benign
   - for `data/manifest.jsonl`, the SHA-256 must match `data/manifest.sha256`. A CRLF checkout is
     accepted only if it matches after CRLF→LF normalisation, and a warning is printed.
   - for `data/manifest.jsonl` through a **WAF**: `preregistration.md` must be frozen
     (`Registered on:` filled in). The backend dry run is exempt because it shows no WAF results.
2. **Setup** via `wafctl`:
   - **solo**: the other engines are stopped (preregistration §6)
   - `--set` is applied and verified
   - **reset** to a fresh state with a canary gate
   - `--no-solo` and `--no-reset` exist for development only
3. **Canary baseline.** The verdicts of the canary pair (`' OR 1=1--`, `hello world`) at this
   operating point, taken from 3 identical, error-free checks. A baseline is used instead of a
   fixed expectation because a strict setting legitimately blocks the benign canary and a
   lenient one legitimately lets the attack canary through.
4. **Replay.**
   - All records are interleaved in `random.Random(seed)` order (the `order_hash` is recorded)
     and sent one at a time.
   - After every window of `--canary-every` requests (default 50), the canary pair must still
     match the baseline. If it does not, the window is **flagged**, the harness waits until the
     engine is back at its baseline, and the window is **re-run** (attempt 2, 3).
   - If a window still fails after 3 attempts, the run **aborts**.
   - Superseded attempts stay in the raw log. The scorer uses the last attempt.
5. **Outputs.**
   - `results/raw/<run_id>.jsonl` (git-ignored)
   - `results/raw/<run_id>.meta.json`
   - one row in `results/runs.csv`

`run_id = <UTC yyyymmddThhmmss>_<engine>_<config>_s<seed>`, e.g.
`20261201T172906_modsec_pl1-t5_s1`, `..._openappsec_advanced-high_s1`,
`..._safeline_sqli-default_xss-default_s1`.

### Raw log (`results/raw/<run_id>.jsonl`, one line per request sent)

| field | meaning |
|---|---|
| `run_id, seq` | run and global send order (canaries included) |
| `id` | traffic record id, or `canary_a` / `canary_b` |
| `window, attempt` | canary window index; attempt > 1 means the window was re-run |
| `verdict` | `allow` / `block` / `error`, per definitions.md |
| `status, latency_ms, ts` | HTTP status (null on reset), client-side latency, UTC timestamp |
| `detail` | e.g. `403 from WAF`, `reset (ConnectionResetError)`, `unexpected (...)` |
| `body_len, snippet` | response size; first 200 bytes of any non-backend response (block pages) |

### Meta (`<run_id>.meta.json`)

- engine, port, `config` (knob values; open-appsec model and fail-close state), seed
- traffic path and its LF-normalised SHA-256, `order_hash`, `canary_baseline`, gate notes
- solo/reset/limit flags
- image tags and digests of the engine's containers, git commit and dirty flag,
  Docker version/memory/CPUs, Python and platform
- status (`complete` / `aborted`, with error)
- counts: sent, errors, canary failures, windows re-run
- **replay rate** (`req_per_s`, which the pre-registration requires to be reported) and duration

## What `score.py` does

For each **complete** run (`--include-aborted` for development):
1. Re-verify that the traffic file still has the SHA-256 recorded in meta (otherwise the run is skipped).
2. Collapse to the final verdict per id (last attempt; canaries are not scored).
3. Join with the labels and, for manifest runs, with `data/split.json`.
4. Emit one row per run × split × scope × slice to `results/metrics.csv`.

| column | meaning |
|---|---|
| `split` | `all`, `tune`, `test`. Only the **benign** side is split; every split contains all attacks |
| `scope, slice` | `pooled/all`; `benign_source/<source>`; `attack_type/sqli\|xss`; `placement/query\|body` |
| `tp fp tn fn errors n` | confusion matrix (errors excluded) |
| `tpr tpr_lo tpr_hi` | detection rate with 95% Wilson interval |
| `fpr fpr_lo fpr_hi` | false-positive rate with 95% Wilson interval |
| `fdr precision accuracy` | reconciliation metrics only (RQ1); never headline numbers |
| `err_rate, flag_high_error` | flag = 1 when errors > 0.5% (then report both ways) |
| `tpr_errblock, fpr_errblock` | the same rates with errors counted as blocks |

## Benign split (`data/split.json`)

Preregistration §4: for each benign source, ids are sorted, shuffled with seed 20261129, and
the first half goes to tune, the rest to test. Result: CSIC 2,500/2,500, NASA 1,500/1,500,
hand-authored 194/194. `make_split.py --check` re-derives the split and compares it with the
committed file. Commit `split.json` together with the freeze.

## Verification done (2026-12-01)

- **Unit tests:** 23 pass (`tests/test_metrics.py`, `tests/test_run.py`). They cover the metric
  formulas, Wilson reference values, FPR≠FDR on imbalanced data, errors excluded or as
  blocks, last-attempt rule, split filtering, window re-run/abort logic (fake sender),
  baseline rules, seed→order determinism, gates and CRLF handling.
- **Backend dry run** on the *pre-rebalance* manifest (10,603 requests): **0 errors**, all
  allowed, **193 req/s** (55 s). **To redo on the frozen manifest** (11,388 requests, `a4dcc747…`):
  `python scripts/run.py --engine backend --traffic data/manifest.jsonl`. It needs Docker running.
- **Gate:** `run.py --engine modsec --traffic data/manifest.jsonl` is refused while the
  pre-registration is unfrozen.
- **Sanity check (plan 3.3)**, `tests/sanity_traffic.jsonl`: 10 obvious attacks (5 SQLi, 5 XSS)
  plus 10 clean requests (7 searches, 3 trigger-ish POST comments), each with `expected:` in
  `notes`. Each was taken from Phase 1 items that every engine handled correctly. Result at
  defaults, solo, fresh reset, canary every 5:

  | Engine | TP | FN | TN | FP | errors |
  |---|---|---|---|---|---|
  | ModSecurity | 10 | 0 | 10 | 0 | 0 |
  | Coraza | 10 | 0 | 10 | 0 | 0 |
  | NAXSI | 10 | 0 | 10 | 0 | 0 |
  | SafeLine | 10 | 0 | 10 | 0 | 0 |
  | open-appsec (basic) | 10 | 0 | 10 | 0 | 0 |
  | open-appsec (advanced) | 10 | 0 | 10 | 0 | 0 |

  An independent per-id table built straight from the raw logs agreed with the scorer on all
  120 verdicts. Re-running ModSecurity with the same seed gave an identical order hash and
  identical verdicts. **Both team members should re-check one raw log by hand** (plan 3.3).

## Gotchas found while building it

- **Use `127.0.0.1`, not `localhost`, on Windows.** `localhost` tries IPv6 first, and for an
  IPv4-only published port each connection then stalls about 2 s. The harness default is
  `127.0.0.1`.
- **Line endings.** With `core.autocrlf=true`, git checks the manifest out with CRLF and its
  hash no longer matches. The repo now has `.gitattributes`; renormalise once (see data/README).
- **Throughput budget.** At about 190 req/s client-side, the WAFs will be the bottleneck. One
  full-manifest run takes a few minutes plus reset (seconds for rule engines, 1–4 min for
  open-appsec). The pre-registered grid × 3 seeds is an overnight job.
- **Truncated block pages (Phase 4, 2026-12-02).** open-appsec's block page is ~270 KB, and
  under load it sometimes closes the connection mid-body. `send()` used to crash on the
  resulting `http.client.IncompleteRead`, which aborted all 6 open-appsec runs in the first
  Phase 4 pass. `send()` now classifies such responses from the status and headers, which
  are already complete, so a 403 without the marker is still a block. The detail field
  says `(body truncated)`. The verdict rule is unchanged. It happened on 2 of 3,339 blocks
  in the first re-run (`tests/test_send.py` covers it).
- **Warm-up transients (Phase 5, 2026-12-03).** Right after a reset, open-appsec
  fail-closes for about 2 s while its model loads, and SafeLine's detector gives unstable
  verdicts for a few seconds. If a run captured that as its canary baseline, it aborted
  mid-run (9 such aborts in the RQ3 sweep, all re-run). `wafctl` now uses `settle_canary`: the
  canary pair must hold unchanged for 12 s before a run starts. It is a setup gate only.
- **Fail-close blocks hidden from the canary (2026-12-04).** The canary compares verdicts
  only. When open-appsec's attachment gets no verdict in time, it returns nginx's plain
  `403 Forbidden` page (548 bytes), not open-appsec's block page. That is a "block" for the
  canary attack too, so the window can pass while its requests were fail-closed. Two RQ3
  re-runs had 16 and 31 such final verdicts in their first 50 requests, mostly benign, which
  inflated FPR. `run.py` now also re-runs any open-appsec window containing a fail-close
  response (`oa_fail_close_row`). The meta field `fail_close_windows` counts them.
  `scripts/check_fail_close.py` scans existing logs. All scored Phase 4 open-appsec runs have 0.
- **Raw logs on another machine.** If a run's raw `.jsonl` is not on this machine but its
  rows are in `metrics.csv`, `score.py` carries those rows forward rather than dropping the
  run. Raw logs are git-ignored, so each machine holds only its own runs. Back up
  `results/raw/` on both.
- **Numeric Host header.** Connecting to `127.0.0.1` makes CRS rule 920350 add 3 anomaly
  points to every request (threshold 3 blocks everything). See `docs/phase5_rq3.md` for the
  measured effect: the selected RQ3 points do not change.
