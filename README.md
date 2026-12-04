# Open-source WAF bake-off

A neutral comparison of architecturally different open-source WAFs at matched false-positive rates.
See [docs/plan.md](docs/plan.md).

**New here? Start with [docs/SETUP.md](docs/SETUP.md)**: a step-by-step local setup that takes
you to all five WAFs passing the smoke test.

## Layout

```
docs/              plan, definitions, pre-registration, versions, operating points, phase-0 log
testbed/           docker-compose.yml (backend + modsec/coraza/naxsi/open-appsec)
testbed/safeline/  SafeLine CE (separate compose project; official file + local override)
scripts/           wafctl.py (control), smoke_test.py, repeatability.py, wafbench_common.py
scripts/           fetch_sources.py, build_traffic.py, validate_attacks.py (Phase 2 traffic)
scripts/           run.py, score.py, metrics.py, integrity.py, make_split.py (Phase 3 harness);
                   phase4.py, report_rq1.py, why_blocked.py (Phase 4 / RQ1);
                   phase5.py, report_rq3.py, report_sensitivity.py, host_sensitivity.py (Phase 5 / RQ3);
                   report_rq4.py, crs_diff.py (RQ4)
tests/             unit tests + sanity_traffic.jsonl
data/              benign_handauthored.tsv + (once frozen) manifest.jsonl, hash, counts
results/phase1/    repeatability + knob-effect checks
```

| Port | Engine |
|---|---|
| 8001 | ModSecurity + CRS 4.25.2 |
| 8002 | Coraza + CRS 4.25.2 |
| 8003 | NAXSI 1.7 |
| 8004 | SafeLine CE 9.4.7 |
| 8005 | open-appsec 1.1.37 |

Requirements: Docker Desktop (6 GB+ RAM; 8 GB recommended) and Python 3.11+. Only the
standard library is needed.

## First-time setup (once per machine)

```powershell
# 1. SafeLine secrets (generates testbed\safeline\.env with random values; never commit it)
python scripts/setup_safeline_env.py

# 2. Optional: open-appsec Advanced ML model (free, needs a my.openappsec.io login).
#    Save it as testbed\openappsec\models\advanced\open-appsec-advanced-model.tgz
#    and check its hash against docs/versions.md.

# 3. Start everything (backend first, then the WAFs; open-appsec always starts fresh)
python scripts/wafctl.py up

# 4. SafeLine site, ONE manual UI step (persists in SafeLine's volumes):
docker exec safeline-mgt resetadmin   # prints the admin password
#    https://localhost:9443 -> Applications -> Add: domain *, port 8004 (HTTP only, delete the
#    443 row), Reverse Proxy, upstream http://backend:80, name wafbench

# 5. Check
python scripts/wafctl.py status
python scripts/smoke_test.py
```

## Daily use

```powershell
python scripts/wafctl.py up                       # after a reboot / Docker restart
python scripts/wafctl.py status                   # knob values + canary per engine
python scripts/wafctl.py set modsec pl=2 threshold=7
python scripts/wafctl.py set openappsec model=advanced confidence=medium
python scripts/wafctl.py set safeline sqli=strict xss=strict
python scripts/wafctl.py defaults                 # all engines back to RQ1 defaults
python scripts/wafctl.py reset openappsec         # fresh state before a measurement run
python scripts/wafctl.py down                     # stop (keeps state)
```

Knobs and how each one is verified: [docs/operating_points.md](docs/operating_points.md).

## Phase 2 — build the traffic

Fetch the corpora, expand the hand-authored benign set, then build the frozen manifest. Full
steps and the freeze procedure: [data/README.md](data/README.md).

```powershell
python scripts/fetch_sources.py --pin             # download MIT corpora, place CSIC/NASA, pin hashes
python scripts/build_traffic.py --check-benign    # validate benign_handauthored.tsv edits
python scripts/build_traffic.py                   # wrap -> dedup -> manifest.jsonl + hash + counts
python scripts/validate_attacks.py --sample       # n=200 validation worksheet (then --report)
python scripts/validate_attacks.py --overlap      # CRS-overlap bias check
```

## Phase 3 — replay and score

Full description, log formats and the sanity results: [docs/harness.md](docs/harness.md).

```powershell
python -m unittest discover tests                                  # harness unit tests
python scripts/run.py --engine backend --traffic data/manifest.jsonl # client dry run (no WAF)
python scripts/run.py --engine modsec --traffic tests/sanity_traffic.jsonl --canary-every 5
python scripts/run.py --engine modsec --traffic data/manifest.jsonl --seed 1 [--set pl=2 threshold=7]
python scripts/score.py                                            # -> results/metrics.csv
```

`run.py` stops the other engines (solo), resets the engine under test, and **refuses to replay
`data/manifest.jsonl` through a WAF until the pre-registration is frozen**.

## Phase 4 — RQ1 baseline and PL sweep

Results and discussion: [docs/phase4_rq1.md](docs/phase4_rq1.md).

```powershell
python scripts/phase4.py --pl-sweep --seeds 1 2 3 --keep-going   # 36 solo runs (~2.5-3 h), then score.py
python scripts/report_rq1.py                                     # -> results/rq1/
python scripts/why_blocked.py --engine modsec --set pl=3 --source csic2010-benign --n 30
```

## Phase 5 — RQ3 matched-FPR comparison

Results and discussion: [docs/phase5_rq3.md](docs/phase5_rq3.md).

```powershell
python scripts/phase5.py --dry-run                 # the pre-registered grid + what is still to run
python scripts/phase5.py --keep-going              # run it (skips points already complete), then score.py
python scripts/report_rq3.py                       # -> results/rq3/ (matched-FPR table, curves, paired tests)
python scripts/report_sensitivity.py               # exploratory: winner vs budget and benign mix (no runs)
python scripts/host_sensitivity.py                 # diagnostic: CRS with a hostname Host header
python scripts/check_fail_close.py                 # scan open-appsec raw logs for fail-close verdicts
```

## RQ4 — ModSecurity vs Coraza (same CRS)

Results and discussion: [docs/rq4_crs_engines.md](docs/rq4_crs_engines.md).

```powershell
python scripts/report_rq4.py                       # -> results/rq4/disagreement.md (grid counts + local raw logs)
python scripts/crs_diff.py                         # diagnostic (~45 min): replay + rules behind each difference
python scripts/crs_diff.py --reuse-pass1           # re-run only the rule-level pass (~2 min)
python scripts/why_blocked.py --engine modsec --ids benign-01804 benign-03340
```

**Rules:**
- Never run `docker compose down -v` in `testbed/safeline`. It deletes the SafeLine site,
  and the UI step must then be repeated.
- During measurement runs, keep **only the engine under test** running. Other stacks' CPU
  bursts cause open-appsec (fail-close) false blocks.
- open-appsec is deliberately run **fail-close**, which deviates from the vendor default. See
  preregistration §7.
