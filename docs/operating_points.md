# Operating points (engine "knobs")

RQ3 tunes each engine to the same false-positive budget. This file documents, per engine,
the sensitivity control, its allowed values, how to set it, and how the setting is verified.
Always change settings with `scripts/wafctl.py`, which applies the change, **verifies it took
effect**, and checks the canary pair. Never edit the containers by hand during a run.

```
python scripts/wafctl.py set <engine> <knob>=<value> [...]
python scripts/wafctl.py status            # current values + canary
python scripts/wafctl.py defaults [engine] # back to RQ1 defaults
```

| Engine | Knob(s) | Values | RQ1 default | Blocking operating points | Granularity |
|---|---|---|---|---|---|
| ModSecurity + CRS | `pl` (paranoia level, both detection and blocking), `threshold` (inbound anomaly score) | pl 1–4, threshold any integer ≥ 1 | pl=1, threshold=5 | 4 × many | fine |
| Coraza + CRS | same as ModSecurity | same | pl=1, threshold=5 | 4 × many | fine |
| NAXSI | `threshold` (applies to `$SQL`, `$XSS`, `$LIBINJECTION_SQL`, `$LIBINJECTION_XSS`) | any integer ≥ 1 | 8 | many | medium |
| SafeLine CE | per semantic module: `sqli`, `xss`, … or `all` | `disable`, `dryrun` (UI: Audit), `default` (UI: Balance), `strict` | `default` (Balance) for every module | **2 per module** (Balance, Strict) | **very coarse** |
| open-appsec | `confidence` (`minimum-confidence` of the web-attacks ML engine) | `critical` (least blocking), `high`, `medium` (most blocking) | high | **3** | **coarse** |
| open-appsec | `model` (configuration, not a knob) | `basic` (bundled), `advanced` (downloaded) | n/a: both are reported | n/a | n/a |

## How each setting is applied and verified

| Engine | Applied by | Verified by |
|---|---|---|
| modsec / coraza | `testbed/.env` → container recreated (`--wait` for health + 5 s settle) | container env (`PARANOIA`, `BLOCKING_PARANOIA`, `ANOMALY_INBOUND`) equals the request; canary |
| naxsi | `testbed/.env` → container recreated; entrypoint renders the threshold into nginx config | rendered `/etc/nginx/conf.d/default.conf` contains `$SQL >= N`, `$XSS >= N`; canary |
| safeline | `docker exec safeline-mgt /app/mgt semantics <mode> m_<module>` | `mgt_skynet_moudle.semantics` (site_id 0) in SafeLine's postgres (`dryrun` is stored as `dry_run`); canary |
| openappsec confidence | rewrite `minimum-confidence` in `testbed/openappsec/localconfig/local_policy.yaml` → `open-appsec-ctl --apply-policy` | `open-appsec-ctl --status` shows the `/ext/appsec` policy and `Policy load status: Success`; fail-close still active; canary |
| openappsec model | `OA_MODEL` in `testbed/.env` → **full reset** (the model is unpacked at container start) | `--status` reports `Simple model` (basic) or `Advanced model` (advanced) |

**Canary semantics.** At default settings the full canary pair must pass (`' OR 1=1--`
blocked, `hello world` allowed). At non-default settings a lenient point can legitimately let
the canary attack through (e.g. CRS PL1, threshold 50), so only *responsiveness* is required:
both requests get a real allow/block verdict, never an error.

## Knob-effect check (Phase 1, 2026-11-29)

`python scripts/repeatability.py knobs`: lenient vs strict setting on a 50-request mini-set
plus 20 borderline fragments. Raw data: `results/phase1/knob_effect.csv`.

| Engine | Lenient → strict | Attacks blocked /20 | Benign blocked /30 | Borderline blocked /20 | Live? |
|---|---|---|---|---|---|
| ModSecurity | pl1 t50 → pl4 t3 | 0 → 20 | 0 → 30 | 0 → 20 | yes |
| Coraza | pl1 t50 → pl4 t3 | 0 → 20 | 0 → 30 | 0 → 20 | yes |
| NAXSI | t32 → t4 | 19 → 20 | 3 → 13 | 12 → 18 | yes |
| SafeLine | Balance → Strict (sqli, xss) | 19 → 19 | 1 → 1 | 4 → 6 | yes (small effect) |
| open-appsec (basic) | critical → medium | 20 → 20 | 3 → 9 | 16 → 20 | yes |

The extremes are deliberately far apart. They show the knob works, not where the 1% FPR point lies.
SafeLine's Balance→Strict step changed nothing on the clear-cut mini-set and only 2/20
borderline fragments. With only two blocking points, it may be impossible to land near 1% FPR.
That is expected and is reported as a finding (preregistration: compare at nearest feasible point).

## Pre-registered sweep grid (RQ3)

- CRS engines: pl ∈ {1, 2, 3, 4} × threshold ∈ {3, 5, 7, 10, 15, 20, 30, 50}
- NAXSI: threshold ∈ {4, 8, 12, 16, 24, 32}
- open-appsec: confidence ∈ {critical, high, medium}, for **each** model (basic, advanced)
- SafeLine: {default (Balance), strict} applied to `m_sqli` and `m_xss` together. Other modules
  stay at their defaults.
