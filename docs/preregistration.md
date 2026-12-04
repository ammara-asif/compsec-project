# Pre-registration

**Status:** FROZEN. All team members agree on it; it was frozen with a git commit before any
traffic was replayed. The commit hash and date below are the registration timestamp. After the
freeze, deviations are allowed but must be listed under "Deviations", each with a reason, and
reported in the paper.

- Registered on: 2026-12-01, commit `3682c6f`

## Research questions

- **RQ1 (honest baseline and reconciliation).** At vendor-default settings, what are the
  detection rate and FPR (per `definitions.md`) of each engine on a common attack and benign
  corpus? How much do headline numbers move when the same run is scored with FDR or accuracy
  instead of FPR, or against a different benign source?
- **RQ3 (robustness at equal cost).** When every engine is tuned to the same false-positive
  budget, which engine, and which paradigm (rules, semantic or ML), achieves the highest
  detection rate, overall and per attack type?
- Optional, only if ahead of schedule: **RQ4.** Where do ModSecurity and Coraza disagree
  when they run the identical CRS?

## Engines and versions

As pinned in `versions.md`: ModSecurity+CRS, Coraza+CRS, NAXSI, SafeLine CE, open-appsec,
all community or open-source editions, self-hosted, no cloud services.

## Metrics

As defined in `definitions.md`. The primary metrics are **detection rate** and **FPR**.
FDR, precision and accuracy appear only in the RQ1 reconciliation analysis.

## Datasets 
| Pile | Source | License | Planned size | Notes |
|---|---|---|---|---|
| Attack, SQLi | `danielmiessler/SecLists` (`Fuzzing/Databases/SQLi`) + `payload-box/sql-injection-payload-list` | MIT / MIT | ~1,500 | Both MIT. Optional cross-check pile from `zangobot/wafamole_dataset` (`attacks.sql`), used only if needed and cited, not redistributed. |
| Attack, XSS | `danielmiessler/SecLists` (`Fuzzing/XSS`) | MIT | ~1,500 | MIT-clean primary. `payload-box/xss-payload-list` is **not** used as it carries no license (see notes). |
| Benign source 1 | CSIC 2010 HTTP dataset — normal-traffic portion | no formal license; public research dataset | ~5,000 | Workhorse benign set. Cite the CSIC Information Security Institute; raw data not redistributed (manifest + hash only). |
| Benign source 2 | hand-authored "trigger-ish" legitimate requests | own (released CC0) | ~400 | The discriminating set: O'Brien in a name field, "select"/"script" in comments, "DROP TABLE explained" searches, SQL in a code-snippet field, etc. |
| Benign source 3 | NASA-HTTP real web-server access logs (Internet Traffic Archive) | public / freely available | ~3,000 | Real, independent traffic for cross-checking. Mostly plain GET requests → establishes a low-FPR baseline unrelated to the other two sources. |

**Target totals (planned):** ~3,000 attack, ~8,400 benign.

### Sourcing and licensing notes

- **License verification (2026-11-29, GitHub license API):** `SecLists` = MIT;
  `payload-box/sql-injection-payload-list` = MIT (org name is `payload-box`, hyphenated);
  `payload-box/xss-payload-list` = **no LICENSE file**, so it is excluded and SecLists XSS is
  used instead. `zangobot/wafamole_dataset` has **no license** but its README requests citation
  of the WAF-A-MoLE paper (Demetrio et al., 2020); it is therefore optional, cited, and not
  redistributed. CSIC 2010 has no formal license and is publicly distributed for testing
  web-attack protection systems; we cite the CSIC Information Security Institute.
- **Redistribution policy:** we publish the dataset **manifest** (id, source, class, attack_type,
  method, path, headers, body, notes — per plan Phase 2) and its **SHA-256 hash**, plus our own
  hand-authored benign set (CC0) and the harness. We do **not** redistribute the raw
  third-party corpora whose licenses do not permit it; others reproduce by fetching the cited
  sources and verifying the recorded hash (same policy as the open-appsec model in `versions.md`).
### Dataset handling (decided in advance)

These rules are fixed before building the traffic so the choices can't be reverse-engineered
from the results.

1. **Redistribution.** For any source whose licence does not permit redistribution (CSIC 2010,
   and WAF-A-MoLE if used), we publish a **fetch script plus the SHA-256 checksum** of what it
   should produce, not the raw data. MIT sources (SecLists, payload-box SQLi) and our own CC0
   benign set are published directly. The frozen manifest is published either way.
2. **Deduplication.** Payload lists overlap heavily, so each pile is de-duplicated (exact-match
   after whitespace normalisation) **within and across sources**. Pre- and post-dedup counts are
   recorded per source in the manifest; a payload kept once is tagged with all sources it came from.
3. **Malformed-attack validation.** A random sample of **n = 200** attack requests (~100 SQLi,
   ~100 XSS; fixed seed) is spot-checked by hand for being well-formed, exploitable-shaped
   payloads. The validated fraction and the sampling seed are reported. If the valid fraction is
   low (<90%), we widen the check and note it as a data-quality finding.
4. **CRS-overlap check (bias control).** Some public payloads already appear in CRS's own
   regression/test corpus, which would flatter ModSecurity and Coraza. We measure the overlap
   between our attack pile and the CRS test payloads (exact and normalised match) and report the
   overlapping fraction. Any residual overlap is stated as a limitation; we do **not** silently
   remove it after seeing per-engine results.
5. **Class balance.** Final attack and benign counts (pooled and per source) are reported openly.
   The imbalance is an RQ1 point, so it is shown, never hidden behind a single "accuracy" number.
6. **Split feasibility.** Each benign source must survive the 50/50 tune/test split (§4) with
   enough requests for a meaningful per-source FPR. The hand-authored "trigger-ish" set is the
   smallest (~400 → ~200 per half); its per-source FPR is reported with a Wilson interval and is
   expected to be wide, and the set is grown toward ~600–800 if authoring time allows. Pooled FPR
   (the matched target) rests on the two larger sources.

**Validation (plan Phase 2.3)** is item 3 above. Traffic files are frozen, with a SHA-256 hash
recorded, **before** any RQ3 tuning.

## Procedure

1. **RQ1:** run every engine at its default operating point (`versions.md`) over the full
   corpus once.
2. **RQ3 target:** pooled benign **FPR = 1%**.
3. **Tuning protocol:** for each engine, sweep its documented knob (`operating_points.md`)
   over a pre-declared grid:
   - CRS engines: PL1–PL4 × inbound threshold ∈ {3, 5, 7, 10, 15, 20, 30, 50}
   - NAXSI: threshold ∈ {4, 8, 12, 16, 24, 32}
   - open-appsec: minimum-confidence ∈ {medium, high, critical}, for each ML model
     (basic, advanced), reported as two configurations
   - SafeLine: {default (Balance), strict} applied to `m_sqli` and `m_xss` together
   - How each knob is set and verified: `operating_points.md`
4. **Leakage control:** benign traffic is split 50/50 with a fixed seed
   (`seed = 20261129`) into **tune** and **test** halves, stratified by source. Operating
   points are chosen on *tune*, and all reported RQ3 numbers come from *test*. The attack set
   is never used for choosing operating points.
5. **Primary RQ3 result:** at each engine's selected point, the detection rate on the test
   split, with its achieved FPR. **Secondary:** detection-vs-FPR curves over the full grid.
6. **State control.** Phase 0 saw open-appsec verdicts change from run to run. Phase 1
   traced this to its fail-open mechanism plus too-short inspection timeouts, **not** to
   learning (see `phase0-gonogo.md`). With fail-close and longer timeouts (item 7), all five
   engines gave identical verdicts across fixed, repeated, shuffled and fresh-source
   (`X-Forwarded-For`) replays of a 50-request mini-set (`results/phase1/repeatability*.csv`).
   Protocol, kept because the full corpus is much larger than the mini-set:
   - Each run starts from a fresh state (`wafctl reset <engine>`): a fresh container and
     volumes for open-appsec; detector and tengine restarts for SafeLine; recreation for
     the rule engines. Readiness = the canary pair passes 3× in a row.
   - Attack and benign requests are **interleaved in a random order** (fixed seeds).
   - Each configuration is run **3× with different seeds**, and the mean ± range is reported.
   - The canary pair is inserted every N requests. Windows where a canary fails are flagged,
     excluded and re-run, and the count is reported per run.
   - Requests come from a single source. X-Forwarded-For variation made no difference.
   - **Only the engine under test is running** during a measurement run. Phase 1 showed that
     other stacks' CPU bursts cause open-appsec fail-close blocks.
7. **open-appsec fail-close (declared deviation from vendor default).** The vendor default is
   fail-open: when inspection is slow or fails, traffic passes uninspected, and after
   repeated failures inspection is switched off globally for 1–10 minutes. On a laptop, that
   would score our machine's load as "missed attacks". For all RQ1/RQ3 measurements we
   therefore set the nginx attachment to fail-**close**, and raise its inspection timeouts
   (thread timeouts 1000–1500 ms, hold timeout 3000 ms) in
   `/dev/shm/cp_nano_http_attachment_conf` (applied and verified by `wafctl`). Detection
   logic is untouched. The fail-open behaviour itself is reported as a separate finding.
8. **Variance:** key measurements are repeated 3× with shuffled request order (seeds
   1, 2, 3) and the spread is reported.

## Analysis rules decided in advance

- No results will be dropped or engines excluded after seeing them. An engine that cannot
  be run is reported as such, with the reason.
- If an engine cannot reach within ±0.5 percentage points of the 1% FPR target, it is
  compared at its nearest feasible point, and the gap is reported as a finding.
- Statistical comparison: McNemar's test on paired per-request verdicts between engines
  at matched FPR, with Holm correction across pairs.

## Deviations

| Date | Deviation | Reason |
|---|---|---|
| _(pre-freeze)_ | open-appsec run fail-close with longer attachment timeouts (Procedure §7) | vendor-default fail-open makes results depend on laptop load; decided before any measurement |
| 2026-12-01 | SQLi source `payload-box/sql-injection-payload-list` dropped; `swisskyrepo/PayloadsAllTheThings` (SQL Injection/Intruder, MIT) added in its place | payload-box repo contents unreachable (API + raw both 404); SecLists SQLi alone (808 lines) was too small to reach the ~1,500 target and keep SQLi/XSS balanced. Replacement is MIT-clean, verified via GitHub license API. Final: 1,500 SQLi (607 SecLists + 893 PayloadsAllTheThings) / 1,500 XSS. |
| 2026-12-03 | Clarification (not a change of method): `data/split.json` regenerated from the frozen manifest (`a4dcc747…`). The first `split.json` (commit `30a82d8`) had been built from the pre-rebalance manifest (`b8ab6e58…`), whose id names were reused for different requests in the rebuild | the split is fully determined by Procedure §4 (method + seed 20261129), so regenerating it reproduces exactly the pre-registered split; no WAF replay of the manifest had happened yet. `run.py`/`score.py` now refuse a split that does not match the manifest hash. |
| 2026-12-01 | CSIC 2010 normal traffic ingested from a CSV mirror (`csic_database.csv`) rather than the raw `normalTrafficTest.txt` named in the Datasets table | the raw file's canonical host is defunct; a community CSV mirror of the same dataset was used. Hash pinned in `data/sources.lock.json`; cite remains the CSIC Information Security Institute. |
| 2026-12-03 | Clarification (not a change of method): RQ1 is run at **3 seeds (1, 2, 3)** per configuration, i.e. Procedure §1 "over the full corpus once" means one pass of the corpus per run, repeated 3× per §6/§8 | §1 and §6/§8 read as conflicting; §6/§8 is the more specific state-control rule. Point estimates are the mean over seeds; counts and Wilson CIs come from the seed-1 run (pooling seeds would treat repeated requests as independent); the min–max across seeds is reported. Decided before any 3-seed RQ1 result was seen. |
| 2026-12-04 | RQ3 grid run on two machines: the 12 grid points already measured for RQ1 reused from Person A's machine; the other 66 configurations × 3 seeds run on Person B's machine (commit `430a0a2` + uncommitted `settle_canary` start-up gate, committed in `fbb135d`). The selected points' seed-1 runs repeated on Person A's machine for the paired tests | the full grid took ~10 h; splitting it saved a day. ModSecurity/Coraza/NAXSI/SafeLine verdicts are deterministic and were shown identical across the two machines (Phase 4 cross-check, Host-header control). open-appsec is the exception (per-request nondeterminism) and its cross-machine difference is reported. `settle_canary` only delays the run start until the canary verdict is stable; verdict classification and scoring are unchanged. Raw logs live on the machine that made each run (git-ignored); none is lost. |
| 2026-12-04 | Harness: open-appsec windows containing a fail-close response (nginx's plain 403 page, i.e. the attachment got no verdict from the agent) are flagged and re-run like a canary failure, and such responses never form a canary baseline | Procedure §6 re-runs windows where the canary fails, but the canary compares verdicts only and cannot see a fail-close block. Found in two RQ3 re-runs (16 and 31 fail-close final verdicts in the first 50 requests, inflating FPR); those runs were superseded by clean ones. All scored Phase 4 open-appsec runs contain none. Fail-close itself stays as declared in §7; this only stops warm-up fail-close responses from being scored as inspection verdicts. |
| 2026-12-04 | Clarification of the selection rule's tie-break (not a change of method): when two grid points are equally near the 1% target, the lower tune FPR wins, then grid order. The first `report_rq3.py` broke ties on detection | Procedure §4 says the attack set is never used to choose operating points; detection is computed from attacks. No selected point changed. |
| 2026-12-04 | Exploratory, not pre-registered, reported separately from the primary RQ3 table: (1) "best grid point within ±0.5pp" per engine (uses attack labels; optimistic upper bound); (2) CRS sensitivity to the numeric `Host: 127.0.0.1` header (`scripts/host_sensitivity.py`, rule 920350 adds 3 points to every request) | (1) the nearest-FPR rule picked a dominated ModSecurity point on the coarse grid (PL3/t30 79.9% vs PL2/t20 84.9% in the same band); readers need its size. (2) at threshold 3 every request is blocked, so the effect had to be quantified; it does not change the selected points (Coraza unchanged; ModSecurity same point, −2.8pp). |
| 2026-12-05 | Exploratory, added after the RQ3 results: budget and benign-mix sensitivity (`scripts/report_sensitivity.py`, `results/rq3/sensitivity.md`). Budgets 0.1–20%; FPR defined on all sources (pre-registered), CSIC+NASA only, hand-authored only, or worst source; per engine the best test detection with tune FPR ≤ budget (uses attack labels; optimistic, favours the 32-point CRS grids); plus partial AUC over FPR 0–2%. No new runs; computed from the per-source counts in `metrics.csv` | Phase 5 showed the ranking moves with the budget, and that the 194 hand-authored requests hold most false positives at the 1% point; the paper needs to say how much the single pre-registered budget decides the winner. The primary RQ3 table is unchanged, and the script re-derives its picks as a consistency check. |
| 2026-12-03 | All RQ1 runs (36 = 12 configs × 3 seeds) executed on one machine (Person A's laptop). Person B's 8 earlier runs (ModSecurity/Coraza PL1–4, seed 1, commit `c5c4ded`) are kept as an independent cross-machine replication, not mixed into the reported numbers | one machine for every reported number removes host load/hardware as a between-engine confound; the earlier runs then become a reproducibility test (`results/rq1/crosscheck.md`: per-slice TP/FP/TN/FN compared exactly). |
