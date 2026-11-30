# Pre-registration

**Status:** DRAFT. Both team members agree on it, and then it is frozen with a git commit
before any traffic is replayed. The commit hash and date are the registration timestamp.
After the freeze, deviations are allowed but must be listed under "Deviations", each with a
reason, and reported in the paper.

- Registered on: _<date / commit hash once frozen>_
- Authors: _<names>_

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

Sources and licenses below were verified on 2026-11-29 (see "Sourcing and licensing notes").
Planned sizes are targets; the actual frozen counts are recorded in the dataset manifest and
may differ. Sizes are chosen so SQLi and XSS stay balanced and per-class reportable, benign
deliberately outnumbers attack (to make the RQ1 class-imbalance point), and each benign source
is large enough that a 1% FPR is still measurable on the 50% test split (see §4 leakage control).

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
   - open-appsec: minimum-confidence ∈ {medium, high, critical}
   - SafeLine: every setting the CE UI exposes (to be listed in Phase 1)
4. **Leakage control:** benign traffic is split 50/50 with a fixed seed
   (`seed = 20261129`) into **tune** and **test** halves, stratified by source. Operating
   points are chosen on *tune*, and all reported RQ3 numbers come from *test*. The attack set
   is never used for choosing operating points.
5. **Primary RQ3 result:** at each engine's selected point, the detection rate on the test
   split, with its achieved FPR. **Secondary:** detection-vs-FPR curves over the full grid.
6. **State control.** Phase 0 showed that open-appsec verdicts are history-dependent (see
   `phase0-gonogo.md`). Protocol for any engine that shows statefulness:
   - Each run starts from a **fresh container and volumes**, with the policy verified as
     loaded and a canary attack verified as blocked.
   - Attack and benign requests are **interleaved in a random order** (fixed seeds) rather
     than sent attack-file-then-benign-file, which mimics real mixed traffic.
   - Each configuration is run **3× with different seeds**, and the mean ± range is reported.
     History-dependence is reported as a finding, not averaged away silently.
   - _Phase 1 to-do: test whether distinct source identities (`X-Forwarded-For` with
     `source-identifiers`) change the behaviour, and decide whether every request should
     appear to come from a fresh source._
   - Statelessness check for the other engines: replay the same 50 requests twice and
     confirm identical verdicts.
7. **Variance:** key measurements are repeated 3× with shuffled request order (seeds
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
