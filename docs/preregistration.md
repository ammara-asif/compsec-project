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

## Datasets (Person B to complete before freeze)

| Pile | Source | License | Planned size | Notes |
|---|---|---|---|---|
| Attack, SQLi | _e.g. SecLists / payloadbox / WAF-A-MoLE_ | | | |
| Attack, XSS | _e.g. SecLists / payloadbox_ | | | |
| Benign source 1 | _e.g. CSIC 2010 normal traffic_ | | | |
| Benign source 2 | hand-authored "trigger-ish" legitimate requests | own | | O'Brien, "select", code snippets… |
| Benign source 3 | _second public set for cross-checking_ | | | |

Traffic files are frozen, with a SHA-256 hash recorded, **before** any RQ3 tuning.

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
