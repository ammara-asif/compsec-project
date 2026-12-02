# Phase 0 go/no-go log

Pass criterion for each engine: it runs locally for free, as a reverse proxy in front of
our backend, and `python scripts/smoke_test.py` gives **GO**. That means benign requests reach
the backend and obvious SQLi/XSS gets a 403 or a reset.

| Engine | Runs free locally? | Own backend behind it? | Smoke test | Notes |
|---|---|---|---|---|
| ModSecurity + CRS | yes | yes | **GO** (5/5), 2026-11-29 | |
| Coraza + CRS | yes | yes | **GO** (5/5), 2026-11-29 | |
| NAXSI | yes (upstream prebuilt bookworm module) | yes | **GO** (5/5), 2026-11-29 | Scanner rules block curl's default User-Agent, so the harness must send a browser UA. |
| SafeLine CE | yes (CE 9.4.7, 7-day trial banner shown; core WAF works without license) | yes (`http://backend:80`) | **GO** (5/5), 2026-11-29 | bridge-mode tengine works; Defense Mode = block |
| open-appsec | yes (standalone, no account) | yes | **GO** (5/5 once fail-close is set; see Phase 1 resolution) | In Phase 0 it scored 2–5/5 depending on prior traffic. Cause: fail-open, not learning. |

**Decision rule (from plan.md):** if SafeLine **and** open-appsec both fail, stop and
re-scope: swap in another engine or pivot. Record the decision and the date here.

## Engine-specific notes

### SafeLine CE
- Needs SSSE3 (confirmed present) and about 1 GB of RAM or more for its 7 containers.
- The official compose uses `network_mode: host` for tengine. We override this to bridge
  networking (see `testbed/safeline/compose.override.yaml`) so it reaches the shared backend
  like every other engine. If tengine misbehaves in bridge mode, the fallback is Docker Desktop →
  Settings → Resources → Network → *Enable host networking*, with the upstream pointed at the
  host-published backend.
- `.env` **must** contain the internal secrets the official installer generates
  (`DETECTOR_MGMT_TOKEN`, `MGT_INTERNAL_TOKEN`, `MGT_LICENSE_INTEGRITY_KEY`,
  `DETECTOR_AES_KEY`). If they are empty, the components fail auth (401) and the UI shows
  "rules compile error, please check your params" when you add an application.
- Site configuration happens in the web UI, so it is a manual step. Record every click
  here so it can be reproduced:
  1. `https://localhost:9443`, then reset the admin password:
     `docker exec safeline-mgt resetadmin`
  2. Applications → Add Application: Domain `*`, port **8004** HTTP (delete the
     default 443 row), Reverse Proxy, upstream **http://backend:80**, name `wafbench`.
  3. Default application mode: **Defense Mode** ("Attacks will be blocked").
  4. Attack-detection settings (Application → Security → ATTACKS): the application uses
     **USE GLOBAL**. In the DB (`mgt_options.policy_group_global`), every semantic module
     (`m_sqli`, `m_xss`, …) is `"default"`, while `m_scanner` and `m_response` are `"disable"`.
     **Confirmed in the UI: "default" = Balance Mode.** This is the RQ1 default.
  5. **RQ3 knob:** each module has 4 settings: Disabled / Audit (log only) / **Balance** /
     **Strict**. Only Balance and Strict block, so SafeLine has **2 blocking operating
     points per module**. That is coarse, and it is a finding in itself. Set it per module
     via CUSTOMIZE, or globally.
     _Phase 1:_ scriptable with `docker exec safeline-mgt /app/mgt semantics <mode> m_<module>`
     (wrapped by `wafctl set safeline sqli=strict`). The effective value lives in
     `mgt_skynet_moudle.semantics` (site_id 0), **not** in `mgt_options.policy_group_global`.
- _Phase 1:_ tengine crash-loops (`host not found in upstream "backend:80"`) whenever the
  backend container is down, e.g. after a Docker Desktop restart. It recovers by itself once
  the backend is up. `wafctl up` starts the backend first.
- The UI shows an "Upgrade License / 7-day trial" banner. Check whether anything we use
  (semantic detection, logs) stops working after 7 days. If it does, record that here.

### open-appsec
- Standalone mode (no `AGENT_TOKEN`), with declarative policy in
  `testbed/openappsec/localconfig/local_policy.yaml`.
- Its only sensitivity knob is `minimum-confidence` with three values: medium, high and
  critical. That coarseness is already a finding for RQ3.
- `prevent-learn` mode learns online, so its state must be reset between runs
  (see preregistration §6).
- **PHASE 1 RESOLUTION (2026-11-29). The Phase 0 notes below are kept as the original record.**
  The "history-dependence" was **fail-open, not learning**:
  1. The fail-open flags are not settable through local policy or `settings.json` (the
     profile `agentSettings` are not picked up in standalone mode). They *are* honoured in
     the nginx attachment config `/dev/shm/cp_nano_http_attachment_conf`, which `wafctl`
     patches after start (`is_fail_open_mode_enabled: 0`, `is_fail_open_mode_hold_enabled: 0`),
     then reloads nginx and verifies that every worker logs `failure mode: fail-close`.
  2. With fail-close alone, attacks were blocked 200/200, but some benign requests were
     blocked at ~153 ms. That was the 150 ms "hold" timeout firing. With thread timeouts raised
     to 1000–1500 ms and the hold timeout to 3000 ms, verdicts were **identical across fixed,
     repeated, shuffled and fresh-source (X-Forwarded-For) runs** for both models
     (`results/phase1/repeatability*.csv`).
  3. Corrected model picture at `confidence=high`, fail-close, mini-set:
     - **Basic** model: 20/20 attacks blocked, 6/30 benign blocked.
     - **Advanced** model: 18/20 attacks blocked (misses `1; DROP TABLE users--` and
       `admin'--`), 2/30 benign blocked.
     The Phase 0 claim "Basic misses UNION SELECT and `<script>`" was also a fail-open artifact.
  4. The patch is lost whenever the agent rewrites the file at start. Because `ipc: host` is
     used, `/dev/shm` outlives the container, so a stale patched file can mislead.
     `wafctl reset` therefore always re-patches and re-verifies.
  5. nginx's master process dies if the container starts on **existing** state volumes
     (container restart, or Docker Desktop restart). open-appsec is therefore always started
     fresh (`wafctl up` / `reset`). A reset takes about 1–4 minutes, mostly policy loading.
  6. Fail-close under CPU contention produces false blocks: the benign canary failed once
     while SafeLine was booting. Measurements run one engine at a time.
  7. Idle CPU use is about 40% (the agent is busy even with no traffic).
- **On first start the declarative policy is NOT applied**, even with
  `autoPolicyLoad=true`, and `open-appsec-ctl --status` shows `Last policy update: None`.
  After every fresh start, run:
  `docker exec wafbench-openappsec-1 open-appsec-ctl --apply-policy /ext/appsec/local_policy.yaml`
  (from Git Bash, prefix the command with `MSYS_NO_PATHCONV=1`). Then confirm the status shows
  `/ext/appsec/local_policy.yaml`. The harness must do this check automatically.
- **Verdicts are STATEFUL (history-dependent). This is critical for the method.** The same
  request gets different verdicts depending on what traffic came before it:
  - Fresh agent, 40 alternating SQLi/XSS probes: `BBBBBBBBBBBB............................`
    (first 12 blocked, then everything allowed).
  - Next three repeats: `B.BBBBBB.....BBBBBBBB.BBBB…` then all `B` twice (it converges to
    blocking that source).
  - Benign requests from the same source stayed allowed throughout.
  - It is not a timeout fail-open: allowed and blocked requests both take about 5–7 ms. Note
    that the attachment *is* configured fail-open (`fail_open_timeout: 50`,
    thread timeouts of 100–150 ms), so under heavy replay load we must still watch latency.
  - It is not an nginx worker attachment problem: it reproduces with a single worker.
  - **Most likely cause: documented fail-open "transparency mode"**
    (docs: setup-instructions/setup-behavior-upon-failure). If the agent fails to inspect
    5 requests within 20 s, it stops inspecting **globally** for 1 min, then 5 min, then
    10 min on repeat failures. It also fails open if agent CPU stays above 85% for 30 s.
    That matches the long *contiguous* runs of allowed attacks. The setting is enabled by
    default and documented as configurable only from a SaaS profile, not from local policy.
  - Contributing cause still possible: `prevent-learn` mode (online learning and source
    reputation). `prevent` is just an alias for `prevent-learn`.
  - Same behaviour with the **Advanced model** (2026-11-29, fresh agent, 4 runs):
    `BBBB.BBB..BB....…`, `....B.BBBBBBBBBBBBBBBBBB....…`, `BBBB…BBBB....`, `…....BBBB…`.
  - **Phase 1 actions (blocking for open-appsec results):**
    1. Find a local way to set fail-**closed** (agent settings in `/etc/cp/conf/settings.json`
       or the attachment config), so an inspection failure shows up as a 403/5xx rather
       than a silent allow. If that is impossible, (2) is mandatory.
    2. The harness interleaves a **canary attack every N requests**. Any window where a
       canary passes is flagged as fail-open, and those requests are excluded and re-run.
       Fail-open rate is reported per run.
    3. Give Docker more RAM/CPU (currently 3.8 GB) and replay at a modest rate so we do not
       *cause* fail-open by overloading a laptop. Report the replay rate.
  - **Consequence:** replaying a corpus in a fixed order measures order-dependent behaviour,
    not detection. See preregistration §6 for the controls.
- **The agent contacts Check Point's cloud even in standalone mode**
  (`Fog address: inext-agents.cloud.ngen.checkpoint.com`, `Registration status: Succeeded`).
  We send no traffic logs to it (`log-destination.cloud: false`), but mention it in the Ethics
  and Limitations sections.
- **Policy reload is not instant.** Right after a fresh start or an `--apply-policy`,
  verdicts are unreliable for a while (we saw `Policy load status: Error`, then success
  about 6 minutes later). The harness must wait for `Policy load status: Success` **and**
  pass a canary attack before it starts timing a run.
- **ML model edition (decision needed).** The default install reports
  `AI model version: Simple model V1.0`, the "Basic" supervised model, which the vendor
  recommends only for test/monitor environments. The "Advanced" model is free but must be
  downloaded from my.openappsec.io, which requires a free account. It is mounted at
  `/advanced-model/open-appsec-advanced-model.tgz`. Options:
  (a) Basic model only: no account needed, but it understates open-appsec and
      reviewers will object.
  (b) Advanced model: the account is used only for a one-time download, and the agent
      still runs fully local/standalone. Record the model file hash in `versions.md`.
  (c) Both, reported as two configurations. This is the most informative option.

### Novelty sweep (plan "what to do first" #3)
- [ ] Search arXiv, Google Scholar and USENIX/NDSS/ACSAC/RAID from 2025-11 to 2026-11 for
  "WAF comparison", "open-source WAF evaluation", "ModSecurity SafeLine open-appsec", and
  "false positive matched". Record what you find here.

## Sign-off

- [x] All engines GO (2026-11-29). **Decision: proceed with all 5 engines, no re-scope.**
- [x] open-appsec Advanced model added and its hash recorded (2026-11-29)
- [x] `definitions.md` agreed by both members (2026-11-29; this tick was reverted by the
  phase-2 merge and restored on 2026-12-01)
- [x] `preregistration.md` agreed and frozen: registered 2026-12-01 at commit `3682c6f`
  (manifest `a4dcc747…`, 11,388 requests). `split.json` was regenerated for that manifest on
  2026-12-03; see the Deviations table.
- [x] Image digests recorded in `versions.md`
- [ ] Docs committed (this commit is the pre-registration timestamp)
