Open-SourceWAF Bake-Off: Step-by-Step Plan
A neutral,false-positive-matched comparison of architecturally different WAFs
Scope for a few-weeks course project (2 people): RQ1 (honest baseline + reconcile the contradictory
published numbers) and RQ3 (compare engines at a matched false-positive rate). RQ2/RQ4–6 are
optional extensions on the same data if time allows.
What you need: a laptop that can run several Docker containers, Python, and patience with config
files. No GPU, no paid APIs, no hosted/cloud WAFs (ethics + cost).
The idea in one paragraph
Several free WAFs use different internal designs: rule engines (ModSecurity+CRS, Coraza, NAXSI),
a semantic engine (SafeLine), and an ML engine (open-appsec). Everyone's published "how good is
it" numbers come from someone selling a product or a paper, and they define "false positive"
inconsistently (the same WAF appears as 18% and 95% wrong). You rebuild them all under identical
conditions, push the same attack + benign traffic through each, measure with one honest definition,
then tune them all to the same false-alarm rate and ask which design actually catches the most
attacks. That last question is what a real company needs and what no neutral study answers.
Phase 0 — Decisions and go/no-go checks (Week 1)
Do these before building anything. The whole project's novelty rests on them.
0.1 Confirm each WAF runs locally,free, as a reverse proxy. This is the #1 risk. For each engine,
verify its community/open-source edition installs in Docker on your machine and can sit in front of a
backend. Verify current status yourself — tool availability and free-tier terms change:
ModSecurity + OWASP CRS — mature, official Docker images exist. Lowest risk.
Coraza — Go reimplementation that runs the same CRS; deployable via Caddy/Envoy/proxy.
NAXSI — nginx module, different (whitelist/learning) rule style, not CRS.
SafeLine (Chaitin) — semantic engine, community edition, Docker install. Verify it runs free
locally and lets you put your own backend behind it.
open-appsec — ML engine, open source with a free tier. Verify the free tier gives you what you
need locally without a paid account.
Go/no-go: if SafeLine and open-appsec both can't run free locally, the project shrinks to "rule engines
only," which is more crowded and less novel. Decide then whether to proceed, swap in another
engine, or pivot. Don't discover this in week 4.
0.2 Lock the metric definitions in writing. This is half your RQ1 contribution. Put a
definitions.md in your repo stating exactly:
TP = attack request that was blocked; FN = attack that got through.
TN = benign request allowed; FP = benign request wrongly blocked.
Detection rate (recall/TPR) = TP / (TP + FN).
False Positive Rate (FPR) = FP / (FP + TN). ← the honest one.
False Discovery Rate (FDR) = FP / (FP + TP). ← the one vendors quote to look scary/good.
State that "block" = HTTP 403 (or connection reset), "allow" = request reaches the backend.
Write these once and never deviate. Half the published chaos is people silently using FDR,
"accuracy" on an imbalanced set, or different block definitions.
0.3 Pre-register. Commit a preregistration.md : your RQs, metrics, the FPR target for RQ3 (e.g.
1%), which engines/versions, which datasets. This is a credibility marker graders and reviewers
respect, and it stops you from fishing for a flattering result later.
0.4 Pin versions. Record exact image tags / CRS version / rule-set versions for every engine.
"ModSecurity" means nothing without "CRS 4.x, paranoia level N." Put them in the repo.
Deliverable at end of Week 1: every engine shown running in Docker with a trivial request,
definitions.md , preregistration.md , pinned versions.
Phase 1 — Build the testbed (Weeks 1–2)
1.1 One uniform layout. Every WAF sits as a reverse proxy in front of the same dummy backend. The
backend just echoes 200 OK (a tiny Flask/nginx "hello"). That way, a blocked request is visibly the
WAF's doing (403 / reset), and an allowed request reaches the echo.
Stand up one such pair per engine, on different ports:
localhost:8001 → ModSecurity+CRS → backend
localhost:8002 → Coraza (same CRS) → backend
localhost:8003 → NAXSI → backend
localhost:8004 → SafeLine → backend
localhost:8005 → open-appsec → backend
Use one docker-compose.yml so the whole testbed comes up with docker compose up . Keep the
backend identical across all five — only the WAF layer differs.
1.2 Make the "knobs" explicit. For RQ3 you must be able to tune each engine's strictness. Find and
document each engine's operating-point control:
ModSecurity/Coraza (CRS): paranoia level (PL1–PL4) and the anomaly score threshold. Lower
threshold = blocks more = more detections and more false positives.
NAXSI: its score thresholds in the rules.
SafeLine / open-appsec: whatever confidence/sensitivity setting they expose (verify; may be
coarser — if so, say so honestly in the paper). Write each engine's knob into
operating_points.md . If an engine only offers 2–3 discrete settings, that's a finding in itself
(you can't finely match its FPR).
client (your harness) ──> [ WAF container ] ──> [ dummy backend container ]
Deliverable: docker compose up brings all five WAF→backend pairs online; a one-line curl to each
returns 200 for a normal request and 403 for an obvious ' OR 1=1-- .
Phase 2 — Build the traffic (Weeks 2–3)
You need two labelled piles of HTTP requests. Quality and honesty of these piles decides the whole
paper.
2.1 Attack set (label = attack). Public SQLi and XSS payload collections exist (e.g. SecLists,
payloadbox lists, the WAF-A-MoLE dataset, the CSIC 2010 HTTP dataset's attack portion). Verify
licenses and cite sources. Keep SQLi and XSS separate so you can report per-class. Wrap each
payload into a real HTTP request (query string / body / header as appropriate).
2.2 Benign set (label = benign) — the hard, important part. False positives come from legitimate
traffic that looks a bit suspicious. A benign set of "hello world" requests proves nothing. You want
three sources so no single one biases the result (the document's RQ1 point):
A public normal-traffic set (e.g. the benign portion of CSIC 2010, or real request logs).
Legitimate requests that contain trigger-ish content: a user writing "O'Brien" in a name field, a
comment containing the word "select" or "script", a search for "DROP TABLE explained", SQL in
a code-snippet field, etc. These are the ones that separate a smart WAF from a dumb one.
A third source for cross-checking (another public set, or hand-authored realistic requests).
Report results per benign source so you can show which engine's advantage is real vs. an
artifact of one dataset.
2.3 Validation (don't skip — it's a known weakness in prior work). Many published "bypasses" are
malformed payloads that wouldn't actually exploit anything. For your attack set, spot-check that
payloads are genuinely well-formed attacks (a sample is enough for a course project; full validation
against a live MySQL/echo is a bonus). Note what fraction you validated.
2.4 Freeze and hash. Save both piles as files (one request per line, with a label and a source tag),
compute a checksum, and stop editing. Record counts: how many attacks, how many benign, from
which source. Watch the class balance — if benign hugely outnumbers attacks, "accuracy" becomes
meaningless (another RQ1 point you'll demonstrate).
Dataset schema (per request): id, source, class (attack/benign), attack_type
(sqli/xss/na), method, path, headers, body, notes .
Deliverable: two frozen, hashed, labelled traffic files with per-source counts documented.
Phase 3 — Build the harness (Week 3)
3.1 The replayer. A Python script that reads a traffic file, sends each request to a chosen WAF port,
and records the verdict: blocked (403 / reset) or allowed (reached backend → 200). Log everything
raw: request id, engine, operating-point setting, response code, latency, timestamp. Don't log just the
yes/no — you'll want the raw responses later.
3.2 The scorer. A second script that takes the logs + the ground-truth labels and computes
TP/FP/TN/FN and every metric in definitions.md , per engine, per operating point, per benign
source, per attack type. Output tidy CSVs.
3.3 Sanity check the harness itself. Send 10 obvious attacks and 10 obviously-clean requests
through one engine by hand and confirm the harness scores them correctly before trusting it on
thousands.
Deliverable: python run.py --engine modsec --traffic attacks.jsonl produces a raw log;
python score.py turns logs into metric tables.
Phase 4 — RQ1: honest baseline + reconciliation (Weeks 3–4)
4.1 Run every engine at its vendor-default setting against the full attack + benign traffic. Produce
the core table: per engine, detection rate and FPR (the honest definition), broken down by attack
type and benign source.
4.2 The reconciliation result (your opening hook). For ModSecurity specifically, recompute the
same run under the different definitions people publish — FPR vs FDR vs "accuracy" on your
imbalanced set — and show how one run yields wildly different headline numbers depending on the
definition and the benign dataset. This is exactly why published numbers range 18%–95%. Showing
it with your own data, under your own control, is a genuine contribution and a great Figure 1.
4.3 Paranoia-level sweep (cheap, high-value). For the CRS engines, run PL1→PL4 and show the
detection/FPR trade-off moving. This sets up RQ3.
Deliverable: the baseline table, the reconciliation figure, the PL sweep. You now have a result even if
everything after this slips.
Phase 5 — RQ3: robustness at equal cost (Weeks 4–6)
This is the headline. The logic: comparing WAFs at default settings is unfair because each is tuned
differently. So put them all on the same footing.
5.1 Pick the operating point. Choose a target FPR (e.g. 1% on the benign set). For each engine, adjust
its knob (paranoia level + anomaly threshold for CRS engines; sensitivity for SafeLine/open-appsec)
until its FPR on the benign set is as close to 1% as that engine allows.
5.2 The honesty caveat (state it plainly). Some engines won't hit exactly 1% because their knobs are
coarse. Report the actual achieved FPR for each, and compare at the nearest feasible point. "Engine X
can only be set to 0.3% or 4%, not 1%" is itself a finding practitioners care about.
5.3 The money result. With every engine pinned to ~1% FPR, report each one's detection rate. Now
the comparison is fair: same false-alarm budget, who catches the most attacks? Break it down by
SQLi vs XSS. This single table answers the question no neutral prior work does.
5.4 Better: the trade-off curve. Instead of one point, sweep each engine across several operating
points and plot detection rate vs FPR for all five on one graph (an ROC-style curve). The curve that
sits highest/leftmost is the more robust design. This is the strongest, most honest way to present it,
and it subsumes the single-point comparison.
Deliverable: the matched-FPR detection table + the detection-vs-FPR curves for all engines.
Phase 6 — Analyze, write, present (Weeks 6–8)
6.1 Analysis. Which paradigm won at matched FPR — rules, semantic, or ML? Where did
ModSecurity and Coraza (same CRS, different engine) disagree (a cheap RQ4 you get for free from
the logs)? Report variance by re-running key measurements with a couple of random seeds / dataset
shuffles.
6.2 Report outline (~8–12 pages, adjust to course):
1. Intro — WAFs matter; published numbers are inconsistent and vendor-driven; no neutral
cross-paradigm, FP-matched comparison exists.
2. Background — the three paradigms (rules/semantic/ML); the engines; the metric confusion.
3. Related work — the table from your deep-dive doc; state clearly what's done vs. your gap.
4. Method — testbed, traffic, harness, definitions, pre-registration, operating points.
5. RQ1 results — baseline table + the reconciliation figure + PL sweep.
6. RQ3 results — matched-FPR table + detection-vs-FPR curves.
7. Discussion — which paradigm is most robust per unit of false positives; practitioner advice.
8. Limitations — community editions only; your benign set isn't the whole world; coarse knobs on
some engines; attack set from public payloads; single machine.
9. Ethics — only self-hosted containers; no hosted services; private disclosure if you find a real
engine bug.
6.3 Presentation (~12 slides): the hook is the 18%–95% inconsistency and your clean remeasurement; the money slide is the detection-vs-FPR curve with five engines on it; close with the
practitioner takeaway ("at a 1% false-alarm budget, paradigm X catches the most").
6.4 Release the Docker harness, configs, traffic manifests, and scoring scripts. "Public, reproducible
harness" is one of your listed contributions — make it real.
Division oflabour (2 people)
Person A (you, the data engineer): Docker testbed, all five WAF deployments, operating-point
tuning, the replay harness. This is the heavy infra half and your strength.
Person B: the traffic piles (attack + benign sourcing, validation, labelling), the scorer, statistics,
and leading the writeup.
Both: agree definitions.md and preregistration.md together in week 1; both verify the
harness sanity checks.
If it's 3 people, the third owns the benign-traffic sourcing + validation (the most time-consuming,
quality-critical part) and the related-work section.
Risk register
Risk Mitigation
SafeLine/open-appsec won't run free
locally
Week-1 go/no-go. Swap engine or re-scope before building.
Coarse knobs → can't hit exactly 1%
FPR
Report achieved FPR; use the curve (5.4) instead of a single point.
Benign set biases the result Three benign sources; report per-source.
"WAF evasion is done" objection You're not attacking; you're the neutral FP-matched comparator.
Cite the table up front.
Malformed attack payloads inflate
"detection"
Spot-validate the attack set; report the validated fraction.
Class imbalance makes "accuracy"
meaningless
Report FPR and detection separately, never a single "accuracy";
make this an RQ1 point.
Results stale next release Pin versions; frame the harness as reusable.
Scope creep (RQ2–6) eats the
timeline
RQ1+RQ3 is the paper. Only add RQ4 (CRS-engine
disagreement, free from logs) if ahead.
What to do first (this week)
1. Go/no-go: get all five engines running in Docker as reverse proxies (0.1). If SafeLine and openappsec don't run free locally, stop and reassess.
2. Write definitions.md and preregistration.md (0.2, 0.3).
3. Do the final 12-month novelty sweep the deep-dive recommends — confirm nobody published
a neutral, FP-matched, cross-paradigm open-source-WAF comparison since the doc was
written.
Only after those three do you start building traffic and the harness.