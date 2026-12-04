# RQ4: where do ModSecurity and Coraza disagree on the identical CRS?

RQ4 is the pre-registered optional question: ModSecurity v3 (on nginx) and Coraza (on Caddy) run
byte-identical CRS 4.25.2 (`docs/versions.md`). Where do they disagree, and why?

It uses no new measurement runs:
- **Grid-wide counts:** `results/metrics.csv`, all 32 grid points, seed 1. Script:
  `scripts/report_rq4.py`, output `results/rq4/disagreement.md`.
- **Per-request verdicts:** the local raw logs at PL1–PL4, threshold 5, 3 seeds each.
- **Rule-level diagnostics:** `scripts/crs_diff.py`, output `results/rq4/crs_diff.md`.
  - It replays the traffic through both engines at the 14 grid points whose counts differ.
  - It re-sends each disagreeing request at threshold 3, so both engines log every rule that
    fired.
  - It writes no raw log and no `runs.csv` row.
- **Minimal reproductions:** `why_blocked.py --ids` and hand-built inputs, quoted below.

## Headline

- **The two engines agree almost everywhere.**
  - Detection is identical at 23 of 32 grid points and within 4 of 3,000 attacks at the rest.
  - CSIC false positives are identical everywhere.
  - The per-request disagreement sets are identical on all 3 seeds.
- **Cross-machine check:** `crs_diff.py`'s replay on Person A's machine reproduced Person B's
  seed-1 counts exactly, on both engines, at all 14 points (28/28 rows).
- **All disagreements fall into five causes.** None of them is "a CRS rule behaves differently
  by design". Each is a difference in the layer around the rules:

| # | Cause | Layer | Effect | Where it shows |
|---|---|---|---|---|
| 1 | Raw `#` in the URL | front end (nginx vs Caddy) | ModSecurity +41 NASA FPs | thresholds 5–7, every PL: the whole ~0.6pp FPR gap |
| 2 | Regex counts bytes vs characters (rule 942460) | regex engine | ModSecurity flags non-English text; also detects a few more payloads with typographic punctuation | PL3–PL4 |
| 3 | Same rules fire, totals differ by 5 points | score accounting | either engine scores one extra 5-point (critical) increment | a few requests near a threshold |
| 4 | Detection-library / regex-port differences (941100, 941320, 934100) | operator implementation | ±1 attack | single high-threshold points |
| 5 | Coraza `@pmFromFile` misses after a `word:` prefix (rule 930120) | operator implementation | Coraza misses some LFI list entries | 1 benign request here; a possible Coraza false negative |

## 1. Raw `#` fragment: the front end, not the WAF

- **What:** the NASA logs contain 41 requests whose path has a raw `#`, for example
  `GET /elv/elvpage.htm#VIDPICS`.
- **Effect:** ModSecurity blocks all 41 at every PL with threshold 5 or 7; Coraza allows all 41.
  This is the ModSecurity–Coraza FPR gap noted in Phase 4 and Phase 5.
- **ModSecurity:** CRS **920610** ("Raw (unencoded) fragment in request URI", critical, +5) fires.
  With 920350's 3 points that makes 8, over the threshold of 5.
- **Coraza:** Caddy (Go `net/http`) re-encodes the raw `#` as `%23` before Coraza evaluates the
  request. Coraza logs `[uri "/elv/elvpage.htm%23VIDPICS"]`, so 920610 cannot match.
- **Reading:** this is a deployment difference. The same Coraza library behind an nginx connector
  would likely behave like ModSecurity.
- **For practitioners:** "ModSecurity vs Coraza" FPR comparisons include the web server in front.
  Real browsers never send fragments, so these 41 lines are odd legacy client requests.

## 2. Bytes vs characters (rule 942460, PL3+)

- **The rule:** CRS **942460** ("Meta-Character Anomaly Detection Alert – Repetitive Non-Word
  Characters", PL3, +3) looks for 4 non-word characters in a row.
- **ModSecurity** evaluates the regex on bytes. A multi-byte UTF-8 character (`Ó`, `€`, `李`, an
  emoji) is 2–4 bytes, and each byte is a non-word character. So one accented letter plus its
  neighbours can complete the run.
- **Coraza's** Go regex counts characters, so the rule does not fire.
- **Effect on benign traffic:** at PL3/t15 ModSecurity blocks 10 more hand-authored requests
  than Coraza, all of them non-English text. Examples:
  - names: `Seán Ó Ríordáin`, `Pádraig Ó Súilleabháin`, `Nguyễn Thị Hương`, `李伟`, `Þórólfur`
  - reviews: `Sehr gut! Würde ich wieder kaufen 👍`, `Prix: 25€, livraison gratuite dès 50€`
  - an emoji display name, and a Chinese file name
- **Effect on attacks:** the same mechanism lets ModSecurity detect 1–4 more SQLi/XSS payloads at
  PL3/PL4 with high thresholds. Those payloads contain typographic characters such as `–`, `′`
  and `‘`, for example `' or 1=1 –`. This is the whole detection gap at those points.
- **Reading:** at PL3+ ModSecurity's CRS penalises non-ASCII text, which is a fairness and
  internationalisation issue for non-English sites. Coraza does not.

## 3. Same rules, different totals (score accounting)

- **What:** on 3 requests (2 NASA/hand-authored benign, 1 XSS probe) both engines log the same
  set of rules, yet the inbound totals
  differ by exactly 5 (one critical increment). The direction varies:
  - **`GET /mdss/srqa/../MDSS.html` (NASA):** both log 920350 + 930100 + 930110. ModSecurity
    totals 13. Coraza totals 18, and its own breakdown says `LFI=15` from two logged 5-point
    LFI rules. So Coraza blocks it at threshold 15 and ModSecurity does not.
  - **XSS probe `?q=\x3c` at PL4:** both log 920350 + 920273 + 920460. ModSecurity totals 18 and
    Coraza 13.
- **Likely mechanism (not confirmed):** the engines differ in whether a rule that matches
  several variables adds its score once or once per match. Our logs show one message per rule
  on both engines.
- **Effect:** about ±1 verdict at single grid points.

## 4. Operator implementations (single requests)

- **941100 (libinjection XSS):** fires on ModSecurity only, for
  `<x xmlns:ev=... ev:event="load" ...>`. ModSecurity uses the C libinjection and Coraza a Go
  port. Effect: +1 attack for ModSecurity at PL1/t10.
- **941320 (XSS HTML tag handler, PL2):** fires on Coraza only, for `<script>alert(1)</script>`.
  Effect: +1 attack for Coraza at PL2/t30.
- **934100 (Node.js injection):** ModSecurity logs it 3 times on one XSS payload, Coraza once
  (+10 points). Effect: +1 attack for ModSecurity at PL1/t50.
- **920460 (abnormal escape characters, PL4):** fires on ModSecurity only, for the NASA path
  `/shuttle/technology\images`, which contains a raw backslash. This is probably front-end
  normalisation again. Effect: +1 NASA FP for ModSecurity at PL4/t10.

## 5. Coraza `@pmFromFile` misses after a `word:` prefix (rule 930120)

- **The request:** the hand-authored ticket comment `Diff: -old_value +new_value in config.yaml`.
  It is blocked by ModSecurity at PL1–PL3/t5 and PL4/t20, and allowed by Coraza.
- **ModSecurity:** CRS **930120** ("OS File Access Attempt", `@pmFromFile lfi-os-files.data`,
  +5) matches `config.yaml`. Coraza fires nothing on it.
- **Identical inputs ruled out:** the data file is byte-identical in both images (sha256
  `4aa0dcb4…`) and so is the rule text, so the difference is in Coraza.
- **Minimal reproductions** (form field `body`, PL1/t5, where a block means 930120 fired):

| Value | ModSecurity | Coraza |
|---|---|---|
| `config.yaml` | block | block |
| `x: config.yaml`, `f: config.yaml`, `a:b config.yaml` | block | block |
| `Note: config.yaml`, `xy: config.yaml`, `Note : config.yaml`, `No:te config.yaml`, `http: config.yaml` | block | **allow** |
| `Note: database.yaml`, `Note: debug.log`, `Note: .htpasswd`, `Note: debian.cnf` | block | **allow** |
| `Note: etc/passwd` (930120 logs `etc/passwd`) | block | block |
| `see config.yaml Note:` | block | block |

- **Pattern:** Coraza misses list entries that contain no `/` whenever the value has an earlier
  colon preceded by two or more characters. Entries with a `/` still match.
- **Independent reproduction:** plain `curl` with a hostname `Host` header (so only 930120 can
  push the score to 5) gives ModSecurity 403/403 and Coraza 403/**200** for `config.yaml` /
  `Note: config.yaml`. Coraza v3.8.1 is the latest release (checked 2026-12-05).
- **Root cause (from the Coraza v3.8.1 source, `internal/transformations/normalise_path_win.go`):**
  - `t:normalizePathWin` calls `stripWindowsADS` (lines 41-64). That function deliberately
    imitates how Windows resolves NTFS Alternate Data Streams (`file.txt:stream` opens
    `file.txt`), to stop a known WAF bypass.
  - It cuts the last path segment at its first `:`. When the value has no `/`, the whole value
    counts as that segment.
  - A leading single letter plus colon is kept as a drive letter.
  - So `Note: config.yaml` becomes `Note`, and `@pmFromFile` never sees `config.yaml`. The other
    cases follow the same way:
    - `x: config.yaml` is treated as a drive letter, so nothing is cut.
    - `Note: etc/passwd` has a `/`, and only the last segment, `passwd`, is checked for a colon.
    - `see config.yaml Note:` is cut after the filename.
  - The pattern matcher and the other two transformations behave normally.
  - ModSecurity's `normalizePathWin` does no Alternate Data Stream stripping.
- **Reading:** this is a security hardening applied too broadly, not a typo-level bug. The
  stripping makes sense for file paths. CRS, however, applies `t:normalizePathWin` to every
  argument value, including free text, where a colon is ordinary punctuation and cutting there
  hides the rest of the value from the rule.
- **Rules affected in CRS 4.25.2:** 930120, 930121, 930130, 930140.
- **Security note:** this is a **false negative in Coraza**. Prefixing a value with a short
  `word:` stops 930120 from flagging sensitive filenames such as `.htpasswd` or `debug.log`.
  - **Practical exploitability is unclear and probably limited.** Typical file-read payloads
    contain `/` (`../../.htpasswd`), and those are still caught.
  - The truncation hides a filename only when it sits after a colon in a slash-free value, or
    after a colon in the last path segment.
  - Whether a real application would open such a value as the target file has not been tested.
  - Our corpus is SQLi/XSS only, so it affected one benign request and no measured attack.
  - Per the plan's ethics section, it should be **disclosed privately to the Coraza
    maintainers** before the paper is public. That is the team's decision; nothing has been
    sent.

## Caveats

- Causes 3–5 rest on one to a few requests each. Cause 1 (41 requests) and cause 2 (18
  requests across PL3/PL4) are systematic.
- The rule-level diagnostics are single re-sends at threshold 3. CRS is deterministic, and
  pass 1 reproduced every count exactly.
- Every request carries the numeric Host header, so 920350 adds 3 points on both engines
  (`docs/phase5_rq3.md`, Host sensitivity). It is equal on both engines and does not cause any
  disagreement.
