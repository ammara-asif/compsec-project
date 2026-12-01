"""Phase 2 steps 2.3 + bias control: spot-validate the attack set and measure CRS overlap.

Two honesty checks the preregistration commits us to, both run against the built manifest:

  --sample   draw n=200 attacks (100 sqli + 100 xss) with a fixed seed into a worksheet for a
             human to hand-check as well-formed, exploitable-shaped payloads (prereg item 3).
  --report   read the filled-in worksheet and print the validated fraction + seed. Flags it as
             a data-quality finding if < 90% are valid.
  --overlap  measure how much of our attack pile also appears in the CRS regression corpus,
             which would flatter ModSecurity/Coraza (prereg item 4). Exact + normalised.

The validated fraction, the seed, and the overlap fraction all go into the paper; the overlap
is reported as a limitation and is NOT silently removed after seeing per-engine results.
"""
from __future__ import annotations

import argparse
import re
import urllib.parse
from pathlib import Path

from traffic_schema import DATA, RAW, MANIFEST, Request, read_jsonl, normalise

WORKSHEET = DATA / "validation_worksheet.tsv"
AUTO_REPORT = DATA / "validation_auto.tsv"
CRS_PAYLOADS = RAW / "crs-tests" / "crs_payloads.txt"
SEED = 20261129
N_PER_TYPE = 100


def _payload_of(r: Request) -> str:
    """Recover the raw payload we wrapped: the decoded value of the id/q parameter, whether it
    was placed in the query string (GET) or the form body (POST) -- see build_traffic.py
    apply_placement."""
    qs = urllib.parse.urlsplit(r.path).query
    params = urllib.parse.parse_qs(qs, keep_blank_values=True)
    if not params and r.body:
        params = urllib.parse.parse_qs(r.body, keep_blank_values=True)
    for key in ("id", "q"):
        if key in params:
            return params[key][0]
    return r.body or r.path


# ---- automated STRUCTURAL validation (prereg item 3, method #2: 100% coverage) ----
# These regexes test WELL-FORMEDNESS / injection-shape, NOT exploitability against a live
# target (that is the optional "bonus" in plan 2.3, needing a vulnerable DB/browser). A
# payload is structurally valid if it carries at least one real injection construct, rather
# than being a bare token (a lone quote, a word) that could not alter a query or fire script.

_SQLI_SIGS = [
    r"['\")]\s*(or|and|union|;|--|#|\|\|)",     # quote/paren break-out into a clause/comment
    r"\)\s*(or|and)\s*[\('\"\w]",               # ) or (a=a  /  ) or '
    r"\b(or|and)\b\s*['\"(]?\s*[\w'\"]+\s*(=|<|>|\blike\b)\s*['\"(]?\s*[\w'\"]+",  # or 1=1 / or 'a'='a / or a=a
    r"\bunion\b(\s+all)?\s+select\b",           # UNION (ALL) SELECT
    r"\bselect\b.+\bfrom\b",                    # SELECT ... FROM
    r"\(\s*select\b",                           # subquery (SELECT ...
    r"\bcase\s+when\b",                         # boolean-blind CASE WHEN
    r"\b(insert\s+into|update\b.+\bset\b|delete\s+from)\b",
    r"\b(drop|create|alter)\s+(table|database|user)\b",
    r"(--\s|--$|--[+-]|#|/\*)",                 # SQL comment terminator
    r";\s*\w",                                  # stacked query
    r"\b(sleep|benchmark|pg_sleep|rand|randomblob)\s*\(",   # time/boolean-based
    r"\bwaitfor\s+delay\b",
    r"\b(updatexml|extractvalue|gtid_subset|exp|floor|concat|concat_ws|"
    r"group_concat|elt|iif|json_keys|polygon|multipoint)\s*\(",  # error-based funcs
    r"\bexec(ute)?\s*[\(\s]",                   # exec()/execute
    r"\bchar\s*\(\s*\d+",                       # char(65) obfuscation
    r"\b(convert|cast)\s*\(",                   # type-juggling functions
    r"@@\w+",                                   # system variable (@@version)
    r"\b(information_schema|sysobjects|pg_catalog|dual)\b",  # schema enumeration
    r"\[RANDNUM\d*\]|\[SLEEPTIME\]|\[ORIGVALUE\]",  # sqlmap template placeholders (well-formed template)
]
_XSS_SIGS = [
    r"<\s*script\b",
    r"\bon\w+\s*=",                             # event handler: onerror=, onload=, ...
    r"javascript\s*:",
    r"<\s*(svg|img|iframe|body|object|embed|video|audio|details|marquee)\b[^>]*",
    r"\b(alert|prompt|confirm|eval)\s*\(",
    r"document\s*\.\s*(cookie|location|write|domain)",
    r"window\s*\.\s*(location|open)",
    r"String\s*\.\s*fromCharCode",
    r"<\s*[a-z][a-z0-9]*\b[^>]*\bsrc\s*=",      # tag with src= (script/iframe injection)
    r"&#x?[0-9a-f]+;?",                          # numeric/hex HTML entity obfuscation
    r"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}",            # js hex/unicode escape obfuscation
    r"expression\s*\(",                          # CSS expression()
]
_SQLI_RE = [re.compile(p, re.I) for p in _SQLI_SIGS]
_XSS_RE = [re.compile(p, re.I) for p in _XSS_SIGS]


def wellformed(payload: str, attack_type: str) -> bool:
    """True iff the payload is structurally a well-formed attack of its type. Tested against the
    raw payload and its URL-decoded forms, since many list entries are percent-encoded."""
    sigs = _SQLI_RE if attack_type == "sqli" else _XSS_RE if attack_type == "xss" else []
    if not sigs:
        return False
    cands = {payload}
    try:
        cands.add(urllib.parse.unquote(payload))
        cands.add(urllib.parse.unquote_plus(payload))
    except Exception:  # noqa: BLE001 - malformed %-escapes just fall back to the raw form
        pass
    return any(rx.search(c) for rx in sigs for c in cands)


def cmd_auto() -> int:
    """Automated structural screen over the WHOLE attack pile (100% coverage)."""
    attacks = [r for r in read_jsonl(MANIFEST) if r.cls == "attack"]
    tally = {"sqli": [0, 0], "xss": [0, 0]}          # type -> [valid, total]
    with AUTO_REPORT.open("w", encoding="utf-8", newline="\n") as f:
        f.write("# Automated STRUCTURAL validation (not exploitability). "
                "auto_valid=1 means the payload carries a real injection construct.\n")
        f.write("auto_valid\tid\tattack_type\tpayload\n")
        for r in sorted(attacks, key=lambda x: x.id):
            ok = wellformed(_payload_of(r), r.attack_type)
            tally.setdefault(r.attack_type, [0, 0])
            tally[r.attack_type][0] += int(ok)
            tally[r.attack_type][1] += 1
            f.write(f"{int(ok)}\t{r.id}\t{r.attack_type}\t{_payload_of(r)}\n")
    tot_v = sum(v for v, _ in tally.values())
    tot_n = sum(n for _, n in tally.values())
    print(f"Automated structural validation (full corpus), per-payload verdicts -> "
          f"{AUTO_REPORT.name}")
    for t, (v, n) in tally.items():
        if n:
            print(f"  {t:4s}: {v}/{n} = {v / n:.1%} well-formed")
    print(f"  ALL : {tot_v}/{tot_n} = {tot_v / tot_n:.1%} well-formed" if tot_n else "no attacks")
    print("NOTE: structural well-formedness, NOT live exploitability (plan 2.3 bonus). "
          "The hand-checked n=200 (--sample/--report) remains the pre-registered confirmation.")
    return 0


def cmd_sample() -> int:
    import random
    attacks = [r for r in read_jsonl(MANIFEST) if r.cls == "attack"]
    rng = random.Random(SEED)
    rows = []
    for atype in ("sqli", "xss"):
        pool = [r for r in attacks if r.attack_type == atype]
        rows += rng.sample(pool, min(N_PER_TYPE, len(pool)))
    with WORKSHEET.open("w", encoding="utf-8", newline="\n") as f:
        f.write(f"# Spot-validation worksheet. seed={SEED}, n={len(rows)}. "
                "Put 1 (well-formed, exploitable-shaped) or 0 in the `valid` column. "
                "`suggested` is the automated structural verdict -- a hint to confirm or "
                "override, NOT the human answer.\n")
        f.write("valid\tsuggested\tid\tattack_type\tpayload\n")
        for r in rows:
            sug = int(wellformed(_payload_of(r), r.attack_type))
            f.write(f"\t{sug}\t{r.id}\t{r.attack_type}\t{_payload_of(r)}\n")
    print(f"Wrote {WORKSHEET.name}: {len(rows)} payloads to hand-check (seed={SEED}).")
    print("Confirm/override the `valid` column (1/0), then: "
          "python scripts/validate_attacks.py --report")
    return 0


def cmd_report() -> int:
    if not WORKSHEET.exists():
        print("No worksheet. Run --sample first.")
        return 1
    total = valid = blank = 0
    for line in WORKSHEET.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or line.startswith("valid\t") or not line.strip():
            continue
        cell = line.split("\t", 1)[0].strip()
        total += 1
        if cell == "1":
            valid += 1
        elif cell == "0":
            pass
        else:
            blank += 1
    checked = total - blank
    print(f"seed={SEED}  sampled={total}  checked={checked}  blank={blank}")
    if checked:
        frac = valid / checked
        print(f"validated fraction = {valid}/{checked} = {frac:.1%}")
        if frac < 0.90:
            print("  FINDING: < 90% well-formed -> widen the check and report as data quality "
                  "(prereg item 3).")
    else:
        print("  Nothing checked yet -- fill the `valid` column.")
    return 0


def cmd_overlap() -> int:
    if not CRS_PAYLOADS.exists():
        print(f"No CRS payloads at {CRS_PAYLOADS.relative_to(DATA.parent)}. See fetch_sources.py "
              "'crs-tests' (extract the CRS regression test strings, one per line).")
        return 1
    crs_exact = set()
    crs_norm = set()
    for line in CRS_PAYLOADS.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            crs_exact.add(s)
            crs_norm.add(normalise(s))
    attacks = [r for r in read_jsonl(MANIFEST) if r.cls == "attack"]
    n = len(attacks)
    exact = norm = 0
    for r in attacks:
        p = _payload_of(r)
        if p in crs_exact:
            exact += 1
        if normalise(p) in crs_norm:
            norm += 1
    print(f"attack payloads: {n}   CRS payloads: {len(crs_exact)}")
    print(f"exact overlap      : {exact}/{n} = {exact / n:.1%}" if n else "no attacks")
    print(f"normalised overlap : {norm}/{n} = {norm / n:.1%}" if n else "")
    print("Report this as a limitation; do NOT remove overlapping payloads after seeing results.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate attacks + CRS-overlap check.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--sample", action="store_true", help="draw the n=200 validation worksheet")
    g.add_argument("--report", action="store_true", help="summarise the filled worksheet")
    g.add_argument("--auto", action="store_true",
                   help="automated structural validation over the whole attack pile")
    g.add_argument("--overlap", action="store_true", help="measure overlap with CRS test payloads")
    args = ap.parse_args()
    if args.sample:
        return cmd_sample()
    if args.report:
        return cmd_report()
    if args.auto:
        return cmd_auto()
    return cmd_overlap()


if __name__ == "__main__":
    raise SystemExit(main())
