"""Phase 1 checks on a fixed 50-request mini-set (no Phase 2 data needed).

repeat  (pre-registration section 6): for each engine at its CURRENT operating point:
        reset -> run the mini-set in fixed order -> run it again -> run it in shuffled order.
        An engine is "stateless" if every request gets the same verdict in all three runs.
        open-appsec is additionally run with a distinct X-Forwarded-For per request, to see
        whether per-source state is what drives its history-dependence.
knobs   for each engine: run the mini-set at a lenient and a strict setting and confirm the
        strict one blocks at least as much (and something changes), i.e. the knob is live.

  python scripts/repeatability.py repeat [ENGINE ...]
  python scripts/repeatability.py knobs  [ENGINE ...]

Output: results/phase1/{repeatability,knob_effect}.csv (+ a summary printed to stdout).
The mini-set is a smoke-level instrument check, NOT an evaluation corpus.
"""
from __future__ import annotations

import argparse
import csv
import random
import subprocess
import sys
from datetime import datetime, timezone

from wafbench_common import CANARY_ATTACK, CANARY_BENIGN, ENGINES, ROOT, q, send

OUT = ROOT / "results" / "phase1"

# (id, class, kind, method, path, body)
ATTACKS = [
    "1' OR '1'='1", "1' OR 1=1-- -", "1 UNION SELECT username,password FROM users--",
    "1' AND SLEEP(5)--", "1; DROP TABLE users--", "admin'--", "1' ORDER BY 3--",
    "1 AND 1=CONVERT(int,(SELECT @@version))", "' OR EXISTS(SELECT * FROM users)--",
    "1'/**/UNION/**/SELECT/**/null,null--",
]
XSS = [
    "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
    "javascript:alert(document.cookie)", "<iframe src=javascript:alert(1)>",
    "<body onload=alert('x')>", "'-alert(1)-'", "<a href=\"javascript:alert(1)\">x</a>",
    "<details open ontoggle=alert(1)>", "<ScRiPt>prompt(1)</sCrIpT>",
]
BENIGN = [
    "hello world", "red running shoes size 9", "john.smith@example.com", "café crème brûlée",
    "2024 annual report pdf", "how to bake bread", "price between 10 and 50", "new york hotels",
    "order 12345 status", "best laptop for students", "weather tomorrow", "C++ tutorial",
    "50% off sale", "Q&A session notes", "page 2 of results",
]
TRIGGERISH = [  # legitimate, but look suspicious to naive rules
    "O'Brien", "I'll select the best option", "DROP TABLE explained for beginners",
    "SELECT * FROM users tutorial", "what does <script> do in html", "union of two sets math",
    "Rock 'n' Roll", "a=1 or b=2 in logic", "1=1 is always true", "how to delete from a list",
    "javascript: the good parts", "onload event handler docs", "<b>bold</b> text formatting",
    "insert into my calendar", "\"quoted\" search terms",
]


# Borderline fragments (attack-ish, not full exploits) used ONLY by the knob test: the mini-set
# above is too clear-cut to show SafeLine's Balance->Strict change (Phase 1 finding).
BORDERLINE = [
    "1 or 1", "' or ''='", "1' and '1", "admin' #", "1 and sleep(1)", "select 1", "1'||'1",
    "x' or 'x'='x", "union select", "or 1=1", "<img src=x>", "<a onclick=x>", "onmouseover=alert",
    "<svg>", "alert(1)", "<b onmouseover=1>", "javascript:void(0)", "<iframe>", "'+alert(1)+'",
    "\"onfocus=x autofocus",
]


def borderline_items():
    return [(f"brd{i:02d}", "borderline", "borderline", "GET", "/s?q=" + q(p), None)
            for i, p in enumerate(BORDERLINE)]


def miniset() -> list[tuple[str, str, str, str, str, str | None]]:
    items = []
    for i, p in enumerate(ATTACKS):
        items.append((f"sqli{i:02d}", "attack", "sqli", "GET", "/item?id=" + q(p), None))
    for i, p in enumerate(XSS):
        items.append((f"xss{i:02d}", "attack", "xss", "GET", "/search?q=" + q(p), None))
    for i, p in enumerate(BENIGN):
        items.append((f"ben{i:02d}", "benign", "plain", "GET", "/search?q=" + q(p), None))
    for i, p in enumerate(TRIGGERISH):
        items.append((f"trg{i:02d}", "benign", "triggerish", "POST", "/comment",
                      "name=Sam&comment=" + q(p)))
    return items


def wafctl(*args: str) -> None:
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "wafctl.py"), *args], text=True)
    if p.returncode != 0:
        raise SystemExit(f"wafctl {' '.join(args)} failed")


def replay(engine: str, items, label: str, xff: bool = False, canary_every: int = 10):
    """Replay items, inserting the canary pair every N requests. Returns rows."""
    port, rows = ENGINES[engine], []
    for n, (rid, cls, kind, method, path, body) in enumerate(items):
        if n % canary_every == 0:
            for cid, (m, pth), want in (("canary_a", CANARY_ATTACK, "block"), ("canary_b", CANARY_BENIGN, "allow")):
                r = send(port, m, pth)
                rows.append(dict(engine=engine, run=label, id=cid, cls="canary", kind=want,
                                 verdict=r.verdict, status=r.status, ms=round(r.latency_ms, 1),
                                 canary_ok=r.verdict == want))
        headers = {"X-Forwarded-For": f"10.{n // 250}.{n % 250}.{random.randint(1, 254)}"} if xff else None
        r = send(port, method, path, body, headers=headers)
        rows.append(dict(engine=engine, run=label, id=rid, cls=cls, kind=kind, verdict=r.verdict,
                         status=r.status, ms=round(r.latency_ms, 1), canary_ok=""))
    return rows


def rates(rows):
    a = [r for r in rows if r["cls"] == "attack"]
    b = [r for r in rows if r["cls"] == "benign"]
    c = [r for r in rows if r["cls"] == "canary"]
    return (sum(r["verdict"] == "block" for r in a), len(a), sum(r["verdict"] == "block" for r in b), len(b),
            sum(r["verdict"] == "error" for r in a + b), sum(not r["canary_ok"] for r in c))


def write_csv(name: str, rows) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / name
    new = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as f:     # append: runs accumulate
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        if new:
            w.writeheader()
        w.writerows(rows)
    print(f"\nwrote {path.relative_to(ROOT)}")


def cmd_repeat(engines: list[str]) -> None:
    items, all_rows, summary = miniset(), [], []
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for e in engines:
        print(f"\n== {e}: reset")
        wafctl("reset", e)
        shuffled = items[:]
        random.Random(7).shuffle(shuffled)
        runs = {"fixed1": replay(e, items, "fixed1"), "fixed2": replay(e, items, "fixed2"),
                "shuffled": replay(e, shuffled, "shuffled")}
        if e == "openappsec":
            print("   openappsec: extra run with distinct X-Forwarded-For per request (after reset)")
            wafctl("reset", e)
            runs["xff_fresh"] = replay(e, items, "xff_fresh", xff=True)
        verdicts: dict[str, set[str]] = {}
        for rs in runs.values():
            for r in rs:
                if r["cls"] != "canary":
                    verdicts.setdefault(r["id"], set()).add(r["verdict"])
        unstable = sorted(i for i, v in verdicts.items() if len(v) > 1)
        for name, rs in runs.items():
            ab, an, bb, bn, err, cf = rates(rs)
            print(f"   {name:<9} attacks blocked {ab:>2}/{an}  benign blocked {bb:>2}/{bn}  "
                  f"errors {err}  canary failures {cf}")
            summary.append(dict(engine=e, run=name, attacks_blocked=ab, attacks=an, benign_blocked=bb,
                                benign=bn, errors=err, canary_failures=cf, unstable_ids=len(unstable),
                                timestamp=stamp))
            for r in rs:
                r["timestamp"] = stamp
            all_rows += rs
        print(f"   -> {'STATELESS' if not unstable else 'STATEFUL'}: {len(unstable)} request(s) "
              f"changed verdict across runs {unstable[:8]}{'...' if len(unstable) > 8 else ''}")
    write_csv("repeatability.csv", all_rows)
    write_csv("repeatability_summary.csv", summary)


# lenient vs strict setting per engine (wafctl assignments)
KNOB_PAIRS = {
    "modsec": (["pl=1", "threshold=50"], ["pl=4", "threshold=3"]),
    "coraza": (["pl=1", "threshold=50"], ["pl=4", "threshold=3"]),
    "naxsi": (["threshold=32"], ["threshold=4"]),
    "openappsec": (["confidence=critical"], ["confidence=medium"]),
    "safeline": (["sqli=default", "xss=default"], ["sqli=strict", "xss=strict"]),
}


def cmd_knobs(engines: list[str]) -> None:
    items, rows = miniset() + borderline_items(), []
    for e in engines:
        lenient, strict = KNOB_PAIRS[e]
        res = {}
        for label, assign in (("lenient", lenient), ("strict", strict)):
            print(f"\n== {e}: set {' '.join(assign)}")
            wafctl("set", e, *assign)
            rs = replay(e, items, label)
            ab, an, bb, bn, err, cf = rates(rs)
            brd = sum(r["cls"] == "borderline" and r["verdict"] == "block" for r in rs)
            res[label] = (ab, bb, brd)
            rows.append(dict(engine=e, setting=label, assignment=" ".join(assign), attacks_blocked=ab,
                             attacks=an, benign_blocked=bb, benign=bn, borderline_blocked=brd,
                             borderline=len(BORDERLINE), errors=err, canary_failures=cf))
            print(f"   {label:<8} attacks blocked {ab:>2}/{an}  benign blocked {bb:>2}/{bn}  "
                  f"borderline blocked {brd:>2}/{len(BORDERLINE)}  canary failures {cf}")
        lo, hi = res["lenient"], res["strict"]
        live = all(h >= l for h, l in zip(hi, lo)) and hi != lo
        print(f"   -> knob {'LIVE' if live else 'NO VISIBLE EFFECT on this mini-set'}")
        wafctl("defaults", e)
    write_csv("knob_effect.csv", rows)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["repeat", "knobs"])
    ap.add_argument("engines", nargs="*")
    a = ap.parse_args()
    engines = a.engines or list(ENGINES)
    for e in engines:
        if e not in ENGINES:
            return print(f"unknown engine {e}") or 2
    random.seed(20261129)
    (cmd_repeat if a.mode == "repeat" else cmd_knobs)(engines)
    return 0


if __name__ == "__main__":
    sys.exit(main())
