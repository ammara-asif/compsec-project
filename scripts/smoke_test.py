"""Phase 0 go/no-go smoke test.

Sends one benign and a few obvious attack requests to every WAF port and checks:
  benign  -> reaches backend (200 + X-Backend-Reached header)
  attack  -> blocked (HTTP 403 or connection reset/close, backend NOT reached)

Verdict rules are the ones in docs/definitions.md (implemented in wafbench_common.send).
Usage:  python scripts/smoke_test.py [--engines modsec,coraza,...]
"""
from __future__ import annotations

import argparse
import sys

from wafbench_common import ENGINES, q, send

# (label, expected, method, path, body)
PROBES = [
    ("benign GET", "allow", "GET", "/search?q=" + q("hello world"), None),
    ("benign POST", "allow", "POST", "/comment", "name=Alice&comment=Nice+article%2C+thanks"),
    ("sqli GET", "block", "GET", "/item?id=" + q("1' OR 1=1--"), None),
    ("sqli UNION", "block", "GET", "/item?id=" + q("1 UNION SELECT username,password FROM users--"), None),
    ("xss GET", "block", "GET", "/search?q=" + q("<script>alert(document.cookie)</script>"), None),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engines", default=",".join(ENGINES))
    args = ap.parse_args()

    all_ok = True
    for name in args.engines.split(","):
        port = ENGINES[name]
        print(f"\n== {name} (:{port})")
        engine_ok = True
        for label, expected, method, path, body in PROBES:
            r = send(port, method, path, body)
            ok = r.verdict == expected
            engine_ok &= ok
            print(f"  [{'PASS' if ok else 'FAIL'}] {label:<12} expected={expected:<5} "
                  f"got={r.verdict:<5} status={r.status} ({r.detail})")
        print(f"  -> {name}: {'GO' if engine_ok else 'CHECK'}")
        all_ok &= engine_ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
