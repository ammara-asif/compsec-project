"""Phase 0 go/no-go smoke test.

Sends one benign and a few obvious attack requests to every WAF port and checks:
  benign  -> reaches backend (200 + X-Backend-Reached header)
  attack  -> blocked (HTTP 403 or connection reset/close, backend NOT reached)

Verdict rules are the ones in docs/definitions.md. Stdlib only, no installs needed.
Usage:  python scripts/smoke_test.py [--engines modsec,coraza,...] [--host localhost]
"""
from __future__ import annotations

import argparse
import http.client
import sys
import urllib.parse

ENGINES = {
    "modsec": 8001,
    "coraza": 8002,
    "naxsi": 8003,
    "safeline": 8004,
    "openappsec": 8005,
}

# (label, expected, method, path, body)
PROBES = [
    ("benign GET", "allow", "GET", "/search?q=" + urllib.parse.quote("hello world"), None),
    ("benign POST", "allow", "POST", "/comment", "name=Alice&comment=Nice+article%2C+thanks"),
    ("sqli GET", "block", "GET", "/item?id=" + urllib.parse.quote("1' OR 1=1--"), None),
    ("sqli UNION", "block", "GET", "/item?id=" + urllib.parse.quote("1 UNION SELECT username,password FROM users--"), None),
    ("xss GET", "block", "GET", "/search?q=" + urllib.parse.quote("<script>alert(document.cookie)</script>"), None),
]


def send(host: str, port: int, method: str, path: str, body: str | None) -> tuple[str, int | None, str]:
    """Return (verdict, status, detail). verdict in {allow, block, error}."""
    conn = http.client.HTTPConnection(host, port, timeout=10)
    headers = {"User-Agent": "Mozilla/5.0 (wafbench smoke test)", "Accept": "*/*"}
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        resp.read()
        reached = resp.getheader("X-Backend-Reached") == "1"
        if reached and resp.status == 200:
            return "allow", resp.status, "backend reached"
        if resp.status == 403 and not reached:
            return "block", resp.status, "403 from WAF"
        return "error", resp.status, f"unexpected (backend_reached={reached})"
    except (ConnectionResetError, http.client.RemoteDisconnected, BrokenPipeError) as e:
        return "block", None, f"connection reset ({type(e).__name__})"
    except (ConnectionRefusedError, TimeoutError, OSError) as e:
        return "error", None, f"{type(e).__name__}: {e}"
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engines", default=",".join(ENGINES))
    ap.add_argument("--host", default="localhost")
    args = ap.parse_args()

    all_ok = True
    for name in args.engines.split(","):
        port = ENGINES[name]
        print(f"\n== {name} (:{port})")
        engine_ok = True
        for label, expected, method, path, body in PROBES:
            verdict, status, detail = send(args.host, port, method, path, body)
            ok = verdict == expected
            engine_ok &= ok
            mark = "PASS" if ok else "FAIL"
            print(f"  [{mark}] {label:<12} expected={expected:<5} got={verdict:<5} status={status} ({detail})")
        print(f"  -> {name}: {'GO' if engine_ok else 'CHECK'}")
        all_ok &= engine_ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
