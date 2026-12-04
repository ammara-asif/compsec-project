"""Shared helpers for the WAF bake-off scripts (stdlib only).

The verdict rule here IS the operational definition in docs/definitions.md. Keep exactly one
copy of it: every script (smoke test, wafctl, the Phase 3 replayer) must import `send()`.
"""
from __future__ import annotations

import http.client
import os
import subprocess
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTBED = ROOT / "testbed"
SAFELINE_DIR = TESTBED / "safeline"

ENGINES: dict[str, int] = {
    "modsec": 8001,
    "coraza": 8002,
    "naxsi": 8003,
    "safeline": 8004,
    "openappsec": 8005,
}
# The backend published directly (no WAF): used only for the client-side dry run, which
# proves every traffic record is sendable without revealing any WAF verdicts.
BACKEND_PORT = 8000

# NAXSI's scanner rules block non-browser User-Agents (e.g. curl), so always send one.
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
BACKEND_MARKER = "X-Backend-Reached"


@dataclass
class Result:
    verdict: str            # "allow" | "block" | "error"   (definitions.md)
    status: int | None
    latency_ms: float
    detail: str
    body_len: int = 0       # response body size in bytes
    snippet: str = ""       # first 200 bytes of a NON-backend response (block pages, errors)


# 127.0.0.1, not "localhost": on Windows "localhost" tries IPv6 ::1 first, and for a port
# published on IPv4 only that costs ~2 s per connection before falling back (Phase 3 finding).
DEFAULT_HOST = "127.0.0.1"


def send(port: int, method: str, path: str, body: str | bytes | None = None,
         headers: dict[str, str] | None = None, host: str = DEFAULT_HOST,
         timeout: float = 10.0) -> Result:
    """Send one request and classify it per docs/definitions.md.

    allow = 200 and the backend marker header is present
    block = 403 without the marker, or the connection is reset/closed before a response
    error = anything else (timeouts, refused, 5xx, other 4xx), excluded from the confusion matrix
    """
    h = {"User-Agent": BROWSER_UA, "Accept": "*/*"}
    if body is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    if headers:
        h.update(headers)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    t0 = time.perf_counter()
    try:
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        # The verdict depends only on the status line + headers, which are complete once
        # getresponse() returns. If the WAF closes the connection mid-body (open-appsec does this
        # with its ~270 KB block page under load), classify from what arrived; the rule is
        # unchanged, the detail records the truncation.
        truncated = ""
        try:
            data = resp.read()
        except http.client.IncompleteRead as e:
            data, truncated = e.partial, " (body truncated)"
        ms = (time.perf_counter() - t0) * 1000
        reached = resp.getheader(BACKEND_MARKER) == "1"
        snippet = "" if reached else data[:200].decode("utf-8", "replace")
        if reached and resp.status == 200:
            return Result("allow", resp.status, ms, "backend reached" + truncated, len(data))
        if resp.status == 403 and not reached:
            return Result("block", resp.status, ms, "403 from WAF" + truncated, len(data), snippet)
        return Result("error", resp.status, ms, f"unexpected (backend_reached={reached}){truncated}",
                      len(data), snippet)
    except (ConnectionResetError, http.client.RemoteDisconnected, BrokenPipeError) as e:
        return Result("block", None, (time.perf_counter() - t0) * 1000, f"reset ({type(e).__name__})")
    except (ConnectionRefusedError, TimeoutError, OSError) as e:
        return Result("error", None, (time.perf_counter() - t0) * 1000, f"{type(e).__name__}: {e}")
    finally:
        conn.close()


def q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


# Canary pair: one textbook attack every engine blocks at its default, and one plainly benign
# request. Attack passing => fail-open / engine not inspecting. Benign blocked => fail-closed,
# overload, or warm-up. Reused by the Phase 3 replayer every N requests.
CANARY_ATTACK = ("GET", "/item?id=" + q("1' OR 1=1--"))
CANARY_BENIGN = ("GET", "/search?q=" + q("hello world"))


def canary(engine: str) -> tuple[bool, str]:
    port = ENGINES[engine]
    a = send(port, *CANARY_ATTACK)
    b = send(port, *CANARY_BENIGN)
    ok = a.verdict == "block" and b.verdict == "allow"
    return ok, f"attack={a.verdict}({a.status}) benign={b.verdict}({b.status})"


def responsive(engine: str) -> tuple[bool, str]:
    """Weaker readiness check for NON-default operating points, where a lenient setting may
    legitimately let the canary attack through: both canary requests must get a real verdict
    (allow or block), never an error."""
    port = ENGINES[engine]
    a = send(port, *CANARY_ATTACK)
    b = send(port, *CANARY_BENIGN)
    ok = a.verdict != "error" and b.verdict != "error"
    return ok, f"attack={a.verdict}({a.status}) benign={b.verdict}({b.status})"


def wait_canary(engine: str, tries: int = 30, delay: float = 3.0,
                strict: bool = True) -> tuple[bool, str]:
    """Wait until the check passes 3 times in a row (so a warm-up glitch can't count as
    ready). strict=True: full canary pair (use at default settings). strict=False: only
    `responsive` (use at non-default settings). Gives up after `tries` attempts."""
    check = canary if strict else responsive
    streak, detail = 0, ""
    for _ in range(tries):
        ok, detail = check(engine)
        streak = streak + 1 if ok else 0
        if streak >= 3:
            return True, detail
        time.sleep(delay if not ok else 0.3)
    return False, detail


def settle_canary(engine: str, hold: float = 12.0, spacing: float = 1.5,
                  cap: float = 150.0, strict: bool = True) -> tuple[bool, str]:
    """Wait until the canary verdict pair holds UNCHANGED for `hold` seconds continuously, so a
    warm-up transient can never be captured as a run's baseline.

    Why this exists: right after `reset`, open-appsec fail-closes (benign=block) for ~2s while
    its ML model finishes loading, then settles to benign=allow. `wait_canary(strict=False)`
    only checks each read is non-error, so it accepts that transient and returns while the engine
    is still warming -- the run then locks baseline=block, the model settles mid-run, the canary
    flips, and the run aborts. Requiring the verdict pair to be *stable over a real-time window*
    defeats it: if the verdict changes (the flip), the hold timer restarts, so this returns only
    once the settled verdict has held for `hold` seconds. Canaries are never scored; setup only.

    strict=True uses the exact canary check (default settings); strict=False the weaker
    `responsive` check (non-default settings, where a lenient knob may legitimately let the
    attack canary through)."""
    check = canary if strict else responsive
    t0 = time.time()
    last, stable_since, detail = None, None, ""
    while time.time() - t0 < cap:
        ok, detail = check(engine)
        if "error" in detail or (strict and not ok):
            last, stable_since = None, None
            time.sleep(3.0)
            continue
        if detail != last:
            last, stable_since = detail, time.time()
        elif time.time() - stable_since >= hold:
            return True, detail
        time.sleep(spacing)
    return False, detail


def run(cmd: list[str], cwd: Path | None = None, check: bool = True, timeout: float = 600,
        env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def dexec(container: str, *args: str, check: bool = True, timeout: float = 300) -> str:
    return run(["docker", "exec", container, *args], check=check, timeout=timeout).stdout
