"""Replay a traffic file through one engine and log every verdict raw (plan.md 3.1).

  python scripts/run.py --engine modsec --traffic data/manifest.jsonl --seed 1
  python scripts/run.py --engine modsec --traffic tests/sanity_traffic.jsonl
  python scripts/run.py --engine openappsec --traffic ... --set model=advanced confidence=medium
  python scripts/run.py --engine backend --traffic data/manifest.jsonl     # client dry run, no WAF

What a run does (see docs/harness.md):
 1. gates: schema/ids valid; for data/manifest.jsonl the frozen SHA-256 must match and the
    pre-registration must be frozen before replaying through a WAF
 2. setup (via wafctl): solo = stop the other engines; apply --set; reset to a fresh state
 3. canary baseline: the canary pair's verdicts once the engine is ready (3x identical)
 4. replay all records in seeded random order, in windows of --canary-every; after each window
    the canary pair must still match the baseline, else the window is flagged, the engine is
    re-awaited and the window re-run (max 3 attempts, then the run aborts)
 5. outputs: results/raw/<run_id>.jsonl (one line per request sent), <run_id>.meta.json,
    and a row in results/runs.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import random
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from integrity import canonical_sha, check_manifest_hash, is_manifest, prereg_frozen, split_matches
from traffic_schema import ATTACK_TYPES, CLASSES, Request, read_jsonl
from wafbench_common import (BACKEND_PORT, CANARY_ATTACK, CANARY_BENIGN, ENGINES, ROOT,
                             Result, run as sh, send)

RAW_DIR = ROOT / "results" / "raw"
RUNS_CSV = ROOT / "results" / "runs.csv"
MAX_ATTEMPTS = 3
RUNS_FIELDS = ["run_id", "status", "engine", "config", "seed", "traffic", "traffic_sha256", "n_records",
               "n_sent", "errors", "canary_failures", "windows_rerun", "req_per_s", "duration_s",
               "started_utc", "label"]

Sender = Callable[..., Result]


class GateError(Exception):
    pass


class RunAborted(Exception):
    pass


# ---------------------------------------------------------------- traffic + gates
def load_traffic(path: Path) -> list[Request]:
    recs = read_jsonl(path)
    seen: set[str] = set()
    for r in recs:
        if r.id in seen:
            raise GateError(f"duplicate id {r.id}")
        seen.add(r.id)
        if r.id.startswith("canary_"):
            raise GateError(f"id {r.id} clashes with the reserved canary ids")
        if r.cls not in CLASSES or r.attack_type not in ATTACK_TYPES:
            raise GateError(f"{r.id}: bad class/attack_type {r.cls}/{r.attack_type}")
        if (r.cls == "benign") != (r.attack_type == "na"):
            raise GateError(f"{r.id}: attack_type must be 'na' iff class is benign")
    if not recs:
        raise GateError(f"{path} contains no records")
    return recs


def gate(path: Path, engine: str) -> list[str]:
    """Raise GateError if this replay is not allowed. Returns notes for the meta file."""
    notes = []
    if is_manifest(path):
        hc = check_manifest_hash()
        if not hc.ok:
            raise GateError(hc.note)
        notes.append(hc.note)
        if not hc.exact:
            print(f"WARNING: {hc.note}")
        if engine != "backend":
            frozen, why = prereg_frozen()
            if not frozen:
                raise GateError(f"refusing to replay the frozen manifest through a WAF: {why}. "
                                "Freeze the pre-registration first (data/README.md step 5).")
            notes.append(why)
            ok, why = split_matches(hc.expected)
            if not ok:
                raise GateError(why)
            notes.append(why)
    return notes


def shuffled(records: list[Request], seed: int) -> tuple[list[Request], str]:
    order = list(records)
    random.Random(seed).shuffle(order)
    order_hash = hashlib.sha256("\n".join(r.id for r in order).encode()).hexdigest()
    return order, order_hash


# ---------------------------------------------------------------- canary baseline
def canary_pair(port: int, sender: Sender) -> tuple[Result, Result]:
    return sender(port, *CANARY_ATTACK), sender(port, *CANARY_BENIGN)


def _not_ready(res: Result, invalid: Callable[[dict], bool] | None) -> bool:
    """An error, or (if the engine has a known signature) a fail-close response: either way the
    engine is not giving inspection verdicts yet."""
    return res.verdict == "error" or bool(invalid and invalid({"verdict": res.verdict, "snippet": res.snippet}))


def establish_baseline(port: int, sender: Sender, tries: int = 40, delay: float = 3.0,
                       sleep: Callable[[float], None] = time.sleep,
                       invalid: Callable[[dict], bool] | None = None) -> tuple[str, str]:
    """The canary verdicts at this operating point: 3 consecutive identical, error-free pairs.
    (A fixed expectation would be wrong: at strict settings the benign canary is legitimately
    blocked, at lenient ones the attack canary legitimately passes.) A pair containing a
    fail-close response (`invalid`) never counts: a warm-up fail-close is not a baseline."""
    last, streak = None, 0
    for _ in range(tries):
        a, b = canary_pair(port, sender)
        cur = (a.verdict, b.verdict)
        if _not_ready(a, invalid) or _not_ready(b, invalid):
            streak, last = 0, None
            sleep(delay)
            continue
        streak = streak + 1 if cur == last else 1
        last = cur
        if streak >= 3:
            return cur
        sleep(0.3)
    raise RunAborted(f"could not establish a stable canary baseline (last={last})")


def await_baseline(port: int, baseline: tuple[str, str], sender: Sender, tries: int = 40,
                   delay: float = 3.0, sleep: Callable[[float], None] = time.sleep,
                   invalid: Callable[[dict], bool] | None = None) -> bool:
    streak = 0
    for _ in range(tries):
        a, b = canary_pair(port, sender)
        good = (a.verdict, b.verdict) == baseline and not (_not_ready(a, invalid) or _not_ready(b, invalid))
        streak = streak + 1 if good else 0
        if streak >= 3:
            return True
        sleep(delay if streak == 0 else 0.3)
    return False


# ---------------------------------------------------------------- replay core
def oa_fail_close_row(row: dict) -> bool:
    """open-appsec fail-close signature: a 403 that is nginx's plain error page, not open-appsec's
    own block page. The nginx attachment returns it when it gets no verdict from the agent in
    time (fail-close), e.g. while the model is still loading. It is not an inspection decision.
    Never seen in the Phase 4 runs; seen in the first 50 requests of two re-runs on 2026-12-04."""
    s = row.get("snippet") or ""
    return row.get("verdict") == "block" and "<title>403 Forbidden</title>" in s and "<center>nginx</center>" in s


# Engines whose fail-close responses are recognisable (others: none known, so no extra check).
FAIL_CLOSE_CHECK: dict[str, Callable[[dict], bool]] = {"openappsec": oa_fail_close_row}
def _row(run_id: str, seq: int, rid: str, window: int, attempt: int, res: Result) -> dict:
    return {"run_id": run_id, "seq": seq, "id": rid, "window": window, "attempt": attempt,
            "verdict": res.verdict, "status": res.status, "latency_ms": round(res.latency_ms, 2),
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "detail": res.detail, "body_len": res.body_len, "snippet": res.snippet}


def replay(order: list[Request], port: int, run_id: str, baseline: tuple[str, str],
           write: Callable[[list[dict]], None], sender: Sender = send, canary_every: int = 50,
           max_attempts: int = MAX_ATTEMPTS, await_fn: Callable[[], bool] | None = None,
           progress: Callable[[int, int], None] | None = None,
           invalid_fn: Callable[[dict], bool] | None = None) -> dict:
    """Send every record; returns stats. `write` receives each window's rows (incl. canaries
    and superseded attempts). Raises RunAborted if a window still fails after max_attempts.

    A window fails if the canary pair differs from the baseline, OR if `invalid_fn` flags any
    row of the window (incl. canaries). The canary compares verdicts only, so it cannot tell an
    engine's real block from a fail-close block (open-appsec: inspection not ready, nginx's
    plain 403); `invalid_fn` catches those, and the window is re-run like a canary failure."""
    if await_fn is None:
        await_fn = lambda: await_baseline(port, baseline, sender, invalid=invalid_fn)  # noqa: E731
    seq = 0
    stats = {"n_sent": 0, "errors": 0, "canary_failures": 0, "windows_rerun": 0, "fail_close_windows": 0}
    windows = [order[i:i + canary_every] for i in range(0, len(order), canary_every)]
    for w, window in enumerate(windows):
        for attempt in range(1, max_attempts + 1):
            rows = []
            for r in window:
                res = sender(port, r.method, r.path, r.body, headers=r.headers or None)
                seq += 1
                rows.append(_row(run_id, seq, r.id, w, attempt, res))
            a, b = canary_pair(port, sender)
            for cid, res in (("canary_a", a), ("canary_b", b)):
                seq += 1
                rows.append(_row(run_id, seq, cid, w, attempt, res))
            write(rows)
            canary_ok = (a.verdict, b.verdict) == baseline
            n_invalid = sum(invalid_fn(x) for x in rows) if invalid_fn else 0
            if canary_ok and not n_invalid:
                stats["n_sent"] += len(window)
                stats["errors"] += sum(x["verdict"] == "error" for x in rows[:-2])
                break
            if canary_ok:
                stats["fail_close_windows"] += 1
                why = f"{n_invalid} fail-close response(s) in window"
            else:
                stats["canary_failures"] += 1
                why = f"canary {a.verdict}/{b.verdict} != baseline {baseline[0]}/{baseline[1]}"
            if attempt == max_attempts:
                raise RunAborted(f"window {w}: still failing after {max_attempts} attempts ({why})")
            stats["windows_rerun"] += 1
            print(f"  window {w}: {why} -> flagged, waiting, re-running (attempt {attempt + 1})")
            if not await_fn():
                raise RunAborted(f"window {w}: engine did not return to its canary baseline")
        if progress:
            progress(w + 1, len(windows))
    return stats


# ---------------------------------------------------------------- setup + snapshot
def setup_engine(engine: str, assignments: list[str], solo: bool, reset: bool) -> None:
    import wafctl   # imported lazily so the replay core stays testable without Docker
    if solo:
        others = [e for e in ENGINES if e != engine]
        print(f"solo: stopping {', '.join(others)}")
        wafctl.cmd_down(others)
    did_reset = False
    if wafctl.responsive(engine)[0] is False:
        print(f"starting {engine}")
        wafctl.cmd_up([engine])
        did_reset = engine == "openappsec"          # up always starts open-appsec fresh
    if assignments:
        print(f"set {engine} {' '.join(assignments)}")
        wafctl.cmd_set(engine, assignments)
        did_reset |= engine == "openappsec" and any(a.startswith("model=") for a in assignments)
    if reset and not did_reset:
        print(f"reset {engine}")
        wafctl.cmd_reset(engine)


def config_of(engine: str) -> tuple[dict, str]:
    """Current operating point (dict) and a short slug for the run id."""
    if engine == "backend":
        return {}, "nowaf"
    import wafctl
    if engine == "safeline":
        s = wafctl.sl_semantics()
        cfg = {m[2:]: s.get(m) for m in wafctl.SL_MODULES}
        return cfg, f"sqli-{cfg['sqli']}_xss-{cfg['xss']}"
    cfg = {k: wafctl.knob_value(engine, k) for k in wafctl.KNOBS[engine]}
    if engine == "openappsec":
        cfg["fail_close"] = wafctl.oa_is_fail_closed()
        return cfg, f"{cfg['model']}-{cfg['confidence']}"
    if engine == "naxsi":
        return cfg, f"t{cfg['threshold']}"
    return cfg, f"pl{cfg['pl']}-t{cfg['threshold']}"


CONTAINERS = {"modsec": ["wafbench-modsec-1"], "coraza": ["wafbench-coraza-1"],
              "naxsi": ["wafbench-naxsi-1"], "openappsec": ["wafbench-openappsec-1"],
              "safeline": ["safeline-tengine", "safeline-detector", "safeline-mgt"],
              "backend": ["wafbench-backend-1"]}


def snapshot(engine: str) -> dict:
    def q(cmd: list[str]) -> str:
        try:
            return sh(cmd, check=False, timeout=30).stdout.strip()
        except Exception as e:        # noqa: BLE001
            return f"unavailable ({e.__class__.__name__})"
    images = {c: q(["docker", "inspect", "-f", "{{.Config.Image}} {{.Image}}", c])
              for c in CONTAINERS.get(engine, [])}
    status = q(["git", "-C", str(ROOT), "status", "--porcelain"])
    return {"images": images,
            "git_commit": q(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
            "git_dirty": bool(status) and not status.startswith("unavailable"),
            "docker": q(["docker", "info", "--format", "{{.ServerVersion}} mem={{.MemTotal}} cpus={{.NCPU}}"]),
            "python": platform.python_version(), "platform": platform.platform()}


def append_runs_csv(row: dict) -> None:
    RUNS_CSV.parent.mkdir(parents=True, exist_ok=True)
    new = not RUNS_CSV.exists()
    with RUNS_CSV.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=RUNS_FIELDS)
        if new:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in RUNS_FIELDS})


# ---------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engine", required=True, choices=[*ENGINES, "backend"])
    ap.add_argument("--traffic", required=True, type=Path)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--set", dest="assignments", nargs="+", default=[], metavar="KNOB=VALUE")
    ap.add_argument("--canary-every", type=int, default=50)
    ap.add_argument("--no-reset", action="store_true", help="skip the fresh-state reset (dev only)")
    ap.add_argument("--no-solo", action="store_true", help="leave the other engines running (dev only)")
    ap.add_argument("--limit", type=int, default=0, help="replay only the first N shuffled records (dev only)")
    ap.add_argument("--label", default="")
    a = ap.parse_args(argv)

    traffic = a.traffic.resolve()
    try:
        records = load_traffic(traffic)
        notes = gate(traffic, a.engine)
    except GateError as e:
        print(f"GATE: {e}")
        return 3
    if a.limit and is_manifest(traffic):
        notes.append(f"--limit {a.limit}: partial replay, NOT a valid measurement run")

    if a.engine == "backend":
        if a.assignments:
            print("--set is meaningless for the backend dry run")
            return 2
        port = BACKEND_PORT
    else:
        port = ENGINES[a.engine]
        try:
            setup_engine(a.engine, a.assignments, solo=not a.no_solo, reset=not a.no_reset)
        except (RuntimeError, SystemExit) as e:
            print(f"SETUP FAILED: {e}")
            return 2

    config, slug = config_of(a.engine)
    order, order_hash = shuffled(records, a.seed)
    if a.limit:
        order = order[:a.limit]
    started = datetime.now(timezone.utc)
    run_id = f"{started:%Y%m%dT%H%M%S}_{a.engine}_{slug}_s{a.seed}"
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    raw_path, meta_path = RAW_DIR / f"{run_id}.jsonl", RAW_DIR / f"{run_id}.meta.json"
    meta = {"run_id": run_id, "engine": a.engine, "port": port, "config": config, "config_slug": slug,
            "seed": a.seed, "canary_every": a.canary_every, "traffic": str(traffic.relative_to(ROOT))
            if traffic.is_relative_to(ROOT) else str(traffic), "traffic_sha256": canonical_sha(traffic),
            "n_records": len(records), "n_planned": len(order), "order_hash": order_hash,
            "limit": a.limit, "solo": not a.no_solo, "reset": not a.no_reset, "label": a.label,
            "gate_notes": notes, "started_utc": started.isoformat(timespec="seconds"),
            **snapshot(a.engine)}

    status, stats, err = "aborted", {"n_sent": 0, "errors": 0, "canary_failures": 0, "windows_rerun": 0}, ""
    t0 = time.perf_counter()
    with raw_path.open("w", encoding="utf-8", newline="\n") as fh:
        def write(rows: list[dict]) -> None:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
            fh.flush()

        def progress(done: int, total: int) -> None:
            if done % 20 == 0 or done == total:
                print(f"  {done}/{total} windows  ({time.perf_counter() - t0:.0f}s)", flush=True)

        try:
            baseline = establish_baseline(port, send, invalid=FAIL_CLOSE_CHECK.get(a.engine))
            meta["canary_baseline"] = {"attack": baseline[0], "benign": baseline[1]}
            print(f"run {run_id}: {len(order)} requests, canary baseline attack={baseline[0]} "
                  f"benign={baseline[1]}")
            stats = replay(order, port, run_id, baseline, write, canary_every=a.canary_every,
                           progress=progress,
                           invalid_fn=FAIL_CLOSE_CHECK.get(a.engine))
            status = "complete"
        except RunAborted as e:
            err = str(e)
            print(f"ABORTED: {e}")
        except KeyboardInterrupt:
            err = "interrupted by user"
            print("ABORTED: interrupted")
    duration = time.perf_counter() - t0
    meta.update(status=status, error=err, duration_s=round(duration, 1), **stats,
                req_per_s=round(stats["n_sent"] / duration, 1) if duration else 0,
                finished_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    meta_path.write_text(json.dumps(meta, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    append_runs_csv({**meta, "config": slug})
    print(f"{status}: sent {stats['n_sent']}/{len(order)}, errors {stats['errors']}, canary failures "
          f"{stats['canary_failures']}, {meta['req_per_s']} req/s, {duration:.0f}s\n"
          f"  log  {raw_path.relative_to(ROOT)}\n  meta {meta_path.relative_to(ROOT)}")
    return 0 if status == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
