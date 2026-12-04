"""wafctl: bring the testbed up/down, set each engine's operating point, reset state.

Every `set` and `reset` VERIFIES that the change took effect and that the canary pair passes,
so a run never starts on a half-applied configuration. Knob definitions and their meaning are
documented in docs/operating_points.md.

  python scripts/wafctl.py up [ENGINE ...]           # start (default: all); open-appsec is always fresh
  python scripts/wafctl.py down [ENGINE ...]         # stop containers (state is kept)
  python scripts/wafctl.py status [ENGINE ...]       # config + canary per engine
  python scripts/wafctl.py set ENGINE KNOB=VALUE ... # e.g. set modsec pl=2 threshold=7
  python scripts/wafctl.py reset ENGINE              # fresh state, re-apply knobs, verify
  python scripts/wafctl.py defaults [ENGINE ...]     # back to RQ1 vendor defaults

Knob state for the main compose project lives in testbed/.env (read automatically by
`docker compose`, git-ignored). SafeLine's state lives in its own database.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time

from wafbench_common import (ENGINES, SAFELINE_DIR, TESTBED, canary, dexec, responsive, run, send,
                             settle_canary, wait_canary)

ENV_FILE = TESTBED / ".env"
OA_POLICY = TESTBED / "openappsec" / "localconfig" / "local_policy.yaml"
OA_CONTAINER = "wafbench-openappsec-1"
OA_SHM_CONF = "/dev/shm/cp_nano_http_attachment_conf"
OA_VOLUMES = ["wafbench_openappsec-conf", "wafbench_openappsec-data", "wafbench_openappsec-logs"]
SL_COMPOSE = ["docker", "compose", "-f", "docker-compose.yaml", "-f", "compose.override.yaml"]
MAIN_SERVICES = ["modsec", "coraza", "naxsi", "openappsec"]

SL_MODULES = ["m_sqli", "m_xss", "m_cmd_injection", "m_file_include", "m_file_upload",
              "m_java", "m_java_unserialize", "m_php_code_injection", "m_php_unserialize",
              "m_asp_code_injection", "m_ssti", "m_ssrf", "m_csrf", "m_http"]
SL_MODES = ["disable", "dryrun", "default", "strict"]   # UI: Disabled / Audit / Balance / Strict


def _int_range(lo: int, hi: int):
    def check(v: str) -> str:
        if not v.isdigit() or not lo <= int(v) <= hi:
            raise ValueError(f"must be an integer in [{lo}, {hi}]")
        return v
    return check


def _choice(*opts: str):
    def check(v: str) -> str:
        if v not in opts:
            raise ValueError(f"must be one of {', '.join(opts)}")
        return v
    return check


# engine -> knob -> (env var in testbed/.env, validator, RQ1 default)
KNOBS = {
    "modsec": {"pl": ("MODSEC_PL", _int_range(1, 4), "1"),
               "threshold": ("MODSEC_THRESHOLD", _int_range(1, 10000), "5")},
    "coraza": {"pl": ("CORAZA_PL", _int_range(1, 4), "1"),
               "threshold": ("CORAZA_THRESHOLD", _int_range(1, 10000), "5")},
    "naxsi": {"threshold": ("NAXSI_THRESHOLD", _int_range(1, 10000), "8")},
    "openappsec": {"confidence": ("OA_CONFIDENCE", _choice("medium", "high", "critical"), "high"),
                   "model": ("OA_MODEL", _choice("basic", "advanced"), "basic")},
    # SafeLine: knob = module name without the m_ prefix, or "all"; stored in SafeLine's DB.
    "safeline": {**{m[2:]: (None, _choice(*SL_MODES), "default") for m in SL_MODULES},
                 "all": (None, _choice(*SL_MODES), "default")},
}


def log(msg: str) -> None:
    print(msg, flush=True)


# ---------------------------------------------------------------- testbed/.env state
def read_env() -> dict[str, str]:
    env = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    return env


def write_env(env: dict[str, str]) -> None:
    lines = ["# Managed by scripts/wafctl.py: current operating point of each engine.",
             "# Read automatically by `docker compose` in this folder. Do not commit."]
    lines += [f"{k}={env[k]}" for k in sorted(env)]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def at_defaults(engine: str) -> bool:
    """True if the engine's sensitivity knobs are at their RQ1 defaults (the full canary pair
    is only guaranteed to pass there). open-appsec's model is not a sensitivity knob."""
    if engine == "safeline":
        try:
            return all(sl_semantics().get(m) == "default" for m in SL_MODULES)
        except Exception:               # noqa: BLE001
            return True
    return all(knob_value(engine, k) == KNOBS[engine][k][2] for k in KNOBS[engine] if k != "model")


def knob_value(engine: str, knob: str) -> str:
    var, _, default = KNOBS[engine][knob]
    return read_env().get(var, default)


def compose(*args: str, timeout: float = 600):
    return run(["docker", "compose", *args], cwd=TESTBED, timeout=timeout)


def sl_compose(*args: str, timeout: float = 600):
    return run([*SL_COMPOSE, *args], cwd=SAFELINE_DIR, timeout=timeout)


def safeline_configured() -> bool:
    """SafeLine's compose needs install-time vars (SUBNET_PREFIX, POSTGRES_PASSWORD, image
    tags) from SAFELINE_DIR/.env. Without that file `docker compose` can't even interpolate,
    so any sl_compose call errors. Treat a missing .env as 'SafeLine not installed here'."""
    return (SAFELINE_DIR / ".env").exists() and (SAFELINE_DIR / "docker-compose.yaml").exists()


# ---------------------------------------------------------------- CRS engines + NAXSI
def container_env(container: str) -> dict[str, str]:
    out = run(["docker", "inspect", "-f", "{{json .Config.Env}}", container]).stdout
    return dict(e.split("=", 1) for e in json.loads(out))


def apply_simple(engine: str) -> None:
    """modsec / coraza / naxsi: stateless, so 'apply' = recreate with the env from .env."""
    # --wait blocks until the container's healthcheck (if any) reports healthy. Phase 1 saw a
    # rare stray block right after recreation, so we also let it settle before verifying.
    compose("up", "-d", "--force-recreate", "--no-deps", "--wait", engine)
    time.sleep(5)
    container = f"wafbench-{engine}-1"
    env = container_env(container)
    if engine == "naxsi":
        expect = {"NAXSI_THRESHOLD": knob_value(engine, "threshold")}
    else:   # modsec / coraza: same CRS env interface
        expect = {"PARANOIA": knob_value(engine, "pl"), "BLOCKING_PARANOIA": knob_value(engine, "pl"),
                  "ANOMALY_INBOUND": knob_value(engine, "threshold")}
    bad = {k: (env.get(k), v) for k, v in expect.items() if env.get(k) != v}
    if bad:
        raise RuntimeError(f"{engine}: container env mismatch {bad}")
    ok, detail = wait_canary(engine, tries=40, strict=at_defaults(engine))
    if not ok:
        raise RuntimeError(f"{engine}: canary failed after apply: {detail}")
    if engine == "naxsi":
        conf = dexec(container, "cat", "/etc/nginx/conf.d/default.conf")
        t = knob_value(engine, "threshold")
        if f'"$SQL >= {t}"' not in conf or f'"$XSS >= {t}"' not in conf:
            raise RuntimeError("naxsi: rendered config does not contain the requested threshold")
    log(f"  {engine}: applied {expect}; canary {detail}")


# ---------------------------------------------------------------- open-appsec
def oa_status() -> str:
    return dexec(OA_CONTAINER, "open-appsec-ctl", "--status", check=False, timeout=120)


def oa_apply_policy(tries: int = 10) -> None:
    """Apply local_policy.yaml and wait until the agent reports it loaded from /ext/appsec."""
    for i in range(tries):
        dexec(OA_CONTAINER, "open-appsec-ctl", "--apply-policy", "/ext/appsec/local_policy.yaml",
              check=False, timeout=200)
        st = oa_status()
        if "/ext/appsec/local_policy.yaml" in st and "Policy load status: Success" in st:
            return
        time.sleep(10)
    raise RuntimeError("open-appsec: policy did not load:\n" + oa_status())


def oa_write_confidence(value: str) -> None:
    text = OA_POLICY.read_text(encoding="utf-8")
    new, n = re.subn(r"(minimum-confidence:\s*)\w+", rf"\g<1>{value}", text)
    if n != 1:
        raise RuntimeError("open-appsec: could not find exactly one minimum-confidence line")
    OA_POLICY.write_text(new, encoding="utf-8", newline="\n")


def oa_fail_closed() -> None:
    """Force fail-CLOSED and generous inspection timeouts in the nginx attachment config.

    Pre-registered deviation from vendor default (see preregistration.md): fail-open lets
    attacks through uninspected whenever the agent is slow, which would score laptop load as
    'missed attack'. The attachment reads this file on (re)load; the agent does not rewrite it
    on policy changes (verified in Phase 1), but we re-check it in `status` anyway.
    """
    sed = (r's/"is_fail_open_mode_enabled": 1/"is_fail_open_mode_enabled": 0/;'
           r's/"is_fail_open_mode_hold_enabled": 1/"is_fail_open_mode_hold_enabled": 0/;'
           r's/"(req_header|res_header|registration)_thread_timeout_msec": [0-9]+/"\1_thread_timeout_msec": 1000/;'
           r's/"(req_body|res_body|waiting_for_verdict)_thread_timeout_msec": [0-9]+/"\1_thread_timeout_msec": 1500/;'
           # 'hold' verdicts (agent needs more time) otherwise time out after 150 ms; with
           # fail-close that turned slow-but-benign requests into blocks (Phase 1 finding).
           r's/"fail_open_hold_timeout": [0-9]+/"fail_open_hold_timeout": 3000/;'
           r's/"hold_verdict_retries": [0-9]+/"hold_verdict_retries": 30/')
    dexec(OA_CONTAINER, "sed", "-i", "-E", sed, OA_SHM_CONF)
    dexec(OA_CONTAINER, "nginx", "-s", "reload")
    time.sleep(3)
    if not oa_is_fail_closed():
        raise RuntimeError("open-appsec: attachment did not switch to fail-close")


def _modes_since_last_reload() -> list[str]:
    log_text = dexec(OA_CONTAINER, "cat", "/var/log/nginx/error.log", check=False)
    tail = log_text.rsplit("signal process started", 1)[-1]
    return re.findall(r"failure mode: ([a-z-]+),", tail)


def oa_is_fail_closed() -> bool:
    """True iff the config file says fail-close AND every nginx worker that has loaded config
    since the last reload logged 'failure mode: fail-close'. Workers load the config lazily,
    so we send a few requests first to make them log it."""
    conf = dexec(OA_CONTAINER, "cat", OA_SHM_CONF, check=False)
    if '"is_fail_open_mode_enabled": 0' not in conf or '"is_fail_open_mode_hold_enabled": 0' not in conf:
        return False
    modes = _modes_since_last_reload()
    for _ in range(5):
        if modes:
            break
        for _ in range(20):
            send(ENGINES["openappsec"], "GET", "/")
        time.sleep(1)
        modes = _modes_since_last_reload()
    return bool(modes) and all(m == "fail-close" for m in modes)


def oa_model_ok() -> bool:
    want = {"basic": "Simple model", "advanced": "Advanced model"}[knob_value("openappsec", "model")]
    return want in oa_status()


def reset_openappsec() -> None:
    model = knob_value("openappsec", "model")
    if model == "advanced" and not (TESTBED / "openappsec/models/advanced/open-appsec-advanced-model.tgz").exists():
        raise RuntimeError("OA_MODEL=advanced but testbed/openappsec/models/advanced/"
                           "open-appsec-advanced-model.tgz is missing")
    oa_write_confidence(knob_value("openappsec", "confidence"))
    log(f"  openappsec: fresh container + volumes (model={model})")
    compose("rm", "-sf", "openappsec")
    run(["docker", "volume", "rm", *OA_VOLUMES], check=False)
    compose("up", "-d", "--no-deps", "openappsec")
    for _ in range(80):   # nginx answers once the agent has installed its services
        if send(ENGINES["openappsec"], "GET", "/").status is not None:
            break
        time.sleep(3)
    else:
        raise RuntimeError("open-appsec: nginx never came up")
    log("  openappsec: applying policy")
    oa_apply_policy()
    if not oa_model_ok():
        raise RuntimeError(f"open-appsec: expected model '{model}', status says:\n{oa_status()}")
    log("  openappsec: switching attachment to fail-close")
    oa_fail_closed()
    # Settle-gate: wait for the canary verdict to hold stable, so the ~2s fail-close-while-the-
    # model-loads transient is never captured as the run's baseline (see settle_canary).
    ok, detail = settle_canary("openappsec", strict=at_defaults("openappsec"))
    if not ok:
        raise RuntimeError(f"open-appsec: canary failed after reset: {detail}")
    log(f"  openappsec: ready (model={model}, confidence={knob_value('openappsec', 'confidence')}, "
        f"fail-close); canary {detail}")


def apply_openappsec_confidence() -> None:
    oa_write_confidence(knob_value("openappsec", "confidence"))
    oa_apply_policy()
    if not oa_is_fail_closed():           # paranoia: never measure in fail-open
        oa_fail_closed()
    ok, detail = settle_canary("openappsec", strict=at_defaults("openappsec"))
    if not ok:
        raise RuntimeError(f"open-appsec: canary failed after policy change: {detail}")
    log(f"  openappsec: confidence={knob_value('openappsec', 'confidence')} loaded; canary {detail}")


# ---------------------------------------------------------------- SafeLine
def sl_semantics() -> dict[str, str]:
    out = dexec("safeline-pg", "psql", "-U", "safeline-ce", "-d", "safeline-ce", "-Atc",
                "select semantics from mgt_skynet_moudle where site_id=0")
    return json.loads(out.strip())


def apply_safeline(changes: dict[str, str]) -> None:
    targets: dict[str, str] = {}
    for knob, mode in changes.items():
        mods = SL_MODULES if knob == "all" else [f"m_{knob}"]
        targets.update({m: mode for m in mods})
    for mod, mode in targets.items():
        out = dexec("safeline-mgt", "/app/mgt", "semantics", mode, mod)
        if "success" not in out:
            raise RuntimeError(f"safeline: semantics {mode} {mod} failed: {out}")
    got = sl_semantics()
    db_name = {"dryrun": "dry_run"}          # CLI says "dryrun", the DB stores "dry_run"
    bad = {m: (got.get(m), v) for m, v in targets.items() if got.get(m) != db_name.get(v, v)}
    if bad:
        raise RuntimeError(f"safeline: DB does not reflect change {bad}")
    time.sleep(3)                     # let mgt push the new policy to the detector
    ok, detail = wait_canary("safeline", strict=at_defaults("safeline"))
    if not ok:
        raise RuntimeError(f"safeline: canary failed after change: {detail}")
    log(f"  safeline: {targets if len(targets) < 4 else f'{len(targets)} modules'} applied; canary {detail}")


def reset_safeline() -> None:
    """SafeLine keeps its site config in postgres (must survive). Reset clears the runtime
    state that could carry over between runs: detector + tengine processes, and attack logs."""
    dexec("safeline-mgt", "/app/mgt", "clear-log", check=False)
    run(["docker", "restart", "safeline-detector", "safeline-tengine"])
    # Settle-gate: the detector gives unstable verdicts for a few seconds after restart; wait for
    # the canary to hold stable before handing off, so the baseline is never a warm-up transient.
    ok, detail = settle_canary("safeline", cap=180.0, strict=at_defaults("safeline"))
    if not ok:
        raise RuntimeError(f"safeline: canary failed after reset: {detail}")
    log(f"  safeline: detector+tengine restarted, logs cleared; canary {detail}")


# ---------------------------------------------------------------- commands
def parse_engines(names: list[str]) -> list[str]:
    for n in names:
        if n not in ENGINES:
            sys.exit(f"unknown engine {n!r}; choose from {', '.join(ENGINES)}")
    return names or list(ENGINES)


def cmd_up(engines: list[str]) -> None:
    main = [e for e in engines if e in MAIN_SERVICES and e != "openappsec"]
    log("starting backend" + (f" + {', '.join(main)}" if main else ""))
    compose("up", "-d", "--wait", "backend", *main)     # --wait: until healthy/running
    if "safeline" in engines:
        log("starting safeline (after backend, so tengine can resolve it)")
        sl_compose("up", "-d")
    if "openappsec" in engines:
        # open-appsec's nginx master dies when started on existing state volumes (Phase 1
        # finding), so it is ALWAYS started fresh. This matches the per-run reset protocol.
        # Started last: other stacks' startup CPU bursts cause fail-close blocks.
        reset_openappsec()
    for e in engines:
        if e != "openappsec":
            ok, detail = wait_canary(e, tries=60, strict=at_defaults(e))
            log(f"  {e}: {'ready' if ok else 'NOT READY'} ({detail})")


def cmd_down(engines: list[str]) -> None:
    if "safeline" in engines:
        if safeline_configured():
            sl_compose("stop")
        else:
            log("skipping safeline stop: not installed here (no safeline/.env)")
    main = [e for e in engines if e in MAIN_SERVICES]
    if main:
        compose("stop", *main)
    if set(engines) == set(ENGINES):
        compose("stop", "backend")
    log(f"stopped: {', '.join(engines)} (state kept; never uses `down -v`)")


def describe(engine: str) -> str:
    if engine == "safeline":
        try:
            s = sl_semantics()
            return f"sqli={s.get('m_sqli')} xss={s.get('m_xss')}"
        except Exception as e:          # noqa: BLE001
            return f"(db unreachable: {e.__class__.__name__})"
    parts = [f"{k}={knob_value(engine, k)}" for k in KNOBS[engine]]
    if engine == "openappsec":
        try:
            parts.append("fail-close" if oa_is_fail_closed() else "FAIL-OPEN!")
            parts.append("model-ok" if oa_model_ok() else "MODEL-MISMATCH!")
        except Exception:               # noqa: BLE001
            parts.append("(agent unreachable)")
    return " ".join(parts)


def cmd_status(engines: list[str]) -> int:
    bad = 0
    for e in engines:
        strict = at_defaults(e)
        ok, detail = (canary if strict else responsive)(e)
        desc = describe(e) + ("" if strict else "  [non-default: responsiveness check only]")
        ok = ok and "!" not in desc       # a FAIL-OPEN / MODEL-MISMATCH warning is a failure
        bad += not ok
        log(f"{e:<11} :{ENGINES[e]}  {'OK  ' if ok else 'FAIL'}  {detail:<38} {desc}")
    return 1 if bad else 0


def cmd_set(engine: str, assignments: list[str]) -> None:
    if engine not in KNOBS:
        sys.exit(f"unknown engine {engine!r}")
    changes: dict[str, str] = {}
    for a in assignments:
        if "=" not in a:
            sys.exit(f"expected KNOB=VALUE, got {a!r}")
        k, v = a.split("=", 1)
        if k not in KNOBS[engine]:
            sys.exit(f"{engine} has no knob {k!r}; knobs: {', '.join(KNOBS[engine])}")
        try:
            changes[k] = KNOBS[engine][k][1](v)
        except ValueError as err:
            sys.exit(f"{engine}.{k}: {err}")
    if engine == "safeline":
        apply_safeline(changes)
        return
    env = read_env()
    for k, v in changes.items():
        env[KNOBS[engine][k][0]] = v
    write_env(env)
    if engine == "openappsec":
        if "model" in changes:
            reset_openappsec()           # model is baked in at container start
        else:
            apply_openappsec_confidence()
    else:
        apply_simple(engine)


def cmd_reset(engine: str) -> None:
    if engine == "openappsec":
        reset_openappsec()
    elif engine == "safeline":
        reset_safeline()
    else:
        apply_simple(engine)             # stateless engines: recreate == reset


def cmd_defaults(engines: list[str]) -> None:
    for e in engines:
        if e == "safeline":
            apply_safeline({"all": "default"})
        else:
            # open-appsec's model is a configuration (both are reported), not a sensitivity
            # knob, so `defaults` leaves it alone.
            cmd_set(e, [f"{k}={KNOBS[e][k][2]}" for k in KNOBS[e] if k != "model"])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("up", "down", "status", "defaults"):
        sub.add_parser(name).add_argument("engines", nargs="*")
    p = sub.add_parser("set")
    p.add_argument("engine")
    p.add_argument("assignments", nargs="+")
    sub.add_parser("reset").add_argument("engine")
    args = ap.parse_args()
    try:
        if args.cmd == "up":
            cmd_up(parse_engines(args.engines))
        elif args.cmd == "down":
            cmd_down(parse_engines(args.engines))
        elif args.cmd == "status":
            return cmd_status(parse_engines(args.engines))
        elif args.cmd == "set":
            cmd_set(args.engine, args.assignments)
        elif args.cmd == "reset":
            cmd_reset(parse_engines([args.engine])[0])
        elif args.cmd == "defaults":
            cmd_defaults(parse_engines(args.engines))
    except RuntimeError as err:
        log(f"ERROR: {err}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
