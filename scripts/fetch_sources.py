"""Phase 2 step 1: fetch the public corpora and pin their SHA-256 (stdlib only).

Policy (preregistration.md "Dataset handling" item 1): MIT sources are fetched directly;
sources whose licence forbids redistribution (CSIC 2010, WAF-A-MoLE) are NOT downloaded here
-- you place the file yourself and this script only verifies its hash. Either way the exact
bytes we built from are pinned in data/sources.lock.json, which IS committed, so a reviewer
reproduces the corpus by fetching the cited sources and checking the recorded hash.

Flow:
    python scripts/fetch_sources.py --list        # show the configured sources
    python scripts/fetch_sources.py --pin         # first run: download + RECORD hashes
    python scripts/fetch_sources.py               # later runs: download + VERIFY against lock

`--pin` is the one-time "I have inspected these files and bless them" step. After it, commit
data/sources.lock.json. A later mismatch then means the upstream file changed under you.

URLS BELOW MAY NEED ADJUSTING: upstream repos reorganise. Pin to a commit where you can, run
--list, fix any 404, then --pin. The lock file is the source of truth, not these URLs.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

from traffic_schema import RAW, DATA, sha256_file

LOCK = DATA / "sources.lock.json"
UA = "wafbench-phase2/1.0 (course project; stdlib urllib)"

# pile -> what the builder does with it (see build_traffic.py):
#   attack_sqli / attack_xss : payloads, one per non-blank/non-'#' line, wrapped into requests
#   benign1_csic / benign3_nasa : parsed by their own reader in build_traffic.py
#   crs_tests : CRS regression payloads, used only by validate_attacks.py (overlap check)
#
# kind:
#   auto   : downloaded from `urls` (list of (url, local_filename))
#   manual : NOT downloaded (licence/format); you place `files` under data/raw/<name>/ yourself
SOURCES: dict[str, dict] = {
    # SecLists keeps SQLi under Fuzzing/Databases/SQLi and XSS under Fuzzing/XSS/robot-friendly
    # (verified live 2026-11-30 via the GitHub contents API). Several files are pulled per pile
    # to reach the ~1,500 target from a single MIT-clean source; dedup handles the overlap.
    "seclists-sqli": {
        "pile": "attack_sqli", "kind": "auto", "license": "MIT",
        "cite": "danielmiessler/SecLists",
        "urls": [
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/Generic-SQLi.txt", "Generic-SQLi.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/quick-SQLi.txt", "quick-SQLi.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt", "Generic-BlindSQLi.fuzzdb.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqli.auth.bypass.txt", "sqli.auth.bypass.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/MySQL-SQLi-Login-Bypass.fuzzdb.txt", "MySQL-SQLi-Login-Bypass.fuzzdb.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/MSSQL.fuzzdb.txt", "MSSQL.fuzzdb.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/Oracle.fuzzdb.txt", "Oracle.fuzzdb.txt"),
            # --- expansion (verified via the SecLists git tree, 2026-12-01); still MIT ---
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/MySQL.fuzzdb.txt", "MySQL.fuzzdb.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/SQLi-Polyglots.txt", "SQLi-Polyglots.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/High-Risk-Payloads/boolean_blind.txt", "sqlmap-high-boolean_blind.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/High-Risk-Payloads/error_based.txt", "sqlmap-high-error_based.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/High-Risk-Payloads/time_blind.txt", "sqlmap-high-time_blind.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/Medium-Risk-Payloads/stacked_queries.txt", "sqlmap-medium-stacked_queries.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/Medium-Risk-Payloads/time_blind.txt", "sqlmap-medium-time_blind.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/Low-Risk-Payloads/boolean_blind.txt", "sqlmap-low-boolean_blind.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/Low-Risk-Payloads/error_based.txt", "sqlmap-low-error_based.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/Low-Risk-Payloads/inline_query.txt", "sqlmap-low-inline_query.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/Low-Risk-Payloads/stacked_queries.txt", "sqlmap-low-stacked_queries.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases/SQLi/sqlmap-risk-classified/Low-Risk-Payloads/time_blind.txt", "sqlmap-low-time_blind.txt"),
        ],
    },
    # payloadbox/sql-injection-payload-list is listed in the prereg as an optional MIT co-source,
    # but as of 2026-11-30 the repo's contents are unreachable (API + raw both 404, even README).
    # Left DISABLED so fetch/build don't fail on it; SecLists supplies the SQLi pile. Re-enable
    # (as an "auto" source with a verified path) if the repo comes back, and log the switch in
    # preregistration.md "Deviations".
    # "payloadbox-sqli": {
    #     "pile": "attack_sqli", "kind": "auto", "license": "MIT",
    #     "cite": "payloadbox/sql-injection-payload-list",
    #     "urls": [("https://raw.githubusercontent.com/payloadbox/sql-injection-payload-list/master/<PATH>.txt", "payloadbox-sqli.txt")],
    # },
    # Added 2026-12-01 to rebalance SQLi toward the ~1,500 target after payloadbox went dark and
    # SecLists' SQLi (808 lines) ran short. PayloadsAllTheThings is MIT (verified via GitHub
    # license API). Log this added source in preregistration.md "Deviations".
    "patt-sqli": {
        "pile": "attack_sqli", "kind": "auto", "license": "MIT",
        "cite": "swisskyrepo/PayloadsAllTheThings (SQL Injection/Intruder)",
        "urls": [
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Generic_UnionSelect.txt", "Generic_UnionSelect.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Generic_ErrorBased.txt", "Generic_ErrorBased.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Generic_TimeBased.txt", "Generic_TimeBased.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Auth_Bypass.txt", "Auth_Bypass.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Auth_Bypass2.txt", "Auth_Bypass2.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/payloads-sql-blind-MySQL-WHERE", "payloads-sql-blind-MySQL-WHERE.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/payloads-sql-blind-MySQL-INSERT", "payloads-sql-blind-MySQL-INSERT.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/payloads-sql-blind-MySQL-ORDER_BY", "payloads-sql-blind-MySQL-ORDER_BY.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/payloads-sql-blind-MSSQL-WHERE", "payloads-sql-blind-MSSQL-WHERE.txt"),
            ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/payloads-sql-blind-MSSQL-INSERT", "payloads-sql-blind-MSSQL-INSERT.txt"),
        ],
    },
    "seclists-xss": {
        "pile": "attack_xss", "kind": "auto", "license": "MIT",
        "cite": "danielmiessler/SecLists",
        "urls": [
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt", "XSS-Jhaddix.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-RSNAKE.txt", "XSS-RSNAKE.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-BruteLogic.txt", "XSS-BruteLogic.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-Somdev.txt", "XSS-Somdev.txt"),
            # --- expansion (verified via the SecLists git tree, 2026-12-01); still MIT ---
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-Bypass-Strings-BruteLogic.txt", "XSS-Bypass-Strings-BruteLogic.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-Cheat-Sheet-PortSwigger.txt", "XSS-Cheat-Sheet-PortSwigger.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-OFJAAAH.txt", "XSS-OFJAAAH.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-Vectors-Mario.txt", "XSS-Vectors-Mario.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/robot-friendly/XSS-Fuzzing.txt", "XSS-Fuzzing.txt"),
            ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/Polyglots/XSS-Polyglots.txt", "XSS-Polyglots.txt"),
        ],
    },
    "csic2010-benign": {
        "pile": "benign1_csic", "kind": "manual",
        "license": "no formal license; cite CSIC Information Security Institute",
        "cite": "CSIC 2010 HTTP dataset (normal traffic portion)",
        "files": ["csic_database.csv"],
        "howto": "Download the CSIC 2010 dataset (the widely mirrored csic_database.csv, with a "
                 "classification column of Normal/Anomalous), place it at "
                 "data/raw/csic2010-benign/csic_database.csv , then run --pin. The builder uses "
                 "only the Normal rows. The raw normalTrafficTest.txt text format is also accepted "
                 "(read_csic dispatches on the .csv extension).",
    },
    "nasa-benign": {
        "pile": "benign3_nasa", "kind": "manual",
        "license": "public / freely available (Internet Traffic Archive)",
        "cite": "NASA-HTTP (ita.ee.lbl.gov)",
        "files": ["NASA_access_log_Jul95.gz"],
        "howto": "Download NASA_access_log_Jul95.gz (ita.ee.lbl.gov/traces/, or a redistribution-"
                 "permitted mirror such as github.com/greymd/NASA-HTTP), place it AS-IS (keep it "
                 "gzipped) at data/raw/nasa-benign/NASA_access_log_Jul95.gz , then run --pin. "
                 "build_traffic.py reads the .gz directly.",
    },
    "crs-tests": {
        "pile": "crs_tests", "kind": "manual",
        "license": "Apache-2.0 (coreruleset) -- used only for the overlap check, not shipped",
        "cite": "coreruleset regression tests",
        "files": ["crs_payloads.txt"],
        "howto": "Extract the attack strings from the CRS regression tests into one payload-"
                 "per-line file at data/raw/crs-tests/crs_payloads.txt , then run --pin. Used "
                 "only by validate_attacks.py for the bias/overlap check (prereg item 4).",
    },
}


def load_lock() -> dict:
    return json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}


def save_lock(lock: dict) -> None:
    LOCK.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r, dest.open("wb") as f:
        f.write(r.read())


def cmd_list() -> None:
    for name, cfg in SOURCES.items():
        print(f"{name:20s} pile={cfg['pile']:14s} kind={cfg['kind']:6s} license={cfg['license']}")
        for item in cfg.get("urls", []):
            print(f"    url  {item[0]}")
        for fn in cfg.get("files", []):
            print(f"    file data/raw/{name}/{fn}   (manual)")


def expected_files(name: str, cfg: dict) -> list[Path]:
    base = RAW / name
    if cfg["kind"] == "auto":
        return [base / fn for _, fn in cfg["urls"]]
    return [base / fn for fn in cfg["files"]]


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch/verify Phase 2 source corpora.")
    ap.add_argument("--list", action="store_true", help="print the configured sources and exit")
    ap.add_argument("--pin", action="store_true",
                    help="record hashes of present files into the lock file (one-time bless)")
    ap.add_argument("--only", help="act on a single source name")
    args = ap.parse_args()

    if args.list:
        cmd_list()
        return 0

    lock = load_lock()
    problems = 0
    for name, cfg in SOURCES.items():
        if args.only and name != args.only:
            continue
        if cfg["kind"] == "auto":
            for url, fn in cfg["urls"]:
                dest = RAW / name / fn
                try:
                    download(url, dest)
                    print(f"[ok]   fetched {name}/{fn}")
                except Exception as e:  # noqa: BLE001 - report, don't crash the whole run
                    print(f"[FAIL] {name}/{fn}: {e}")
                    problems += 1

        for path in expected_files(name, cfg):
            key = f"{name}/{path.name}"
            if not path.exists():
                how = cfg.get("howto", "")
                print(f"[MISS] {key} not present. {how}")
                problems += 1
                continue
            digest = sha256_file(path)
            if args.pin:
                lock[key] = {"sha256": digest, "size": path.stat().st_size,
                             "cite": cfg["cite"], "license": cfg["license"]}
                print(f"[pin]  {key} = {digest[:16]}...")
            elif key in lock:
                if lock[key]["sha256"] == digest:
                    print(f"[ok]   verified {key}")
                else:
                    print(f"[DIFF] {key} changed since pinning! lock={lock[key]['sha256'][:16]}.. now={digest[:16]}..")
                    problems += 1
            else:
                print(f"[new]  {key} present but not in lock. Run --pin to bless it.")
                problems += 1

    if args.pin:
        save_lock(lock)
        print(f"\nWrote {LOCK.relative_to(DATA.parent)} ({len(lock)} files). Commit it.")
    if problems:
        print(f"\n{problems} issue(s). Fix URLs / place manual files, then re-run.", file=sys.stderr)
    return 1 if problems and not args.pin else 0


if __name__ == "__main__":
    raise SystemExit(main())
