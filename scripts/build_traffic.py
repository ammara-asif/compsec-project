"""Phase 2 steps 2.1-2.4: build the frozen, hashed, labelled traffic file (stdlib only).

Reads the fetched corpora (data/raw/, via the SOURCES table in fetch_sources.py) plus the
hand-authored benign TSV, turns each into a schema record (traffic_schema.Request), wraps
attack payloads into real HTTP requests, de-duplicates within each class while recording every
source a payload came from, assigns stable ids, and writes:

    data/manifest.jsonl      the traffic file (one JSON request per line)
    data/manifest.sha256     its SHA-256 (the "freeze and hash" of plan.md 2.4)
    data/counts.json         per-source pre/post-dedup counts + class balance

Typical use:
    python scripts/build_traffic.py --check-benign      # validate the TSV only, no corpora
    python scripts/build_traffic.py                     # build from everything present
    python scripts/build_traffic.py --cap-attacks 1500 --cap-csic 5000 --cap-nasa 3000 \
        --seed 20261129                                 # subsample toward the planned targets

Subsampling is deterministic (fixed seed, matches the leakage-control seed in prereg §Procedure
step 4), applied AFTER dedup, and the achieved counts are what get frozen and reported.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import random
import re
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

from traffic_schema import (
    RAW, DATA, MANIFEST, MANIFEST_SHA, COUNTS, Request, dedup_key, normalise,
    wrap_attack, write_jsonl, sha256_file, q,
)
from fetch_sources import SOURCES

HANDAUTHORED = DATA / "benign_handauthored.tsv"


# ---------- source readers: each yields (method, path, body, attack_type, notes) ----------

def read_payload_lines(path: Path) -> list[str]:
    """One payload per line; skip blanks and comment lines (SecLists uses leading '#')."""
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def read_attack_source(name: str, cfg: dict, attack_type: str):
    for _, fn in cfg.get("urls", []) or [(None, f) for f in cfg.get("files", [])]:
        f = RAW / name / fn
        if not f.exists():
            print(f"  [skip] {name}/{fn} not present")
            continue
        for payload in read_payload_lines(f):
            method, path, body = wrap_attack(payload, attack_type)
            yield method, path, body, attack_type, ""


_CSIC_REQLINE = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|PATCH)\s+(\S+)\s+HTTP/1\.[01]\s*$")


def read_csic(name: str, cfg: dict):
    """Dispatch on file type: the widely mirrored csic_database.csv (classification column of
    Normal/Anomalous) vs. the raw normalTrafficTest.txt text format. Both yield only the
    *normal* (benign) requests."""
    for fn in cfg.get("files", []):
        if fn.lower().endswith(".csv"):
            yield from read_csic_csv(name, fn)
        else:
            yield from read_csic_raw(name, fn)


def read_csic_csv(name: str, fn: str):
    """CSIC 2010 as csic_database.csv. Columns include a leading Normal/Anomalous label, Method,
    content (POST body) and URL (e.g. 'http://localhost:8080/...path?q=v HTTP/1.1'). Keep Normal
    rows only; strip scheme+host and the trailing 'HTTP/1.1' from the URL; for POST use `content`
    as the form body."""
    f = RAW / name / fn
    if not f.exists():
        print(f"  [skip] {name}/{fn} not present")
        return
    with f.open(encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header:
            return
        idx = {h.strip().lower(): i for i, h in enumerate(header)}
        url_i = idx.get("url", len(header) - 1)
        method_i = idx.get("method", 1)
        content_i = idx.get("content")
        for row in reader:
            if not row or len(row) <= url_i:
                continue
            if row[0].strip().lower() != "normal":        # leading classification column
                continue
            method = row[method_i].strip().upper()
            url = row[url_i].strip().split()[0] if row[url_i].strip() else ""
            if not url:
                continue
            sp = urllib.parse.urlsplit(url)
            path = sp.path or "/"
            if sp.query:
                path += "?" + sp.query
            body = None
            if method == "POST" and content_i is not None and content_i < len(row):
                body = row[content_i].strip() or None
            yield method, path, body, "na", ""


def read_csic_raw(name: str, fn: str):
    """CSIC 2010 normal-traffic file: raw HTTP requests back to back. Tolerant parser --
    group lines into requests by the request line, strip scheme+host from the URL, and for a
    POST take the first non-empty line after the blank separator as the form body."""
    f = RAW / name / fn
    if not f.exists():
        print(f"  [skip] {name}/{fn} not present")
        return
    lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    i, n = 0, len(lines)
    while i < n:
        m = _CSIC_REQLINE.match(lines[i].strip())
        if not m:
            i += 1
            continue
        method, url = m.group(1), m.group(2)
        path = urllib.parse.urlsplit(url).path or "/"
        if urllib.parse.urlsplit(url).query:
            path += "?" + urllib.parse.urlsplit(url).query
        i += 1
        while i < n and lines[i].strip():            # consume headers
            i += 1
        while i < n and not lines[i].strip():         # consume blank separator(s)
            i += 1
        body = None
        if method == "POST" and i < n and not _CSIC_REQLINE.match(lines[i].strip()):
            body = lines[i].strip() or None
            i += 1
        yield method, path, body, "na", ""


_NASA = re.compile(r'"(GET|POST|HEAD)\s+(\S+)\s+HTTP/[0-9.]+"')


def read_nasa(name: str, cfg: dict):
    """NASA-HTTP common-log-format access log: pull the quoted request line from each row.
    Reads the file gzip-compressed (.gz) or plain -- we keep it gzipped so the 200 MB
    uncompressed log never has to sit on disk (and can't be silently offloaded by cloud sync)."""
    for fn in cfg.get("files", []):
        f = RAW / name / fn
        if not f.exists():
            print(f"  [skip] {name}/{fn} not present")
            continue
        opener = gzip.open if f.suffix == ".gz" else open
        with opener(f, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = _NASA.search(line)
                if m:
                    yield m.group(1), m.group(2), None, "na", ""


def read_handauthored():
    """Hand-authored benign TSV: method <tab> path <tab> params(unencoded) <tab> notes.
    params are key=value&... which we URL-encode into the query (GET) or form body (POST)."""
    if not HANDAUTHORED.exists():
        print(f"  [skip] {HANDAUTHORED.name} not present")
        return
    for lineno, raw in enumerate(HANDAUTHORED.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        parts = raw.split("\t")
        if len(parts) < 2:
            raise ValueError(f"{HANDAUTHORED.name}:{lineno}: need at least method<TAB>path")
        method = parts[0].strip().upper()
        path = parts[1].strip()
        params = parts[2].strip() if len(parts) > 2 else ""
        notes = parts[3].strip() if len(parts) > 3 else ""
        encoded = encode_params(params)
        body = None
        if encoded:
            if method == "GET":
                path = path + ("&" if "?" in path else "?") + encoded
            else:
                body = encoded
        yield method, path, body, "na", notes


def encode_params(params: str) -> str:
    """'name=O'Brien&q=DROP TABLE' -> 'name=O%27Brien&q=DROP+TABLE' (first '=' splits a pair)."""
    if not params:
        return ""
    pairs = []
    for pair in params.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
        else:
            k, v = pair, ""
        pairs.append(urllib.parse.urlencode({k.strip(): v}))
    return "&".join(pairs)


# ---------- build ----------

def collect():
    """Return (records_by_key, pre_counts) gathering every candidate request with its source."""
    records: dict[tuple, Request] = {}
    pre = Counter()

    def add(source, cls, method, path, body, attack_type, notes):
        pre[source] += 1
        r = Request(id="", source=source, sources=[source], cls=cls, attack_type=attack_type,
                    method=method, path=path, headers={}, body=body, notes=notes)
        key = dedup_key(r)
        if key in records:
            if source not in records[key].sources:
                records[key].sources.append(source)   # cross-source duplicate: tag it
        else:
            records[key] = r

    for name, cfg in SOURCES.items():
        pile = cfg["pile"]
        if pile == "attack_sqli":
            for row in read_attack_source(name, cfg, "sqli"):
                add(name, "attack", *row)
        elif pile == "attack_xss":
            for row in read_attack_source(name, cfg, "xss"):
                add(name, "attack", *row)
        elif pile == "benign1_csic":
            for row in read_csic(name, cfg):
                add(name, "benign", *row)
        elif pile == "benign3_nasa":
            for row in read_nasa(name, cfg):
                add(name, "benign", *row)
        # crs_tests is not part of the corpus; it is read by validate_attacks.py only

    for row in read_handauthored():
        add("handauthored", "benign", *row)

    return records, pre


def assign_ids(records: list[Request]) -> list[Request]:
    """Deterministic order + stable ids, independent of source file ordering."""
    records.sort(key=lambda r: (r.cls, r.attack_type, normalise(r.path), normalise(r.body or "")))
    counters: dict[str, int] = defaultdict(int)
    for r in records:
        prefix = r.attack_type if r.cls == "attack" else "benign"
        counters[prefix] += 1
        r.id = f"{prefix}-{counters[prefix]:05d}"
        r.source = r.sources[0]
    return records


def apply_placement(records: list[Request]) -> list[Request]:
    """Plan 2.1 ("query string / body / header as appropriate"): move ~half of the attack
    requests from the query string into a POST form body, so the corpus exercises BOTH query
    and body inspection (engines react differently to each). Deliberately run AFTER dedup and
    id assignment, keyed on a stable hash of the payload, so it changes only the HTTP placement
    -- never the dedup identity, the ids, or the payload↔id mapping the validation worksheet
    relies on. The canary/smoke requests are unaffected (they are defined separately)."""
    for r in records:
        if r.cls != "attack" or "?" not in r.path:
            continue
        base, _, query = r.path.partition("?")        # query is already param=urlencoded(payload)
        if hashlib.sha256((r.attack_type + "|" + query).encode()).digest()[0] & 1:
            r.method, r.path, r.body = "POST", base, query
    return records


def subsample(records: list[Request], caps: dict[str, int], seed: int) -> list[Request]:
    """Deterministically cap a group to its target size (applied after dedup)."""
    groups: dict[str, list[Request]] = defaultdict(list)
    for r in records:
        if r.cls == "attack":
            groups[f"attack_{r.attack_type}"].append(r)
        elif "csic2010-benign" in r.sources:
            groups["csic"].append(r)
        elif "nasa-benign" in r.sources:
            groups["nasa"].append(r)
        else:
            groups["benign_other"].append(r)          # hand-authored: never capped
    rng = random.Random(seed)
    kept: list[Request] = []
    for g, items in groups.items():
        cap = caps.get(g)
        if cap and len(items) > cap:
            items = rng.sample(items, cap)
        kept.extend(items)
    return kept


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the Phase 2 traffic manifest.")
    ap.add_argument("--check-benign", action="store_true",
                    help="parse + validate the hand-authored TSV only, then exit")
    ap.add_argument("--cap-attacks", type=int, help="max requests per attack type (sqli, xss)")
    ap.add_argument("--cap-csic", type=int, help="max CSIC benign requests")
    ap.add_argument("--cap-nasa", type=int, help="max NASA benign requests")
    ap.add_argument("--seed", type=int, default=20261129, help="subsampling seed")
    args = ap.parse_args()

    if args.check_benign:
        rows = list(read_handauthored())
        print(f"{HANDAUTHORED.name}: {len(rows)} benign rows parsed OK.")
        for method, path, body, _, notes in rows[:5]:
            print(f"  {method} {path}" + (f"   body={body}" if body else "") + f"   # {notes}")
        print("  ..." if len(rows) > 5 else "")
        return 0

    print("Collecting sources...")
    records_by_key, pre = collect()
    records = list(records_by_key.values())
    print(f"  {sum(pre.values())} candidate requests -> {len(records)} after dedup")

    caps = {"attack_sqli": args.cap_attacks, "attack_xss": args.cap_attacks,
            "csic": args.cap_csic, "nasa": args.cap_nasa}
    caps = {k: v for k, v in caps.items() if v}
    if caps:
        records = subsample(records, caps, args.seed)
        print(f"  {len(records)} after subsampling {caps} (seed={args.seed})")

    records = assign_ids(records)
    records = apply_placement(records)
    write_jsonl(MANIFEST, records)
    digest = sha256_file(MANIFEST)
    MANIFEST_SHA.write_text(digest + "  manifest.jsonl\n", encoding="utf-8")

    # ---- counts (plan.md 2.4 / prereg items 2 & 5) ----
    by_class = Counter(r.cls for r in records)
    by_type = Counter(r.attack_type for r in records if r.cls == "attack")
    by_primary = Counter(r.source for r in records)
    cross_dupes = sum(1 for r in records if len(r.sources) > 1)
    attack_placement = Counter(
        ("body" if r.body else "query") for r in records if r.cls == "attack")
    counts = {
        "total": len(records),
        "by_class": dict(by_class),
        "attack_by_type": dict(by_type),
        "attack_placement": dict(attack_placement),
        "pre_dedup_per_source": dict(pre),
        "post_dedup_primary_per_source": dict(by_primary),
        "cross_source_duplicates": cross_dupes,
        "sha256": digest,
        "caps": caps or None,
        "seed": args.seed if caps else None,
    }
    COUNTS.write_text(json.dumps(counts, indent=2) + "\n", encoding="utf-8")

    print(f"\nWrote {MANIFEST.name} ({len(records)} requests)")
    print(f"  class balance : {dict(by_class)}")
    print(f"  attack types  : {dict(by_type)}")
    print(f"  cross-source duplicates merged: {cross_dupes}")
    print(f"  SHA-256       : {digest}")
    print(f"\nPre-dedup per source:")
    for s, c in sorted(pre.items()):
        print(f"    {s:20s} {c}")
    print("\nNOT YET FROZEN. Review counts, run validate_attacks.py, then commit the manifest "
          "+ hash as the freeze (record the commit in preregistration.md).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
