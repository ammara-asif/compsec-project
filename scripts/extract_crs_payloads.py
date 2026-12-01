"""Extract CRS regression-test attack strings for the overlap check (stdlib only).

Downloads the coreruleset source tarball at the CRS version pinned in docs/versions.md,
pulls the `uri:` and `data:` fields out of the go-ftw regression test YAML (these carry the
attack payloads each CRS rule is tested against), and writes one payload per line to
data/raw/crs-tests/crs_payloads.txt -- the input validate_attacks.py --overlap expects.

This is a best-effort text extraction (no YAML dependency): it reads inline scalar values and
simple block scalars. It does not need to be exhaustive -- the overlap fraction is a reported
bias estimate (prereg item 4), not a number we act on.

    python scripts/extract_crs_payloads.py                 # uses CRS_VERSION below
    python scripts/extract_crs_payloads.py --version 4.25.2
"""
from __future__ import annotations

import argparse
import io
import re
import sys
import tarfile
import urllib.parse
import urllib.request
from pathlib import Path

from traffic_schema import RAW

CRS_VERSION = "4.25.2"          # keep in sync with docs/versions.md
OUT = RAW / "crs-tests" / "crs_payloads.txt"
UA = "wafbench-phase2/1.0"

_FIELD = re.compile(r'^\s*(uri|data):\s*(.*\S)?\s*$')


def tarball_url(version: str) -> str:
    return f"https://codeload.github.com/coreruleset/coreruleset/tar.gz/refs/tags/v{version}"


def unquote_scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v


def extract(version: str) -> int:
    url = tarball_url(version)
    print(f"Downloading {url} ...")
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r:
        blob = r.read()
    print(f"  {len(blob)//1024} KiB. Scanning regression test YAML...")

    payloads: set[str] = set()
    n_files = 0
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for m in tf.getmembers():
            # only the regression test payloads, never execute anything from the archive
            if not (m.isfile() and "/tests/regression/tests/" in m.name
                    and m.name.endswith((".yaml", ".yml"))):
                continue
            n_files += 1
            f = tf.extractfile(m)
            if not f:
                continue
            for line in io.TextIOWrapper(f, encoding="utf-8", errors="replace"):
                mo = _FIELD.match(line)
                if not mo or not mo.group(2):
                    continue
                val = mo.group(2)
                if val in ("|", ">", "|-", ">-", "[", "{"):   # block/flow opener: skip (best-effort)
                    continue
                val = unquote_scalar(val)
                # a uri often looks like /path?a=b&c=<payload>; keep the whole query's values too
                if mo.group(1) == "uri" and "?" in val:
                    qs = urllib.parse.urlsplit(val).query
                    for _, v in urllib.parse.parse_qsl(qs, keep_blank_values=True):
                        if v.strip():
                            payloads.add(v.strip())
                if val.strip():
                    payloads.add(val.strip())

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as out:
        out.write(f"# CRS {version} regression-test payloads (uri/data fields), {len(payloads)} unique.\n")
        for p in sorted(payloads):
            out.write(p + "\n")
    print(f"Scanned {n_files} test files -> wrote {len(payloads)} payloads to "
          f"{OUT.relative_to(RAW.parent.parent)}")
    print("Next: python scripts/fetch_sources.py --pin  (to hash it), then --overlap.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract CRS regression payloads for the overlap check.")
    ap.add_argument("--version", default=CRS_VERSION, help=f"CRS tag (default {CRS_VERSION})")
    args = ap.parse_args()
    try:
        return extract(args.version)
    except Exception as e:  # noqa: BLE001
        print(f"FAILED: {e}", file=sys.stderr)
        print("Check the version tag exists at github.com/coreruleset/coreruleset/tags.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
