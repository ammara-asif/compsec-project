"""Freeze the benign tune/test split (preregistration.md Procedure §4).

Benign requests are split 50/50 into `tune` and `test`, stratified by source, with the
pre-registered seed. Method: for each source, sort its ids, shuffle with
random.Random(seed), first floor(n/2) -> tune, rest -> test. Attacks are NOT split: they are
never used to choose operating points.

Writes data/split.json (commit it together with the manifest freeze). Re-running produces a
byte-identical file; --check verifies the committed file instead of writing.

  python scripts/make_split.py           # write data/split.json
  python scripts/make_split.py --check   # verify data/split.json matches the manifest + seed
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict

from integrity import check_manifest_hash
from traffic_schema import DATA, MANIFEST, read_jsonl

SEED = 20261129
SPLIT = DATA / "split.json"
METHOD = ("per benign source: sort ids, random.Random(seed).shuffle, "
          "first floor(n/2) -> tune, remainder -> test; attacks not split")


def build() -> dict:
    hc = check_manifest_hash()
    if not hc.ok:
        sys.exit(hc.note)
    if not hc.exact:
        print(f"WARNING: {hc.note}")
    by_source: dict[str, list[str]] = defaultdict(list)
    for r in read_jsonl(MANIFEST):
        if r.cls == "benign":
            by_source[r.source].append(r.id)
    tune, test, counts = [], [], {}
    for source in sorted(by_source):
        ids = sorted(by_source[source])
        random.Random(SEED).shuffle(ids)
        half = len(ids) // 2
        tune += ids[:half]
        test += ids[half:]
        counts[source] = {"tune": half, "test": len(ids) - half}
    return {"seed": SEED, "method": METHOD, "manifest_sha256": hc.expected,
            "counts": counts, "tune": sorted(tune), "test": sorted(test)}


def dumps(split: dict) -> str:
    return json.dumps(split, indent=1, sort_keys=False) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    split = build()
    text = dumps(split)
    if args.check:
        if not SPLIT.exists():
            print("data/split.json missing")
            return 1
        same = SPLIT.read_text(encoding="utf-8").replace("\r\n", "\n") == text
        print("split.json matches manifest + seed" if same else "split.json DIFFERS from a fresh build")
        return 0 if same else 1
    SPLIT.write_text(text, encoding="utf-8", newline="\n")
    for s, c in split["counts"].items():
        print(f"  {s:<18} tune {c['tune']:>5}  test {c['test']:>5}")
    print(f"wrote {SPLIT.relative_to(DATA.parent)}  (tune {len(split['tune'])}, test {len(split['test'])})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
