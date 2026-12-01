"""Phase 2 traffic schema + helpers (stdlib only).

One record = one labelled HTTP request, in the schema fixed by the plan (plan.md:97) and
consumed unchanged by the Phase 3 replayer via wafbench_common.send():

    id, source, class, attack_type, method, path, headers, body, notes

Extra field `sources` (a list) records every raw source a de-duplicated payload came from
(preregistration.md "Dataset handling" item 2). `source` is the first/primary one.

Records are stored as JSON Lines: one compact JSON object per line. That is the "frozen,
hashed, labelled traffic file" the Phase 2 deliverable asks for (plan.md:99).
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field, asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RAW = DATA / "raw"                       # third-party corpora, gitignored, not redistributed
MANIFEST = DATA / "manifest.jsonl"       # the frozen traffic file
MANIFEST_SHA = DATA / "manifest.sha256"
COUNTS = DATA / "counts.json"

CLASSES = ("attack", "benign")
ATTACK_TYPES = ("sqli", "xss", "na")

# Field order fixed by plan.md:97. `sources` is appended (prereg item 2).
FIELDS = ("id", "source", "sources", "class", "attack_type",
          "method", "path", "headers", "body", "notes")


@dataclass
class Request:
    id: str
    source: str
    sources: list[str]
    cls: str                      # "attack" | "benign"  (serialised as "class")
    attack_type: str              # "sqli" | "xss" | "na"
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    notes: str = ""

    def to_json(self) -> dict:
        d = asdict(self)
        d["class"] = d.pop("cls")                 # reserved word in Python, "class" on disk
        return {k: d[k] for k in FIELDS}          # stable key order

    @staticmethod
    def from_json(d: dict) -> "Request":
        return Request(
            id=d["id"], source=d["source"], sources=d.get("sources", [d["source"]]),
            cls=d["class"], attack_type=d["attack_type"], method=d["method"],
            path=d["path"], headers=d.get("headers") or {}, body=d.get("body"),
            notes=d.get("notes", ""),
        )


# ---- normalisation + dedup key (preregistration "Deduplication": exact match after
# whitespace normalisation; case is preserved because it matters for XSS). ----

_WS = re.compile(r"\s+")


def normalise(s: str) -> str:
    """Collapse runs of whitespace to a single space and strip. NOT lower-cased."""
    return _WS.sub(" ", s).strip()


def dedup_key(r: Request) -> tuple:
    """Two requests collide iff they are the same class and normalise to the same essence.
    For attacks the essence is the payload (carried in `path`/`body`); for benign it is the
    whole (method, path, body). Using the full request for both is correct and conservative."""
    return (r.cls, r.method, normalise(r.path), normalise(r.body or ""))


def q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


# ---- attack payload -> real HTTP request (plan.md 2.1 "wrap each payload") ----
# One request per payload. This produces the CANONICAL query-string form (used for dedup + id
# assignment); build_traffic.apply_placement then moves ~half of the attacks into a POST form
# body so the corpus exercises both query and body inspection (plan 2.1 "query string / body").
# SQLi lands in a lookup parameter, XSS in a reflected search parameter -- classic injection
# points. Header-based placement remains a possible extension.

def wrap_attack(payload: str, attack_type: str) -> tuple[str, str, str | None]:
    """Return (method, path, body) for one attack payload (canonical GET/query form)."""
    if attack_type == "sqli":
        return "GET", f"/items?id={q(payload)}", None
    if attack_type == "xss":
        return "GET", f"/search?q={q(payload)}", None
    raise ValueError(f"unknown attack_type {attack_type!r}")


# ---- JSONL + hashing ----

def write_jsonl(path: Path, records: list[Request]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for r in records:
            f.write(json.dumps(r.to_json(), ensure_ascii=False, sort_keys=False))
            f.write("\n")


def read_jsonl(path: Path) -> list[Request]:
    out: list[Request] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(Request.from_json(json.loads(line)))
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()
