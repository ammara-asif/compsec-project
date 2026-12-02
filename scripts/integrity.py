"""Integrity gates for the frozen traffic (stdlib only).

- manifest hash: the frozen SHA-256 in data/manifest.sha256 is over the LF-terminated file as
  committed. A Windows checkout with core.autocrlf=true turns it into CRLF; we accept that copy
  only if it hashes correctly after CRLF->LF normalisation, and say so loudly.
- pre-registration freeze: full-manifest replays against a WAF are refused until
  docs/preregistration.md records the freeze ("Registered on:" filled in), per data/README.md.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from traffic_schema import MANIFEST, MANIFEST_SHA, ROOT

PREREG = ROOT / "docs" / "preregistration.md"


@dataclass
class HashCheck:
    ok: bool
    exact: bool          # bytes match as-is (no line-ending conversion)
    expected: str
    actual: str          # sha of the bytes on disk
    normalised: str      # sha after CRLF -> LF
    note: str


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def expected_manifest_sha(sha_file: Path = MANIFEST_SHA) -> str:
    return sha_file.read_text(encoding="utf-8").split()[0].strip().lower()


def check_manifest_hash(path: Path = MANIFEST, sha_file: Path = MANIFEST_SHA) -> HashCheck:
    data = path.read_bytes()
    expected = expected_manifest_sha(sha_file)
    actual = _sha(data)
    normalised = _sha(data.replace(b"\r\n", b"\n"))
    if actual == expected:
        return HashCheck(True, True, expected, actual, normalised, "hash verified")
    if normalised == expected:
        return HashCheck(True, False, expected, actual, normalised,
                         "hash verified AFTER CRLF->LF normalisation: this checkout has Windows "
                         "line endings (core.autocrlf). Content is identical; re-checkout with "
                         "the repo's .gitattributes to get the exact bytes.")
    return HashCheck(False, False, expected, actual, normalised,
                     f"HASH MISMATCH: expected {expected}, got {actual} "
                     f"(normalised {normalised}). The traffic file is not the frozen one.")


def canonical_sha(path: Path) -> str:
    """SHA-256 of a text file's LF-normalised bytes (what we record for any traffic file)."""
    return _sha(path.read_bytes().replace(b"\r\n", b"\n"))


def prereg_frozen(prereg: Path = PREREG) -> tuple[bool, str]:
    """True iff 'Registered on:' in the pre-registration has been filled in."""
    if not prereg.exists():
        return False, f"{prereg} not found"
    m = re.search(r"Registered on:\s*(.+)", prereg.read_text(encoding="utf-8"))
    if not m:
        return False, "no 'Registered on:' line in preregistration.md"
    value = m.group(1).strip()
    if not value or "<" in value or value.startswith("_"):
        return False, f"pre-registration not frozen yet ('Registered on: {value}')"
    return True, f"pre-registration frozen: {value}"


def split_matches(manifest_sha: str, split_path: Path | None = None) -> tuple[bool, str]:
    """The benign tune/test split must have been built from THIS manifest. (A rebuilt
    manifest can reuse the same id names for different requests, so a stale split silently
    mis-assigns halves and sources.)"""
    import json
    split_path = split_path or (MANIFEST.parent / "split.json")
    if not split_path.exists():
        return False, "data/split.json missing: run scripts/make_split.py"
    got = json.loads(split_path.read_text(encoding="utf-8")).get("manifest_sha256", "")
    if got != manifest_sha:
        return False, (f"data/split.json was built from manifest {got[:12]}..., not the frozen "
                       f"{manifest_sha[:12]}...: re-run scripts/make_split.py")
    return True, "split.json matches the manifest"


def is_manifest(path: Path) -> bool:
    try:
        return path.resolve() == MANIFEST.resolve()
    except OSError:
        return False
