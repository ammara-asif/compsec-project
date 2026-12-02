"""Create testbed/safeline/.env from .env.example with fresh random secrets.

SafeLine's official installer normally generates these; if any is left empty or as a
placeholder, SafeLine's components fail to authenticate to each other and the web UI shows
"rules compile error, please check your params" when you add an application.

  python scripts/setup_safeline_env.py           # refuses to overwrite an existing .env
  python scripts/setup_safeline_env.py --force   # regenerate (only before SafeLine's first start,
                                                 # or together with wiping its volumes)
"""
from __future__ import annotations

import argparse
import secrets
import string
import sys
from pathlib import Path

SL = Path(__file__).resolve().parent.parent / "testbed" / "safeline"
GENERATED = {
    "POSTGRES_PASSWORD": lambda: secrets.token_hex(16),
    "DETECTOR_MGMT_TOKEN": lambda: secrets.token_hex(32),
    "MGT_INTERNAL_TOKEN": lambda: secrets.token_hex(32),
    "MGT_LICENSE_INTEGRITY_KEY": lambda: secrets.token_hex(32),
    "DETECTOR_AES_KEY": lambda: "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16)),
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--out", type=Path, default=SL / ".env")
    a = ap.parse_args()
    if a.out.exists() and not a.force:
        print(f"{a.out} already exists; leaving it alone (use --force to regenerate).")
        return 0
    lines = []
    for line in (SL / ".env.example").read_text(encoding="utf-8").splitlines():
        key = line.split("=", 1)[0].strip()
        if key in GENERATED and not line.lstrip().startswith("#"):
            line = f"{key}={GENERATED[key]()}"
        lines.append(line)
    text = "\n".join(lines) + "\n"
    leftover = [l for l in lines if l.rstrip().endswith(("CHANGE_ME", "GENERATE_ME")) and not l.startswith("#")]
    if leftover:
        print(f"ERROR: placeholders left: {leftover}")
        return 1
    a.out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {a.out} with fresh secrets (git-ignored, do not commit).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
