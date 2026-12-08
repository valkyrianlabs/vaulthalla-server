#!/usr/bin/env python3
"""Builds catalog.bundle.json, the test fixture of the hosted price catalog's single artifact (#547), from the signed
files under catalog/ (the price bot's TEST-ONLY goldens): exactly the manifest, every profile and their detached
signatures, byte for byte. public-key.pem is the test key, not part of a catalog, and stays out.

  make_bundle.py           write catalog.bundle.json
  make_bundle.py --check   exit 1 when catalog.bundle.json is not what this would write

Format: {"kind": "vaulthalla.price_catalog_bundle", "schema_version": "1.0", "files": {"<path>": "<exact bytes>", ...}}
(keys sorted, compact separators). Standard library only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = HERE / "catalog"
OUT = HERE / "catalog.bundle.json"
EXCLUDED = {"public-key.pem"}


def build() -> str:
    files = {}
    for path in sorted(CATALOG.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(CATALOG).as_posix()
        if rel in EXCLUDED:
            continue
        files[rel] = path.read_bytes().decode("utf-8")
    bundle = {"kind": "vaulthalla.price_catalog_bundle", "schema_version": "1.0", "files": files}
    return json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


def main() -> int:
    text = build()
    if "--check" in sys.argv[1:]:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print(f"{OUT} is out of date: run {Path(__file__).name}", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
