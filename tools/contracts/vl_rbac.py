"""The pinned vl-rbac sources, read from the tarball committed for the offline build (no meson run needed).

The RBAC rules, the user and group models and the resolver cores are vl-rbac's (subprojects/vl-rbac.wrap). Contract
tests that check those files read them here, from subprojects/packagecache/<source_filename>, the archive every build
extracts, so they need neither a build directory nor the network.

  tarball()            the committed archive (its sha256 is the wrap's source_hash: test_rbac_library_contract)
  files()              the library's file paths, relative to its root ("include/rbac/role/Admin.hpp", ...)
  read("include/...")  one file's text

Standard library only.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path
import re
import tarfile

REPO = Path(__file__).resolve().parents[2]
WRAP = REPO / "subprojects" / "vl-rbac.wrap"


def wrap_field(name: str) -> str:
    match = re.search(rf"(?m)^{re.escape(name)} = (\S+)$", WRAP.read_text(encoding="utf-8"))
    if not match:
        raise LookupError(f"{WRAP.name} has no {name}")
    return match.group(1)


def tarball() -> Path:
    return REPO / "subprojects" / "packagecache" / wrap_field("source_filename")


@cache
def _contents() -> dict[str, bytes]:
    prefix = wrap_field("directory") + "/"
    out: dict[str, bytes] = {}
    with tarfile.open(tarball(), "r:xz") as archive:
        for member in archive.getmembers():
            if not member.isfile() or not member.name.startswith(prefix):
                continue
            data = archive.extractfile(member)
            assert data is not None
            out[member.name[len(prefix):]] = data.read()
    return out


def files() -> list[str]:
    return sorted(_contents())


def read(rel: str) -> str:
    try:
        return _contents()[rel].decode("utf-8")
    except KeyError:
        raise FileNotFoundError(f"vl-rbac ({tarball().name}) has no {rel}") from None
