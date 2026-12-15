#!/usr/bin/env python3
"""Include direction: trees of core/ that must not reach into the rest of the daemon.

Each contract names a tree (files under core/, by path prefix) and what its files may include. A quoted include is
resolved the way the compiler resolves it (next to the including file first, then the include roots) and must land in
the tree itself or under one of the contract's `also` prefixes; so must an angle include that names a file of core/.
Any other angle include must be a C++ standard library header or start with one of the contract's `system` prefixes,
and may not be one of its `deny` headers.

  include_direction.py           print each contract's include picture; exit 1 on any violation

To add a contract, append a Contract to CONTRACTS. Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import sys

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core"
# Where `#include "x"` is searched after the including file's own directory (the meson include_directories).
INCLUDE_ROOTS = ("include", "usage/include")
SOURCE_SUFFIXES = (".hpp", ".h", ".cpp")

# The C++ standard library (C++23), including the <cxxx> C headers. A header outside this set is not standard.
STD_HEADERS = frozenset("""
    algorithm any array atomic barrier bit bitset charconv chrono compare complex concepts condition_variable coroutine
    deque exception execution expected filesystem flat_map flat_set format forward_list fstream functional future
    generator initializer_list iomanip ios iosfwd iostream istream iterator latch limits list locale map mdspan memory
    memory_resource mutex new numbers numeric optional ostream print queue random ranges ratio regex scoped_allocator
    semaphore set shared_mutex source_location span spanstream sstream stack stacktrace stdexcept stdfloat stop_token
    streambuf string string_view syncstream system_error thread tuple type_traits typeindex typeinfo unordered_map
    unordered_set utility valarray variant vector version
    cassert cctype cerrno cfenv cfloat cinttypes climits clocale cmath csetjmp csignal cstdarg cstddef cstdint cstdio
    cstdlib cstring ctime cuchar cwchar cwctype
""".split())

STD = "<std>"


@dataclass(frozen=True)
class Contract:
    name: str
    why: str
    # core/-relative path prefixes of the files in the tree ("include/rbac/role/" or one file).
    tree: tuple[str, ...]
    # core/-relative prefixes outside the tree its quoted includes may resolve to.
    also: tuple[str, ...] = ()
    # Angle includes allowed: STD for the standard library, or header name prefixes ("nlohmann/").
    system: tuple[str, ...] = (STD,)
    # Standard headers the tree may not use even so.
    deny: tuple[str, ...] = ()


# The rbac-rules tree. The identity models (rbac/identities/) may include its headers; it never includes theirs.
RBAC_RULES: tuple[str, ...] = (
    "include/rbac/permission/", "src/rbac/permission/",
    "include/rbac/role/", "src/rbac/role/",
    "include/rbac/fs/glob/", "src/rbac/fs/glob/",
    "include/rbac/fs/policy/", "src/rbac/fs/policy/",
    "include/rbac/resolver/permission/", "include/rbac/resolver/Permission.hpp",
    "include/rbac/Fwd.hpp",
    "include/rbac/Timestamp.hpp", "src/rbac/Timestamp.cpp",
)

# The identity-models tree. It may include the rules set's headers; neither includes the resolvers below.
IDENTITY_MODELS: tuple[str, ...] = (
    "include/rbac/identities/", "src/rbac/identities/",
    "include/rbac/AtomicSharedPtr.hpp",
)

# The rbac-resolvers tree: the template cores of the vault and admin resolvers with what they read (contexts, traits,
# resolver modes, the generic and the pure context policies, the vault scope rule, the vault reference). The daemon's
# shells around them (resolver/Vault.hpp, resolver/Admin.hpp, resolver/VaultOwner.hpp, the filesystem ContextPolicy in
# resolver/vault/policy/Filesystem.hpp, the all.hpp aggregates) are outside it.
RBAC_RESOLVERS: tuple[str, ...] = (
    "include/rbac/VaultRef.hpp",
    "include/rbac/resolver/VaultScope.hpp",
    "include/rbac/resolver/ResolverTraits/",
    "include/rbac/resolver/ContextPolicy/",
    "include/rbac/resolver/vault/Core.hpp",
    "include/rbac/resolver/vault/Context.hpp", "include/rbac/resolver/vault/ResolvedContext.hpp",
    "include/rbac/resolver/vault/ResolverMode.hpp", "include/rbac/resolver/vault/ResolverTraits.hpp",
    "include/rbac/resolver/vault/policy/Base.hpp", "include/rbac/resolver/vault/policy/Roles.hpp",
    "include/rbac/resolver/admin/Core.hpp",
    "include/rbac/resolver/admin/Context.hpp", "include/rbac/resolver/admin/ResolvedContext.hpp",
    "include/rbac/resolver/admin/ResolverTraits.hpp",
    "include/rbac/resolver/admin/policy/",
)

CONTRACTS: tuple[Contract, ...] = (
    Contract(
        name="rbac-rules",
        why="the rules half of RBAC (permission sets, roles, globs, the permission resolver and the filesystem path "
            "decision), to be lifted into a library that hosts other than the daemon load "
            "their roles into: no database, protocol, filesystem, vault, identity, runtime or logging code, no file, "
            "process or thread access",
        tree=RBAC_RULES,
        system=(STD, "nlohmann/", "fmt/"),
        deny=("fstream", "cstdio", "cstdlib", "csignal", "thread", "future", "stop_token", "iostream"),
    ),
    Contract(
        name="identity-models",
        why="the user and group models, rbac::identities (one canonical object per account or group publishing "
            "immutable states, the authorization view, their JSON and text forms), to be lifted with the RBAC rules "
            "into the library its hosts link: no database, protocol, runtime, logging or identity-manager code. Rows "
            "are decoded by db/query/identities/Rows.hpp, the CLI tables are protocols/shell/util/identityTables.hpp, "
            "and the member lookups of a group's views are their callers'. rbac/AtomicSharedPtr.hpp (standard "
            "library only: std::atomic<std::shared_ptr> where the library has it, a spinlock stand-in on libc++) "
            "holds each model's current state and is part of this tree, not the rules set's (it uses <thread>, "
            "which the rules may not)",
        tree=IDENTITY_MODELS,
        also=tuple(p for p in RBAC_RULES if p.startswith("include/")),
        system=(STD, "nlohmann/", "fmt/"),
    ),
    Contract(
        name="rbac-resolvers",
        why="the template cores of the vault and admin permission resolvers (what an account's roles grant on a "
            "resolved vault or target), with their contexts, traits, resolver modes, generic and pure context "
            "policies, the vault scope rule and rbac::VaultRef (a vault's id and owner), to be lifted with the rules "
            "and the identity models into the library its hosts link: no database, storage, filesystem, protocol, "
            "runtime, logging or identity-manager code. Finding the vault and its owner, mirrored and opaque vaults, "
            "super admins, the identity gate, the filesystem ContextPolicy and logging are the host's (the daemon: "
            "resolver/Vault.hpp, resolver/Admin.hpp, resolver/VaultOwner.hpp, resolver/vault/policy/Filesystem.hpp). "
            "The direction is rules <- identities <- resolvers: neither the rules nor the models include these",
        tree=RBAC_RESOLVERS,
        also=tuple(p for p in RBAC_RULES + IDENTITY_MODELS if p.startswith("include/")),
        system=(STD, "nlohmann/", "fmt/"),
    ),
    Contract(
        name="preview-contract",
        why="what a preview is (file classification and plans, thumbnail and render sizes, the photo-details "
            "document and its bounded parser), apart from how the daemon renders, derives and caches one, to be "
            "lifted into a library Vaulthalla Desktop links: no daemon state, I/O or globals",
        tree=("include/preview/contract/", "src/preview/contract/"),
        system=(STD, "nlohmann/", "fmt/"),
    ),
)

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.M)


@dataclass
class Picture:
    contract: Contract
    files: list[str] = field(default_factory=list)
    local: dict[str, int] = field(default_factory=dict)    # resolved core/-relative target -> uses
    system: dict[str, int] = field(default_factory=dict)   # angle header -> uses
    violations: list[str] = field(default_factory=list)


def tree_files(core: Path, contract: Contract) -> list[Path]:
    found: set[Path] = set()
    for prefix in contract.tree:
        target = core / prefix
        if prefix.endswith("/"):
            if target.is_dir():
                found.update(p for p in target.rglob("*") if p.is_file() and p.suffix in SOURCE_SUFFIXES)
        elif target.is_file():
            found.add(target)
    return sorted(found)


def resolve(core: Path, including: Path, name: str, quoted: bool) -> str | None:
    """The core/-relative file an include of `name` reaches from `including` (a quoted include looks next to the
    including file first), or None when it is no file of core/."""
    if quoted:
        beside = (including.parent / name).resolve()
        if beside.is_file():
            try:
                return beside.relative_to(core.resolve()).as_posix()
            except ValueError:
                return None
    for root in INCLUDE_ROOTS:
        candidate = core / root / name
        if candidate.is_file():
            return (Path(root) / name).as_posix()
    return None


def under(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in prefixes)


def system_allowed(contract: Contract, header: str) -> bool:
    if header in contract.deny:
        return False
    if STD in contract.system and header in STD_HEADERS:
        return True
    return any(p != STD and header.startswith(p) for p in contract.system)


def check(contract: Contract, core: Path = CORE) -> Picture:
    pic = Picture(contract)
    for path in tree_files(core, contract):
        rel = path.relative_to(core).as_posix()
        pic.files.append(rel)
        for kind, name in INCLUDE_RE.findall(path.read_text(errors="replace")):
            spelled = f"<{name}>" if kind == "<" else f'"{name}"'
            target = resolve(core, path, name, quoted=kind == '"')
            if target is None and kind == "<":
                pic.system[name] = pic.system.get(name, 0) + 1
                if not system_allowed(contract, name):
                    pic.violations.append(f"{rel}: #include {spelled}")
                continue
            # A file of core/ (however it is spelled), or a quoted name that is none: it must be in the tree.
            target = target or name
            pic.local[target] = pic.local.get(target, 0) + 1
            if not under(target, contract.tree + contract.also):
                shown = spelled if target == name else f"{spelled} ({target})"
                pic.violations.append(f"{rel}: #include {shown}")
    return pic


def render(pic: Picture) -> str:
    c = pic.contract
    lines = [f"{c.name}: {len(pic.files)} files", f"  tree: {' '.join(c.tree)}"]
    outside = sorted(t for t in pic.local if not under(t, c.tree))
    lines.append(f"  local includes: {sum(pic.local.values())}, all inside the tree"
                 if not outside else f"  local includes outside the tree: {' '.join(outside)}")
    std = sorted(h for h in pic.system if h in STD_HEADERS)
    other = sorted(h for h in pic.system if h not in STD_HEADERS)
    lines.append(f"  standard library: {' '.join(std) if std else '(none)'}")
    lines.append(f"  other system headers: {' '.join(other) if other else '(none)'}")
    if pic.violations:
        lines.append(f"  VIOLATIONS ({len(pic.violations)}):")
        lines.extend(f"    {v}" for v in pic.violations)
    else:
        lines.append("  ok")
    return "\n".join(lines)


def main() -> int:
    pictures = [check(c) for c in CONTRACTS]
    print("\n".join(render(p) for p in pictures))
    return 1 if any(p.violations or not p.files for p in pictures) else 0


if __name__ == "__main__":
    sys.exit(main())
