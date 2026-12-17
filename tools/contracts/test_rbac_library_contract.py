"""The RBAC rules, the user and group models and the resolver cores are vl-rbac, pinned and packaged.

The rules (permission sets, roles, path globs, the permission resolver and the filesystem path decision), the user and
group models (rbac::identities, rbac/AtomicSharedPtr.hpp) and the template cores of the vault and admin resolvers moved
to valkyrianlabs/vl-rbac (MIT, shared with Vaulthalla Desktop) byte for byte, with the same include root and namespace
(`#include "rbac/..."`, vh::rbac). The daemon links the commit pinned in subprojects/vl-rbac.wrap, whose tarball is
committed for the offline Debian build, and keeps no in-tree copy. Its own side of RBAC stays in core/: the resolver
shells (rbac/resolver/{Vault,Admin,VaultOwner,PeerVault}.hpp), the filesystem ContextPolicy, rbac/fs/{Decide,Share,
Visibility,CacheTree} (the daemon as a host of the library's tree rules), rbac/s3/, Actor, Mirrored, PolicyEpoch and identities::Manager.

Because both core/include/ and the library's include/ answer `"rbac/..."`, no path may exist in both: a file in an
include root of core/ that names a library header would shadow it (or be shadowed), depending on the order of -I flags.
A change to a rule, a model or a core lands in vl-rbac first; the wrap is bumped here then.

Run by module: python3 -m unittest tools.contracts.test_rbac_library_contract
"""

from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path

from tools.contracts import vl_rbac

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core"

# Every directory of core/ that a target puts on its include path (core/meson.build), core/ itself included (meson's
# implicit include directory of the targets defined there).
INCLUDE_ROOTS = ("include", "usage/include", "vendor", "seed/include", "tests/integrations/include", ".")

# The unit suites that moved with the code (vl-rbac's tests/), and the tests that stayed because they need the daemon.
MOVED_SUITES = ("test_fs_policy_decision.cpp", "test_fs_policy_lookup.cpp", "test_glob_path.cpp",
                "test_rbac_resolver_cores.cpp", "test_role_permissions.cpp")


def read(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def library_sources() -> list[str]:
    """The library's headers and sources (include/..., src/...), its C API included."""
    return [f for f in vl_rbac.files() if f.startswith(("include/", "src/"))]


class RbacLibraryContract(unittest.TestCase):
    def test_rbac_is_the_pinned_vl_rbac(self) -> None:
        wrap = read("subprojects/vl-rbac.wrap")
        directory = re.search(r"(?m)^directory = (vl-rbac-[0-9.]+)$", wrap)
        filename = re.search(r"(?m)^source_filename = (\S+)$", wrap)
        digest = re.search(r"(?m)^source_hash = ([0-9a-f]{64})$", wrap)
        self.assertTrue(directory and filename and digest, wrap)
        self.assertEqual(filename.group(1), directory.group(1) + ".tar.xz")
        tarball = REPO / "subprojects" / "packagecache" / filename.group(1)
        self.assertEqual(tarball, vl_rbac.tarball())
        self.assertTrue(tarball.is_file(), f"{tarball} is committed for the offline Debian build")
        self.assertEqual(hashlib.sha256(tarball.read_bytes()).hexdigest(), digest.group(1))
        self.assertRegex(wrap, r"(?m)^#.*\b[0-9a-f]{40}\b", "the wrap names the commit its tarball was made from")
        self.assertIn("vl-rbac = vl_rbac_dep", wrap)
        self.assertIn("subprojects/vl-rbac.wrap", read("debian/copyright"))

    def test_the_daemon_links_it_against_the_vendored_json(self) -> None:
        meson = read("core/meson.build")
        line = "vl_rbac_dep = dependency('vl-rbac', version: '>=0.2.0', fallback: ['vl-rbac', 'vl_rbac_dep'])"
        self.assertIn(line, meson)
        # After the nlohmann_json override, so the subproject's own fallback (in its tarball) is never used: its models
        # are in the daemon's JSON API, and two copies would not link.
        self.assertLess(meson.index("meson.override_dependency('nlohmann_json'"), meson.index(line))
        # In `deps`, which the daemon, the seed library, the unit and integration tests and vh_migrate all build with.
        deps = meson[meson.index("deps = ["):]
        deps = deps[: deps.index("\n]\n")]
        self.assertIn("    vl_rbac_dep,", deps)

    def test_the_library_holds_the_three_layers(self) -> None:
        files = set(library_sources())
        for must in ("include/rbac/permission/Permission.hpp", "src/rbac/role/Admin.cpp",
                     "include/rbac/fs/policy/Evaluator.hpp", "include/rbac/fs/glob/Matcher.hpp",
                     "include/rbac/resolver/Permission.hpp", "include/rbac/Timestamp.hpp",
                     "include/rbac/identities/User.hpp", "src/rbac/identities/Group.cpp",
                     "include/rbac/AtomicSharedPtr.hpp",
                     "include/rbac/resolver/vault/Core.hpp", "include/rbac/resolver/admin/Core.hpp",
                     "include/rbac/resolver/VaultScope.hpp", "include/rbac/VaultRef.hpp"):
            self.assertIn(must, files)
        # The daemon's shells are not in it.
        for shell in ("include/rbac/resolver/Vault.hpp", "include/rbac/resolver/Admin.hpp",
                      "include/rbac/resolver/vault/policy/Filesystem.hpp", "include/rbac/fs/Decide.hpp"):
            self.assertNotIn(shell, files)

    def test_no_in_tree_copy_remains(self) -> None:
        present = [f"core/{rel}" for rel in library_sources() if (CORE / rel).exists()]
        self.assertEqual(present, [], "these are vl-rbac's (subprojects/vl-rbac.wrap); change them there")
        for suite in MOVED_SUITES:
            self.assertFalse((CORE / "tests" / "unit" / suite).exists(), f"{suite} moved to vl-rbac's tests/")

    def test_no_in_tree_file_shadows_a_library_header(self) -> None:
        headers = [f[len("include/"):] for f in library_sources() if f.startswith("include/")]
        self.assertGreater(len(headers), 100)
        shadows = [f"core/{root}/{h}".replace("/./", "/") for root in INCLUDE_ROOTS for h in headers
                   if (CORE / root / h).exists()]
        self.assertEqual(shadows, [], "a file of core/ answers the same #include as a vl-rbac header")

    def test_no_source_reaches_rbac_through_an_in_tree_path(self) -> None:
        # `#include "rbac/..."` is the only spelling: "include/rbac/..." or "../include/rbac/..." named core/'s copy.
        spelled = re.compile(r'#\s*include\s*["<](?:\.\./)*(?:core/)?include/rbac/')
        offenders = []
        for path in sorted(CORE.rglob("*")):
            if path.suffix in {".cpp", ".hpp", ".h"} and path.is_file():
                for no, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    if spelled.search(line):
                        offenders.append(f"{path.relative_to(REPO)}:{no}: {line.strip()}")
        self.assertEqual(offenders, [])

    def test_the_daemon_supplies_the_filesystem_context_policy(self) -> None:
        # The library's vault core asks a ContextPolicy for each permission (the generic one answers true); the
        # filesystem one (rbac::fs::decide, logging, quiet denials) is the daemon's.
        policy = read("core/include/rbac/resolver/vault/policy/Filesystem.hpp")
        self.assertIn("struct ContextPolicy<permission::vault::FilesystemAction>", policy)
        self.assertIn("rbac/resolver/vault/policy/Filesystem.hpp", read("core/include/rbac/resolver/Vault.hpp"))
        for rel in ("include/rbac/resolver/Vault.hpp", "include/rbac/resolver/Admin.hpp",
                    "include/rbac/resolver/VaultOwner.hpp", "include/rbac/fs/Decide.hpp", "src/rbac/fs/Decide.cpp",
                    "include/rbac/Mirrored.hpp", "include/identities/Manager.hpp"):
            self.assertTrue((CORE / rel).is_file(), rel)

    def test_what_needs_the_daemon_is_still_tested_here(self) -> None:
        # vl-rbac's copies of the moved suites leave out what needs the daemon; those checks stay in core/tests/unit.
        timestamps = read("core/tests/unit/test_timestamp_encoding.cpp")
        self.assertIn("TEST(RolePermissions, TimestampCodecMatchesTheDatabaseEncoding)", timestamps)
        self.assertIn("db::encoding::parsePostgresTimestamp", timestamps)
        self.assertIn("TEST(DbTimestampEncoding, FormattingLeavesTheSharedGmtimeBufferAlone)", timestamps)
        self.assertNotIn("vh-test-tier: db-only", timestamps)
        identities = read("core/tests/unit/test_identities_manager.cpp")
        self.assertIn("TEST(IdentitiesDetached, AWsSessionHoldingANonAuthorizingUserIsRefused)", identities)
        self.assertIn("classifyCommand(", identities)
        self.assertNotIn("vh-test-tier: db-only", identities)


if __name__ == "__main__":
    unittest.main()
