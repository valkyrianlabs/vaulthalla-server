"""The file tools AI apps get over MCP are vl-mcp, pinned and packaged.

- The tools' definitions, argument checks and results are valkyrianlabs/vl-mcp (MIT, shared with Vaulthalla Desktop),
  so every node answers an agent alike. The daemon links the commit pinned in subprojects/vl-mcp.wrap, whose tarball is
  committed for the offline Debian build, against the vendored nlohmann/json.
- The daemon and the vh client link it; the usage module does not: its native copy (vhusage-native, for vh_usage) can't
  link a host library without a meson warning, so mcp::Server takes the file tools from its transport (mcp::FileTools).
- Permission decisions stay the daemon's: vl-mcp has none (its README), and protocols/mcp/FileTools executes through
  ops::fs and rbac::fs::visibility.

Run by module: python3 -m unittest tools.contracts.test_mcp_library_contract
"""

from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


class McpLibraryContract(unittest.TestCase):
    def test_the_file_tools_are_the_pinned_vl_mcp(self) -> None:
        wrap = read("subprojects/vl-mcp.wrap")
        directory = re.search(r"(?m)^directory = (vl-mcp-[0-9.]+)$", wrap)
        filename = re.search(r"(?m)^source_filename = (\S+)$", wrap)
        digest = re.search(r"(?m)^source_hash = ([0-9a-f]{64})$", wrap)
        self.assertTrue(directory and filename and digest, wrap)
        self.assertEqual(filename.group(1), directory.group(1) + ".tar.xz")
        tarball = REPO / "subprojects" / "packagecache" / filename.group(1)
        self.assertTrue(tarball.is_file(), f"{tarball} is committed for the offline Debian build")
        self.assertEqual(hashlib.sha256(tarball.read_bytes()).hexdigest(), digest.group(1))
        self.assertRegex(wrap, r"(?m)^#.*\b[0-9a-f]{40}\b", "the wrap names the commit its tarball was made from")
        self.assertIn("vl-mcp = vl_mcp_dep", wrap)
        self.assertIn("subprojects/vl-mcp.wrap", read("debian/copyright"))

    def test_the_daemon_and_the_client_link_it_and_the_usage_module_does_not(self) -> None:
        meson = read("core/meson.build")
        line = "vl_mcp_dep = dependency('vl-mcp', version: '>=0.3.0', fallback: ['vl-mcp', 'vl_mcp_dep'])"
        self.assertIn(line, meson)
        self.assertLess(meson.index("meson.override_dependency('nlohmann_json'"), meson.index(line))
        deps = meson[meson.index("deps = ["):]
        deps = deps[: deps.index("\n]\n")]
        self.assertIn("    vl_mcp_dep,", deps)
        cli = meson[meson.index("vh_cli = executable("):]
        cli = cli[: cli.index("\n)\n")]
        self.assertIn("vl_mcp_dep", cli)
        for target in ("lib_usage = static_library(", "lib_usage_native = static_library("):
            block = meson[meson.index(target):]
            block = block[: block.index("\n)\n")]
            self.assertNotIn("vl_mcp", block, target)
        for path in sorted((REPO / "core" / "usage").rglob("*")):
            if path.suffix in {".cpp", ".hpp"}:
                self.assertNotIn('"mcp/fs/', path.read_text(encoding="utf-8"), str(path.relative_to(REPO)))

    def test_fs_get_and_put_stay_excluded_with_the_file_tools_named(self) -> None:
        catalog = read("core/usage/src/mcp/Catalog.cpp")
        for leaf in ('{{"fs", "get"}', '{{"fs", "put"}'):
            line = next(l for l in catalog.splitlines() if l.strip().startswith(leaf))
            self.assertIn("fs_read and fs_write", line)


if __name__ == "__main__":
    unittest.main()
