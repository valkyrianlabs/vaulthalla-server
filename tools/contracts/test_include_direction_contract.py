"""Contract: trees of core/ that must not reach into the rest of the daemon keep to what they may include.

tools/contracts/include_direction.py holds the table (tree -> what it may include). The rules half of RBAC
(rbac-rules: permission sets, roles, globs, the permission resolver) includes only itself, the standard library,
nlohmann/json and fmt, so it can be lifted out for hosts that load roles from their own store. Rows are decoded on
the server side (core/src/db/query/rbac/Rows.cpp) and the override table is drawn by the shell
(core/src/protocols/shell/util/overrideTable.cpp).

Run by module: python3 -m unittest tools.contracts.test_include_direction_contract
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tools.contracts import include_direction as inc


class IncludeDirectionContract(unittest.TestCase):
    def test_the_repository_keeps_every_contract(self) -> None:
        for contract in inc.CONTRACTS:
            with self.subTest(contract=contract.name):
                pic = inc.check(contract)
                self.assertGreater(len(pic.files), 0, f"{contract.name}: its tree has no files")
                self.assertEqual(pic.violations, [], inc.render(pic))

    def test_the_table_is_well_formed(self) -> None:
        names = [c.name for c in inc.CONTRACTS]
        self.assertEqual(len(names), len(set(names)), "contract names must be unique")
        for contract in inc.CONTRACTS:
            for prefix in contract.tree:
                self.assertTrue((inc.CORE / prefix).exists(), f"{contract.name}: {prefix} does not exist in core/")
            for header in contract.deny:
                self.assertIn(header, inc.STD_HEADERS, f"{contract.name}: deny names a non-standard header")

    def test_the_rbac_rules_tree_covers_the_models(self) -> None:
        rules = next(c for c in inc.CONTRACTS if c.name == "rbac-rules")
        files = set(inc.check(rules).files)
        for must in ("include/rbac/permission/Permission.hpp", "src/rbac/role/Admin.cpp",
                     "include/rbac/role/vault/Global.hpp", "src/rbac/fs/glob/Matcher.cpp",
                     "include/rbac/resolver/Permission.hpp"):
            self.assertIn(must, files)
        # The server side of RBAC is outside it.
        self.assertFalse(any(f.startswith(("include/rbac/resolver/vault/", "src/rbac/fs/policy/")) for f in files))


class IncludeDirectionCheck(unittest.TestCase):
    """The check itself, on a synthetic core/."""

    CONTRACT = inc.Contract(
        name="toy",
        why="a test tree",
        tree=("include/toy/", "src/toy/"),
        also=("include/shared/Value.hpp",),
        system=(inc.STD, "nlohmann/"),
        deny=("fstream",),
    )

    def run_check(self, files: dict[str, str]) -> inc.Picture:
        with tempfile.TemporaryDirectory() as tmp:
            core = Path(tmp) / "core"
            for rel, text in files.items():
                path = core / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            return inc.check(self.CONTRACT, core)

    def test_allowed_includes_pass(self) -> None:
        pic = self.run_check({
            "include/toy/A.hpp": '#include "toy/b/B.hpp"\n#include <vector>\n#include <nlohmann/json_fwd.hpp>\n',
            "include/toy/b/B.hpp": '#include "C.hpp"\n#include "shared/Value.hpp"\n#include <toy/A.hpp>\n',
            "include/toy/b/C.hpp": "#pragma once\n",
            # Spelled like a server header, but the compiler finds it beside the including file.
            "include/toy/b/fs/Files.hpp": "#pragma once\n",
            "include/toy/b/D.hpp": '#include "fs/Files.hpp"\n',
            "include/fs/Files.hpp": "#pragma once\n",
            "include/shared/Value.hpp": "#pragma once\n",
            "src/toy/A.cpp": '#include "toy/A.hpp"\n#include <string>\n',
        })
        self.assertEqual(pic.violations, [])
        self.assertEqual(len(pic.files), 6)

    def test_reaching_out_of_the_tree_fails(self) -> None:
        pic = self.run_check({
            "include/toy/A.hpp": '#include "db/Fwd.hpp"\n',
            "include/db/Fwd.hpp": "#pragma once\n",
            "include/shared/Other.hpp": "#pragma once\n",
            "src/toy/A.cpp": '#include "shared/Other.hpp"\n#include <db/Fwd.hpp>\n#include "nowhere.hpp"\n',
        })
        self.assertEqual(sorted(pic.violations), [
            'include/toy/A.hpp: #include "db/Fwd.hpp" (include/db/Fwd.hpp)',
            'src/toy/A.cpp: #include "nowhere.hpp"',
            'src/toy/A.cpp: #include "shared/Other.hpp" (include/shared/Other.hpp)',
            "src/toy/A.cpp: #include <db/Fwd.hpp> (include/db/Fwd.hpp)",
        ])

    def test_system_headers_outside_the_contract_fail(self) -> None:
        pic = self.run_check({
            "src/toy/A.cpp": "#include <pqxx/row>\n#include <unistd.h>\n#include <fstream>\n#include <fmt/format.h>\n",
        })
        self.assertEqual(sorted(pic.violations), [
            "src/toy/A.cpp: #include <fmt/format.h>",
            "src/toy/A.cpp: #include <fstream>",
            "src/toy/A.cpp: #include <pqxx/row>",
            "src/toy/A.cpp: #include <unistd.h>",
        ])
        self.assertIn("VIOLATIONS (4)", inc.render(pic))


if __name__ == "__main__":
    unittest.main()
