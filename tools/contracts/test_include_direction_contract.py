"""Contract: trees of core/ that must not reach into the rest of the daemon keep to what they may include.

tools/contracts/include_direction.py holds the table (tree -> what it may include). The preview contract
(preview-contract) keeps to itself, the standard library, nlohmann/json and fmt. The RBAC rules, the user and group
models and the resolver cores (rows rbac-rules, identity-models and rbac-resolvers until then) moved to vl-rbac, which
enforces the same layers (rules <- identities <- resolvers) in its own repository; test_rbac_library_contract.py keeps
them out of core/.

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

    def test_the_rbac_rows_are_retired(self) -> None:
        # vl-rbac enforces its layers itself; these trees are no longer in core/ (test_rbac_library_contract.py).
        names = {c.name for c in inc.CONTRACTS}
        self.assertFalse(names & {"rbac-rules", "identity-models", "rbac-resolvers"}, names)

    def test_the_preview_contract_tree_covers_the_contract(self) -> None:
        preview = next(c for c in inc.CONTRACTS if c.name == "preview-contract")
        files = set(inc.check(preview).files)
        for must in ("include/preview/contract/Plan.hpp", "src/preview/contract/Plan.cpp",
                     "include/preview/contract/Thumbnails.hpp", "src/preview/contract/PhotoMeta.cpp"):
            self.assertIn(must, files)
        self.assertFalse(any(f.startswith(("include/preview/render/", "src/preview/cache/")) for f in files))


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
