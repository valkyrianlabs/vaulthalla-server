"""Contract: trees of core/ that must not reach into the rest of the daemon keep to what they may include.

tools/contracts/include_direction.py holds the table (tree -> what it may include). The rules half of RBAC
(rbac-rules: permission sets, roles, globs, the permission resolver and the filesystem path decision) includes only
itself, the standard library, nlohmann/json and fmt, so it can be lifted out for hosts that
load roles from their own store, and never includes the user and group models. The models (identity-models,
rbac::identities under rbac/identities/, with rbac/AtomicSharedPtr.hpp) include only themselves, those rules headers,
the standard library, nlohmann/json and fmt; their rows are decoded in
core/src/db/query/identities/Rows.cpp and their CLI tables drawn in core/src/protocols/shell/util/identityTables.cpp. Rows are decoded on the server side (core/src/db/query/rbac/Rows.cpp), the override
table is drawn by the shell (core/src/protocols/shell/util/overrideTable.cpp), and resolving an account, an entry and
a vault into a path decision is the daemon's (core/src/rbac/fs/Decide.cpp). The resolver cores (rbac-resolvers: the
vault and admin resolvers' template cores, their contexts, traits and pure policies, the vault scope rule and
rbac::VaultRef) include only themselves, the rules set's and the models' headers, the standard library, nlohmann/json
and fmt; neither the rules nor the models include them (rules <- identities <- resolvers), and finding the vault, the
mirror, opaque and identity gates, the filesystem ContextPolicy and logging stay in the daemon's shells
(core/include/rbac/resolver/{Vault,Admin,VaultOwner}.hpp). The preview contract (preview-contract)
keeps to itself, the standard library, nlohmann/json and fmt the same way.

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
                     "include/rbac/resolver/Permission.hpp",
                     "include/rbac/fs/policy/Evaluator.hpp", "src/rbac/fs/policy/Evaluator.cpp",
                     "include/rbac/fs/policy/Decision.hpp", "src/rbac/fs/policy/Decision.cpp"):
            self.assertIn(must, files)
        # The server side of RBAC is outside it: resolving a request against identities, storage and shares.
        self.assertFalse(any(f.startswith(("include/rbac/resolver/vault/", "src/rbac/fs/Decide", "src/rbac/fs/Share",
                                           "include/rbac/resolver/VaultOwner", "src/rbac/s3/",
                                           "include/rbac/resolver/VaultScope", "include/rbac/resolver/admin/"))
                             for f in files))

    def test_the_identity_models_tree_covers_the_models(self) -> None:
        models = next(c for c in inc.CONTRACTS if c.name == "identity-models")
        files = set(inc.check(models).files)
        self.assertEqual(files, {"include/rbac/identities/Fwd.hpp", "include/rbac/identities/User.hpp",
                                 "src/rbac/identities/User.cpp", "include/rbac/identities/Group.hpp",
                                 "src/rbac/identities/Group.cpp", "include/rbac/AtomicSharedPtr.hpp"})
        # Beyond themselves they reach the rules set's headers, nothing else of core/.
        rules = next(c for c in inc.CONTRACTS if c.name == "rbac-rules")
        for prefix in models.also:
            self.assertTrue(prefix.startswith("include/") and prefix in rules.tree, prefix)
        # The host's side stays out: the cache and loader, row decoding, the CLI tables.
        for host in ("include/identities/Manager.hpp", "src/identities/Manager.cpp", "include/identities/Fwd.hpp",
                     "include/db/query/identities/Rows.hpp", "include/protocols/shell/util/identityTables.hpp"):
            self.assertFalse(inc.under(host, models.tree + models.also), host)

    def test_the_rbac_rules_never_include_the_identity_models(self) -> None:
        rules = next(c for c in inc.CONTRACTS if c.name == "rbac-rules")
        models = next(c for c in inc.CONTRACTS if c.name == "identity-models")
        # The models sit beside the rules under rbac/ but outside the rules' tree and everything it may include.
        for model in inc.check(models).files:
            self.assertFalse(inc.under(model, rules.tree + rules.also), model)
        # So a rules header that reaches for a model is a violation, however the include is spelled.
        with tempfile.TemporaryDirectory() as tmp:
            core = Path(tmp) / "core"
            for rel, text in {
                "include/rbac/role/Admin.hpp": '#include "rbac/identities/User.hpp"\n',
                "src/rbac/role/Admin.cpp": '#include "../../../include/rbac/identities/Fwd.hpp"\n'
                                           '#include <rbac/AtomicSharedPtr.hpp>\n',
                "include/rbac/identities/User.hpp": "#pragma once\n",
                "include/rbac/identities/Fwd.hpp": "#pragma once\n",
                "include/rbac/AtomicSharedPtr.hpp": "#pragma once\n",
            }.items():
                path = core / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            pic = inc.check(rules, core)
        self.assertEqual(sorted(pic.violations), [
            'include/rbac/role/Admin.hpp: #include "rbac/identities/User.hpp" (include/rbac/identities/User.hpp)',
            'src/rbac/role/Admin.cpp: #include "../../../include/rbac/identities/Fwd.hpp" '
            '(include/rbac/identities/Fwd.hpp)',
            "src/rbac/role/Admin.cpp: #include <rbac/AtomicSharedPtr.hpp> (include/rbac/AtomicSharedPtr.hpp)",
        ])

    def test_the_rbac_resolvers_tree_covers_the_cores(self) -> None:
        resolvers = next(c for c in inc.CONTRACTS if c.name == "rbac-resolvers")
        files = set(inc.check(resolvers).files)
        for must in ("include/rbac/resolver/vault/Core.hpp", "include/rbac/resolver/admin/Core.hpp",
                     "include/rbac/resolver/vault/Context.hpp", "include/rbac/resolver/vault/ResolvedContext.hpp",
                     "include/rbac/resolver/admin/Context.hpp", "include/rbac/resolver/admin/ResolvedContext.hpp",
                     "include/rbac/resolver/vault/ResolverTraits.hpp", "include/rbac/resolver/admin/ResolverTraits.hpp",
                     "include/rbac/resolver/ResolverTraits/Fwd.hpp", "include/rbac/resolver/vault/ResolverMode.hpp",
                     "include/rbac/resolver/vault/policy/Base.hpp", "include/rbac/resolver/vault/policy/Roles.hpp",
                     "include/rbac/resolver/admin/policy/Base.hpp", "include/rbac/resolver/VaultScope.hpp",
                     "include/rbac/VaultRef.hpp"):
            self.assertIn(must, files)
        # The daemon's shells stay out: finding vaults and owners, mirror/opaque/identity gates, the filesystem
        # ContextPolicy (rbac::fs::decide), logging.
        for shell in ("include/rbac/resolver/Vault.hpp", "include/rbac/resolver/Admin.hpp",
                      "include/rbac/resolver/VaultOwner.hpp", "include/rbac/resolver/vault/policy/Filesystem.hpp",
                      "include/rbac/resolver/vault/all.hpp", "include/rbac/resolver/admin/all.hpp",
                      "include/rbac/resolver/PeerVault.hpp", "include/vault/model/Vault.hpp",
                      "include/identities/Manager.hpp", "include/storage/Engine.hpp", "include/log/Registry.hpp"):
            self.assertFalse(inc.under(shell, resolvers.tree + resolvers.also), shell)
        # Beyond themselves they reach the rules set's and the identity models' headers, nothing else of core/.
        rules = next(c for c in inc.CONTRACTS if c.name == "rbac-rules")
        models = next(c for c in inc.CONTRACTS if c.name == "identity-models")
        for prefix in resolvers.also:
            self.assertTrue(prefix.startswith("include/") and prefix in rules.tree + models.tree, prefix)

    def test_neither_the_rules_nor_the_models_include_the_resolvers(self) -> None:
        rules = next(c for c in inc.CONTRACTS if c.name == "rbac-rules")
        models = next(c for c in inc.CONTRACTS if c.name == "identity-models")
        resolvers = next(c for c in inc.CONTRACTS if c.name == "rbac-resolvers")
        # rules <- identities <- resolvers: the resolvers are outside both trees and everything either may include.
        for resolver in inc.check(resolvers).files:
            self.assertFalse(inc.under(resolver, rules.tree + rules.also), resolver)
            self.assertFalse(inc.under(resolver, models.tree + models.also), resolver)
        # So a rules or model header that reaches for a resolver header is a violation.
        with tempfile.TemporaryDirectory() as tmp:
            core = Path(tmp) / "core"
            for rel, text in {
                "include/rbac/role/Admin.hpp": '#include "rbac/resolver/VaultScope.hpp"\n',
                "include/rbac/identities/User.hpp": '#include "rbac/resolver/vault/Core.hpp"\n'
                                                    '#include "rbac/VaultRef.hpp"\n',
                "include/rbac/resolver/VaultScope.hpp": "#pragma once\n",
                "include/rbac/resolver/vault/Core.hpp": "#pragma once\n",
                "include/rbac/VaultRef.hpp": "#pragma once\n",
            }.items():
                path = core / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            rules_pic = inc.check(rules, core)
            models_pic = inc.check(models, core)
        self.assertEqual(rules_pic.violations, [
            'include/rbac/role/Admin.hpp: #include "rbac/resolver/VaultScope.hpp" '
            '(include/rbac/resolver/VaultScope.hpp)',
        ])
        self.assertEqual(sorted(models_pic.violations), [
            'include/rbac/identities/User.hpp: #include "rbac/VaultRef.hpp" (include/rbac/VaultRef.hpp)',
            'include/rbac/identities/User.hpp: #include "rbac/resolver/vault/Core.hpp" '
            '(include/rbac/resolver/vault/Core.hpp)',
        ])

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
