// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// vl-mcp's conformance table (conformance/fs_flow.json) on the real daemon: each case's tree in one fixture vault, an
// account holding power_user there with one deny override per rule on exactly that path, and the call through
// protocols/mcp/FileTools as an agent makes it (vl-mcp's prepare, then files::execute under the agent's scopes). The
// verdict is the outcome's refusal and what it is about, as every host answers it (vl-mcp docs/server-integration.md,
// section 4). Cases the daemon can't hold are skipped by reason and counted: those about how Desktop sees, those naming
// a vault by uid (the server's vaults have none) and those with a vault list of their own (several vaults, an engine
// not loaded, an opaque vault). Two cases the daemon answers otherwise, as it did before, are held to its answer and
// named (kDaemonDiffers). An `inject` case makes the operation refuse once (files::refuseNextForTesting). What
// the table doesn't cover about the daemon itself (audit, the compare-and-swap race, mirror states, the transports'
// frames and ceilings) is test_mcp_file_tools_db and test_mcp_file_tools.

#include "../helpers/db_suite.hpp"

#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "identities/Manager.hpp"
#include "auth/stepup/StepUp.hpp"
#include "ops/Roles.hpp"
#include "ops/Users.hpp"
#include "ops/Vaults.hpp"
#include "protocols/mcp/FileTools.hpp"
#include "protocols/mcp/LocalFiles.hpp"
#include "protocols/shell/types.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"

#include "mcp/fs/Tools.hpp"
#include "mcp/testing/Conformance.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <fstream>
#include <map>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace vh::test_mcp_conformance_db {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using EnginePtr = std::shared_ptr<storage::Engine>;
namespace files = protocols::mcp::files;
namespace conformance = vh::mcp::testing::conformance;
namespace tool = vh::mcp::fs;

// Where the daemon answers otherwise than the table, as it did before it served the shared flow, and why. Each is a
// question for vl-mcp's table (or for the daemon), not settled here; the case is held to the daemon's answer so that
// any other change shows.
const std::map<std::string, std::pair<std::string, std::string>> kDaemonDiffers{
    // ops::fs::check(Touch) resolves the entry at the path: Touch judged on the file there, which files never have.
    {"fs_mkdir: the name taken by a file", {"denied@path", "Touch is judged on the file that takes the name"}},
    // Filesystem::copy copies a link that stays inside the vault (only one pointing outside it is is_link).
    {"fs_copy: a folder holding a link", {"done", "a link inside the vault is copied"}},
};

// The permissions a rule refuses: by the action, and for the changes by the kind at its path.
std::vector<std::string> permissionsOf(const std::string& action, const bool folder) {
    const std::string kind = folder ? "vault.fs.directories." : "vault.fs.files.";
    if (action == "list") return {"vault.fs.directories.list"};
    if (action == "touch") return {"vault.fs.directories.touch"};
    if (action == "preview") return {"vault.fs.files.preview"};
    if (action == "read") return {"vault.fs.files.download"};
    if (action == "write") return {"vault.fs.files.upload"};
    if (action == "overwrite") return {"vault.fs.files.overwrite"};
    if (action == "copy" || action == "move" || action == "rename" || action == "delete") return {kind + action};
    ADD_FAILURE() << "no permission for the rule's action " << action;
    return {};
}

class McpConformanceDbTest : public vh::test::db::Suite {
protected:
    inline static EnginePtr engine;
    inline static unsigned int accountId{0};

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_mcp_conformance")) return;
        // The fixture vault, named as the table's default vault ("docs": its schema is this suite's own).
        const auto vault = ops::vaults::create(superUser, {.name = "docs", .type = vault::model::VaultType::Local});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        const auto created = ops::users::create(superUser, {.name = "conformance_agent", .role = "unprivileged",
                                                            .password = std::string("Conformance-Pass-123")});
        accountId = created.user->id;
        (void)ops::roles::assignVaultRole(superUser, {.target = target(), .role = "power_user"});
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        engine.reset();
        tearDownDbSuite();
    }

    void TearDown() override { files::refuseNextForTesting({}, tool::Refusal::None); }

    [[nodiscard]] static ops::roles::VaultSubject target() {
        return {.vault_id = engine->vault->id, .subject = {.type = "user", .id = accountId}};
    }

    // The vault as the case left it, emptied; the account's rules, none.
    static void clean() {
        const auto& cache = runtime::Deps::get().fsCache;
        const auto root = cache->getEntry(engine->vaultPathToFusePath("/"));
        ASSERT_TRUE(root);
        for (const auto& child : cache->listDir(root->id, false))
            if (child) fs::Filesystem::remove(engine->vaultPathToFusePath(child->path), superUser->id);
        for (const auto& o : ops::roles::listVaultRoleOverrides(superUser, target()))
            ops::roles::removeVaultRoleOverride(superUser, target(), o.id);
    }

    static void make(const conformance::Item& item) {
        const auto fuse = engine->vaultPathToFusePath(item.path);
        switch (item.kind) {
            case tool::Kind::Folder: engine->mkdir(item.path, superUser); return;
            case tool::Kind::Link: {
                fuse::resolver::Resolved r;
                r.user = superUser;
                r.engine = engine;
                r.path = fuse;
                r.parentEntry = runtime::Deps::get().fsCache->getEntry(fuse.parent_path());
                const auto [err, link] = fs::Filesystem::createSymlink({.resolved = r, .target = "target.txt"});
                ASSERT_EQ(err, 0) << item.path;
                return;
            }
            default:
                ASSERT_TRUE(fs::Filesystem::createFile({.path = item.path, .fuse_path = fuse,
                                                        .buffer = std::vector<uint8_t>(item.data.begin(), item.data.end()),
                                                        .engine = engine, .user = superUser, .overwrite = true}))
                    << item.path;
        }
    }

    static void deny(const std::vector<std::string>& permissions, const std::string& path) {
        ops::roles::PermissionEdit edit;
        for (const auto& p : permissions) edit.changes.emplace_back(p, false);
        (void)ops::roles::addVaultRoleOverrides(superUser, {.target = target(), .permissions = edit, .pattern = path});
    }

    // The case's tree and rules on the fixture vault.
    static void setUp(const conformance::Case& c) {
        std::map<std::string, bool> folder{{"/", true}};
        for (const auto& item : c.tree) {
            make(item);
            folder[item.path] = item.kind == tool::Kind::Folder;
        }
        for (const auto& [action, path] : c.deny) deny(permissionsOf(action, folder[path]), path);
        for (const auto& path : c.hide)
            deny(folder[path] ? std::vector<std::string>{"vault.fs.directories.list"}
                              : std::vector<std::string>{"vault.fs.files.preview", "vault.fs.files.download"},
                 path);
    }

    // The agent's arguments on this daemon: vault 1 is the fixture's id, any other number one no vault has.
    [[nodiscard]] static tool::Json argumentsOf(const conformance::Case& c) {
        auto args = conformance::arguments(c, [](const std::string& path) {
            const auto r = files::callLocal(superUser, "fs_list", {{"vault", engine->vault->id}, {"path", path}});
            return r.at("structuredContent").at("entries").at(0).at("version").get<std::string>();
        });
        if (args.contains("vault") && args.at("vault").is_number_unsigned()) {
            const auto n = args.at("vault").get<uint32_t>();
            args["vault"] = n == 1 ? engine->vault->id : 4000000000u + n;
        }
        return args;
    }

    // The verdict the daemon gives for the case.
    [[nodiscard]] static std::string verdictOf(const conformance::Case& c) {
        const auto prepared = tool::prepare(c.tool, argumentsOf(c),
                                            protocols::mcp::local_files::options(protocols::shell::CommandEffect::Destructive));
        if (const auto* answered = std::get_if<tool::Json>(&prepared)) return "prepare: " + answered->dump();
        if (c.inject) files::refuseNextForTesting(c.inject->first, c.inject->second);
        const auto user = vh::identities::manager().user(accountId);
        const protocols::shell::AgentCallScope agent;
        const auth::stepup::Scope stepUp(auth::stepup::Channel::Agent);
        const auto outcome = files::execute(user, std::get<tool::Request>(prepared));
        files::refuseNextForTesting({}, tool::Refusal::None);
        return conformance::verdict(outcome);
    }
};

TEST_F(McpConformanceDbTest, TheDaemonAnswersEveryCaseOfTheTableAsVlMcpDoes) {
    std::ifstream in(VH_TEST_MCP_CONFORMANCE);
    ASSERT_TRUE(in) << VH_TEST_MCP_CONFORMANCE;
    const auto cases = conformance::parse(tool::Json::parse(in));
    ASSERT_GT(cases.size(), 100u);

    std::map<std::string, std::vector<std::string>> skipped;
    std::size_t passed = 0;
    auto slowest = std::chrono::steady_clock::duration::zero();
    std::string slowestName;
    for (const auto& c : cases) {
        if (c.seeing && *c.seeing != vh::mcp::testing::FakeHost::Seeing::EntryAlone) {
            skipped["Desktop's way of seeing (every folder above too)"].push_back(c.name);
            continue;
        }
        if (!c.vaults.empty()) {
            skipped["a vault list of its own (one fixture vault here)"].push_back(c.name);
            continue;
        }
        if (c.arguments.contains("vault") && c.arguments.at("vault") == "vault-1") {
            skipped["a vault named by uid (the server's vaults have none)"].push_back(c.name);
            continue;
        }
        const auto started = std::chrono::steady_clock::now();
        clean();
        setUp(c);
        if (HasFatalFailure()) return;
        const auto verdict = verdictOf(c);
        if (const auto took = std::chrono::steady_clock::now() - started; took > slowest) {
            slowest = took;
            slowestName = c.name;
        }
        const auto differs = kDaemonDiffers.find(c.name);
        const auto& expect = differs == kDaemonDiffers.end() ? c.expect : differs->second.first;
        EXPECT_EQ(verdict, expect) << c.name;
        if (verdict == expect) ++passed;
    }

    std::size_t skips = 0;
    for (const auto& [reason, names] : skipped) {
        skips += names.size();
        std::cout << "[conformance] skipped " << names.size() << ": " << reason << "\n";
    }
    for (const auto& [name, differs] : kDaemonDiffers)
        std::cout << "[conformance] the daemon answers " << differs.first << " to \"" << name << "\": " << differs.second
                  << "\n";
    std::cout << "[conformance] " << passed << " of " << cases.size() - skips << " cases passed (" << skips
              << " skipped, " << kDaemonDiffers.size() << " answered as the daemon did before); slowest " << std::chrono::duration_cast<std::chrono::milliseconds>(slowest).count()
              << " ms: " << slowestName << std::endl;
    EXPECT_EQ(skips, 7u) << "a case newly skipped is a case no longer run on the daemon";
}

}
