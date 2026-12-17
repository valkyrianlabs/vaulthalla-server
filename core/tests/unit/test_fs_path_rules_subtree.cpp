// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Path rules (permission overrides on globs) hold for everything inside a folder that is deleted, moved or renamed,
// and an entry a user may not see is answered like one that isn't there (vl-rbac's rbac/fs/tree/Rules.hpp over the
// daemon's rbac/fs/CacheTree.hpp, ops::fs). Before:
// fs.entry.delete checked Delete on the folder alone and trashed the whole subtree, taking what a deny rule protected
// below it or what the caller could not even see; a move or rename checked the source alone, and since rules are by
// path, renaming /box took /box/secret/** out from under the rule that closed it; a hidden entry answered "denied" and
// a missing one beside it "not found", so hidden names could be probed. Covered through ops::fs, the ws handlers,
// `vh fs`, and the HTTP lanes' resolution; FUSE rename asks the same tree rules (Tier A covers the mount). A linked
// server's submitted change is covered in test_mirror_submit_db. The two stricter rules every surface took with the
// shared rules: a rename within a folder needs Rename at each new path, and a copy may not make listable or readable
// what isn't where it is; an account without path rules sees no difference.

#include "../helpers/db_suite.hpp"

#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "identities/Manager.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "ops/Roles.hpp"
#include "ops/Users.hpp"
#include "ops/Vaults.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/handler/Archive.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/fs/Storage.hpp"
#include "rbac/fs/CacheTree.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "sync/Controller.hpp"
#include "UsageManager.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <typeinfo>
#include <utility>
#include <vector>

namespace vh::test_fs_path_rules_subtree {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using EnginePtr = std::shared_ptr<storage::Engine>;
using FsAction = rbac::permission::vault::FilesystemAction;
using Storage = protocols::ws::handler::fs::Storage;

std::string prTag() {
    static std::atomic<unsigned> n{0};
    static const auto run = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000);
    return run + "p" + std::to_string(n.fetch_add(1));
}

// What a call answered: the exception's type and text, or "ok".
struct Answer {
    std::string type;
    std::string text;
    bool operator==(const Answer&) const = default;
};

std::ostream& operator<<(std::ostream& os, const Answer& a) { return os << a.type << ": " << a.text; }

Answer answerOf(const std::function<void()>& call) {
    try {
        call();
        return {"ok", ""};
    } catch (const std::exception& e) {
        return {typeid(e).name(), e.what()};
    }
}

class FsPathRulesSubtreeDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;
    inline static std::shared_ptr<sync::Controller> previousController;

    EnginePtr engine;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_fs_path_rules_subtree")) return;
        if (!runtime::Deps::get().shellUsageManager)
            runtime::Deps::get().shellUsageManager = std::make_shared<protocols::shell::UsageManager>();
        router = std::make_shared<protocols::shell::Router>();
        protocols::shell::commands::registerAllCommands(router);
        // The ws handlers ask the sync controller for an early pass; an unstarted one just queues it.
        previousController = runtime::Deps::get().syncController;
        runtime::Deps::setSyncController(std::make_shared<sync::Controller>());
        protocols::http::access::clearCachesForTesting();
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        runtime::Deps::setSyncController(previousController);
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        makeVault(superUser->id);
    }

    // The fixture tree:
    //   /box/a.txt  /box/secret/s.txt  /box/secret/deep/d.txt  /box/plain/p.txt  /open/  /pub/
    void makeVault(const unsigned int ownerId) {
        const auto vault = ops::vaults::create(superUser, {.name = "pr_" + prTag(),
                                                           .type = vault::model::VaultType::Local,
                                                           .owner_id = ownerId});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        ASSERT_TRUE(engine);
        for (const auto* dir : {"/box", "/box/secret", "/box/secret/deep", "/box/plain", "/open", "/pub"})
            engine->mkdir(dir, superUser);
        write("/box/a.txt");
        write("/box/secret/s.txt");
        write("/box/secret/deep/d.txt");
        write("/box/plain/p.txt");
    }

    void write(const std::string& path) const {
        const std::string content = "content of " + path + "\n";
        ASSERT_TRUE(fs::Filesystem::createFile({.path = path,
                                                .fuse_path = engine->vaultPathToFusePath(path),
                                                .buffer = std::vector<uint8_t>(content.begin(), content.end()),
                                                .engine = engine,
                                                .user = superUser,
                                                .overwrite = true}));
    }

    [[nodiscard]] uint32_t vaultId() const { return engine->vault->id; }

    [[nodiscard]] bool exists(const std::string& path) const {
        return runtime::Deps::get().fsCache->entryExists(engine->vaultPathToFusePath(path));
    }

    // Everything the fixture made, still there after a refusal.
    void expectTreeIntact() const {
        for (const auto* path : {"/box/a.txt", "/box/secret/s.txt", "/box/secret/deep/d.txt", "/box/plain/p.txt"})
            EXPECT_TRUE(exists(path)) << path;
    }

    static std::shared_ptr<protocols::ws::Session> wsAs(const UserPtr& user) {
        auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        session->user = user;
        return session;
    }

    [[nodiscard]] json payload(const std::string& from, const std::string& to) const {
        return {{"vault_id", vaultId()}, {"from", from}, {"to", to}};
    }

    [[nodiscard]] json pathPayload(const std::string& path) const { return {{"vault_id", vaultId()}, {"path", path}}; }

    [[nodiscard]] UserPtr newUser(const std::string& adminRole = "unprivileged") const {
        const auto created = ops::users::create(superUser, {.name = "pr_user_" + prTag(), .role = adminRole,
                                                            .password = std::string("Path-Rules-Pass-123")});
        return vh::identities::manager().user(created.user->id);
    }

    // A power user on the vault (may do everything) with these rules (permission, allowed) on `pattern`.
    [[nodiscard]] UserPtr withRules(const std::vector<std::pair<std::string, bool>>& rules, const std::string& pattern,
                                    const std::string& role = "power_user") const {
        const auto user = newUser();
        (void)ops::roles::assignVaultRole(superUser, {.target = target(user), .role = role});
        addRules(user, rules, pattern);
        return vh::identities::manager().user(user->id);
    }

    void addRules(const UserPtr& user, const std::vector<std::pair<std::string, bool>>& rules,
                  const std::string& pattern) const {
        if (rules.empty()) return;
        ops::roles::PermissionEdit edit;
        for (const auto& [permission, allowed] : rules) edit.changes.emplace_back(permission, allowed);
        (void)ops::roles::addVaultRoleOverrides(superUser, {.target = target(user), .permissions = edit,
                                                            .pattern = pattern});
    }

    [[nodiscard]] ops::roles::VaultSubject target(const UserPtr& user) const {
        return {.vault_id = vaultId(), .subject = {.type = "user", .id = user->id}};
    }

    [[nodiscard]] static std::vector<std::pair<std::string, bool>> deny(const std::vector<std::string>& permissions) {
        std::vector<std::pair<std::string, bool>> out;
        for (const auto& p : permissions) out.emplace_back(p, false);
        return out;
    }

    // May not delete anything under /box/secret.
    [[nodiscard]] UserPtr noDeleteInSecret() const {
        return withRules(deny({"vault.fs.files.delete", "vault.fs.directories.delete"}), "/box/secret/**");
    }

    // Cannot see anything under /box/secret (Lookup: a file's preview or download, a folder's list).
    [[nodiscard]] UserPtr secretHidden() const {
        return withRules(deny({"vault.fs.files.preview", "vault.fs.files.download", "vault.fs.directories.list"}),
                         "/box/secret/**");
    }

    [[nodiscard]] protocols::shell::CommandResult cli(const UserPtr& user, const std::string& line) const {
        return router->executeLine(line, user, nullptr);
    }
};

// ---- delete -----------------------------------------------------------------------------------------------------------

TEST_F(FsPathRulesSubtreeDbTest, DeletingAFolderNeedsDeleteOnEverythingInItAndARefusalChangesNothing) {
    const auto user = noDeleteInSecret();

    const auto ws = answerOf([&] { (void)Storage::remove(pathPayload("/box"), wsAs(user)); });
    EXPECT_EQ(ws.type, typeid(ops::Denied).name()) << ws;
    EXPECT_EQ(ws.text.find("secret"), std::string::npos) << "never names the entry below: " << ws;
    EXPECT_NE(ws.text.find("may not delete"), std::string::npos) << ws;
    expectTreeIntact();
    EXPECT_TRUE(exists("/box"));

    EXPECT_THROW(ops::fs::remove(user, vaultId(), "/box/secret"), ops::Denied) << "its own folder too";
    expectTreeIntact();

    const auto rm = cli(user, "fs rm " + std::to_string(vaultId()) + " /box --recursive");
    EXPECT_NE(rm.exit_code, 0);
    EXPECT_NE(rm.stderr_text.find("permission denied"), std::string::npos) << rm.stderr_text;
    expectTreeIntact();

    // What the rule does not reach is deleted as before, a folder with everything in it too.
    (void)Storage::remove(pathPayload("/box/a.txt"), wsAs(user));
    EXPECT_FALSE(exists("/box/a.txt"));
    ops::fs::remove(user, vaultId(), "/box/plain");
    EXPECT_FALSE(exists("/box/plain/p.txt"));
    EXPECT_FALSE(exists("/box/plain"));
}

TEST_F(FsPathRulesSubtreeDbTest, AFolderHoldingWhatTheCallerCannotSeeIsNotDeleted) {
    const auto user = secretHidden();
    EXPECT_THROW((void)Storage::remove(pathPayload("/box"), wsAs(user)), ops::Denied);
    const auto rm = cli(user, "fs rm " + std::to_string(vaultId()) + " /box -r");
    EXPECT_NE(rm.exit_code, 0) << rm.stdout_text;
    expectTreeIntact();
}

// A rule that allows only below a folder: what it allows may go, the folder above it may not.
TEST_F(FsPathRulesSubtreeDbTest, AnAllowRuleBelowAFolderLetsItsSubtreeGoAndNothingAbove) {
    const auto user = withRules({{"vault.fs.files.delete", true}, {"vault.fs.directories.delete", true}},
                                "/box/secret/**", "reader");
    EXPECT_THROW(ops::fs::remove(user, vaultId(), "/box"), ops::Denied);
    expectTreeIntact();
    ops::fs::remove(user, vaultId(), "/box/secret/deep");
    EXPECT_FALSE(exists("/box/secret/deep/d.txt"));
    EXPECT_TRUE(exists("/box/secret/s.txt"));
}

TEST_F(FsPathRulesSubtreeDbTest, TheOwnerAndTheAdminAreJudgedAsTheEvaluatorSays) {
    const auto owner = newUser("vault_admin");  // its own vaults by its global policy, no vault role
    makeVault(owner->id);
    const auto other = noDeleteInSecret();  // rules on someone else's role change nothing for the owner
    EXPECT_THROW(ops::fs::remove(other, vaultId(), "/box"), ops::Denied);
    ops::fs::remove(owner, vaultId(), "/box/secret");
    EXPECT_FALSE(exists("/box/secret/deep/d.txt"));
    ops::fs::rename(owner, vaultId(), "/box", "/box2");
    EXPECT_TRUE(exists("/box2/plain/p.txt"));
    ops::fs::remove(superUser, vaultId(), "/box2");
    EXPECT_FALSE(exists("/box2"));
}

// ---- move and rename --------------------------------------------------------------------------------------------------

TEST_F(FsPathRulesSubtreeDbTest, MovingOrRenamingAFolderNeedsThatActionOnEverythingInIt) {
    const auto noRename = withRules(deny({"vault.fs.files.rename", "vault.fs.directories.rename"}), "/box/secret/**");
    const auto renamed = answerOf([&] { (void)Storage::rename(payload("/box", "/box2"), wsAs(noRename)); });
    EXPECT_EQ(renamed.type, typeid(ops::Denied).name()) << renamed;
    EXPECT_EQ(renamed.text.find("secret"), std::string::npos) << renamed;
    EXPECT_FALSE(exists("/box2"));
    expectTreeIntact();
    // A move is the Move action: this user may move it.
    (void)Storage::move(payload("/box", "/open/box"), wsAs(noRename));
    EXPECT_TRUE(exists("/open/box/secret/deep/d.txt"));

    const auto noMove = withRules(deny({"vault.fs.files.move", "vault.fs.directories.move"}), "/open/box/secret/**");
    EXPECT_THROW((void)Storage::move(payload("/open/box", "/pub/box"), wsAs(noMove)), ops::Denied);
    EXPECT_TRUE(exists("/open/box/secret/s.txt"));
    const auto mv = cli(noMove, "fs mv " + std::to_string(vaultId()) + " /open/box /pub/box");
    EXPECT_NE(mv.exit_code, 0) << mv.stdout_text;
    EXPECT_TRUE(exists("/open/box/secret/s.txt"));
    EXPECT_FALSE(exists("/pub/box"));
}

TEST_F(FsPathRulesSubtreeDbTest, AFolderHoldingWhatTheCallerCannotSeeIsNotMoved) {
    const auto user = secretHidden();
    EXPECT_THROW(ops::fs::rename(user, vaultId(), "/box", "/box2"), ops::Denied);
    EXPECT_THROW(ops::fs::move(user, vaultId(), "/box", "/open/box"), ops::Denied);
    expectTreeIntact();
}

// Rules are by path: renaming a folder must not take what is below it out from under the rule that closes it.
TEST_F(FsPathRulesSubtreeDbTest, ARenameMayNotOpenWhatARuleClosesBelow) {
    // Previewable (so visible and Lookup-able) but not downloadable, and every change allowed.
    const auto user = withRules(deny({"vault.fs.files.download"}), "/box/secret/**");
    const auto refused = answerOf([&] { ops::fs::rename(user, vaultId(), "/box", "/box2"); });
    EXPECT_EQ(refused.type, typeid(ops::Denied).name()) << refused;
    EXPECT_EQ(refused.text.find("secret"), std::string::npos) << refused;
    EXPECT_THROW(ops::fs::move(user, vaultId(), "/box/secret", "/open/secret"), ops::Denied);
    EXPECT_THROW(ops::fs::rename(user, vaultId(), "/box/secret/s.txt", "/box/secret2.txt"), ops::Denied);
    EXPECT_FALSE(exists("/box2"));
    EXPECT_FALSE(exists("/open/secret"));
    expectTreeIntact();

    // Within the closed area it stays closed: allowed.
    ops::fs::rename(user, vaultId(), "/box/secret/s.txt", "/box/secret/t.txt");
    EXPECT_TRUE(exists("/box/secret/t.txt"));
    // Nothing closed below: allowed.
    ops::fs::rename(user, vaultId(), "/box/plain", "/box/plain2");
    EXPECT_TRUE(exists("/box/plain2/p.txt"));
}

// A single file too: one whose download is refused may not be renamed to a name where it is allowed.
TEST_F(FsPathRulesSubtreeDbTest, ARenameOfAFileMayNotOpenItEither) {
    const auto user = withRules(deny({"vault.fs.files.download"}), "/box/a.txt");
    EXPECT_THROW((void)Storage::rename(payload("/box/a.txt", "/box/b.txt"), wsAs(user)), ops::Denied);
    EXPECT_TRUE(exists("/box/a.txt"));
    EXPECT_FALSE(exists("/box/b.txt"));
}

// An allow rule only at the destination: moving a file the caller may not download into it would open it.
TEST_F(FsPathRulesSubtreeDbTest, AMoveIntoAFolderARuleOpensIsRefused) {
    const auto user = newUser();
    (void)ops::roles::assignVaultRole(superUser, {.target = target(user), .role = "power_user"});
    addRules(user, deny({"vault.fs.files.download"}), "/box/**");
    addRules(user, {{"vault.fs.files.download", true}}, "/pub/**");
    const auto fresh = vh::identities::manager().user(user->id);
    EXPECT_THROW(ops::fs::move(fresh, vaultId(), "/box/a.txt", "/pub/a.txt"), ops::Denied);
    EXPECT_TRUE(exists("/box/a.txt"));
    // Out of the closed area to where the base role opens it, the same: refused.
    EXPECT_THROW(ops::fs::move(fresh, vaultId(), "/box/a.txt", "/open/a.txt"), ops::Denied);
    // Within it, closed at both places: allowed.
    ops::fs::move(fresh, vaultId(), "/box/a.txt", "/box/plain/a.txt");
    EXPECT_TRUE(exists("/box/plain/a.txt"));
}

// ---- cost: no walk without a rule that reaches -------------------------------------------------------------------------

TEST_F(FsPathRulesSubtreeDbTest, AVaultWithoutPathRulesIsNeverWalked) {
    namespace subtree = rbac::fs::cache_tree;
    const auto plain = withRules({}, "/");
    const auto elsewhere = withRules(deny({"vault.fs.files.delete"}), "/pub/**");  // a rule that reaches no /box entry

    const auto before = subtree::walksForTesting();
    ops::fs::rename(plain, vaultId(), "/box/plain", "/box/plain2");
    ops::fs::move(plain, vaultId(), "/box/plain2", "/open/plain");
    ops::fs::move(elsewhere, vaultId(), "/open/plain", "/box/plain");
    ops::fs::remove(elsewhere, vaultId(), "/box/plain");
    ops::fs::remove(superUser, vaultId(), "/box/secret/deep");
    EXPECT_EQ(subtree::walksForTesting(), before) << "no path rule reached these folders: nothing was listed";
    EXPECT_FALSE(exists("/box/plain"));

    // A rule that reaches the folder is what makes it walk.
    const auto reaching = noDeleteInSecret();
    EXPECT_THROW(ops::fs::remove(reaching, vaultId(), "/box"), ops::Denied);
    EXPECT_GT(subtree::walksForTesting(), before);
}

// ---- the stricter rules: rename at the new path, a copy opens nothing ---------------------------------------------------

// A rename within one folder needs Rename at the new path of each entry too: nothing is put where it couldn't be
// renamed back.
TEST_F(FsPathRulesSubtreeDbTest, ARenameWithinAFolderNeedsRenameAtEachNewPath) {
    const auto user = withRules(deny({"vault.fs.files.rename", "vault.fs.directories.rename"}), "/box/locked/**");
    addRules(user, deny({"vault.fs.files.rename", "vault.fs.directories.rename"}), "/box/locked");
    EXPECT_THROW(ops::fs::rename(user, vaultId(), "/box/a.txt", "/box/locked"), ops::Denied);
    const auto cli = this->cli(user, "fs mv " + std::to_string(vaultId()) + " /box/plain /box/locked");
    EXPECT_NE(cli.exit_code, 0) << cli.stdout_text;
    EXPECT_FALSE(exists("/box/locked"));
    expectTreeIntact();
    // Anywhere else in the folder: allowed.
    ops::fs::rename(user, vaultId(), "/box/a.txt", "/box/b.txt");
    EXPECT_TRUE(exists("/box/b.txt"));
}

// fs.entry.move within one folder is the same change by the Move permission: it is no way around the rule.
TEST_F(FsPathRulesSubtreeDbTest, AMoveWithinAFolderNeedsMoveAtEachNewPath) {
    const auto user = withRules(deny({"vault.fs.files.move", "vault.fs.directories.move"}), "/box/locked/**");
    addRules(user, deny({"vault.fs.files.move", "vault.fs.directories.move"}), "/box/locked");
    EXPECT_THROW(ops::fs::move(user, vaultId(), "/box/a.txt", "/box/locked"), ops::Denied);
    EXPECT_THROW(ops::fs::move(user, vaultId(), "/box/plain", "/box/locked"), ops::Denied);
    EXPECT_FALSE(exists("/box/locked"));
    expectTreeIntact();
    ops::fs::move(user, vaultId(), "/box/a.txt", "/box/b.txt");
    EXPECT_TRUE(exists("/box/b.txt"));
}

// A folder made where a file has the name: the name is taken (Conflict), as where a folder has it; refused only to an
// account that may make no folder there.
TEST_F(FsPathRulesSubtreeDbTest, MakingAFolderWhereAFileIsSaysTheNameIsTaken) {
    const auto plain = withRules({}, "/");
    EXPECT_THROW(ops::fs::mkdir(plain, vaultId(), "/box/a.txt"), ops::Conflict);
    EXPECT_THROW(ops::fs::mkdir(plain, vaultId(), "/box/plain"), ops::Conflict);
    const auto noFolders = withRules(deny({"vault.fs.directories.touch"}), "/box/a.txt");
    EXPECT_THROW(ops::fs::mkdir(noFolders, vaultId(), "/box/a.txt"), ops::Denied);
    expectTreeIntact();
}

// A copy may not make listable or readable what isn't where it is: a file that may be downloaded but not previewed
// where it is may not be copied to where the base role lets it be previewed, alone or inside a folder.
TEST_F(FsPathRulesSubtreeDbTest, ACopyMayNotOpenWhatARuleClosesWhereItIs) {
    const auto user = withRules(deny({"vault.fs.files.preview"}), "/box/a.txt");
    addRules(user, deny({"vault.fs.files.preview"}), "/box/plain/p.txt");
    addRules(user, deny({"vault.fs.files.preview"}), "/open/closed.txt");
    const auto fresh = vh::identities::manager().user(user->id);
    EXPECT_THROW(ops::fs::copy(fresh, vaultId(), "/box/a.txt", "/open/a.txt"), ops::Denied);
    EXPECT_THROW(ops::fs::copy(fresh, vaultId(), "/box/plain", "/open/plain"), ops::Denied);
    EXPECT_THROW((void)Storage::copy(payload("/box/plain", "/pub/plain"), wsAs(fresh)), ops::Denied);
    EXPECT_FALSE(exists("/open/a.txt"));
    EXPECT_FALSE(exists("/open/plain"));
    EXPECT_FALSE(exists("/pub/plain"));
    // To where it is closed too: allowed.
    ops::fs::copy(fresh, vaultId(), "/box/a.txt", "/open/closed.txt");
    EXPECT_TRUE(exists("/open/closed.txt"));
}

// An account without path rules sees no difference: every rename, move and copy it could make before, it makes now,
// and nothing is listed to decide it.
TEST_F(FsPathRulesSubtreeDbTest, WithoutPathRulesTheStricterRulesChangeNothing) {
    const auto plain = withRules({}, "/");
    const auto reader = withRules({}, "/", "reader");
    const auto before = rbac::fs::cache_tree::walksForTesting();
    ops::fs::copy(plain, vaultId(), "/box", "/open/box");
    EXPECT_TRUE(exists("/open/box/secret/deep/d.txt"));
    ops::fs::rename(plain, vaultId(), "/open/box", "/open/box2");
    ops::fs::rename(plain, vaultId(), "/open/box2/a.txt", "/open/box2/b.txt");
    ops::fs::move(plain, vaultId(), "/open/box2", "/pub/box");
    EXPECT_TRUE(exists("/pub/box/b.txt"));
    (void)Storage::copy(payload("/box/plain", "/box/plain-copy"), wsAs(plain));
    EXPECT_TRUE(exists("/box/plain-copy/p.txt"));
    EXPECT_EQ(rbac::fs::cache_tree::walksForTesting(), before) << "no path rule: nothing was listed";
    // And what it couldn't do before, it still can't, with the same refusal.
    const auto refused = answerOf([&] { ops::fs::copy(reader, vaultId(), "/box/a.txt", "/open/a.txt"); });
    EXPECT_EQ(refused.type, typeid(ops::Denied).name()) << refused;
    EXPECT_THROW(ops::fs::rename(reader, vaultId(), "/box/a.txt", "/box/b.txt"), ops::Denied);
    expectTreeIntact();
}

// ---- hidden equals missing ---------------------------------------------------------------------------------------------

TEST_F(FsPathRulesSubtreeDbTest, AHiddenEntryIsAnsweredExactlyLikeAMissingOne) {
    const auto user = secretHidden();
    const auto hidden = std::string("/box/secret/s.txt");
    const auto missing = std::string("/box/secret/none.txt");
    const auto hiddenDir = std::string("/box/secret/deep");
    const auto missingDir = std::string("/box/secret/nowhere");

    for (const auto action : {FsAction::Read, FsAction::Delete, FsAction::Rename, FsAction::Lookup}) {
        EXPECT_EQ(ops::fs::check(user, vaultId(), hidden, action), ops::fs::check(user, vaultId(), missing, action));
        EXPECT_EQ(ops::fs::check(user, vaultId(), hidden, action), ops::fs::Access::Missing) << "it may list /box";
    }

    const auto same = [&](const std::function<void(const std::string&)>& call, const std::string& a,
                          const std::string& b) {
        const auto first = answerOf([&] { call(a); });
        const auto second = answerOf([&] { call(b); });
        EXPECT_NE(first.type, "ok");
        // The texts name the path asked for; with it taken out they are the same bytes.
        auto strip = [](Answer x, const std::string& path) {
            for (auto at = x.text.find(path); at != std::string::npos; at = x.text.find(path)) x.text.erase(at, path.size());
            return x;
        };
        EXPECT_EQ(strip(first, a), strip(second, b));
    };
    for (const auto& [a, b] : {std::pair{hidden, missing}, std::pair{hiddenDir, missingDir}}) {
        SCOPED_TRACE(a);
        same([&](const std::string& p) { (void)Storage::remove(pathPayload(p), wsAs(user)); }, a, b);
        same([&](const std::string& p) { (void)Storage::rename(payload(p, p + ".x"), wsAs(user)); }, a, b);
        same([&](const std::string& p) { (void)Storage::move(payload(p, "/open/x"), wsAs(user)); }, a, b);
        same([&](const std::string& p) { (void)Storage::metadata(pathPayload(p), wsAs(user)); }, a, b);
        same([&](const std::string& p) {
            (void)protocols::http::access::resolveUserPath(user, vaultId(), p, protocols::http::access::Need::Download,
                                                           protocols::http::access::Expect::Any);
        }, a, b);
        const auto cliRm = [&](const std::string& p) {
            const auto r = cli(user, "fs rm " + std::to_string(vaultId()) + " " + p + " -r");
            return Answer{std::to_string(r.exit_code), r.stderr_text};
        };
        EXPECT_EQ(cliRm(a), cliRm(b));
    }
    expectTreeIntact();

    // By id: an entry the caller cannot see answers like an id that names nothing.
    protocols::http::access::Caller caller{.session = wsAs(user)};
    const auto hiddenId = runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(hidden))->id;
    const auto byId = [&](const uint64_t id) {
        return answerOf([&] {
            (void)protocols::http::access::resolve(
                caller, {{"vault_id", std::to_string(vaultId())}, {"entry", std::to_string(id)}},
                protocols::http::access::Need::Download, protocols::http::access::Expect::Any);
        });
    };
    EXPECT_EQ(byId(hiddenId), byId(2000000000u));
    EXPECT_EQ(byId(hiddenId), byId(4000000000u)) << "past the ids' range: the same, not a database error";

    // The visible neighbours still get their usual answers.
    EXPECT_EQ(ops::fs::check(user, vaultId(), "/box/a.txt", FsAction::Read), ops::fs::Access::Allowed);
    EXPECT_NO_THROW((void)protocols::http::access::resolveUserPath(user, vaultId(), "/box/a.txt",
                                                                   protocols::http::access::Need::Download));
}

// Where the caller may not list the nearest folder it can see (here: no role on the vault at all), what exists and
// what does not are both refused, the same way.
TEST_F(FsPathRulesSubtreeDbTest, WithoutListingTheNearestVisibleFolderBothAreRefusedAlike) {
    const auto stranger = newUser();
    for (const auto* path : {"/box/a.txt", "/box/none.txt", "/box/secret/deep", "/box/nowhere"}) {
        SCOPED_TRACE(path);
        EXPECT_EQ(ops::fs::check(stranger, vaultId(), path, FsAction::Delete), ops::fs::Access::Denied);
        const auto http = answerOf([&] {
            (void)protocols::http::access::resolveUserPath(stranger, vaultId(), path,
                                                           protocols::http::access::Need::Download,
                                                           protocols::http::access::Expect::Any);
        });
        EXPECT_EQ(http, (Answer{typeid(protocols::http::access::Forbidden).name(), "Permission denied"}));
        const auto ws = answerOf([&] { (void)Storage::remove(pathPayload(path), wsAs(stranger)); });
        EXPECT_EQ(ws.type, typeid(ops::Denied).name()) << ws;
        EXPECT_EQ(ws.text, "Permission denied: User does not have delete permission for this path in the vault");
    }
    expectTreeIntact();
}

// A folder's zip holds what its listing shows: what the caller cannot see is left out, without a refusal that would say
// it is there. What it can see but may not download still refuses the whole archive.
TEST_F(FsPathRulesSubtreeDbTest, AFolderDownloadLeavesOutWhatTheCallerCannotSee) {
    namespace access = protocols::http::access;
    const auto names = [&](const UserPtr& user) {
        const auto target = access::resolveUserPath(user, vaultId(), "/box", access::Need::Download,
                                                    access::Expect::Directory);
        std::set<std::string> out;
        for (const auto& member : protocols::http::handler::archive::plan({.session = wsAs(user)}, target))
            out.insert(member.name);
        return out;
    };
    EXPECT_EQ(names(withRules({}, "")),
              (std::set<std::string>{"a.txt", "plain/", "plain/p.txt", "secret/", "secret/deep/", "secret/deep/d.txt",
                                     "secret/s.txt"}));
    const auto hidden = names(secretHidden());
    for (const auto& name : hidden) EXPECT_FALSE(name.starts_with("secret/") && name != "secret/") << name;
    EXPECT_TRUE(hidden.contains("a.txt") && hidden.contains("plain/p.txt"));

    const auto seesButMayNotDownload = withRules(deny({"vault.fs.files.download"}), "/box/secret/**");
    EXPECT_THROW((void)names(seesButMayNotDownload), access::Forbidden);
}

}
