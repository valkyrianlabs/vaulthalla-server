// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The file tools AI apps get over MCP (vl-mcp's fs_*), executed by the daemon (protocols/mcp/FileTools) as the account,
// through ops::fs: each tool doing its job and refused where the account may not; what the account may not see
// answered byte for byte like what isn't there, in every tool, listing, search and count; a replace only of the version
// read (a stale one, or a change between the compare and the commit, writes nothing); a delete only with the human's
// confirmation, and never of a folder holding what a rule protects; a vault held here as another server's copy
// answering read-only. The local `vh mcp` path (files::callLocal) is driven here; the transports' checks without a
// database are test_mcp_file_tools.

#include "../helpers/db_suite.hpp"

#include "db/Transactions.hpp"
#include "db/query/mirror/MirrorVault.hpp"
#include "db/query/peer/Peer.hpp"
#include "device/Crypto.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "identities/Manager.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Fs.hpp"
#include "ops/Roles.hpp"
#include "ops/Users.hpp"
#include "ops/Vaults.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/mcp/FileTools.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/role/Vault.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "sync/Controller.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <atomic>
#include <chrono>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_mcp_file_tools_db {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using EnginePtr = std::shared_ptr<storage::Engine>;
namespace files = protocols::mcp::files;
namespace mq = vh::db::query::mirror;

std::string ftTag() {
    static std::atomic<unsigned> n{0};
    static const auto run = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000);
    return run + "f" + std::to_string(n.fetch_add(1));
}

// The refusal code a result carries ("" for a success).
std::string code(const json& result) {
    if (!result.contains("_meta") || !result.at("_meta").contains("vaulthalla/fs_refused")) return "";
    return result.at("_meta").at("vaulthalla/fs_refused").at("code").get<std::string>();
}

bool ok(const json& result) { return !result.at("isError").get<bool>(); }

std::set<std::string> namesIn(const json& result) {
    std::set<std::string> out;
    for (const auto& e : result.at("structuredContent").at("entries")) out.insert(e.at("name").get<std::string>());
    return out;
}

const json kConfirm{{"destructive", true}};

class McpFileToolsDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<sync::Controller> previousController;

    EnginePtr engine;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_mcp_file_tools")) return;
        previousController = runtime::Deps::get().syncController;
        runtime::Deps::setSyncController(std::make_shared<sync::Controller>());
        protocols::http::access::clearCachesForTesting();
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        for (const auto& m : mq::MirrorVaults::list()) (void)mq::MirrorVaults::remove(m.vault_id);
        vh::mirror::access::resetForTesting();
        runtime::Deps::setSyncController(previousController);
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        makeVault();
    }

    void TearDown() override { files::setBeforeWriteCommitForTesting({}); }

    //   /box/a.txt  /box/secret/s.txt  /box/secret/deep/d.txt  /box/plain/p.txt  /open/  /pub/
    void makeVault() {
        const auto vault = ops::vaults::create(superUser, {.name = "ft_" + ftTag(),
                                                           .type = vault::model::VaultType::Local});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        ASSERT_TRUE(engine);
        for (const auto* dir : {"/box", "/box/secret", "/box/secret/deep", "/box/plain", "/open", "/pub"})
            engine->mkdir(dir, superUser);
        for (const auto* f : {"/box/a.txt", "/box/secret/s.txt", "/box/secret/deep/d.txt", "/box/plain/p.txt"})
            put(f, std::string("content of ") + f + "\n");
    }

    void put(const std::string& path, const std::string& content) const {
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

    [[nodiscard]] std::string contentOf(const std::string& path) const {
        const auto file = std::dynamic_pointer_cast<fs::model::File>(
            runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(path)));
        if (!file) return "<none>";
        const auto bytes = engine->decrypt(file);
        return {bytes.begin(), bytes.end()};
    }

    void expectTreeIntact() const {
        for (const auto* path : {"/box/a.txt", "/box/secret/s.txt", "/box/secret/deep/d.txt", "/box/plain/p.txt"})
            EXPECT_TRUE(exists(path)) << path;
    }

    [[nodiscard]] json call(const UserPtr& user, const std::string& tool, json arguments) const {
        if (!arguments.contains("vault")) arguments["vault"] = vaultId();
        return files::callLocal(user, tool, arguments);
    }

    [[nodiscard]] UserPtr newUser() const {
        const auto created = ops::users::create(superUser, {.name = "ft_user_" + ftTag(), .role = "unprivileged",
                                                            .password = std::string("File-Tools-Pass-123")});
        return vh::identities::manager().user(created.user->id);
    }

    // A user holding `role` on the vault, with these rules (permission, allowed) on `pattern`.
    [[nodiscard]] UserPtr withRole(const std::string& role, const std::vector<std::pair<std::string, bool>>& rules = {},
                                   const std::string& pattern = {}) const {
        const auto user = newUser();
        const ops::roles::VaultSubject target{.vault_id = vaultId(), .subject = {.type = "user", .id = user->id}};
        (void)ops::roles::assignVaultRole(superUser, {.target = target, .role = role});
        if (!rules.empty()) {
            ops::roles::PermissionEdit edit;
            for (const auto& [permission, allowed] : rules) edit.changes.emplace_back(permission, allowed);
            (void)ops::roles::addVaultRoleOverrides(superUser, {.target = target, .permissions = edit,
                                                                .pattern = pattern});
        }
        return vh::identities::manager().user(user->id);
    }

    // May do everything, but sees nothing under /box/secret.
    [[nodiscard]] UserPtr secretHidden() const {
        return withRole("power_user", {{"vault.fs.files.preview", false}, {"vault.fs.files.download", false},
                                       {"vault.fs.directories.list", false}},
                        "/box/secret/**");
    }
};

// ---- each tool, allowed ------------------------------------------------------------------------------------------------

TEST_F(McpFileToolsDbTest, EachToolDoesItsJobAsTheAccount) {
    const auto user = withRole("power_user");

    auto r = call(user, "fs_list", {{"path", "/"}});
    ASSERT_TRUE(ok(r)) << r.dump();
    EXPECT_EQ(namesIn(r), (std::set<std::string>{"box", "open", "pub"}));
    EXPECT_FALSE(r.at("structuredContent").at("more").get<bool>());

    r = call(user, "fs_read", {{"path", "/box/a.txt"}});
    ASSERT_TRUE(ok(r)) << r.dump();
    EXPECT_EQ(r.at("structuredContent").at("text"), "content of /box/a.txt\n") << r.dump();
    const auto version = r.at("structuredContent").at("version").get<std::string>();
    EXPECT_FALSE(version.empty());
    EXPECT_EQ(version.find('"'), std::string::npos) << "the etag without its quotes";

    r = call(user, "fs_write", {{"path", "/box/new.txt"}, {"data", "fresh"}});
    ASSERT_TRUE(ok(r)) << r.dump();
    EXPECT_EQ(contentOf("/box/new.txt"), "fresh");

    r = call(user, "fs_write", {{"path", "/box/a.txt"}, {"data", "replaced"}, {"replace_version", version}});
    ASSERT_TRUE(ok(r)) << r.dump();
    EXPECT_EQ(contentOf("/box/a.txt"), "replaced");
    const auto written = r.at("structuredContent").at("entry").at("version").get<std::string>();
    EXPECT_NE(written, version);
    // The version a write returns replaces again without a read.
    r = call(user, "fs_write", {{"path", "/box/a.txt"}, {"data", "again"}, {"replace_version", written}});
    ASSERT_TRUE(ok(r)) << r.dump();
    EXPECT_EQ(contentOf("/box/a.txt"), "again");

    ASSERT_TRUE(ok(r = call(user, "fs_mkdir", {{"path", "/box/made"}}))) << r.dump();
    EXPECT_TRUE(exists("/box/made"));
    ASSERT_TRUE(ok(r = call(user, "fs_copy", {{"path", "/box/plain"}, {"to", "/open/plain"}}))) << r.dump();
    EXPECT_TRUE(exists("/open/plain/p.txt"));
    ASSERT_TRUE(ok(r = call(user, "fs_rename", {{"path", "/box/new.txt"}, {"to", "/box/renamed.txt"}}))) << r.dump();
    EXPECT_TRUE(exists("/box/renamed.txt"));
    ASSERT_TRUE(ok(r = call(user, "fs_rename", {{"path", "/box/renamed.txt"}, {"to", "/pub/moved.txt"}}))) << r.dump();
    EXPECT_TRUE(exists("/pub/moved.txt"));
    EXPECT_FALSE(exists("/box/renamed.txt"));

    ASSERT_TRUE(ok(r = call(user, "fs_delete", {{"path", "/pub/moved.txt"}, {"confirm", kConfirm}}))) << r.dump();
    EXPECT_FALSE(exists("/pub/moved.txt"));
    EXPECT_TRUE(r.at("structuredContent").at("trashed").get<bool>());
    r = call(user, "fs_delete", {{"path", "/open/plain"}, {"confirm", kConfirm}});
    EXPECT_EQ(code(r), "not_empty") << r.dump();
    EXPECT_TRUE(exists("/open/plain/p.txt"));
    ASSERT_TRUE(ok(r = call(user, "fs_delete", {{"path", "/open/plain"}, {"recursive", true}, {"confirm", kConfirm}})))
        << r.dump();
    EXPECT_FALSE(exists("/open/plain"));

    // The vault by name too, regardless of ASCII case.
    auto upper = engine->vault->name;
    for (auto& c : upper) c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
    r = call(user, "fs_list", {{"vault", upper}, {"path", "/box"}});
    EXPECT_TRUE(ok(r)) << r.dump();
}

TEST_F(McpFileToolsDbTest, ListingPagesByKeysetAndSearchFindsBelow) {
    for (int i = 0; i < 5; ++i) put("/pub/f" + std::to_string(i) + ".txt", "x");
    engine->mkdir("/pub/zdir", superUser);
    put("/pub/zdir/f9.txt", "y");
    const auto user = withRole("power_user");

    std::vector<std::string> seen;
    std::string cursor;
    for (int pages = 0; pages < 10; ++pages) {
        json args{{"path", "/pub"}, {"limit", 2}};
        if (!cursor.empty()) args["cursor"] = cursor;
        const auto r = call(user, "fs_list", args);
        ASSERT_TRUE(ok(r)) << r.dump();
        for (const auto& e : r.at("structuredContent").at("entries")) seen.push_back(e.at("name").get<std::string>());
        if (!r.at("structuredContent").at("more").get<bool>()) break;
        cursor = r.at("structuredContent").at("next_cursor").get<std::string>();
        // A file created before the cursor meanwhile shifts nothing: the next page starts after the last one shown.
        if (pages == 0) put("/pub/a-before.txt", "z");
    }
    EXPECT_EQ(seen, (std::vector<std::string>{"zdir", "f0.txt", "f1.txt", "f2.txt", "f3.txt", "f4.txt"}))
        << "folders first, then by name; nothing repeated, nothing skipped";

    auto r = call(user, "fs_list", {{"path", "/pub"}, {"cursor", "nonsense"}});
    EXPECT_EQ(code(r), "bad_cursor") << r.dump();
    r = call(user, "fs_list", {{"path", "/pub"}, {"search", "f"}, {"cursor", "n1" + std::string("6631")}});
    EXPECT_EQ(code(r), "bad_cursor") << "a listing's cursor is not a search's";

    std::vector<std::string> found;
    cursor.clear();
    for (int pages = 0; pages < 10; ++pages) {
        json args{{"path", "/"}, {"search", "F9"}, {"limit", 1}};
        if (!cursor.empty()) args["cursor"] = cursor;
        r = call(user, "fs_list", args);
        ASSERT_TRUE(ok(r)) << r.dump();
        for (const auto& e : r.at("structuredContent").at("entries")) found.push_back(e.at("path").get<std::string>());
        if (!r.at("structuredContent").at("more").get<bool>()) break;
        cursor = r.at("structuredContent").at("next_cursor").get<std::string>();
    }
    EXPECT_EQ(found, std::vector<std::string>{"/pub/zdir/f9.txt"}) << "ASCII letters in either case, below the path";
}

// ---- each tool, refused --------------------------------------------------------------------------------------------------

TEST_F(McpFileToolsDbTest, EachToolIsRefusedWhereTheAccountMayNot) {
    const auto reader = withRole("reader");
    auto r = call(reader, "fs_read", {{"path", "/box/a.txt"}});
    ASSERT_TRUE(ok(r)) << "a reader reads: " << r.dump();
    const auto version = r.at("structuredContent").at("version").get<std::string>();

    EXPECT_EQ(code(call(reader, "fs_write", {{"path", "/box/n.txt"}, {"data", "x"}})), "denied");
    EXPECT_EQ(code(call(reader, "fs_write", {{"path", "/box/a.txt"}, {"data", "x"}, {"replace_version", version}})),
              "denied");
    EXPECT_EQ(code(call(reader, "fs_mkdir", {{"path", "/box/m"}})), "denied");
    EXPECT_EQ(code(call(reader, "fs_copy", {{"path", "/box/a.txt"}, {"to", "/pub/a.txt"}})), "denied");
    EXPECT_EQ(code(call(reader, "fs_rename", {{"path", "/box/a.txt"}, {"to", "/box/b.txt"}})), "denied");
    EXPECT_EQ(code(call(reader, "fs_delete", {{"path", "/box/a.txt"}, {"confirm", kConfirm}})), "denied");
    EXPECT_EQ(contentOf("/box/a.txt"), "content of /box/a.txt\n");
    expectTreeIntact();
    EXPECT_FALSE(exists("/box/n.txt"));
    EXPECT_FALSE(exists("/box/m"));
    EXPECT_FALSE(exists("/pub/a.txt"));

    // A vault the account doesn't reach answers exactly as one that doesn't exist.
    const auto stranger = newUser();
    const auto unreachable = call(stranger, "fs_list", {{"path", "/"}}).dump();
    auto unknown = call(stranger, "fs_list", {{"vault", 4000000000u}, {"path", "/"}}).dump();
    EXPECT_EQ(code(json::parse(unreachable)), "vault_not_found");
    for (auto at = unknown.find("4000000000"); at != std::string::npos; at = unknown.find("4000000000"))
        unknown.replace(at, 10, std::to_string(vaultId()));
    EXPECT_EQ(unreachable, unknown);

    // Taken names and kinds.
    const auto power = withRole("power_user");
    EXPECT_EQ(code(call(power, "fs_write", {{"path", "/box/a.txt"}, {"data", "x"}})), "exists");
    EXPECT_EQ(code(call(power, "fs_write", {{"path", "/box/plain"}, {"data", "x"}})), "is_folder");
    EXPECT_EQ(code(call(power, "fs_mkdir", {{"path", "/box/plain"}})), "exists");
    EXPECT_EQ(code(call(power, "fs_mkdir", {{"path", "/box/no/such"}})), "not_found");
    EXPECT_EQ(code(call(power, "fs_mkdir", {{"path", "/box/a.txt/x"}})), "not_folder");
    EXPECT_EQ(code(call(power, "fs_write", {{"path", "/box/a.txt/x"}, {"data", "x"}})), "not_folder");
    EXPECT_EQ(code(call(power, "fs_write", {{"path", "/nowhere/x"}, {"data", "x"}})), "not_found")
        << "never a missing folder made on the way";
    EXPECT_FALSE(exists("/nowhere"));
    EXPECT_EQ(code(call(power, "fs_read", {{"path", "/box"}})), "is_folder");
    EXPECT_EQ(code(call(power, "fs_copy", {{"path", "/box/a.txt"}, {"to", "/box/plain/p.txt"}})), "exists");
    EXPECT_EQ(code(call(power, "fs_rename", {{"path", "/box/a.txt"}, {"to", "/box/plain/p.txt"}})), "exists");
    EXPECT_EQ(code(call(power, "fs_rename", {{"path", "/box/a.txt"}, {"to", "/none/a.txt"}})), "not_found");
    expectTreeIntact();
}

// ---- hidden is missing ---------------------------------------------------------------------------------------------------

// Each tool on an entry the account may not see, then on the same path once nothing is there: the same bytes.
TEST_F(McpFileToolsDbTest, HiddenAndMissingAnswerTheSameBytesInEveryTool) {
    const auto user = secretHidden();
    const std::vector<std::pair<std::string, json>> calls{
        {"fs_list", {{"path", "/box/secret/s.txt"}}},
        {"fs_read", {{"path", "/box/secret/s.txt"}}},
        {"fs_write", {{"path", "/box/secret/s.txt"}, {"data", "x"}, {"replace_version", "v"}}},
        {"fs_copy", {{"path", "/box/secret/s.txt"}, {"to", "/pub/s.txt"}}},
        {"fs_rename", {{"path", "/box/secret/s.txt"}, {"to", "/pub/s.txt"}}},
        {"fs_delete", {{"path", "/box/secret/s.txt"}, {"confirm", kConfirm}}},
        {"fs_list", {{"path", "/box/secret"}}},
        {"fs_delete", {{"path", "/box/secret"}, {"recursive", true}, {"confirm", kConfirm}}},
    };
    std::vector<std::string> hidden;
    for (const auto& [tool, args] : calls) hidden.push_back(call(user, tool, args).dump());
    expectTreeIntact();

    ops::fs::remove(superUser, vaultId(), "/box/secret");
    ASSERT_FALSE(exists("/box/secret"));
    for (std::size_t i = 0; i < calls.size(); ++i) {
        const auto missing = call(user, calls[i].first, calls[i].second).dump();
        EXPECT_EQ(hidden[i], missing) << calls[i].first << " " << calls[i].second.dump();
        EXPECT_FALSE(ok(json::parse(missing)));
    }
}

TEST_F(McpFileToolsDbTest, ListingsSearchesAndCountsLeaveOutWhatTheAccountMayNotSee) {
    const auto user = secretHidden();
    auto r = call(user, "fs_list", {{"path", "/box"}});
    ASSERT_TRUE(ok(r)) << r.dump();
    EXPECT_EQ(namesIn(r), (std::set<std::string>{"a.txt", "plain"}));
    for (const auto& e : r.at("structuredContent").at("entries"))
        EXPECT_FALSE(e.at("kind") == "folder" && e.contains("size")) << "a folder's stored size counts hidden entries";

    r = call(user, "fs_list", {{"path", "/"}, {"search", "s"}});
    ASSERT_TRUE(ok(r)) << r.dump();
    for (const auto& e : r.at("structuredContent").at("entries"))
        EXPECT_EQ(e.at("path").get<std::string>().find("/box/secret"), std::string::npos) << e.dump();
    EXPECT_EQ(code(call(user, "fs_list", {{"path", "/"}, {"search", "d.txt"}})), "");
    EXPECT_TRUE(call(user, "fs_list", {{"path", "/"}, {"search", "d.txt"}}).at("structuredContent").at("entries").empty());

    // A folder holding only what the account can't see is not "not empty": refused as any refusal.
    engine->mkdir("/pub/only", superUser);
    engine->mkdir("/pub/only/secret", superUser);
    const auto onlyHidden = withRole("power_user", {{"vault.fs.files.preview", false},
                                                    {"vault.fs.files.download", false},
                                                    {"vault.fs.directories.list", false}},
                                     "/pub/only/secret/**");
    EXPECT_TRUE(call(onlyHidden, "fs_list", {{"path", "/pub/only"}}).at("structuredContent").at("entries").empty());
    r = call(onlyHidden, "fs_delete", {{"path", "/pub/only"}, {"confirm", kConfirm}});
    EXPECT_EQ(code(r), "denied") << r.dump();
    r = call(onlyHidden, "fs_delete", {{"path", "/pub/only"}, {"recursive", true}, {"confirm", kConfirm}});
    EXPECT_EQ(code(r), "denied") << r.dump();
    EXPECT_TRUE(exists("/pub/only/secret"));

    // The accepted exception: creating onto a hidden name fails, as denied (never "exists").
    EXPECT_EQ(code(call(user, "fs_mkdir", {{"path", "/box/secret"}})), "denied");
    EXPECT_EQ(code(call(user, "fs_write", {{"path", "/box/secret"}, {"data", "x"}})), "denied");
    EXPECT_EQ(code(call(user, "fs_copy", {{"path", "/box/a.txt"}, {"to", "/box/secret"}})), "denied");
    // A folder copy holding what the account can't see: denied, never "not found".
    EXPECT_EQ(code(call(user, "fs_copy", {{"path", "/box"}, {"to", "/pub/box"}})), "denied");
    EXPECT_FALSE(exists("/pub/box"));
    expectTreeIntact();
}

// ---- replace only what was read ------------------------------------------------------------------------------------------

TEST_F(McpFileToolsDbTest, AStaleVersionOrAChangeBeforeTheCommitWritesNothing) {
    const auto user = withRole("power_user");
    const auto read = call(user, "fs_read", {{"path", "/box/a.txt"}});
    const auto version = read.at("structuredContent").at("version").get<std::string>();

    put("/box/a.txt", "someone else");
    auto r = call(user, "fs_write", {{"path", "/box/a.txt"}, {"data", "mine"}, {"replace_version", version}});
    EXPECT_EQ(code(r), "changed") << r.dump();
    EXPECT_EQ(contentOf("/box/a.txt"), "someone else");

    // The version matches at the compare; another write lands before the commit: the compare-and-swap refuses.
    const auto current = call(user, "fs_read", {{"path", "/box/a.txt"}}).at("structuredContent").at("version");
    files::setBeforeWriteCommitForTesting([&] { put("/box/a.txt", "raced"); });
    r = call(user, "fs_write", {{"path", "/box/a.txt"}, {"data", "mine"}, {"replace_version", current}});
    files::setBeforeWriteCommitForTesting({});
    EXPECT_EQ(code(r), "changed") << r.dump();
    EXPECT_EQ(contentOf("/box/a.txt"), "raced");

    // A create that someone else's create beats: exists, theirs kept.
    files::setBeforeWriteCommitForTesting([&] { put("/box/c.txt", "first"); });
    r = call(user, "fs_write", {{"path", "/box/c.txt"}, {"data", "second"}});
    files::setBeforeWriteCommitForTesting({});
    EXPECT_EQ(code(r), "exists") << r.dump();
    EXPECT_EQ(contentOf("/box/c.txt"), "first");
}

// ---- delete -------------------------------------------------------------------------------------------------------------

TEST_F(McpFileToolsDbTest, DeleteRunsNothingWithoutConfirmationAndNeverAboveAProtectedEntry) {
    const auto power = withRole("power_user");
    auto r = call(power, "fs_delete", {{"path", "/box"}, {"recursive", true}});
    EXPECT_EQ(r.at("structuredContent").at("needs_confirmation"), "destructive") << r.dump();
    expectTreeIntact();

    const auto keeper = withRole("power_user", {{"vault.fs.files.delete", false}, {"vault.fs.directories.delete", false}},
                                 "/box/secret/**");
    r = call(keeper, "fs_delete", {{"path", "/box"}, {"recursive", true}, {"confirm", kConfirm}});
    EXPECT_EQ(code(r), "denied") << r.dump();
    EXPECT_EQ(r.dump().find("secret"), std::string::npos) << "never names the entry below";
    expectTreeIntact();
    EXPECT_TRUE(exists("/box"));
}

// ---- a vault held here as another server's copy ------------------------------------------------------------------------

TEST_F(McpFileToolsDbTest, AReadOnlyCopyAnswersReadOnlyAndStillReads) {
    const auto t = ftTag();
    const auto spki = device::crypto::sha256(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(t.data()),
                                                                       t.size()));
    const auto peer = db::query::peer::Peers::insert(
                          {.node_id = "node-core-" + t, .name = "core-" + t, .spki_sha256 = device::crypto::toHex(spki)})
                          .id;
    const auto role = rbac::role::Vault::Full();
    (void)mq::MirrorVaults::startMirror(vaultId(), peer);
    ASSERT_TRUE(mq::MirrorVaults::recordGrant(
        vaultId(), {.role_name = role.name, .files = role.fs.files.toMask(), .directories = role.fs.directories.toMask(),
                    .sync = role.sync.toMask(), .roles = role.roles.toMask(), .granted_by_node = "node-core",
                    .granted_at = 0}));
    vh::mirror::access::linkChanged(peer, true);  // the first copy isn't finished: read-only

    EXPECT_TRUE(ok(call(superUser, "fs_list", {{"path", "/box"}})));
    const auto read = call(superUser, "fs_read", {{"path", "/box/a.txt"}});
    ASSERT_TRUE(ok(read)) << read.dump();
    const auto version = read.at("structuredContent").at("version");
    EXPECT_EQ(code(call(superUser, "fs_write", {{"path", "/box/n.txt"}, {"data", "x"}})), "read_only");
    EXPECT_EQ(code(call(superUser, "fs_write", {{"path", "/box/a.txt"}, {"data", "x"}, {"replace_version", version}})),
              "read_only");
    EXPECT_EQ(code(call(superUser, "fs_mkdir", {{"path", "/box/m"}})), "read_only");
    EXPECT_EQ(code(call(superUser, "fs_copy", {{"path", "/box/a.txt"}, {"to", "/pub/a.txt"}})), "read_only");
    EXPECT_EQ(code(call(superUser, "fs_rename", {{"path", "/box/a.txt"}, {"to", "/box/b.txt"}})), "read_only");
    EXPECT_EQ(code(call(superUser, "fs_delete", {{"path", "/box/a.txt"}, {"confirm", kConfirm}})), "read_only");
    expectTreeIntact();
    EXPECT_EQ(contentOf("/box/a.txt"), "content of /box/a.txt\n");
    (void)mq::MirrorVaults::remove(vaultId());
    vh::mirror::access::reload();
}

}
