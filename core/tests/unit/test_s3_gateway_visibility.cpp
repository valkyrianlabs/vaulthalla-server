// vh-test-tier: db-only
//
// A bucket lists what the request may see and nothing else: over the router, with real vaults, accounts and gateway
// keys. LIST used to check the bucket's root once and then answer with every key of the vault, so names, sizes and
// times of files a path rule hides everywhere else (docs/admin/users-groups-roles.md, "Hidden means not there")
// reached any key that could list the bucket at all. An allow rule for one folder is enough for that: it opens List on
// the folders above it, up to the root.
//
// The rule and the paging without a database: test_s3_key_view.cpp.

#include "../helpers/db_suite.hpp"
#include "../helpers/remote_of.hpp"
#include "../helpers/s3_gateway.hpp"
#include "../helpers/s3_listing.hpp"

#include "config/Registry.hpp"
#include "db/Transactions.hpp"
#include "db/query/rbac/role/Vault.hpp"
#include "db/query/s3/Gateway.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "identities/Manager.hpp"
#include "ops/Roles.hpp"
#include "ops/Users.hpp"
#include "ops/Vaults.hpp"
#include "protocols/s3/CredentialManager.hpp"
#include "protocols/s3/Listing.hpp"
#include "protocols/s3/ObjectStore.hpp"
#include "protocols/s3/Router.hpp"
#include "rbac/fs/CacheTree.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/fs/glob/model/Pattern.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/Override.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/role/Vault.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <pqxx/pqxx>
#include <pugixml.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_s3_visibility {

namespace s3l = test::s3listing;
namespace bhttp = boost::beast::http;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using Keys = std::vector<std::string>;
using FsAction = rbac::permission::vault::FilesystemAction;

const std::vector<std::string> kSeeing{"vault.fs.files.preview", "vault.fs.files.download", "vault.fs.directories.list"};

std::string tag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(n.fetch_add(1));
}

// '-' and '.' sort just before '/', '0' just after it: the neighbours of a folder that is stepped over.
const Keys kFiles{"Open/a.txt", "Open/deep/b.txt", "Open/deep/c.txt", "Secret-notes.txt", "Secret/deep/x.txt",
                  "Secret/plan.txt", "Secret0.txt", "top.txt"};
const Keys kOpen{"Open/a.txt", "Open/deep/b.txt", "Open/deep/c.txt"};
const Keys kAllButSecret{"Open/a.txt", "Open/deep/b.txt", "Open/deep/c.txt", "Secret-notes.txt", "Secret0.txt", "top.txt"};

struct Key {
    std::string access, secret;
};

struct Paged {
    Keys items;
    std::size_t pages{};
    std::string bodies;   // every answer, with the text of its continuation tokens appended
};

class S3GatewayVisibilityDbTest : public vh::test::db::Suite {
protected:
    std::optional<test::s3gw::ConfigRestore> restoreConfig;
    std::shared_ptr<storage::Engine> engine;
    std::string bucket;

    static void SetUpTestSuite() { (void)setUpDbSuite("test_s3_gateway_visibility"); }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        restoreConfig.emplace(config::Registry::get());
        auto cfg = config::Registry::get();
        cfg.s3_gateway.require_sigv4 = true;
        cfg.s3_gateway.allow_path_style = true;
        config::Registry::set(cfg);

        const auto vault = ops::vaults::create(superUser, {.name = "vis_" + vh::test::uniqueTag('v')});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        ASSERT_TRUE(engine);
        for (const auto* folder : {"/Open", "/Open/deep", "/Secret", "/Secret/deep"}) engine->mkdir(folder, superUser);
        for (const auto& key : kFiles) write("/" + key);
        bindAs("local");
    }

    void TearDown() override {
        restoreConfig.reset();
        Suite::TearDown();
    }

    [[nodiscard]] uint32_t vaultId() const { return engine->vault->id; }

    void bindAs(const std::string& mode) {
        if (!bucket.empty()) db::query::s3::Gateway::unbindBucket(bucket);
        bucket = "vis-" + std::to_string(vaultId()) + "-" + tag();
        db::query::s3::Gateway::bindBucket({.vault_id = vaultId(), .bucket_name = bucket, .api_exclusive = false,
                                            .mode = mode, .created_by = superUser->id});
    }

    void write(const std::string& path) const {
        ASSERT_TRUE(fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                                .buffer = std::vector<uint8_t>{'x', 'y'}, .engine = engine,
                                                .user = superUser, .overwrite = true}));
    }

    // ── accounts and keys ─────────────────────────────────────────────────────────────────────────────────────

    [[nodiscard]] UserPtr account(const std::string& vaultRole) const {
        const auto created = ops::users::create(superUser, {.name = "vis_" + vh::test::uniqueTag('u'), .role = "unprivileged",
                                                            .password = std::string("S3-Visibility-Pass-123")});
        (void)ops::roles::assignVaultRole(superUser, {.target = target(created.user->id), .role = vaultRole});
        return identities::manager().user(created.user->id);
    }

    [[nodiscard]] ops::roles::VaultSubject target(const uint32_t userId) const {
        return {.vault_id = vaultId(), .subject = {.type = "user", .id = userId}};
    }

    void rule(const UserPtr& user, const bool allow, const std::vector<std::string>& permissions, const Keys& patterns) const {
        for (const auto& pattern : patterns) {
            ops::roles::PermissionEdit edit;
            for (const auto& permission : permissions) edit.changes.emplace_back(permission, allow);
            (void)ops::roles::addVaultRoleOverrides(superUser, {.target = target(user->id), .permissions = edit,
                                                                .pattern = pattern});
        }
    }

    // Sees /Open and nothing else; sees everything but /Secret.
    [[nodiscard]] UserPtr allowListed() const {
        auto user = account("implicit_deny");
        rule(user, true, kSeeing, {"/Open", "/Open/**"});
        return user;
    }
    [[nodiscard]] UserPtr denyListed() const {
        auto user = account("reader");
        rule(user, false, kSeeing, {"/Secret", "/Secret/**"});
        return user;
    }

    static uint32_t roleId(const std::string& name) { return db::query::rbac::role::Vault::get(name)->id; }

    static rbac::permission::Override override_(const std::string& permission, const std::string& pattern, const bool allow) {
        rbac::permission::Override out;
        out.permission.qualified_name = permission;
        out.effect = allow ? rbac::permission::OverrideOpt::ALLOW : rbac::permission::OverrideOpt::DENY;
        out.pattern = rbac::fs::glob::model::Pattern::make(pattern);
        return out;
    }

    static Key keyFor(const UserPtr& principal, protocols::s3::CredentialCreateOptions options = {}) {
        options.created_by = superUser->id;
        options.principal_user_id = principal->id;
        options.name = "vis-" + vh::test::uniqueTag('k');
        const auto made = protocols::s3::CredentialManager{}.createCredential(options);
        return {.access = made.credential.access_key, .secret = made.secret_access_key};
    }

    // A key with a role of its own on this vault.
    [[nodiscard]] Key roleKey(const UserPtr& principal, const std::string& role, const Keys& patterns, const bool allow,
                              const std::string& scope = "vault_allowlist") const {
        protocols::s3::CredentialCreateOptions options;
        options.scope_mode = scope;
        options.default_vault_role_id = roleId(role);
        if (scope == "vault_allowlist") options.selected_vault_ids = {vaultId()};
        for (const auto& pattern : patterns)
            for (const auto& permission : kSeeing) options.default_role_overrides.push_back(override_(permission, pattern, allow));
        return keyFor(principal, options);
    }

    // ── the client ────────────────────────────────────────────────────────────────────────────────────────────

    [[nodiscard]] protocols::s3::Router::Response send(const Key& key, const bhttp::verb verb, const std::string& path,
                                                       const s3l::Query& query = {}) const {
        std::string url = "/" + bucket + path;
        char separator = '?';
        for (const auto& [name, value] : query) {
            url += separator + s3l::pctEncode(name) + (value.empty() ? "" : "=" + s3l::pctEncode(value));
            separator = '&';
        }
        protocols::s3::Router::Request request{verb, url, 11};
        request.set(bhttp::field::host, "127.0.0.1:39000");
        test::s3gw::signRequest(request, key.access, key.secret);
        return protocols::s3::Router{}.route(std::move(request));
    }

    [[nodiscard]] Paged list(const Key& key, const bool v2, const std::string& prefix = {},
                             const std::string& delimiter = {}, const std::size_t maxKeys = 1000) const {
        s3l::Query query{{"max-keys", std::to_string(maxKeys)}};
        if (v2) query.emplace_back("list-type", "2");
        if (!prefix.empty()) query.emplace_back("prefix", prefix);
        if (!delimiter.empty()) query.emplace_back("delimiter", delimiter);
        Paged out;
        std::optional<std::string> position;
        for (;;) {
            auto pageQuery = query;
            if (position) pageQuery.emplace_back(v2 ? "continuation-token" : "marker", *position);
            const auto response = send(key, bhttp::verb::get, "", pageQuery);
            const auto page = s3l::parsePage(response.result(), response.body());
            ++out.pages;
            out.bodies += response.body();
            EXPECT_EQ(page.status, bhttp::status::ok) << response.body();
            const auto items = page.items();
            out.items.insert(out.items.end(), items.begin(), items.end());
            if (v2) {
                EXPECT_EQ(page.key_count, std::optional<uint64_t>{items.size()});
            }
            const auto next = v2 ? page.next_token : page.next_marker;
            EXPECT_EQ(page.truncated, next.has_value());
            if (next && v2) out.bodies += "\n" + protocols::s3::listing::decodeContinuationToken(*next).value_or("?") + "\n";
            if (!page.truncated || !next || out.pages > 100) return out;
            position = next;
        }
    }

    // Both listing calls, with and without a delimiter, whole and in small pages, answer as a bucket would that holds
    // `seen` alone, and nothing in any answer names the hidden folder's files.
    void expectListed(const Key& key, const Keys& seen, const bool secretHidden = true) const {
        for (const bool v2 : {true, false})
            for (const std::string delimiter : {"", "/"})
                for (const std::string prefix : {"", "Open/", "Secret/", "Sec", "Open/deep/"})
                    for (const std::size_t maxKeys : {std::size_t{1}, std::size_t{2}, std::size_t{1000}}) {
                        SCOPED_TRACE(std::string(v2 ? "v2" : "v1") + " delimiter '" + delimiter + "' prefix '" + prefix +
                                     "' max-keys " + std::to_string(maxKeys));
                        const auto got = list(key, v2, prefix, delimiter, maxKeys);
                        const auto expected = s3l::expectedItems(seen, prefix, delimiter);
                        EXPECT_EQ(got.items, expected);
                        EXPECT_EQ(got.pages, std::max<std::size_t>(1, (expected.size() + maxKeys - 1) / maxKeys));
                        if (!secretHidden) continue;
                        for (const auto* name : {"plan.txt", "x.txt", "Secret/deep"})
                            EXPECT_EQ(got.bodies.find(name), std::string::npos) << got.bodies;
                    }
    }

    // ── the mount ─────────────────────────────────────────────────────────────────────────────────────────────

    // Every file `find` gives `user` in the vault as mounted: readdir needs List on the folder and answers with
    // visibility::visibleChildren (fuse::Resolver::resolveList).
    [[nodiscard]] Keys mounted(const UserPtr& user) const {
        const auto& cache = runtime::Deps::get().fsCache;
        const auto judge = rbac::fs::cache_tree::forAccount(user, vaultId());
        Keys out;
        std::vector<std::shared_ptr<fs::model::Entry>> pending{cache->getEntry(engine->vaultPathToFusePath("/"))};
        while (!pending.empty()) {
            const auto folder = pending.back();
            pending.pop_back();
            if (!judge.allows(FsAction::List, folder->path.string(), true, true)) continue;
            for (const auto& child : rbac::fs::visibility::visibleChildren(user, folder, cache->listDir(folder->id))) {
                if (child->isDirectory()) pending.push_back(child);
                else out.push_back(child->path.string().substr(1));
            }
        }
        std::ranges::sort(out);
        return out;
    }

    // LIST answers what the mount does, and an object that is not listed is not answered to HEAD either.
    void expectAsMounted(const UserPtr& user) const {
        const auto key = keyFor(user);
        const auto seen = mounted(user);
        const auto listed = list(key, true).items;
        EXPECT_EQ(listed, seen);
        for (const auto& name : kFiles) {
            const auto head = send(key, bhttp::verb::head, "/" + name).result();
            if (head == bhttp::status::ok) continue;
            EXPECT_EQ(head, bhttp::status::forbidden) << name;
        }
    }
};

TEST_F(S3GatewayVisibilityDbTest, AnAccountAllowedOneFolderListsThatFolder) {
    const auto user = allowListed();
    EXPECT_EQ(mounted(user), kOpen);
    const auto key = keyFor(user);
    expectListed(key, kOpen);
    // The bucket is there for it, and what it can't list it can't read, as before.
    EXPECT_EQ(send(key, bhttp::verb::head, "").result(), bhttp::status::ok);
    EXPECT_EQ(send(key, bhttp::verb::head, "/Open/a.txt").result(), bhttp::status::ok);
    EXPECT_EQ(send(key, bhttp::verb::head, "/Secret/plan.txt").result(), bhttp::status::forbidden);
}

TEST_F(S3GatewayVisibilityDbTest, AnAccountDeniedOneFolderListsTheRest) {
    const auto user = denyListed();
    EXPECT_EQ(mounted(user), kAllButSecret);
    expectListed(keyFor(user), kAllButSecret);
}

TEST_F(S3GatewayVisibilityDbTest, AnAccountWithoutRulesListsEverything) {
    expectListed(keyFor(account("reader")), kFiles, false);
    expectListed(keyFor(superUser), kFiles, false);
    // Nothing is looked at one by one for them.
    const auto view = [&](const UserPtr& user) {
        return protocols::s3::ObjectStore::viewOf(protocols::s3::ObjectStore{}.resolveBucket(bucket, user)).under("");
    };
    using Under = protocols::s3::KeyView::Under;
    EXPECT_EQ(view(superUser), Under::Everything);
    EXPECT_EQ(view(account("reader")), Under::Everything);
    EXPECT_EQ(view(denyListed()), Under::Some);
}

TEST_F(S3GatewayVisibilityDbTest, AnAccountThatMayNotListTheVaultIsRefused) {
    const auto key = keyFor(account("implicit_deny"));
    for (const s3l::Query& query : {s3l::Query{{"list-type", "2"}}, s3l::Query{}, s3l::Query{{"prefix", "Open/"}},
                                    s3l::Query{{"uploads", ""}}}) {
        const auto response = send(key, bhttp::verb::get, "", query);
        EXPECT_EQ(response.result(), bhttp::status::forbidden) << response.body();
        EXPECT_NE(response.body().find("AccessDenied"), std::string::npos) << response.body();
    }
}

// A key's own role bounds what the key lists, whoever its principal is.
TEST_F(S3GatewayVisibilityDbTest, AKeysOwnRulesHideToo) {
    {
        SCOPED_TRACE("default role with a deny rule");
        expectListed(roleKey(superUser, "reader", {"/Secret", "/Secret/**"}, false), kAllButSecret);
    }
    {
        SCOPED_TRACE("default role that allows one folder");
        expectListed(roleKey(superUser, "implicit_deny", {"/Open", "/Open/**"}, true), kOpen);
    }
    {
        SCOPED_TRACE("global scope");
        expectListed(roleKey(superUser, "reader", {"/Secret", "/Secret/**"}, false, "global"), kAllButSecret);
    }
    {
        SCOPED_TRACE("no rules of its own under a principal that has some");
        expectListed(roleKey(denyListed(), "reader", {}, false), kAllButSecret);
    }
    {
        SCOPED_TRACE("allowed what its principal is denied");
        expectListed(roleKey(denyListed(), "implicit_deny", {"/Open", "/Open/**", "/Secret", "/Secret/**"}, true), kOpen);
    }
    {
        SCOPED_TRACE("no rules anywhere");
        expectListed(roleKey(superUser, "reader", {}, false), kFiles, false);
    }
}

// A per-vault role replaces the default role on its vault; its rules are added to the key's own.
TEST_F(S3GatewayVisibilityDbTest, APerVaultRuleOfTheKeyHides) {
    protocols::s3::CredentialCreateOptions options;
    options.created_by = options.principal_user_id = superUser->id;
    options.name = "vis-" + vh::test::uniqueTag('k');
    options.scope_mode = "vault_allowlist";
    options.default_vault_role_id = roleId("reader");
    options.selected_vault_ids = {vaultId()};
    const auto made = protocols::s3::CredentialManager{}.createCredential(options);
    const Key key{.access = made.credential.access_key, .secret = made.secret_access_key};
    expectListed(key, kFiles, false);

    using db::query::s3::Gateway;
    (void)Gateway::upsertCredentialVaultRoleAssignment({.credential_id = made.credential.id, .vault_id = vaultId(),
                                                        .vault_role_id = roleId("implicit_deny"), .enabled = true,
                                                        .created_by = superUser->id});
    for (const std::string pattern : {"/Open", "/Open/**"})
        for (const auto& permission : kSeeing)
            (void)Gateway::upsertCredentialVaultRoleOverride(made.credential.id, vaultId(), override_(permission, pattern, true));
    expectListed(key, kOpen);
}

TEST_F(S3GatewayVisibilityDbTest, EveryRuleListsWhatTheMountShows) {
    {
        SCOPED_TRACE("allow one folder");
        expectAsMounted(allowListed());
    }
    {
        SCOPED_TRACE("allow what is in one folder: the way to it is open");
        const auto user = account("implicit_deny");
        rule(user, true, kSeeing, {"/Open/**"});
        EXPECT_EQ(mounted(user), kOpen);
        expectAsMounted(user);
    }
    {
        SCOPED_TRACE("deny one folder");
        expectAsMounted(denyListed());
    }
    {
        SCOPED_TRACE("only the folder itself is denied, not what is in it");
        const auto user = account("reader");
        rule(user, false, {"vault.fs.directories.list"}, {"/Secret"});
        EXPECT_EQ(mounted(user), kAllButSecret);
        expectAsMounted(user);
    }
    {
        SCOPED_TRACE("single files, one by a wildcard");
        const auto user = account("power_user");
        rule(user, false, {"vault.fs.files.preview", "vault.fs.files.download"}, {"/Open/a.txt", "/**/x.txt"});
        EXPECT_EQ(mounted(user), (Keys{"Open/deep/b.txt", "Open/deep/c.txt", "Secret-notes.txt", "Secret/plan.txt",
                                       "Secret0.txt", "top.txt"}));
        expectAsMounted(user);
    }
    {
        SCOPED_TRACE("a folder deep in a hidden one is allowed");
        const auto user = denyListed();
        rule(user, true, kSeeing, {"/Secret/deep", "/Secret/deep/**"});
        expectAsMounted(user);
    }
    {
        SCOPED_TRACE("files may be downloaded, not previewed");
        const auto user = account("reader");
        rule(user, false, {"vault.fs.files.preview"}, {"/Open/a.txt", "/top.txt"});
        EXPECT_EQ(mounted(user), kFiles);
        expectAsMounted(user);
    }
    {
        SCOPED_TRACE("folders without files");
        const auto role = "vis_folders_" + vh::test::uniqueTag('r');
        (void)ops::roles::createVaultRole(superUser, {.name = role, .from = ops::roles::Ref{std::string("guest")},
                                                      .permissions = {.changes = {{"vault.fs.files.preview", false}}}});
        const auto user = account(role);
        EXPECT_EQ(mounted(user), Keys{});
        expectAsMounted(user);
    }
    {
        SCOPED_TRACE("super admin");
        expectAsMounted(superUser);
    }
}

// The vault's owner: readdir shows them all of a folder they may list, whatever rule stands on their own role.
TEST_F(S3GatewayVisibilityDbTest, AnOwnersListingIsTheirMounts) {
    const auto created = ops::users::create(superUser, {.name = "vis_" + vh::test::uniqueTag('o'), .role = "unprivileged",
                                                        .password = std::string("S3-Visibility-Pass-123")});
    db::Transactions::exec("S3GatewayVisibilityDbTest::own", [&](pqxx::work& txn) {
        txn.exec("UPDATE vault SET owner_id = $2 WHERE id = $1", pqxx::params{vaultId(), created.user->id});
    });
    engine->vault->owner_id = created.user->id;
    (void)ops::roles::assignVaultRole(superUser, {.target = target(created.user->id), .role = "reader"});
    const auto owner = identities::manager().user(created.user->id);
    expectAsMounted(owner);
    rule(owner, false, {"vault.fs.files.preview", "vault.fs.files.download"}, {"/top.txt"});
    rule(owner, false, {"vault.fs.directories.list"}, {"/Secret/deep"});
    EXPECT_EQ(mounted(owner), (Keys{"Open/a.txt", "Open/deep/b.txt", "Open/deep/c.txt", "Secret-notes.txt",
                                    "Secret/plan.txt", "Secret0.txt", "top.txt"}));
    expectAsMounted(owner);
}

// What a bucket holds besides files: directory markers, and objects only the provider has.
TEST_F(S3GatewayVisibilityDbTest, MarkersAndProviderOnlyObjectsAreUnderTheSameRules) {
    bindAs("remote_cache");
    const protocols::s3::ObjectStore objects;
    for (const std::string marker : {"Open/empty/", "Secret/empty/", "Secret/"})
        (void)objects.putObject(objects.resolveBucket(bucket, superUser), marker, {});
    const auto remoteId = giveRemote(vaultId()).id;
    db::Transactions::exec("S3GatewayVisibilityDbTest::index", [&](pqxx::work& txn) {
        for (const std::string key : {"Open/upstream.bin", "Secret/upstream.bin", "Secret//upstream.bin",
                                      "Open/../Secret/upstream.bin"})
            txn.exec("INSERT INTO remote_object_index (vault_id, object_key, size_bytes, etag, storage_class, source, remote_id) "
                     "VALUES ($1, $2, 1, '\"e\"', 'STANDARD', 'manifest', $3)", pqxx::params{vaultId(), key, remoteId});
    });

    auto open = kOpen, rest = kAllButSecret;
    for (const std::string key : {"Open/empty/", "Open/upstream.bin"}) {
        open.push_back(key);
        rest.push_back(key);
    }
    expectListed(keyFor(allowListed()), open);
    expectListed(keyFor(denyListed()), rest);
    EXPECT_EQ(list(keyFor(superUser), true).items.size(), kFiles.size() + 7);
}

// An upload in progress names a file that is to be.
TEST_F(S3GatewayVisibilityDbTest, UploadsInProgressAreUnderTheSameRules) {
    const auto unique = vh::test::uniqueTag('m');
    for (const std::string key : {"Open/new.bin", "Secret/new.bin", "Secret/deep/new.bin", "new.bin"})
        db::query::s3::Gateway::createMultipartUpload({
            .upload_id = unique + s3l::pctEncode(key), .parts_dir_id = unique + "-parts-" + s3l::pctEncode(key),
            .vault_id = vaultId(), .object_key = key, .initiated_by = superUser->id, .content_type = std::nullopt,
            .metadata = {}, .storage_class = std::nullopt});
    const auto uploads = [&](const Key& key, const std::string& prefix = {}) {
        const auto response = send(key, bhttp::verb::get, "", prefix.empty() ? s3l::Query{{"uploads", ""}}
                                                                              : s3l::Query{{"uploads", ""}, {"prefix", prefix}});
        EXPECT_EQ(response.result(), bhttp::status::ok) << response.body();
        pugi::xml_document doc;
        EXPECT_TRUE(doc.load_string(response.body().c_str()));
        Keys out;
        for (const auto upload : doc.child("ListMultipartUploadsResult").children("Upload"))
            out.emplace_back(upload.child_value("Key"));
        return out;
    };
    EXPECT_EQ(uploads(keyFor(superUser)), (Keys{"Open/new.bin", "Secret/deep/new.bin", "Secret/new.bin", "new.bin"}));
    EXPECT_EQ(uploads(keyFor(allowListed())), Keys{"Open/new.bin"});
    EXPECT_EQ(uploads(keyFor(denyListed())), (Keys{"Open/new.bin", "new.bin"}));
    EXPECT_EQ(uploads(keyFor(denyListed()), "Secret/"), Keys{});
    EXPECT_EQ(uploads(roleKey(superUser, "implicit_deny", {"/Open", "/Open/**"}, true)), Keys{"Open/new.bin"});
}

// A client may name a hidden place to start from; what follows is what it sees, and only that.
TEST_F(S3GatewayVisibilityDbTest, StartingAtAHiddenNameTellsNothing) {
    const auto key = keyFor(denyListed());
    for (const std::string at : {"Secret/plan.txt", "Secret/", "Secret/no-such-file"}) {
        const auto v2 = send(key, bhttp::verb::get, "", {{"list-type", "2"}, {"start-after", at}, {"max-keys", "1"}});
        const auto page = s3l::parsePage(v2.result(), v2.body());
        EXPECT_EQ(page.keys, Keys{"Secret0.txt"}) << at;
        ASSERT_TRUE(page.next_token);
        EXPECT_EQ(protocols::s3::listing::decodeContinuationToken(*page.next_token), std::optional<std::string>{"Secret0.txt"});
        const auto v1 = send(key, bhttp::verb::get, "", {{"marker", at}, {"delimiter", "/"}});
        EXPECT_EQ(s3l::parsePage(v1.result(), v1.body()).items(), (Keys{"Secret0.txt", "top.txt"})) << at;
    }
}

// What the rules cost on a large bucket: 200,000 files in 100 folders, the time of a listing for an account without
// rules (the plain query) and for the two kinds that have some. By hand, on a release build:
//   bin/tests/run_unit.sh --build-dir <release build> -j 1 -- --gtest_also_run_disabled_tests --gtest_filter='*ListingBench'
TEST_F(S3GatewayVisibilityDbTest, DISABLED_ListingBench) {
    db::Transactions::exec("S3GatewayVisibilityDbTest::bench", [&](pqxx::work& txn) {
        txn.exec("WITH entry AS (INSERT INTO fs_entry (vault_id, name, path) "
                 "  SELECT $1, 'f' || i, '/' || CASE WHEN d = 50 THEN 'Open' WHEN d = 70 THEN 'Secret' "
                 "                                   ELSE 'Folder' || (100 + d) END || '/film-' || (100000 + i) || '.mkv' "
                 "  FROM generate_series(1, 100) d, generate_series(1, 2000) i RETURNING id) "
                 "INSERT INTO files (fs_entry_id, size_bytes, object_uid) SELECT id, 1, gen_random_uuid() FROM entry",
                 pqxx::params{vaultId()});
        txn.exec("ANALYZE fs_entry");
        txn.exec("ANALYZE files");
    });
    const protocols::s3::ObjectStore objects;
    // Without a `user`: the query alone, which is all an unrestricted listing needs.
    const auto time = [&](const char* who, const UserPtr& user, const std::string& prefix, const bool roll, const bool all) {
        const auto resolved = user ? objects.resolveBucket(bucket, user) : protocols::s3::ResolvedBucket{};
        std::vector<double> ms;
        std::size_t items = 0, pages = 0;
        for (int run = 0; run < 5; ++run) {
            db::query::s3::ObjectListParams asked;
            asked.prefix = prefix;
            if (roll) asked.delimiter = "/";
            items = pages = 0;
            const auto start = std::chrono::steady_clock::now();
            for (;;) {
                const auto page = user ? objects.listObjects(resolved, asked)
                                       : db::query::s3::Gateway::listObjectStates(vaultId(), asked);
                items += page.objects.size() + page.common_prefixes.size();
                ++pages;
                if (!all || !page.is_truncated) break;
                asked.after = page.next_after;
            }
            ms.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count());
        }
        std::ranges::sort(ms);
        std::cout << "[bench] " << who << " prefix='" << prefix << "'" << (roll ? " delimiter=/" : "") << ": " << items
                  << " items, " << pages << " pages, median " << ms[2] << " ms, "
                  << ms[2] / static_cast<double>(pages) << " ms a page\n";
    };
    const std::vector<std::pair<const char*, UserPtr>> accounts{
        {"query only", nullptr}, {"no rules  ", account("reader")}, {"deny list ", denyListed()}, {"allow list", allowListed()}};
    for (const auto& [who, user] : accounts) {
        time(who, user, "", false, false);
        time(who, user, "", false, true);
        time(who, user, "", true, true);
        time(who, user, "Open/", false, true);
        time(who, user, "Open/", true, true);
    }
}

}
