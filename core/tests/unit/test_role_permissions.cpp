// Every exported role permission must be applicable through the resolver that both the CLI (--allow-*/--deny-*)
// and the web (role.*.add/update snapshots) use. A missing or mis-typed trait used to make apply() a silent no-op
// for 77 of 87 admin permissions and every share/vault-global permission, which broke role editing on both surfaces.

#include "db/encoding/timestamp.hpp"
#include "rbac/Timestamp.hpp"
#include "rbac/permission/Permission.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/resolver/permission/EnumPack.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/role/vault/Global.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <ctime>
#include <memory>
#include <optional>
#include <sstream>
#include <set>
#include <string>

namespace vh::test_role_permissions {

using rbac::resolver::PermissionOperation;

template<class RoleT>
void expectEveryPermissionRoundTrips(std::shared_ptr<RoleT> role, const char* label) {
    using Resolver = typename rbac::resolver::PermissionResolverEnumPack<std::shared_ptr<RoleT>>::type;
    const auto perms = role->toPermissions();
    ASSERT_FALSE(perms.empty()) << label;

    std::set<std::string> names;
    for (const auto& p : perms) {
        EXPECT_TRUE(names.insert(p.qualified_name).second) << label << ": duplicate " << p.qualified_name;
        EXPECT_TRUE(Resolver::apply(role, p, PermissionOperation::Grant)) << label << ": grant " << p.qualified_name;
        EXPECT_TRUE(Resolver::has(role, p)) << label << ": not granted " << p.qualified_name;
    }
    for (const auto& p : perms) {
        EXPECT_TRUE(Resolver::apply(role, p, PermissionOperation::Revoke)) << label << ": revoke " << p.qualified_name;
        EXPECT_FALSE(Resolver::has(role, p)) << label << ": still granted " << p.qualified_name;
    }
}

TEST(RolePermissions, EveryAdminPermissionGrantsAndRevokes) {
    expectEveryPermissionRoundTrips(std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()), "admin");
}

TEST(RolePermissions, EveryVaultPermissionGrantsAndRevokes) {
    expectEveryPermissionRoundTrips(std::make_shared<rbac::role::Vault>(), "vault");
}

TEST(RolePermissions, EveryVaultGlobalPermissionGrantsAndRevokes) {
    expectEveryPermissionRoundTrips(std::make_shared<rbac::role::vault::Global>(), "vault-global");
}

// The JSON constructor applies a {qualified, value} snapshot through the resolver. It used shared_from_this(), which
// throws bad_weak_ptr inside a constructor (no owner exists yet), so no global vault policy could be read.
TEST(RolePermissions, GlobalVaultPolicyReadsAPermissionSnapshot) {
    using Global = rbac::role::vault::Global;
    const auto editor = Global::Editor(5, Global::Scope::Admin);
    nlohmann::json perms = nlohmann::json::array();
    for (const auto& p : editor.toPermissions())
        perms.push_back({{"qualified", p.qualified_name}, {"value", *p.value}});

    const nlohmann::json j = {{"user_id", 5}, {"scope", "admin"}, {"enforce_template", false}, {"permissions", perms}};

    std::optional<Global> read;
    ASSERT_NO_THROW(read.emplace(j));
    EXPECT_EQ(read->toFlagsString(), editor.toFlagsString());
    EXPECT_EQ(read->user_id, 5u);
    EXPECT_EQ(read->scope, Global::Scope::Admin);
}

// A role read from JSON is the role that wrote it (ids and timestamps aside: Meta takes those from the database, never
// from JSON, and they are zero here). The readers took the permission bits from a {roles, sync, filesystem} object no
// writer produces ("key 'roles' not found"); the global policy writer wrote its scope as a number and its flags as
// strings; and the assignment ids, written as strings, were read as numbers.
TEST(RolePermissions, VaultRoleJsonRoundTrips) {
    auto role = rbac::role::Vault::Editor();
    role.description = "edits, and nothing else";
    role.files().revoke(rbac::permission::vault::fs::FilePermissions::Delete);
    role.assign(7, "peer", 3);
    role.assignment->subject_name = "north";
    role.assignment->subject_node_id = "node-n";
    role.assignment->subject_revoked = false;
    role.assignment->in_effect = true;
    role.assignment->editable = false;
    role.assignment->owned_by =
        rbac::role::Vault::AssignmentInfo::Owner{.peer_id = 2, .node_id = "node-c", .name = "core"};

    const nlohmann::json written = role;
    const rbac::role::Vault read(written);
    EXPECT_EQ(nlohmann::json(read), written);
    EXPECT_EQ(read.toFlagsString(), role.toFlagsString());
    EXPECT_EQ(nlohmann::json(written.get<rbac::role::Vault>()), written);

    const auto many = rbac::role::vault_roles_from_json(nlohmann::json::array({written, written}));
    ASSERT_EQ(many.size(), 2u);
    EXPECT_EQ(nlohmann::json(many[1]), written);
}

TEST(RolePermissions, VaultGlobalsJsonRoundTrips) {
    using rbac::permission::admin::VaultGlobals;
    auto globals = VaultGlobals::Operator(5);
    globals.admin.template_role_id = 11;
    globals.admin.enforce_template = true;

    const nlohmann::json written = globals;
    const auto read = written.get<VaultGlobals>();
    EXPECT_EQ(nlohmann::json(read), written);
    EXPECT_EQ(read.self.toFlagsString(), globals.self.toFlagsString());
    EXPECT_EQ(read.admin.toFlagsString(), globals.admin.toFlagsString());
    EXPECT_EQ(read.user.toFlagsString(), globals.user.toFlagsString());
    EXPECT_EQ(read.admin.scope, rbac::role::vault::Global::Scope::Admin);
    EXPECT_EQ(read.admin.template_role_id, std::optional<uint32_t>{11});
    EXPECT_TRUE(read.admin.enforce_template);
    EXPECT_EQ(read.user.template_role_id, std::nullopt);
}

// An admin role read from JSON is the role that wrote it, bound to an account or not. to_json writes an unbound role's
// user_id as null, which the reader took for a number ("type must be number, but is null"); updateFromJson leaves the
// binding alone on null, as role::Vault does with a null assignment.
TEST(RolePermissions, AdminRoleJsonRoundTrips) {
    for (const auto userId : {std::optional<uint32_t>{}, std::optional<uint32_t>{42}}) {
        auto role = rbac::role::Admin::SecurityAdmin(userId);
        role.description = "audits, and keys";
        role.stats.grant(rbac::permission::admin::StatsPermissions::Manage);
        role.keys.encryptionKeys.revoke(rbac::permission::admin::keys::EncryptionKeyPermissions::Export);

        const nlohmann::json written = role;
        std::optional<rbac::role::Admin> read;
        ASSERT_NO_THROW(read.emplace(written)) << written.dump();
        EXPECT_EQ(nlohmann::json(*read), written);
        EXPECT_EQ(read->user_id, userId);
        EXPECT_EQ(read->toFlagsString(), role.toFlagsString());
        EXPECT_EQ(nlohmann::json(written.get<rbac::role::Admin>()), written);

        const auto target = std::make_shared<rbac::role::Admin>(rbac::role::Admin::None(7));
        ASSERT_NO_THROW(target->updateFromJson(written)) << written.dump();
        EXPECT_EQ(target->toFlagsString(), role.toFlagsString());
        EXPECT_EQ(target->user_id, userId ? userId : std::optional<uint32_t>{7});
    }
}

// Every permission group reads back what it writes, with every bit and the same flags: identities::Groups dropped
// ViewMembers on the way back, and vault::fs::Directories lost its share set's flag prefix (--allow-undefined_share-*).
template<class T>
void expectGroupJsonRoundTrips(const T& group, const char* label) {
    const nlohmann::json written = group;
    T read{};
    ASSERT_NO_THROW(written.get_to(read)) << label << ": " << written.dump();
    EXPECT_EQ(nlohmann::json(read), written) << label;
    if constexpr (requires { group.toBitString(); }) EXPECT_EQ(read.toBitString(), group.toBitString()) << label;
    else if constexpr (requires { group.toFlagsString(); })
        EXPECT_EQ(read.toFlagsString(), group.toFlagsString()) << label;
    else EXPECT_EQ(read.toFlagString(), group.toFlagString()) << label;
}

template<class RoleT>
void expectAdminGroupsRoundTrip(const RoleT& r, const char* label) {
    expectGroupJsonRoundTrips(r.identities, label);
    expectGroupJsonRoundTrips(r.identities.users, label);
    expectGroupJsonRoundTrips(r.identities.groups, label);
    expectGroupJsonRoundTrips(r.identities.admins, label);
    expectGroupJsonRoundTrips(r.vaults, label);
    expectGroupJsonRoundTrips(r.audits, label);
    expectGroupJsonRoundTrips(r.settings, label);
    expectGroupJsonRoundTrips(r.roles, label);
    expectGroupJsonRoundTrips(r.keys, label);
    expectGroupJsonRoundTrips(r.keys.apiKeys, label);
    expectGroupJsonRoundTrips(r.keys.encryptionKeys, label);
    expectGroupJsonRoundTrips(r.s3Gateway, label);
    expectGroupJsonRoundTrips(r.stats, label);
    expectGroupJsonRoundTrips(r.upstream, label);
    expectGroupJsonRoundTrips(r.cloud, label);
    expectGroupJsonRoundTrips(r.mirror, label);
    expectGroupJsonRoundTrips(r.lockbox, label);
}

template<class RoleT>
void expectVaultGroupsRoundTrip(const RoleT& r, const char* label) {
    expectGroupJsonRoundTrips(static_cast<const rbac::role::vault::Base&>(r), label);
    expectGroupJsonRoundTrips(r.roles, label);
    expectGroupJsonRoundTrips(r.sync, label);
    expectGroupJsonRoundTrips(r.sync.config, label);
    expectGroupJsonRoundTrips(r.sync.action, label);
    expectGroupJsonRoundTrips(r.fs, label);
    expectGroupJsonRoundTrips(r.fs.files, label);
    expectGroupJsonRoundTrips(r.fs.directories, label);
    expectGroupJsonRoundTrips(r.fs.files.share, label);
}

TEST(RolePermissions, EveryPermissionGroupJsonRoundTrips) {
    expectAdminGroupsRoundTrip(rbac::role::Admin::SuperAdmin(), "super_admin");
    expectAdminGroupsRoundTrip(rbac::role::Admin::SecurityAdmin(), "security_admin");
    expectAdminGroupsRoundTrip(rbac::role::Admin::None(), "unprivileged");
    expectVaultGroupsRoundTrip(rbac::role::Vault::Full(), "vault full");
    expectVaultGroupsRoundTrip(rbac::role::Vault::Contributor(), "vault contributor");
    expectVaultGroupsRoundTrip(rbac::role::Vault::ImplicitDeny(), "vault none");
    using Global = rbac::role::vault::Global;
    expectVaultGroupsRoundTrip(Global::Editor(5, Global::Scope::User), "global editor");
}

// A permission reads back what it writes: {bit_position, qualified, description, slug, value}. The reader wanted name, id
// and created_at, none of which to_json emits. The id is the catalog's and never comes from JSON (Meta's rule).
TEST(RolePermissions, PermissionJsonReadsWhatItWrites) {
    for (const auto& p : rbac::role::Vault::Manager().toPermissions()) {
        const nlohmann::json written = p;
        std::optional<rbac::permission::Permission> read;
        ASSERT_NO_THROW(read.emplace(written)) << written.dump();
        EXPECT_EQ(nlohmann::json(*read), written);
        EXPECT_EQ(read->qualified_name, p.qualified_name);
        EXPECT_EQ(read->value, p.value);
        EXPECT_EQ(nlohmann::json(written.get<rbac::permission::Permission>()), written);
    }

    rbac::permission::Permission catalog(3, "vault.fs.files.download", "Download files");
    catalog.id = 12;
    const nlohmann::json written = catalog;
    ASSERT_TRUE(written.contains("id"));
    ASSERT_FALSE(written.contains("value"));
    const auto read = written.get<rbac::permission::Permission>();
    EXPECT_EQ(read.id, 0u);
    EXPECT_EQ(read.created_at, std::time_t{0});
    EXPECT_EQ(read.value, std::nullopt);
    EXPECT_EQ(read.bit_position, 3u);
    EXPECT_EQ(read.qualified_name, "vault.fs.files.download");
    EXPECT_EQ(read.slug, "download");
}

// The CLI accepts exactly the flags `vh permission` documents (getFlags()); each must map to one permission, and the
// flag map must be collision-free (buildFlagMap throws on a duplicate).
template<class RoleT>
void expectDocumentedFlagsResolve(std::shared_ptr<RoleT> role, const char* label) {
    using Resolver = typename rbac::resolver::PermissionResolverEnumPack<std::shared_ptr<RoleT>>::type;
    const auto byFlag = Resolver::buildFlagMap(role->toPermissions());
    const auto documented = role->getFlags();
    ASSERT_FALSE(documented.empty()) << label;
    for (const auto& flag : documented)
        EXPECT_TRUE(byFlag.contains(flag)) << label << ": documented flag " << flag << " does not resolve";
}

TEST(RolePermissions, DocumentedCliFlagsResolveToPermissions) {
    expectDocumentedFlagsResolve(std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()), "admin");
    expectDocumentedFlagsResolve(std::make_shared<rbac::role::Vault>(), "vault");
}

// toFlagsString() renders a role as CLI flags (the integration harness feeds it back to `vh role ... create`). The
// vault role glued its groups together ("--allow-roles-view_override--deny-sync-action-trigger"), which the CLI
// silently ignored until unknown options were rejected.
template<class RoleT>
void expectFlagsStringIsWellFormed(const RoleT& role, const char* label) {
    const auto documented = role.getFlags();
    std::istringstream in(role.toFlagsString());
    std::string token;
    std::size_t count = 0;
    while (in >> token) {
        ++count;
        const bool allow = token.starts_with("--allow-"), deny = token.starts_with("--deny-");
        ASSERT_TRUE(allow || deny) << label << ": " << token;
        EXPECT_EQ(token.find("--", 2), std::string::npos) << label << ": two flags glued together: " << token;
        const auto name = token.substr(allow ? 8 : 7);
        EXPECT_TRUE(std::ranges::any_of(documented, [&](const std::string& f) { return f.ends_with(name); }))
            << label << ": " << token << " is not a documented flag";
    }
    EXPECT_GT(count, 0u) << label;
}

TEST(RolePermissions, FlagsStringIsOneValidFlagPerToken) {
    expectFlagsStringIsWellFormed(rbac::role::Admin::Auditor(), "admin");
    expectFlagsStringIsWellFormed(rbac::role::Vault::Manager(), "vault");
}

TEST(RolePermissions, GrantingEverySuperAdminPermissionReproducesSuperAdmin) {
    using Resolver = rbac::resolver::PermissionResolverEnumPack<std::shared_ptr<rbac::role::Admin>>::type;
    const auto super = std::make_shared<rbac::role::Admin>(rbac::role::Admin::SuperAdmin());
    auto staged = std::make_shared<rbac::role::Admin>(rbac::role::Admin::None());
    for (const auto& p : super->toPermissions()) {
        if (Resolver::has(super, p)) {
            ASSERT_TRUE(Resolver::apply(staged, p, PermissionOperation::Grant)) << p.qualified_name;
        }
    }

    EXPECT_EQ(staged->identities.toBitString(), super->identities.toBitString());
    EXPECT_EQ(staged->vaults.toBitString(), super->vaults.toBitString());
    EXPECT_EQ(staged->audits.toBitString(), super->audits.toBitString());
    EXPECT_EQ(staged->settings.toBitString(), super->settings.toBitString());
    EXPECT_EQ(staged->roles.toBitString(), super->roles.toBitString());
    EXPECT_EQ(staged->keys.toBitString(), super->keys.toBitString());
    EXPECT_EQ(staged->s3Gateway.toBitString(), super->s3Gateway.toBitString());
}

// The rules set keeps its own copy of the timestamp codec (rbac/Timestamp.hpp) so it needs no database code; it reads
// and prints exactly what db::encoding does.
TEST(RolePermissions, TimestampCodecMatchesTheDatabaseEncoding) {
    for (const std::string text : {"2026-01-02 03:04:05", "2026-01-02T03:04:05Z", "2026-01-02 03:04:05.123456+00",
                                   "2026-01-02 03:04:05+05:30", "2026-01-02 03:04:05.5-0700", "1999-12-31 23:59:59-08"}) {
        EXPECT_EQ(rbac::parseTimestamp(text), db::encoding::parsePostgresTimestamp(text)) << text;
        const auto ts = rbac::parseTimestamp(text);
        EXPECT_EQ(rbac::formatTimestamp(ts), db::encoding::timestampToString(ts)) << text;
    }
    for (const std::string bad : {"", "2026-01-02", "not a timestamp at all", "2026-01-02 03:04:05+x"}) {
        EXPECT_ANY_THROW((void)rbac::parseTimestamp(bad)) << bad;
        EXPECT_ANY_THROW((void)db::encoding::parsePostgresTimestamp(bad)) << bad;
    }
    EXPECT_EQ(rbac::formatTimestamp(std::time_t{0}), "1970-01-01T00:00:00Z");
}

// formatTimestamp must not use std::gmtime: its result is one buffer shared by every caller, so a concurrent call (any
// thread's gmtime or localtime) can change the time being printed. Holding that buffer across a call shows it.
TEST(RolePermissions, TimestampFormattingLeavesTheSharedGmtimeBufferAlone) {
    const std::time_t held = 86400;  // 1970-01-02
    const std::tm* shared = std::gmtime(&held);
    ASSERT_NE(shared, nullptr);
    const std::tm before = *shared;

    EXPECT_EQ(rbac::formatTimestamp(std::time_t{1767323045}), "2026-01-02T03:04:05Z");

    EXPECT_EQ(shared->tm_year, before.tm_year);
    EXPECT_EQ(shared->tm_yday, before.tm_yday);
    EXPECT_EQ(shared->tm_hour, before.tm_hour);
}

// The daemon's own printers (db::encoding, the sibling of formatTimestamp) must not use std::gmtime either.
TEST(DbTimestampEncoding, FormattingLeavesTheSharedGmtimeBufferAlone) {
    const std::time_t held = 86400;  // 1970-01-02
    const std::tm* shared = std::gmtime(&held);
    ASSERT_NE(shared, nullptr);
    const std::tm before = *shared;

    EXPECT_EQ(db::encoding::timestampToString(std::time_t{1767323045}), "2026-01-02T03:04:05Z");
    EXPECT_EQ(db::encoding::getCurrentTimestamp().size(), 16u);
    EXPECT_EQ(db::encoding::getDate().size(), 8u);

    EXPECT_EQ(shared->tm_year, before.tm_year);
    EXPECT_EQ(shared->tm_yday, before.tm_yday);
    EXPECT_EQ(shared->tm_hour, before.tm_hour);
}

}
