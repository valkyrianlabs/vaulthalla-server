#include "db/query/rbac/Rows.hpp"
#include "db/encoding/has.hpp"
#include "db/encoding/timestamp.hpp"
#include "rbac/fs/glob/Tokenizer.hpp"
#include "rbac/permission/Override.hpp"
#include "rbac/permission/Permission.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/role/Meta.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/role/vault/Base.hpp"
#include "rbac/role/vault/Global.hpp"

#include <pqxx/result>
#include <pqxx/row>

#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace vh::db::query::rbac {

namespace {

namespace rperm = vh::rbac::permission;
namespace rrole = vh::rbac::role;

using encoding::hasColumn;
using encoding::parsePostgresTimestamp;
using encoding::try_get;

void readBasicMeta(const pqxx::row_ref row, rrole::BasicMeta& m) {
    if (const auto v = try_get<std::string>(row, std::vector<std::string_view>{"role_created_at", "created_at"}))
        m.created_at = parsePostgresTimestamp(*v);

    if (const auto v = try_get<std::string>(row, std::vector<std::string_view>{"role_updated_at", "updated_at"}))
        m.updated_at = parsePostgresTimestamp(*v);

    if (const auto v = try_get<std::string>(row, std::vector<std::string_view>{"role_assigned_at", "assigned_at"}))
        m.assigned_at = parsePostgresTimestamp(*v);
}

void readMeta(const pqxx::row_ref row, rrole::Meta& m) {
    readBasicMeta(row, m);

    if (const auto v = try_get<uint32_t>(row, std::vector<std::string_view>{"vault_role_id", "role_id", "id"}))
        m.id = *v;

    if (const auto v = try_get<uint32_t>(row, std::vector<std::string_view>{"role_assignment_id", "assignment_id"}))
        m.assignment_id = *v;

    if (const auto v = try_get<std::string>(row, std::vector<std::string_view>{"role_name", "name"}))
        m.name = *v;

    if (const auto v = try_get<std::string>(row, std::vector<std::string_view>{"role_description", "description"}))
        m.description = *v;
}

void readVaultBase(const pqxx::row_ref row, const pqxx::result* overrides, rrole::vault::Base& b) {
    b.roles = rperm::vault::Roles(static_cast<rperm::vault::Roles::Mask>(row["roles_permissions"].as<uint64_t>()));
    b.sync = rperm::vault::Sync(static_cast<rperm::vault::Sync::Mask>(row["sync_permissions"].as<uint64_t>()));
    b.fs = overrides ? filesystemFromRow(row, *overrides) : filesystemFromRow(row);
}

void readAssignment(const pqxx::row_ref row, rrole::Vault& r) {
    if (hasColumn(row, "assignment_id") && !row["assignment_id"].is_null()) {
        r.assignment = rrole::Vault::AssignmentInfo();
        if (const auto id = try_get<uint32_t>(row, "subject_id")) r.assignment->subject_id = *id;
        if (const auto type = try_get<std::string>(row, "subject_type")) r.assignment->subject_type = *type;
        if (const auto vId = try_get<uint32_t>(row, "vault_id")) r.assignment->vault_id = *vId;
    }
}

// An admin role's permission sets; optional modules (added by later migrations) read 0 when the column is absent.
void readAdminSets(const pqxx::row_ref row, rrole::Admin& a) {
    using A = rrole::Admin;
    a.identities = decltype(A::identities)(
        static_cast<decltype(A::identities)::Mask>(row["identity_permissions"].as<uint64_t>()));
    a.vaults = decltype(A::vaults)(row["vaults_permissions"].as<decltype(A::vaults)::Mask>());
    a.audits = decltype(A::audits)(static_cast<decltype(A::audits)::Mask>(row["audit_permissions"].as<uint64_t>()));
    a.settings = decltype(A::settings)(
        static_cast<decltype(A::settings)::Mask>(row["settings_permissions"].as<uint64_t>()));
    a.roles = decltype(A::roles)(static_cast<decltype(A::roles)::Mask>(row["roles_permissions"].as<uint64_t>()));
    a.keys = decltype(A::keys)(static_cast<decltype(A::keys)::Mask>(row["keys_permissions"].as<uint64_t>()));
    a.s3Gateway = decltype(A::s3Gateway)(static_cast<decltype(A::s3Gateway)::Mask>(
        try_get<uint64_t>(row, "s3_gateway_permissions").value_or(0)));
    a.stats = decltype(A::stats)(
        static_cast<decltype(A::stats)::Mask>(try_get<uint64_t>(row, "stats_permissions").value_or(0)));
    a.upstream = decltype(A::upstream)(
        static_cast<decltype(A::upstream)::Mask>(try_get<uint64_t>(row, "upstream_permissions").value_or(0)));
    a.cloud = decltype(A::cloud)(
        static_cast<decltype(A::cloud)::Mask>(try_get<uint64_t>(row, "cloud_permissions").value_or(0)));
    a.mirror = decltype(A::mirror)(
        static_cast<decltype(A::mirror)::Mask>(try_get<uint64_t>(row, "mirror_permissions").value_or(0)));
    a.lockbox = decltype(A::lockbox)(
        static_cast<decltype(A::lockbox)::Mask>(try_get<uint64_t>(row, "lockbox_permissions").value_or(0)));
}

}

rperm::Permission permissionFromRow(const pqxx::row_ref row) {
    rperm::Permission p;
    p.bit_position = row["bit_position"].as<uint32_t>();
    p.qualified_name = row["name"].as<std::string>();
    p.description = row["description"].as<std::string>();
    p.created_at = parsePostgresTimestamp(row["created_at"].as<std::string>());
    p.updated_at = parsePostgresTimestamp(row["updated_at"].as<std::string>());

    if (const auto v = try_get<uint32_t>(row, std::vector<std::string_view>{"permission_id", "id"}))
        p.id = *v;

    if (const auto v = try_get<std::string>(row, std::vector<std::string_view>{"slug"})) p.slug = *v;
    else p.slug = p.qualified_name.substr(p.qualified_name.find_last_of('.') + 1);
    return p;
}

rperm::Override overrideFromRow(const pqxx::row_ref row) {
    rperm::Override o;
    o.assignment_id = row["assignment_id"].as<unsigned int>();
    o.permission = permissionFromRow(row);
    o.effect = rperm::overrideOptFromString(row["effect"].as<std::string>());
    o.enabled = row["enabled"].as<bool>();
    o.pattern = vh::rbac::fs::glob::Tokenizer::parse(row["glob_path"].as<std::string>());

    if (const auto v = try_get<uint32_t>(row, std::vector<std::string_view>{"override_id", "id"}))
        o.id = *v;

    if (const auto v = try_get<uint32_t>(row, std::vector<std::string_view>{"role_assignment_id", "assignment_id"}))
        o.assignment_id = *v;
    return o;
}

std::vector<rperm::Override> overridesFromResult(const pqxx::result& res) {
    std::vector<rperm::Override> overrides;
    overrides.reserve(res.size());
    for (const auto row : res) overrides.push_back(overrideFromRow(row));
    return overrides;
}

rperm::vault::Filesystem filesystemFromRow(const pqxx::row_ref row) {
    rperm::vault::Filesystem f;
    f.files = decltype(f.files)(static_cast<decltype(f.files)::Mask>(row["files_permissions"].as<uint64_t>()));
    f.directories = decltype(f.directories)(
        static_cast<decltype(f.directories)::Mask>(row["directories_permissions"].as<uint64_t>()));
    return f;
}

rperm::vault::Filesystem filesystemFromRow(const pqxx::row_ref row, const pqxx::result& overrides) {
    auto f = filesystemFromRow(row);
    for (const auto r : overrides) f.overrides.push_back(overrideFromRow(r));
    return f;
}

rrole::vault::Base vaultBaseFromRow(const pqxx::row_ref row) {
    rrole::vault::Base b;
    readVaultBase(row, nullptr, b);
    return b;
}

rrole::vault::Base vaultBaseFromRow(const pqxx::row_ref row, const pqxx::result& overrides) {
    rrole::vault::Base b;
    readVaultBase(row, &overrides, b);
    return b;
}

rrole::Admin adminRoleFromRow(const pqxx::row_ref row) {
    rrole::Admin a;
    readMeta(row, a);
    readAdminSets(row, a);
    if (const auto id = try_get<uint32_t>(row, "user_id")) a.user_id = *id;
    return a;
}

rrole::Admin adminRoleFromRow(const pqxx::row_ref row, const pqxx::result& globalVaultRoles) {
    rrole::Admin a;
    readMeta(row, a);
    readAdminSets(row, a);
    a.vGlobals = vaultGlobalsFromResult(globalVaultRoles);
    if (const auto id = try_get<uint32_t>(row, "user_id")) a.user_id = *id;
    return a;
}

rrole::Vault vaultRoleFromRow(const pqxx::row_ref row) {
    rrole::Vault r;
    readMeta(row, r);
    readVaultBase(row, nullptr, r);
    readAssignment(row, r);
    return r;
}

rrole::Vault vaultRoleFromRow(const pqxx::row_ref row, const pqxx::result& overrides) {
    rrole::Vault r;
    readMeta(row, r);
    readVaultBase(row, &overrides, r);
    readAssignment(row, r);
    return r;
}

rrole::vault::Global globalVaultRoleFromRow(const pqxx::row_ref row) {
    rrole::vault::Global g;
    readBasicMeta(row, g);
    readVaultBase(row, nullptr, g);
    g.user_id = row["user_id"].as<uint32_t>();
    g.scope = rrole::vault::global_vault_role_scope_from_string(row["scope"].as<std::string>());
    g.enforce_template = row["enforce_template"].as<bool>();

    if (hasColumn(row, "role_template_id") && !row["role_template_id"].is_null())
        g.template_role_id = row["role_template_id"].as<uint32_t>();
    else if (hasColumn(row, "template_id") && !row["template_id"].is_null())
        g.template_role_id = row["template_id"].as<uint32_t>();
    return g;
}

rperm::admin::VaultGlobals vaultGlobalsFromResult(const pqxx::result& res) {
    rperm::admin::VaultGlobals globals;
    for (const auto row : res) assignVaultGlobal(globals, row);
    return globals;
}

void assignVaultGlobal(rperm::admin::VaultGlobals& globals, const pqxx::row_ref row) {
    const auto scope = row["scope"].as<std::string>();
    if (scope == "self") globals.self = globalVaultRoleFromRow(row);
    else if (scope == "admin") globals.admin = globalVaultRoleFromRow(row);
    else if (scope == "user") globals.user = globalVaultRoleFromRow(row);
    else throw std::runtime_error("Invalid scope in VaultGlobals: " + scope);
}

}
