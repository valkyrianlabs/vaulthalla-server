// Contract models: identity serializers (users and their projections, groups, admin and vault roles, permissions,
// overrides) against their declared shapes (see model_suites.hpp). DB-free: detached users and groups, built-in
// roles, through the real serializers.

#include "auth/mfa/Factors.hpp"
#include "model_suites.hpp"

#include "rbac/identities/Group.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Sessions.hpp"
#include "protocols/ws/handler/Auth.hpp"
#include "rbac/permission/Override.hpp"
#include "rbac/permission/Permission.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/role/Vault.hpp"

#include <memory>
#include <vector>

namespace vh::test_contract_models_identity {

using json = nlohmann::json;

constexpr std::time_t kT0 = 1792483200;

std::shared_ptr<rbac::role::Admin> adminRole(const std::optional<uint32_t> userId) {
    auto role = std::make_shared<rbac::role::Admin>(rbac::role::Admin::OrgAdmin(userId));
    role->id = 2;
    role->name = "org_admin";
    role->description = "Organization administrator";
    role->created_at = kT0;
    role->updated_at = kT0 + 10;
    if (userId) role->assigned_at = kT0 + 20;
    return role;
}

std::shared_ptr<rbac::role::Vault> vaultRole(const bool assigned) {
    auto role = std::make_shared<rbac::role::Vault>(rbac::role::Vault::Editor());
    role->id = 4;
    role->name = "editor";
    role->description = "Read and write files";
    role->created_at = kT0;
    role->updated_at = kT0 + 10;
    if (assigned) {
        role->assigned_at = kT0 + 30;
        role->assign(7, "user", 3);
    }
    return role;
}

rbac::identities::UserState userState(const bool full) {
    rbac::identities::UserState s;
    s.name = full ? "alice" : "bob";
    s.meta.created_at = kT0;
    s.meta.updated_at = kT0 + 5;
    s.roles.admin = adminRole(full ? std::optional<uint32_t>(7) : std::nullopt);
    if (full) {
        s.email = "alice@example.com";
        s.isProtected = true;
        s.meta.linux_uid = 2900000007;
        s.meta.created_by = 1;
        s.meta.updated_by = 1;
        s.meta.last_login = kT0 + 100;
        s.meta.password_changed_at = kT0 + 50;
        s.meta.deactivated_at = kT0 + 200;
        s.roles.vaults.emplace(3, vaultRole(true));
    }
    return s;
}

}

namespace vh::test::contract_models {

void checkIdentityModels(Checker& c) {
    using namespace test_contract_models_identity;

    // Permission: a catalog row (id set, no value) and a role's exported permissions (value set) below.
    rbac::permission::Permission catalog(3, "admin.identities.users.view", "View users");
    catalog.id = 11;
    c.check(json(catalog), "Permission", "catalog permission (permission.get)");

    // AdminRole: bound to an account, and a definition (user_id null).
    c.check(json(*adminRole(7)), "AdminRole", "admin role assigned to user 7");
    c.check(json(*adminRole(std::nullopt)), "AdminRole", "admin role definition");

    // VaultRole: an assignment and a definition.
    c.check(json(*vaultRole(true)), "VaultRole", "vault role assigned to user 7 on vault 3");
    c.check(json(*vaultRole(false)), "VaultRole", "vault role definition");

    // PermissionOverride.
    rbac::permission::Override deny;
    deny.id = 21;
    deny.assignment_id = 8;
    deny.permission = catalog;
    deny.effect = rbac::permission::OverrideOpt::DENY;
    deny.enabled = false;
    deny.pattern = rbac::fs::glob::model::Pattern::make("/docs/**");
    c.check(json(deny), "PermissionOverride", "deny override");

    // Users: full (every optional, a vault role) and bare (no email, no vault roles: vault_roles is {}).
    const auto alice = rbac::identities::User::detached(7, userState(true));
    const auto bob = rbac::identities::User::detached(8, userState(false));
    c.check(json(*alice), "User", "full user");
    c.check(json(*bob), "User", "user without email or vault roles");
    c.check(protocols::ws::handler::Auth::sessionUser(*alice), "SessionUser", "session user with a vault role");
    c.check(protocols::ws::handler::Auth::sessionUser(*bob), "SessionUser", "session user without vault roles");
    c.check(rbac::identities::to_public_json(alice), "PublicUser", "public user");
    c.check(rbac::identities::to_public_json(bob), "PublicUser", "public user without email");

    // UserSummary (to_list_json): a user without an admin role has admin_role null.
    auto noAdmin = userState(false);
    noAdmin.name = "carol";
    noAdmin.roles.admin.reset();
    const auto carol = rbac::identities::User::detached(9, std::move(noAdmin));
    for (const auto& row : rbac::identities::to_list_json({alice, bob, carol}))
        c.check(row, "UserSummary", "user list row");

    // A remote account (another server's person): no admin role, its home server named, and one whose home server
    // this server has no row for (home_node_name null).
    rbac::identities::UserState remote;
    remote.name = "admin";
    remote.meta.created_at = kT0;
    remote.meta.updated_at = kT0;
    remote.remote = true;
    remote.homeNode = "8d0f6c1e-5a3b-4c2d-9e1f-0a1b2c3d4e5f";
    remote.homeId = 3;
    remote.homeNodeName = "vps";
    const auto dave = rbac::identities::User::detached(10, remote);
    remote.homeNodeName.reset();
    const auto erin = rbac::identities::User::detached(11, std::move(remote));
    for (const auto& row : rbac::identities::to_list_json({dave, erin})) c.check(row, "UserSummary", "remote account list row");
    // User and SessionUser are always local accounts: a remote one cannot sign in, and auth.user.get refuses it.
    for (const auto* model : {"User", "SessionUser"})
        for (const auto* field : {"home_node", "home_id", "home_node_name"})
            c.allowUnseen(std::string(model) + "." + field,
                          "always null: a remote account is never a session user, and auth.user.get refuses one");

    // AuthSession (auth.sessions.list): a password sign-in, and a two-factor one that is not the current session.
    c.check(json(ops::sessions::Info{.id = std::string(32, 'a'), .current = true, .aal = 1, .amr = {"pwd"},
                                     .auth_time = kT0, .last_activity_at = kT0 + 90, .ip_address = "203.0.113.7",
                                     .user_agent = "Mozilla/5.0"}),
            "AuthSession", "current password session");
    c.check(json(ops::sessions::Info{.id = std::string(32, 'b'), .aal = 2, .amr = {"pwd", "otp"}, .auth_time = kT0,
                                     .last_activity_at = kT0, .ip_address = "", .user_agent = ""}),
            "AuthSession", "other two-factor session");

    // MfaFactor (auth.mfa.status, enrollment answers): a synced passkey with an AAGUID, one without, and a TOTP factor.
    c.check(json(auth::mfa::Factor{.id = 3, .kind = auth::mfa::FactorKind::WebAuthn, .label = "1Password",
                                   .created_at = kT0, .last_used_at = kT0 + 5, .backup_eligible = true,
                                   .backup_state = true, .transports = {"internal", "hybrid"},
                                   .aaguid = "bada5566-a7aa-401f-bd96-45619a55120d"}),
            "MfaFactor", "synced passkey");
    c.check(json(auth::mfa::Factor{.id = 4, .kind = auth::mfa::FactorKind::WebAuthn, .label = "YubiKey",
                                   .created_at = kT0, .backup_eligible = false, .backup_state = false,
                                   .suspended = true, .created_during_recovery = true}),
            "MfaFactor", "device-bound passkey without an AAGUID");
    c.check(json(auth::mfa::Factor{.id = 1, .kind = auth::mfa::FactorKind::Totp, .label = "Phone", .created_at = kT0}),
            "MfaFactor", "authenticator app");
    // auth.mfa.status / auth.mfa.admin.status add whether the policy allows it (#360).
    {
        json f = auth::mfa::Factor{.id = 2, .kind = auth::mfa::FactorKind::Totp, .label = "Old phone", .created_at = kT0};
        f["allowed"] = false;
        c.check(f, "MfaFactor", "an authenticator app an admin held to passkeys can't use");
    }

    // Group with a member (gid and updated_at set), a bare group, and a member whose account no longer resolves.
    rbac::identities::GroupState gs;
    gs.name = "engineering";
    gs.description = "Engineers";
    gs.linux_gid = 2900000100;
    gs.created_at = kT0;
    gs.updated_at = kT0 + 40;
    const auto group = rbac::identities::Group::detached(12, std::move(gs));
    const std::vector<rbac::identities::GroupMember> members{{.user = alice, .joined_at = kT0 + 60},
                                                             {.user = nullptr, .joined_at = kT0 + 70}};
    c.check(rbac::identities::to_json(*group, &members), "Group", "group with members");
    rbac::identities::GroupState bare;
    bare.name = "empty";
    bare.created_at = kT0;
    c.check(rbac::identities::to_json(*rbac::identities::Group::detached(13, std::move(bare))), "Group",
            "group without members");
}

}
