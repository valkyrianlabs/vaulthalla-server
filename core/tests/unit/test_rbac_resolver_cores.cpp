// The RBAC resolver cores (rbac/resolver/vault/Core.hpp, rbac/resolver/admin/Core.hpp) as a host other than the daemon
// uses them: detached users and groups, a vault known only by its id and owner (rbac::VaultRef), and no storage
// engine, database, identities manager or log. This file includes only the library side of RBAC (the rbac-resolvers,
// identity-models and rbac-rules trees of tools/contracts/include_direction.py), directly and transitively; the
// library carries it. The daemon's shells around the cores (resolver::Vault, resolver::Admin: finding the vault,
// mirrored and opaque vaults, super admins, the identity gate) are covered by the DB-backed suites.

#include "rbac/VaultRef.hpp"
#include "rbac/identities/Group.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Stats.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/permission/vault/Roles.hpp"
#include "rbac/permission/vault/sync/Action.hpp"
#include "rbac/resolver/admin/Core.hpp"
#include "rbac/resolver/vault/Core.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/role/Vault.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <utility>

// A permission a host resolves by its own policy alone (the shape of the daemon's filesystem actions, whose policy is
// rbac::fs::decide): the core asks the host's ContextPolicy and nothing else.
namespace vh::test_rbac_resolver_cores {
    enum class Probe : uint8_t { Allowed = 1 << 0, Refused = 1 << 1 };
}

namespace vh::rbac::resolver {
    template<>
    struct VaultResolverMode<test_rbac_resolver_cores::Probe> {
        static constexpr bool policy_only = true;
        static constexpr bool vault_roles = false;
    };

    template<>
    struct vault::ContextPolicy<test_rbac_resolver_cores::Probe> {
        static bool validate(const std::shared_ptr<rbac::identities::User> &,
                             const ResolvedContext &resolved,
                             const test_rbac_resolver_cores::Probe permission,
                             const Context<test_rbac_resolver_cores::Probe> &) {
            return permission == test_rbac_resolver_cores::Probe::Allowed && resolved.vault->id == 10;
        }
    };
}

namespace vh::test_rbac_resolver_cores {

using rbac::identities::Group;
using rbac::identities::GroupState;
using rbac::identities::User;
using rbac::identities::UserState;
using SyncAction = rbac::permission::vault::sync::SyncActionPermissions;
using RolePerm = rbac::permission::vault::RolePermissions;
using VaultPerm = rbac::permission::admin::VaultPermissions;
using StatsPerm = rbac::permission::admin::StatsPermissions;
using IdentityPerm = rbac::permission::admin::identities::IdentityPermissions;
using VaultCore = rbac::resolver::vault::Core;
using AdminCore = rbac::resolver::admin::Core;

constexpr uint32_t kVault = 10;

// An admin role that grants nothing: no global vault policy in any scope, no admin module.
rbac::role::Admin bareAdmin() {
    rbac::role::Admin role;
    for (auto *scope : {&role.vGlobals.self, &role.vGlobals.admin, &role.vGlobals.user}) {
        scope->sync.action.clear();
        scope->roles.clear();
    }
    role.vaults.self.clear();
    role.vaults.admin.clear();
    role.vaults.user.clear();
    role.identities.users.clear();
    role.identities.admins.clear();
    role.stats.clear();
    return role;
}

// An admin role of the admin shape (User::isAdmin()): it may delete admins and remove admins' vaults.
rbac::role::Admin adminShaped() {
    auto role = bareAdmin();
    role.identities.admins.grant(IdentityPerm::Delete);
    role.vaults.admin.grant(VaultPerm::Remove);
    return role;
}

std::shared_ptr<const rbac::role::Vault> vaultRole(const SyncAction granted) {
    auto role = rbac::role::Vault::ImplicitDeny();
    role.syncActions().grant(granted);
    return std::make_shared<const rbac::role::Vault>(std::move(role));
}

std::shared_ptr<User> user(const uint32_t id, UserState state = {}) {
    state.name = "user" + std::to_string(id);
    return User::detached(id, std::move(state));
}

std::shared_ptr<User> withAdmin(const uint32_t id, rbac::role::Admin role) {
    UserState state;
    state.roles.admin = std::make_shared<const rbac::role::Admin>(std::move(role));
    return user(id, std::move(state));
}

// The resolved contexts have members without default initializers; a host fills them in.
rbac::resolver::vault::ResolvedContext resolvedVault(const uint32_t ownerId, std::shared_ptr<User> owner) {
    rbac::resolver::vault::ResolvedContext out{};
    if (ownerId != 0) out.vault = std::make_shared<rbac::VaultRef>(rbac::VaultRef{.id = kVault, .owner_id = ownerId});
    out.owner = std::move(owner);
    return out;
}

rbac::resolver::admin::ResolvedContext resolvedAdmin(std::shared_ptr<User> owner,
                                                     std::shared_ptr<rbac::VaultRef> vault = nullptr) {
    rbac::resolver::admin::ResolvedContext out{};
    out.vault = std::move(vault);
    out.owner = std::move(owner);
    return out;
}

rbac::resolver::admin::ResolvedContext resolvedIdentity(const rbac::resolver::admin::Entity identity) {
    rbac::resolver::admin::ResolvedContext out{};
    out.identity = identity;
    return out;
}

template<typename EnumT>
bool vaultGrants(const std::shared_ptr<User> &actor, const rbac::resolver::vault::ResolvedContext &resolved,
                 const EnumT permission) {
    return VaultCore::checkPermissions(actor, resolved,
                                       rbac::resolver::vault::Context<EnumT>{.user = actor, .permission = permission});
}

template<typename EnumT>
bool adminGrants(const std::shared_ptr<User> &actor, const rbac::resolver::admin::ResolvedContext &resolved,
                 const EnumT permission) {
    return AdminCore::checkPermissions(actor, resolved,
                                       rbac::resolver::admin::Context<EnumT>{.user = actor, .permission = permission});
}

TEST(RbacResolverCores, AVaultRoleOfTheAccountGrantsOnThatVaultOnly) {
    const auto owner = user(7);
    UserState state;
    state.roles.vaults[kVault] = vaultRole(SyncAction::Trigger);
    const auto actor = user(8, std::move(state));

    const auto resolved = resolvedVault(7, owner);
    EXPECT_TRUE(vaultGrants(actor, resolved, SyncAction::Trigger));
    EXPECT_FALSE(vaultGrants(actor, resolved, SyncAction::SignWaiver));

    auto elsewhere = resolved;
    elsewhere.vault = std::make_shared<rbac::VaultRef>(rbac::VaultRef{.id = kVault + 1, .owner_id = 7});
    EXPECT_FALSE(vaultGrants(actor, elsewhere, SyncAction::Trigger));
}

TEST(RbacResolverCores, AVaultRoleOfAGroupGrantsToItsMembers) {
    GroupState gs;
    gs.name = "operators";
    gs.roles.vaults[kVault] = vaultRole(SyncAction::Trigger);
    const auto group = Group::detached(3, std::move(gs));

    UserState member;
    member.groups = {group};
    const auto actor = user(8, std::move(member));
    const auto outsider = user(9);

    const auto resolved = resolvedVault(7, user(7));
    EXPECT_TRUE(vaultGrants(actor, resolved, SyncAction::Trigger));
    EXPECT_FALSE(vaultGrants(outsider, resolved, SyncAction::Trigger));

    // A deleted group's roles take no effect.
    auto gone = *group->state();
    gone.deleted = true;
    group->replaceDetachedState(std::move(gone));
    EXPECT_FALSE(vaultGrants(actor, resolved, SyncAction::Trigger));
}

TEST(RbacResolverCores, TheGlobalPolicyGrantsInTheVaultsScopeOnly) {
    // The actor's global vault policy grants Trigger on its own vaults and on admins' vaults, not on users'.
    auto role = bareAdmin();
    role.vGlobals.self.syncActions().grant(SyncAction::Trigger);
    role.vGlobals.admin.syncActions().grant(SyncAction::Trigger);
    const auto actor = withAdmin(8, std::move(role));

    EXPECT_TRUE(vaultGrants(actor, resolvedVault(8, actor), SyncAction::Trigger));
    EXPECT_TRUE(vaultGrants(actor, resolvedVault(5, withAdmin(5, adminShaped())), SyncAction::Trigger));
    EXPECT_FALSE(vaultGrants(actor, resolvedVault(7, user(7)), SyncAction::Trigger));
}

TEST(RbacResolverCores, NothingGrantsWithoutARoleOrForANonAuthorizingAccount) {
    const auto resolved = resolvedVault(7, user(7));
    EXPECT_FALSE(vaultGrants(user(8), resolved, SyncAction::Trigger));
    EXPECT_FALSE(vaultGrants(withAdmin(8, bareAdmin()), resolved, SyncAction::Trigger));

    UserState deactivated;
    deactivated.roles.vaults[kVault] = vaultRole(SyncAction::Trigger);
    deactivated.meta.is_active = false;
    EXPECT_FALSE(vaultGrants(user(8, std::move(deactivated)), resolved, SyncAction::Trigger));

    // An unresolved vault or owner grants nothing; a context naming no permission is a caller's error.
    UserState granted;
    granted.roles.vaults[kVault] = vaultRole(SyncAction::Trigger);
    const auto actor = user(8, std::move(granted));
    EXPECT_FALSE(vaultGrants(actor, resolvedVault(7, nullptr), SyncAction::Trigger));
    EXPECT_FALSE(vaultGrants(actor, resolvedVault(0, user(7)), SyncAction::Trigger));
    EXPECT_THROW((void)VaultCore::checkPermissions(actor, resolved, rbac::resolver::vault::Context<SyncAction>{.user = actor}),
                 std::invalid_argument);
}

TEST(RbacResolverCores, APolicyOnlyPermissionIsTheHostsPolicy) {
    const auto actor = user(8);
    EXPECT_TRUE(vaultGrants(actor, resolvedVault(7, user(7)), Probe::Allowed));
    EXPECT_FALSE(vaultGrants(actor, resolvedVault(7, user(7)), Probe::Refused));
    EXPECT_FALSE(vaultGrants(actor, resolvedVault(7, nullptr), Probe::Allowed));
    // Every permission the context names must pass.
    EXPECT_FALSE(VaultCore::checkPermissions(actor, resolvedVault(7, user(7)),
                                             rbac::resolver::vault::Context<Probe>{
                                                 .user = actor, .permissions = {Probe::Allowed, Probe::Refused}}));
}

TEST(RbacResolverCores, AssigningARoleKeepsTheRolesPolicyGuards) {
    auto role = bareAdmin();
    role.vGlobals.user.rolesPerms().grant(RolePerm::Assign);
    const auto actor = withAdmin(8, std::move(role));
    const auto owner = user(7);

    auto resolved = resolvedVault(7, owner);
    resolved.targetUser = user(9);
    EXPECT_TRUE(vaultGrants(actor, resolved, RolePerm::Assign));

    resolved.targetUser = owner;  // never the vault's owner
    EXPECT_FALSE(vaultGrants(actor, resolved, RolePerm::Assign));
    resolved.targetUser = actor;  // never oneself
    EXPECT_FALSE(vaultGrants(actor, resolved, RolePerm::Assign));
    resolved.targetUser = withAdmin(9, adminShaped());  // an admin only by an admin
    EXPECT_FALSE(vaultGrants(actor, resolved, RolePerm::Assign));
    resolved.targetUser.reset();  // no subject at all
    EXPECT_FALSE(vaultGrants(actor, resolved, RolePerm::Assign));
}

TEST(RbacResolverCores, TheAdminRoleGrantsVaultPowersInTheVaultsScope) {
    auto role = bareAdmin();
    role.vaults.user.grant(VaultPerm::View);
    role.vaults.self.grant(VaultPerm::Create);
    const auto actor = withAdmin(8, std::move(role));

    const auto vaultOf = [](const uint32_t ownerId, std::shared_ptr<User> owner) {
        return resolvedAdmin(std::move(owner),
                             std::make_shared<rbac::VaultRef>(rbac::VaultRef{.id = kVault, .owner_id = ownerId}));
    };
    EXPECT_TRUE(adminGrants(actor, vaultOf(7, user(7)), VaultPerm::View));
    EXPECT_FALSE(adminGrants(actor, vaultOf(7, user(7)), VaultPerm::Edit));
    EXPECT_FALSE(adminGrants(actor, vaultOf(5, withAdmin(5, adminShaped())), VaultPerm::View));

    // Creating needs no vault yet: the scope is the future owner's.
    EXPECT_TRUE(adminGrants(actor, resolvedAdmin(actor), VaultPerm::Create));
    EXPECT_FALSE(adminGrants(actor, resolvedAdmin(user(7)), VaultPerm::Create));
    EXPECT_FALSE(adminGrants(actor, resolvedAdmin(actor), VaultPerm::View));
}

TEST(RbacResolverCores, TheAdminRoleGrantsItsModulesAndIdentityClasses) {
    auto role = bareAdmin();
    role.stats.grant(StatsPerm::View);
    role.identities.users.grant(IdentityPerm::View);
    const auto actor = withAdmin(8, std::move(role));

    const auto self = resolvedAdmin(actor);
    EXPECT_TRUE(adminGrants(actor, self, StatsPerm::View));
    EXPECT_FALSE(adminGrants(actor, self, StatsPerm::Manage));
    EXPECT_FALSE(adminGrants(user(9), resolvedAdmin(user(9)), StatsPerm::View));

    using rbac::resolver::admin::Entity;
    EXPECT_TRUE(adminGrants(actor, resolvedIdentity(Entity::User), IdentityPerm::View));
    EXPECT_FALSE(adminGrants(actor, resolvedIdentity(Entity::Admin), IdentityPerm::View));
    EXPECT_FALSE(adminGrants(actor, resolvedIdentity(Entity::User), IdentityPerm::Edit));
}

}
