#pragma once

#include "rbac/resolver/vault/Context.hpp"
#include "rbac/resolver/vault/ResolvedContext.hpp"
#include "rbac/resolver/vault/ResolverMode.hpp"
#include "rbac/resolver/vault/ResolverTraits.hpp"
#include "rbac/resolver/vault/policy/Base.hpp"
#include "rbac/resolver/vault/policy/Roles.hpp"
#include "rbac/resolver/ResolverTraits/Fwd.hpp"
#include "rbac/resolver/VaultScope.hpp"

#include "rbac/Fwd.hpp"

#include "rbac/identities/Group.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/role/Vault.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <vector>

// The vault permission resolver's core: given an account, a resolved vault (its id and owner, rbac::VaultRef) and a
// context, what the account's roles grant. The globals in the vault's scope (VaultScope.hpp), the account's and its
// groups' vault roles where the permission admits them (VaultResolverMode), then the permission's ContextPolicy.
// Nothing here finds a vault, reads a database or logs: a host resolves the context and calls checkPermissions (the
// daemon: resolver::Vault, rbac/resolver/Vault.hpp, which adds mirrored and opaque vaults, super admins and the
// identity gate).
//
// A host supplies ContextPolicy<permission::vault::FilesystemAction> (policy_only: the filesystem decision is all of
// it). The daemon's is rbac/resolver/vault/policy/Filesystem.hpp.
namespace vh::rbac::resolver::vault {
    // Declared here, defined by the host. The generic ContextPolicy (policy/Base.hpp) answers true, so without this a
    // host that resolved filesystem actions without its own policy would grant every one; with it, that host does not
    // compile.
    template<>
    struct ContextPolicy<permission::vault::FilesystemAction>;

    struct Core {
        template<typename EnumT>
        static bool checkSinglePermissionTraits(
            const std::shared_ptr<rbac::identities::User> &user,
            const vault::ResolvedContext &resolved,
            const vault::Context<EnumT> &ctx,
            const EnumT permission
        ) {
            const auto allowed = [&] {
                if constexpr (VaultResolverMode<EnumT>::vault_roles) {
                    // One coherent version of the user and its groups for the whole check.
                    const auto view = user->authz();
                    if (!view.authorizing()) return false;
                    if (const auto *globals = view.vaultGlobals();
                        globals && grantedByGlobals(*globals, user, resolved, permission))
                        return true;
                    return grantedByVaultRoles(view, resolved.vault->id, permission);
                } else {
                    // One state for the whole check (no copy of the global policy per permission).
                    const auto state = user->state();
                    if (!state->authorizing() || !state->roles.admin) return false;
                    return grantedByGlobals(state->roles.admin->vGlobals, user, resolved, permission);
                }
            }();

            if (!allowed) return false;
            return vault::ContextPolicy<EnumT>::validate(user, resolved, permission, ctx);
        }

        // The admin vault globals, in the scope the vault falls under for this user (VaultScope.hpp): its own, an
        // admin's, a user's. The filesystem evaluator's globals stage reads the same scope.
        template<typename EnumT>
        static bool grantedByGlobals(
            const permission::admin::VaultGlobals &globals,
            const std::shared_ptr<rbac::identities::User> &user,
            const vault::ResolvedContext &resolved,
            const EnumT permission
        ) {
            switch (vaultScope(user->id, *resolved.owner)) {
                case VaultScope::Self: return VaultResolverTraits<EnumT>::self(globals.self).has(permission);
                case VaultScope::Admin: return VaultResolverTraits<EnumT>::admin(globals.admin).has(permission);
                case VaultScope::User: return VaultResolverTraits<EnumT>::user(globals.user).has(permission);
            }
            return false;
        }

        // A vault role on this vault, the account's own or one of its groups'. The bits only grant (no role denies
        // what another role or the globals grant).
        template<typename EnumT>
        static bool grantedByVaultRoles(const rbac::identities::AuthzView &view, const uint32_t vaultId, const EnumT permission) {
            const auto grants = [&](const auto &roles) {
                const auto it = roles.find(vaultId);
                return it != roles.end() && it->second && VaultResolverTraits<EnumT>::direct(*it->second).has(permission);
            };
            if (grants(view.user->roles.vaults)) return true;
            return std::ranges::any_of(view.groups, [&](const auto &group) { return group && grants(group->roles.vaults); });
        }

        template<typename EnumT>
        static std::vector<EnumT> collectPermissions(const vault::Context<EnumT> &ctx) {
            static_assert(std::is_enum_v<EnumT>,
                          "vh::rbac::resolver::Vault::collectPermissions(): EnumT must be an enum type");

            // One allocation, filled in place (growing after reserve() trips GCC's -O3 -Wfree-nonheap-object).
            std::vector<EnumT> out((ctx.permission ? 1u : 0u) + ctx.permissions.size());
            auto next = out.begin();
            if (ctx.permission) *next++ = *ctx.permission;
            std::ranges::copy(ctx.permissions, next);

            if (out.empty())
                throw std::invalid_argument(
                    "vh::rbac::resolver::Vault::has(): Context must provide either permission or permissions");

            return out;
        }

        template<typename EnumT>
        static bool checkSinglePermission(
            const std::shared_ptr<rbac::identities::User> &user,
            const vault::ResolvedContext &resolved,
            const vault::Context<EnumT> &ctx,
            const EnumT permission
        ) {
            static_assert(std::is_enum_v<EnumT>,
                          "vh::rbac::resolver::Vault::checkSinglePermission(): EnumT must be an enum type");

            if (!user || !resolved.isValid()) return false;

            if constexpr (VaultResolverMode<EnumT>::policy_only)
                return vault::ContextPolicy<EnumT>::validate(user, resolved, permission, ctx);
            else return checkSinglePermissionTraits(user, resolved, ctx, permission);
        }

        template<typename EnumT>
        static bool checkPermissions(
            const std::shared_ptr<rbac::identities::User> &user,
            const vault::ResolvedContext &resolved,
            const vault::Context<EnumT> &ctx
        ) {
            const auto permissions = collectPermissions(ctx);

            for (const auto permission: permissions)
                if (!checkSinglePermission(user, resolved, ctx, permission))
                    return false;

            return true;
        }
    };
}
