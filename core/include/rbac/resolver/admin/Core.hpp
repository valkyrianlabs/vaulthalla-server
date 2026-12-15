#pragma once

#include "rbac/resolver/admin/Context.hpp"
#include "rbac/resolver/admin/ResolvedContext.hpp"
#include "rbac/resolver/admin/ResolverTraits.hpp"
#include "rbac/resolver/admin/policy/Base.hpp"
#include "rbac/resolver/ResolverTraits/Fwd.hpp"
#include "rbac/resolver/VaultScope.hpp"

#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/role/Admin.hpp"

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <vector>

// The admin permission resolver's core: given an account, a resolved target (the owner of a key or vault, the identity
// class, the vault as rbac::VaultRef) and a context, what the account's admin role grants, in the scope the target
// falls under (VaultScope.hpp), then the permission's ContextPolicy. Nothing here finds a vault or an account, reads a
// database or logs: a host resolves the context and calls checkPermissions (the daemon: resolver::Admin,
// rbac/resolver/Admin.hpp, which adds mirrored vaults and super admins).
namespace vh::rbac::resolver::admin {
    struct Core {
        template<typename EnumT>
        static std::vector<EnumT> collectPermissions(const admin::Context<EnumT> &ctx) {
            static_assert(std::is_enum_v<EnumT>,
                          "vh::rbac::resolver::Admin::collectPermissions(): EnumT must be an enum type");

            // One allocation, filled in place (growing after reserve() trips GCC's -O3 -Wfree-nonheap-object).
            std::vector<EnumT> out((ctx.permission ? 1u : 0u) + ctx.permissions.size());
            auto next = out.begin();
            if (ctx.permission) *next++ = *ctx.permission;
            std::ranges::copy(ctx.permissions, next);

            if (out.empty())
                throw std::invalid_argument(
                    "vh::rbac::resolver::Admin::has(): Context must provide either permission or permissions");

            return out;
        }

        template<typename EnumT>
        static bool checkSinglePermission(const std::shared_ptr<rbac::identities::User> &user,
                                          const admin::ResolvedContext &resolved,
                                          const admin::Context<EnumT> &ctx,
                                          const EnumT permission) {
            static_assert(std::is_enum_v<EnumT>,
                          "vh::rbac::resolver::Admin::checkSinglePermission(): EnumT must be an enum type");

            if (!user || !resolved.isValid()) return false;

            bool allowed = false;

            if constexpr (AdminResolverTraits<EnumT>::domain == Domain::APIKey) {
                const auto &perms = user->apiKeysPerms();

                if (!resolved.owner) return false;

                if (user->id == resolved.owner->id)
                    allowed = AdminResolverTraits<EnumT>::self(perms.self).has(permission);
                else if (resolved.owner->isAdmin())
                    allowed = AdminResolverTraits<EnumT>::admin(perms.admin).has(permission);
                else
                    allowed = AdminResolverTraits<EnumT>::user(perms.user).has(permission);
            }
            else if constexpr (AdminResolverTraits<EnumT>::domain == Domain::Identity) {
                const auto &perms = user->identities();

                if (!resolved.identity) return false;

                switch (*resolved.identity) {
                    case admin::Entity::Group:
                        // Groups are governed by GroupPermissions (their own enum and target trait), not these.
                        allowed = false;
                        break;

                    case admin::Entity::User:
                        allowed = AdminResolverTraits<EnumT>::user(perms.users).has(permission);
                        break;

                    case admin::Entity::Admin:
                        allowed = AdminResolverTraits<EnumT>::admin(perms.admins).has(permission);
                        break;
                }
            }
            else if constexpr (AdminResolverTraits<EnumT>::domain == Domain::Vault) {
                const auto &perms = user->vaultsPerms();

                if (!resolved.owner) return false;
                if (!resolved.vault && permission != vh::rbac::permission::admin::VaultPermissions::Create) return false;

                // The same scope rule as the global vault policy (rbac::resolver::Vault, rbac::fs::decide).
                allowed = inScope(vaultScope(user->id, *resolved.owner), perms.self, perms.admin, perms.user)
                              .has(permission);
            }
            else if constexpr (AdminResolverTraits<EnumT>::domain == Domain::Global) {
                const auto state = user->state();
                if (!state->authorizing() || !state->roles.admin) return false;
                allowed = AdminResolverTraits<EnumT>::direct(*state->roles.admin).has(permission);
            }
            else {
                static_assert([] { return false; }(), "Unhandled AdminResolverTraits domain");
            }

            if (!allowed) return false;

            return admin::ContextPolicy<EnumT>::validate(user, resolved, permission, ctx);
        }

        template<typename EnumT>
        static bool checkPermissions(const std::shared_ptr<rbac::identities::User> &user,
                                     const admin::ResolvedContext &resolved,
                                     const admin::Context<EnumT> &ctx) {
            const auto permissions = collectPermissions(ctx);

            for (const auto permission : permissions)
                if (!checkSinglePermission(user, resolved, ctx, permission))
                    return false;

            return true;
        }
    };
}
