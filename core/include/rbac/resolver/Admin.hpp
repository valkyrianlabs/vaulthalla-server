#pragma once

#include "rbac/resolver/admin/Context.hpp"
#include "rbac/resolver/admin/Core.hpp"
#include "rbac/resolver/ResolverTraits/Fwd.hpp"
#include "rbac/resolver/admin/policy/Base.hpp"
#include "rbac/resolver/admin/ResolvedContext.hpp"

#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/Mirrored.hpp"
#include "runtime/Deps.hpp"
#include "db/query/vault/APIKey.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "rbac/role/Admin.hpp"
#include "vault/model/Vault.hpp"

#include <memory>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <algorithm>
#include <vector>

namespace vh::rbac::resolver {
    // The daemon's admin resolver. It finds the target (an API key's owner, an account, a vault through its storage
    // engine and its owner), answers mirrored vaults and lets super admins through; what the admin role grants is the
    // core's (admin::Core, rbac/resolver/admin/Core.hpp), which other hosts reuse.
    class Admin : admin::Core {
        template<typename EnumT>
        static admin::ResolvedContext resolveContext(const admin::Context<EnumT> &ctx) {
            static_assert(std::is_enum_v<EnumT>,
                          "vh::rbac::resolver::Admin::resolveContext(): EnumT must be an enum type");

            admin::ResolvedContext resolved{};
            resolved.identity = ctx.identity;
            // The vault's storage engine, where the vault is found through one; the core reads only the vault.
            std::shared_ptr<storage::Engine> engine;

            if constexpr (AdminResolverTraits<EnumT>::domain == Domain::APIKey) {
                if (ctx.api_key_id)
                    if (const auto ownerId = db::query::vault::APIKey::getAPIKeyOwnerId(*ctx.api_key_id))
                        resolved.owner = vh::identities::manager().user(*ownerId);

                if (ctx.target_user_id && !resolved.owner)
                    resolved.owner = vh::identities::manager().user(*ctx.target_user_id);

                if (ctx.vault_id)
                    engine = runtime::Deps::get().storageManager->getEngine(*ctx.vault_id);

                if (engine)
                    resolved.vault = engine->vault;
            }
            else if constexpr (AdminResolverTraits<EnumT>::domain == Domain::Identity) {
                if (ctx.target_user_id)
                    resolved.owner = vh::identities::manager().user(*ctx.target_user_id);

                // if/when you support real group resolution:
                // if (ctx.group_id)
                //     resolved.group = db::query::identities::Group::getById(*ctx.group_id);
            }
            else if constexpr (AdminResolverTraits<EnumT>::domain == Domain::Vault) {
                if (ctx.vault) resolved.vault = ctx.vault;
                else if (ctx.vault_id)
                    engine = runtime::Deps::get().storageManager->getEngine(*ctx.vault_id);

                if (engine)
                    resolved.vault = engine->vault;

                if (resolved.vault)
                    resolved.owner = resolved.vault->owner_id == ctx.user->id
                                         ? ctx.user
                                         : vh::identities::manager().user(resolved.vault->owner_id);

                if (ctx.target_user_id && !resolved.owner)
                    resolved.owner = vh::identities::manager().user(*ctx.target_user_id);
            }
            else if constexpr (AdminResolverTraits<EnumT>::domain == Domain::Global) {
                resolved.owner = ctx.user;
            }

            return resolved;
        }

        // admin.vaults.* on a vault this server holds as another server's copy (rbac/Mirrored.hpp): no admin role's
        // vault powers apply there. A super admin of this server still sees the vault and its statistics (View,
        // ViewStats: that it exists, its size; the files themselves are the grant's); nobody edits or removes it here
        // (its settings commit on its core; leaving a mirror is the mirror's own Detach permission, a later piece).
        template<typename EnumT>
        static bool hasOnMirror(const admin::Context<EnumT> &ctx) {
            using VaultPerm = vh::rbac::permission::admin::VaultPermissions;
            if (!ctx.user->isSuperAdmin()) return false;
            for (const auto permission : collectPermissions(ctx))
                if (permission != VaultPerm::View && permission != VaultPerm::ViewStats) return false;
            return true;
        }

    public:
        template<typename EnumT>
        static bool has(admin::Context<EnumT> &&ctx) {
            if (!ctx.isValid()) return false;
            // A deactivated or deleted account (a tombstone still held somewhere) authorizes nothing.
            if (!ctx.user->authorizing()) return false;

            // One atomic load while no vault is held as another server's copy.
            if constexpr (AdminResolverTraits<EnumT>::domain == Domain::Vault) {
                if (vh::rbac::mirrored::any()) {
                    const auto resolved = resolveContext(ctx);
                    if (resolved.vault && vh::rbac::mirrored::find(resolved.vault->id)) return hasOnMirror(ctx);
                }
            }

            if (ctx.user->isSuperAdmin()) return true;

            const auto resolved = resolveContext(ctx);
            if (!resolved.isValid()) return false;

            return checkPermissions(ctx.user, resolved, ctx);
        }

        template<typename EnumT>
        static bool has(const admin::Context<EnumT> &ctx) {
            return has(rbac::resolver::admin::Context<EnumT>{ctx});
        }

        template<typename... ContextTs>
        static bool hasAll(ContextTs &&... ctxs) {
            return (has(std::forward<ContextTs>(ctxs)) && ...);
        }

        template<typename... ContextTs>
        static bool hasAny(ContextTs &&... ctxs) {
            return (has(std::forward<ContextTs>(ctxs)) || ...);
        }
    };
}
