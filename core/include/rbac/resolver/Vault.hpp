#pragma once

#include "vault/Context.hpp"
#include "vault/ResolvedContext.hpp"
#include "ResolverTraits/Fwd.hpp"
#include "vault/policy/Base.hpp"
#include "vault/ResolverMode.hpp"
#include "rbac/resolver/VaultScope.hpp"
#include "rbac/resolver/vault/policy/Filesystem.hpp"
#include "rbac/resolver/vault/policy/Roles.hpp"

#include "identities/Group.hpp"
#include "identities/Manager.hpp"
#include "identities/User.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "vault/model/Vault.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/Path.hpp"
#include "rbac/fs/policy/Evaluator.hpp"
#include "rbac/Mirrored.hpp"
#include "auth/identity/Gate.hpp"
#include "vault/opaque/Gate.hpp"
#include "rbac/permission/vault/Filesystem.hpp"

#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <algorithm>
#include <vector>

namespace vh::rbac::resolver {
    class Vault {
        template<typename EnumT>
        static bool checkSinglePermissionTraits(
            const std::shared_ptr<identities::User> &user,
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
            const std::shared_ptr<identities::User> &user,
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
        static bool grantedByVaultRoles(const identities::AuthzView &view, const uint32_t vaultId, const EnumT permission) {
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
            const std::shared_ptr<identities::User> &user,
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
            const std::shared_ptr<identities::User> &user,
            const vault::ResolvedContext &resolved,
            const vault::Context<EnumT> &ctx
        ) {
            const auto permissions = collectPermissions(ctx);

            for (const auto permission: permissions)
                if (!checkSinglePermission(user, resolved, ctx, permission))
                    return false;

            return true;
        }

        static std::shared_ptr<storage::Engine> resolveEngine(
            const std::optional<uint32_t> &vaultId,
            const std::optional<std::filesystem::path> &path,
            const std::shared_ptr<::vh::fs::model::Entry> &entry
        ) {
            const auto storageManager = runtime::Deps::get().storageManager;
            if (!storageManager)
                throw std::runtime_error(
                    "vh::rbac::resolver::Vault::resolveEngine(): StorageManager dependency not available");

            if (vaultId && *vaultId != 0)
                if (auto engine = storageManager->getEngine(*vaultId))
                    return engine;

            if (path && !path->empty())
                if (auto engine = storageManager->resolveStorageEngine(*path))
                    return engine;

            if (entry && entry->vault_id && *entry->vault_id != 0)
                if (auto engine = storageManager->getEngine(*entry->vault_id))
                    return engine;

            if (entry && !entry->path.empty())
                if (auto engine = storageManager->resolveStorageEngine(entry->path))
                    return engine;

            return nullptr;
        }

        static vault::ResolvedContext resolveVaultContext(
            const std::optional<uint32_t> &vaultId,
            const std::optional<std::filesystem::path> &path,
            const std::shared_ptr<::vh::fs::model::Entry> &entry,
            const std::optional<std::string> &targetSubjectType,
            const std::optional<uint32_t> &targetSubjectId,
            const std::shared_ptr<identities::User> &actor
        ) {
            vault::ResolvedContext resolved{};

            resolved.engine = resolveEngine(vaultId, path, entry);
            if (!resolved.engine) return resolved;

            resolved.vault = resolved.engine->vault;
            if (!resolved.vault) return resolved;

            // The owner only answers "is the vault owned by an admin": the caller when it owns the vault, else the
            // canonical owner (memory, no database round trip on a warm index).
            resolved.owner = actor && actor->id == resolved.vault->owner_id
                                 ? actor
                                 : vh::identities::manager().user(resolved.vault->owner_id);
            if (!resolved.owner) return resolved;

            if (targetSubjectType && targetSubjectId) {
                if (*targetSubjectType == "user")
                    resolved.targetUser = vh::identities::manager().user(*targetSubjectId);
                else if (*targetSubjectType == "group")
                    resolved.targetGroup = vh::identities::manager().group(*targetSubjectId);
                else if (*targetSubjectType == "peer")
                    resolved.targetPeer = *targetSubjectId;
            }

            return resolved;
        }

        // A vault this server holds as another server's copy (rbac/Mirrored.hpp): exactly what its core granted this
        // server, for this server's super admins, and nothing for anyone else. No local source applies (vault roles,
        // groups', the admin role's globals, ownership); no grant recorded, nobody. Filesystem actions go to the
        // evaluator, which applies the same rule (and needs no owner: a mirrored vault's may be a remote account).
        template<typename EnumT>
        static bool hasOnMirror(const vault::Context<EnumT> &ctx, const vault::ResolvedContext &resolved,
                                const vh::rbac::mirrored::Held &held) {
            if (!held.grant || !held.grant->role) return false;
            if constexpr (!VaultResolverMode<EnumT>::policy_only)
                if (!ctx.user->isSuperAdmin()) return false;
            for (const auto permission : collectPermissions(ctx)) {
                if constexpr (VaultResolverMode<EnumT>::policy_only) {
                    const fs::policy::Request req{.user = ctx.user, .action = permission, .vaultId = resolved.vault->id,
                                                  .path = ctx.path, .entry = ctx.entry};
                    const auto decision = fs::policy::Evaluator::evaluate(req);
                    if (!decision.allowed) {
                        if (!vault::QuietFilesystemDenials::engaged())
                            log::Registry::auth()->warn("Filesystem permission denied on a mirrored vault. Context:\n{}",
                                                        decision.toString());
                        return false;
                    }
                } else {
                    if (!VaultResolverTraits<EnumT>::direct(*held.grant->role).has(permission)) return false;
                    if (!vault::ContextPolicy<EnumT>::validate(ctx.user, resolved, permission, ctx)) return false;
                }
            }
            return true;
        }

        // design/core/identity-gates.md: after RBAC granted a filesystem action, the vault's identity check
        // (auth::identity::admit, the one decision) for the caller in context. Nothing to look at while no vault is
        // protected and the node-wide switch is off.
        template<typename EnumT>
        static bool identityAdmits(const vault::Context<EnumT> &ctx) {
            if constexpr (!std::is_same_v<EnumT, permission::vault::FilesystemAction>) return true;
            else {
                if (!vh::auth::identity::mayApply()) return true;
                const auto engine = resolveEngine(ctx.vault_id, ctx.path, ctx.entry);
                // No engine: the RBAC answer above already had none to decide on; nothing more to gate.
                if (!engine || !engine->vault) return true;
                return vh::auth::identity::admit(*engine->vault);
            }
        }

        template<typename EnumT>
        static bool hasByRbac(vault::Context<EnumT> &ctx) {
            // An opaque vault (vault/opaque/Gate.hpp) grants nothing to anyone, super admins included: the one typed
            // refusal, before any shortcut. One atomic load while no opaque vault is hosted here.
            if (vh::vault::opaque::any()) {
                if (ctx.vault_id) vh::vault::opaque::refuse(*ctx.vault_id, "grant anything on it");
                if (ctx.entry && ctx.entry->vault_id)
                    vh::vault::opaque::refuse(static_cast<uint32_t>(*ctx.entry->vault_id), "grant anything on it");
            }
            // While no vault is held as another server's copy (every server that mirrors nothing) this costs one
            // atomic load and everything below is as it always was. Otherwise the vault is resolved first, super
            // admins included, so that a mirrored one answers from its grant alone.
            if (vh::rbac::mirrored::any()) {
                const auto resolved = resolveVaultContext(ctx.vault_id, ctx.path, ctx.entry, ctx.target_subject_type,
                                                          ctx.target_subject_id, ctx.user);
                if (resolved.vault)
                    if (const auto held = vh::rbac::mirrored::find(resolved.vault->id))
                        return hasOnMirror(ctx, resolved, *held);
                if (ctx.user->isSuperAdmin()) return true;
                if (!resolved.isValid()) {
                    log::Registry::auth()->warn(
                        "vh::rbac::resolver::Vault::resolveVaultContext(): Failed to resolve:\n{}", ctx.dump());
                    return false;
                }
                return checkPermissions(ctx.user, resolved, ctx);
            }

            if (ctx.user->isSuperAdmin()) return true;

            const auto resolved = resolveVaultContext(
                ctx.vault_id,
                ctx.path,
                ctx.entry,
                ctx.target_subject_type,
                ctx.target_subject_id,
                ctx.user
            );

            if (!resolved.isValid()) {
                log::Registry::auth()->warn("vh::rbac::resolver::Vault::resolveVaultContext(): Failed to resolve:\n{}",
                                            ctx.dump());
                return false;
            }

            return checkPermissions(ctx.user, resolved, ctx);
        }

    public:
        template<typename EnumT>
        static bool has(vault::Context<EnumT> &&ctx) {
            if (!ctx.isValid()) return false;
            // A deactivated or deleted account (a tombstone still held somewhere) authorizes nothing.
            if (!ctx.user->authorizing()) return false;
            if (!hasByRbac(ctx)) return false;
            return identityAdmits(ctx);
        }

        template<typename EnumT>
        static bool has(const vault::Context<EnumT> &ctx) {
            return has(vault::Context<EnumT>{ctx});
        }

        // What RBAC alone grants, before the vault's identity check. Only for saying what a caller could reach once
        // checked (the accessible-vault list shows a protected vault with its lock state); never an access decision.
        template<typename EnumT>
        static bool grantsBeforeIdentityCheck(vault::Context<EnumT> ctx) {
            if (!ctx.isValid() || !ctx.user->authorizing()) return false;
            return hasByRbac(ctx);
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
