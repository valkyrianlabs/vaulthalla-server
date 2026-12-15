#pragma once

#include "rbac/resolver/vault/Context.hpp"
#include "rbac/resolver/vault/Core.hpp"
#include "rbac/resolver/vault/ResolvedContext.hpp"
#include "rbac/resolver/ResolverTraits/Fwd.hpp"
#include "rbac/resolver/vault/policy/Base.hpp"
#include "rbac/resolver/vault/ResolverMode.hpp"
#include "rbac/resolver/vault/policy/Filesystem.hpp"
#include "rbac/resolver/vault/policy/Roles.hpp"

#include "rbac/identities/Group.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "vault/model/Vault.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/Path.hpp"
#include "rbac/fs/Decide.hpp"
#include "rbac/Mirrored.hpp"
#include "auth/identity/Gate.hpp"
#include "vault/opaque/Gate.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "log/Registry.hpp"

#include <filesystem>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <algorithm>
#include <vector>

namespace vh::rbac::resolver {
    // The daemon's vault resolver. It finds the vault's storage engine and owner, refuses opaque vaults, answers
    // mirrored ones from their grant, lets super admins through, applies the identity gate and logs; what the roles
    // grant is the core's (vault::Core, rbac/resolver/vault/Core.hpp), which other hosts reuse.
    class Vault : vault::Core {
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

        // The core's context for the vault `engine` holds (resolveEngine). The vault is only ever set from the engine,
        // so the core's ResolvedContext::isValid() (a vault and its owner) also means an engine was found.
        static vault::ResolvedContext resolveVaultContext(
            const std::shared_ptr<storage::Engine> &engine,
            const std::optional<std::string> &targetSubjectType,
            const std::optional<uint32_t> &targetSubjectId,
            const std::shared_ptr<rbac::identities::User> &actor
        ) {
            vault::ResolvedContext resolved{};

            if (!engine) return resolved;

            resolved.vault = engine->vault;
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

        // ResolvedContext::isValid(), saying what is missing (the core does not log).
        static bool resolvedOrWarn(const std::shared_ptr<storage::Engine> &engine,
                                   const vault::ResolvedContext &resolved) {
            if (!engine) log::Registry::auth()->warn("ResolvedContext is missing engine");
            if (!resolved.vault) log::Registry::auth()->warn("ResolvedContext is missing vault");
            if (!resolved.owner) log::Registry::auth()->warn("ResolvedContext is missing owner");
            return resolved.isValid();
        }

        // What a context named, for the log when it could not be resolved.
        static std::string dump(const std::shared_ptr<rbac::identities::User> &user,
                                const std::optional<uint32_t> &vault_id,
                                const std::optional<std::filesystem::path> &path,
                                const std::shared_ptr<::vh::fs::model::Entry> &entry) {
            std::ostringstream oss;
            const std::string in(2, ' ');
            oss << in << "User: " << user->name() << "\n";
            oss << in << "Vault ID: " << (vault_id ? std::to_string(*vault_id) : "nullopt") << "\n";
            oss << in << "Path: " << (path ? path->string() : "nullopt") << "\n";
            oss << in << "Entry: " << (entry ? entry->name : "nullopt") << ", Entry Path: " << (entry ? entry->path : "nullopt") << "\n";
            return oss.str();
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
            // The core does not log; this is the warning ResolvedContext::isValid() gave here.
            if constexpr (!VaultResolverMode<EnumT>::policy_only)
                if (!resolved.owner) log::Registry::auth()->warn("ResolvedContext is missing owner");
            for (const auto permission : collectPermissions(ctx)) {
                if constexpr (VaultResolverMode<EnumT>::policy_only) {
                    const fs::Request req{.user = ctx.user, .action = permission, .vaultId = resolved.vault->id,
                                          .path = ctx.path, .entry = ctx.entry};
                    const auto decision = fs::decide(req);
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
                const auto engine = resolveEngine(ctx.vault_id, ctx.path, ctx.entry);
                const auto resolved = resolveVaultContext(engine, ctx.target_subject_type, ctx.target_subject_id,
                                                          ctx.user);
                if (resolved.vault)
                    if (const auto held = vh::rbac::mirrored::find(resolved.vault->id))
                        return hasOnMirror(ctx, resolved, *held);
                if (ctx.user->isSuperAdmin()) return true;
                if (!resolvedOrWarn(engine, resolved)) {
                    log::Registry::auth()->warn(
                        "vh::rbac::resolver::Vault::resolveVaultContext(): Failed to resolve:\n{}",
                        dump(ctx.user, ctx.vault_id, ctx.path, ctx.entry));
                    return false;
                }
                return checkPermissions(ctx.user, resolved, ctx);
            }

            if (ctx.user->isSuperAdmin()) return true;

            const auto engine = resolveEngine(ctx.vault_id, ctx.path, ctx.entry);
            const auto resolved = resolveVaultContext(
                engine,
                ctx.target_subject_type,
                ctx.target_subject_id,
                ctx.user
            );

            if (!resolvedOrWarn(engine, resolved)) {
                log::Registry::auth()->warn("vh::rbac::resolver::Vault::resolveVaultContext(): Failed to resolve:\n{}",
                                            dump(ctx.user, ctx.vault_id, ctx.path, ctx.entry));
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
