#include "rbac/fs/Decide.hpp"

#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "rbac/identities/Group.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/Mirrored.hpp"
#include "rbac/fs/policy/Evaluator.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/VaultOwner.hpp"
#include "rbac/resolver/VaultScope.hpp"
#include "rbac/role/Vault.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"

#include <filesystem>
#include <memory>
#include <optional>

namespace vh::rbac::fs {
namespace {

using policy::Decision;
using policy::Evaluator;

struct Target {
    std::shared_ptr<storage::Engine> engine{nullptr};
    std::filesystem::path fusePath, vaultPath;
    std::shared_ptr<vh::fs::model::Entry> entry;
    bool exists{false};
    bool isDir{false};

    [[nodiscard]] Evaluator::ResolvedRequest request(const permission::vault::FilesystemAction action) const {
        return {.action = action, .vaultPath = vaultPath, .exists = exists, .isDirectory = isDir};
    }
};

// The vault, paths and entry a request names; a refusal when they can't be resolved or the request is malformed for
// what it names.
[[nodiscard]] std::optional<Decision> resolveTarget(const Request &req, Target &out) {
    if (!req.hasEntry() && !req.hasPath())
        return Decision{
            .allowed = false,
            .reason = Decision::Reason::MissingPathAndEntry
        };

    if (req.hasPath()) out.fusePath = *req.path;
    if (req.hasEntry()) out.vaultPath = req.entry->path;

    if (req.vaultId) out.engine = runtime::Deps::get().storageManager->getEngine(*req.vaultId);

    if (!out.engine && req.hasEntry() && req.entry->vault_id)
        out.engine = runtime::Deps::get().storageManager->getEngine(*req.entry->vault_id);

    if (!out.engine && !out.fusePath.empty())
        out.engine = runtime::Deps::get().storageManager->resolveStorageEngine(std::filesystem::path{out.fusePath});

    if (!out.engine)
        return Decision{
            .allowed = false,
            .reason = Decision::Reason::StorageEngineNotFound,
            .evaluated_path = out.fusePath
        };

    if (out.fusePath.empty())
        out.fusePath = out.engine->vaultPathToFusePath(out.vaultPath);

    if (out.vaultPath.empty())
        out.vaultPath = out.engine->fusePathToVaultPath(out.fusePath);

    // sanity check - paths should resolve by now one way or another for valid requests
    if (out.fusePath.empty() || out.vaultPath.empty())
        return Decision{
            .allowed = false,
            .reason = Decision::Reason::UnableToResolvePaths,
            .evaluated_path = out.fusePath
        };

    out.entry = req.hasEntry()
                    ? req.entry
                    : runtime::Deps::get().fsCache->getEntry(out.fusePath);

    // An entry from another vault must never be judged under this vault's roles (e.g. a vault-relative path
    // mistaken for a FUSE path that names a different vault's root).
    if (out.entry && out.entry->vault_id && out.engine->vault && static_cast<uint32_t>(*out.entry->vault_id) != out.engine->vault->id)
        return Decision{
            .allowed = false,
            .reason = Decision::Reason::EntryVaultMismatch,
            .evaluated_path = out.fusePath
        };

    out.exists = !!out.entry;
    out.isDir = out.entry
                    ? out.entry->isDirectory()
                    : Evaluator::inferIsDirectoryForMissingEntry(req.action);

    // The vault path is resolved by now, so only a missing target or an action that doesn't fit its kind is refused.
    return Evaluator::refuseMalformed(out.request(req.action));
}

}

Decision decide(const Request &req) {
    const auto user = req.user;
    if (!user)
        return {
            .allowed = false,
            .reason = Decision::Reason::MissingUser
        };

    // One coherent version of the user and its groups for the whole decision. A deactivated or deleted account
    // (a tombstone still referenced somewhere) is denied like an unknown one.
    const auto view = user->authz();
    if (!view.authorizing())
        return {
            .allowed = false,
            .reason = Decision::Reason::MissingUser
        };

    Target target;
    if (const auto invalid = resolveTarget(req, target))
        return *invalid;

    const auto vaultId = target.engine->vault->id;
    const auto request = target.request(req.action);

    // 0) The core's server grant caps local super admins and explicitly linked accounts.
    if (const auto held = vh::rbac::mirrored::find(vaultId)) {
        const auto* account = held->account(user->id);
        if (!held->grant || !held->grant->role || (!account && !view.isSuperAdmin()) ||
            (account && (account->created != view.user->meta.created_at || !account->role)))
            return {
                .allowed = false,
                .reason = Decision::Reason::NotGrantedOnMirror,
                .evaluated_path = target.vaultPath
            };
        const auto capped = Evaluator::evaluateStrict(held->grant->role->fs, request);
        if (account && capped.allowed)
            return Evaluator::evaluate(account->role->fs, request);
        return capped;
    }

    // The roles that apply on this vault, in the order they are read: the account's own vault role, its groups'
    // vault roles, then its global vault policy in the one scope this vault falls under for it (its own, an
    // admin's, a user's; resolver::vaultScope). An unknown owner leaves no scope, so no global policy applies.
    Evaluator::VaultRoles roles;
    if (const auto it = view.user->roles.vaults.find(vaultId); it != view.user->roles.vaults.end() && it->second)
        roles.own = &it->second->fs;

    for (const auto &group: view.groups) {
        const auto it = group->roles.vaults.find(vaultId);
        if (it != group->roles.vaults.end() && it->second) roles.groups.push_back(&it->second->fs);
    }

    // The first role present decides (VaultRoles), so the global policy is resolved only when no own or group role
    // is there. Its scope looks the vault's owner up, and on a cold identity index that takes the load mutex and can
    // read the database (and throw): a decision an own or group role settles stays in memory.
    if (!roles.own && roles.groups.empty())
        if (const auto *globals = view.vaultGlobals(); globals && target.engine->vault)
            if (const auto scope = resolver::vaultScope(*user, target.engine->vault->owner_id))
                roles.global = &resolver::inScope(*scope, *globals).fs;

    return Evaluator::evaluate(roles, request);
}

}
