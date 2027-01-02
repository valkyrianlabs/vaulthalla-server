#include "ops/Fs.hpp"

#include "audit/Trail.hpp"
#include "db/query/fs/Entry.hpp"
#include "db/query/peer/VaultPolicy.hpp"
#include "db/query/sync/Operation.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "mirror/submit/Local.hpp"
#include "protocols/http/upload/CreateClaim.hpp"
#include "rbac/fs/CacheTree.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/fs/policy/Evaluator.hpp"
#include "rbac/fs/tree/Rules.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/PeerVault.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Operation.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>

#include <cstring>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

// Inside vh::ops::fs a bare `fs::` is this namespace: the filesystem layer is always vh::fs, and every other subsystem
// is named from vh:: too (vh::ops has its own audit, config and recovery namespaces).
namespace vh::ops::fs {

namespace {

const PeerSubmission::View*& opsFsPeerSubmission() {
    thread_local const PeerSubmission::View* current = nullptr;
    return current;
}

}

PeerSubmission::PeerSubmission(View view) : view_(std::move(view)), outer_(opsFsPeerSubmission()) {
    opsFsPeerSubmission() = &view_;
}

PeerSubmission::~PeerSubmission() { opsFsPeerSubmission() = outer_; }

const PeerSubmission::View* PeerSubmission::current() noexcept { return opsFsPeerSubmission(); }

namespace {

using EnginePtr = std::shared_ptr<vh::storage::Engine>;
using FsAction = vh::rbac::permission::vault::FilesystemAction;
using SyncOperation = vh::sync::model::Operation;

[[nodiscard]] EnginePtr engineFor(const uint32_t vaultId, const std::string& missing) {
    const auto& manager = vh::runtime::Deps::get().storageManager;
    auto engine = manager ? manager->getEngine(vaultId) : nullptr;
    if (!engine) throw NotFound(missing);
    return engine;
}

[[nodiscard]] EnginePtr engineFor(const uint32_t vaultId) {
    return engineFor(vaultId, "No storage engine found for vault with ID: " + std::to_string(vaultId));
}

[[nodiscard]] bool allowedAt(const Actor& actor, const EnginePtr& engine, const std::filesystem::path& path,
                             const FsAction action) {
    // Touch makes a folder: where a file or link has the name, it is judged as the folder it would make (the resolver
    // would judge the file, which never has Touch), so a taken name is answered as taken, not as refused.
    if (action == FsAction::Touch)
        if (const auto entry = vh::runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(path));
            entry && !entry->isDirectory())
            return vh::rbac::fs::cache_tree::forAccount(actor, engine->vault->id)
                .allows(action, vh::rbac::fs::cache_tree::pathOf(path), true, true);
    return vh::rbac::resolver::Vault::has<FsAction>({.user = actor,
                                                     .permission = action,
                                                     .vault_id = engine->vault->id,
                                                     .path = engine->vaultPathToFusePath(path)});
}

// A linked server's submission on one vault (PeerSubmission), its roles read once: the ceiling (the linked server's role
// here, rbac::resolver::PeerVault) and, for an account the core approved or revoked, that account's grant. Both are
// asked for every entry a change touches, without a query each.
struct PeerRoles {
    vh::rbac::resolver::PeerVaultRole ceiling;
    vh::db::query::peer::AccountGrant grant;
    bool linked{false};

    explicit PeerRoles(const PeerSubmission::View& peer)
        : ceiling(vh::rbac::resolver::PeerVault::role(peer.peer_id, peer.vault_id)),
          grant(vh::db::query::peer::VaultPolicy::accountGrant(peer.peer_id, peer.vault_id, peer.remote_account_id,
                                                               peer.account_created)),
          linked(peer.linked_account || grant.linked) {}

    [[nodiscard]] bool ceilingAllows(const FsAction action, const std::filesystem::path& path, const bool exists,
                                     const bool isDirectory) const {
        return vh::rbac::resolver::PeerVault::allows(ceiling, action, path, exists, isDirectory);
    }

    [[nodiscard]] bool grantAllows(const FsAction action, const std::filesystem::path& path, const bool exists,
                                   const bool isDirectory) const {
        if (!linked) return true;
        using vh::rbac::fs::policy::Evaluator;
        return grant.role && Evaluator::evaluate(grant.role->fs, {.action = action, .vaultPath = path,
                                                                  .exists = exists, .isDirectory = isDirectory})
                                 .allowed;
    }

    // Whether a path rule either role carries may reach `path` or below. A linked server's role has none (PeerVault
    // strips them) and an account grant is a role by id, without an assignment's overrides; asked, not assumed.
    [[nodiscard]] bool rulesMayReach(const std::filesystem::path& path) const {
        using vh::rbac::fs::policy::Evaluator;
        return (ceiling.role && Evaluator::overridesMayAffectListing(ceiling.role->fs, path)) ||
               (linked && grant.role && Evaluator::overridesMayAffectListing(grant.role->fs, path));
    }
};

[[nodiscard]] const PeerSubmission::View* peerFor(const EnginePtr& engine) {
    const auto* peer = PeerSubmission::current();
    return peer && engine && engine->vault && peer->vault_id == engine->vault->id ? peer : nullptr;
}

namespace tree = vh::rbac::fs::tree;
namespace cache_tree = vh::rbac::fs::cache_tree;

// Who decides for a change to this vault's subtree (vl-rbac's rbac/fs/tree/Rules.hpp): a linked server's submission, or
// the actor.
[[nodiscard]] tree::Judge judgeFor(const Actor& actor, const EnginePtr& engine) {
    if (const auto* peer = peerFor(engine)) {
        const auto roles = std::make_shared<const PeerRoles>(*peer);
        return {.allows = [roles](const FsAction action, const std::string& path, const bool exists,
                                  const bool isDirectory) {
                    return roles->ceilingAllows(action, path, exists, isDirectory) &&
                           roles->grantAllows(action, path, exists, isDirectory);
                },
                .rulesMayReach = [roles](const std::string& path) { return roles->rulesMayReach(path); }};
    }
    return cache_tree::forAccount(actor, engine->vault->id);
}

// The filesystem permission `action` at `path` (vault-relative), as the vault's RBAC resolves it. Hidden equals
// missing: an entry the caller may not Lookup is answered like nothing at that path. For an action on an existing
// entry (not Write, Touch or Link, which create one) where the caller can see nothing, NotFound to a caller who may
// list the nearest folder it can see (it could see the name is not there anyway), Denied with `error` to anyone else
// (no existence oracle): rbac::fs::visibility::mayKnowAbsent, the rule the HTTP lanes answer by too. ops::fs::check.
void require(const Actor& actor, const EnginePtr& engine, const std::filesystem::path& path, const FsAction action,
             const std::string_view error) {
    requireActor(actor);
    if (!engine || !engine->vault) throw std::runtime_error("Internal server error: Storage engine not available");
    // A change submitted by a linked server must satisfy its ceiling and any authoritative account grant.
    if (const auto* peer = peerFor(engine)) {
        const auto entry = vh::runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(path));
        // Touch is judged as the folder it makes, whatever has the name (allowedAt); any other target that does not
        // exist yet as a file.
        const bool isDirectory = action == FsAction::Touch || (entry && entry->isDirectory());
        const PeerRoles roles(*peer);
        if (!roles.ceilingAllows(action, path, !!entry, isDirectory))
            throw Denied(std::string(error) + " (the linked server's role on this vault does not allow it)");
        if (!roles.grantAllows(action, path, !!entry, isDirectory))
            throw Denied(std::string(error) + " (the core's current role for the submitting account does not allow it)");
        return;
    }
    // Creating an entry (Write, Touch, Link) is refused for what the caller may do there, whatever is there.
    if (action == FsAction::Write || action == FsAction::Touch || action == FsAction::Link) {
        if (allowedAt(actor, engine, path, action)) return;
        throw Denied(std::string(error));
    }
    // The action first: a refusal the resolver throws (an opaque vault's typed one) comes before anything else.
    const auto vaultId = engine->vault->id;
    const bool allowed = allowedAt(actor, engine, path, action);
    if (vh::rbac::fs::visibility::visibleEntry(actor, vaultId, path)) {
        if (allowed) return;
        throw Denied(std::string(error));
    }
    if (vh::rbac::fs::visibility::mayKnowAbsent(actor, vaultId, path)) throw NotFound("no such entry: " + path.string());
    throw Denied(std::string(error));
}

[[nodiscard]] bool existsAt(const EnginePtr& engine, const std::filesystem::path& path) {
    return vh::fs::Filesystem::exists(engine->vaultPathToFusePath(path));
}

// Whether a folder is at `path`: where a new entry may go. A file there is no folder (the engine failed untyped below
// one).
[[nodiscard]] bool folderAt(const EnginePtr& engine, const std::filesystem::path& path) {
    const auto entry = vh::runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(path));
    return entry && entry->isDirectory();
}

// File operations go to the audit trail (#323) by entry id: never a file or folder name.
[[nodiscard]] std::optional<uint64_t> entryIdAt(const EnginePtr& engine, const std::filesystem::path& path) {
    try {
        if (const auto entry = vh::runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(path)))
            return entry->id;
    } catch (const std::exception&) {}
    return std::nullopt;
}

void auditFs(const Actor& actor, const EnginePtr& engine, const std::string& action, const std::string& verb,
             const std::optional<uint64_t> entryId, nlohmann::json details = nlohmann::json::object()) {
    if (!actor) return;
    // A change a linked server submitted names the peer and its request as well as the person.
    if (const auto* peer = PeerSubmission::current(); peer && peer->vault_id == engine->vault->id) {
        details["peer_id"] = peer->peer_id;
        details["peer_node"] = peer->peer_node;
        details["origin"] = peer->request_id;
    }
    vh::audit::record({.action = action, .actor_id = actor->id, .actor = actor->name(), .vault_id = engine->vault->id,
                       .entry_id = entryId, .details = std::move(details)},
                      "[fs] " + actor->name() + " " + verb + " entry " +
                          (entryId ? std::to_string(*entryId) : std::string("?")) + " in vault " +
                          std::to_string(engine->vault->id));
}

void syncSoon(const uint32_t vaultId) {
    try {
        if (const auto& controller = vh::runtime::Deps::get().syncController) controller->requestSync(vaultId);
    } catch (const std::exception& e) {
        vh::log::Registry::sync()->warn("[ops::fs] Could not request sync for vault {}: {}", vaultId, e.what());
    }
}

// The `operations` row of a move, rename or copy: pending while it runs, then its outcome. Best effort: a failure to
// record never fails the operation.
[[nodiscard]] std::shared_ptr<SyncOperation> startOperation(const EnginePtr& engine, const std::filesystem::path& from,
                                                            const std::filesystem::path& to, const unsigned int userId,
                                                            const SyncOperation::Op op) noexcept {
    try {
        if (!engine || !engine->paths) return nullptr;

        const auto entry = vh::runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(from));
        if (!entry) return nullptr;

        auto operation = std::make_shared<SyncOperation>(entry, to, userId, op);
        operation->status = SyncOperation::Status::InProgress;
        vh::db::query::sync::Operation::createOperation(operation);
        return operation;
    } catch (const std::exception& e) {
        vh::log::Registry::fs()->warn("[ops::fs] Failed to record pending filesystem operation: {}", e.what());
        return nullptr;
    } catch (...) {
        vh::log::Registry::fs()->warn("[ops::fs] Failed to record pending filesystem operation");
        return nullptr;
    }
}

void finishOperation(const std::shared_ptr<SyncOperation>& operation, const SyncOperation::Status status,
                     const std::optional<diag::Failure>& failure = std::nullopt) noexcept {
    if (!operation || operation->id == 0) return;

    try {
        vh::db::query::sync::Operation::markOperationStatus(operation->id, status,
                                                               failure ? std::optional(failure->detail) : std::nullopt, failure);
    } catch (const std::exception& e) {
        vh::log::Registry::fs()->warn("[ops::fs] Failed to finish filesystem operation stat {}: {}", operation->id,
                                      e.what());
    } catch (...) {
        vh::log::Registry::fs()->warn("[ops::fs] Failed to finish filesystem operation stat {}", operation->id);
    }
}

// The folder an entry at `path` (vault-relative) is in; "/" for a top-level entry.
[[nodiscard]] std::filesystem::path parentFolder(const std::filesystem::path& path) {
    auto normal = path.lexically_normal();
    if (!normal.has_filename() && normal.has_relative_path()) normal = normal.parent_path();  // "/a/b/" -> "/a/b"
    const auto parent = normal.parent_path();
    return parent.empty() || parent == normal ? std::filesystem::path("/") : parent;
}

// The rule fs.entry.copy applies to every entry it writes, and what fs.dir.create and an upload check: Touch for a
// folder, Write for a file or symlink, judged at the new path (what a folder carries: requireSubtree). A rename within
// the entry's own folder adds nothing to that folder: requireSubtree's Rename at each new path is its rule there.
// Checked before the endpoints are looked up, so a refused caller learns nothing about the destination. A linked
// server's submission is judged by its roles, like anyone's.
void requireCreateAtDestination(const Actor& actor, const EnginePtr& engine, const std::filesystem::path& from,
                                const std::filesystem::path& to) {
    if (parentFolder(from) == parentFolder(to)) return;

    // A missing source is requireTransferEndpoints' not_found.
    const auto source = vh::runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(from));
    if (!source) return;

    require(actor, engine, to, tree::createAction(source->isDirectory()),
            "Permission denied: User cannot create " + to.string() + " in the vault");
}

// Path rules hold for everything a folder carries (vl-rbac's tree rules over the cache). Deleting a folder needs Delete,
// and Lookup, on every entry below (tree::mayDelete). Moving or renaming needs that action, and Lookup, on every entry
// below, and nothing the caller may not list or read where it is may become so at the new path; into another folder,
// everything below must be creatable there (the entry itself: requireCreateAtDestination). Renaming within its folder
// is tree::mayRename, which adds Rename at the new path of each entry: nothing is put where it couldn't be renamed
// back. A move within its folder is the same rule with Move. Never names the entry below that refuses. `to` is unused for a delete.
enum class SubtreeChange { Delete, Move, Rename };

void requireSubtree(const tree::Judge& judge, const tree::Tree& tree,
                    const std::shared_ptr<vh::fs::model::Entry>& entry, const SubtreeChange change,
                    const std::filesystem::path& to = {}) {
    if (!entry) return;
    const auto node = cache_tree::nodeOf(*entry);
    if (change == SubtreeChange::Delete) {
        if (!tree::mayDelete(tree, judge, node))
            throw Denied("Permission denied: this folder holds something your account may not delete");
        return;
    }
    const bool isMove = change == SubtreeChange::Move;
    const auto destination = cache_tree::pathOf(to);
    const bool sameFolder = parentFolder(entry->path) == parentFolder(to);
    auto renaming = judge;
    if (isMove)
        renaming.allows = [allows = judge.allows](const FsAction action, const std::string& path, const bool exists,
                                                  const bool isDirectory) {
            return allows(action == FsAction::Rename ? FsAction::Move : action, path, exists, isDirectory);
        };
    const bool allowed =
        sameFolder
            ? tree::mayRename(tree, renaming, node, destination)
            : tree::allBelowAllow(tree, judge, node, isMove ? FsAction::Move : FsAction::Rename) &&
                  tree::opensNothing(tree, judge, node, destination) &&
                  tree::allBelowPlaceable(tree, judge, node, destination);
    if (!allowed)
        throw Denied(std::string("Permission denied: your account may not ") + (isMove ? "move" : "rename") +
                     " this, or something it holds, to the new path");
}

// A move/rename/copy whose source or destination folder is missing is a typed not_found (the FUSE equivalent is
// ENOENT), checked after the source permission so nothing is revealed to a caller without it. Before, the engine
// threw an untyped "Failed to rename" error (found by the integration engine, tools/harness).
void requireTransferEndpoints(const EnginePtr& engine, const std::filesystem::path& from,
                              const std::filesystem::path& to) {
    if (!existsAt(engine, from)) throw NotFound("source does not exist: " + from.string());
    auto parent = to.parent_path();
    if (parent.empty()) parent = "/";
    if (!folderAt(engine, parent)) throw NotFound("destination folder does not exist: " + parent.string());
}

// What a copy writes, judged as a whole before anything is written (vh::fs::CopyAuthorizer, against the entries the
// copy found): Copy, Read (a file) and Lookup on the copied entry and everything below it, each creatable at its new
// path, and nothing the caller may not list or read where it is readable at the copy (tree::mayCopy over those
// entries). An entry below that the caller may not see is refused as one it may not copy, never "not found" (which
// would say the folder holds something hidden).
vh::fs::CopyAuthorizer copyAuthorizer(const Actor& actor, const EnginePtr& engine) {
    return [actor, engine](const std::vector<std::shared_ptr<vh::fs::model::Entry>>& sources,
                           const std::filesystem::path& destinationFuse) {
        if (sources.empty() || !sources.front()) return;
        std::vector<tree::Node> nodes;
        nodes.reserve(sources.size());
        for (const auto& source : sources)
            if (source) nodes.push_back(cache_tree::nodeOf(*source));
        const auto& top = nodes.front();
        tree::Tree copied;
        copied.at = [&](const std::string& path) -> std::optional<tree::Node> {
            for (const auto& n : nodes)
                if (n.path == path) return n;
            return std::nullopt;
        };
        copied.children = [&](const tree::Node& folder) {
            std::vector<tree::Node> out;
            for (const auto& n : nodes)
                if (n.path != folder.path && parentFolder(n.path).string() == folder.path) out.push_back(n);
            return out;
        };
        copied.below = [&](const tree::Node& folder) {
            std::vector<tree::Node> out;
            const auto prefix = folder.path == "/" ? folder.path : folder.path + "/";
            for (const auto& n : nodes)
                if (n.path != folder.path && n.path.starts_with(prefix)) out.push_back(n);
            return out;
        };
        const auto destination = cache_tree::pathOf(engine->fusePathToVaultPath(destinationFuse));
        if (!tree::mayCopy(copied, judgeFor(actor, engine), top, destination))
            throw Denied("Permission denied: your account may not copy this, or something it holds, to the new path");
    };
}

// The engine reports a taken destination (EEXIST) and a folder moved or copied into itself (EINVAL) with the same
// untyped error as a fault. Once it has failed (nothing changed), tell those refusals apart and rethrow them typed,
// with the engine's text unchanged; anything else (an ops refusal from the copy authorizer included) as it was.
[[noreturn]] void rethrowTransferRefusal(const EnginePtr& engine, const std::filesystem::path& from,
                                         const std::filesystem::path& to, const std::exception& e) {
    if (dynamic_cast<const Error*>(&e)) throw;
    const auto source = from.lexically_normal().string();
    const auto destination = to.lexically_normal().string();
    if (destination != source && existsAt(engine, to)) throw Conflict(e.what());
    if (destination.starts_with(source.ends_with('/') ? source : source + "/")) throw Invalid(e.what());
    throw;
}

enum class Transfer { Move, Rename };

void transfer(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& from,
              const std::filesystem::path& to, const Transfer kind, const bool replaceSubmitted) {
    requireActor(actor);
    const bool isMove = kind == Transfer::Move;
    const auto engine = engineFor(vaultId);

    require(actor, engine, from, isMove ? FsAction::Move : FsAction::Rename,
            isMove ? "Permission denied: User does not have move permission for the source path in the vault"
                   : "Permission denied: User does not have rename permission for the source path in the vault");
    const auto& cache = vh::runtime::Deps::get().fsCache;
    const auto judge = judgeFor(actor, engine);
    const auto tree = cache_tree::over(engine);
    const auto change = isMove ? SubtreeChange::Move : SubtreeChange::Rename;
    requireSubtree(judge, tree, cache->getEntry(engine->vaultPathToFusePath(from)), change, to);
    vh::mirror::access::requireWritable(engine->vault->id, isMove ? "fs.entry.move" : "fs.entry.rename");  // mirror gate
    vh::mirror::submit::Local pending(actor, vaultId, isMove ? "move" : "rename");
    requireCreateAtDestination(actor, engine, from, to);
    requireTransferEndpoints(engine, from, to);
    // A submitted FUSE replacement authorizes the source and destination before removing either entry.
    if (replaceSubmitted && PeerSubmission::current() && from != to && existsAt(engine, to))
        remove(actor, vaultId, to);
    if (pending.active() && existsAt(engine, to)) throw Conflict("already exists: " + to.string());
    pending.on(from, true);   // a folder re-stamps what is under it
    pending.into(to);

    const auto entryId = entryIdAt(engine, from);
    auto operation = startOperation(engine, from, to, actor->id,
                                    isMove ? SyncOperation::Op::Move : SyncOperation::Op::Rename);
    try {
        // Checked again under the lock the move holds, against the tree as it moves it (vh::fs::ChangeAuthorizer).
        const auto authorize = [&] {
            requireSubtree(judge, tree, cache->getEntry(engine->vaultPathToFusePath(from)), change, to);
        };
        pending.run([&] {
            if (isMove) engine->move(from, to, actor, authorize);
            else engine->rename(from, to, actor, authorize);
        });
        finishOperation(operation, SyncOperation::Status::Success);
        auditFs(actor, engine, isMove ? "fs.move" : "fs.rename", isMove ? "moved" : "renamed", entryId);
    } catch (const std::exception& e) {
        finishOperation(operation, SyncOperation::Status::Failed, diag::failureOf(e, diag::Stage::Transfer));
        rethrowTransferRefusal(engine, from, to, e);
    }
    syncSoon(vaultId);
}

}

void mkdir(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path) {
    requireActor(actor);
    const auto engine = engineFor(vaultId);

    require(actor, engine, path, FsAction::Touch,
            "Permission denied: User does not have create-directory permission for this path in the vault");
    vh::mirror::access::requireWritable(engine->vault->id, "fs.dir.create");  // mirror gate
    vh::mirror::submit::Local pending(actor, vaultId, "mkdir");

    // The engine refuses both with one untyped error; tell them apart first (same text) so the answer is typed.
    if (existsAt(engine, path)) throw Conflict("Failed to create directory: " + path.string());
    if (const auto parent = path.parent_path(); !parent.empty() && !folderAt(engine, parent))
        throw NotFound("Failed to create directory: " + path.string());

    (void)pending.creates(path);
    pending.run([&] { engine->mkdir(path, actor); });
    auditFs(actor, engine, "fs.mkdir", "created folder", entryIdAt(engine, path));
    syncSoon(vaultId);
}

void move(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& from,
          const std::filesystem::path& to, const bool replaceSubmitted) {
    transfer(actor, vaultId, from, to, Transfer::Move, replaceSubmitted);
}

void rename(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& from,
            const std::filesystem::path& to, const bool replaceSubmitted) {
    transfer(actor, vaultId, from, to, Transfer::Rename, replaceSubmitted);
}

void copy(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& from,
          const std::filesystem::path& to) {
    requireActor(actor);
    const auto engine = engineFor(vaultId);

    require(actor, engine, from, FsAction::Copy,
            "Permission denied: User does not have copy permission for the source path in the vault");
    vh::mirror::access::requireWritable(engine->vault->id, "fs.entry.copy");  // mirror gate
    vh::mirror::submit::Local pending(actor, vaultId, "copy");
    requireTransferEndpoints(engine, from, to);

    // On a mirror a copy is the core's to make: its new entries come back in the log with the core's uids.
    if (pending.active()) {
        if (existsAt(engine, to)) throw Conflict("already exists: " + to.string());
        pending.on(from, false);
        pending.into(to);
        pending.submitOnly();
        pending.run([] {});
        return;
    }

    auto operation = startOperation(engine, from, to, actor->id, SyncOperation::Op::Copy);
    try {
        engine->copy(from, to, actor->id, copyAuthorizer(actor, engine));
        finishOperation(operation, SyncOperation::Status::Success);
        auditFs(actor, engine, "fs.copy", "copied", entryIdAt(engine, from),
                {{"copy_entry_id", entryIdAt(engine, to).value_or(0)}});
    } catch (const std::exception& e) {
        finishOperation(operation, SyncOperation::Status::Failed, diag::failureOf(e, diag::Stage::Transfer));
        rethrowTransferRefusal(engine, from, to, e);
    }
    syncSoon(vaultId);
}

void checkDuplicate(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& from,
                    const std::filesystem::path& to) {
    requireActor(actor);
    if (!from.is_absolute() || !to.is_absolute() || !from.has_filename() || !to.has_filename() ||
        from != from.lexically_normal() || to != to.lexically_normal() || from == to ||
        from.parent_path() != to.parent_path())
        throw Invalid("A duplicate needs a new name in the same folder");
    const auto engine = engineFor(vaultId);
    require(actor, engine, from.parent_path(), FsAction::List, "Your account cannot list this folder");
    require(actor, engine, from, FsAction::Lookup, "Your account cannot access this item");
    require(actor, engine, from, FsAction::Copy, "Your account cannot copy this item");
    vh::mirror::access::requireWritable(vaultId, "duplicate");
    requireTransferEndpoints(engine, from, to);

    try {
        engine->copy(from, to, actor->id, copyAuthorizer(actor, engine), true);
    } catch (const Denied&) {
        throw Denied("Your account cannot copy the whole item or create its duplicate here");
    } catch (const std::exception& e) {
        rethrowTransferRefusal(engine, from, to, e);
    }
}

void remove(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const RemoveFolder folder) {
    requireActor(actor);
    if (actor->id == 0) throw Denied("not authenticated");
    const auto engine = engineFor(vaultId);

    require(actor, engine, path, FsAction::Delete,
            "Permission denied: User does not have delete permission for this path in the vault");
    // Delete, and Lookup, on everything a folder holds. Where the answer could depend on what is in it (a path rule
    // reaches it, or its kinds are refused), checked again under the lock the removal then holds to its end
    // (vh::fs::ChangeAuthorizer); otherwise no entry added meanwhile could change it, and the removal locks nothing.
    // A folder removed only if empty is checked for that under the lock too: anything the caller sees there is
    // NotEmpty, anything else refused as any refusal (it would otherwise say the folder holds something hidden).
    const auto& cache = vh::runtime::Deps::get().fsCache;
    const auto judge = judgeFor(actor, engine);
    const auto tree = cache_tree::over(engine);
    const auto entry = cache->getEntry(engine->vaultPathToFusePath(path));
    requireSubtree(judge, tree, entry, SubtreeChange::Delete);
    const bool onlyIfEmpty = folder == RemoveFolder::OnlyIfEmpty && entry && entry->isDirectory();
    std::function<void()> authorize;
    if (onlyIfEmpty || (entry && entry->isDirectory() &&
                        !tree::settledByKind(judge, cache_tree::nodeOf(*entry), FsAction::Delete)))
        authorize = [&] {
            const auto now = cache->getEntry(engine->vaultPathToFusePath(path));
            if (onlyIfEmpty && now && !cache->listDir(now->id, false).empty()) {
                if (!tree::visibleChildren(tree, judge, cache_tree::nodeOf(*now)).empty())
                    throw NotEmpty("the folder is not empty: " + path.string());
                throw Denied("Permission denied: User does not have delete permission for this path in the vault");
            }
            requireSubtree(judge, tree, now, SubtreeChange::Delete);
        };
    vh::mirror::access::requireWritable(engine->vault->id, "fs.entry.delete");  // mirror gate
    // An upload's staging file is this server's scratch on a mirror (vh::fs::isUploadStagingName): never a change.
    const bool staging = vh::fs::isUploadStagingName(path.filename().string());
    const vh::mirror::submit::Scratch scratch(staging ? vaultId : 0);
    vh::mirror::submit::Local pending(actor, staging ? 0 : vaultId, "remove");

    const auto removedId = entryIdAt(engine, path);
    pending.on(path, true);
    pending.run([&] { engine->remove(path, actor->id, authorize); });
    auditFs(actor, engine, "fs.delete", "deleted", removedId);
    syncSoon(vaultId);
}

EnginePtr authorizeUpload(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path) {
    requireActor(actor);
    auto engine = engineFor(vaultId, "Unknown storage engine");
    require(actor, engine, path, FsAction::Write,
            "Permission denied: User does not have upload permission for this path in the vault");
    vh::mirror::access::requireWritable(engine->vault->id, "fs.upload");  // mirror gate
    return engine;
}

void commitStaged(const Actor& actor, const StagedCommit& commit) {
    const auto engine = authorizeUpload(actor, commit.vault_id, commit.path);
    if (const auto err = vh::fs::Filesystem::rename(engine->vaultPathToFusePath(commit.staged),
                                                    engine->vaultPathToFusePath(commit.path), actor, engine);
        err)
        throw std::runtime_error(std::string("Failed to move uploaded file to final location: ") +
                                 std::strerror(err));
}

Access check(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path,
             const vh::rbac::permission::vault::FilesystemAction action) {
    requireActor(actor);
    const auto engine = engineFor(vaultId);
    try {
        require(actor, engine, path, action, "denied");
        return Access::Allowed;
    } catch (const NotFound&) {
        return Access::Missing;
    } catch (const Denied&) {
        return Access::Denied;
    }
}

void setAttributes(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path,
                   const Attributes& attrs) {
    requireActor(actor);
    const auto engine = engineFor(vaultId);
    require(actor, engine, path, FsAction::Write,
            "Permission denied: User does not have write permission for this path in the vault");
    vh::mirror::access::requireWritable(engine->vault->id, "a setattr");  // mirror gate
    // An upload's staging file is this server's scratch on a mirror (vh::fs::isUploadStagingName): never a change.
    const bool staging = vh::fs::isUploadStagingName(path.filename().string());
    const vh::mirror::submit::Scratch scratch(staging ? vaultId : 0);
    vh::mirror::submit::Local pending(actor, staging ? 0 : vaultId, "setattr");

    const auto& cache = vh::runtime::Deps::get().fsCache;
    const auto entry = cache->getEntry(engine->vaultPathToFusePath(path));
    if (!entry) throw NotFound("no such entry: " + path.string());

    const bool ownerChanges = (attrs.owner_uid && attrs.owner_uid != entry->owner_uid) ||
                              (attrs.group_gid && attrs.group_gid != entry->group_gid);
    if (ownerChanges && !actor->isSuperAdmin())
        throw Denied("Permission denied: only a super admin may change an entry's owner or group");
    // An owner is a Linux account of the host that holds the copy: on a mirror it is the core's, never changed here.
    if (ownerChanges && pending.active())
        throw Denied("Permission denied: an entry's owner on a mirrored vault is its core server's");

    const vh::db::query::fs::Entry::Attributes rowAttrs{.mode = attrs.mode, .owner_uid = attrs.owner_uid,
                                                       .group_gid = attrs.group_gid, .mtime_us = attrs.mtime_us};
    if (pending.active()) {
        pending.on(path, false);
        if (attrs.mode) pending.arg("mode", *attrs.mode);
        if (attrs.mtime_us) pending.arg("mtime_us", *attrs.mtime_us);
    }
    bool changed = true;
    pending.run([&] { changed = vh::db::query::fs::Entry::setAttributes(entry->id, rowAttrs, actor->id); });
    if (!changed) throw NotFound("no such entry: " + path.string());

    // The cache answers getattr: the row as it is now, replacing the cached entry (a reader holding the old one keeps
    // it whole).
    if (const auto fresh = vh::db::query::fs::Entry::getFSEntryById(entry->id)) cache->cacheEntry(fresh);

    if (ownerChanges)
        auditFs(actor, engine, "fs.chown", "changed the owner of", entry->id,
                {{"owner_uid", attrs.owner_uid ? nlohmann::json(*attrs.owner_uid) : nlohmann::json(nullptr)},
                 {"group_gid", attrs.group_gid ? nlohmann::json(*attrs.group_gid) : nlohmann::json(nullptr)}});
}

namespace {

// commitSealed and commitPlaintext: one path, the content filled in by `content`.
std::shared_ptr<vh::fs::model::File> commitContent(const Actor& actor, const uint32_t vaultId,
                                                   const std::filesystem::path& path,
                                                   const std::optional<std::string>& base,
                                                   const std::function<void(vh::fs::NewFileContext&)>& content,
                                                   const std::string& auditAction) {
    const auto engine = engineFor(vaultId);
    const bool replace = base.has_value();
    try {
        require(actor, engine, path, replace ? FsAction::Overwrite : FsAction::Write,
                replace ? "Permission denied: User does not have overwrite permission for this path in the vault"
                        : "Permission denied: User does not have upload permission for this path in the vault");
    } catch (const NotFound&) {
        // A replacement of a file that is gone, to a caller who may know it is: the base moved on (as below).
        throw ContentConflict("The file no longer exists: " + path.string());
    }
    vh::mirror::access::requireWritable(engine->vault->id, auditAction);  // mirror gate

    const auto parent = parentFolder(path);
    if (!folderAt(engine, parent)) throw NotFound("destination folder does not exist: " + parent.string());

    const auto fusePath = engine->vaultPathToFusePath(path);
    const auto existing = vh::runtime::Deps::get().fsCache->getEntry(fusePath);
    // Creates of one path commit one at a time, with the HTTP lanes' creates too (same key): the second finds the
    // first's file and is refused, instead of both taking the new-file branch of Filesystem::createFile.
    std::optional<vh::protocols::http::upload::CreateClaim> claim;
    if (!replace) {
        claim.emplace(std::to_string(vaultId) + ":" + path.string());
        if (!claim->held() || existing) throw Conflict("already exists: " + path.string());
    } else {
        if (!existing) throw ContentConflict("The file no longer exists: " + path.string());
        if (!std::dynamic_pointer_cast<vh::fs::model::File>(existing))
            throw Conflict("not a file: " + path.string());
    }

    // overwrite with expected_source_id: a create is "only if nothing is there", a replacement a compare-and-swap.
    vh::fs::NewFileContext ctx{.path = path,
                               .fuse_path = fusePath,
                               .engine = engine,
                               .user = actor,
                               .overwrite = true,
                               .expected_source_id = replace ? *base : std::string{}};
    content(ctx);
    std::shared_ptr<vh::fs::model::File> committed;
    try {
        committed = vh::fs::Filesystem::createFile(ctx);
    } catch (const vh::fs::ContentConflict& e) {
        if (replace) throw ContentConflict(e.what());
        throw Conflict("already exists: " + path.string());
    } catch (const std::filesystem::filesystem_error& e) {
        if (e.code() == std::errc::file_exists) throw Conflict("not a file: " + path.string());
        if (e.code() == std::errc::no_such_file_or_directory)
            throw NotFound("destination folder does not exist: " + parent.string());
        throw;
    }
    if (!committed) throw std::runtime_error("The commit produced no file: " + path.string());

    auditFs(actor, engine, auditAction, replace ? "replaced" : "created", committed->id, {{"replaced", replace}});
    syncSoon(vaultId);
    return committed;
}

}

std::shared_ptr<vh::fs::model::File> commitSealed(const Actor& actor, const SealedCommit& commit) {
    requireActor(actor);
    if (!commit.sealed) throw Invalid("a sealed commit needs its sealed content");
    const auto& path = commit.path;
    if (path.empty() || !path.has_filename() || path.lexically_normal() == "/")
        throw Invalid("a sealed commit needs a file path: " + path.string());
    return commitContent(actor, commit.vault_id, path, commit.base,
                         [&](vh::fs::NewFileContext& ctx) { ctx.sealed = commit.sealed; }, "fs.commit");
}

std::shared_ptr<vh::fs::model::File> commitPlaintext(const Actor& actor, const PlaintextCommit& write) {
    requireActor(actor);
    const auto& path = write.path;
    if (path.empty() || !path.has_filename() || path.lexically_normal() == "/")
        throw Invalid("a file write needs a file path: " + path.string());
    return commitContent(actor, write.vault_id, path, write.base,
                         [&](vh::fs::NewFileContext& ctx) { ctx.buffer = write.bytes; }, "fs.write");
}

}
