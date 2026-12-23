#include "vault/Remotes.hpp"

#include "db/query/cloud/Storage.hpp"
#include "db/query/recovery/Generation.hpp"
#include "db/query/recovery/Policy.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/vault/APIKey.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/ReadGrants.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "db/query/vault/RemoteDetach.hpp"
#include "db/query/vault/Vault.hpp"
#include "recovery/Model.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "storage/upstream/Guard.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/vault_manifest/Replicas.hpp"
#include "vault/RemoteAttach.hpp"
#include "vault/RemoteDetach.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <charconv>
#include <memory>
#include <optional>

namespace vh::vault::remotes {

namespace {

// The bucket names of these providers are unique across accounts, so another account's key reaches the same bucket.
bool globalBucketNames(const std::string& provider) { return provider == "aws-s3" || provider == "backblaze-b2"; }

bool sameBucket(const storage::upstream::BucketIdentity& a, const storage::upstream::BucketIdentity& b) {
    if (a.provider != b.provider || a.bucket != b.bucket) return false;
    // An account that isn't known yet could be the other one's: taken as the same bucket.
    return globalBucketNames(a.provider) || !a.account_ref || !b.account_ref || *a.account_ref == *b.account_ref;
}

std::string namesOf(const std::vector<const model::VaultRemote*>& remotes) {
    std::string out;
    for (const auto* r : remotes) out += (out.empty() ? "" : ", ") + fmt::format("{} (bucket {})", r->name, r->bucket);
    return out;
}

std::vector<const model::VaultRemote*> remotesOf(const model::S3Vault& vault) {
    std::vector<const model::VaultRemote*> out;
    for (const auto& r : vault.remotes) out.push_back(&r);
    return out;
}

[[noreturn]] void refuseUnnamedAmong(const uint32_t vaultId, const std::vector<const model::VaultRemote*>& among,
                                     const std::string_view hint) {
    throw ops::Refused("remote_required", fmt::format("vault {} has several remotes: {}. {}", vaultId, namesOf(among), hint));
}

constexpr std::string_view kNameOne = "Name one (--remote)";

const model::VaultRemote& named(const model::S3Vault& vault, const Selector& which) {
    std::string shown;
    if (const auto* id = std::get_if<uint32_t>(&which)) {
        for (const auto& r : vault.remotes)
            if (r.id == *id) return r;
        shown = std::to_string(*id);
    } else {
        const auto& text = std::get<std::string>(which);
        for (const auto& r : vault.remotes)
            if (r.name == text) return r;
        uint32_t number{};
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
        if (error == std::errc{} && end == text.data() + text.size())
            for (const auto& r : vault.remotes)
                if (r.id == number) return r;
        std::vector<const model::VaultRemote*> same;
        for (const auto& r : vault.remotes)
            if (r.bucket == text) same.push_back(&r);
        if (same.size() == 1) return *same.front();
        if (same.size() > 1) refuseUnnamedAmong(vault.id, same, "Name one, not the bucket (--remote)");
        shown = text;
    }
    throw ops::Refused("remote_not_found", fmt::format("vault {} has no remote '{}'; it has: {}", vault.id, shown,
                                                       namesOf(remotesOf(vault))));
}

const storage::Remote& ofEngine(const storage::CloudEngine& engine, const uint32_t remoteId) {
    for (const auto& remote : engine.remotes())
        if (remote->ref().id == remoteId) return *remote;
    throw ops::Conflict("the vault's remotes just changed; try again");
}

}

Several::Several(const uint32_t vaultId, const std::string_view what)
    : ops::Refused(std::string(kSeveralCode),
                   fmt::format("vault {} has several remotes: {} works with one bucket only", vaultId, what)) {}

void requireAtMostOne(const uint32_t vaultId, const std::size_t count, const std::string_view what) {
    if (count > 1) throw Several(vaultId, what);
}

void requireSingle(const model::Vault& vault, const std::string_view what) {
    if (const auto* s3 = dynamic_cast<const model::S3Vault*>(&vault)) requireAtMostOne(vault.id, s3->remotes.size(), what);
}

void requireSingle(const uint32_t vaultId, const std::string_view what) {
    requireAtMostOne(vaultId, db::query::vault::Remote::list(vaultId).size(), what);
}

bool several(const uint32_t vaultId) { return db::query::vault::Remote::list(vaultId).size() > 1; }

const model::VaultRemote& resolve(const model::S3Vault& vault, const Selector& which) {
    if (vault.remotes.empty()) throw ops::Invalid("vault " + std::to_string(vault.id) + " has no remote");
    if (!std::holds_alternative<std::monostate>(which)) return named(vault, which);
    if (vault.remotes.size() > 1) refuseUnnamed(vault, kNameOne);
    return vault.remotes.front();
}

const storage::Remote& resolve(const storage::CloudEngine& engine, const Selector& which) {
    return ofEngine(engine, resolve(*engine.s3Vault(), which).id);
}

const storage::Remote& resolveForTiers(const storage::CloudEngine& engine, const Selector& which) {
    if (!std::holds_alternative<std::monostate>(which) || engine.remotes().size() < 2) return resolve(engine, which);
    const storage::Remote* only = nullptr;
    std::vector<const model::VaultRemote*> tiered;
    for (const auto& remote : engine.remotes()) {
        if (!remote->providerProfile() || remote->providerProfile()->storageTiers().empty()) continue;
        only = remote.get();
        tiered.push_back(&remote->row());
    }
    if (tiered.empty()) throw ops::Invalid("none of the vault's remotes has storage tiers");
    if (tiered.size() > 1) refuseUnnamedAmong(engine.vault->id, tiered, kNameOne);
    return *only;
}

void refuseUnnamed(const model::S3Vault& vault, const std::string_view hint) {
    refuseUnnamedAmong(vault.id, remotesOf(vault), hint);
}

bool policyAllowsSeveral(const sync::model::Policy& policy) {
    using Remote = sync::model::RemotePolicy;
    const auto* remote = dynamic_cast<const Remote*>(&policy);
    return !remote || remote->strategy != Remote::Strategy::Mirror ||
           remote->conflict_policy == Remote::ConflictPolicy::KeepLocal;
}

std::vector<Blocker> addBlockers(const uint32_t vaultId) {
    using KeyQ = db::query::vault::Key;
    using Detach = db::query::vault::RemoteDetach;
    std::vector<Blocker> out;
    const auto s3 = std::dynamic_pointer_cast<model::S3Vault>(db::query::vault::Vault::getVault(vaultId));
    if (!s3 || s3->remotes.empty()) {
        out.push_back({"no_remote", "the vault has no remote yet: its first one is attached (vh vault remote attach)"});
        return out;
    }
    if (s3->storage_layout != model::StorageLayout::OpaqueV1 || !s3->encrypt_upstream)
        out.push_back({"layout_not_opaque", "only an encrypted vault with opaque object names can have several remotes; "
                                            "migrate its bucket layout first (vh vault migrate-layout)"});
    if (s3->remotes.size() >= kMaxRemotes)
        out.push_back({"too_many_remotes", fmt::format("the vault has {} remotes already, the most there may be",
                                                       s3->remotes.size())});

    if (const auto policy = db::query::sync::Policy::getSync(vaultId); policy && !policyAllowsSeveral(*policy))
        out.push_back({"mirror_not_local", "a mirror vault can have several remotes only with the conflict policy "
                                           "keep_local"});

    if (KeyQ::keyRotationInProgress(vaultId))
        out.push_back({"key_rotation_running", "a key rotation of the vault is in progress"});
    if (KeyQ::runningSalvage(vaultId)) out.push_back({"key_salvage_running", "a key salvage of the vault is running"});
    if (Detach::layoutMigrationRunning(vaultId))
        out.push_back({"layout_migration_running", "a bucket layout migration of the vault has not completed"});
    if (const auto attach = db::query::vault::RemoteAttach::get(vaultId); attach && remote::running(attach->state))
        out.push_back({"attach_running", "a remote attach of the vault is still finishing"});
    if (remote::detach::inProgress(vaultId))
        out.push_back({"detach_running", "the vault is being detached from its remote, or one of its remotes is being removed"});

    if (sync::replicas::replicated(vaultId))
        out.push_back({"vault_replicated", "other servers write to the vault's bucket; only a vault this server alone "
                                           "writes can have several remotes"});
    if (Detach::eventSubscriptionActive(vaultId))
        out.push_back({"event_sync_active", "the vault has event-driven sync on its bucket; turn it off first (vault "
                                            "settings, or vh upstream events)"});
    if (db::query::recovery::Policy::get(vaultId).mode == ::vh::recovery::Mode::ProviderVersioning)
        out.push_back({"provider_versioning", "the vault's file recovery uses its bucket's object versions; choose local "
                                              "snapshots or none first (vh vault recovery)"});
    if (!db::query::recovery::Generation::listPending(vaultId, 1).empty())
        out.push_back({"version_backlog", "earlier versions of the vault's files are still waiting to be sent to its "
                                          "bucket"});
    if (db::query::cloud::CloudStorage::managed(vaultId))
        out.push_back({"managed_storage", "the vault's storage is managed by Vaulthalla Cloud"});
    if (db::query::vault::ReadGrants::liveCount(vaultId))
        out.push_back({"read_grants", "the vault has read grants on its bucket; revoke them first"});
    if (const auto open = Detach::openConflicts(vaultId))
        out.push_back({"sync_conflicts_open", fmt::format("the vault has {} open sync conflict(s); resolve them first",
                                                          open)});
    return out;
}

void requireAddable(const uint32_t vaultId, const model::APIKey& key, const std::string& bucket) {
    if (const auto blockers = addBlockers(vaultId); !blockers.empty())
        throw ops::Refused(blockers.front().code, blockers.front().text);

    const auto identity = storage::upstream::identityFor(key, bucket);
    if (storage::upstream::guard::isProtected(identity))
        throw ops::Refused("bucket_protected", "bucket '" + bucket + "' has a protection lock; unprotect it to use it");
    for (const auto& [holder, keyId] : db::query::vault::Remote::holdersOf(bucket)) {
        const auto held = db::query::vault::APIKey::getAPIKey(keyId);
        if (keyId != key.id && held && !sameBucket(identity, storage::upstream::identityFor(*held, bucket))) continue;
        throw ops::Refused("bucket_in_use", holder == vaultId
                                                ? "bucket '" + bucket + "' is one of the vault's remotes already"
                                                : fmt::format("bucket '{}' is already the storage of vault {}", bucket,
                                                              holder));
    }
}

}
