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
#include "storage/upstream/Guard.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/vault_manifest/Replicas.hpp"
#include "vault/RemoteAttach.hpp"
#include "vault/RemoteDetach.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>

#include <algorithm>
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
    if (remote::detach::inProgress(vaultId)) out.push_back({"detach_running", "the vault is being detached from its remote"});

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
