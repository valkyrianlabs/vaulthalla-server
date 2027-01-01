#include "mirror/start/Guard.hpp"
#include "vault/Remotes.hpp"
#include "ops/Hybrid.hpp"
#include "ops/Vaults.hpp"
#include "mirror/access/Access.hpp"
#include "ops/CloudStorage.hpp"
#include "ops/PeerPolicy.hpp"
#include "ops/Pricing.hpp"
#include "audit/Trail.hpp"
#include "db/query/mirror/Detach.hpp"
#include "mirror/leave/Leave.hpp"
#include "sync/vault_manifest/Replicas.hpp"
#include "db/query/sync/ManifestApply.hpp"
#include "ops/VaultRemote.hpp"
#include "ops/VaultSettings.hpp"
#include "auth/stepup/StepUp.hpp"
#include "mirror/opaque/Teardown.hpp"
#include "vault/opaque/Gate.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "auth/identity/Gate.hpp"

#include "ops/Users.hpp"

#include "config/Registry.hpp"
#include "config/util.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/identities/User.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/upstream/Bucket.hpp"
#include "db/query/vault/APIKey.hpp"
#include "db/query/vault/Deletion.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/Vault.hpp"
#include "db/query/vault/Waiver.hpp"
#include "rbac/identities/Group.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "rbac/Mirrored.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "storage/BucketCapability.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/provider/Registry.hpp"

#include <vl/keykit/uid.hpp>
#include "storage/upstream/Guard.hpp"
#include "storage/upstream/Names.hpp"
#include "sync/Controller.hpp"
#include "sync/model/LocalPolicy.hpp"
#include "sync/model/Policy.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Waiver.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/Retention.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/Deletion.hpp"
#include "vault/model/Key.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/terms/waiver.hpp"

#include <nlohmann/json.hpp>
#include <paths.h>

#include <algorithm>
#include <cctype>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace vh::ops::vaults {

namespace {

using vault::model::S3Vault;
using vault::model::VaultType;
using VaultPerm = rbac::permission::admin::VaultPermissions;
using KeyPerm = rbac::permission::admin::keys::APIPermissions;
using SyncConfigPerm = rbac::permission::vault::sync::SyncConfigPermissions;
using SyncActionPerm = rbac::permission::vault::sync::SyncActionPermissions;

bool canOnVault(const Actor& actor, const VaultPerm permission, const unsigned int vaultId) {
    return rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = permission, .vault_id = vaultId});
}

void requireValidBucket(const std::string& bucket) {
    std::string why;
    if (!storage::upstream::validBucketName(bucket, why)) throw Invalid("invalid bucket name '" + bucket + "': " + why);
}

bool canCreateFor(const Actor& actor, const unsigned int ownerId) {
    return rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = VaultPerm::Create, .target_user_id = ownerId});
}

void requireConsume(const Actor& actor, const unsigned int keyId) {
    if (!db::query::vault::APIKey::getAPIKey(keyId)) throw NotFound("API key not found: " + std::to_string(keyId));
    if (!rbac::resolver::Admin::has<KeyPerm>({.user = actor, .permission = KeyPerm::Consume, .api_key_id = keyId}))
        throw Denied("you do not have permission to use api-key " + std::to_string(keyId) + " for this vault");
}

// A protected upstream bucket (#237) can never become a vault's storage. The lock is keyed to the bucket's identity
// (an AWS key whose account isn't resolved yet matches any lock on the name: fail closed).
void requireBucketUnprotected(const unsigned int keyId, const std::string& bucket) {
    const auto key = db::query::vault::APIKey::getAPIKey(keyId);
    if (!key) throw NotFound("API key not found: " + std::to_string(keyId));
    if (storage::upstream::guard::isProtected(storage::upstream::identityFor(*key, bucket)))
        throw Denied("bucket '" + bucket + "' is protected: it can't be used as vault storage until it is unprotected");
}

VaultPtr requireVault(const unsigned int vaultId) {
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    auto vault = runtime::Deps::get().storageManager->getVault(vaultId);
    if (!vault) throw NotFound("vault not found: " + std::to_string(vaultId));
    return vault;
}

// As stored. requireVault's is the engine's copy, which keeps the state its remotes had when it was loaded.
VaultPtr storedVault(const unsigned int vaultId) {
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    auto vault = db::query::vault::Vault::getVault(vaultId);
    if (!vault) throw NotFound("vault not found: " + std::to_string(vaultId));
    return vault;
}

// Copies the vault so a patch never mutates the engine's live object before it is persisted.
VaultPtr copyOf(const VaultPtr& vault) {
    if (vault->type == VaultType::S3) return std::make_shared<S3Vault>(*std::static_pointer_cast<S3Vault>(vault));
    return std::make_shared<vault::model::Vault>(*vault);
}

std::optional<std::string> normalizedTier(const unsigned int keyId, const std::optional<std::string>& requested) {
    const auto key = db::query::vault::APIKey::getAPIKey(keyId);
    if (!key) throw NotFound("API key not found: " + std::to_string(keyId));
    const auto tier = storage::s3::provider::resolve(key->provider)->normalizeStorageTier(requested);
    if (!tier.ok) throw Invalid(tier.error);
    return tier.normalized_id;
}

// A replicated vault refuses the strategies that let this server alone decide what is in the bucket, the other writers' objects
// included (design/cloud/mirrors.md).
void refuseSoleWriterOnReplica(const unsigned int vaultId, const SyncPatch& patch) {
    if (!patch.strategy) return;
    bool alone = false;
    try {
        alone = sync::model::RemotePolicy::soleWriter(sync::model::strategyFromString(*patch.strategy));
    } catch (const std::exception&) {
        return;   // applySync says why
    }
    if (alone)
        sync::replicas::refuseIfReplicated(vaultId, "the sync strategy " + *patch.strategy,
                                           "use mirror or cache: with " + *patch.strategy + " one server alone decides what is in the bucket");
}

void applySync(sync::model::Policy& policy, const VaultType type, const SyncPatch& patch) {
    try {
        if (patch.interval) policy.interval = *patch.interval;
        if (patch.enabled) policy.enabled = *patch.enabled;
        if (type == VaultType::Local) {
            if (patch.strategy || patch.max_remote_index_age || patch.list_every || patch.s3_budget_preset || !patch.s3_budget.empty())
                throw Invalid("sync strategy, remote index age, listing interval and S3 request budgets only apply to S3 vaults");
            if (patch.conflict_policy)
                dynamic_cast<sync::model::LocalPolicy&>(policy).conflict_policy =
                    sync::model::fsConflictPolicyFromString(*patch.conflict_policy);
        } else {
            auto& remote = dynamic_cast<sync::model::RemotePolicy&>(policy);
            if (patch.strategy) remote.strategy = sync::model::strategyFromString(*patch.strategy);
            if (patch.conflict_policy)
                remote.conflict_policy = sync::model::rsConflictPolicyFromString(*patch.conflict_policy);
            if (patch.list_every) remote.list_every = *patch.list_every;
            if (patch.max_remote_index_age) remote.max_remote_index_age = *patch.max_remote_index_age;
            if (patch.s3_budget_preset)
                remote.s3_request_budget = sync::model::s3RequestBudgetForPreset(
                    sync::model::s3BudgetPresetFromString(*patch.s3_budget_preset));
            auto& b = remote.s3_request_budget;
            const auto& p = patch.s3_budget;
            if (p.list) b.max_list_requests = *p.list;
            if (p.head) b.max_head_requests = *p.head;
            if (p.get) b.max_get_requests = *p.get;
            if (p.put) b.max_put_requests = *p.put;
            if (p.copy) b.max_copy_requests = *p.copy;
            if (p.del) b.max_delete_requests = *p.del;
            if (p.downloaded_bytes) b.max_downloaded_bytes = *p.downloaded_bytes;
        }
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Invalid(e.what());
    }
    policy.interval = sync::model::Policy::clampInterval(policy.interval);
    policy.rehash_config();
}

// Only a bucket whose files have readable names can be changed by hand, and a hybrid vault never has one.
void requireConflictSetting(const sync::model::Policy& policy, const SyncPatch& patch) {
    const auto* remote = dynamic_cast<const sync::model::RemotePolicy*>(&policy);
    if (remote && remote->strategy == sync::model::RemotePolicy::Strategy::Hybrid && patch.conflict_policy)
        throw Invalid("a hybrid vault has no conflict setting: its bucket is encrypted, so nobody can change a file there by hand, "
                      "and this server puts back what is damaged");
}

// A new vault's policy before the caller's settings: S3 vaults start from the operator's vaults.s3.* defaults, so
// whatever the request leaves out (CLI without --sync-strategy/--on-sync-conflict, ws without sync fields) gets them.
PolicyPtr freshPolicy(const VaultType type) {
    if (type == VaultType::S3) {
        auto remote = std::make_shared<sync::model::RemotePolicy>();
        const auto& defaults = vh::config::Registry::get().vaults.s3;
        remote->strategy = sync::model::strategyFromString(defaults.default_remote_sync_strategy);
        remote->conflict_policy = sync::model::rsConflictPolicyFromString(defaults.default_remote_conflict_policy);
        return remote;
    }
    return std::make_shared<sync::model::LocalPolicy>();
}

PolicyPtr copyPolicy(const PolicyPtr& policy, const VaultType type) {
    if (type == VaultType::S3)
        return std::make_shared<sync::model::RemotePolicy>(dynamic_cast<const sync::model::RemotePolicy&>(*policy));
    return std::make_shared<sync::model::LocalPolicy>(dynamic_cast<const sync::model::LocalPolicy&>(*policy));
}

// True when the bucket already holds objects, so encrypting (or not) over it changes what existing readers see.
bool bucketHoldsData(const S3Vault& s3) {
    if (paths::testMode) return false;
    const auto key = runtime::Deps::get().apiKeyManager->getAPIKey(s3.onlyRemote().api_key_id);
    const storage::s3::Controller controller(key, s3.onlyRemote().bucket);
    if (const auto [valid, message] = controller.validateAPICredentials(); !valid)
        throw Invalid("cannot reach the S3 bucket with this API key: " + message);
    return !controller.isBucketEmpty();
}

}

// The bucket a vault is about to be bound to, probed (design/encryption/06-publish-without-preconditions.md §7). An
// opaque_v1 vault's manifest needs conditional writes or object versions to arbitrate its root (spec 06 §5): a bucket
// with neither is refused before anything is created. A probe that can't run refuses nothing: the binding stays
// unprobed and the first use probes it.
namespace vault_capability {

std::optional<storage::s3::ProbeResult> probeBinding(const unsigned int apiKeyId, const std::string& bucket,
                                                     const bool opaque) {
    std::optional<storage::s3::ProbeResult> probe;
    try {
        probe = storage::bucket_capability::probeBinding(apiKeyId, bucket, opaque);
    } catch (const storage::s3::ProbeFailed& e) {
        log::Registry::cloud()->warn("[ops::vaults] The bucket could not be probed for its write capability ({}); it "
                                     "is probed again on first use", e.what());
        return std::nullopt;
    }
    if (!probe || !opaque || probe->capability != vl::vaultfmt::manifest::WriteCapability::Insufficient) return probe;
    throw Refused("bucket_capability_insufficient",
                  "this bucket can't hold an encrypting vault: " + probe->reason + ". A vault that encrypts upstream "
                  "keeps its names and folders in an encrypted manifest, whose root needs conditional writes or object "
                  "versions to be published safely");
}

void record(const unsigned int vaultId, const std::optional<storage::s3::ProbeResult>& probe) {
    if (!probe) return;
    try {
        db::query::vault::BucketCapability::record(db::query::vault::Remote::only(vaultId), *probe);
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[ops::vaults] Vault {}: the bucket probe was not recorded ({}); it is probed "
                                     "again on first use", vaultId, e.what());
    }
}

}

namespace {

std::string waiverTextFor(const S3Vault& s3) {
    return std::string(s3.encrypt_upstream ? vault::terms::ENABLE_UPSTREAM_ENCRYPTION_WAIVER
                                           : vault::terms::DISABLE_UPSTREAM_ENCRYPTION_WAIVER);
}

void recordWaiver(const Actor& actor, const std::shared_ptr<S3Vault>& s3) {
    auto waiver = std::make_shared<sync::model::Waiver>();
    waiver->vault = s3;
    waiver->user = actor;
    waiver->apiKey = db::query::vault::APIKey::getAPIKey(s3->onlyRemote().api_key_id);
    waiver->encrypt_upstream = s3->encrypt_upstream;
    waiver->waiver_text = waiverTextFor(*s3);
    db::query::vault::Waiver::addWaiver(waiver);
}

void pushSyncToEngine(const unsigned int vaultId, const PolicyPtr& policy) {
    if (const auto engine = runtime::Deps::get().storageManager->getEngine(vaultId)) {
        std::unique_lock lock(engine->mutex);
        engine->sync = policy;
    }
    if (runtime::Deps::get().syncController) runtime::Deps::get().syncController->refreshEngines();
}

// A deleted vault has no engine: RBAC takes the owner the deletion recorded (#162).
bool canRemoveDeleted(const Actor& actor, const vault::model::Deletion& d) {
    auto v = std::make_shared<vault::model::Vault>();
    v->id = d.vault_id;
    v->name = d.vault_name;
    v->owner_id = d.owner_id.value_or(0);
    v->type = d.vault_type;
    return rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = VaultPerm::Remove, .vault = v});
}

std::string when(const std::time_t t) { return db::encoding::timestampToString(t); }

std::string duration(const std::chrono::seconds d) { return vh::config::durationToString(d); }

// The S3 data-loss gate: encrypted objects stay upstream, and no export of the key that decrypts them was recorded.
void requireKeyLossAccepted(const bool atRisk, const bool accepted, const std::string& vaultName, const std::string& bucket,
                            const std::string& exportCommand, const std::chrono::seconds keyWindow) {
    if (!atRisk || accepted) return;
    throw NeedsConfirmation(VAULT_UPSTREAM_KEY_LOSS,
        "The objects vault '" + vaultName + "' keeps in bucket '" + bucket + "' are encrypted with its key, and that key "
        "has never been exported. Without the key the upstream data can never be decrypted again. Export it first:\n  " +
        exportCommand + "\nThe key stays exportable with the same command for " + duration(keyWindow) +
        " after the deletion; after that it is destroyed.");
}

void requireNowConfirmed(const bool confirmed, const std::string& vaultName) {
    if (confirmed) return;
    throw NeedsConfirmation(VAULT_DELETE_NOW,
        "Delete '" + vaultName + "' now? Its data is removed within moments and it cannot be restored. Its sealed "
        "encryption key is still kept for the full key retention window.");
}

PolicyPtr currentPolicy(const unsigned int vaultId) {
    if (const auto engine = runtime::Deps::get().storageManager->getEngine(vaultId)) {
        std::shared_lock lock(engine->mutex);
        if (engine->sync) return engine->sync;
    }
    auto policy = db::query::sync::Policy::getSync(vaultId);
    if (!policy) throw NotFound("sync policy not found for vault " + std::to_string(vaultId));
    return policy;
}

}

void requireCanRecoverInto(const Actor& actor, const unsigned int ownerId, const unsigned int apiKeyId,
                           const std::string& bucket, const std::optional<std::string>& name) {
    requireActor(actor);
    const auto owner = vh::identities::manager().user(ownerId);
    if (!owner) throw NotFound("owner not found: " + std::to_string(ownerId));
    if (!canCreateFor(actor, ownerId)) throw Denied("you do not have permission to create vaults for this owner");
    requireLocalOwner(*owner);
    if (name && name->empty()) throw Invalid("vault name is required");
    if (name && db::query::vault::Vault::vaultExists(*name, ownerId))
        throw Conflict("a vault named '" + *name + "' already exists for this owner; choose another name (--into)");
    if (bucket.empty()) throw Invalid("bucket is required");
    requireValidBucket(bucket);
    requireConsume(actor, apiKeyId);
    requireBucketUnprotected(apiKeyId, bucket);
    if (const auto owner = db::query::vault::Vault::bucketOwner(apiKeyId, bucket))
        throw Conflict("bucket '" + bucket + "' is already the storage of vault '" + owner->vault_name + "' (ID " +
                       std::to_string(owner->vault_id) + ") with this API key" +
                       (owner->deleted ? ", pending purge" : "") + ": a recovered vault needs a bucket no vault holds");
}

void requireCanRecoverLocalInto(const Actor& actor, const unsigned int ownerId, const std::optional<std::string>& name) {
    requireActor(actor);
    const auto owner = vh::identities::manager().user(ownerId);
    if (!owner) throw NotFound("owner not found: " + std::to_string(ownerId));
    if (!canCreateFor(actor, ownerId)) throw Denied("you do not have permission to create vaults for this owner");
    requireLocalOwner(*owner);
    if (name && name->empty()) throw Invalid("vault name is required");
    if (name && db::query::vault::Vault::vaultExists(*name, ownerId))
        throw Conflict("a vault named '" + *name + "' already exists for this owner; choose another name (--into)");
}

VaultPtr create(const Actor& actor, const Create& req) {
    requireActor(actor);
    const auto ownerId = req.owner_id.value_or(actor->id);
    const auto owner = vh::identities::manager().user(ownerId);
    if (!owner) throw NotFound("owner not found: " + std::to_string(ownerId));
    if (!canCreateFor(actor, ownerId)) throw Denied("you do not have permission to create vaults for this owner");
    requireLocalOwner(*owner);
    if (req.name.empty()) throw Invalid("vault name is required");
    if (req.pricing_source && req.type != VaultType::S3) throw Invalid("a pricing source answer only applies to S3 vaults");
    ops::pricing::checkFirstUpstreamChoice(actor, req.pricing_source);
    if (db::query::vault::Vault::vaultExists(req.name, ownerId)) {
        // The name of a deleted vault stays reserved until its purge (#162).
        if (const auto deleted = db::query::vault::Deletion::findByName(req.name, ownerId);
            deleted && deleted->state != vault::model::DeletionState::Purged)
            throw Conflict("the name '" + req.name + "' belongs to deleted vault " + std::to_string(deleted->vault_id) +
                           ", reserved until it is purged (" + when(deleted->purge_after) + "): restore it with `vh vault "
                           "restore " + std::to_string(deleted->vault_id) + "`, or purge it now with `vh vault delete " +
                           std::to_string(deleted->vault_id) + " --now`");
        throw Conflict("a vault named '" + req.name + "' already exists for this owner");
    }

    VaultPtr vault;
    const bool provisioning = req.type == VaultType::S3 && req.s3 && req.s3->provision &&
                              req.s3->provision->mode != upstream::BucketMode::Existing;
    if (req.type == VaultType::S3) {
        if (!req.s3) throw Invalid("S3 vaults need an API key and a bucket");
        const bool generated = provisioning && req.s3->provision->mode == upstream::BucketMode::Create &&
                               (req.s3->provision->generate_name || req.s3->bucket.empty());
        if (req.s3->bucket.empty() && !generated) throw Invalid("bucket is required for S3 vaults");
        if (!req.s3->bucket.empty()) requireValidBucket(req.s3->bucket);
        requireConsume(actor, req.s3->api_key_id);
        if (!req.s3->bucket.empty()) requireBucketUnprotected(req.s3->api_key_id, req.s3->bucket);
        // A deleted vault keeps its bucket until it is purged (its upstream purge may still need it).
        if (const auto owner = db::query::vault::Vault::bucketOwner(req.s3->api_key_id, req.s3->bucket); owner && owner->deleted)
            throw Conflict("bucket '" + req.s3->bucket + "' still belongs to deleted vault '" + owner->vault_name + "' (ID " +
                           std::to_string(owner->vault_id) + "), pending purge: restore it with `vh vault restore " +
                           std::to_string(owner->vault_id) + "`, or purge it now with `vh vault delete " +
                           std::to_string(owner->vault_id) + " --now`");
        else if (owner)
            // One vault per (key, bucket). The upsert used to hand the other vault's binding to the new one.
            throw Conflict("bucket '" + req.s3->bucket + "' is already the storage of vault '" + owner->vault_name +
                           "' (ID " + std::to_string(owner->vault_id) + ") with this API key");
        auto s3 = std::make_shared<S3Vault>(req.name, req.s3->api_key_id, req.s3->bucket);
        s3->onlyRemote().storage_tier_id = normalizedTier(req.s3->api_key_id, req.s3->storage_tier);
        s3->encrypt_upstream = req.s3->encrypt_upstream.value_or(true);
        vault = s3;
    } else {
        if (req.s3) throw Invalid("API key and bucket only apply to S3 vaults");
        vault = std::make_shared<vault::model::Vault>();
    }
    vault->type = req.type;
    vault->name = req.name;
    vault->owner_id = ownerId;
    vault->description = req.description;
    vault->quota = req.quota;
    vault->slug = req.slug;
    vault->fuse_name = req.fuse_name;

    auto policy = freshPolicy(req.type);
    applySync(*policy, req.type, req.sync);
    if (const auto remote = std::dynamic_pointer_cast<sync::model::RemotePolicy>(policy);
        remote && remote->strategy == sync::model::RemotePolicy::Strategy::Hybrid &&
        vault::model::layoutForNewVault(std::static_pointer_cast<S3Vault>(vault)->encrypt_upstream) !=
            vault::model::StorageLayout::OpaqueV1) {
        if (req.sync.strategy)
            throw Invalid("the strategy hybrid needs upstream encryption: without it the files lie in the bucket under their own "
                          "names, where other programs can change or delete them");
        remote->strategy = sync::model::RemotePolicy::Strategy::Cache;   // the operator's default doesn't fit
        remote->rehash_config();
    }
    requireConflictSetting(*policy, req.sync);

    // Provisioning (#237) runs after every check that can refuse without touching the provider, and is compensated if
    // anything after it fails: a bucket this attempt created is deleted only while empty, an adoption is released.
    upstream::ProvisionTicket ticket;
    if (provisioning) {
        auto& remote = std::static_pointer_cast<S3Vault>(vault)->onlyRemote();
        ticket = upstream::beginProvision(actor, remote.api_key_id, req.name, remote.bucket, *req.s3->provision);
        remote.bucket = ticket.bucket;
    }

    std::shared_ptr<S3Vault> needsWaiver;
    std::optional<storage::s3::ProbeResult> probe;
    try {
        if (req.type == VaultType::S3) {
            const auto s3 = std::static_pointer_cast<S3Vault>(vault);
            if (ticket.mode != upstream::BucketMode::Create && bucketHoldsData(*s3)) {
                // "Adopt only while empty" (the S3 gateway's CreateBucket): objects that arrived since the
                // provisioner listed the bucket are no informed adoption.
                if (req.s3->provision && req.s3->provision->mode == upstream::BucketMode::CreateOrAdoptEmpty)
                    throw Conflict("bucket '" + s3->onlyRemote().bucket + "' holds objects; it is only used while empty");
                // An accepted adoption is the informed acceptance: its confirmation text carried the waiver.
                const bool accepted = req.accept_waiver || (ticket.active() && ticket.mode == upstream::BucketMode::Adopt);
                if (!accepted) throw NeedsConfirmation("encryption_waiver", waiverTextFor(*s3));
                needsWaiver = s3;
            }
            probe = vault_capability::probeBinding(
                s3->onlyRemote().api_key_id, s3->onlyRemote().bucket,
                vault::model::layoutForNewVault(s3->encrypt_upstream) == vault::model::StorageLayout::OpaqueV1);
        }

        vault = runtime::Deps::get().storageManager->addVault(vault, policy);
        vault_capability::record(vault->id, probe);
    } catch (const std::exception& e) {
        upstream::abortProvision(ticket, e.what());
        throw;
    }
    if (needsWaiver) {
        try {
            recordWaiver(actor, std::static_pointer_cast<S3Vault>(vault));
        } catch (const std::exception& e) {
            runtime::Deps::get().storageManager->removeVault(vault->id);
            upstream::abortProvision(ticket, e.what());
            throw;
        }
    }
    if (ticket.active()) (void)upstream::finishProvision(actor, ticket, vault->id, *req.s3->provision);
    try {
        (void)ops::pricing::applyFirstUpstreamChoice(actor, req.pricing_source);
    } catch (const std::exception& e) {
        log::Registry::audit()->warn("[ops::vaults] vault {} created; its pricing source answer was not recorded: {}",
                                     vault->id, e.what());
    }
    return vault;
}

namespace {
void requireLimitable(const vault::model::Vault& vault, const PolicyPtr& policy) {
    const auto* s3 = dynamic_cast<const S3Vault*>(&vault);
    const auto remote = std::dynamic_pointer_cast<sync::model::RemotePolicy>(policy);
    if (!s3 || !remote || remote->strategy != sync::model::RemotePolicy::Strategy::Cache)
        throw Invalid("a local limit is for S3 vaults with the sync strategy cache: every other vault keeps all of its files "
                      "on this server's disk");
    if (s3->storage_layout != vault::model::StorageLayout::OpaqueV1)
        throw Invalid("a local limit needs the opaque storage layout: in this vault's bucket the files lie under their own "
                      "names, where other programs can change or delete them, so this server keeps its copies");
}
}

namespace {

// What a request asks to change, by the names of vault_settings::fields(), for the event of one that is refused. What is as asked
// already is left out.
class AskedSettings {
public:
    template <class T, class U>
    void add(const char* name, const std::optional<T>& wanted, const U& is) {
        if (wanted && !(*wanted == is)) names_ += (names_.empty() ? "" : ",") + std::string(name);
    }
    void add(const char* name, const bool asked) { add(name, asked ? std::optional(true) : std::nullopt, false); }
    [[nodiscard]] const std::string& names() const { return names_; }

private:
    std::string names_;
};

void addAskedSync(AskedSettings& asked, const unsigned int vaultId, const SyncPatch& patch) {
    if (patch.empty()) return;
    const auto policy = currentPolicy(vaultId);
    asked.add("sync.interval", patch.interval, policy->interval);
    asked.add("sync.enabled", patch.enabled, policy->enabled);
    const auto* local = dynamic_cast<const sync::model::LocalPolicy*>(policy.get());
    const auto* remote = dynamic_cast<const sync::model::RemotePolicy*>(policy.get());
    asked.add("sync.conflict_policy", patch.conflict_policy,
              local ? to_string(local->conflict_policy) : remote ? to_string(remote->conflict_policy) : std::string());
    asked.add("sync.strategy", patch.strategy, remote ? to_string(remote->strategy) : std::string());
    asked.add("sync.list_every", patch.list_every, remote ? remote->list_every : std::nullopt);
    asked.add("sync.max_remote_index_age", patch.max_remote_index_age, remote ? remote->max_remote_index_age : std::nullopt);
    asked.add("sync.s3_request_budget", patch.s3_budget_preset.has_value());
    const auto b = remote ? remote->s3_request_budget : storage::s3::S3RequestBudget{};
    const auto& p = patch.s3_budget;
    asked.add("sync.s3_request_budget.list_requests", p.list, b.max_list_requests);
    asked.add("sync.s3_request_budget.head_requests", p.head, b.max_head_requests);
    asked.add("sync.s3_request_budget.get_requests", p.get, b.max_get_requests);
    asked.add("sync.s3_request_budget.put_requests", p.put, b.max_put_requests);
    asked.add("sync.s3_request_budget.copy_requests", p.copy, b.max_copy_requests);
    asked.add("sync.s3_request_budget.delete_requests", p.del, b.max_delete_requests);
    asked.add("sync.s3_request_budget.downloaded_bytes", p.downloaded_bytes, b.max_downloaded_bytes);
}

std::string askedSettings(const Update& req) {
    AskedSettings asked;
    const auto vault = storedVault(req.id);
    asked.add("name", req.name, vault->name);
    asked.add("description", req.description, vault->description);
    asked.add("quota", req.quota, vault->quota);
    asked.add("owner", req.owner_id, vault->owner_id);
    asked.add("slug", req.slug, vault->slug);
    asked.add("fuse_name", req.fuse_name, vault->fuse_name);
    asked.add("is_active", req.is_active, vault->is_active);
    const auto s3 = std::dynamic_pointer_cast<S3Vault>(vault);
    const auto remote = s3 ? s3->firstRemote() : vault::model::VaultRemote{};
    asked.add("api_key", req.api_key_id, remote.api_key_id);
    asked.add("bucket", req.bucket, remote.bucket);
    asked.add("storage_tier", req.storage_tier, remote.storage_tier_id);
    asked.add("encrypt_upstream", s3 ? req.encrypt_upstream : std::nullopt, s3 && s3->encrypt_upstream);
    asked.add("encrypt_upstream", !s3 && req.encrypt_upstream);
    asked.add("local_limit", req.local_limit, db::query::fs::LocalSpace::limit(req.id));
    addAskedSync(asked, req.id, req.sync);
    return asked.names();
}

VaultPtr updateAllowed(const Actor& actor, const Update& req) {
    requireActor(actor);
    const auto existing = requireVault(req.id);
    // A copy's settings are its core's: said to whoever may see the vault (a copy's admin rights here are View only, so
    // after the Edit check this would never be reached).
    if (canOnVault(actor, VaultPerm::View, existing->id)) vh::mirror::access::refuseIfHeld(existing->id, "vault.update");
    if (!canOnVault(actor, VaultPerm::Edit, existing->id)) throw Denied("you do not have permission to edit this vault");

    auto staged = copyOf(existing);
    if (req.name) {
        if (req.name->empty()) throw Invalid("vault name cannot be empty");
        if (*req.name != existing->name && db::query::vault::Vault::vaultExists(*req.name, req.owner_id.value_or(existing->owner_id)))
            throw Conflict("a vault named '" + *req.name + "' already exists for this owner");
        staged->name = *req.name;
    }
    if (req.description) staged->description = *req.description;
    if (req.quota) staged->quota = *req.quota;
    if (req.slug) staged->slug = *req.slug;
    if (req.fuse_name) staged->fuse_name = *req.fuse_name;
    if (req.is_active) staged->is_active = *req.is_active;
    if (req.owner_id && *req.owner_id != existing->owner_id) {
        requireTransferable(actor, existing->id, *req.owner_id);
        if (req.name && *req.name != existing->name && db::query::vault::Vault::vaultExists(*req.name, *req.owner_id))
            throw Conflict("the new owner already has a vault named '" + *req.name + "'");
        staged->owner_id = *req.owner_id;
    }

    bool encryptionChanged = false;
    if (existing->type == VaultType::S3) {
        const auto s3 = std::static_pointer_cast<S3Vault>(staged);
        const auto before = std::static_pointer_cast<S3Vault>(existing);
        // The same values as the first remote's change nothing: a client that sends every field keeps working.
        const auto& shown = before->firstRemote();
        if (before->remotes.size() > 1 &&
            ((req.api_key_id && *req.api_key_id != shown.api_key_id) || (req.bucket && *req.bucket != shown.bucket) ||
             (req.storage_tier && *req.storage_tier != shown.storage_tier_id)))
            vault::remotes::refuseUnnamed(*before, "A remote's tier is changed with vh vault remote set; its API key and "
                                                   "bucket can't be changed while there are several");
        if (s3->remotes.empty()) throw Conflict("vault '" + existing->name + "' has no remote");
        auto& remote = s3->remotes.front();   // the only one wherever this changes it
        const auto& was = before->firstRemote();
        if (req.api_key_id && *req.api_key_id != was.api_key_id) {
            requireConsume(actor, *req.api_key_id);
            remote.api_key_id = *req.api_key_id;
        }
        if (req.bucket) {
            if (req.bucket->empty()) throw Invalid("bucket cannot be empty");
            if (*req.bucket != was.bucket) requireValidBucket(*req.bucket);   // legacy names keep working unchanged
            remote.bucket = *req.bucket;
        }
        if (remote.api_key_id != was.api_key_id || remote.bucket != was.bucket) {
            requireBucketUnprotected(remote.api_key_id, remote.bucket);
            if (const auto owner = db::query::vault::Vault::bucketOwner(remote.api_key_id, remote.bucket);
                owner && owner->vault_id != existing->id)
                throw Conflict("bucket '" + remote.bucket + "' is already the storage of " +
                               std::string(owner->deleted ? "deleted vault '" : "vault '") + owner->vault_name + "' (ID " +
                               std::to_string(owner->vault_id) + ") with this API key");
        }
        // The tier is provider-specific: re-normalize whenever it or the key (provider) changes.
        if (req.storage_tier || remote.api_key_id != was.api_key_id)
            remote.storage_tier_id = normalizedTier(remote.api_key_id,
                                                    req.storage_tier ? *req.storage_tier : remote.storage_tier_id);
        if (remote.api_key_id != was.api_key_id)
            for (const auto& row : db::query::fs::DirectoryTier::list(before->refOf(was))) {
                try {
                    (void)normalizedTier(remote.api_key_id, row.tier_id);
                } catch (const Invalid& e) {
                    throw Invalid("the storage tier set for " + row.path.string() + " doesn't exist with this API key's "
                                  "provider (change it with vh fs tier): " + e.what());
                }
            }
        if (req.encrypt_upstream && *req.encrypt_upstream != before->encrypt_upstream) {
            // An opaque_v1 bucket holds no readable names: turning encryption off is a conversion of every object,
            // which only the layout migration (WS1-c) will do.
            if (before->storage_layout == vault::model::StorageLayout::OpaqueV1)
                throw Conflict("upstream encryption of a vault with the opaque storage layout can't be changed yet");
            s3->encrypt_upstream = *req.encrypt_upstream;
            encryptionChanged = true;
        }
    } else if (req.api_key_id || req.bucket || req.storage_tier || req.encrypt_upstream) {
        throw Invalid("API key, bucket, storage tier and encryption only apply to S3 vaults");
    }

    if (encryptionChanged) {
        if (!rbac::resolver::Vault::has<SyncActionPerm>({.user = actor, .permission = SyncActionPerm::SignWaiver,
                                                        .vault_id = existing->id}))
            throw Denied("changing upstream encryption requires the vault's sign-waiver permission");
        const auto s3 = std::static_pointer_cast<S3Vault>(staged);
        if (bucketHoldsData(*s3) && !req.accept_waiver) throw NeedsConfirmation("encryption_waiver", waiverTextFor(*s3));
    }

    PolicyPtr policyBefore, newPolicy;
    if (!req.sync.empty()) {
        if (!rbac::resolver::Vault::has<SyncConfigPerm>({.user = actor, .permission = SyncConfigPerm::Edit,
                                                        .vault_id = existing->id}))
            throw Denied("you do not have permission to change this vault's sync settings");
        policyBefore = currentPolicy(existing->id);
        newPolicy = copyPolicy(policyBefore, existing->type);
        refuseSoleWriterOnReplica(existing->id, req.sync);
        applySync(*newPolicy, existing->type, req.sync);
        requireConflictSetting(*newPolicy, req.sync);
    }

    const auto limitNow = db::query::fs::LocalSpace::limit(existing->id);   // none for a vault without a bucket
    if (req.local_limit && *req.local_limit) {
        if (**req.local_limit == 0) throw Invalid("a local limit is more than 0 bytes; \"off\" removes it");
        requireLimitable(*existing, newPolicy ? newPolicy : currentPolicy(existing->id));
    }

    // A new bucket or key is probed before the vault moves to it (spec 06 §7); the upsert clears the old verdict.
    std::optional<storage::s3::ProbeResult> probe;
    bool rebound = false;
    if (existing->type == VaultType::S3) {
        const auto s3 = std::static_pointer_cast<S3Vault>(staged);
        const auto before = std::static_pointer_cast<S3Vault>(existing);
        const auto& remote = s3->firstRemote();
        const auto& was = before->firstRemote();
        rebound = remote.api_key_id != was.api_key_id || remote.bucket != was.bucket;
        if (remote.bucket != was.bucket) hybrid::refuseLeavingBucket(existing->id);
        if (rebound)
            probe = vault_capability::probeBinding(remote.api_key_id, remote.bucket,
                                                   before->storage_layout == vault::model::StorageLayout::OpaqueV1);
    }

    const bool limits = req.local_limit && *req.local_limit != limitNow;
    vault_settings::record(actor, existing->id, [&](vault_settings::Event&) {
        if (newPolicy) hybrid::writePolicy(existing->id, existing->type, *policyBefore, newPolicy);
        runtime::Deps::get().storageManager->updateVault(staged);
        if (rebound) vault_capability::record(existing->id, probe);
        if (encryptionChanged) recordWaiver(actor, std::static_pointer_cast<S3Vault>(staged));
        if (newPolicy) pushSyncToEngine(existing->id, currentPolicy(existing->id));
        if (limits) db::query::fs::LocalSpace::setLimit(existing->id, *req.local_limit);
    });
    return limits ? storedVault(existing->id) : requireVault(existing->id);
}

PolicyPtr updateSyncAllowed(const Actor& actor, const unsigned int vaultId, const SyncPatch& patch) {
    requireActor(actor);
    const auto vault = requireVault(vaultId);
    if (!rbac::resolver::Vault::has<SyncConfigPerm>({.user = actor, .permission = SyncConfigPerm::Edit, .vault_id = vaultId}))
        throw Denied("you do not have permission to change this vault's sync settings");
    if (patch.empty()) throw Invalid("no sync settings to change");
    vh::mirror::access::refuseIfHeld(vaultId, "vault.sync.update");   // a copy's settings are its core's

    const auto before = currentPolicy(vaultId);
    auto policy = copyPolicy(before, vault->type);
    refuseSoleWriterOnReplica(vaultId, patch);
    applySync(*policy, vault->type, patch);
    requireConflictSetting(*policy, patch);
    vault_settings::record(actor, vaultId, [&](vault_settings::Event&) {
        hybrid::writePolicy(vaultId, vault->type, *before, policy);
        pushSyncToEngine(vaultId, policy);
    });
    return policy;
}

}

VaultPtr update(const Actor& actor, const Update& req) {
    VaultPtr out;
    vault_settings::refusals(actor, req.id, [&] { return askedSettings(req); }, [&] { out = updateAllowed(actor, req); });
    return out;
}

PolicyPtr updateSync(const Actor& actor, const unsigned int vaultId, const SyncPatch& patch) {
    PolicyPtr out;
    vault_settings::refusals(actor, vaultId, [&] {
        AskedSettings asked;
        addAskedSync(asked, vaultId, patch);
        return asked.names();
    }, [&] { out = updateSyncAllowed(actor, vaultId, patch); });
    return out;
}

void requireTransferable(const Actor& actor, const unsigned int vaultId, const unsigned int newOwnerId) {
    requireActor(actor);
    const auto vault = requireVault(vaultId);
    const auto actorState = actor->state();
    if (!actor->isSuperAdmin() &&
        !(actorState->authorizing() && actorState->roles.admin && ops::users::isAdminIdentity(*actorState->roles.admin)))
        throw Denied("only administrators can transfer vault ownership");
    if (!canOnVault(actor, VaultPerm::Edit, vaultId)) throw Denied("you do not have permission to edit vault " + vault->name);
    const auto newOwner = vh::identities::manager().user(newOwnerId);
    if (!newOwner) throw NotFound("owner not found: " + std::to_string(newOwnerId));
    // Handing a vault to someone is creating one for them.
    if (!canCreateFor(actor, newOwnerId)) throw Denied("you do not have permission to give vaults to that owner");
    requireLocalOwner(*newOwner);
    if (newOwnerId != vault->owner_id && db::query::vault::Vault::vaultExists(vault->name, newOwnerId))
        throw Conflict("the new owner already has a vault named '" + vault->name + "'");
}

void requireLocalOwner(const rbac::identities::User& owner) {
    if (!owner.remote()) return;
    const auto server = owner.homeNodeName() ? "linked server '" + *owner.homeNodeName() + "'"
                        : owner.homeNode()   ? "server " + *owner.homeNode()
                                             : std::string("another server");
    throw Invalid("a vault on this server is owned by an account on this server: " + owner.name() + " belongs to " +
                  server);
}

void requireRemovable(const Actor& actor, const unsigned int vaultId) {
    requireActor(actor);
    const auto vault = requireVault(vaultId);
    if (!canOnVault(actor, VaultPerm::Remove, vaultId)) throw Denied("you do not have permission to remove vault " + vault->name);
}

namespace {

// An adopted bucket held data before its vault existed (often other applications' objects): "delete the vault's
// upstream data" would delete all of it. Only buckets Vaulthalla created, or plain vault bindings, keep that option.
void refuseUpstreamDeleteOfAdoptedBucket(const unsigned int vaultId, const bool deleteUpstream) {
    if (!deleteUpstream) return;
    if (const auto row = db::query::upstream::Bucket::getForVault(vaultId);
        row && row->ownership == storage::upstream::model::Ownership::Adopted)
        throw Invalid("bucket '" + row->bucket + "' was adopted with the data it already held: deleting this vault's upstream "
                      "data would delete everything in it, other applications' objects included. Delete the vault and keep "
                      "its upstream data, then `vh upstream detach` the bucket and clean it up with the provider.");
}

}

namespace {
// data.destroy (#359) is bound to the vault and to what the removal does: a grant for a soft delete never purges it now
// or takes its upstream data.
std::string vaultRemoveStepUpTarget(const unsigned int vaultId, const bool now, const bool deleteUpstream,
                                    const bool mirrorCopy = false, const bool opaqueCopies = false) {
    return "storage.vault.remove:" + std::to_string(vaultId) + (now ? ":now" : "") + (deleteUpstream ? ":upstream" : "") +
           (mirrorCopy ? ":mirror-copy" : "") + (opaqueCopies ? ":opaque-copies" : "");
}

// An opaque vault held here for its key owner is never deleted as a vault (#554 slice G1): its operator removes the copy
// with vh mirror opaque remove, one path with one step-up and one audit line. The gate's typed refusal (opaque_vault),
// naming the command.
void refuseDeletingAnOpaqueCopy(const unsigned int vaultId) {
    if (!vh::vault::opaque::isOpaque(vaultId)) return;
    std::string link = "<link> (vh mirror opaque list)";
    for (const auto& l : db::query::mirror::OpaqueLinks::forVault(vaultId, "host")) {
        link = std::to_string(l.id);
        break;
    }
    vh::vault::opaque::raise(vaultId, "be deleted as a vault: an opaque copy is removed by this server's operator with "
                                      "vh mirror opaque remove " + link);
}
}

DeletionPtr remove(const Actor& actor, const Remove& req) {
    requireActor(actor);
    if (req.id == 0) throw Invalid("vault ID must be a positive integer");
    refuseDeletingAnOpaqueCopy(req.id);
    const auto opaqueChoice = vh::mirror::opaque::copyFateFrom(req.opaque_copies);
    const auto live = runtime::Deps::get().storageManager->getVault(req.id);

    if (!live) {
        // Already deleted: only "now" (purge it on the next pass) means anything.
        const auto pending = db::query::vault::Deletion::get(req.id);
        if (!pending || pending->state == vault::model::DeletionState::Purged)
            throw NotFound("vault not found: " + std::to_string(req.id));
        if (!canRemoveDeleted(actor, *pending)) throw Denied("you do not have permission to remove this vault");
        vh::mirror::start::refuseDeletingAHeldCopy(req.id);
        // A vault this server mirrors: its mirror ends at the purge with the recorded choice, which whoever may delete the
        // vault can change during the window (the same step-up rule as the delete).
        const auto newChoice = vh::mirror::start::mirrorCopyFrom(req.mirror_copy);
        const bool mirrored = vh::mirror::leave::coreMirrored(req.id);
        if (mirrored && newChoice) {
            peer_policy::requirePerson(actor, "decide what happens to a mirror's copy");
            const auto text = *newChoice == vh::mirror::start::MirrorCopy::Remove ? std::string("remove")
                                                                                   : std::string("leave");
            if (!req.now) {
                auth::stepup::require(auth::stepup::Family::DataDestroy,
                                      vaultRemoveStepUpTarget(req.id, false, false, text == "remove"));
                vh::mirror::leave::recordDeletionChoice(req.id, text);
                log::Registry::audit()->info("[ops::vaults] {} changed what deleted vault {} ('{}')'s purge does to its "
                                             "mirror's copy: {}", actor->name(), req.id, pending->vault_name, text);
                return db::query::vault::Deletion::get(req.id);
            }
        }
        // Its opaque copies' fate (#554 slice G1), likewise changed during the window.
        const bool hasCopies = !vh::mirror::opaque::copiesOf(req.id).empty();
        if (hasCopies && opaqueChoice) {
            peer_policy::requirePerson(actor, "decide what happens to a vault's opaque copies");
            if (!req.now) {
                const bool removing = *opaqueChoice == vh::mirror::opaque::CopyFate::Remove;
                auth::stepup::require(auth::stepup::Family::DataDestroy,
                                      vaultRemoveStepUpTarget(req.id, false, false, false, removing));
                vh::mirror::opaque::recordPurgeChoice(req.id, *opaqueChoice);
                log::Registry::audit()->info("[ops::vaults] {} changed what deleted vault {}'s purge does to its opaque "
                                             "copies: {}", actor->name(), req.id, removing ? "remove" : "keep");
                if (!(mirrored && newChoice)) return db::query::vault::Deletion::get(req.id);
            }
        }
        const bool removeMirrorCopy =
            mirrored && (newChoice ? *newChoice == vh::mirror::start::MirrorCopy::Remove
                                   : vh::db::query::mirror::MirrorDetach::deletingCopy(req.id).value_or("") == "remove");
        const bool removeOpaqueCopies =
            hasCopies && (opaqueChoice ? *opaqueChoice == vh::mirror::opaque::CopyFate::Remove
                                       : std::ranges::any_of(vh::mirror::opaque::copiesOf(req.id), [](const auto& l) {
                                             return l.purge_copy.value_or("") == "remove";
                                         }));
        if (!req.now)
            throw Conflict("vault '" + pending->vault_name + "' is already deleted (purge after " + when(pending->purge_after) +
                           "): restore it with `vh vault restore " + std::to_string(req.id) + "`, or purge it now with --now");
        const bool deleteUpstream = pending->isS3() && req.delete_upstream.value_or(pending->delete_upstream);
        if (req.delete_upstream && *req.delete_upstream && !pending->isS3())
            throw Invalid("only S3 vaults have upstream data to delete");
        if (pending->isS3() && pending->upstream_purged_at && !deleteUpstream)
            throw Conflict("the upstream data of vault '" + pending->vault_name + "' is already deleted");
        refuseUpstreamDeleteOfAdoptedBucket(req.id, deleteUpstream && !pending->upstream_purged_at);
        // The delete already answered the key question; only switching to "keep upstream" asks it again.
        requireKeyLossAccepted(pending->isS3() && pending->encrypt_upstream.value_or(true) && pending->delete_upstream &&
                                   !deleteUpstream && !pending->keyExported(),
                               req.accept_key_loss, pending->vault_name, pending->bucket.value_or(""),
                               vault::model::keyExportCommand(req.id),
                               std::chrono::seconds(pending->key_retain_until - pending->deleted_at));
        requireNowConfirmed(req.confirm_now, pending->vault_name);
        auth::stepup::require(auth::stepup::Family::DataDestroy,
                              vaultRemoveStepUpTarget(req.id, true, deleteUpstream, removeMirrorCopy, removeOpaqueCopies));
        if (mirrored && newChoice)
            vh::mirror::leave::recordDeletionChoice(req.id, removeMirrorCopy ? "remove" : "leave");
        if (hasCopies && opaqueChoice) vh::mirror::opaque::recordPurgeChoice(req.id, *opaqueChoice);
        if (!vault::retention::expedite(req.id, pending->isS3() ? std::optional<bool>(deleteUpstream) : std::nullopt))
            throw Conflict("vault '" + pending->vault_name + "' was purged meanwhile");
        log::Registry::audit()->info("[ops::vaults] {} expedited the purge of deleted vault {} ('{}')", actor->name(), req.id,
                                     pending->vault_name);
        return db::query::vault::Deletion::get(req.id);
    }

    // A copy held here is never deleted as a vault (detach it, or vh mirror cancel an orphaned one); a vault this server
    // is the core of a mirror of is deleted in one step with the caller's choice for the mirror's copy, which ends the
    // mirror first (mirror/start/Guard.hpp). A super admin is told why even where the mirror's rule leaves no Remove
    // permission (another server's vault, an orphaned copy).
    const auto copyChoice = vh::mirror::start::mirrorCopyFrom(req.mirror_copy);
    if (!canOnVault(actor, VaultPerm::Remove, req.id)) {
        if (actor->isSuperAdmin()) (void)vh::mirror::start::deletionEndsMirror(req.id, copyChoice);
        throw Denied("you do not have permission to remove this vault");
    }
    const bool endsMirror = vh::mirror::start::deletionEndsMirror(req.id, copyChoice);
    // Ending a mirror is a person's decision, never an agent's or a scoped device's (as mirror.cancel).
    if (endsMirror) peer_policy::requirePerson(actor, "end a vault's mirror");
    const bool removeMirrorCopy = endsMirror && copyChoice == vh::mirror::start::MirrorCopy::Remove;
    // Opaque copies on linked servers (#554 slice G1): the caller says what the purge does to them; deciding is a
    // person's (as ending a copy is), never an agent's or a scoped device's.
    vh::mirror::opaque::requireCopyChoice(req.id, opaqueChoice);
    const bool hasOpaqueCopies = opaqueChoice && !vh::mirror::opaque::copiesOf(req.id).empty();
    if (hasOpaqueCopies) peer_policy::requirePerson(actor, "decide what happens to a vault's opaque copies");
    const bool removeOpaqueCopies = hasOpaqueCopies && *opaqueChoice == vh::mirror::opaque::CopyFate::Remove;
    const bool isS3 = live->type == VaultType::S3;
    if (req.delete_upstream && *req.delete_upstream && !isS3) throw Invalid("only S3 vaults have upstream data to delete");
    const bool deleteUpstream = isS3 && req.delete_upstream.value_or(false);
    if (const auto s3 = std::dynamic_pointer_cast<S3Vault>(live); deleteUpstream && s3 && s3->remotes.size() > 1)
        throw Refused(std::string(vault::remotes::kSeveralCode),
                      "vault '" + live->name + "' has several remotes (" + s3->bucketNames() + "), and only one can be emptied "
                      "with it: take away those to keep first (vh vault remote remove), or delete the vault and leave them all");
    refuseUpstreamDeleteOfAdoptedBucket(req.id, deleteUpstream);

    if (isS3) {
        const auto s3 = std::static_pointer_cast<S3Vault>(live);
        requireKeyLossAccepted(s3->encrypt_upstream && !deleteUpstream &&
                                   !db::query::vault::Key::currentKeyExportedAt(req.id).has_value(),
                               req.accept_key_loss, live->name, s3->bucketNames(),
                                   vault::model::keyExportCommand(req.id),
                               vault::retention::windowsFor(live->type).key_retention_window);
    }
    if (req.now) requireNowConfirmed(req.confirm_now, live->name);
    auth::stepup::require(auth::stepup::Family::DataDestroy,
                          vaultRemoveStepUpTarget(req.id, req.now, deleteUpstream, removeMirrorCopy, removeOpaqueCopies));
    // Recorded with the deletion, never acted on now: the mirror is told it is being deleted (read-only there, with the
    // date and the choice) and ends with this choice at the purge, so a restore within the window keeps it.
    if (endsMirror) vh::mirror::leave::recordDeletionChoice(req.id, removeMirrorCopy ? "remove" : "leave");
    // Likewise each opaque copy's fate: acted on at the purge (vault::retention), cleared by a restore.
    if (hasOpaqueCopies) vh::mirror::opaque::recordPurgeChoice(req.id, *opaqueChoice);

    try {
        auto record = vault::retention::schedule(req.id, actor->id, req.now, deleteUpstream);
        log::Registry::audit()->info("[ops::vaults] {} deleted vault {} ('{}'){}{}", actor->name(), req.id, live->name,
                                     req.now ? ", purge now" : "", deleteUpstream ? ", with its upstream data" : "");
        return record;
    } catch (const std::runtime_error& e) {
        // A concurrent delete of the same vault won the row lock.
        if (!runtime::Deps::get().storageManager->getVault(req.id)) throw NotFound("vault not found: " + std::to_string(req.id));
        throw;
    }
}

RemovalPlan removalPlan(const Actor& actor, const unsigned int vaultId) {
    requireActor(actor);
    refuseDeletingAnOpaqueCopy(vaultId);
    const auto vault = requireVault(vaultId);
    if (!canOnVault(actor, VaultPerm::Remove, vaultId)) throw Denied("you do not have permission to remove vault " + vault->name);

    const auto windows = vault::retention::windowsFor(vault->type);
    RemovalPlan plan{.vault = vault,
                     .provider = {},
                     .bucket = {},
                     .encrypted_upstream = false,
                     .key_version = 0,
                     .key_exported_at = db::query::vault::Key::currentKeyExportedAt(vaultId),
                     .retention_window = windows.retention_window,
                     .key_retention_window = windows.key_retention_window,
                     .export_command = vault::model::keyExportCommand(vaultId)};
    if (const auto key = db::query::vault::Key::getVaultKey(vaultId)) plan.key_version = key->version;
    if (vault->type == VaultType::S3) {
        const auto s3 = std::static_pointer_cast<S3Vault>(vault);
        plan.bucket = s3->bucketNames();
        plan.encrypted_upstream = s3->encrypt_upstream;
        for (const auto& remote : s3->remotes)
            if (const auto key = db::query::vault::APIKey::getAPIKey(remote.api_key_id))
                plan.provider += (plan.provider.empty() ? "" : ", ") + vault::model::to_string(key->provider);
    }
    return plan;
}

std::vector<DeletionPtr> listDeleted(const Actor& actor) {
    requireActor(actor);
    auto all = db::query::vault::Deletion::list();
    std::erase_if(all, [&](const DeletionPtr& d) { return !d || !canRemoveDeleted(actor, *d); });
    return all;
}

VaultPtr restore(const Actor& actor, const unsigned int vaultId) {
    requireActor(actor);
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    const auto d = db::query::vault::Deletion::get(vaultId);
    if (!d) throw NotFound("no deleted vault with ID " + std::to_string(vaultId));
    if (!canRemoveDeleted(actor, *d)) throw Denied("you do not have permission to restore vault " + d->vault_name);
    if (!d->restorable())
        throw Conflict("vault '" + d->vault_name + "' can no longer be restored: its purge " +
                       (d->state == vault::model::DeletionState::Purged ? std::string("has finished") : std::string("has started")));
    auto restored = vault::retention::restore(vaultId);
    if (!restored) throw Conflict("vault '" + d->vault_name + "' can no longer be restored: its purge has started");
    log::Registry::audit()->info("[ops::vaults] {} restored vault {} ('{}')", actor->name(), vaultId, d->vault_name);
    return restored;
}

DeletionPtr findDeleted(const Actor& actor, const std::string& idOrName, const std::optional<unsigned int> ownerId) {
    requireActor(actor);
    DeletionPtr d;
    bool numeric = !idOrName.empty() && std::ranges::all_of(idOrName, [](const unsigned char c) { return std::isdigit(c) != 0; });
    if (numeric && idOrName.size() < 10) d = db::query::vault::Deletion::get(static_cast<unsigned int>(std::stoul(idOrName)));
    if (!d) d = db::query::vault::Deletion::findByName(idOrName, ownerId.value_or(actor->id));
    if (!d && !ownerId) d = db::query::vault::Deletion::findByName(idOrName, std::nullopt);
    if (!d || !canRemoveDeleted(actor, *d)) throw NotFound("no deleted vault '" + idOrName + "'");
    return d;
}

Details get(const Actor& actor, const unsigned int vaultId) {
    requireActor(actor);
    if (!canOnVault(actor, VaultPerm::View, vaultId)) throw Denied("you do not have permission to view this vault");
    Details out{.vault = storedVault(vaultId), .sync = nullptr, .owner_name = {}, .remote = {}};
    out.sync = currentPolicy(vaultId);
    out.remote = vault_remote::remoteSummary(vaultId, out.vault->type == VaultType::S3);
    if (const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(out.vault)) out.remotes = vault_remote::remotesOf(*s3);
    if (const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(out.vault);
        s3 && s3->storage_layout == vault::model::StorageLayout::OpaqueV1)
        // The first bucket's: `remotes` and `vh vault sync info` have each.
        out.manifest = out.vault->uid ? cloud_storage::describeReplicas(vl::keykit::toBase32(*out.vault->uid),
                                                                        db::query::sync::ManifestApply::status(s3->refOf(s3->firstRemote())))
                                      : db::query::sync::ManifestApply::status(s3->refOf(s3->firstRemote()));
    if (const auto owner = vh::identities::manager().user(out.vault->owner_id)) out.owner_name = owner->name();
    return out;
}

std::vector<VaultPtr> list(const Actor& actor, db::model::ListQueryParams params,
                           const std::optional<vault::model::VaultType> type) {
    requireActor(actor);
    const auto& perms = actor->vaultsPerms();
    if (perms.self.canView() && !(perms.admin.canView() || perms.user.canView()))
        return db::query::vault::Vault::listUserVaults(actor->id, type, std::move(params));

    // The page is cut from what is shown: cut by the query, it would lose places to vaults of the other type or of other people.
    const auto limit = std::exchange(params.limit, std::nullopt);
    const auto page = std::exchange(params.page, std::nullopt);
    auto vaults = db::query::vault::Vault::listVaults(type, std::move(params));
    std::erase_if(vaults, [&](const VaultPtr& v) { return !v || !canOnVault(actor, VaultPerm::View, v->id); });
    if (!limit && !page) return vaults;
    const auto size = limit.value_or(100);
    const auto before = std::min<std::uint64_t>(vaults.size(), (std::max<std::uint64_t>(page.value_or(1), 1) - 1) * size);
    vaults.erase(vaults.begin(), vaults.begin() + static_cast<std::ptrdiff_t>(before));
    if (vaults.size() > size) vaults.resize(size);
    return vaults;
}

const char* to_string(const AccessVia via) {
    switch (via) {
        case AccessVia::Owner: return "owner";
        case AccessVia::VaultRole: return "vault_role";
        case AccessVia::GroupRole: return "group_role";
        case AccessVia::AdminPolicy: return "admin_policy";
        case AccessVia::SuperAdmin: return "super_admin";
    }
    return "unknown";
}

std::vector<AccessibleVault> listAccessible(const Actor& actor) {
    requireActor(actor);
    // One coherent version of the account and its groups for the relationships; a deactivated or deleted account
    // reaches nothing (the resolvers below would deny it everything too).
    const auto view = actor->authz();
    if (!view.authorizing()) return {};
    const bool superAdmin = view.isSuperAdmin();

    const auto heldBy = [](const auto& roles, const uint32_t vaultId) {
        const auto it = roles.find(vaultId);
        return it != roles.end() && it->second != nullptr;
    };

    using FsAction = rbac::permission::vault::FilesystemAction;
    const rbac::resolver::vault::QuietFilesystemDenials quiet;  // a "no" per vault is an answer here, not a refusal
    const auto& storage = runtime::Deps::get().storageManager;
    std::unordered_map<uint32_t, std::string> owners;
    std::vector<AccessibleVault> out;

    for (const auto& vault : db::query::vault::Vault::listLiveVaults()) {
        if (!vault) continue;
        AccessibleVault entry{.vault = vault, .owner_name = {}, .browse = false, .manage = false, .via = {}};

        // The enforcing resolvers, against the live engine (a vault without one, e.g. its key is unavailable on this
        // host, grants nothing on any surface).
        bool granted = false;  // browse before the vault's identity check: it is listed either way, with its lock state
        if (const auto engine = storage->getEngine(vault->id)) {
            granted = rbac::resolver::Vault::grantsBeforeIdentityCheck<FsAction>(
                {.user = actor, .permission = FsAction::List, .vault_id = vault->id,
                 .path = engine->vaultPathToFusePath("/")});
            entry.browse = granted && (!auth::identity::mayApply() || auth::identity::admit(*engine->vault));
            entry.manage = canOnVault(actor, VaultPerm::View, vault->id);
        }

        // A vault held here as another server's copy: only its core's grant applies (rbac/Mirrored.hpp), so no local
        // relationship (ownership, a role, a group's role, the admin role) is a way in. A super admin is listed as one.
        if (vh::rbac::mirrored::find(vault->id)) {
            if (superAdmin) entry.via.push_back(AccessVia::SuperAdmin);
            else if (granted) entry.via.push_back(AccessVia::VaultRole);
        } else {
            const bool direct = heldBy(view.user->roles.vaults, vault->id);
            const bool group = std::ranges::any_of(view.groups, [&](const auto& g) {
                return g && !g->deleted && heldBy(g->roles.vaults, vault->id);
            });

            if (vault->owner_id == actor->id) entry.via.push_back(AccessVia::Owner);
            if (direct) entry.via.push_back(AccessVia::VaultRole);
            if (group) entry.via.push_back(AccessVia::GroupRole);
            // The admin role grants here: its vault permissions (manage), or its global vault filesystem policy, the
            // evaluator's last stage, which decides browse only when no vault role (own or group) applies.
            if (!superAdmin && (entry.manage || (granted && !direct && !group)))
                entry.via.push_back(AccessVia::AdminPolicy);
            if (superAdmin) entry.via.push_back(AccessVia::SuperAdmin);
        }
        if (entry.via.empty()) continue;

        auto it = owners.find(vault->owner_id);
        if (it == owners.end()) {
            const auto owner = vh::identities::manager().user(vault->owner_id);
            it = owners.emplace(vault->owner_id, owner ? owner->name() : std::string{}).first;
        }
        entry.owner_name = it->second;
        out.push_back(std::move(entry));
    }
    return out;
}

nlohmann::json toJson(const AccessibleVault& entry) {
    const auto& v = *entry.vault;
    auto via = nlohmann::json::array();
    for (const auto reason : entry.via) via.push_back(to_string(reason));
    return {
        {"id", v.id},
        {"name", v.name},
        {"slug", v.slug},
        {"effective_fuse_name", v.effectiveFuseName()},
        {"type", vault::model::to_string(v.type)},
        {"description", v.description},
        {"quota", v.quota},
        {"owner_id", v.owner_id},
        {"owner", entry.owner_name},
        {"is_active", v.is_active},
        {"created_at", db::encoding::timestampToString(v.created_at)},
        {"browse", entry.browse},
        {"manage", entry.manage},
        {"via", std::move(via)},
        {"vault_uid", v.uid ? nlohmann::json(vl::keykit::toBase32(*v.uid)) : nlohmann::json(nullptr)},
        {"identity_check", auth::identity::describe(v)},
    };
}

bool stopSyncing(const unsigned int vaultId) {
    const auto vault = requireVault(vaultId);
    auto policy = copyPolicy(currentPolicy(vaultId), vault->type);
    if (!policy->enabled) return false;
    policy->enabled = false;
    db::query::vault::Vault::updateVaultSync(policy, vault->type);
    pushSyncToEngine(vaultId, policy);
    return true;
}

SyncStart triggerSync(const Actor& actor, const unsigned int vaultId, const vault::remotes::Selector& remote) {
    requireActor(actor);
    if (!rbac::resolver::Vault::has<SyncActionPerm>({.user = actor, .permission = SyncActionPerm::Trigger, .vault_id = vaultId}))
        throw Denied("you do not have permission to trigger a sync for this vault");
    const auto vault = storedVault(vaultId);
    std::optional<vault::model::RemoteRef> ref;
    if (!std::holds_alternative<std::monostate>(remote)) {
        const auto s3 = std::dynamic_pointer_cast<S3Vault>(vault);
        if (!s3) throw Invalid("vault '" + vault->name + "' is a local vault: it has no remote");
        const auto& named = vault::remotes::resolve(*s3, remote);
        if (named.state == vault::model::RemoteState::Paused)
            throw Conflict("remote " + named.name + " is paused; resume it first (vh vault remote set --resume)");
        ref = s3->refOf(named);
    }
    using RunNowResult = sync::Controller::RunNowResult;
    const auto& controller = runtime::Deps::get().syncController;
    switch (ref ? controller->runNow(*ref) : controller->runNow(vaultId)) {
        case RunNowResult::Started: return SyncStart::Started;
        case RunNowResult::Rerun: return SyncStart::RerunQueued;
        case RunNowResult::NoTask:
        default:
            if (const auto engine = runtime::Deps::get().storageManager->getEngine(vaultId)) {
                std::shared_lock lock(engine->mutex);
                if (engine->sync && !engine->sync->enabled)
                    throw Conflict("sync is turned off for vault '" + vault->name +
                                   "', so nothing was started. Turn Scheduled sync on first, on the vault's page in the web console");
            }
            throw NotFound("no sync task is loaded for vault " + std::to_string(vaultId) +
                           "; nothing was started (is its storage engine initialized?)");
    }
}

}
