#include "storage/Remote.hpp"

#include "crypto/SecretKey.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "db/Transactions.hpp"
#include "db/encoding/u8.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/recovery/Policy.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/upstream/WriteIntent.hpp"
#include "db/query/vault/RecoveryGrants.hpp"
#include "db/query/vault/Remote.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "log/Registry.hpp"
#include "recovery/Model.hpp"
#include "runtime/Deps.hpp"
#include "storage/BucketAhead.hpp"
#include "storage/BucketCapability.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/ObjectHeaders.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ETagProof.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "sync/events/Subscriptions.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "sync/vault_manifest/Service.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <vl/keykit/kev1.hpp>
#include <vl/vaultfmt/ObjectKeys.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>
#include <vl/vaultfmt/manifest/Reader.hpp>
#include <vl/vaultfmt/manifest/Store.hpp>

#include <algorithm>
#include <ctime>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace vh::storage {

namespace {
    constexpr int REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS = 3;
}

Remote::Remote(const CloudEngine& engine, const std::size_t position)
    : engine_(engine), position_(position), state_(row().state) {
    remote_access::follow(ref(), state());
}

Remote::Remote(const CloudEngine& engine, const std::size_t position, std::shared_ptr<s3::Controller> controller)
    : engine_(engine), position_(position),
      key_(runtime::Deps::get().apiKeyManager->getAPIKey(row().api_key_id)),
      controller_(controller ? std::move(controller) : std::make_shared<s3::Controller>(key_, row().bucket)),
      profile_(s3::provider::resolve(key_ ? key_->provider : vault::model::S3Provider::Other)), state_(row().state) {
    resolveStorageTier();
    controller_->setUsageRemote(ref());   // feeds the local usage ledger (recovery cost estimates)
    applyLayout();
    remote_access::refresh(ref());        // the access gate as the database says (storage/RemoteAccess.hpp)
    remote_access::follow(ref(), state());
    bucket_ahead::refresh(ref());
}

Remote::~Remote() = default;

const vault::model::VaultRemote& Remote::row() const {
    static const vault::model::VaultRemote none;
    const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(engine_.vault);
    return s3 && position_ < s3->remotes.size() ? s3->remotes[position_] : none;
}

uint32_t Remote::vaultId() const { return engine_.vault ? engine_.vault->id : 0; }

vault::model::RemoteRef Remote::ref() const { return {.vault_id = vaultId(), .id = row().id}; }

remote_access::State Remote::access() const { return remote_access::state(ref()); }

void Remote::setState(const vault::model::RemoteState state) const {
    db::query::vault::Remote::setState(ref(), state);
    state_.store(state);
    remote_access::follow(ref(), state);
}

bool Remote::finishFilling() const {
    if (!db::query::vault::Remote::finishFilling(ref())) return false;
    auto filling = vault::model::RemoteState::Filling;
    state_.compare_exchange_strong(filling, vault::model::RemoteState::Active);
    return true;
}

bool Remote::syncs() const {
    const auto now = state();
    return now == vault::model::RemoteState::Filling || now == vault::model::RemoteState::Active;
}

bool Remote::allowsReads() const { return remote_access::allowsReads(remote_access::mode(ref())); }

bool Remote::allowsWrites() const { return remote_access::allowsWrites(remote_access::mode(ref())); }

void Remote::requireWrite(const std::string_view operation) const {
    remote_access::requireWrite(ref(), operation);
    // Only a manifest says whose state a bucket holds, and a vault without a uid has none yet.
    if (stateKnown_.load() || !usesManifestV2() || !engine_.vault->uid || !controller_ || !engine_.encryptionManager) return;
    try {
        if (manifestV2()->bucketAhead()) remote_access::requireWrite(ref(), operation);   // held now: refused
    } catch (const vl::vaultfmt::manifest::ChainRejected&) {
        // A root the chain rules refuse is the pass's to stop on; it isn't this server's own.
    } catch (const s3::RootGone&) {
        // So is a missing one (sync::Cloud::lookAtEncryptedBucket), and no publish writes a new one before that.
    }
    stateKnown_ = true;
}

void Remote::requireKnownState(const bool apply) const {
    if (stateKnown_.load() || !usesManifestV2()) return;
    try {
        if (apply) (void)refreshRemoteIndexFromManifestIfChanged();
        else requireWrite("sync");
        stateKnown_ = true;
    } catch (const remote_access::Restricted& e) {
        throw sync::model::SyncStalled(std::string(bucket_ahead::kStop) + ": " + e.what(), {.code = diag::Code::BucketAhead, .stage = diag::Stage::Manifest});
    } catch (const sync::model::SyncStalled&) {
        throw;
    } catch (const s3::RequestBudgetExceeded&) {
        throw;
    } catch (const std::exception& e) {
        log::Registry::cloud()->debug("[CloudStorageEngine] Vault {}: the bucket's state was not checked yet: {}", vaultId(),
                                      e.what());
    }
}

std::optional<vh::sync::vault_manifest::AheadReport> Remote::previewAhead() const {
    if (!usesManifestV2()) return std::nullopt;
    auto report = manifestV2()->previewAhead();
    stateKnown_ = !report;
    if (!report) bucket_ahead::settleWaiting(ref());
    return report;
}

void Remote::resolveStorageTier() {
    storageTier_.reset();
    const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(engine_.vault);
    if (!s3 || !profile_ || position_ >= s3->remotes.size()) return;

    auto& tier = s3->remotes[position_].storage_tier_id;
    const auto resolution = profile_->normalizeStorageTier(tier);
    if (!resolution.ok) throw std::runtime_error(resolution.error);

    storageTier_ = resolution.resolved;
    if (resolution.normalized_id) tier = resolution.normalized_id;
    else if (tier && s3::provider::isProviderDefaultTierValue(*tier)) tier.reset();
}

void Remote::applyLayout() const {
    if (controller_) controller_->setOpaqueLayout(engine_.opaqueLayout());
    std::scoped_lock lock(manifestV2Mutex_);
    manifestV2_.reset();   // created again on first use, for this controller and the layout the vault has now
}

Remote::ContentTier Remote::contentTierAt(const std::filesystem::path& vaultPath) const {
    auto path = vaultPath.string();
    if (!path.starts_with('/')) path.insert(path.begin(), '/');
    const auto settings = directoryTiers();
    for (const auto& [directory, tier, error] : settings->entries) {
        if (directory != "/" && path != directory && !path.starts_with(directory + "/")) continue;
        if (!tier)
            throw std::runtime_error("the storage tier set for " + directory + " can't be used (vh fs tier): " + error);
        return {.tier = tier, .directory = directory};
    }
    return {.tier = storageTier_, .directory = std::nullopt};
}

std::optional<s3::provider::StorageTier> Remote::contentTierFor(const std::filesystem::path& vaultPath) const {
    return contentTierAt(vaultPath).tier;
}

std::vector<s3::provider::StorageTier> Remote::directoryTierChoices() const {
    std::vector<s3::provider::StorageTier> out;
    for (const auto& entry : directoryTiers()->entries) {
        if (!entry.tier || (storageTier_ && storageTier_->id == entry.tier->id)) continue;
        if (std::ranges::none_of(out, [&](const auto& t) { return t.id == entry.tier->id; })) out.push_back(*entry.tier);
    }
    return out;
}

std::optional<std::string> Remote::writeStorageClass(const std::filesystem::path& vaultPath) const {
    const auto tier = contentTierFor(vaultPath);
    return tier ? tier->wire_class : std::nullopt;
}

std::shared_ptr<const Remote::DirectoryTiers> Remote::directoryTiers() const {
    using Setting = db::query::fs::DirectoryTier;
    const auto epoch = Setting::epoch();   // before the query: a change meanwhile makes this answer stale, not kept
    {
        std::scoped_lock lock(directoryTiersMutex_);
        if (directoryTiers_ && directoryTiers_->epoch == epoch) return directoryTiers_;
    }
    auto loaded = std::make_shared<DirectoryTiers>();
    loaded->epoch = epoch;
    if (engine_.vault && profile_ && db::Transactions::dbPool_ && !profile_->storageTiers().empty())
        for (const auto& row : Setting::list(ref())) {
            auto resolution = profile_->normalizeStorageTier(row.tier_id);
            loaded->entries.push_back({.directory = row.path.string(), .tier = std::move(resolution.resolved),
                                       .error = std::move(resolution.error)});
        }
    std::ranges::sort(loaded->entries, std::ranges::greater{}, [](const auto& e) { return e.directory.size(); });
    std::scoped_lock lock(directoryTiersMutex_);
    directoryTiers_ = loaded;
    return loaded;
}

s3::RequestOptions Remote::requestOptionsFor(const s3::provider::RequestOperation operation,
                                             const std::string& objectKey,
                                             const std::filesystem::path& vaultPath) const {
    if (!profile_ || sync::model::remote_manifest::isVaulthallaManifestKey(objectKey)) return {};

    const auto mutation = profile_->requestMutation(operation, contentTierFor(vaultPath));
    s3::RequestOptions options;
    options.system_headers = mutation.system_headers;
    return options;
}

bool Remote::usesManifestV2() const { return engine_.opaqueLayout(); }

bool Remote::keepsVersions() const {
    if (writeCapability() == vl::vaultfmt::manifest::WriteCapability::VersionLog) return true;
    return db::query::recovery::Policy::get(vaultId()).mode == recovery::Mode::ProviderVersioning;
}

bool Remote::manifestNamesOtherWriters() const {
    if (!usesManifestV2()) return false;
    const auto self = db::query::device::Devices::nodeId();
    for (const auto& w : db::query::sync::Manifest::state(ref()).writers)
        if (w != self) return true;
    return false;
}

vl::vaultfmt::manifest::WriteCapability Remote::writeCapability() const {
    const auto resolved = bucket_capability::resolve(ref(), *controller_);
    if (resolved.changed)
        throw sync::model::SyncStalled("the bucket refused a conditional write although its probe found support "
                                       "(bucket_capability_changed): check the vault's endpoint, then run vh vault storage probe " +
                                       std::to_string(vaultId()), {.code = diag::Code::S3Unsupported, .stage = diag::Stage::Manifest});
    return resolved.capability;
}

std::shared_ptr<vh::sync::vault_manifest::Service> Remote::manifestV2() const {
    const auto mode = writeCapability();
    const auto& vault = engine_.vault;
    std::scoped_lock lock(manifestV2Mutex_);
    if (!manifestV2_ || manifestV2Mode_ != mode) {
        if (!vault->uid) throw std::runtime_error("an opaque_v1 vault without a uid can't publish its manifest");
        manifestStore_ = std::make_shared<s3::ManifestStore>(controller_, mode);
        manifestStore_->watchRoot({.beforeWriting = [this](auto& store) { requireRoot(store); },
                                   .missing = [this] {
                                       if (rootExpected()) throw s3::RootGone("the bucket's manifest root is gone");
                                   }});
        manifestV2_ = std::make_shared<vh::sync::vault_manifest::Service>(ref(), *vault->uid, manifestStore_,
                                                                          engine_.encryptionManager);
        manifestV2Mode_ = mode;
    }
    return manifestV2_;
}

void Remote::requireRoot(s3::ManifestStore& store) const {
    namespace mf = vl::vaultfmt::manifest;
    if (rootMayBeWritten_) return;
    const auto known = db::query::sync::Manifest::state(ref());
    if (!known.root_sha256) return;   // the vault's first
    const auto read = store.rootRead();
    if (!read && known.etag && store.headEtag(std::string(mf::kRootKey)) == known.etag) return;
    const auto root = read ? *read : store.get(std::string(mf::kRootKey), std::nullopt);
    if (!root && !known.etag) return;   // it starts over
    if (root) try {
            (void)mf::openRoot(root->bytes, *engine_.vault->uid, vh::sync::vault_manifest::keyLookupOf(engine_.encryptionManager));
            return;
        } catch (const vl::vaultfmt::vhf1::Error&) {
        } catch (const mf::FormatError&) {
        }
    throw s3::RootGone("the bucket's manifest root is gone");
}

bool Remote::rootExpected() const {
    if (rootMayBeWritten_) return false;
    const auto known = db::query::sync::Manifest::state(ref());
    return known.root_sha256 && known.etag;
}

bool Remote::manifestIsAnothers() const {
    return manifestV2()->noRoot() && headObjectKeyStrict(std::string(vl::vaultfmt::manifest::kRootKey));
}

void Remote::writeRootAgain() const {
    std::vector<std::string> envelopes;
    for (const auto& o : [&] { (void)manifestV2(); return manifestStore_->list(std::string(vl::keykit::kev1::kObjectPrefix)); }())
        envelopes.push_back(o.key.substr(vl::keykit::kev1::kObjectPrefix.size()));
    db::query::vault::RecoveryGrants::keepStored(ref(), envelopes);
    letRootBeWritten();
    requestManifestPublish();
}

vl::vaultfmt::manifest::Content Remote::loadManifestFromBucket() const {
    if (!engine_.opaqueLayout()) throw std::logic_error("only an opaque_v1 vault has a manifest v2");
    if (!engine_.encryptionManager) throw diag::Error({.code = diag::Code::KeyMissing}, "Vault has no encryption key loaded");
    storage::s3::ManifestStore store(controller_);
    const auto em = engine_.encryptionManager;
    const vl::vaultfmt::vhf1::KeyLookup keys = [em](const uint32_t version) -> crypto::SecretKeyPtr {
        try {
            return em->historicalKeySnapshot(version);
        } catch (const std::exception&) {
            return nullptr;
        }
    };
    return vl::vaultfmt::manifest::load(store, em->vaultUid(), keys,
                                        {.known = std::nullopt, .use_provider_versions = false,
                                         .root_object = std::nullopt})
        .content;
}

void Remote::stalledOn(const vh::sync::vault_manifest::ApplyStopped& e) const {
    if (std::string_view(e.code()) == bucket_ahead::kStop) stateKnown_ = false;   // every pass looks again
    throw sync::model::SyncStalled(std::string(e.code()) + ": " + e.what(), e.reason());
}

void Remote::publishManifestV2(const bool onlyIfChanged) const {
    if (db::query::sync::BucketRule::bucket(ref()).stopped_at) return;   // it isn't the vault's any more
    try {
        const auto manifest = manifestV2();
        manifestStore_->publishBegins();
        if (onlyIfChanged) (void)manifest->publishIfChanged();
        else (void)manifest->publish();
        remoteIndexPublishPending_ = false;
        if (rootMayBeWritten_.exchange(false)) try {   // a chain that goes on doesn't write the hint again
                const auto hint = vl::vaultfmt::manifest::layoutHint(*engine_.vault->uid);
                (void)manifestStore_->putOnce(std::string(vl::vaultfmt::manifest::kLayoutKey), {hint.begin(), hint.end()});
            } catch (const vl::vaultfmt::manifest::PreconditionFailed&) {
            }
    } catch (const s3::RootGone&) {
        remoteIndexPublishPending_ = true;
        log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: the bucket's manifest root is gone; nothing is written before "
                                     "the next pass has looked at the bucket", vaultId());
        return;
    } catch (const vl::vaultfmt::manifest::ChainRejected& e) {
        throw sync::model::SyncStalled(std::string("the bucket's manifest root was refused: ") + e.what(), {.code = diag::Code::ManifestRefused, .stage = diag::Stage::Manifest});
    } catch (const vl::vaultfmt::manifest::PublishConflict& e) {
        throw sync::model::SyncStalled(e.what(), {.code = diag::Code::ManifestConflict, .stage = diag::Stage::Manifest});
    } catch (const vl::vaultfmt::manifest::PublishUnsettled& e) {
        throw sync::model::SyncStalled(e.what(), {.code = diag::Code::ManifestUnsettled, .stage = diag::Stage::Manifest});
    } catch (const vl::vaultfmt::manifest::PublishUnsupported&) {
        // Nothing was written: no segment, no root (spec 06 §7). The pass stalls with the reason; health lists the vault.
        vl::vaultfmt::manifest::WriteCapability mode{};
        {
            std::scoped_lock lock(manifestV2Mutex_);
            mode = manifestV2Mode_;
        }
        throw sync::model::SyncStalled("manifest_publish_unsupported: " + bucket_capability::unpublishableReason(mode), {.code = diag::Code::S3Unsupported, .stage = diag::Stage::Manifest});
    } catch (const vl::vaultfmt::manifest::ConditionsUnsupported& e) {
        throw sync::model::SyncStalled(bucket_capability::noteChanged(ref(), e.what()), {.code = diag::Code::S3Unsupported, .stage = diag::Stage::Manifest});
    } catch (const vl::vaultfmt::manifest::ApplyIncomplete& e) {
        throw sync::model::SyncStalled(e.what(), {.code = diag::Code::ManifestIncomplete, .stage = diag::Stage::Manifest});
    } catch (const vl::vaultfmt::manifest::WriterFloorRefused& e) {
        // Nothing was written; recorded and alerted once by the service. The vault waits for this server's upgrade.
        throw sync::model::SyncStalled(std::string(vh::sync::vault_manifest::kWriterFloorStop) + ": " + e.what(), {.code = diag::Code::ServerOutdated, .stage = diag::Stage::Manifest});
    } catch (const vh::sync::vault_manifest::ApplyStopped& e) {
        stalledOn(e);
    }
    try {
        (void)manifestV2()->collectSharedOrphans(std::time(nullptr));
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Shared-trash collection failed for vault {}: {}", vaultId(),
                                     e.what());
    }
    try {
        (void)manifestV2()->collectGarbageIfDue();
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Manifest segment collection failed for vault {}: {}",
                                     vaultId(), e.what());
    }
}

bool Remote::refreshRemoteIndexFromManifestIfChanged(const bool passBegins) const {
    using namespace object_headers;
    if (usesManifestV2()) {
        // The v2 manifest is verified (chain rules, operator alert on rollback or fork) and, when another writer's
        // root is the head, applied to the database (design/sync/manifest-applier.md): its index rows are written
        // there, so the pass reads its index as before (never the path-keyed manifest load below).
        const auto known = db::query::sync::Manifest::state(ref());
        manifestSeen_ = manifestGone_ = false;
        manifestStartsOver_ = known.root_sha256 && !known.etag;
        try {
            const auto manifest = manifestV2();
            (void)manifest->applyRemote();
            manifestGone_ = known.root_sha256 && manifest->noRoot();
            manifestSeen_ = known.root_sha256 && !manifestGone_;
        } catch (const s3::RootGone&) {
            manifestGone_ = true;
        } catch (const vl::vaultfmt::manifest::ChainRejected& e) {
            throw sync::model::SyncStalled(std::string("the bucket's manifest root was refused: ") + e.what(), {.code = diag::Code::ManifestRefused, .stage = diag::Stage::Manifest});
        } catch (const vh::sync::vault_manifest::ApplyStopped& e) {
            stalledOn(e);
        }
        return false;
    }
    const std::string manifestKey = sync::model::remote_manifest::INDEX_V1_KEY;
    s3::Controller::resetLastHeadOutcome();
    const auto head = controller_->getHeadObject(manifestKey);
    const auto localEtag = db::query::sync::RemoteObjectIndex::getManifestETag(ref(), manifestKey);
    const auto answer = s3::Controller::lastHeadOutcome();
    manifestSeen_ = head.has_value();
    manifestGone_ = !head && localEtag && answer.performed && answer.transport_ok && answer.http_status == 404;
    if (head) noteClock(*head);
    if (!head) {
        // Expected on a vault's first pass (nothing published yet); an outage reads the same and is logged by the HEAD.
        log::Registry::cloud()->debug("[CloudStorageEngine] No remote index manifest for vault {}", vaultId());
        return false;
    }

    const auto remoteEtag = header_value(*head, "ETag");
    if (remoteEtag && localEtag && *remoteEtag == *localEtag &&
        db::query::sync::RemoteObjectIndex::count(ref()) > 0) {
        db::query::sync::RemoteObjectIndex::upsertManifestETag(ref(), manifestKey, remoteEtag);
        return true;
    }

    std::vector<uint8_t> buffer;
    controller_->downloadToBuffer(manifestKey, buffer);
    const std::string manifest(buffer.begin(), buffer.end());
    const auto metadata = sync::model::remote_manifest::inspectIndexV1Metadata(manifest, vaultId());
    const auto files = sync::model::remote_manifest::parseIndexV1(manifest, vaultId());
    if (passBegins && localEtag) notePublishedSince(files);   // later the pass is ahead of the manifest itself
    db::query::sync::RemoteObjectIndex::replaceFromManifest(ref(), files);
    remoteIndexPublishPending_ = false;   // the index is the manifest's again
    db::query::sync::RemoteObjectIndex::upsertManifestState(
        ref(),
        manifestKey,
        remoteEtag,
        metadata.generated_at == 0 ? std::optional<std::time_t>{} : std::make_optional(metadata.generated_at),
        metadata.object_count,
        metadata.object_checksum);
    return true;
}

void Remote::notePublishedSince(const std::vector<std::shared_ptr<vh::fs::model::File>>& files) const {
    using Rule = db::query::sync::BucketRule;
    std::unordered_map<std::string, const vh::fs::model::File*> there;
    for (const auto& f : files) there.emplace(db::encoding::to_utf8_string(vh::fs::model::makeAbsolute(f->path).u8string()), f.get());
    std::vector<std::pair<std::string, std::string>> later;
    std::vector<std::string> gone;
    std::unordered_set<std::string> known;
    for (const auto& [_, base] : db::query::sync::Conflict::baselines(ref())) {
        if (!base.object_key || !base.remote_etag) continue;
        known.insert(*base.object_key);
        const auto it = there.find(*base.object_key);
        if (it == there.end()) gone.push_back(*base.object_key);
        else if (it->second->remote_etag && s3::etag::unquoted(*it->second->remote_etag) != s3::etag::unquoted(*base.remote_etag))
            later.emplace_back(*base.object_key, *it->second->remote_etag);
    }
    for (const auto& f : db::query::fs::File::listFilesInDir(vaultId())) {   // files this database never saw in the bucket
        const auto key = db::encoding::to_utf8_string(vh::fs::model::makeAbsolute(f->path).u8string());
        if (const auto it = there.find(key); it != there.end() && !known.contains(key) && it->second->remote_etag)
            later.emplace_back(key, *it->second->remote_etag);
    }
    if (later.empty() && gone.empty()) return;
    log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: the bucket's index is newer than this database: this server put {} "
                                 "object(s) there and deleted {} later than the database knows", vaultId(), later.size(), gone.size());
    Rule::published(ref(), later, gone);
}

void Remote::publishRemoteIndexManifest(const std::optional<std::string>& expectedETag) const {
    using namespace object_headers;
    if (usesManifestV2() && db::query::sync::BucketRule::bucket(ref()).stopped_at) return;   // not even asked
    requireWrite("manifest publish");
    if (usesManifestV2()) {
        publishManifestV2();
        return;
    }
    const auto files = db::query::sync::RemoteObjectIndex::listFiles(ref());
    const auto manifest = sync::model::remote_manifest::buildIndexV1(vaultId(), files);
    const auto metadata = sync::model::remote_manifest::inspectIndexV1Metadata(manifest, vaultId());
    const std::vector<uint8_t> payload(manifest.begin(), manifest.end());

    // The index is a sync cache one server writes and a full LIST rebuilds: on a bucket without conditional writes
    // (spec 06 §7) it is PUT plainly; elsewhere If-Match / If-None-Match keep a concurrent publish from being lost.
    const bool conditions = vl::vaultfmt::manifest::sendsPreconditions(writeCapability());
    const auto ifMatch = conditions ? expectedETag : std::optional<std::string>{};
    const auto ifNoneMatch = !conditions || ifMatch
        ? std::optional<std::string>{}
        : std::make_optional<std::string>("*");

    if (!conditions && expectedETag && !headObjectKeyStrict(sync::model::remote_manifest::INDEX_V1_KEY))
        throw s3::ConditionalRequestFailed("the bucket's index is gone");   // as If-Match says elsewhere

    auto options = requestOptionsFor(s3::provider::RequestOperation::PutObject,
                                     sync::model::remote_manifest::INDEX_V1_KEY, {});
    options.metadata = {{"vh-manifest-version", std::to_string(sync::model::remote_manifest::INDEX_V1_VERSION)}};

    try {
        controller_->uploadBufferWithMetadataConditional(
            sync::model::remote_manifest::INDEX_V1_KEY,
            payload,
            options,
            ifMatch,
            ifNoneMatch);
    } catch (const s3::PreconditionsUnsupported& e) {
        throw sync::model::SyncStalled(bucket_capability::noteChanged(ref(), e.what()), {.code = diag::Code::S3Unsupported, .stage = diag::Stage::Manifest});
    }

    remoteIndexPublishPending_ = false;   // the manifest now carries the whole index

    const auto head = controller_->getHeadObject(sync::model::remote_manifest::INDEX_V1_KEY);
    db::query::sync::RemoteObjectIndex::upsertManifestState(
        ref(),
        sync::model::remote_manifest::INDEX_V1_KEY,
        head ? header_value(*head, "ETag") : std::nullopt,
        metadata.generated_at == 0 ? std::optional<std::time_t>{} : std::make_optional(metadata.generated_at),
        metadata.object_count,
        metadata.object_checksum);
}

void Remote::publishRemoteIndexManifestWithRetry() const {
    using namespace object_headers;
    if (usesManifestV2()) {
        publishManifestV2();  // bounded retries and merges of its own (vl::vaultfmt::manifest::publish)
        return;
    }
    std::string lastConflict;
    auto expectedETag = db::query::sync::RemoteObjectIndex::getManifestETag(
        ref(),
        sync::model::remote_manifest::INDEX_V1_KEY);
    // The index is what proves that this is the vault's bucket (sync::Cloud::requireSameBucket). One that disappeared is
    // written again only after a pass has seen that the files are still there, and forgotten the old one.
    const auto known = expectedETag.has_value();
    const auto leaveIt = [&] {
        log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: the bucket's index is gone; it isn't written again before the "
                                     "next pass has looked at the bucket", vaultId());
    };

    for (int attempt = 1; attempt <= REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS; ++attempt) {
        try {
            publishRemoteIndexManifest(expectedETag);
            return;
        } catch (const s3::ConditionalRequestFailed& e) {
            lastConflict = e.what();
            log::Registry::cloud()->warn(
                "[CloudStorageEngine] Remote index manifest publish conflict for vault {}; refreshing ETag before retry {}/{}",
                vaultId(),
                attempt,
                REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS);

            const auto head = controller_->getHeadObject(sync::model::remote_manifest::INDEX_V1_KEY);
            if (!head && known) return leaveIt();
            expectedETag = head ? header_value(*head, "ETag") : std::nullopt;
            db::query::sync::RemoteObjectIndex::upsertManifestETag(
                ref(),
                sync::model::remote_manifest::INDEX_V1_KEY,
                expectedETag);
        }
    }

    throw diag::Error({.code = diag::Code::ManifestConflict, .stage = diag::Stage::Manifest},
        "remote index manifest publish conflict after " +
        std::to_string(REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS) +
        " attempts" +
        (lastConflict.empty() ? std::string{} : ": " + lastConflict));
}

void Remote::markRemoteIndexRebuilt() const { remoteIndexPublishPending_ = true; }

bool Remote::remoteIndexPublishPending() const { return remoteIndexPublishPending_; }

void Remote::requestManifestPublish() const {
    if (usesManifestV2()) remoteIndexPublishPending_ = true;
}

void Remote::publishPendingRemoteIndexManifest() const noexcept {
    if (!remoteIndexPublishPending_) return;
    try {
        publishRemoteIndexManifestWithRetry();
    } catch (const std::exception& e) {
        log::Registry::cloud()->error("[CloudStorageEngine] Remote index manifest publish failed for vault {}: {}",
                                      vaultId(), e.what());
    } catch (...) {
        log::Registry::cloud()->error("[CloudStorageEngine] Remote index manifest publish failed for vault {}",
                                      vaultId());
    }
}

void Remote::recordOwnUpload(const std::shared_ptr<vh::fs::model::File>& f) const {
    if (!f) return;
    auto indexed = std::make_shared<vh::fs::model::File>(*f);
    // opaque_v1: the row is the object o/<uid> (with the ETag and version id the PUT returned).
    if (engine_.opaqueLayout()) indexed->path = "/" + engine_.objectKeyOf(*f);
    if (engine_.s3Vault()->encrypt_upstream) {
        indexed->remote_encrypted = true;
    } else {
        indexed->remote_encrypted = false;
        indexed->encryption_iv.clear();
        indexed->encrypted_with_key_version = 0;
    }
    indexed->remote_storage_class = writeStorageClass(f->path);
    db::query::sync::RemoteObjectIndex::upsertFile(ref(), indexed);
    if (!engine_.opaqueLayout() && f->object_uid)
        db::query::fs::Trash::noteObject(vaultId(), vh::crypto::id::toUuid(*f->object_uid), f->path.generic_string());
}

void Remote::applyRemoteIndexMutation(const std::vector<sync::model::Action>& plan) const {
    const auto replayMutation = [&]() {
        bool mutated = false;

        for (const auto& action : plan) {
            switch (action.type) {
            case sync::model::ActionType::Upload:
                if (action.local) {
                    recordOwnUpload(action.local);
                    mutated = true;
                }
                break;
            case sync::model::ActionType::DeleteRemote:
                if (action.remote) {
                    db::query::sync::RemoteObjectIndex::deleteKey(
                        ref(), engine_.opaqueLayout() && action.remote->object_uid
                                   ? std::filesystem::path(vl::vaultfmt::keys::contentKey(*action.remote->object_uid))
                                   : action.remote->path);
                    mutated = true;
                }
                break;
            default:
                break;
            }
        }

        return mutated;
    };

    if (usesManifestV2()) {
        // Published once per pass that changed anything, after the objects it names (spec 03 §3.4). Under opaque_v1
        // a rename or move changes no object and the plan has nothing for it: the manifest itself says whether the
        // database moved on since the last publish (a pass that changed nothing writes nothing).
        const bool mutated = replayMutation();
        publishManifestV2(/*onlyIfChanged=*/!mutated && !remoteIndexPublishPending_);
        return;
    }

    // This pass rebuilt the index from a full LIST (#248): it is the bucket's truth, so it takes the plan's changes
    // and is published once, overwriting whatever manifest is there like the post-LIST publish used to (a conflict
    // refreshes the ETag; reloading the manifest here would bring back what the LIST no longer saw).
    if (remoteIndexPublishPending_) {
        (void)replayMutation();
        publishRemoteIndexManifestWithRetry();
        return;
    }

    std::string lastConflict;
    auto expectedETag = db::query::sync::RemoteObjectIndex::getManifestETag(
        ref(),
        sync::model::remote_manifest::INDEX_V1_KEY);
    if (!expectedETag) {
        (void)refreshRemoteIndexFromManifestIfChanged();
        expectedETag = db::query::sync::RemoteObjectIndex::getManifestETag(
            ref(),
            sync::model::remote_manifest::INDEX_V1_KEY);
    }

    if (!replayMutation()) return;

    for (int attempt = 1; attempt <= REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS; ++attempt) {
        if (attempt > 1) {
            log::Registry::cloud()->warn(
                "[CloudStorageEngine] Remote index manifest publish conflict for vault {}; reloading manifest before retry {}/{}",
                vaultId(),
                attempt,
                REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS);
            (void)refreshRemoteIndexFromManifestIfChanged();
            expectedETag = db::query::sync::RemoteObjectIndex::getManifestETag(
                ref(),
                sync::model::remote_manifest::INDEX_V1_KEY);
            replayMutation();
        }

        try {
            publishRemoteIndexManifest(expectedETag);
            return;
        } catch (const s3::ConditionalRequestFailed& e) {
            lastConflict = e.what();
        }
    }

    throw sync::model::SyncStalled(
        "remote index manifest update conflict after " +
        std::to_string(REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS) +
        " attempts" +
        (lastConflict.empty() ? std::string{} : ": " + lastConflict), {.code = diag::Code::ManifestConflict, .stage = diag::Stage::Manifest});
}

std::unordered_map<std::u8string, std::shared_ptr<vh::fs::model::File>>
Remote::getGroupedFilesFromS3(const std::filesystem::path& prefix, std::vector<vh::fs::model::OddObject>* odd) const {
    // opaque_v1: the content objects (keyed /o/<uid>) of one whole-bucket listing; foreign objects are not files.
    if (engine_.opaqueLayout()) return vh::fs::model::groupEntriesByPath(listOpaqueBucket().objects);
    auto files = vh::fs::model::filesFromS3XML(controller_->listObjects(prefix), odd);
    // path_v0: an o/<uid> object is the bucket layout migration's (#373, vault/LayoutMigration.hpp), written before the
    // vault cuts over to opaque_v1, never a vault path: it is not a file of the path-keyed tree.
    std::erase_if(files, [](const std::shared_ptr<vh::fs::model::File>& f) {
        return vl::vaultfmt::keys::classify(vh::fs::model::stripLeadingSlash(f->path).string()) ==
               vl::vaultfmt::keys::KeyClass::Content;
    });
    return vh::fs::model::groupEntriesByPath(std::move(files));
}

Remote::OpaqueListing Remote::listOpaqueBucket() const {
    if (!engine_.opaqueLayout()) throw std::logic_error("listOpaqueBucket is for opaque_v1 vaults");
    OpaqueListing out;
    // The whole bucket in one listing: the query carries no prefix, so no name (spec 01 §4.3 rule 5); content and
    // foreign objects are told apart here. .vaulthalla/ objects are the manifest's (filesFromS3XML drops them).
    for (auto& f : vh::fs::model::filesFromS3XML(controller_->listObjects({}))) {
        const auto key = vh::fs::model::stripLeadingSlash(f->path).string();
        switch (vl::vaultfmt::keys::classify(key)) {
        case vl::vaultfmt::keys::KeyClass::Content:
            f->object_uid = vl::vaultfmt::keys::uidOfContentKey(key);
            f->remote_encrypted = true;
            out.objects.push_back(std::move(f));
            break;
        case vl::vaultfmt::keys::KeyClass::Metadata:
            break;
        case vl::vaultfmt::keys::KeyClass::Foreign:
            out.foreign.push_back(key);
            break;
        }
    }
    return out;
}

std::string Remote::getRemoteContentHash(const std::filesystem::path& rel_path) const {
    using namespace object_headers;
    if (engine_.opaqueLayout()) return "";   // no content-hash metadata (spec 01 §4.3)
    if (const auto head = controller_->getHeadObject(vh::fs::model::stripLeadingSlash(rel_path)))
        if (const auto hash = header_value(*head, META_CONTENT_HASH)) return *hash;
    return "";
}

void Remote::noteClock(const std::unordered_map<std::string, std::string>& headers) const {
    const auto date = object_headers::header_value(headers, "Date");
    if (const auto at = date ? s3::parseHttpDate(*date) : std::nullopt) clockAhead_ = *at - std::time(nullptr);
}

std::shared_ptr<vh::fs::model::File> Remote::indexRowOf(const std::string& key, const ObjectHead& head) {
    auto file = std::make_shared<vh::fs::model::File>(key, head.content_length.value_or(0),
                                                      std::make_optional(head.last_modified.value_or(std::time(nullptr))));
    if (!head.etag.empty()) file->remote_etag = head.etag;
    if (!head.archive.storage_class.empty()) file->remote_storage_class = head.archive.storage_class;
    file->remote_encrypted = head.encrypted;
    if (head.encrypted && !head.iv_b64.empty()) {
        file->encryption_iv = head.iv_b64;
        file->encrypted_with_key_version = head.key_version;
    }
    file->content_hash = head.content_hash;
    return file;
}

bool Remote::relearnObject(const std::string& key) const {
    const auto head = headObjectKeyStrict(key);
    if (head) db::query::sync::RemoteObjectIndex::upsertEventFile(ref(), indexRowOf(key, *head));
    else db::query::sync::RemoteObjectIndex::deleteKey(ref(), key);
    return head.has_value();
}

std::optional<Remote::ObjectHead> Remote::headObjectKey(const std::string& objectKey) const {
    using namespace object_headers;
    const auto head = controller_->getHeadObject(vh::fs::model::stripLeadingSlash(objectKey));
    if (!head) return std::nullopt;
    noteClock(*head);

    ObjectHead out;
    if (const auto at = header_value(*head, "Last-Modified")) out.last_modified = s3::parseHttpDate(*at);
    if (const auto etag = header_value(*head, "ETag")) out.etag = *etag;
    if (const auto length = header_value(*head, "Content-Length")) {
        try {
            out.content_length = std::stoull(*length);
        } catch (const std::exception&) {
            out.content_length.reset();
        }
    }

    std::optional<std::pair<std::string, unsigned int>> payload;
    try {
        payload = encryption_payload_from_headers(*head);
    } catch (const std::exception&) {
        payload.reset();  // an unparsable key version is no usable encryption context
    }
    std::optional<bool> flag;
    if (const auto value = header_value(*head, META_VH_ENCRYPTED)) flag = parse_encrypted_flag(*value);
    // Objects Vaulthalla writes always carry vh-encrypted; an object without any vh metadata is plaintext. Under
    // opaque_v1 no object carries metadata, and every o/<uid> object is sealed (its header names the generation).
    out.encrypted = flag ? *flag : payload.has_value();
    if (engine_.opaqueLayout()) {
        out.encrypted = vl::vaultfmt::keys::classify(vh::fs::model::stripLeadingSlash(objectKey).string()) ==
                        vl::vaultfmt::keys::KeyClass::Content;
        out.iv_b64.clear();
        out.key_version = 0;
        out.content_hash.reset();
    }
    if (out.encrypted && payload) {
        out.iv_b64 = payload->first;
        out.key_version = payload->second;
    }
    if (const auto hash = header_value(*head, META_CONTENT_HASH); hash && !hash->empty()) out.content_hash = *hash;

    out.archive = s3::archive::fromHeaders(header_value(*head, "x-amz-storage-class"),
                                           header_value(*head, "x-amz-restore"),
                                           header_value(*head, "x-amz-archive-status"));
    out.requires_restore = out.archive.blocksRead();

    return out;
}

std::optional<Remote::ObjectHead> Remote::headObjectKeyStrict(const std::string& objectKey) const {
    s3::Controller::resetLastHeadOutcome();
    auto head = headObjectKey(objectKey);
    if (head) return head;
    const auto outcome = s3::Controller::lastHeadOutcome();
    if (outcome.performed && !(outcome.transport_ok && outcome.http_status == 404))
        throw diag::Error(outcome.why, fmt::format("HEAD of '{}' failed (HTTP {}{}): whether the object exists is unknown",
                                             objectKey, outcome.http_status,
                                             outcome.transport_ok ? "" : ", transport error"));
    return std::nullopt;
}

s3::ObjectVersionPage Remote::listObjectVersionsPage(const std::string& prefix, const std::string& keyMarker,
                                                     const std::string& versionIdMarker,
                                                     const unsigned int maxKeys) const {
    if (!controller_) throw diag::Error({.code = diag::Code::BucketRestricted}, "Cloud engine has no S3 controller");
    return controller_->listObjectVersionsPage(prefix, keyMarker, versionIdMarker, maxKeys);
}

std::optional<s3::ObjectVersionHead> Remote::headObjectVersion(const std::string& key,
                                                               const std::string& versionId) const {
    if (!controller_) throw diag::Error({.code = diag::Code::BucketRestricted}, "Cloud engine has no S3 controller");
    return controller_->headObjectVersion(key, versionId);
}

s3::GetObjectResult Remote::streamObjectVersion(const std::string& key, const std::string& versionId,
                                                const std::optional<std::string>& ifMatch,
                                                const std::optional<uint64_t> maxBytes,
                                                const std::function<void(std::span<const uint8_t>)>& sink) const {
    if (!controller_) throw diag::Error({.code = diag::Code::BucketRestricted}, "Cloud engine has no S3 controller");
    if (versionId.empty()) throw std::invalid_argument("A provider version id is required: " + key);
    s3::GetObjectOptions options;
    options.if_match = ifMatch;
    options.max_body_bytes = maxBytes;
    options.version_id = versionId;
    return controller_->streamObject(key, options, sink);
}

Remote::OwnWrite Remote::noteOwnWrite(const std::filesystem::path& key, const bool isDelete,
                                      const std::optional<uint64_t> objectSize,
                                      const std::shared_ptr<vh::fs::model::File>& file) const {
    if (!engine_.vault) return OwnWrite{};
    auto write = recovery::hooks::UpstreamWrite{.remote = ref(), .key = key.string(), .is_delete = isDelete,
                                                .object_size = isDelete ? std::nullopt : objectSize,
                                                .etag = std::nullopt, .version_id = std::nullopt,
                                                .file = isDelete ? nullptr : file};
    s3::Controller::resetLastPutOutcome();
    try {
        if (!vh::sync::events::subscriptions::activeFor(vaultId())) return OwnWrite{std::nullopt, std::move(write)};
        return OwnWrite{db::query::upstream::WriteIntent::record(
                            vaultId(), key.string(),
                            isDelete ? vh::storage::upstream::model::WriteOp::Delete
                                     : vh::storage::upstream::model::WriteOp::Put,
                            isDelete ? std::nullopt : objectSize),
                        std::move(write)};
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: could not record a write intent for '{}': {}",
                                     vaultId(), key.string(), e.what());
        return OwnWrite{std::nullopt, std::move(write)};
    }
}

void Remote::OwnWrite::done() {
    if (id_) {
        const auto id = *std::exchange(id_, std::nullopt);
        // The stored object's ETag (unquoted, as notifications carry it), so the intent only matches the event of
        // exactly this object (a restore's CopyObject included), never another writer's same-size object.
        std::optional<std::string> etag;
        if (write_ && !write_->is_delete) {
            auto tag = s3::Controller::lastPutOutcome().etag;
            if (tag.size() >= 2 && tag.front() == '"' && tag.back() == '"') tag = tag.substr(1, tag.size() - 2);
            if (!tag.empty()) etag = std::move(tag);
        }
        try {
            db::query::upstream::WriteIntent::complete(id, etag);   // lives from completion, not from the start of the upload
        } catch (const std::exception& e) {
            log::Registry::cloud()->warn("[CloudStorageEngine] write intent {}: completion not recorded: {}", id, e.what());
        }
    }
    if (auto write = std::exchange(write_, std::nullopt)) {
        if (!write->is_delete) {
            const auto outcome = s3::Controller::lastPutOutcome();
            if (!outcome.etag.empty()) write->etag = outcome.etag;
            write->version_id = outcome.version_id;
        }
        recovery::hooks::afterUpstreamWrite(*write);
    }
}

Remote::OwnWrite::~OwnWrite() {
    if (!id_) return;
    try {
        db::query::upstream::WriteIntent::remove(*id_);    // the request failed: nothing of ours will be notified
    } catch (...) {
        // Expires on its own.
    }
}

void Remote::configureS3RequestBudget(const s3::S3RequestBudget& budget) const {
    if (controller_) controller_->setRequestBudget(budget);
}

void Remote::clearS3RequestBudget() const {
    if (controller_) controller_->clearRequestBudget();
}

void Remote::resetS3RequestMetrics() const {
    if (controller_) controller_->resetRequestMetrics();
}

s3::S3RequestMetrics Remote::s3RequestMetrics() const {
    if (!controller_) return {};
    return controller_->requestMetrics();
}

void Remote::setS3ControllerForTesting(std::shared_ptr<s3::Controller> controller) {
    controller_ = std::move(controller);
    if (controller_ && engine_.vault) controller_->setUsageRemote(ref());
    stateKnown_ = false;
    applyLayout();
}

void Remote::setS3ProviderProfileForTesting(s3::provider::ProfilePtr profile) {
    profile_ = std::move(profile);
    {
        std::scoped_lock lock(directoryTiersMutex_);
        directoryTiers_.reset();   // resolved by the previous profile
    }
    resolveStorageTier();
}

void noteReadFailed(const Remote& remote, const char* why) {
    log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: a read from remote {} failed ({}); trying the next one",
                                 remote.ref().vault_id, remote.ref().id, why);
}

void throwUnread(const ReadSources& sources) {
    std::exception_ptr archived;
    for (const auto& failure : sources.failures) {
        try {
            std::rethrow_exception(failure);
        } catch (const ContentArchived&) {
            if (!archived) archived = failure;
        } catch (const ContentUnavailable&) {
            throw;
        } catch (const IntegrityError&) {
            throw;
        } catch (const std::exception& e) {
            throw ContentUnavailable(std::string("temporarily unavailable: ") + e.what(), diag::reasonOf(e));
        }
    }
    if (sources.held_back)
        throw ContentUnavailable("temporarily unavailable: the bucket that has a readable copy can't be read now", {.code = diag::Code::BucketRestricted});
    if (archived) std::rethrow_exception(archived);
    throw ContentUnavailable("no bucket of the vault holds the file's current content", {.code = diag::Code::S3NoSuchKey});
}

}
