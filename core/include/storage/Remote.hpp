#pragma once

#include "fs/Fwd.hpp"
#include "recovery/Hooks.hpp"
#include "storage/Fwd.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Capability.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "sync/Fwd.hpp"
#include "sync/model/Action.hpp"
#include "vault/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace vh::storage {

namespace s3 {
    struct RequestOptions;
    struct S3RequestBudget;
    struct S3RequestMetrics;
    struct ObjectVersionPage;
    struct ObjectVersionHead;
    struct GetObjectResult;
    class ManifestStore;
}

// One bucket of an S3 vault and everything that belongs to it (design/storage/several-buckets.md §2): its API key and
// controller, provider profile, storage tier and the directories' tiers, write capability, access gate, object index,
// manifest chain and request budget. CloudEngine owns its remotes and keeps what belongs to the vault: keys, layout, local
// files, and what needs both (upload, download, hydrate), which takes the remote it works with. A Remote lives as long as
// its engine.
class Remote {
public:
    // `position` is the remote's place in the vault's list (S3Vault::remotes). `controller` null: one is made from the
    // remote's API key.
    Remote(const CloudEngine& engine, std::size_t position, std::shared_ptr<s3::Controller> controller);
    // Without a key, provider or controller: the test seams below set them.
    Remote(const CloudEngine& engine, std::size_t position);
    ~Remote();
    Remote(const Remote&) = delete;
    Remote& operator=(const Remote&) = delete;

    [[nodiscard]] vault::model::RemoteRef ref() const;
    // Its key, bucket, tier, name and read rank as the vault's model has them (the state it had when the engine was built).
    [[nodiscard]] const vault::model::VaultRemote& row() const;

    // Every request to the bucket goes through it (metered, budgeted and protection-locked).
    [[nodiscard]] const std::shared_ptr<s3::Controller>& controller() const { return controller_; }
    [[nodiscard]] const std::shared_ptr<vault::model::APIKey>& apiKey() const { return key_; }
    [[nodiscard]] const s3::provider::ProfilePtr& providerProfile() const { return profile_; }

    // Where the remote is in its life (filling, active, paused, removing).
    [[nodiscard]] vault::model::RemoteState state() const { return state_.load(); }
    // Records it in the database, then here.
    void setState(vault::model::RemoteState state) const;
    // Filling is over. False: it was paused meanwhile, which stands.
    [[nodiscard]] bool finishFilling() const;
    // Whether sync passes run on it: not while it is paused or being removed.
    [[nodiscard]] bool syncs() const;

    // ---- access gate (storage/RemoteAccess.hpp) ----------------------------------------------------------------------
    [[nodiscard]] remote_access::State access() const;
    // The gate allows it, and the remote isn't paused.
    [[nodiscard]] bool allowsReads() const;
    [[nodiscard]] bool allowsWrites() const;
    // Throws remote_access::Restricted. The first one after a start also asks the bucket whether this server knows what it
    // holds (storage/BucketAhead.hpp): a restored server must not write to a bucket that has moved on.
    void requireWrite(std::string_view operation) const;
    // The same for a sync pass, before it does anything at all; a pass that applies roots (`apply`) also takes in a state a
    // person accepted. Throws sync::model::SyncStalled while the bucket waits for a decision. An outage is left to the
    // requests that follow, which it refuses too.
    void requireKnownState(bool apply) const;
    // Asks the bucket now whether it is ahead of this server, and what taking its state in would do here. nullopt when it
    // isn't, or can't be told (a vault without a manifest). Throws sync::vault_manifest::ApplyStopped while a pass is taking
    // it in, and the request's own failures.
    [[nodiscard]] std::optional<sync::vault_manifest::AheadReport> previewAhead() const;

    // ---- request budget ----------------------------------------------------------------------------------------------
    void configureS3RequestBudget(const s3::S3RequestBudget& budget) const;
    void clearS3RequestBudget() const;
    void resetS3RequestMetrics() const;
    [[nodiscard]] s3::S3RequestMetrics s3RequestMetrics() const;

    // ---- capability --------------------------------------------------------------------------------------------------
    // The bucket's write capability (storage/BucketCapability.hpp): the stored probe verdict, probed on first use
    // for a vault from before migration 136. Throws sync::model::SyncStalled when the bucket was probed as
    // conditional and has refused a condition since (it stays stalled until `vh vault storage probe`).
    [[nodiscard]] vl::vaultfmt::manifest::WriteCapability writeCapability() const;
    // The bucket keeps the versions an overwrite replaces: the vault's file recovery is provider_versioning (its
    // versioning was checked when that was set) or it publishes on the version log (spec 06).
    [[nodiscard]] bool keepsVersions() const;

    // ---- storage tiers -----------------------------------------------------------------------------------------------
    // The remote's own tier. What a write uses is contentTierFor(path); the tiers it may be besides this one are
    // directoryTierChoices().
    [[nodiscard]] const std::optional<s3::provider::StorageTier>& storageTier() const { return storageTier_; }
    // The storage tier new content at vaultPath is written with, and whose setting it is: the nearest directory at or
    // above vaultPath that has one (migration 202), else the remote's (nullopt tier: the provider's default). The one
    // place that decides it: every content write asks here, by the file's path in the vault. The directories'
    // settings are cached until db::query::fs::DirectoryTier::epoch() moves. Throws std::runtime_error when the
    // directory's tier is one the provider doesn't offer (nothing is written in another tier instead).
    struct ContentTier {
        std::optional<s3::provider::StorageTier> tier;
        std::optional<std::filesystem::path> directory;   // nullopt: the remote's setting
    };
    [[nodiscard]] ContentTier contentTierAt(const std::filesystem::path& vaultPath) const;
    [[nodiscard]] std::optional<s3::provider::StorageTier> contentTierFor(const std::filesystem::path& vaultPath) const;
    // The distinct tiers of the vault's directories other than the remote's own.
    [[nodiscard]] std::vector<s3::provider::StorageTier> directoryTierChoices() const;
    // Its storage class, as the provider names it: what the index records for a write at vaultPath.
    [[nodiscard]] std::optional<std::string> writeStorageClass(const std::filesystem::path& vaultPath) const;
    // What a write of objectKey, the content of the file at vaultPath, sends for the provider: the storage class of
    // contentTierFor(vaultPath). Nothing on the vault's own objects (.vaulthalla/..., no vaultPath), which must stay
    // readable at once whatever the tier.
    [[nodiscard]] s3::RequestOptions requestOptionsFor(s3::provider::RequestOperation operation,
                                                       const std::string& objectKey,
                                                       const std::filesystem::path& vaultPath) const;

    // ---- objects -----------------------------------------------------------------------------------------------------
    // What one HEAD says about a remote object.
    struct ObjectHead {
        std::string etag;
        std::optional<uint64_t> content_length;
        bool encrypted{};
        std::string iv_b64;           // empty when the object carries none (or is plaintext)
        unsigned int key_version{};
        bool requires_restore{};      // archive tier without a completed restore (archive.blocksRead())
        std::optional<std::string> content_hash;  // Vaulthalla's content-hash metadata, when present
        s3::archive::Status archive{};
        std::optional<std::time_t> last_modified{};
    };
    // What one HEAD says the object is now, as an index row.
    [[nodiscard]] static std::shared_ptr<vh::fs::model::File> indexRowOf(const std::string& key, const ObjectHead& head);
    // The index learns what the bucket has under that key now (one HEAD): the object, or that there is none. Whether it is.
    bool relearnObject(const std::string& key) const;
    // How far the provider's clock is ahead of this server's, by its last answer to a HEAD: what it says of an object's time
    // is compared with a file's only after that is taken off.
    [[nodiscard]] std::chrono::seconds clockAhead() const { return std::chrono::seconds(clockAhead_.load()); }
    // One metered HEAD by object key (a leading '/' ignored); nullopt when the object does not exist. Under opaque_v1
    // an o/<uid> object always counts as sealed (it carries no metadata; its header names the generation).
    [[nodiscard]] std::optional<ObjectHead> headObjectKey(const std::string& key) const;
    // The same, but nullopt only for a confirmed absence (404): a refused or failed HEAD throws, so an outage can
    // never read as a deletion.
    [[nodiscard]] std::optional<ObjectHead> headObjectKeyStrict(const std::string& key) const;

    [[nodiscard]] std::string getRemoteContentHash(const std::filesystem::path& rel_path) const;

    [[nodiscard]] std::unordered_map<std::u8string, std::shared_ptr<vh::fs::model::File>> getGroupedFilesFromS3(
        const std::filesystem::path& prefix = {}, std::vector<vh::fs::model::OddObject>* odd = nullptr) const;

    // opaque_v1: one full listing of the bucket (no prefix: no name in the query), classified (spec 01 §4.4).
    // objects: the o/<uid> content objects as remote rows (path "/o/<uid>", object_uid set, sealed size, ETag,
    // storage class); foreign: every key that is neither content nor .vaulthalla/ metadata.
    struct OpaqueListing {
        std::vector<std::shared_ptr<vh::fs::model::File>> objects;
        std::vector<std::string> foreign;
    };
    [[nodiscard]] OpaqueListing listOpaqueBucket() const;

    // File recovery: provider object versions (CloudEngineRestore.cpp; .claude/context/recovery.md). Metered like
    // every other request (budget, protection guard, every usage capture on the thread). The orchestration (pass
    // lease, CAS, reconciliation) lives in recovery::provider.
    //
    // One ListObjectVersions page under prefix (metadata only, never a body).
    [[nodiscard]] s3::ObjectVersionPage listObjectVersionsPage(const std::string& prefix, const std::string& keyMarker,
                                                               const std::string& versionIdMarker,
                                                               unsigned int maxKeys) const;
    // HEAD ?versionId=: nullopt only for 404; a delete marker answers delete_marker=true; outages throw.
    [[nodiscard]] std::optional<s3::ObjectVersionHead> headObjectVersion(const std::string& key,
                                                                         const std::string& versionId) const;
    // One streamed GET of key@versionId (If-Match ifMatch, aborted past maxBytes) into sink.
    s3::GetObjectResult streamObjectVersion(const std::string& key, const std::string& versionId,
                                            const std::optional<std::string>& ifMatch, std::optional<uint64_t> maxBytes,
                                            const std::function<void(std::span<const uint8_t>)>& sink) const;

    // One PUT/DELETE of Vaulthalla's own in flight. Event-driven sync (#96): while the vault has an active event
    // subscription, a write intent is recorded before the request so the notification it causes is recognised as ours
    // (best effort: a failure only costs a redundant transfer later). done() after the request succeeded: the intent
    // lives on and recovery learns of the write (recovery::hooks::afterUpstreamWrite). Destroyed without it (the request
    // threw), the intent is removed so it can never claim someone else's event.
    class OwnWrite {
    public:
        OwnWrite() = default;
        OwnWrite(std::optional<int64_t> id, std::optional<recovery::hooks::UpstreamWrite> write)
            : id_(id), write_(std::move(write)) {}
        OwnWrite(OwnWrite&& other) noexcept
            : id_(std::exchange(other.id_, std::nullopt)), write_(std::exchange(other.write_, std::nullopt)) {}
        OwnWrite& operator=(OwnWrite&&) = delete;
        OwnWrite(const OwnWrite&) = delete;
        ~OwnWrite();
        void done();
    private:
        std::optional<int64_t> id_;
        std::optional<recovery::hooks::UpstreamWrite> write_;
    };
    [[nodiscard]] OwnWrite noteOwnWrite(const std::filesystem::path& key, bool isDelete,
                                        std::optional<uint64_t> objectSize,
                                        const std::shared_ptr<vh::fs::model::File>& file = nullptr) const;

    // ---- index and manifest ------------------------------------------------------------------------------------------
    // The recorded manifest root names a writer other than this server (remote_manifest_state.writers): a trash
    // is then purged here without a remote DELETE (sync::Local::removeTrashedFiles).
    [[nodiscard]] bool manifestNamesOtherWriters() const;
    [[nodiscard]] bool refreshRemoteIndexFromManifestIfChanged(bool passBegins = false) const;
    // As the last refresh found it: the bucket's own index (index-v1.json, or an encrypted bucket's root) is there; or it is proven
    // not to be, though this server had published one. Neither: the bucket gave no answer, or never had one.
    [[nodiscard]] bool manifestSeen() const { return manifestSeen_; }
    [[nodiscard]] bool manifestGone() const { return manifestGone_; }
    // Encrypted: somebody decided that everything goes up again (db::query::sync::BucketRule::startOver), and no root was
    // published since. An index that is there, but not this vault's: another vault's bucket.
    [[nodiscard]] bool manifestStartsOver() const { return manifestStartsOver_; }
    [[nodiscard]] bool manifestIsAnothers() const;
    // Encrypted: this server published a root, and it should be there still.
    [[nodiscard]] bool rootExpected() const;
    // An encrypted bucket's root is missing, and nothing is written into the bucket before this: a pass has seen that it is the
    // vault's bucket all the same (sync::Cloud::lookAtEncryptedBucket), or that it is to become it. The next publish writes what
    // Vaulthalla keeps there: root, layout hint, and the recovery envelopes it lacks.
    void writeRootAgain() const;
    // Only the root: a vault that was just recovered from this bucket.
    void letRootBeWritten() const { rootMayBeWritten_ = true; }
    void publishRemoteIndexManifest(const std::optional<std::string>& expectedETag = std::nullopt) const;
    void publishRemoteIndexManifestWithRetry() const;
    // The index was just rebuilt from a full LIST (Cloud::initBins): the pass's applyRemoteIndexMutation publishes
    // it together with the plan's changes, so a pass publishes the manifest once (#248). Any successful publish
    // or a reload from the manifest clears it.
    void markRemoteIndexRebuilt() const;
    [[nodiscard]] bool remoteIndexPublishPending() const;
    // Recovery recipients (#370): an opaque_v1 vault's next pass republishes its manifest root (grants, envelopes).
    void requestManifestPublish() const;
    // Publishes a rebuilt index that applyRemoteIndexMutation did not (failed operations, an error after the
    // LIST). No-op when nothing is pending; logs instead of throwing.
    void publishPendingRemoteIndexManifest() const noexcept;
    // Records the plan's uploads/remote deletes in the index and publishes the manifest when it changed. After a
    // rebuild (markRemoteIndexRebuilt) the index is the bucket's truth: it publishes even without changes and a
    // conflict refreshes the ETag (as the post-LIST publish did) instead of reloading the index from the manifest.
    void applyRemoteIndexMutation(const std::vector<sync::model::Action>& plan) const;
    // The index row of one object Vaulthalla just PUT for `f` (o/<uid> under opaque_v1, with the PUT's ETag and
    // version id), without publishing: key rotation and salvage re-seal objects outside a sync plan, and the
    // manifest's object reference must name the object the bucket now holds (#371).
    void recordOwnUpload(const std::shared_ptr<vh::fs::model::File>& f) const;
    // The vault's manifest v2 as the bucket holds it now, loaded with only the key material (no fallbacks to
    // provider versions): the layout migration's bucket-only check before anything legacy is deleted.
    [[nodiscard]] vl::vaultfmt::manifest::Content loadManifestFromBucket() const;

    // The vault's layout decides the controller's request rules and the manifest's format: applied when the controller
    // is set, and again by CloudEngine::adoptStorageLayout.
    void applyLayout() const;

    void setS3ControllerForTesting(std::shared_ptr<s3::Controller> controller);
    void setS3ProviderProfileForTesting(s3::provider::ProfilePtr profile);

private:
    const CloudEngine& engine_;
    const std::size_t position_;
    std::shared_ptr<vault::model::APIKey> key_;
    std::shared_ptr<s3::Controller> controller_;
    s3::provider::ProfilePtr profile_;
    std::optional<s3::provider::StorageTier> storageTier_;
    mutable std::atomic<vault::model::RemoteState> state_;
    mutable std::atomic<int64_t> clockAhead_{0};
    void noteClock(const std::unordered_map<std::string, std::string>& headers) const;

    struct DirectoryTiers {
        struct Entry {
            std::string directory;
            std::optional<s3::provider::StorageTier> tier;
            std::string error;   // without a tier: why the provider doesn't offer it
        };
        uint64_t epoch{};
        std::vector<Entry> entries;   // deepest first
    };
    mutable std::mutex directoryTiersMutex_;
    mutable std::shared_ptr<const DirectoryTiers> directoryTiers_;
    [[nodiscard]] std::shared_ptr<const DirectoryTiers> directoryTiers() const;

    // The bucket was asked since the start whether this server knows what it holds, and it does (requireWrite).
    mutable std::atomic<bool> stateKnown_{false};
    mutable std::atomic<bool> manifestSeen_{false}, manifestGone_{false}, manifestStartsOver_{false};
    // The bucket's index names other objects than this database last agreed on: this server published it later and was restored
    // since. What it says is noted before it takes the index's place (db::query::sync::BucketRule::published).
    void notePublishedSince(const std::vector<std::shared_ptr<vh::fs::model::File>>& files) const;

    // markRemoteIndexRebuilt: the index holds a full LIST the manifest doesn't have yet.
    mutable std::atomic<bool> remoteIndexPublishPending_{false};
    // opaque_v1 vaults: the encrypted manifest v2 (#368, spec 03) replaces index-v1.json. Created on first use, and
    // again when the bucket's write capability changes (its store's mode() is fixed at construction).
    mutable std::mutex manifestV2Mutex_;
    mutable std::shared_ptr<sync::vault_manifest::Service> manifestV2_;
    mutable vl::vaultfmt::manifest::WriteCapability manifestV2Mode_{vl::vaultfmt::manifest::WriteCapability::Unknown};
    mutable std::shared_ptr<s3::ManifestStore> manifestStore_;   // the one behind it
    mutable std::atomic<bool> rootMayBeWritten_{false};
    // Before a publish writes anything: throws RootGone while the bucket lacks that root, or has one that isn't the vault's.
    void requireRoot(s3::ManifestStore& store) const;
    [[nodiscard]] bool usesManifestV2() const;
    [[nodiscard]] std::shared_ptr<sync::vault_manifest::Service> manifestV2() const;
    // Publishes the vault's manifest v2 (and collects superseded segments once a day). A refused root (rollback,
    // fork) or repeated conflicts stall the pass (SyncStalled): nothing is written over a root the chain rules
    // refuse. onlyIfChanged: nothing is written when the vault's content equals what the last publish produced.
    void publishManifestV2(bool onlyIfChanged = false) const;
    // An apply stopped: the pass stalls with its reason.
    [[noreturn]] void stalledOn(const sync::vault_manifest::ApplyStopped& e) const;

    [[nodiscard]] uint32_t vaultId() const;
    // Resolves the tier the vault's model names with the provider's profile, and writes its normal form back.
    void resolveStorageTier();
};

void noteReadFailed(const Remote& remote, const char* why);   // logs that the next remote is tried

// `read` is tried on each remote in the given order until one succeeds. When all fail, the first one's failure is thrown.
template <class Read>
auto readFrom(const std::span<const Remote* const> remotes, const Read& read) {
    std::exception_ptr first;
    for (const auto* remote : remotes) {
        try {
            return read(*remote);
        } catch (const std::exception& e) {
            if (!first) first = std::current_exception();
            if (remote != remotes.back()) noteReadFailed(*remote, e.what());
        }
    }
    if (first) std::rethrow_exception(first);
    throw std::runtime_error("Cloud engine has no S3 controller");
}

// The buckets one file's content can be read from (CloudEngine::readSources decides them).
struct ReadSources {
    std::vector<const Remote*> remotes;          // in the order they are tried
    // Of a vault with several remotes: when none of them could be read, what that means is one answer for all.
    bool several{};
    bool held_back{};                            // another bucket has a readable copy too and can't be asked now
    std::vector<std::exception_ptr> failures;    // of buckets that hold the file and aren't tried
};

// Of a vault with several remotes: archived (ContentArchived) only when nothing but archived copies was found, else why
// the content is unavailable now (IntegrityError when a copy failed authentication).
[[noreturn]] void throwUnread(const ReadSources& sources);

// The one way content is read from a vault's buckets.
template <class Read>
auto readFrom(ReadSources sources, const Read& read) {
    if (!sources.several) return readFrom(std::span<const Remote* const>(sources.remotes), read);
    for (const auto* remote : sources.remotes) {
        try {
            return read(*remote);
        } catch (const std::exception& e) {
            sources.failures.push_back(std::current_exception());
            if (remote != sources.remotes.back()) noteReadFailed(*remote, e.what());
        }
    }
    throwUnread(sources);
}

}
