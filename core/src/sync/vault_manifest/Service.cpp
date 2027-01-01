#include "sync/vault_manifest/Service.hpp"

#include "crypto/SecretKey.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/ManifestApply.hpp"
#include "log/Registry.hpp"
#include "notifications/OperatorNotificationBus.hpp"
#include "sync/vault_manifest/PublishedRoots.hpp"
#include "vault/EncryptionManager.hpp"

#include <vl/vaultfmt/manifest/Objects.hpp>
#include <vl/vaultfmt/vhf1/Format.hpp>

#include <fmt/format.h>
#include <paths.h>

#include <atomic>
#include <cstdlib>
#include <set>
#include <filesystem>
#include <string_view>

namespace vh::sync::vault_manifest {

namespace service_detail {

// The session's memory in PostgreSQL: one remote's rows of remote_manifest_state, remote_manifest_root and
// remote_manifest_gc. What it publishes also goes into the server's list beside the database (PublishedRoots.hpp).
class DatabaseState final : public vl::vaultfmt::manifest::StateStore {
public:
    DatabaseState(const db::query::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vaultUid)
        : remote_(remote), vaultUid_(vaultUid) {}

    vl::vaultfmt::manifest::ChainState state() override { return db::query::sync::Manifest::state(remote_); }
    void recordRoot(const vl::vaultfmt::manifest::RootRecord& record) override {
        db::query::sync::Manifest::recordRoot(remote_, record);
        if (record.own) published_roots::noteSent(remote_, vaultUid_, record.root_sha256);
    }
    std::optional<vl::vaultfmt::manifest::BaseCopy> base() override { return db::query::sync::Manifest::base(remote_); }
    void markApplying(const uint64_t epoch, const std::string& rootSha256) override {
        db::query::sync::Manifest::markApplying(remote_, epoch, rootSha256);
    }
    void notePublishing(const std::string& rootSha256, const vl::vaultfmt::manifest::BaseCopy& pending) override {
        published_roots::noteSending(remote_, vaultUid_, rootSha256);
        db::query::sync::Manifest::notePublishing(remote_, rootSha256, pending);
    }
    std::optional<vl::vaultfmt::manifest::BaseCopy> pendingBase(const std::string& rootSha256) override {
        return db::query::sync::Manifest::pendingBase(remote_, rootSha256);
    }
    bool recordRefused(const std::string& reason, const uint64_t epoch, const std::string& rootSha256) override {
        return db::query::sync::Manifest::recordRefused(remote_, reason, epoch, rootSha256);
    }
    std::set<std::string> retainedSids() override { return db::query::sync::Manifest::retainedSids(remote_); }
    void markCollected() override { db::query::sync::Manifest::markCollected(remote_); }
    std::time_t firstUnreferenced(const std::string& sid) override {
        return db::query::sync::Manifest::firstUnreferenced(remote_, sid);
    }
    void forgetUnreferenced(const std::string& sid) override {
        db::query::sync::Manifest::forgetUnreferenced(remote_, sid);
    }

private:
    db::query::RemoteRef remote_;
    vl::vaultfmt::manifest::Uid vaultUid_;
};

vl::vaultfmt::vhf1::KeyLookup lookupOf(std::shared_ptr<vault::EncryptionManager> keys) {
    return keyLookupOf(std::move(keys));
}

// The key version `root` is sealed with, when it is newer than any key of this server (which was restored from a backup made
// before a key rotation); nullopt for one it can open, and for anything that isn't a root of this vault.
std::optional<uint32_t> newerKeyOf(const std::vector<uint8_t>& root, const vl::vaultfmt::manifest::Uid& vaultUid,
                                   const vault::EncryptionManager& keys) {
    namespace f = vl::vaultfmt::vhf1;
    uint32_t version = 0;
    try {
        (void)f::openHeader(root, {.kind = f::Kind::ManifestRoot, .vaultUid = vaultUid, .objectUid = vaultUid,
                                   .generation = std::nullopt},
                            [&version](const uint32_t v) -> f::KeyPtr { version = v; return nullptr; });
    } catch (const f::Error&) {
        // Asked for its key only when it is a root of this vault.
    }
    return version > keys.currentKey().version && !keys.hasKeyVersion(version) ? std::make_optional(version) : std::nullopt;
}

// The bucket as the session sees it. Its repair deletes root versions that don't belong to the chain it can read; one that
// is sealed with a newer key than this server has is not a stray: it is the state the server doesn't know yet.
class RootKeepingStore final : public vl::vaultfmt::manifest::ObjectStore {
public:
    using Bytes = std::vector<uint8_t>;
    RootKeepingStore(std::shared_ptr<ObjectStore> store, const vl::vaultfmt::manifest::Uid& vaultUid,
                     std::shared_ptr<vault::EncryptionManager> keys)
        : store_(std::move(store)), vaultUid_(vaultUid), keys_(std::move(keys)) {}

    std::optional<vl::vaultfmt::manifest::StoredObject> get(const std::string& key,
                                                            const std::optional<std::string>& versionId) override {
        return store_->get(key, versionId);
    }
    std::optional<Bytes> getRange(const std::string& key, const uint64_t offset, const uint64_t length) override {
        return store_->getRange(key, offset, length);
    }
    std::optional<std::string> headEtag(const std::string& key) override { return store_->headEtag(key); }
    std::string putIfAbsent(const std::string& key, const Bytes& bytes) override { return store_->putIfAbsent(key, bytes); }
    std::string putIfMatch(const std::string& key, const Bytes& bytes, const std::string& etag) override {
        return store_->putIfMatch(key, bytes, etag);
    }
    std::string commitRoot(const std::string& key, const uint64_t epoch, const Bytes& bytes,
                           const std::optional<std::string>& parentEtag) override {
        return store_->commitRoot(key, epoch, bytes, parentEtag);
    }
    vl::vaultfmt::manifest::PutResult put(const std::string& key, const Bytes& bytes) override {
        return store_->put(key, bytes);
    }
    std::vector<vl::vaultfmt::manifest::ListedObject> list(const std::string& prefix) override { return store_->list(prefix); }
    std::vector<vl::vaultfmt::manifest::StoredVersion> versions(const std::string& key) override {
        return store_->versions(key);
    }
    std::vector<vl::vaultfmt::manifest::StoredVersion> versionsSince(const std::string& key,
                                                                     const std::optional<std::string>& stopAt) override {
        return store_->versionsSince(key, stopAt);
    }
    std::vector<vl::vaultfmt::manifest::StoredVersion> versionsUnder(const std::string& prefix) override {
        return store_->versionsUnder(prefix);
    }
    void remove(const std::string& key) override { store_->remove(key); }
    void removeVersion(const std::string& key, const std::string& versionId) override {
        if (key == vl::vaultfmt::manifest::kRootKey)
            if (const auto root = store_->get(key, versionId))
                if (const auto version = newerKeyOf(root->bytes, vaultUid_, *keys_))
                    throw std::runtime_error(fmt::format("it is sealed with key version {}, which this server doesn't have",
                                                         *version));
        store_->removeVersion(key, versionId);
    }
    vl::vaultfmt::manifest::WriteCapability mode() const override { return store_->mode(); }

private:
    std::shared_ptr<ObjectStore> store_;
    vl::vaultfmt::manifest::Uid vaultUid_;
    std::shared_ptr<vault::EncryptionManager> keys_;
};

// Both or nothing: the session is never built without the bucket or the vault's keys.
std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> required(std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> store,
                                                const std::shared_ptr<vault::EncryptionManager>& keys) {
    if (!store || !keys) throw std::invalid_argument("vault_manifest::Service needs a store and the vault's keys");
    return store;
}

vl::vaultfmt::manifest::SessionHost hostOf(const db::query::RemoteRef remote, const std::shared_ptr<vault::EncryptionManager>& keys,
                                           const uint32_t writerRevision, std::shared_ptr<std::atomic<bool>> keyMissed) {
    const auto vaultId = remote.vault_id;
    vl::vaultfmt::manifest::SessionHost host;
    host.writerRevision = writerRevision;   // Service.hpp, kWriterRevision; writerFloor stays 0: no member needs one
    host.collect = [remote] { return db::query::sync::Manifest::collect(remote); };
    host.currentKey = [keys] { return sealingKeyOf(*keys); };
    host.keys = [lookup = lookupOf(keys), keyMissed = std::move(keyMissed)](const uint32_t version) {
        auto key = lookup(version);
        if (!key) *keyMissed = true;
        return key;
    };
    host.nodeId = [] { return db::query::device::Devices::nodeId(); };
    host.vaultId = vaultId;
    if (paths::testMode) {
        // The Tier B mirror drill (tools/harness/vhh/drill_mirror.py) only, never a packaged daemon: an installed service
        // refuses test mode (runtime::test_instance). A file `crash-after-root-put` in VH_TEST_FAULT_DIR ends the process
        // between a root's PUT and its record, once.
        host.afterRootPut = [] {
            const char* dir = std::getenv("VH_TEST_FAULT_DIR");
            if (!dir) return;
            const auto trigger = std::filesystem::path(dir) / "crash-after-root-put";
            std::error_code ec;
            if (std::filesystem::remove(trigger, ec)) std::_Exit(137);
        };
    }
    host.now = [] { return std::time(nullptr); };
    host.alert = [vaultId](const vl::vaultfmt::manifest::Refusal& r) {
        notifyRefusedRoot(vaultId, r.reason, r.epoch, r.root_sha256, r.known);
    };
    host.note = [vaultId](const vl::vaultfmt::manifest::Notice level, const std::string& message) {
        const auto log = log::Registry::cloud();
        switch (level) {
        case vl::vaultfmt::manifest::Notice::Info: log->info("[manifest] Vault {}: {}", vaultId, message); break;
        case vl::vaultfmt::manifest::Notice::Warning: log->warn("[manifest] Vault {}: {}", vaultId, message); break;
        case vl::vaultfmt::manifest::Notice::Error: log->error("[manifest] Vault {}: {}", vaultId, message); break;
        }
    };
    return host;
}

}

Service::Service(const db::query::RemoteRef remote, const vl::vaultfmt::manifest::Uid& vaultUid,
                 std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> store,
                 std::shared_ptr<vault::EncryptionManager> keys, const uint32_t writerRevision)
    : remote_(remote), vaultId_(remote.vault_id), writerRevision_(writerRevision), vaultUid_(vaultUid), keys_(std::move(keys)),
      store_(service_detail::required(store, keys_)), session_(newSession()) {}

std::shared_ptr<vl::vaultfmt::manifest::Session> Service::newSession() const {
    return std::make_shared<vl::vaultfmt::manifest::Session>(
        vaultUid_, std::make_shared<service_detail::RootKeepingStore>(store_, vaultUid_, keys_),
        std::make_shared<service_detail::DatabaseState>(remote_, vaultUid_),
        service_detail::hostOf(remote_, keys_, writerRevision_, keyMissed_));
}

std::shared_ptr<vl::vaultfmt::manifest::Session> Service::session() const {
    std::scoped_lock lock(sessionMutex_);
    return session_;
}

vl::vaultfmt::vhf1::KeyLookup Service::keyLookup() const { return service_detail::lookupOf(keys_); }

template <typename F>
auto Service::publishRounds(F&& once) -> decltype(once()) {
    for (unsigned round = 1;; ++round) {
        try {
            return once();
        } catch (const vl::vaultfmt::manifest::WriterFloorRefused& e) {
            noteFloorRefused(e);   // nothing was written: a stall (the caller's), never another round
            throw;
        } catch (const vl::vaultfmt::manifest::HeadMoved& e) {
            if (round >= kPublishRounds)
                throw vl::vaultfmt::manifest::PublishConflict(
                    fmt::format("manifest publish conflict after {} rounds of applying another writer's root", round));
            log::Registry::cloud()->info("[manifest] Vault {}: {}; applying it before publishing", vaultId_, e.what());
            (void)applyRemote();
        }
    }
}

void Service::noteFloorRefused(const vl::vaultfmt::manifest::WriterFloorRefused& e) {
    namespace mf = vl::vaultfmt::manifest;
    // The root whose floor binds: the recorded one (its base copy names the floor; a publish over it, or over a root
    // rebuilt in its place, keeps it), else the bucket's head (a first publish on a bucket another writer started).
    const auto state = db::query::sync::Manifest::state(remote_);
    std::optional<mf::Known> root;
    std::string producer;
    if (state.epoch && state.root_sha256)
        if (const auto copy = db::query::sync::Manifest::base(remote_)) try {
                const auto doc = mf::openRoot(copy->root, vaultUid_, keyLookup());
                if (mf::writerFloorOf(doc) > writerRevision_) {
                    root = mf::Known{*state.epoch, *state.root_sha256, std::nullopt};
                    producer = doc.producer.node_id;
                }
            } catch (const std::exception&) {
                // unreadable: judged by the head below
            }
    if (!root) try {
            if (const auto head = session()->verifyRemote(); head && head->head && head->above_floor) {
                root = mf::Known{head->epoch, head->root_sha256, std::nullopt};
                producer = head->head->root.producer.node_id;
            }
        } catch (const std::exception& ve) {
            log::Registry::cloud()->warn("[manifest] Vault {}: the root above this server's writer revision could not "
                                         "be read again: {}",
                                         vaultId_, ve.what());
        }
    if (!root) {
        log::Registry::cloud()->error("[manifest] Vault {}: {}", vaultId_, e.what());
        return;
    }
    try {
        stopAt(vaultId_, root->epoch, root->root_sha256, producer, kWriterFloorStop,
               writerFloorMessage(root->epoch, e.floor(), e.revision()));
    } catch (const ApplyStopped&) {
        // recorded and alerted; the caller rethrows the refusal
    }
}

vl::vaultfmt::manifest::PublishReport Service::publish() {
    auto report = publishRounds([&] { return session()->publish(); });
    db::query::sync::ManifestApply::clearStopped(vaultId_, kWriterFloorStop);   // published: the floor no longer binds
    return report;
}

std::optional<vl::vaultfmt::manifest::PublishReport> Service::publishIfChanged() {
    auto report = publishRounds([&] { return session()->publishIfChanged(); });
    if (report) db::query::sync::ManifestApply::clearStopped(vaultId_, kWriterFloorStop);
    return report;
}

std::optional<vl::vaultfmt::manifest::RemoteHead> Service::verifyRemote() { return session()->verifyRemote(); }

std::optional<ApplyReport> Service::applyRemote(const ApplyOptions& options) {
    // One apply per vault at a time: a pass and a publish meeting HeadMoved on another thread both come here.
    std::scoped_lock lock(applyMutex_);
    (void)finishDeferred(remote_, options);
    namespace ahead = storage::bucket_ahead;
    const auto before = db::query::vault::RemoteAhead::get(remote_);
    const bool waiting = before && before->waiting();
    const bool keyIsBack = waiting && !before->epoch && keys_->hasKeyVersion(before->key_version.value_or(0));
    if (waiting && !before->accepted() && !keyIsBack && before->etag &&
        store_->headEtag(std::string(vl::vaultfmt::manifest::kRootKey)) == before->etag)
        throw ApplyStopped(ahead::message(*before), diag::Code::BucketAhead, ahead::kStop);   // still the same: not loaded again every pass
    const auto [verified, sealed] = look(before);
    noRoot_ = !verified && !sealed;
    if (sealed) throw ApplyStopped(ahead::message(*sealed), diag::Code::BucketAhead, ahead::kStop);
    const bool ownUnknown = verified && verified->own_unexplained;
    if (ownUnknown) {
        if (const auto row = noteAhead(*verified); !row.accepted()) throw ApplyStopped(ahead::message(row), diag::Code::BucketAhead, ahead::kStop);
    } else if (waiting) {
        ahead::settleWaiting(remote_);   // the bucket holds a root this server knows, or another server's, again
    }
    if (!verified || !verified->head) {
        if (verified) db::query::sync::Manifest::confirmed(remote_);   // without one the bucket has no root at all
        return std::nullopt;
    }
    // Before reconcile: nothing of it is taken in (Applier.hpp, kWriterFloorStop).
    if (const auto floor = vl::vaultfmt::manifest::writerFloorOf(verified->head->root); floor > writerRevision_)
        stopAt(vaultId_, verified->epoch, verified->root_sha256, verified->head->root.producer.node_id, kWriterFloorStop,
               writerFloorMessage(verified->epoch, floor, writerRevision_));
    auto withStore = options;
    if (!withStore.store) withStore.store = store_.get();
    auto report = apply(remote_, vaultUid_, keyLookup(), *verified->head, db::query::device::Devices::nodeId(), withStore);
    if (report.recorded) session()->applied();
    if (ownUnknown) {
        if (!report.recorded)   // still between two states: the bucket stays held
            throw ApplyStopped(fmt::format("{} change(s) of the bucket's newer state were not taken in yet, as the files changed "
                                           "here meanwhile; the next pass goes on", report.skipped), diag::Code::BucketAhead, ahead::kStop);
        ahead::taken(remote_);
    }
    return report;
}

storage::bucket_ahead::Row Service::noteAhead(const vl::vaultfmt::manifest::RemoteHead& verified) const {
    return storage::bucket_ahead::note(remote_, {.seen = verified.root_sha256, .etag = verified.head->etag,
                                                 .epoch = verified.epoch,
                                                 .published_at = verified.head->root.published_at},
                                       published_roots::standingOf(remote_, vaultUid_, verified.root_sha256) ==
                                           published_roots::Standing::Newest);
}

std::optional<storage::bucket_ahead::Row> Service::noteSealed() const {
    if (!db::query::sync::Manifest::state(remote_).epoch) return std::nullopt;   // no state of its own to compare with
    const auto root = store_->get(std::string(vl::vaultfmt::manifest::kRootKey));
    if (!root) return std::nullopt;
    const auto version = service_detail::newerKeyOf(root->bytes, vaultUid_, *keys_);
    if (!version) return std::nullopt;
    return storage::bucket_ahead::note(remote_, {.seen = vl::vaultfmt::manifest::sha256Hex(root->bytes), .etag = root->etag,
                                                 .epoch = std::nullopt, .key_version = version, .published_at = {}});
}

Service::Look Service::look(const std::optional<storage::bucket_ahead::Row>& before) {
    if (before && before->waiting() && !before->epoch) {
        if (auto row = noteSealed()) return {.verified = std::nullopt, .sealed = std::move(row)};
        // The key is back, or the root is another one: what the session remembers of roots it couldn't open is out of date.
        std::scoped_lock lock(sessionMutex_);
        session_ = newSession();
    }
    *keyMissed_ = false;
    std::optional<vl::vaultfmt::manifest::RemoteHead> verified;
    try {
        verified = session()->verifyRemote();
    } catch (const vl::vaultfmt::manifest::ChainRejected&) {
        // An older root that a versioned bucket keeps stood in for the newest one.
        if (*keyMissed_)
            if (auto row = noteSealed()) return {.verified = std::nullopt, .sealed = std::move(row)};
        throw;
    }
    if (*keyMissed_)
        if (auto row = noteSealed()) return {.verified = std::nullopt, .sealed = std::move(row)};
    return {.verified = std::move(verified), .sealed = std::nullopt};
}

bool Service::bucketAhead() {
    const auto [verified, sealed] = look(db::query::vault::RemoteAhead::get(remote_));
    if (sealed) return true;
    if (!verified || !verified->own_unexplained) return false;
    (void)noteAhead(*verified);
    return true;
}

std::optional<AheadReport> Service::previewAhead() {
    const std::unique_lock lock(applyMutex_, std::try_to_lock);
    if (!lock) throw ApplyStopped("a sync pass is taking in the bucket's state now; try again shortly", diag::Code::ManifestStopped);
    const auto [verified, sealed] = look(db::query::vault::RemoteAhead::get(remote_));
    if (sealed)
        return AheadReport{.row = *sealed,
                           .preview = {.stop = Preview::Stop{"manifest_key_missing", storage::bucket_ahead::message(*sealed)}}};
    if (!verified || !verified->own_unexplained) return std::nullopt;
    AheadReport out{.row = noteAhead(*verified), .preview = {}};
    if (const auto floor = vl::vaultfmt::manifest::writerFloorOf(verified->head->root); floor > writerRevision_)
        out.preview.stop = Preview::Stop{kWriterFloorStop, writerFloorMessage(verified->epoch, floor, writerRevision_)};
    else out.preview = preview(remote_, vaultUid_, keyLookup(), *verified->head);
    return out;
}

std::size_t Service::collectSharedOrphans(const std::time_t now, const std::time_t grace,
                                         const std::function<void(const std::string&)>& beforeDelete) {
    const auto due = db::query::sync::ManifestApply::purgedLocallyBefore(vaultId_, now - grace);
    if (due.empty()) return 0;
    std::scoped_lock lock(applyMutex_);   // no apply in between
    const auto state = db::query::sync::Manifest::state(remote_);
    if (!state.epoch || !state.root_sha256 || !state.etag || state.applying_epoch) return 0;
    const auto stillHead = [&] {
        const auto etag = store_->headEtag(std::string(vl::vaultfmt::manifest::kRootKey));
        return etag && *etag == *state.etag;
    };
    if (!stillHead()) return 0;   // a newer root: the next pass applies it first
    const auto copy = db::query::sync::Manifest::base(remote_);
    if (!copy) return 0;
    const auto known = vl::vaultfmt::manifest::openBaseCopy(*copy, vaultUid_, keyLookup(), {*state.epoch, *state.root_sha256});
    if (!known) return 0;   // nothing to prove the head doesn't name them with
    std::set<std::string> named;
    for (const auto& e : known->entries) named.insert(e.uid);
    for (const auto& d : db::query::sync::ManifestApply::deferred(vaultId_)) named.insert(d.uid);
    for (const auto& sha : state.publishing_roots)
        if (const auto pending = db::query::sync::Manifest::pendingBase(remote_, sha))
            if (const auto root = [&]() -> std::optional<vl::vaultfmt::manifest::RootDocument> {
                    try {
                        return vl::vaultfmt::manifest::openRoot(pending->root, vaultUid_, keyLookup());
                    } catch (const std::exception&) {
                        return std::nullopt;
                    }
                }())
                if (const auto c = vl::vaultfmt::manifest::openBaseCopy(*pending, vaultUid_, keyLookup(), {root->epoch, sha}))
                    for (const auto& e : c->entries) named.insert(e.uid);
    std::size_t deleted = 0;
    for (const auto& key : due) {
        const auto uid = vl::vaultfmt::manifest::uidOfObjectKey(key);
        if (!uid) continue;
        if (named.contains(vl::vaultfmt::manifest::uidText(*uid))) {
            db::query::sync::ManifestApply::dropPurgedLocally(vaultId_, key);   // named again: live, not ours to delete
            continue;
        }
        if (beforeDelete) beforeDelete(key);
        if (!stillHead()) break;   // another writer published meanwhile: judged again after the next apply
        store_->remove(key);
        db::query::sync::ManifestApply::dropPurgedLocally(vaultId_, key);
        ++deleted;
    }
    if (deleted)
        log::Registry::cloud()->info("[manifest] Vault {}: deleted {} object(s) of trash purged here {} day(s) ago that "
                                     "no root names",
                                     vaultId_, deleted, grace / 86400);
    return deleted;
}

std::optional<vl::vaultfmt::manifest::GcReport> Service::collectGarbageIfDue(const std::time_t now) {
    return session()->collectGarbageIfDue(now);
}

vl::vaultfmt::vhf1::KeyLookup keyLookupOf(std::shared_ptr<vault::EncryptionManager> keys) {
    return [keys = std::move(keys)](const uint32_t version) -> vl::vaultfmt::vhf1::KeyPtr {
        try {
            return keys->historicalKeySnapshot(version);
        } catch (const std::exception&) {
            return nullptr;  // not held: KeyUnavailable for the reader
        }
    };
}

vl::vaultfmt::manifest::SealingKey sealingKeyOf(const vault::EncryptionManager& keys) {
    const auto current = keys.currentKey();
    return vl::vaultfmt::manifest::SealingKey{current.version, current.key};
}

void notifyRefusedRoot(const uint32_t vaultId, const vl::vaultfmt::manifest::ChainError reason, const uint64_t epoch,
                       const std::string& rootSha256, const std::optional<vl::vaultfmt::manifest::Known>& known) {
    const auto what = std::string(vl::vaultfmt::manifest::chainErrorName(reason));
    const auto knownText = known ? fmt::format("epoch {} (root {})", known->epoch, known->root_sha256)
                                 : std::string("no recorded root");
    std::string summary;
    switch (reason) {
    case vl::vaultfmt::manifest::ChainError::Rollback:
        summary = fmt::format("The bucket of vault {} presents manifest root epoch {}, older than the newest root this "
                              "server recorded ({}). Someone with write access to the bucket may have replaced it with "
                              "an older, authentic state.",
                              vaultId, epoch, knownText);
        break;
    case vl::vaultfmt::manifest::ChainError::OrderViolation:
        summary = fmt::format("The bucket of vault {} now lists a manifest root version between a root this server had "
                              "settled ({}) and its predecessor. The provider's version order changed after the fact, "
                              "so two writers may each believe they published epoch {}.",
                              vaultId, knownText, epoch);
        break;
    case vl::vaultfmt::manifest::ChainError::Superseded:
        summary = fmt::format("The manifest root epoch {} (root {}) of vault {} names other servers as its writers, "
                              "not this one, after this server's last own root ({}). The vault was restored or taken "
                              "over elsewhere.",
                              epoch, rootSha256, vaultId, knownText);
        break;
    case vl::vaultfmt::manifest::ChainError::PublishModeMismatch:
        summary = fmt::format("The manifest root epoch {} (root {}) of vault {} was published by another server in "
                              "another publish mode than this bucket's (conditional or version_log).",
                              epoch, rootSha256, vaultId);
        break;
    default:
        summary = fmt::format("The bucket of vault {} presents manifest root epoch {} (root {}) that does not continue "
                              "the chain this server recorded ({}). Another writer may be publishing to the same "
                              "bucket, or the bucket was altered.",
                              vaultId, epoch, rootSha256, knownText);
    }
    const auto action = std::string(
        "The server refused the root, keeps its database state and publishes nothing over it. Check who else writes "
        "to this bucket (another server, a restore) before changing anything.");

    notifications::OperatorNotification n;
    n.eventKey = "manifest_" + what;
    n.eventType = "security";
    n.severity = "critical";
    n.recipientGroup = "security";
    n.fingerprint = fmt::format("manifest:{}:{}:{}", vaultId, what, rootSha256);
    n.rendered.subject = fmt::format("[Vaulthalla] Manifest {} refused for vault {}", what, vaultId);
    n.rendered.text = summary + "\n\n" + action + "\n";
    n.rendered.html = "<p>" + summary + "</p><p>" + action + "</p>";
    n.tags = {{"event_type", "security"}, {"severity", "critical"}, {"security_event", "manifest_" + what},
              {"vault_id", std::to_string(vaultId)}};
    if (!notifications::OperatorNotificationBus::instance().enqueue(std::move(n)))
        log::Registry::cloud()->warn("[manifest] Dropped the manifest {} alert for vault {}: the queue is full", what,
                                     vaultId);
}

}
