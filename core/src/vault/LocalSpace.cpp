#include "vault/LocalSpace.hpp"

#include "db/query/fs/File.hpp"
#include "db/query/mirror/MirrorVault.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/recovery/Generation.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "db/query/vault/RemoteDetach.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "fs/ops/file.hpp"
#include "fuse/WorkingCopies.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "platform/FileTime.hpp"
#include "preview/FilePlan.hpp"
#include "preview/derive/Queue.hpp"
#include "preview/render/Service.hpp"
#include "recovery/local/Versions.hpp"
#include "recovery/provider/Versions.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/ScopedS3RequestUsageCapture.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ETagProof.hpp"
#include "storage/s3/curl/Http.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/vault_manifest/Service.hpp"
#include "vault/BucketProof.hpp"
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/RemoteAttach.hpp"
#include "vault/RemoteDetach.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/S3Vault.hpp"

#include <vl/keykit/uid.hpp>
#include <vl/vaultfmt/ObjectKeys.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <mutex>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>

namespace vh::vault::local_space {

namespace local_space_detail {

using fs::model::File;
using FilePtr = std::shared_ptr<File>;
using Space = db::query::fs::LocalSpace;
using Index = db::query::sync::RemoteObjectIndex;
using storage::s3::archive::State;
using sync::model::RemotePolicy;

struct Fd {
    int fd{-1};
    explicit Fd(const std::filesystem::path& path) : fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) {}
    ~Fd() {
        if (fd >= 0) ::close(fd);
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};

// The bytes that were checked and the ones about to be deleted are the same file, untouched since.
bool sameInode(const struct stat& a, const struct stat& b) {
    const auto &ma = platform::mtime(a), &mb = platform::mtime(b);
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size && ma.tv_sec == mb.tv_sec &&
           ma.tv_nsec == mb.tv_nsec;
}

// Holds a reader to so many bytes a second, and what it read isn't kept in memory instead of what others need. A sleep ends
// with the thread's cancellation.
class Pace {
public:
    Pace([[maybe_unused]] const int fd, const uint64_t bytesPerSecond) : rate_(bytesPerSecond) {
#ifdef POSIX_FADV_DONTNEED
        fd_ = fd;
#endif
    }
    void read(const std::size_t bytes) {
        done_ += bytes;
        if (!rate_) return;
        using namespace std::chrono;
        const auto due = begun_ + microseconds(done_ * 1'000'000 / rate_);
        for (auto now = steady_clock::now(); now < due; now = steady_clock::now()) {
            storage::s3::curl::http::throwIfCancelled();
            std::this_thread::sleep_for(std::min<steady_clock::duration>(due - now, milliseconds(100)));
        }
#ifdef POSIX_FADV_DONTNEED
        if (done_ - dropped_ >= kDropped) {
            (void)::posix_fadvise(fd_, static_cast<off_t>(dropped_), static_cast<off_t>(done_ - dropped_), POSIX_FADV_DONTNEED);
            dropped_ = done_;
        }
#endif
    }

private:
#ifdef POSIX_FADV_DONTNEED
    static constexpr uint64_t kDropped = 8ull << 20;
    int fd_{-1};
    uint64_t dropped_{};
#endif
    uint64_t rate_, done_{};
    std::chrono::steady_clock::time_point begun_{std::chrono::steady_clock::now()};
};

std::filesystem::path backingOf(const storage::CloudEngine& engine, const File& f) {
    if (f.backing_path.is_absolute() || !engine.paths) return f.backing_path;
    return engine.paths->absPath(f.backing_path, fs::model::PathType::BACKING_ROOT);
}

// Whether a mount has it open: for writing (a working copy) or for reading (a stream holds the sealed bytes open, so
// unlinking them would free nothing until it closes, and the next read would be a download). A row gets its inode when
// the server starts at the latest; until then the cache knows it, and a file nobody can say it of counts as open.
bool isOpen(const storage::CloudEngine& engine, const File& f) {
    auto inode = f.inode;
    if (!inode)
        if (const auto entry = runtime::Deps::get().fsCache->getEntry(engine.vaultPathToFusePath(f.path))) inode = entry->inode;
    if (!inode) return true;
    const auto& copies = fuse::WorkingCopies::instance();
    return copies.isOpen(*inode) || copies.isStreaming(*inode);
}

// Held beside the vault's bucket passes and never beside what has the vault to itself (a detach's cutover, a key
// rotation). Remote ids start at 1.
struct Lease {
    vault::model::RemoteRef ref;
    std::shared_ptr<sync::Controller> controller;
    bool held{true};
    explicit Lease(const uint32_t vaultId)
        : ref{.vault_id = vaultId, .id = 0}, controller(runtime::Deps::get().syncController) {
        if (controller) held = controller->tryAcquirePass(ref);
    }
    ~Lease() {
        if (controller && held) controller->releasePass(ref);
    }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
};

// The last steps of one free at a time in a vault: two at once, a person's and the server's own, would each find the vault
// busy with the other. Nothing slow happens under it.
std::shared_ptr<std::mutex> lastStepsOf(const uint32_t vaultId) {
    static std::mutex mutex;
    static std::map<uint32_t, std::shared_ptr<std::mutex>> all;
    std::scoped_lock lock(mutex);
    auto& one = all[vaultId];
    if (!one) one = std::make_shared<std::mutex>();
    return one;
}

std::function<void(std::string_view)>& step() {
    static std::function<void(std::string_view)> hook;
    return hook;
}
void reached(const std::string_view name) {
    if (step()) step()(name);
}

std::string pathOf(const std::filesystem::path& vaultPath) {
    auto text = vaultPath.lexically_normal().string();
    while (text.size() > 1 && text.ends_with('/')) text.pop_back();
    if (!text.starts_with('/')) text.insert(text.begin(), '/');
    return text;
}

}

namespace {
namespace d = local_space_detail;
}

std::string_view code(const Why why) {
    using enum Why;
    switch (why) {
    case NotCache: return "not_cache";
    case ReadableNames: return "readable_names";
    case Mirrored: return "mirrored";
    case Versioned: return "local_versioning";
    case BucketsChanging: return "buckets_changing";
    case Rotating: return "key_rotation";
    case Kept: return "kept";
    case Unfinished: return "unfinished_upload";
    case Open: return "open";
    case Conflict: return "conflict";
    case Backlog: return "version_backlog";
    case NotUploaded: return "not_uploaded";
    case Filling: return "bucket_filling";
    case Paused: return "bucket_paused";
    case Restricted: return "bucket_restricted";
    case NotPublished: return "not_published";
    case Archived: return "archived";
    case NotAgreed: return "archived_not_agreed";
    case ChangedInBucket: return "changed_in_bucket";
    case Unproven: return "unproven";
    case Unreachable: return "unreachable";
    case Budget: return "budget";
    case Snapshot: return "snapshot";
    case Damaged: return "damaged";
    case OpenedLately: return "opened_lately";
    case Previews: return "previews";
    case Changed: return "changed";
    case Busy: return "busy";
    }
    return "busy";
}

std::string text(const Stay& stay) {
    using enum Why;
    const auto bucket = stay.bucket.empty() ? std::string("a bucket") : "bucket " + stay.bucket;
    switch (stay.why) {
    case NotCache: return "the vault keeps its files on this server's disk (its sync strategy isn't cache), but for those set to "
                          "\"Only in the bucket\"";
    case ReadableNames: return "the bucket holds its files under their own names, where other programs can change or delete them";
    case Mirrored: return "the vault is mirrored with another server, which needs the files on this disk";
    case Versioned: return "local versioning is on: it keeps what an overwrite replaces, and takes it from this disk";
    case BucketsChanging: return "one of the vault's buckets is being added, removed or converted";
    case Rotating: return "the vault's key is being changed";
    case Kept: return "it is kept on this server (vh fs keep)";
    case Unfinished: return "its upload isn't finished";
    case Open: return "it is open";
    case Conflict: return "it has a sync conflict nobody has decided yet";
    case Backlog: return "earlier versions of it still wait for their upload";
    case NotUploaded: return bucket + " doesn't have its current content yet";
    case Filling: return bucket + " is still being filled";
    case Paused: return bucket + " is paused";
    case Restricted: return "access to " + bucket + " is restricted";
    case NotPublished: return bucket + "'s own list of the vault's files doesn't name its current content yet";
    case Archived: return "no bucket can give it back at once: its copies there are archived";
    case NotAgreed: return "its copies in the bucket are archived, so opening it would take a restore first, and nobody agreed to "
                           "that when \"Only in the bucket\" was set";
    case ChangedInBucket: return "its object in " + bucket + " is gone or isn't what was stored";
    case Unproven: return bucket + " gives no checksum of it, and its copy there hasn't been read back";
    case Unreachable: return bucket + " can't be asked now";
    case Budget: return "the vault's S3 budget has no room for asking its buckets";
    case Snapshot: return "a snapshot or an earlier version shares its bytes, so freeing it would gain nothing";
    case Damaged: return "the copy on this disk is damaged: it isn't what its record says";
    case OpenedLately: return "it was opened or fetched lately: it stays for a day after it was opened, and for a week after it "
                              "was fetched when only archived copies would be left";
    case Previews: return "its previews are still being made";
    case Changed: return "it changed while it was being checked";
    case Busy: return "the vault is busy";
    }
    return "the vault is busy";
}

bool temporary(const Why why) {
    using enum Why;
    switch (why) {
    case BucketsChanging: case Rotating: case Unfinished: case Open: case Backlog: case NotUploaded: case Filling:
    case NotPublished: case Unreachable: case OpenedLately: case Previews: case Changed: case Busy: return true;
    case NotCache: case ReadableNames: case Mirrored: case Versioned: case Kept: case Conflict: case Paused: case Restricted:
    case Archived: case NotAgreed: case ChangedInBucket: case Unproven: case Budget: case Snapshot: case Damaged: return false;
    }
    return false;
}

// ---- the settings ---------------------------------------------------------------------------------------------------------

Behaviour behaviourOf(const uint32_t vaultId, const storage::CloudEngine* engine) {
    using Strategy = d::RemotePolicy::Strategy;
    using Conflicts = d::RemotePolicy::ConflictPolicy;
    if (!engine || engine->remotes().empty())
        return {.why = "This vault has no bucket: all of its files are on this server's disk"};
    const auto policy = std::dynamic_pointer_cast<d::RemotePolicy>(db::query::sync::Policy::getSync(vaultId));
    if (!policy) return {.why = "This vault's sync strategy is not known: its files stay on this server's disk"};
    if (policy->strategy == Strategy::Cache) return {.keeps = Keeps::WhatItNeeds};
    const auto strategy = "This vault's sync strategy is " + sync::model::to_string(policy->strategy);
    if (!engine->opaqueLayout())
        return {.why = strategy + ", and its bucket holds the files under their own names, where other programs can change or "
                                  "delete them: all of them stay on this server's disk"};
    // Its passes never send a new file to the bucket, so there would be nothing it could be in instead.
    if (policy->strategy == Strategy::Mirror && policy->conflict_policy != Conflicts::KeepLocal)
        return {.why = strategy + " with the conflict policy " + sync::model::to_string(policy->conflict_policy) +
                       ", under which files of this server are not sent to the bucket: all of them stay on this server's disk. "
                       "\"Only in the bucket\" needs the policy keep_local, or the strategy sync or cache"};
    return {.keeps = Keeps::UnlessSet};
}

Pins::Pins(const uint32_t vaultId) : pins_(db::query::fs::LocalSpace::pins(vaultId)) { index(); }

void Pins::index() {
    byPath_.clear();
    for (std::size_t i = 0; i < pins_.size(); ++i) byPath_[d::pathOf(pins_[i].path)] = i;
}

Pins Pins::with(const std::filesystem::path& vaultPath, const Setting setting, const bool archivedOk) const {
    auto out = *this;
    std::erase_if(out.pins_, [&](const Pin& p) { return d::pathOf(p.path) == d::pathOf(vaultPath); });
    auto& pin = out.pins_.emplace_back(Pin{.path = vaultPath, .setting = setting});
    if (archivedOk) pin.archived_ok = {.at = std::time(nullptr)};
    out.index();
    return out;
}

std::optional<Pins::Found> Pins::at(const std::filesystem::path& vaultPath) const {
    if (byPath_.empty()) return std::nullopt;
    for (std::filesystem::path path = d::pathOf(vaultPath);; path = path.parent_path()) {
        if (const auto it = byPath_.find(path.string()); it != byPath_.end()) {
            const auto& pin = pins_[it->second];
            return Found{.setting = pin.setting, .from = path, .archived_ok = pin.archived_ok};
        }
        if (path == path.parent_path()) return std::nullopt;
    }
}

bool Pins::keeps(const std::filesystem::path& vaultPath) const {
    const auto found = at(vaultPath);
    return found && found->setting == Setting::Keep;
}

bool Pins::bucketOnly(const std::filesystem::path& vaultPath) const {
    const auto found = at(vaultPath);
    return found && found->setting == Setting::BucketOnly;
}

bool Pins::anyBucketOnly() const {
    return std::ranges::any_of(pins_, [](const Pin& p) { return p.setting == Setting::BucketOnly; });
}

// ---- the decision ------------------------------------------------------------------------------------------------------------

struct Decider::Facts {
    Pins pins;
    bool supposed{false};   // they aren't the vault's
    Keeps keeps;
    std::unordered_map<uint32_t, db::query::sync::ConflictRecord> conflicts;
    storage::CloudEngine::IndexLookup rows;
    std::function<std::optional<sync::model::Baseline>(const storage::Remote&, uint32_t file)> baseline;
    bool backlog;   // some file has one
    mutable std::map<uint32_t, std::shared_ptr<const bucket_proof::ManifestNames>> named;   // by remote

    explicit Facts(const storage::CloudEngine& engine)
        : pins(engine.vault->id), keeps(behaviourOf(engine.vault->id, &engine).keeps),
          conflicts(db::query::sync::Conflict::openForVault(engine.vault->id)),
          backlog(db::query::recovery::Generation::backlog(engine.vault->id).pending > 0) {}
};

// What each bucket's recorded manifest names, opened once per root.
struct Decider::Published {
    struct Root {
        std::string sha;
        std::shared_ptr<const bucket_proof::ManifestNames> names;
    };
    std::map<uint32_t, Root> roots;

    std::shared_ptr<const bucket_proof::ManifestNames> of(const storage::CloudEngine& engine, const storage::Remote& remote) {
        using Manifest = db::query::sync::Manifest;
        const auto state = Manifest::state(remote.ref());
        if (!state.epoch || !state.root_sha256 || state.applying_epoch || state.refused_at) return nullptr;
        const auto it = roots.find(remote.ref().id);
        if (it != roots.end() && it->second.sha == *state.root_sha256) return it->second.names;
        auto& root = roots[remote.ref().id];
        root = {.sha = *state.root_sha256, .names = nullptr};
        if (const auto copy = Manifest::base(remote.ref()))
            if (auto content = vl::vaultfmt::manifest::openBaseCopy(
                    *copy, engine.encryptionManager->vaultUid(),
                    sync::vault_manifest::keyLookupOf(engine.encryptionManager), {*state.epoch, *state.root_sha256}))
                root.names = std::make_shared<const bucket_proof::ManifestNames>(std::move(*content));
        // A root from before this server kept its copy: the next pass publishes one it keeps.
        if (!root.names) remote.requestManifestPublish();
        return root.names;
    }
};

Decider::Decider(std::shared_ptr<storage::CloudEngine> engine, const Choices choices)
    : engine_(std::move(engine)), choices_(choices), published_(std::make_unique<Published>()),
      facts_(std::make_unique<Facts>(*engine_)) {
    facts_->rows = remotes::indexReadOnce();
    facts_->baseline = [read = std::make_shared<std::map<uint32_t, std::unordered_map<uint32_t, sync::model::Baseline>>>()](
                           const storage::Remote& remote, const uint32_t file) -> std::optional<sync::model::Baseline> {
        auto [it, unread] = read->try_emplace(remote.ref().id);
        if (unread) it->second = db::query::sync::Conflict::baselines(remote.ref());
        const auto found = it->second.find(file);
        return found == it->second.end() ? std::nullopt : std::make_optional(found->second);
    };
}

Decider::Decider(std::shared_ptr<storage::CloudEngine> engine, const Choices choices, Pins supposed)
    : Decider(std::move(engine), choices) {
    facts_->pins = std::move(supposed);
    facts_->supposed = true;
}

Decider::~Decider() = default;

const Pins& Decider::pins() const { return facts_->pins; }

void Decider::setStepForTesting(std::function<void(std::string_view)> hook) { d::step() = std::move(hook); }

namespace local_space_detail {

// What holds for every file of the vault whatever its settings, but for what the vault does by its strategy.
std::optional<Stay> wholeVault(const storage::CloudEngine& engine) {
    using enum Why;
    const auto id = engine.vault->id;
    if (!engine.opaqueLayout()) return Stay{ReadableNames};
    if (db::query::mirror::MirrorVaults::get(id) || db::query::mirror::OpaqueLinks::anyOpenAsCore(id)) return Stay{Mirrored};
    if (recovery::local::versioningPolicy(id).enabled) return Stay{Versioned};
    const auto attach = db::query::vault::RemoteAttach::get(id);
    if ((attach && remote::running(attach->state)) || remote::detach::inProgress(id) ||
        db::query::vault::RemoteDetach::layoutMigrationRunning(id))
        return Stay{BucketsChanging};
    // An engine that was replaced doesn't know the vault's buckets any more.
    if (runtime::Deps::get().storageManager->getEngine(id).get() != &engine) return Stay{BucketsChanging};
    if (!engine.encryptionManager || engine.encryptionManager->rotation_in_progress() ||
        db::query::vault::Key::keyRotationInProgress(id) || db::query::vault::Key::runningSalvage(id))
        return Stay{Rotating};
    return std::nullopt;
}

}

std::optional<std::string> bucketOnlyRefusal(const uint32_t vaultId, const storage::CloudEngine* engine) {
    if (const auto behaviour = behaviourOf(vaultId, engine); behaviour.keeps == Keeps::Everything) return behaviour.why;
    const auto stay = d::wholeVault(*engine);
    return stay && !temporary(stay->why) ? std::make_optional("Files of this vault can't be only in the bucket: " + text(*stay))
                                         : std::nullopt;
}

std::optional<Stay> Decider::vault() const {
    const auto keeps = behaviourOf(engine_->vault->id, engine_.get()).keeps;
    if (keeps == Keeps::Everything || (keeps == Keeps::UnlessSet && !facts_->supposed && !Pins(engine_->vault->id).anyBucketOnly()))
        return Stay{Why::NotCache};
    return d::wholeVault(*engine_);
}

std::optional<Stay> Decider::file(const fs::model::File& f) const { return decide(f, *facts_); }

std::optional<Stay> Decider::bySetting(const fs::model::File& f, const Pins& pins, const Keeps keeps) const {
    const auto found = pins.at(f.path);
    if (found && found->setting == Setting::Keep) return Stay{Why::Kept};
    if (found && found->setting == Setting::BucketOnly) return std::nullopt;
    // Nothing that nobody asked for touches a file whose setting is another one by now.
    return keeps != Keeps::WhatItNeeds || choices_.automatic ? std::make_optional(Stay{Why::NotCache}) : std::nullopt;
}

bool Decider::archivedOk(const fs::model::File& f, const Pins& pins) const {
    if (choices_.archived_ok) return true;
    const auto found = pins.at(f.path);
    return found && found->setting == Setting::BucketOnly && found->archived_ok;
}

std::optional<Stay> Decider::decide(const fs::model::File& f, const Facts& facts) const {
    using enum Why;
    using vault::model::RemoteState;
    namespace access = storage::remote_access;
    if (const auto stay = bySetting(f, facts.pins, facts.keeps)) return stay;
    if (vh::fs::isUploadStagingName(f.name) || !f.object_uid || !content::isVhf1(f.encryption_iv)) return Stay{Unfinished};
    if (d::isOpen(*engine_, f)) return Stay{Open};
    if (facts.conflicts.contains(f.id)) return Stay{Conflict};
    if (facts.backlog && !db::query::recovery::Generation::listPendingForFile(f.id).empty()) return Stay{Backlog};

    bool readable = false;
    const auto key = engine_->objectKeyOf(f);
    for (const auto& remote : engine_->remotes()) {
        const auto& name = remote->row().name;
        switch (remote->state()) {
        case RemoteState::Active: break;
        case RemoteState::Filling: return Stay{Filling, name};
        case RemoteState::Paused: return Stay{Paused, name};
        case RemoteState::Removing: return Stay{BucketsChanging, name};
        }
        if (!remote->controller() || remote->access().mode != access::Mode::Full) return Stay{Restricted, name};
        const auto row = facts.rows(*remote, key);
        const auto base = row && row->encryption_iv.empty() ? facts.baseline(*remote, f.id) : std::nullopt;
        if (!row || !row->remote_etag || row->remote_etag->empty() ||
            !sync::model::holdsGeneration(f, *row, base ? &*base : nullptr))
            return Stay{NotUploaded, name};
        auto [named, unread] = facts.named.try_emplace(remote->ref().id);
        if (unread) named->second = published_->of(*engine_, *remote);
        const auto& names = named->second;
        if (!names || !names->names({.file_id = f.id, .object_key = key, .generation = f.encryption_iv,
                                     .etag = row->remote_etag}))
            return Stay{NotPublished, name};
        readable |= storage::s3::archive::fromIndex(row->remote_storage_class, row->remote_restore_status).state ==
                    d::State::Readable;
    }
    if (!readable && !archivedOk(f, facts.pins)) return Stay{facts.pins.bucketOnly(f.path) ? NotAgreed : Archived};

    struct stat st{};
    if (::lstat(d::backingOf(*engine_, f).c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return Stay{Changed};
    if (st.st_nlink > 1) return Stay{Snapshot};
    if (static_cast<uint64_t>(st.st_size) != sealedSize(f)) return Stay{Damaged};

    // Last, so that it is only said of a file that would go.
    if (choices_.automatic || (choices_.by_limit && facts.pins.bucketOnly(f.path)))
        if (const auto use = d::Space::useOf(f.id)) {
            const auto now = choices_.now.value_or(std::time(nullptr));
            if (now - use->last < kOpenedStays) return Stay{OpenedLately};
            if (!readable && use->fetched && now - *use->fetched < kFetchedFromArchiveStays) return Stay{OpenedLately};
        }
    return std::nullopt;
}

std::vector<const storage::Remote*> Decider::unproven(const fs::model::File& f) const {
    std::vector<const storage::Remote*> out;
    const auto key = engine_->objectKeyOf(f);
    for (const auto& remote : engine_->remotes())
        if (const auto row = facts_->rows(*remote, key); !row || !row->remote_verified) out.push_back(remote.get());
    return out;
}

std::optional<Stay> Decider::free(const fs::model::File& f) {
    using enum Why;
    using storage::s3::etag::unquoted;
    const auto vaultId = engine_->vault->id;
    if (const auto stay = decide(f, *facts_)) return stay;

    // Each bucket has the object the index says it stored, at once readable in one of them. Asked before the copy here is
    // read, which may take minutes, and again after it.
    const auto key = engine_->objectKeyOf(f);
    const auto size = sealedSize(f);
    std::map<uint32_t, d::FilePtr> rows;
    for (const auto& remote : engine_->remotes()) rows[remote->ref().id] = facts_->rows(*remote, key);
    const auto etagIn = [&](const storage::Remote& remote) { return unquoted(*rows[remote.ref().id]->remote_etag); };
    std::map<uint32_t, bool> readableNow;
    const auto guarded = [&](const storage::Remote& remote, const auto& requests) -> std::optional<Stay> {
        const auto& name = remote.row().name;
        try {
            return requests();
        } catch (const storage::s3::RequestBudgetExceeded&) {
            throw;
        } catch (const storage::remote_access::Restricted&) {
            return Stay{Restricted, name};
        } catch (const storage::IntegrityError&) {
            return Stay{ChangedInBucket, name};
        } catch (const std::exception& e) {
            log::Registry::cloud()->warn("[LocalSpace] Vault {}: no answer about {} from bucket {}: {}", vaultId,
                                         log::file(f.id, f.path), name, e.what());
            return Stay{Unreachable, name};
        }
    };
    const auto askAll = [&]() -> std::optional<Stay> {
        for (const auto& remote : engine_->remotes()) {
            const auto stay = guarded(*remote, [&]() -> std::optional<Stay> {
                const auto head = remote->headObjectKeyStrict(key);
                if (!head || unquoted(head->etag) != etagIn(*remote) || head->content_length != size) {
                    log::Registry::cloud()->error("[LocalSpace] Vault {}: the object of {} in bucket {} is gone or isn't what "
                                                  "was stored; the copy on this disk stays", vaultId,
                                                  log::file(f.id, f.path), remote->row().name);
                    return Stay{ChangedInBucket, remote->row().name};
                }
                engine_->noteArchiveState(*remote, key, head->archive);
                readableNow[remote->ref().id] = head->archive.state == d::State::Readable;
                return std::nullopt;
            });
            if (stay) return stay;
        }
        if (std::ranges::none_of(readableNow, [](const auto& r) { return r.second; }) && !archivedOk(f, facts_->pins))
            return Stay{facts_->pins.bucketOnly(f.path) ? NotAgreed : Archived};
        return std::nullopt;
    };
    if (const auto stay = askAll()) return stay;

    // The copy on this disk is the file's current generation, whole and authentic. It is read once: each bucket's ETag is
    // computed from the same bytes.
    const auto path = d::backingOf(*engine_, f);
    const d::Fd copy(path);
    struct stat checked{};
    if (copy.fd < 0 || ::fstat(copy.fd, &checked) != 0) return Stay{Changed};
    const auto partSizeIn = [&](const storage::Remote& remote) {   // 0: sent in one request
        return etagIn(remote).contains('-') ? vl::vaultfmt::keys::partSizeFor(size) : 0;
    };
    std::map<uint64_t, storage::s3::etag::Digest> digests;   // by part size
    for (const auto& remote : engine_->remotes()) digests.try_emplace(partSizeIn(*remote), partSizeIn(*remote));
    d::Pace pace(copy.fd, choices_.automatic ? kAutomaticBytesPerSecond : 0);
    const auto vaultKey = engine_->encryptionManager->keySnapshot(f.encrypted_with_key_version);
    if (!vaultKey || !content::verifyFd(copy.fd, f.size_bytes,
                                        {.vaultUid = engine_->encryptionManager->vaultUid(), .generation = f.encryption_iv,
                                         .keyVersion = f.encrypted_with_key_version, .objectUid = f.object_uid}, *vaultKey,
                                        storage::s3::curl::http::throwIfCancelled, [&](const std::span<const uint8_t> sealed) {
                                            for (auto& [_, digest] : digests) digest.update(sealed);
                                            pace.read(sealed.size());
                                        })) {
        log::Registry::storage()->error("[LocalSpace] Vault {}: the copy of {} on this disk isn't what its record says; it "
                                        "stays, and so do the buckets' copies", vaultId, log::file(f.id, f.path));
        return Stay{Damaged};
    }

    // Each bucket's object is these very bytes: it has their ETag, or it was read back once and is the same object since.
    std::map<uint64_t, std::string> computed;
    for (auto& [partSize, digest] : digests) computed[partSize] = digest.finish();
    bool readBack = false;
    for (const auto& remote : engine_->remotes()) {
        const auto& row = rows[remote->ref().id];
        if (computed[partSizeIn(*remote)] == etagIn(*remote) || row->remote_verified) continue;
        if (!choices_.read_back || !readableNow[remote->ref().id]) return Stay{Unproven, remote->row().name};
        const auto stay = guarded(*remote, [&]() -> std::optional<Stay> {
            engine_->readBack(*remote, f, remotes::stagingDir(remote->ref()));
            return std::nullopt;
        });
        if (stay) return stay;
        readBack = true;
    }
    if (const auto stay = askAll()) return stay;
    if (readBack)
        for (const auto& remote : engine_->remotes()) {
            auto& row = rows[remote->ref().id];
            if (row->remote_verified) continue;
            row->remote_verified = true;   // what was read is what is there still
            d::Index::upsertFile(remote->ref(), row, "manifest");
        }
    d::reached("proven");

    // Everything again, with nobody able to change the file's content, then the unlink.
    const auto lastSteps = d::lastStepsOf(vaultId);
    std::scoped_lock alone(*lastSteps);
    const d::Lease lease(vaultId);
    if (!lease.held) return Stay{Busy};
    std::scoped_lock lock(vh::fs::Filesystem::contentWriteMutex(f.id));
    if (const auto stay = vault()) return stay;
    const auto now = db::query::fs::File::getFileById(f.id);
    if (!now || now->encryption_iv != f.encryption_iv || now->encrypted_with_key_version != f.encrypted_with_key_version ||
        now->size_bytes != f.size_bytes || now->object_uid != f.object_uid || d::backingOf(*engine_, *now) != path)
        return Stay{Changed};
    Facts fresh(*engine_);
    fresh.rows = [](const storage::Remote& remote, const std::string& objectKey) {
        return d::Index::getFile(remote.ref(), objectKey);
    };
    fresh.baseline = [](const storage::Remote& remote, const uint32_t file) {
        return db::query::sync::Conflict::baseline(remote.ref(), file);
    };
    if (const auto stay = decide(*now, fresh)) return stay;
    for (const auto& remote : engine_->remotes()) {
        const auto row = fresh.rows(*remote, key);
        if (!row || !row->remote_etag || unquoted(*row->remote_etag) != etagIn(*remote))
            return Stay{ChangedInBucket, remote->row().name};
    }
    d::reached("locked");
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0 || !d::sameInode(st, checked)) return Stay{Changed};
    if (d::isOpen(*engine_, *now)) return Stay{Open};
    if (const Pins last(vaultId); true) {
        if (const auto stay = bySetting(*now, last, fresh.keeps)) return stay;
        if (std::ranges::none_of(readableNow, [](const auto& r) { return r.second; }) && !archivedOk(*now, last))
            return Stay{last.bucketOnly(now->path) ? NotAgreed : Archived};
    }
    if (::unlink(path.c_str()) != 0) throw std::system_error(errno, std::generic_category(), "free the local copy");
    d::reached("unlinked");
    try {
        vh::fs::ops::fsyncDirectory(path.parent_path());
    } catch (const std::exception& e) {   // after a crash the copy may be back, which is no harm
        log::Registry::storage()->debug("[LocalSpace] Vault {}: {}", vaultId, e.what());
    }
    log::Registry::storage()->info("[LocalSpace] Vault {}: freed the local copy of {} ({} bytes)", vaultId,
                                   log::file(f.id, f.path), size);
    return std::nullopt;
}

// ---- what is on this disk ------------------------------------------------------------------------------------------------------

uint64_t sealedSize(const fs::model::File& f) {
    return f.encryption_iv.empty() ? content::newSealedSize(f.size_bytes) : content::sealedSizeOf(f.size_bytes, f.encryption_iv);
}

Held onDisk(const storage::CloudEngine& engine, const std::filesystem::path& at) {
    Held out;
    auto files = db::query::fs::File::listFilesInDir(engine.vault->id, at, true);
    if (files.empty()) files.push_back(db::query::fs::File::getFileByPath(engine.vault->id, at));   // it is a file itself
    for (auto& f : files) {
        if (!f || f->size_bytes == 0 || !engine.onDisk(f)) continue;
        out.bytes += sealedSize(*f);
        out.files.push_back(std::move(f));
    }
    return out;
}

nlohmann::json toJson(const Stays& stays) {
    auto out = nlohmann::json::object();
    for (const auto& [why, count] : stays) out[std::string(code(why))] = {{"files", count.files}, {"bytes", count.bytes}};
    return out;
}

// ---- the limit -----------------------------------------------------------------------------------------------------------------

namespace local_space_detail {

// Files whose proof failed: hashing them and asking their buckets again on every pass would find the same.
struct Refusals {
    static constexpr std::time_t kKept = 24 * 60 * 60;
    struct Entry {
        std::string generation;
        std::time_t at{};
        Stay stay;
    };
    std::mutex mutex;
    std::unordered_map<uint32_t, Entry> byFile;

    std::optional<Stay> known(const File& f, const std::time_t now) {
        std::scoped_lock lock(mutex);
        const auto it = byFile.find(f.id);
        if (it == byFile.end()) return std::nullopt;
        if (it->second.generation == f.encryption_iv && now - it->second.at < kKept) return it->second.stay;
        byFile.erase(it);
        return std::nullopt;
    }
    void remember(const File& f, const Stay& stay, const std::time_t now) {
        if (stay.why != Why::Unproven && stay.why != Why::Damaged && stay.why != Why::ChangedInBucket) return;
        std::scoped_lock lock(mutex);
        byFile[f.id] = {.generation = f.encryption_iv, .at = now, .stay = stay};
    }
};
Refusals& refusals() {
    static Refusals r;
    return r;
}

struct Uses {
    static constexpr std::time_t kEvery = 60 * 60;
    std::mutex mutex;
    std::unordered_map<uint32_t, std::time_t> written;

    bool due(const uint32_t file, const std::time_t now) {
        std::scoped_lock lock(mutex);
        if (written.size() > 100'000) std::erase_if(written, [&](const auto& w) { return now - w.second >= kEvery; });
        auto [it, first] = written.try_emplace(file, now);
        if (!first && now - it->second < kEvery) return false;
        it->second = now;
        return true;
    }
};
Uses& uses() {
    static Uses u;
    return u;
}

// Makes what a file is shown by while its content is still here: thumbnails, a poster, a probe, a photo's details. True when
// nothing more can be made, which includes that a helper isn't installed or can't read the file.
bool previewsMade(const std::shared_ptr<storage::CloudEngine>& engine, const FilePtr& f, const std::chrono::seconds wait) {
    using preview::derive::DeriveStatus;
    try {
        preview::render::generateThumbnails(engine, f);
    } catch (const std::exception& e) {
        log::Registry::thumb()->debug("[LocalSpace] No thumbnails of file {}: {}", f->id, e.what());
    }
    const auto until = std::chrono::steady_clock::now() + wait;
    for (const auto& kind : preview::planFor(*f).derived) {
        if (kind != "poster-jpg" && kind != "probe-json" && kind != "image-meta-json") continue;   // the others on demand only
        for (;;) {
            const auto status = preview::derive::Queue::instance().request(engine, f, kind).status;
            if (status != DeriveStatus::Queued && status != DeriveStatus::Busy) break;
            if (std::chrono::steady_clock::now() >= until) return false;
            for (int i = 0; i < 5; ++i) {
                storage::s3::curl::http::throwIfCancelled();
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        }
    }
    return true;
}

}

FreeRun freeAll(const storage::CloudEngine& engine, Decider& decider, const std::vector<d::FilePtr>& files,
                const std::optional<uint64_t> enough, const std::optional<unsigned int> seconds, const std::string& operation,
                const std::string& path, const Watch& watch) {
    using recovery::provider::metering::PriceReservation;
    const auto vaultId = engine.vault->id;
    FreeRun run;
    // Two HEADs per bucket and file, reserved for a few files at a time: a run may end long before the last one, and what is
    // reserved is charged. What has to be read back is reserved when it is (CloudEngine::readBack).
    std::vector<std::unique_ptr<PriceReservation>> price;
    std::size_t reserved = 0;
    const auto settle = [&] {
        for (const auto& r : price) r->commit();
        price.clear();
    };
    const auto reserve = [&](const std::size_t from) {
        uint64_t bytes = run.freed.bytes;
        for (reserved = 0; reserved < kReservedFiles && from + reserved < files.size() && (!enough || bytes < *enough); ++reserved)
            bytes += sealedSize(*files[from + reserved]);
        run.reserved += reserved;
        sync::model::S3CostEstimate planned;
        planned.head_requests = 2 * reserved;
        try {
            for (const auto& remote : engine.remotes())
                price.push_back(std::make_unique<PriceReservation>(*remote, planned, operation, path));
        } catch (const storage::ContentUnavailable& e) {
            for (const auto& r : price) r->release();
            price.clear();
            run.stopped = e.what();
        }
    };

    const auto policy = engine.remote_policy();
    // Its own budget: beside a pass its requests would use up the pass's, which would then stop before its uploads are done.
    const storage::ScopedS3RequestUsageCapture budget(
        engine, policy ? std::make_optional(policy->s3_request_budget) : std::nullopt,
        storage::ScopedS3RequestUsageCapture::Counts::Apart);
    const auto begun = std::chrono::steady_clock::now();
    Count looked;
    for (std::size_t i = 0; i < files.size(); ++i, --reserved) {
        const auto& f = files[i];
        if (enough && run.freed.bytes >= *enough) break;
        if (watch.stop)
            if ((run.stopped = watch.stop())) break;
        if (seconds && run.looked_at && std::chrono::steady_clock::now() - begun >= std::chrono::seconds(*seconds)) {
            run.stopped = "the time for one run is up";
            run.time_was_up = true;
            break;
        }
        if (!reserved) {
            settle();
            reserve(i);
            if (run.stopped) break;
        }
        std::optional<Stay> stay;
        try {
            // A long run gets to a file hours after the list was made: what was written or deleted since isn't what the
            // buckets are asked about.
            const auto now = db::query::fs::File::getFileById(f->id);
            if (!now || now->encryption_iv != f->encryption_iv) {
                stay = Stay{Why::Changed};
            } else if (!engine.onDisk(now)) {   // the server took it away by itself, or somebody freed it, meanwhile
                ++run.looked_at;
                run.freed.add(sealedSize(*f));
                looked.add(sealedSize(*f));
                if (watch.progress) watch.progress(looked);
                continue;
            } else if (decider.pins().bucketOnly(f->path)) {
                // It is meant to stay away: what isn't made of it now never is.
                stay = decider.file(*f);
                if (!stay && !d::previewsMade(decider.engine(), now, decider.choices().by_limit ? std::chrono::seconds{0} : kPreviewsWait))
                    stay = Stay{Why::Previews};
            }
            if (!stay) stay = decider.free(*f);
        } catch (const storage::s3::curl::http::Cancelled&) {
            run.stopped = "this server is shutting down";
            break;
        } catch (const storage::s3::RequestBudgetExceeded& e) {
            run.stopped = e.what();
            break;
        } catch (const std::system_error& e) {
            log::Registry::storage()->warn("[LocalSpace] Vault {}: {} stays: {}", vaultId, log::file(f->id, f->path), e.what());
            stay = Stay{Why::Changed};
        } catch (const std::exception& e) {   // the database, say: what was freed so far is still reported
            log::Registry::storage()->error("[LocalSpace] Vault {}: stopped at {}: {}", vaultId, log::file(f->id, f->path),
                                            e.what());
            run.stopped = "something failed on this server, see its log";
            break;
        }
        ++run.looked_at;
        looked.add(sealedSize(*f));
        if (watch.progress) watch.progress(looked);
        if (!stay) {
            run.freed.add(sealedSize(*f));
            continue;
        }
        run.stayed.emplace_back(f, *stay);
        // The next one would find the same: these are about a bucket or, up to Rotating, about the whole vault. NotCache may
        // be about this file's setting only.
        const bool whole = stay->why <= Why::Rotating && (stay->why != Why::NotCache || decider.vault());
        if (stay->why == Why::Unreachable || stay->why == Why::Busy || whole) {
            run.stopped = text(*stay);
            break;
        }
    }
    settle();
    return run;
}

std::optional<MoveOut> moveOut(const std::shared_ptr<storage::CloudEngine>& engine, const unsigned int seconds,
                               const Watch& watch, const std::time_t now) {
    const auto vaultId = engine->vault->id;
    Decider decider(engine, {.automatic = true, .now = now});
    const auto& pins = decider.pins();
    if (!pins.anyBucketOnly()) return std::nullopt;

    // Only what lies below a setting is looked at: a vault may hold far more besides.
    std::map<uint32_t, d::FilePtr> set;
    for (const auto& pin : pins.all()) {
        if (pin.setting != Setting::BucketOnly) continue;
        for (auto& f : onDisk(*engine, pin.path).files)
            if (pins.bucketOnly(f->path)) set.emplace(f->id, std::move(f));
    }
    std::vector<d::FilePtr> files;
    for (auto& [_, f] : set) files.push_back(std::move(f));
    std::ranges::stable_sort(files, {}, [](const d::FilePtr& f) { return f->updated_at; });

    MoveOut out{.at = now};
    const auto whole = decider.vault();
    std::vector<d::FilePtr> candidates;
    for (const auto& f : files) {
        out.here.add(sealedSize(*f));
        auto stay = whole ? whole : decider.file(*f);
        if (!stay) stay = d::refusals().known(*f, now);
        if (stay) out.stays[stay->why].add(sealedSize(*f));
        else candidates.push_back(f);
    }
    if (candidates.empty()) return out;

    const auto run = freeAll(*engine, decider, candidates, std::nullopt, seconds, "local.bucket_only", "/", watch);
    out.freed = run.freed;
    out.stopped = run.stopped;
    out.time_was_up = run.time_was_up;
    for (const auto& [f, stay] : run.stayed) {
        d::refusals().remember(*f, stay, now);
        out.stays[stay.why].add(sealedSize(*f));
    }
    for (std::size_t i = run.looked_at; i < candidates.size(); ++i) out.left.add(sealedSize(*candidates[i]));
    if (out.freed.files || !out.stays.empty())
        log::Registry::storage()->info("[LocalSpace] Vault {}: {} file(s) ({}) set to \"Only in the bucket\" left this "
                                       "server's disk; {} to go{}{}", vaultId, out.freed.files,
                                       vh::fs::ops::bytesToSize(out.freed.bytes), out.left.files,
                                       out.stays.empty() ? std::string{} : ", these stay for now: " + toJson(out.stays).dump(),
                                       out.stopped ? "; " + *out.stopped : std::string{});
    return out;
}

std::optional<LimitRun> enforceLimit(const std::shared_ptr<storage::CloudEngine>& engine, const std::time_t now) {
    const auto vaultId = engine->vault->id;
    const auto limit = d::Space::limit(vaultId);
    if (!limit) return std::nullopt;

    auto held = onDisk(*engine);
    LimitRun run{.limit = *limit, .before = held.bytes, .after = held.bytes, .freed = {}, .stays = {}, .unfinished = false};
    if (held.bytes <= *limit) {
        d::Space::recordMeasured(vaultId, held.bytes, now, nullptr);
        return run;
    }

    Decider decider(engine, {.by_limit = true, .now = now});
    const auto whole = decider.vault();
    const auto used = d::Space::lastUses(vaultId);
    const auto lastUse = [&](const d::FilePtr& f) {   // written over since it was last opened: that counts too
        const auto it = used.find(f->id);
        return it != used.end() ? std::max(it->second, f->updated_at) : f->updated_at;
    };
    std::ranges::stable_sort(held.files, {}, lastUse);

    std::vector<d::FilePtr> candidates;
    for (const auto& f : held.files) {
        auto stay = whole ? whole : decider.file(*f);
        if (!stay) stay = d::refusals().known(*f, now);
        if (stay) {
            run.stays[stay->why].add(sealedSize(*f));
        } else {
            candidates.push_back(f);
        }
    }

    const auto freed = freeAll(*engine, decider, candidates, held.bytes - *limit, kLimitRunSeconds, "local.limit", "/");
    run.freed = freed.freed;
    run.after -= freed.freed.bytes;
    for (const auto& [f, stay] : freed.stayed) {
        d::refusals().remember(*f, stay, now);
        run.stays[stay.why].add(sealedSize(*f));
    }
    run.unfinished = freed.stopped.has_value();
    if (freed.stopped) {
        log::Registry::storage()->info("[LocalSpace] Vault {}: the local limit goes on with the next pass: {}", vaultId,
                                       *freed.stopped);
        if (!freed.looked_at)   // no budget even to ask: that is why it isn't met
            for (const auto& f : candidates) run.stays[Why::Budget].add(sealedSize(*f));
    }
    if (run.after <= *limit) run.stays.clear();
    // Reported as not met only once nothing is left to try, and what is merely on its way (an upload, say) couldn't help.
    uint64_t waiting = 0;
    for (const auto& [why, count] : run.stays)
        if (temporary(why)) waiting += count.bytes;
    const bool unmet = run.after - std::min(waiting, run.after) > *limit && (!run.unfinished || !freed.looked_at);
    d::Space::recordMeasured(vaultId, run.after, now, unmet ? toJson(run.stays) : nlohmann::json(nullptr));
    if (run.freed.files || unmet)
        log::Registry::storage()->info("[LocalSpace] Vault {}: {} on disk with a limit of {}; freed {} file(s), {}{}", vaultId,
                                       vh::fs::ops::bytesToSize(run.after), vh::fs::ops::bytesToSize(*limit), run.freed.files,
                                       vh::fs::ops::bytesToSize(run.freed.bytes),
                                       unmet ? "; nothing else may go: " + toJson(run.stays).dump() : std::string{});
    return run;
}

void noteUse(const storage::Engine& engine, const fs::model::File& f, const std::time_t now) noexcept {
    try {
        if (engine.type() != storage::StorageType::Cloud || !engine.vault || !f.id || !f.size_bytes) return;
        if (d::uses().due(f.id, now)) d::Space::noteUse(f.id, now);
    } catch (const std::exception& e) {
        log::Registry::storage()->debug("[LocalSpace] The use of file {} was not recorded: {}", f.id, e.what());
    } catch (...) {
    }
}

void noteFetched(const storage::CloudEngine& engine, const fs::model::File& f, const std::time_t now) noexcept {
    try {
        if (engine.vault && f.id) d::Space::noteFetched(f.id, now);
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[LocalSpace] That file {} was fetched was not recorded, so it may leave this disk "
                                       "again soon: {}", f.id, e.what());
    } catch (...) {
    }
}

void resetForTesting() {
    {
        std::scoped_lock lock(d::refusals().mutex);
        d::refusals().byFile.clear();
    }
    std::scoped_lock lock(d::uses().mutex);
    d::uses().written.clear();
}

}
