// Remote-only reads for cloud vaults: CloudEngine::openMissingReader (hydrate | ranged | off) and the hydrate
// protocol. See CloudEngine::hydrate and storage/RemoteRangedReader.hpp for the contracts.

#include "crypto/SecretKey.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/Remote.hpp"
#include "storage/RemoteAccess.hpp"
#include "sync/events/Subscriptions.hpp"
#include "platform/Durable.hpp"
#include "platform/StagedFile.hpp"

#include "crypto/util/Gcm.hpp"
#include "crypto/util/encrypt.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "recovery/Store.hpp"
#include "runtime/Deps.hpp"
#include "storage/GcmFileReader.hpp"
#include "storage/RemoteRangedReader.hpp"
#include "storage/ScopedS3RequestUsageCapture.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ETagProof.hpp"
#include "storage/s3/Reasons.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Baseline.hpp"
#include "trash/Room.hpp"
#include "units/Size.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/Content.hpp"
#include "vault/LocalSpace.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <sodium.h>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <functional>
#include <limits>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

namespace vh::storage {

namespace cloud_remote_read_detail {

using FileModel = ::vh::fs::model::File;

constexpr const char* kHydrateOperation = "preview_hydrate";
constexpr const char* kRangedOperation = "preview_ranged";
// Room for an error response body on top of the object's own bytes in a hydrate's byte cap.
constexpr uint64_t kErrorBodySlack = 64 * 1024;

[[noreturn]] void throwErrnoAt(const int err, const std::string& what, const std::filesystem::path& path) {
    throw std::system_error(err, std::generic_category(), what + " " + path.string());
}

void writeAllTo(const int fd, std::span<const uint8_t> bytes, const std::filesystem::path& path) {
    while (!bytes.empty()) {
        const auto n = ::write(fd, bytes.data(), bytes.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            throwErrnoAt(errno, "write", path);
        }
        bytes = bytes.subspan(static_cast<std::size_t>(n));
    }
}

// A ciphertext file that is not visible at its target until publish(). Preferably an O_TMPFILE in the target's
// directory (no name at all until linked, so a crash leaves nothing behind); where the filesystem lacks O_TMPFILE,
// a private 0600 O_EXCL sibling that is removed on failure. publish() never replaces an existing file.
class StagedFile {
public:
    explicit StagedFile(std::filesystem::path target) : target_(std::move(target)) {
        const auto dir = target_.parent_path();
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);

        fd_ = platform::staged::openUnnamed(dir.c_str());
        if (fd_ >= 0) return;

        named_ = target_;
        named_ += ".vh-hydrate-" + ::vh::fs::ops::generate_random_suffix(12);
        fd_ = ::open(named_.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd_ < 0) throwErrnoAt(errno, "create", named_);
    }

    ~StagedFile() {
        if (fd_ >= 0) ::close(fd_);
        if (!named_.empty() && !published_) {
            std::error_code ec;
            std::filesystem::remove(named_, ec);
        }
    }

    StagedFile(const StagedFile&) = delete;
    StagedFile& operator=(const StagedFile&) = delete;

    [[nodiscard]] int fd() const { return fd_; }

    // fsyncs the bytes, links them at the target and fsyncs the directory. False when the target exists already
    // (someone else stored the file meanwhile); the staged bytes are then discarded.
    bool publish() {
        if (::fchmod(fd_, 0600) < 0) throwErrnoAt(errno, "chmod", target_);
        if (platform::durable::sync(fd_) < 0) throwErrnoAt(errno, "fsync", target_);

        int rc = 0;
        if (named_.empty()) {
            rc = platform::staged::linkUnnamed(fd_, target_.c_str());
        } else {
            rc = ::link(named_.c_str(), target_.c_str());
        }
        if (rc < 0) {
            if (errno == EEXIST) return false;
            throwErrnoAt(errno, "link", target_);
        }

        published_ = true;
        if (!named_.empty()) {
            std::error_code ec;
            std::filesystem::remove(named_, ec);
        }
        try {
            ::vh::fs::ops::fsyncDirectory(target_.parent_path());
        } catch (const std::exception& e) {
            log::Registry::cloud()->warn("[CloudStorageEngine] Stored {} but could not fsync its directory: {}",
                                         target_.string(), e.what());
        }
        return true;
    }

private:
    std::filesystem::path target_;
    std::filesystem::path named_;
    int fd_{-1};
    bool published_{false};
};

// The row as the rest of the daemon now sees it (the fs cache entry when there is one).
std::shared_ptr<FileModel> currentRowOf(const std::shared_ptr<FileModel>& f) {
    const auto& cache = runtime::Deps::get().fsCache;
    if (!cache || f->fuse_path.empty()) return f;
    try {
        if (auto entry = std::dynamic_pointer_cast<FileModel>(cache->getEntry(f->fuse_path)); entry && entry->path == f->path)
            return entry;
    } catch (const std::exception&) {}
    return f;
}

bool commitHydratedEncryption(const FileModel& updated, const std::string& expectedIv, const unsigned int expectedVersion) {
    if (!db::query::fs::File::compareAndSetEncryptionIVAndVersion(updated, expectedIv, expectedVersion)) return false;

    // Readers decrypt with the cached row: give it the stored copy's IV before the copy becomes visible.
    if (const auto& cache = runtime::Deps::get().fsCache; cache && !updated.fuse_path.empty()) {
        try {
            if (const auto cached = std::dynamic_pointer_cast<FileModel>(cache->getEntry(updated.fuse_path));
                cached && cached->path == updated.path) {
                cached->encryption_iv = updated.encryption_iv;
                cached->encrypted_with_key_version = updated.encrypted_with_key_version;
            }
        } catch (const std::exception& e) {
            log::Registry::cloud()->warn("[CloudStorageEngine] Could not refresh the cached row of {}: {}",
                                         log::path(updated.path), e.what());
        }
    }
    return true;
}

// The format a remote generation id names; a malformed one (neither a GCM IV nor a VHF1 salt) is refused.
vh::vault::content::Format formatOf(const std::string& ivB64, const std::filesystem::path& path) {
    try {
        return vh::vault::content::formatOf(ivB64);
    } catch (const std::invalid_argument&) {
        throw std::runtime_error("Invalid remote IV for " + path.string());
    }
}

std::array<uint8_t, crypto::util::AES_IV_SIZE> decodeIv(const std::string& ivB64, const std::filesystem::path& path) {
    const auto raw = crypto::util::b64_decode(ivB64);
    if (raw.size() != crypto::util::AES_IV_SIZE) throw std::runtime_error("Invalid remote IV for " + path.string());
    std::array<uint8_t, crypto::util::AES_IV_SIZE> iv{};
    std::ranges::copy(raw, iv.begin());
    return iv;
}

}

std::unique_ptr<PlaintextReader> CloudEngine::openMissingReader(const std::shared_ptr<vh::fs::model::File>& f,
                                                                const ReaderOptions& options) const {
    switch (resolveRemotePolicy(options.remote)) {
    case RemoteFetchPolicy::Off:
        throw ContentUnavailable("File content is not stored locally and remote reads are off "
                                 "(preview.media.remote): " + f->path.string());
    case RemoteFetchPolicy::Ranged:
        return readFrom(readSources(*f, "HEAD"), [&](const Remote& remote) { return openRangedReader(remote, f); });
    case RemoteFetchPolicy::Hydrate:
    case RemoteFetchPolicy::FromConfig:
        break;
    }
    return openLocalReader(hydrate(f), options);
}

std::unique_ptr<RemoteFetchReservation> CloudEngine::reserveRemoteFetch(const RemoteFetchRequest& request) const {
    try {
        if (fetchGate_) return fetchGate_(*this, request);
        return priceBudgetRemoteFetchGate(*this, request);
    } catch (const ContentUnavailable&) {
        throw;
    } catch (const std::exception& e) {
        // Fail closed: no price decision, no fetch.
        throw ContentUnavailable(fmt::format("S3 price preflight for {} of {} failed: {}", request.operation,
                                             request.path.string(), e.what()), diag::reasonOf(e));
    }
}

std::optional<double> CloudEngine::downloadPrice(const Remote& remote) const {
    if (downloadPrice_) return downloadPrice_(remote);
    constexpr auto kKept = std::chrono::hours(1);
    const auto now = std::chrono::steady_clock::now();
    {
        std::scoped_lock lock(downloadPricesMutex_);
        if (const auto it = downloadPrices_.find(remote.ref().id);
            it != downloadPrices_.end() && now - it->second.first < kKept)
            return it->second.second;
    }
    std::optional<double> price;
    try {
        sync::model::S3CostEstimate gibibyte;
        gibibyte.get_requests = 1;
        gibibyte.planned_body_download_bytes = uint64_t{1} << 30;
        const auto report = s3::pricing::estimatePlannedS3Sync(
            remote, gibibyte, {.mode = s3::pricing::PriceEstimateMode::BudgetConservative});   // list price, no free tier
        if (report.supported && report.available) price = std::strtod(report.estimated_cost.c_str(), nullptr);
    } catch (const std::exception& e) {
        log::Registry::cloud()->debug("[CloudStorageEngine] Vault {}: no download price for remote {}: {}",
                                      remote.ref().vault_id, remote.ref().id, e.what());
    }
    std::scoped_lock lock(downloadPricesMutex_);
    downloadPrices_[remote.ref().id] = {now, price};
    return price;
}

std::vector<CloudEngine::Copy> CloudEngine::currentCopies(const vh::fs::model::File& f, const IndexLookup& indexed) const {
    using Index = db::query::sync::RemoteObjectIndex;
    const auto key = objectKeyOf(f);
    const bool several = remotes_.size() > 1;
    std::vector<Copy> out;
    for (const auto& remote : remotes_) {
        const auto row = indexed ? indexed(*remote, key) : Index::getFile(remote->ref(), key);
        if (!row) continue;
        if (several) {
            const auto base = row->encryption_iv.empty() ? db::query::sync::Conflict::baseline(remote->ref(), f.id)
                                                         : std::nullopt;
            if (!sync::model::holdsGeneration(f, *row, base ? &*base : nullptr)) continue;
        }
        out.push_back({.remote = remote.get(),
                       .archive = s3::archive::fromIndex(row->remote_storage_class, row->remote_restore_status)});
    }
    std::vector<const Remote*> order;
    for (const auto& copy : out) order.push_back(copy.remote);
    sortForReading(order);
    std::ranges::stable_sort(out, {}, [&](const Copy& c) { return std::ranges::find(order, c.remote) - order.begin(); });
    return out;
}

void CloudEngine::sortForReading(std::vector<const Remote*>& remotes) const {
    if (remotes.size() < 2) return;
    // The price is only asked for when it decides something. An unknown one comes after every known one.
    const auto ranked = [](const Remote* r) { return r->row().read_rank.has_value(); };
    std::unordered_map<const Remote*, double> prices;
    if (std::ranges::count_if(remotes, std::not_fn(ranked)) > 1)
        for (const auto* r : remotes)
            if (!ranked(r)) prices[r] = downloadPrice(*r).value_or(std::numeric_limits<double>::infinity());
    std::ranges::stable_sort(remotes, [&](const Remote* a, const Remote* b) {
        if (ranked(a) || ranked(b))
            return ranked(a) && (!ranked(b) || *a->row().read_rank < *b->row().read_rank);
        return prices[a] < prices[b];
    });
}

std::vector<const Remote*> CloudEngine::storeOrder(const vh::fs::model::File& f, const bool readableOnly) const {
    const auto immediate = [&](const Remote* r) {
        const auto tier = r->contentTierFor(f.path);
        return !tier || tier->immediate_read;
    };
    std::vector<const Remote*> out;
    for (const auto& remote : remotes_)
        if (remote->syncs() && remote->allowsWrites() && (!readableOnly || immediate(remote.get()))) out.push_back(remote.get());
    if (out.size() < 2) return out;
    sortForReading(out);
    std::ranges::stable_sort(out, std::ranges::greater{}, [&](const Remote* r) {
        return std::pair(immediate(r), r->state() == vault::model::RemoteState::Active);
    });
    return out;
}

std::optional<ContentArchived> CloudEngine::stillArchived(const Copy& copy, const vh::fs::model::File& f) const {
    auto status = copy.archive;
    if (copy.remote->allowsReads()) {
        const auto key = objectKeyOf(f);
        if (const auto head = copy.remote->headObjectKey(key)) {
            status = head->archive;
            noteArchiveState(*copy.remote, key, status);
        }
    }
    if (!status.blocksRead()) return std::nullopt;
    return s3::archive::blocked(status, remotes_.size() > 1
                                            ? fmt::format("{} (remote {})", f.path.string(), copy.remote->row().name)
                                            : f.path.string());
}

ReadSources CloudEngine::readSources(const vh::fs::model::File& f, const char* method, const Remote* except) const {
    ReadSources out;
    if (remotes_.size() < 2) {
        out.remotes = requireReadable(method);
        return out;
    }
    out.several = true;
    std::vector<Copy> archived;
    for (const auto& copy : currentCopies(f)) {
        if (copy.remote == except) continue;
        if (copy.archive.state != s3::archive::State::Readable) archived.push_back(copy);
        else if (copy.remote->allowsReads()) out.remotes.push_back(copy.remote);
        else out.held_back = true;
    }
    if (!out.remotes.empty()) return out;

    for (const auto& copy : archived) {
        const bool asked = copy.remote->allowsReads();
        if (asked) {
            // Refused a moment ago: the bucket isn't asked again for every read.
            std::scoped_lock lock(hydrateMutex_);
            if (auto known = recentFailureLocked(*copy.remote, f)) {
                out.failures.push_back(std::move(known));
                continue;
            }
        }
        if (const auto blocked = stillArchived(copy, f)) {
            out.failures.push_back(std::make_exception_ptr(*blocked));
            if (asked) rememberFailure(*copy.remote, f, out.failures.back());
        } else if (asked) {
            out.remotes.push_back(copy.remote);
        } else {
            out.held_back = true;   // restored, behind a closed gate
        }
    }
    return out;
}

std::pair<CloudEngine::Elsewhere, const Remote*> CloudEngine::elsewhere(const vh::fs::model::File& f, const Remote* except,
                                                                        const IndexLookup& indexed, const bool ask) const {
    using enum s3::archive::State;
    std::pair<Elsewhere, const Remote*> found{Elsewhere::Nowhere, nullptr};
    for (const auto& copy : currentCopies(f, indexed)) {
        if (copy.remote == except) continue;
        const bool readable = copy.archive.state == Readable || (!ask && copy.archive.state == Restored) ||
                              (ask && copy.archive.state != Archived && !stillArchived(copy, f));
        if (readable && copy.remote->allowsReads()) return {Elsewhere::Readable, copy.remote};
        if (readable) found = {Elsewhere::HeldBack, copy.remote};
        else if (found.first == Elsewhere::Nowhere) found = {Elsewhere::Archived, copy.remote};
    }
    return found;
}

namespace cloud_remote_read_detail {

void requireSpace(const std::filesystem::path& dir, const FileModel& f, const unsigned copies) {
    const auto needed = copies * vh::vault::content::newSealedSize(f.size_bytes);
    if (const auto space = disk::space(dir); space && space->writable() < needed)
        throw FetchRefused("fetch_no_space", fmt::format(
            "fetch_no_space: no room on this server's disk to fetch {} from a bucket: {} needed, and {}",
            f.path.string(), ::vh::units::sizeText(needed), disk::whyFull(*space)), {.code = diag::Code::DiskFull});
}

// A private directory with room for `copies` sealed copies of the file.
void requireRoom(const std::filesystem::path& dir, const FileModel& f, const unsigned copies) {
    std::filesystem::create_directories(dir);
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
    requireSpace(dir, f, copies);
}

}

std::pair<std::string, unsigned int> CloudEngine::fetchForRekey(const vh::fs::model::File& f, ReadSources sources,
                                                                const std::filesystem::path& target) const {
    namespace detail = cloud_remote_read_detail;
    if (!opaqueLayout()) throw std::logic_error("only an opaque_v1 object is fetched whole to be sealed again");
    detail::requireRoom(target.parent_path(), f, 2);   // this one, and beside it the one sealed again
    std::optional<detail::StagedFile> staged;
    auto held = readFrom(std::move(sources), [&](const Remote& from) {
        return fetchSealedCopy(from, f, target, [&] {
            staged.emplace(target);
            return staged->fd();
        }, true);
    });
    if (!staged->publish()) throw std::runtime_error("a temporary file is in the way: " + target.string());
    return held;
}

void CloudEngine::relay(const Remote& to, const std::shared_ptr<vh::fs::model::File>& f,
                        const std::filesystem::path& dir) const {
    namespace detail = cloud_remote_read_detail;
    if (!opaqueLayout()) throw std::logic_error("only an opaque_v1 object can be copied between buckets");
    to.requireWrite("upload");
    detail::requireRoom(dir, *f, 1);

    const auto target = dir / vl::keykit::toBase32(*f->object_uid);
    struct Gone {
        const std::filesystem::path& path;
        ~Gone() {
            std::error_code ec;
            std::filesystem::remove(path, ec);
        }
    } const gone{target};

    std::optional<detail::StagedFile> staged;
    if (f->size_bytes) {
        readFrom(readSources(*f, "GET", &to), [&](const Remote& from) {
            return fetchSealedCopy(from, *f, target, [&] {
                staged.emplace(target);
                return staged->fd();
            });
        });
    } else {
        staged.emplace(target);   // an empty file is empty here too; the upload seals it
    }
    if (!staged->publish()) throw std::runtime_error("a temporary file is in the way: " + target.string());

    auto copy = std::make_shared<vh::fs::model::File>(*f);
    copy->backing_path = target;
    upload(to, copy);
    copy->backing_path = f->backing_path;
    *f = *copy;   // the ETag and version the PUT returned
}

void CloudEngine::readBack(const Remote& from, const vh::fs::model::File& f, const std::filesystem::path& dir) const {
    std::filesystem::create_directories(dir);
    const auto target = dir / vl::keykit::toBase32(*f.object_uid);
    std::optional<cloud_remote_read_detail::StagedFile> staged;   // never published: it goes with this object
    (void)fetchSealedCopy(from, f, target, [&] {
        staged.emplace(target);
        return staged->fd();
    });
}

void CloudEngine::fetchTrashed(const Remote& remote, const vh::fs::model::file::Trashed& t) const {
    namespace store = vh::recovery::store;
    const auto f = t.asFile();
    // A row from before migration 209, or one another server wrote, or the layout was migrated since.
    if (f->encryption_iv.empty() || (opaqueLayout() && !vh::vault::content::isVhf1(f->encryption_iv)))
        if (const auto row = db::query::sync::RemoteObjectIndex::getFile(remote.ref(), objectKeyOf(t))) {
            f->encryption_iv = row->encryption_iv;
            f->encrypted_with_key_version = row->encrypted_with_key_version;
        }
    const auto dir = vh::vault::remotes::stagingDir(remote.ref()).parent_path() / fmt::format("trash-{}", vault->id);
    std::filesystem::create_directories(dir);
    const auto target = dir / std::to_string(t.id);
    std::error_code ec;
    std::filesystem::remove(target, ec);   // of an interrupted one
    (void)vh::trash::makeRoom(*this, vh::vault::content::newSealedSize(f->size_bytes));
    cloud_remote_read_detail::requireSpace(dir, *f, 1);
    std::optional<cloud_remote_read_detail::StagedFile> staged;
    const auto [iv, keyVersion] = fetchSealedCopy(remote, *f, target, [&] {
        staged.emplace(target);
        return staged->fd();
    });
    if (!staged->publish()) throw std::runtime_error("the staged content of a trashed file is in use");
    const auto ref = store::vaultRef(*vault);
    auto capture = store::captureMove(ref, target, {.encryption_iv = iv, .key_version = keyVersion,
                                                    .plaintext_bytes = f->size_bytes, .content_hash = std::nullopt});
    int64_t blob{};
    const bool waits = db::Transactions::exec("CloudEngine::fetchTrashed", [&](pqxx::work& txn) {
        blob = capture.attach(txn);
        return db::query::fs::Trash::setContent(txn, t.id, blob, iv, keyVersion);
    });
    capture.committed();
    if (!waits) (void)store::removeBlob(ref, blob);   // restored or emptied meanwhile
}

void CloudEngine::noteCopyLost(const Remote& remote, const vh::fs::model::File& f, const char* why) const {
    using Index = db::query::sync::RemoteObjectIndex;
    using Conflict = db::query::sync::Conflict;
    if (remotes_.size() < 2) return;
    try {
        const auto key = objectKeyOf(f);
        const auto row = Index::getFile(remote.ref(), key);
        const auto base = Conflict::baseline(remote.ref(), f.id);
        if (!row || !sync::model::holdsGeneration(f, *row, base ? &*base : nullptr))
            return;   // the file was written again since this read began: the row is about the new object
        log::Registry::cloud()->error("[CloudStorageEngine] Vault {}: remote {} no longer holds {} as it was stored ({}); "
                                      "its next sync pass sends it again", vault->id, remote.row().name,
                                      log::file(f.id, f.path), why);
        // The baseline too: a listing that shows the same ETag again would pass for the file's content.
        Conflict::dropBaseline(remote.ref(), f.id);
        Index::deleteKey(remote.ref(), key);
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: the index of remote {} still names {}: {}", vault->id,
                                     remote.row().name, log::file(f.id, f.path), e.what());
    }
}

namespace cloud_remote_read_detail {

std::string failureKey(const Remote& remote, const FileModel& f) {
    return f.backing_path.lexically_normal().string() + "|" + f.encryption_iv + "|" +
           std::to_string(f.encrypted_with_key_version) + "|" + std::to_string(remote.ref().id);
}

}

std::exception_ptr CloudEngine::recentFailureLocked(const Remote& remote, const vh::fs::model::File& f) const {
    constexpr auto kHydrateFailureBackoff = std::chrono::minutes(2);
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(hydrateFailures_, [&](const auto& item) { return now - item.second.at > kHydrateFailureBackoff; });
    const auto it = hydrateFailures_.find(cloud_remote_read_detail::failureKey(remote, f));
    return it == hydrateFailures_.end() ? nullptr : it->second.error;
}

void CloudEngine::rememberFailure(const Remote& remote, const vh::fs::model::File& f, std::exception_ptr error) const {
    auto objectKey = objectKeyOf(f);
    std::scoped_lock lock(hydrateMutex_);
    hydrateFailures_[cloud_remote_read_detail::failureKey(remote, f)] = HydrateFailure{
        .at = std::chrono::steady_clock::now(), .error = std::move(error), .remote = remote.ref(),
        .object_key = std::move(objectKey)};
}

CloudEngine::Presence CloudEngine::presence(const std::shared_ptr<vh::fs::model::File>& f) const {
    if (f->size_bytes == 0 || onDisk(f) ||
        resolveRemotePolicy(RemoteFetchPolicy::FromConfig) != RemoteFetchPolicy::Hydrate)
        return Presence::Here;
    std::scoped_lock lock(hydrateMutex_);
    return hydrating_.contains(f->backing_path.lexically_normal().string()) ? Presence::Arriving : Presence::Absent;
}

std::shared_ptr<vh::fs::model::File> CloudEngine::hydrate(const std::shared_ptr<vh::fs::model::File>& f) const {
    if (!f) throw std::invalid_argument("Cannot hydrate a null file");
    if (f->backing_path.empty()) throw std::runtime_error("File has no backing path: " + f->path.string());
    const auto localCopy = [&]() -> std::shared_ptr<vh::fs::model::File> {
        std::error_code ec;
        if (!std::filesystem::exists(f->backing_path, ec)) return nullptr;
        return cloud_remote_read_detail::currentRowOf(std::make_shared<vh::fs::model::File>(*f));
    };
    ReadSources sources;
    if (remotes_.size() > 1) {
        if (auto here = localCopy()) return here;
        sources = readSources(*f, "GET");
    } else {
        // The access gate (storage/RemoteAccess.hpp): a vault without remote access fetches nothing. A local copy still
        // serves; only a remote-only file fails, before any request is made.
        sources.remotes = readableRemotes();
        if (sources.remotes.empty()) {
            if (auto here = localCopy()) return here;
            if (!remotes_.empty())
                throw ContentUnavailable("remote_unavailable: the vault's remote storage is unavailable, and this file has "
                                         "no local copy: " + f->path.string(), {.code = diag::Code::BucketRestricted});
        }
    }

    const auto key = f->backing_path.lexically_normal().string();
    std::promise<std::shared_ptr<vh::fs::model::File>> promise;
    std::shared_future<std::shared_ptr<vh::fs::model::File>> outcome;
    bool leader = false;
    {
        std::scoped_lock lock(hydrateMutex_);
        // Only the remotes that did not just fail for this file.
        std::erase_if(sources.remotes, [&](const Remote* remote) {
            auto known = recentFailureLocked(*remote, *f);
            if (!known) return false;
            sources.failures.push_back(std::move(known));
            return true;
        });
        if (sources.remotes.empty() && !sources.failures.empty()) {
            if (!sources.several) std::rethrow_exception(sources.failures.front());
            throwUnread(sources);
        }
        if (const auto it = hydrating_.find(key); it != hydrating_.end()) {
            outcome = it->second;
        } else {
            outcome = promise.get_future().share();
            hydrating_.emplace(key, outcome);
            leader = true;
        }
    }
    if (!leader) {  // one fetch per file: share the leader's result or failure
        if (s3::curl::http::cancellationActive())
            while (outcome.wait_for(std::chrono::milliseconds(100)) != std::future_status::ready)
                s3::curl::http::throwIfCancelled();
        return outcome.get();
    }

    try {
        if (std::error_code ec; !std::filesystem::exists(f->backing_path, ec)) {
            std::filesystem::create_directories(f->backing_path.parent_path());
            vh::trash::makeRoomOnDisk(*this, vh::vault::content::newSealedSize(f->size_bytes));
            cloud_remote_read_detail::requireSpace(f->backing_path.parent_path(), *f, 1);
        }
        promise.set_value(readFrom(std::move(sources), [&](const Remote& remote) {
            try {
                return hydrateNow(remote, f);
            } catch (...) {
                rememberFailure(remote, *f, std::current_exception());
                throw;
            }
        }));
    } catch (...) {
        promise.set_exception(std::current_exception());
    }
    {
        std::scoped_lock lock(hydrateMutex_);
        hydrating_.erase(key);
    }
    return outcome.get();
}

std::shared_ptr<vh::fs::model::File> CloudEngine::withGeneration(const Remote& remote,
                                                                 const std::shared_ptr<vh::fs::model::File>& live) const {
    namespace detail = cloud_remote_read_detail;
    using Index = db::query::sync::RemoteObjectIndex;
    auto f = std::make_shared<detail::FileModel>(*live);
    if (!opaqueLayout() || !f->object_uid || f->size_bytes == 0 || !f->encryption_iv.empty() || !remote.controller()) return f;

    auto reservation = reserveRemoteFetch({
        .remote = remote.ref(), .path = f->path, .operation = detail::kRangedOperation,
        .head_requests = 0, .get_requests = 1, .download_bytes = vl::vaultfmt::vhf1::kHeaderSize});
    s3::S3RequestBudget cap;
    cap.max_head_requests = 0;
    cap.max_get_requests = 1;
    std::optional<ScopedS3RequestUsageCapture> capture(std::in_place, *this, cap);
    const auto settle = [&] {
        auto used = capture->usage();
        used.source = detail::kRangedOperation;
        capture.reset();
        if (reservation) reservation->commit(used);
    };
    const auto before = std::make_pair(f->encryption_iv, f->encrypted_with_key_version);
    std::optional<std::string> etag;
    try {
        std::tie(f->encryption_iv, f->encrypted_with_key_version) = opaqueObjectGeneration(remote, *f->object_uid, &etag);
        settle();
    } catch (const s3::RequestBudgetExceeded& e) {
        settle();
        throw ContentUnavailable(fmt::format("S3 request budget refused opening {}: {}", f->path.string(), e.what()), e.reason());
    } catch (const s3::ObjectNotFound& e) {
        settle();
        throw ContentUnavailable("Remote object not found: " + f->path.string(), e.reason());
    } catch (...) {
        settle();
        throw;
    }

    const auto& commit = catalogCommit_ ? catalogCommit_ : HydrateCatalogCommit(detail::commitHydratedEncryption);
    if (!commit(*f, before.first, before.second)) {
        // Another reader that opened it at the same moment has recorded the same: that is no change.
        const auto now = db::query::fs::File::getFileById(f->id);
        if (!now || now->encryption_iv != f->encryption_iv || now->encrypted_with_key_version != f->encrypted_with_key_version)
            throw ContentUnavailable("File changed while it was being opened; retry: " + f->path.string(), {.code = diag::Code::ContentChanged});
    }
    try {
        const auto key = objectKeyOf(*f);
        if (const auto row = Index::getFile(remote.ref(), key); row && etag && row->remote_etag &&
                                                                s3::etag::unquoted(*row->remote_etag) == s3::etag::unquoted(*etag))
            (void)Index::completeGenerations(remote.ref(), {{key, row->remote_etag, f}});
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: the index of remote {} still doesn't name the content of "
                                     "an object: {}", vault ? vault->id : 0, remote.ref().id, e.what());
    }
    return f;
}

std::shared_ptr<vh::fs::model::File> CloudEngine::hydrateNow(const Remote& remote,
                                                             const std::shared_ptr<vh::fs::model::File>& live) const {
    namespace detail = cloud_remote_read_detail;
    using FileModel = detail::FileModel;
    std::error_code ec;
    if (std::filesystem::exists(live->backing_path, ec)) return detail::currentRowOf(live);  // stored meanwhile
    // One immutable snapshot of the row: every decision below (expected size, IV, the final compare-and-set) is
    // made against the same values, even if rotation or a writer updates the shared cached row meanwhile.
    const auto f = withGeneration(remote, live);

    std::optional<detail::StagedFile> staged;   // an unnamed file next to the backing path, visible once published
    const auto [ivB64, keyVersion] = fetchSealedCopy(remote, *f, f->backing_path, [&] {
        staged.emplace(f->backing_path);
        return staged->fd();
    });

    // 6. Record a changed IV first, then link the copy in. A crash between the two leaves the row on the new IV
    //    and no local copy, which the next read hydrates again; the reverse order could leave a copy the row
    //    cannot decrypt.
    auto hydrated = std::make_shared<FileModel>(*f);
    hydrated->encryption_iv = ivB64;
    hydrated->encrypted_with_key_version = keyVersion;
    // The row is found by its path, and a file may be renamed while tens of gigabytes arrive.
    if (const auto now = catalogCommit_ ? nullptr : db::query::fs::File::getFileById(f->id); now && now->path != f->path) {
        hydrated->path = now->path;
        hydrated->fuse_path = vaultPathToFusePath(now->path);
    }
    {
        // Always conditional, even when the IV is unchanged: the row must still be the generation this hydrate
        // fetched (rotation may have re-keyed the object and moved the row on meanwhile).
        const auto& commit = catalogCommit_ ? catalogCommit_ : HydrateCatalogCommit(detail::commitHydratedEncryption);
        if (!commit(*hydrated, f->encryption_iv, f->encrypted_with_key_version))
            throw ContentUnavailable("File changed while it was being fetched; retry: " + f->path.string(), {.code = diag::Code::ContentChanged});
    }

    // 7. Never replace a file a writer stored meanwhile: its bytes and its row win.
    const bool stored = staged->publish();
    if (!stored) return detail::currentRowOf(f);

    // Renamed or moved while it was fetched: a rename moves the row alone when the file isn't on this disk, and looks for
    // a copy at the old place once it committed (fs::Filesystem::rename). Whichever of the two comes second moves it.
    if (const auto now = catalogCommit_ ? nullptr : db::query::fs::File::getFileById(f->id);
        now && now->backing_path != f->backing_path) {
        std::filesystem::create_directories(now->backing_path.parent_path(), ec);
        std::filesystem::rename(f->backing_path, now->backing_path, ec);
        hydrated->backing_path = now->backing_path;
        hydrated->path = now->path;
        if (!std::filesystem::exists(hydrated->backing_path, ec))
            throw ContentUnavailable("File was moved while it was being fetched; retry: " + f->path.string(), {.code = diag::Code::ContentChanged});
    }

    if (!catalogCommit_) vault::local_space::noteFetched(*this, *hydrated);
    log::Registry::cloud()->info("[CloudStorageEngine] Hydrated {} ({} bytes) for vault {}", log::file(f->id, f->path),
                                 f->size_bytes, vault ? vault->id : 0);
    return hydrated;
}

std::pair<std::string, unsigned int> CloudEngine::fetchSealedCopy(const Remote& remote, const vh::fs::model::File& f,
                                                                  const std::filesystem::path& target,
                                                                  const std::function<int()>& open,
                                                                  const bool orCurrentKey) const {
    namespace detail = cloud_remote_read_detail;
    if (!remote.controller()) throw std::runtime_error("Cloud engine has no S3 controller");
    if (!encryptionManager) throw std::runtime_error("Vault has no encryption key loaded");

    const auto objectKey = objectKeyOf(f);
    // opaque_v1: one GET and nothing else (spec 01 §5): the row holds the generation, key version and size, and the
    // object authenticates against them and the file's uid (its header binds both); there is no metadata to HEAD.
    const bool opaque = opaqueLayout();
    // The most a generation of this size can take upstream (VHF1 ≥ legacy GCM ≥ plaintext).
    const auto maxStored = vh::vault::content::newSealedSize(f.size_bytes);

    // 1. Price preflight before anything upstream (HEAD + one GET of the whole object).
    auto reservation = reserveRemoteFetch({
        .remote = remote.ref(), .path = f.path, .operation = detail::kHydrateOperation,
        .head_requests = opaque ? 0u : 1u, .get_requests = 1, .download_bytes = maxStored});

    // 2. Request cap for this hydrate alone, on top of the engine-wide budget and any outer capture.
    s3::S3RequestBudget cap;
    cap.max_head_requests = opaque ? 0 : 1;
    cap.max_get_requests = 1;
    cap.max_downloaded_bytes = maxStored + detail::kErrorBodySlack;
    std::optional<ScopedS3RequestUsageCapture> capture(std::in_place, *this, cap);

    const auto settle = [&] {
        if (!capture) return;
        auto used = capture->usage();
        used.source = detail::kHydrateOperation;
        capture.reset();
        if (reservation) reservation->commit(used);
    };

    try {
        // 3. HEAD: version (ETag), stored length and encryption context of the object as it is now.
        const auto head = opaque ? std::make_optional(Remote::ObjectHead{.etag = {}, .content_length = std::nullopt,
                                                                         .encrypted = true, .iv_b64 = {},
                                                                         .key_version = 0, .requires_restore = false,
                                                                         .content_hash = std::nullopt, .archive = {}})
                                 : headRemoteObject(remote, f.path);
        if (!head) throw ContentUnavailable("Remote object not found: " + f.path.string(), s3::reasons::ofLastHead());
        if (head->requires_restore)
            throw s3::archive::blocked(head->archive, f.path.string());

        std::string ivB64;
        unsigned int keyVersion = 0;
        crypto::SecretKeyPtr key;
        bool sealOnTheWayIn = false;
        const bool rowEncrypted = !f.encryption_iv.empty();
        if (!head->encrypted && rowEncrypted && !vh::sync::events::subscriptions::importsForeignObjects(vault->id))
            // A bucket that now claims plaintext for a file whose row records its encryption (an IV) is a downgrade,
            // not a format we accept, unless the vault's event subscription explicitly imports foreign objects (the
            // same rule as CloudEngine's download path). A row without an IV was indexed from an object that was
            // plaintext to begin with (an adopted bucket's or a waivered bucket's existing data, another tool's
            // upload): it is sealed below on the way in, whatever the vault's upstream encryption setting says.
            throw IntegrityError("Remote object is unencrypted but the file is stored encrypted: " + f.path.string());
        if (head->encrypted && rowEncrypted && !head->iv_b64.empty() &&
            (head->iv_b64 != f.encryption_iv || head->key_version != f.encrypted_with_key_version))
            // Index-only rows carry the remote object's IV. A different one is another object version (a rollback, a
            // copied object, or a change sync hasn't indexed yet): never serve it under this row.
            throw ContentUnavailable("Remote object no longer matches the index; sync the vault: " + f.path.string(), {.code = diag::Code::S3Changed});
        if (head->encrypted) {
            // Index-only rows carry the remote IV (indexAndDeleteFile); the object's own metadata wins when present.
            ivB64 = head->iv_b64.empty() ? f.encryption_iv : head->iv_b64;
            keyVersion = head->iv_b64.empty() ? f.encrypted_with_key_version : head->key_version;
            if (ivB64.empty() || keyVersion == 0)
                throw ContentUnavailable("Remote object has no encryption context: " + f.path.string(), {.code = diag::Code::IntegrityMismatch});
            if (detail::formatOf(ivB64, f.path) == vh::vault::content::Format::Plain)
                throw ContentUnavailable("Remote object has no encryption context: " + f.path.string(), {.code = diag::Code::IntegrityMismatch});
            key = encryptionManager->keySnapshot(keyVersion);
        } else {
            // Plaintext upstream: sealed on the way in as a new VHF1 generation under the current key.
            const auto current = encryptionManager->currentKey();
            key = current.key;
            keyVersion = current.version;
            sealOnTheWayIn = true;
        }
        if (!key) throw std::runtime_error("No vault key for key version " + std::to_string(keyVersion));

        // What the object must be: its sealed size in the format its generation names (plaintext: the plain size).
        const uint64_t expected = head->encrypted ? vh::vault::content::sealedSizeOf(f.size_bytes, ivB64) : f.size_bytes;
        if (head->content_length && *head->content_length != expected)
            throw ContentUnavailable(fmt::format("Remote object {} is {} bytes but the index expects {}; sync the vault",
                                                 f.path.string(), *head->content_length, expected), {.code = diag::Code::S3Changed});

        // 4. One GET bound to the HEAD's version, streamed into the caller's file.
        const int fd = open();
        std::optional<vh::vault::content::Sealer> sealer;
        if (sealOnTheWayIn) {
            sealer.emplace(*key, keyVersion, encryptionManager->vaultUid(),
                           f.object_uid ? *f.object_uid : crypto::id::newObjectUid(),
                           [&](const std::span<const uint8_t> bytes) {
                               detail::writeAllTo(fd, bytes, target);
                           });
            ivB64 = sealer->generation();
        }
        s3::GetObjectOptions options;
        if (!head->etag.empty()) options.if_match = head->etag;
        options.max_body_bytes = expected;
        const auto result = remote.controller()->streamObject(objectKey, options,
                                                              [&](const std::span<const uint8_t> bytes) {
            if (sealer) sealer->write(bytes);
            else detail::writeAllTo(fd, bytes, target);
        });
        if (result.body_bytes != expected)
            throw diag::Error({.code = diag::Code::NetLost}, fmt::format("Remote object {} returned {} of {} bytes", f.path.string(),
                                                 result.body_bytes, expected));

        // 5. Seal or authenticate the whole object before anything becomes visible (VHF1: every chunk with its index
        //    and final flag, the header against this vault, generation and key version; legacy GCM: the tag).
        if (sealer) {
            sealer->finish();
        } else {
            const auto authentic = [&](const crypto::SecretKey& with) {
                return vh::vault::content::verifyFd(fd, f.size_bytes,
                                                    {.vaultUid = encryptionManager->vaultUid(), .generation = ivB64,
                                                     .keyVersion = keyVersion,
                                                     .objectUid = opaque ? f.object_uid : std::nullopt}, with,
                                                    s3::curl::http::throwIfCancelled);
            };
            bool ok = authentic(*key);
            if (const auto current = encryptionManager->currentKey();
                !ok && orCurrentKey && opaque && current.version != keyVersion) {
                std::array<uint8_t, vl::vaultfmt::vhf1::kHeaderSize> header{};
                if (::pread(fd, header.data(), header.size(), 0) == static_cast<ssize_t>(header.size())) {
                    std::tie(ivB64, keyVersion) = opaqueHeaderGeneration(header, *f.object_uid);
                    ok = keyVersion == current.version && authentic(*current.key);
                }
            }
            if (!ok) throw IntegrityError("Remote object failed authentication; nothing was stored: " + f.path.string());
        }

        settle();
        return {std::move(ivB64), keyVersion};
    } catch (const s3::RequestBudgetExceeded& e) {
        settle();
        throw FetchRefused("fetch_budget",
                           fmt::format("S3 request budget refused hydrating {}: {}", f.path.string(), e.what()), e.reason());
    } catch (const s3::ConditionalRequestFailed& e) {
        settle();
        throw ContentUnavailable("Remote object changed while it was being fetched; sync the vault: " + f.path.string(), e.reason());
    } catch (const s3::ObjectNotFound& e) {
        settle();
        noteCopyLost(remote, f, e.what());
        throw ContentUnavailable("Remote object not found: " + f.path.string(), e.reason());
    } catch (const ContentArchived& e) {
        settle();
        // opaque_v1 learns it from the GET (there is no HEAD), which names the object's key: name the file instead.
        if (opaque) throw s3::archive::refused(e.storageClass(), f.path.string());
        throw;
    } catch (const IntegrityError& e) {
        settle();
        noteCopyLost(remote, f, e.what());
        throw;
    } catch (...) {
        settle();
        throw;
    }
}

std::vector<uint8_t> CloudEngine::fetchSealedObject(const Remote& remote, const std::string& objectKey,
                                                    const uint64_t storedBytes, const std::string& ivB64,
                                                    const unsigned int keyVersion, const std::string& operation) const {
    namespace detail = cloud_remote_read_detail;
    const std::string& kOperation = operation;
    if (!remote.controller()) throw std::runtime_error("Cloud engine has no S3 controller");
    const std::filesystem::path path = "/" + objectKey;
    // A malformed generation id is refused before anything is fetched.
    const auto format = detail::formatOf(ivB64, path);
    if (format == vh::vault::content::Format::Plain) throw std::runtime_error("Invalid remote IV for " + path.string());

    auto reservation = reserveRemoteFetch({.remote = remote.ref(), .path = path, .operation = kOperation,
                                           .head_requests = 1,
                                           .get_requests = 1, .download_bytes = storedBytes});
    s3::S3RequestBudget cap;
    cap.max_head_requests = 1;
    cap.max_get_requests = 1;
    cap.max_downloaded_bytes = storedBytes + detail::kErrorBodySlack;
    std::optional<ScopedS3RequestUsageCapture> capture(std::in_place, *this, cap);
    const auto settle = [&] {
        if (!capture) return;
        auto used = capture->usage();
        used.source = kOperation;
        capture.reset();
        if (reservation) reservation->commit(used);
    };

    try {
        const auto head = remote.headObjectKey(objectKey);
        if (!head) throw ContentUnavailable("Remote object not found: " + objectKey, s3::reasons::ofLastHead());
        if (head->requires_restore)
            throw s3::archive::blocked(head->archive, objectKey);
        // opaque_v1 objects carry no metadata to compare: the caller authenticates the bytes against the row.
        if (!head->encrypted ||
            (!opaqueLayout() && (head->key_version != keyVersion || (!head->iv_b64.empty() && head->iv_b64 != ivB64))))
            throw ContentUnavailable("Remote object " + objectKey + " is no longer sealed under key version " +
                                     std::to_string(keyVersion) + " as indexed; sync the vault", {.code = diag::Code::S3Changed});
        const uint64_t length = head->content_length.value_or(storedBytes);
        if (!vh::vault::content::plaintextSizeOf(length, format) || length > storedBytes)
            throw ContentUnavailable(fmt::format("Remote object {} is {} bytes but the index expects {}", objectKey,
                                                 length, storedBytes), {.code = diag::Code::S3Changed});

        std::vector<uint8_t> sealed;
        sealed.reserve(static_cast<std::size_t>(length));
        s3::GetObjectOptions options;
        if (!head->etag.empty()) options.if_match = head->etag;
        options.max_body_bytes = length;
        const auto result = remote.controller()->streamObject(objectKey, options, [&](std::span<const uint8_t> bytes) {
            if (sealed.size() + bytes.size() > length)
                throw ContentUnavailable("Remote object " + objectKey + " is larger than its HEAD said", {.code = diag::Code::S3Changed});
            sealed.insert(sealed.end(), bytes.begin(), bytes.end());
        });
        settle();
        if (result.body_bytes != length || sealed.size() != length)
            throw ContentUnavailable(fmt::format("Remote object {} returned {} of {} bytes", objectKey,
                                                 result.body_bytes, length), {.code = diag::Code::NetLost});
        return sealed;
    } catch (const s3::RequestBudgetExceeded& e) {
        settle();
        throw ContentUnavailable(fmt::format("S3 request budget refused fetching {}: {}", objectKey, e.what()), e.reason());
    } catch (const s3::ConditionalRequestFailed& e) {
        settle();
        throw ContentUnavailable("Remote object changed while it was being fetched: " + objectKey, e.reason());
    } catch (const s3::ObjectNotFound& e) {
        settle();
        throw ContentUnavailable("Remote object not found: " + objectKey, e.reason());
    } catch (...) {
        settle();
        throw;
    }
}

std::unique_ptr<PlaintextReader> CloudEngine::openRangedReader(const Remote& remote,
                                                               const std::shared_ptr<vh::fs::model::File>& live) const {
    namespace detail = cloud_remote_read_detail;

    if (!remote.controller()) throw std::runtime_error("Cloud engine has no S3 controller");
    const auto f = withGeneration(remote, live);

    const auto self = std::static_pointer_cast<const CloudEngine>(shared_from_this());
    const auto maxGets = RemoteRangedReader::defaultMaxGetRequests(f->size_bytes, rangedLimits_);
    const auto maxBytes = RemoteRangedReader::defaultMaxDownloadedBytes(f->size_bytes, rangedLimits_);

    // Reserve the reader's worst case up front; the actual usage is committed when the reader is destroyed.
    auto reservation = reserveRemoteFetch({
        .remote = remote.ref(), .path = f->path, .operation = detail::kRangedOperation,
        .head_requests = 1, .get_requests = maxGets, .download_bytes = maxBytes});

    s3::S3RequestBudget headCap;
    headCap.max_head_requests = 1;
    headCap.max_get_requests = 0;
    std::optional<ScopedS3RequestUsageCapture> capture(std::in_place, *this, headCap);
    const auto settleHead = [&] {
        if (!capture) return;
        auto used = capture->usage();
        used.source = detail::kRangedOperation;
        capture.reset();
        if (reservation) reservation->commit(used);
    };

    std::optional<Remote::ObjectHead> head;
    try {
        head = remote.headObjectKey(objectKeyOf(*f));
    } catch (const s3::RequestBudgetExceeded& e) {
        settleHead();
        throw ContentUnavailable(fmt::format("S3 request budget refused opening {}: {}", f->path.string(), e.what()), e.reason());
    } catch (...) {
        settleHead();
        throw;
    }

    try {
        if (!head) throw ContentUnavailable("Remote object not found: " + f->path.string(), s3::reasons::ofLastHead());
        if (head->requires_restore)
            throw s3::archive::blocked(head->archive, f->path.string());
        if (head->etag.empty())
            throw ContentUnavailable("Remote object has no ETag to bind ranged reads to: " + f->path.string(), {.code = diag::Code::S3Unsupported});
        const auto remoteIv = head->iv_b64.empty() ? f->encryption_iv : head->iv_b64;
        const uint64_t expected =
            head->encrypted && !remoteIv.empty()
                ? vh::vault::content::sealedSize(f->size_bytes, detail::formatOf(remoteIv, f->path))
                : f->size_bytes + (head->encrypted ? crypto::util::AES_TAG_SIZE : 0);
        if (head->content_length && *head->content_length != expected)
            throw ContentUnavailable(fmt::format("Remote object {} is {} bytes but the index expects {}; sync the vault",
                                                 f->path.string(), *head->content_length, expected), {.code = diag::Code::S3Changed});

        RemoteRangedReader::Params params;
        params.engine = self;
        params.controller = remote.controller();
        params.objectKey = objectKeyOf(*f);
        params.etag = head->etag;
        params.plaintextSize = f->size_bytes;
        params.limits = rangedLimits_;
        params.generation = generationOf(*f);
        if (vault) params.generation.vault_id = vault->id;
        if (head->encrypted) {
            const auto ivB64 = head->iv_b64.empty() ? f->encryption_iv : head->iv_b64;
            const auto keyVersion = head->iv_b64.empty() ? f->encrypted_with_key_version : head->key_version;
            if (ivB64.empty() || keyVersion == 0)
                throw ContentUnavailable("Remote object has no encryption context: " + f->path.string(), {.code = diag::Code::IntegrityMismatch});
            if (!encryptionManager) throw std::runtime_error("Vault has no encryption key loaded");
            params.key = encryptionManager->keySnapshot(keyVersion);
            if (vh::vault::content::isVhf1(ivB64)) {
                // Authenticated ranged reads (spec 02 §3.7): the header is fetched and checked when the reader
                // opens; the object size is the catalog's (authenticated) one and must equal the provider's.
                params.vhf1 = RemoteRangedReader::Params::Vhf1Object{
                    .binding = {.vaultUid = encryptionManager->vaultUid(), .generation = ivB64,
                                .keyVersion = keyVersion,
                                .objectUid = opaqueLayout() ? f->object_uid : std::nullopt},
                    .objectSize = expected};
            } else {
                params.iv = detail::decodeIv(ivB64, f->path);
            }
            // The remote generation: the object's own IV (local and remote IVs differ after a normal download).
            params.generation.iv_b64 = ivB64;
            params.generation.key_version = keyVersion;
        } else {
            params.generation.iv_b64.clear();
            params.generation.key_version = 0;
        }

        auto headUsage = capture->usage();
        headUsage.source = detail::kRangedOperation;
        capture.reset();
        params.reservation = std::move(reservation);
        params.initialUsage = headUsage;
        return std::make_unique<RemoteRangedReader>(std::move(params));
    } catch (...) {
        if (capture) settleHead();
        else if (reservation) reservation->release();
        throw;
    }
}

}
