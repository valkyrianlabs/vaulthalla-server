#pragma once

// An in-memory S3 bucket with S3's versioning semantics, behind the real storage::s3::Controller (file recovery,
// .claude/context/recovery.md). Restore, backlog replay and smart-cache tests build on it, so it is meant to behave
// like AWS S3 where Vaulthalla can observe the difference, and it is DB-free.
//
// What is real: Controller::recordRequest (the protection guard, the engine-wide request budget, every
// ScopedS3RequestUsageCapture on the thread) runs for every request before the fake answers, exactly like the
// network paths, so budgets/captures/locks refuse a request before it "reaches" the bucket. streamObject is the
// production code (metering, status mapping, Range/If-Match) over the fake transportGet. uploadLargeObject is the
// production code over the fake multipart calls (so it meters initiate + parts + complete as Put).
//
// Semantics (as S3):
//   Versioning::Unversioned  every write replaces the key's only version, whose id is "null"; DeleteObject removes it.
//   Versioning::Enabled      every write (PUT, multipart complete, CopyObject, metadata REPLACE) pushes a new version
//                            with a fresh id; DeleteObject pushes a delete marker (even for a key that doesn't exist).
//                            Versions written before enabling keep the id "null".
//   Versioning::Suspended    a write replaces the "null" version (if any) and becomes the latest with id "null";
//                            DeleteObject replaces the "null" version with a delete marker whose id is "null".
//   A key whose latest version is a delete marker is absent: HEAD/GET 404, not in ListObjectsV2, but listed by
//   ListObjectVersions. HEAD/GET ?versionId= of a delete marker answer 405 (headObjectVersion: delete_marker=true;
//   streamObject: ObjectNotFound). Version ids look like AWS ids and contain '+', '/' and '=' ("null" aside).
//   ETags are quoted and content-derived (same bytes → same ETag; multipart: "<hash>-<parts>"); a CopyObject keeps
//   the source's ETag, body and user metadata (directive COPY) and takes x-amz-storage-class from the request.
//   Copying a key's current version onto itself without a storage-class change is refused (400) like AWS.
//
// Knobs:
//   setVersioning(mode)            switch modes at any time (existing versions are kept, as S3 does).
//   failAfter(op, failure, k)      lets k requests of `op` through, then fails the next one.
//   failNextVersionListing(prefix, failure, n)
//                                  the next n ListObjectVersions requests of exactly `prefix` fail after being metered
//                                  (other listings pass): a transient failure aimed at one key's version listing.
//   versionListingUnsupported      every ListObjectVersions answers 501 NotImplemented, as Cloudflare R2 does
//                                  (storage::s3::VersionListingUnsupported).
//   failNext(op, failure, n)       the next n requests of `op` (Op::Any = any kind) fail *after* being metered (a
//                                  failed request still costs a request): Failure::Transport (connection error),
//                                  Failure::Http503 (SlowDown), Failure::ErrorAfter200 (copy/complete only: a 200
//                                  whose body is an <Error>; other ops treat it as a 500).
//   setRequestBudget / ScopedS3RequestUsageCapture / upstream::guard::setForTesting
//                                  the real budget, capture and protection paths (refusal before any fake effect).
//   failHeads / blockHeads / failPuts   the sync_conflict_harness FakeBucket knobs, same behaviour.
//   md5Etags                       ETags are real S3 MD5s (single PUT: MD5 of the body; multipart: MD5 of the parts'
//                                  binary MD5s + "-<parts>"), as AWS without SSE-KMS and R2 send them. Off: FNV ETags
//                                  that are not MD5s (like SSE-KMS), so a reader must not take them for proof.
//   archive classes (GLACIER, DEEP_ARCHIVE)   a GET answers 403 InvalidObjectState and a copy of the version 403
//                                  ObjectNotInActiveTierError until restoreObject was asked and finishRestore(key) ran;
//                                  a HEAD reports it in x-amz-restore. A write makes a new version, archived again.
//   lockVersion / setLegalHold     Object Lock on one version: HEAD ?versionId= reports it, DELETE ?versionId= (and an
//                                  unversioned DELETE of the key) is refused with 403 AccessDenied until the retain-until
//                                  date (bucket clock) passes or the hold is released. Governance bypass doesn't exist.
//   refuseDeletes                  every DELETE is refused (403 AccessDenied), as a key without s3:DeleteObjectVersion.
//   conditionalPuts                Supported (default), Reject501 (Backblaze B2: a PUT with If-Match / If-None-Match
//                                  throws PreconditionsUnsupported and writes nothing) or Ignore (the conditions are
//                                  silently dropped).
//   ignoreGetIfMatch               a GET's If-Match is not enforced.
//   listingLag / orderBy+holdPut / expireNoncurrent   spec 06 §4's A3, A4 and A6, broken on purpose (see there).
//   backblaze()                    Backblaze B2 as measured live (2026-11-16): Reject501 and versions ordered by upload
//                                  start, the default of every version_log suite.
//   loseNextPut(key) / land(key)   a PUT whose reply is lost and that commits later, at its start (Order::Start).
//   lastPutTimeout(key)            the deadline the last buffer PUT of key carried (RequestOptions::timeout).
//   setNow(t) / advance(s)         the clock writes stamp LastModified with; every mutation then ticks it by 1 s
//                                  (autoTick) so versions have strictly increasing timestamps.
// Seeding and inspection never meter: seed(), seedDeleteMarker(), purgeVersion(), history(), current(), version().
// Counters: counters() = what reached the bucket per kind, plus body_gets (GET requests that delivered object bytes)
// and bytes_served, so "listed/headed without downloading" is assertable as body_gets == 0.
// lastPutOutcome(): every PUT path (incl. copy and multipart complete) records {etag, version_id} like the real one
// (version_id absent while Unversioned, "null" while Suspended).

#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/curl/Http.hpp"
#include "vault/model/APIKey.hpp"

#include <fmt/format.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace vh::test_support::versioned {

enum class Versioning { Unversioned, Enabled, Suspended };

inline std::shared_ptr<vault::model::APIKey> versionedBucketKey() {
    return std::make_shared<vault::model::APIKey>(1, "versioned-fake", vault::model::S3Provider::AWS,
                                                  "AKIAVERSIONEDFAKE000", "versioned-fake-secret-0000000000000000",
                                                  "us-east-1", "https://s3.us-east-1.amazonaws.com");
}

class VersionedBucket : public storage::s3::Controller {
public:
    using RequestOptions = storage::s3::RequestOptions;
    using RestoreOptions = storage::s3::RestoreOptions;
    // The metadata-map overloads stay the base's: they funnel into the RequestOptions overrides below.
    using Controller::initiateMultipartUpload;
    using Controller::uploadBufferWithMetadataConditional;
    using Controller::uploadObjectWithMetadata;

    struct Version {
        std::string version_id;
        std::vector<uint8_t> body;
        std::string etag;                                      // quoted
        std::unordered_map<std::string, std::string> meta;     // user metadata, bare names (vh-iv, content-hash)
        std::optional<std::string> storage_class;              // absent = STANDARD
        std::time_t last_modified{};
        bool delete_marker{};
        std::optional<uint64_t> reported_size;                 // pretend size (e.g. > 5 GiB) without holding bytes
        std::optional<std::string> lock_mode;                  // GOVERNANCE | COMPLIANCE (Object Lock)
        std::optional<std::time_t> retain_until;
        bool legal_hold{};
        enum class Restore { None, Ongoing, Done } restore{Restore::None};   // of a version in an archive class
        uint64_t started{};   // when its upload started (the bucket's request sequence); Order::Start sorts by it

        [[nodiscard]] uint64_t size() const { return reported_size.value_or(body.size()); }
        [[nodiscard]] bool archived() const {
            return storage::s3::archive::isArchiveClass(storage_class) && restore != Restore::Done;
        }
    };

    enum class Op { Any, List, Head, Get, Put, Copy, Delete };
    enum class Failure { Transport, Http503, ErrorAfter200 };

    struct Counters {
        uint64_t list{}, head{}, get{}, put{}, copy{}, del{};
        uint64_t body_gets{};       // GETs that delivered object bytes (streamObject, downloadToBuffer, downloadObject)
        uint64_t bytes_served{};
    };

    explicit VersionedBucket(const Versioning mode = Versioning::Unversioned, std::string bucket = "vh-versioned-bucket",
                             const std::shared_ptr<vault::model::APIKey>& key = versionedBucketKey())
        : Controller(key, std::move(bucket)), mode_(mode) {}

    // ---- configuration -------------------------------------------------------------------------------------------

    void setVersioning(const Versioning mode) {
        std::scoped_lock lock(mutex_);
        mode_ = mode;
    }

    [[nodiscard]] Versioning versioning() const {
        std::scoped_lock lock(mutex_);
        return mode_;
    }

    void setNow(const std::time_t now) {
        std::scoped_lock lock(mutex_);
        now_ = now;
    }

    void advance(const std::time_t seconds) {
        std::scoped_lock lock(mutex_);
        now_ += seconds;
        if (!expirePrefix_) return;
        const auto maxAge = static_cast<std::time_t>(expireDays_) * 24 * 60 * 60;
        for (auto& [key, stack] : objects_) {
            if (!key.starts_with(*expirePrefix_)) continue;
            // A version became noncurrent when the next one was written.
            std::vector<std::string> expired;
            for (std::size_t i = 0; i + 1 < stack.size(); ++i)
                if (now_ - stack[i + 1].last_modified > maxAge) expired.push_back(stack[i].version_id);
            std::erase_if(stack, [&](const Version& v) {
                return std::ranges::find(expired, v.version_id) != expired.end();
            });
        }
    }

    [[nodiscard]] std::time_t now() const {
        std::scoped_lock lock(mutex_);
        return now_;
    }

    std::atomic<bool> autoTick{true};

    void failNext(const Op op, const Failure failure, const unsigned times = 1) {
        std::scoped_lock lock(mutex_);
        for (unsigned i = 0; i < times; ++i) failures_.push_back({op, failure, 0});
    }

    // Lets the next `after` requests of `op` through, then fails one (an interruption mid-sequence).
    void failAfter(const Op op, const Failure failure, const unsigned after) {
        std::scoped_lock lock(mutex_);
        failures_.push_back({op, failure, after});
    }

    void failNextVersionListing(const std::string& prefix, const Failure failure, const unsigned times = 1) {
        std::scoped_lock lock(mutex_);
        for (unsigned i = 0; i < times; ++i) versionListingFailures_.emplace_back(prefix, failure);
    }

    std::atomic<bool> versionListingUnsupported{false};

    void clearFailures() {
        std::scoped_lock lock(mutex_);
        failures_.clear();
        versionListingFailures_.clear();
    }

    // sync_conflict_harness FakeBucket compatible knobs.
    std::atomic<bool> failHeads{false};    // getHeadObject answers like an outage (HTTP 503, nullopt)
    std::atomic<bool> blockHeads{false};   // getHeadObject blocks until released or the thread's HTTP cancellation
    mutable std::atomic<bool> headEntered{false};
    std::atomic<bool> blockBodies{false};  // a GET stops after its first 16 KiB until released or cancelled the same way
    std::atomic<bool> failPuts{false};     // uploads throw before metering
    std::function<void(const std::string& key, int part)> beforePart{};   // the same, before a part of a multipart upload
    std::function<void(const std::string& key)> beforePut{};   // on the uploading thread, before a file or buffer is stored; set it first
    std::function<void(const std::string& key)> beforeGet{};   // on the downloading thread; the same
    std::atomic<bool> md5Etags{false};     // S3 MD5 ETags (see the header comment)
    mutable std::atomic<bool> corruptNextPut{false};  // the next buffer or file PUT stores (and answers for) other bytes
    std::atomic<bool> refuseDeletes{false};  // every DELETE answers 403 AccessDenied
    // How a PUT carrying If-Match / If-None-Match is answered (design/encryption/06-publish-without-preconditions.md):
    // Supported evaluates it (412 when it doesn't hold, as S3), Reject501 refuses to evaluate it and writes nothing
    // (Backblaze B2: 501 NotImplemented, storage::s3::PreconditionsUnsupported), Ignore writes as if it weren't there.
    enum class ConditionalPuts { Supported, Reject501, Ignore };
    std::atomic<ConditionalPuts> conditionalPuts{ConditionalPuts::Supported};
    std::atomic<bool> ignoreGetIfMatch{false};  // GET If-Match is not enforced (a provider that drops the header)
    std::atomic<unsigned> versionPageSize{1000};  // ListObjectVersions pages at most this many entries

    // ---- the provider assumptions of design/encryption/06-publish-without-preconditions.md §4, broken on purpose ----
    // listingLag(s): ListObjectVersions omits versions written less than s seconds ago (bucket clock): breaks A3.
    void listingLag(const std::time_t seconds) {
        std::scoped_lock lock(mutex_);
        listingLag_ = seconds;
    }
    // orderBy(Start) + holdPut(key): the next PUT of `key` from this thread is ordered as if it had started now
    // (holdPut) although it commits later: its version is inserted below every version of that key written in
    // between (by other threads: the interleaving suite runs each writer on its own). Breaks A4.
    enum class Order { Commit, Start };
    void orderBy(const Order order) {
        std::scoped_lock lock(mutex_);
        order_ = order;
    }
    void holdPut(const std::string& key) {
        std::scoped_lock lock(mutex_);
        heldAt_[{key, std::this_thread::get_id()}] = ++startSeq_;
    }
    // Backblaze B2 as measured live on 2026-11-16 (misc/s3_version_checks.py): conditional PUTs refused (501, nothing
    // written) and a key's versions ordered by when their upload started (A4 false; A3 held: a version is listed once
    // its upload completed, and keeps its place once listed). What every version_log suite here runs on.
    void backblaze() {
        conditionalPuts = ConditionalPuts::Reject501;
        orderBy(Order::Start);
    }
    // A lost reply: the next PUT of `key` without conditions starts (its place in the order is taken) and fails as a
    // transport error would, without committing; land(key) commits it later (as a provider that received the whole
    // body and stalled does), under Order::Start at its start, below everything written since.
    void loseNextPut(const std::string& key) {
        std::scoped_lock lock(mutex_);
        ++loseNext_[key];
    }
    std::string land(const std::string& key) {
        std::scoped_lock lock(mutex_);
        auto& queue = inFlight_[key];
        if (queue.empty()) throw std::logic_error("no lost PUT of " + key + " to land (test)");
        auto v = std::move(queue.front());
        queue.erase(queue.begin());
        const auto started = v.started;
        return writeLocked(key, std::move(v), started).version_id;
    }
    [[nodiscard]] std::size_t inFlight(const std::string& key) const {
        std::scoped_lock lock(mutex_);
        const auto it = inFlight_.find(key);
        return it == inFlight_.end() ? 0 : it->second.size();
    }
    // The deadline (RequestOptions::timeout) the last buffer PUT of `key` carried.
    [[nodiscard]] std::optional<std::chrono::seconds> lastPutTimeout(const std::string& key) const {
        std::scoped_lock lock(mutex_);
        const auto it = putTimeouts_.find(key);
        return it == putTimeouts_.end() ? std::nullopt : it->second;
    }
    // expireNoncurrent(prefix, days): a lifecycle rule; advance() then purges versions of keys under prefix that have
    // been noncurrent (superseded by a newer version or a marker) for more than `days`. A6 broken when it covers the
    // root.
    void expireNoncurrent(std::string prefix, const unsigned days) {
        std::scoped_lock lock(mutex_);
        expirePrefix_ = std::move(prefix);
        expireDays_ = days;
    }

    // Object Lock retention of one version (mode GOVERNANCE or COMPLIANCE) until `until` (bucket clock).
    void lockVersion(const std::string& key, const std::string& versionId, const std::string& mode,
                     const std::time_t until) {
        std::scoped_lock lock(mutex_);
        auto* v = findMutableLocked(key, versionId);
        if (!v) throw std::invalid_argument("no such version: " + key + "@" + versionId);
        v->lock_mode = mode;
        v->retain_until = until;
    }

    // Flips one byte of a stored version in place (a provider-side corruption; never metered).
    void tamper(const std::string& key, const std::string& versionId, const std::size_t at = 0) {
        std::scoped_lock lock(mutex_);
        auto* v = findMutableLocked(key, versionId);
        if (!v || at >= v->body.size()) throw std::invalid_argument("nothing to tamper with: " + key);
        v->body[at] ^= 0xff;
    }

    void setLegalHold(const std::string& key, const std::string& versionId, const bool on) {
        std::scoped_lock lock(mutex_);
        auto* v = findMutableLocked(key, versionId);
        if (!v) throw std::invalid_argument("no such version: " + key + "@" + versionId);
        v->legal_hold = on;
    }
    // The next n PUTs / multipart completes take effect, then fail as if the response was lost on the way back
    // (the object exists; the caller sees an error).
    mutable std::atomic<unsigned> loseResponses{0};

    // Multipart uploads initiated and neither completed nor aborted.
    [[nodiscard]] std::size_t openUploads() const {
        std::scoped_lock lock(mutex_);
        return uploads_.size();
    }

    // ---- seeding and inspection (never metered) ------------------------------------------------------------------

    // Writes a version as a PUT would (mode semantics apply). Returns its version id.
    std::string seed(const std::string& key, std::vector<uint8_t> body,
                     const std::unordered_map<std::string, std::string>& meta = {},
                     std::optional<std::string> storageClass = std::nullopt,
                     std::optional<uint64_t> reportedSize = std::nullopt) {
        std::scoped_lock lock(mutex_);
        Version v;
        v.body = std::move(body);
        v.etag = etagOf(v.body);
        v.meta = meta;
        v.storage_class = std::move(storageClass);
        v.reported_size = reportedSize;
        return writeLocked(key, std::move(v)).version_id;
    }

    // A request start, for seedStarted: a version seeded with it is ordered (Order::Start) as an upload that started
    // then and completed now.
    uint64_t startNow() {
        std::scoped_lock lock(mutex_);
        return ++startSeq_;
    }
    std::string seedStarted(const std::string& key, std::vector<uint8_t> body, const uint64_t started) {
        std::scoped_lock lock(mutex_);
        Version v;
        v.body = std::move(body);
        v.etag = etagOf(v.body);
        return writeLocked(key, std::move(v), started).version_id;
    }

    std::string seed(const std::string& key, const std::string& body,
                     const std::unordered_map<std::string, std::string>& meta = {}) {
        return seed(key, std::vector<uint8_t>(body.begin(), body.end()), meta);
    }

    // DeleteObject semantics without metering. Returns the delete marker's id (empty when Unversioned).
    std::string seedDeleteMarker(const std::string& key) {
        std::scoped_lock lock(mutex_);
        return deleteLocked(key);
    }

    // Permanently removes one version (DeleteObject ?versionId=; not a Controller operation).
    bool purgeVersion(const std::string& key, const std::string& versionId) {
        std::scoped_lock lock(mutex_);
        auto it = objects_.find(key);
        if (it == objects_.end()) return false;
        auto& stack = it->second;
        const auto removed = std::erase_if(stack, [&](const Version& v) { return v.version_id == versionId; });
        if (stack.empty()) objects_.erase(it);  // `stack` is gone with it: nothing reads it after this
        return removed > 0;
    }

    // Newest first; empty when the key has no versions.
    [[nodiscard]] std::vector<Version> history(const std::string& key) const {
        std::scoped_lock lock(mutex_);
        const auto it = objects_.find(key);
        if (it == objects_.end()) return {};
        return {it->second.rbegin(), it->second.rend()};
    }

    // The latest version unless it is a delete marker.
    [[nodiscard]] std::optional<Version> current(const std::string& key) const {
        std::scoped_lock lock(mutex_);
        const auto* v = latestLocked(key);
        if (!v || v->delete_marker) return std::nullopt;
        return *v;
    }

    [[nodiscard]] std::optional<Version> version(const std::string& key, const std::string& versionId) const {
        std::scoped_lock lock(mutex_);
        const auto* v = findLocked(key, versionId);
        if (!v) return std::nullopt;
        return *v;
    }

    [[nodiscard]] std::vector<std::string> keys() const {
        std::scoped_lock lock(mutex_);
        std::vector<std::string> out;
        for (const auto& [key, stack] : objects_) out.push_back(key);
        return out;
    }

    [[nodiscard]] Counters counters() const {
        std::scoped_lock lock(mutex_);
        return counters_;
    }

    void resetCounters() {
        std::scoped_lock lock(mutex_);
        counters_ = {};
    }

    // The restore requested of a key's current version is done: it can be read.
    void finishRestore(const std::string& key) {
        std::scoped_lock lock(mutex_);
        const auto* v = latestLocked(key);
        auto* mine = v ? findMutableLocked(key, v->version_id) : nullptr;
        if (!mine || mine->restore != Version::Restore::Ongoing) throw std::logic_error("no restore of " + key);
        mine->restore = Version::Restore::Done;
    }

    struct Restore {
        std::string key;
        RestoreOptions options;
    };
    // Every restoreObject call that reached the bucket.
    [[nodiscard]] std::vector<Restore> restores() const {
        std::scoped_lock lock(mutex_);
        return restores_;
    }

    storage::s3::RestoreAnswer restoreObject(const std::string& key, const RestoreOptions& options) const override {
        audit(Op::Put, storage::s3::RequestOp::Restore, key);
        recordRequest(RequestKind::Put);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Put);
        restores_.push_back({key, options});
        const auto* latest = latestLocked(key);
        if (!latest || latest->delete_marker) throw storage::s3::ObjectNotFound("no such key: " + key);
        auto* v = findMutableLocked(key, latest->version_id);
        if (!storage::s3::archive::isArchiveClass(v->storage_class)) return storage::s3::RestoreAnswer::NotArchived;
        switch (v->restore) {
        case Version::Restore::Done: return storage::s3::RestoreAnswer::Extended;
        case Version::Restore::Ongoing: return storage::s3::RestoreAnswer::InProgress;
        case Version::Restore::None: break;
        }
        v->restore = Version::Restore::Ongoing;
        return storage::s3::RestoreAnswer::Requested;
    }

    [[nodiscard]] unsigned puts() const { return static_cast<unsigned>(counters().put); }

    // ---- request audit (spec 01 §8, OpaqueRequestAudit) -------------------------------------------------------------
    // Every request that reached the bucket, as sent: the key (or listing prefix), the copy destination or version id,
    // and the options (x-amz-meta-* and system headers). Every override also runs Controller::enforceRequestPolicy
    // first, exactly like the network paths, so an opaque_v1 controller refuses a non-conforming request here too.
    struct Request {
        Op op{Op::Any};
        std::string key;
        std::string second;
        std::unordered_map<std::string, std::string> metadata;
        std::map<std::string, std::string> headers;
    };

    [[nodiscard]] std::vector<Request> requests() const {
        std::scoped_lock lock(mutex_);
        return requests_;
    }

    void clearRequests() {
        std::scoped_lock lock(mutex_);
        requests_.clear();
    }
    [[nodiscard]] unsigned heads() const { return static_cast<unsigned>(counters().head); }

    // ---- uploads ---------------------------------------------------------------------------------------------------

    void uploadObjectWithMetadata(const std::filesystem::path& key, const std::filesystem::path& file,
                                  const RequestOptions& options) const override {
        audit(Op::Put, storage::s3::RequestOp::Put, key.string(), &options);
        resetLastPutOutcome();
        if (failPuts.load()) throw std::runtime_error("upload refused (test)");
        std::ifstream in(file, std::ios::binary);
        if (!in) throw std::runtime_error("Failed to open file for upload: " + file.string());
        std::vector<uint8_t> body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (beforePut) beforePut(key.string());
        recordRequest(RequestKind::Put);
        recordUploadBytes(body.size());
        putVersion(key.string(), std::move(body), options, std::nullopt, std::nullopt);
    }

    void uploadBufferWithMetadataConditional(const std::filesystem::path& key, const std::vector<uint8_t>& buffer,
                                             const RequestOptions& options, const std::optional<std::string>& ifMatch,
                                             const std::optional<std::string>& ifNoneMatch) const override {
        audit(Op::Put, storage::s3::RequestOp::Put, key.string(), &options);
        resetLastPutOutcome();
        if (failPuts.load()) throw std::runtime_error("upload refused (test)");
        if (beforePut) beforePut(key.string());
        recordRequest(RequestKind::Put);
        recordUploadBytes(buffer.size());
        putVersion(key.string(), buffer, options, ifMatch, ifNoneMatch);
    }

    std::string initiateMultipartUpload(const std::filesystem::path& key, const RequestOptions& options) const override {
        audit(Op::Put, storage::s3::RequestOp::Put, key.string(), &options, "initiate");
        if (failPuts.load()) throw std::runtime_error("upload refused (test)");
        recordRequest(RequestKind::MultipartPut);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Put);
        ++counters_.put;
        const auto id = fmt::format("upload-{}", ++uploadSeq_);
        uploads_[id] = Upload{key.string(), options, {}};
        return id;
    }

    void uploadPart(const std::filesystem::path& key, const std::string& uploadId, const int partNumber,
                    const std::string& partData, std::string& etagOut) const override {
        audit(Op::Put, storage::s3::RequestOp::Put, key.string(), nullptr, "part " + std::to_string(partNumber));
        if (beforePart) beforePart(key.string(), partNumber);
        storage::s3::curl::http::throwIfCancelled();   // as the real one is broken off
        recordRequest(RequestKind::MultipartPut);
        recordUploadBytes(partData.size());
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Put);
        ++counters_.put;
        const auto it = uploads_.find(uploadId);
        if (it == uploads_.end() || it->second.key != key.string())
            throw std::runtime_error("NoSuchUpload " + uploadId);
        it->second.parts[partNumber] = std::vector<uint8_t>(partData.begin(), partData.end());
        etagOut = etagOf(it->second.parts[partNumber]);
    }

    void completeMultipartUpload(const std::filesystem::path& key, const std::string& uploadId,
                                 const std::vector<std::string>& etags) const override {
        audit(Op::Put, storage::s3::RequestOp::Put, key.string(), nullptr, "complete");
        resetLastPutOutcome();
        if (etags.empty()) throw std::runtime_error("No ETags provided to completeMultipartUpload");
        recordRequest(RequestKind::MultipartPut);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Put, true);
        ++counters_.put;
        const auto it = uploads_.find(uploadId);
        if (it == uploads_.end() || it->second.key != key.string())
            throw std::runtime_error("NoSuchUpload " + uploadId);
        Version v;
        for (const auto& [n, part] : it->second.parts) v.body.insert(v.body.end(), part.begin(), part.end());
        v.etag = multipartEtagOf(it->second.parts);
        v.meta = it->second.options.metadata;
        v.storage_class = storageClassOf(it->second.options);
        uploads_.erase(it);
        const auto& written = writeLocked(key.string(), std::move(v));
        recordPutOutcomeForTesting({.etag = written.etag, .version_id = outcomeIdLocked(written),
                                     .checksum = md5Etags.load()});
        loseResponseIfAsked();
    }

    void abortMultipartUpload(const std::filesystem::path& key, const std::string& uploadId) const override {
        audit(Op::Delete, storage::s3::RequestOp::Delete, key.string(), nullptr, "abort");
        recordRequest(RequestKind::Delete, 1, false);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Delete);
        ++counters_.del;
        uploads_.erase(uploadId);
    }

    // ---- reads -----------------------------------------------------------------------------------------------------

    void downloadToBuffer(const std::filesystem::path& key, std::vector<uint8_t>& out) const override {
        audit(Op::Get, storage::s3::RequestOp::Get, key.string());
        recordRequest(RequestKind::Get);
        if (beforeGet) beforeGet(key.string());
        std::vector<uint8_t> body;
        {
            std::scoped_lock lock(mutex_);
            failIfInjectedLocked(Op::Get);
            ++counters_.get;
            const auto* v = latestLocked(key.string());
            if (!v || v->delete_marker) throw storage::s3::ObjectNotFound("no such key: " + key.string());
            if (v->archived()) throw storage::s3::archive::refused(*v->storage_class, key.string());
            body = v->body;
        }
        recordRequest(RequestKind::DownloadBytes, body.size());
        {
            std::scoped_lock lock(mutex_);
            ++counters_.body_gets;
            counters_.bytes_served += body.size();
        }
        out = std::move(body);
    }

    void downloadObject(const std::filesystem::path& key, const std::filesystem::path& outputPath) const override {
        std::vector<uint8_t> body;
        downloadToBuffer(key, body);
        std::ofstream out(outputPath, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(body.data()), static_cast<std::streamsize>(body.size()));
    }

    std::optional<std::unordered_map<std::string, std::string>> getHeadObject(const std::filesystem::path& key) const override {
        audit(Op::Head, storage::s3::RequestOp::Head, key.string());
        if (blockHeads.load()) {
            headEntered = true;
            while (blockHeads.load() && !storage::s3::curl::http::cancellationRequested())
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            recordHeadOutcomeForTesting({.performed = true, .transport_ok = false, .http_status = 0});
            return std::nullopt;
        }
        if (failHeads.load()) {
            recordHeadOutcomeForTesting({.performed = true, .transport_ok = true, .http_status = 503});
            return std::nullopt;
        }
        recordRequest(RequestKind::Head);
        std::scoped_lock lock(mutex_);
        ++counters_.head;
        if (const auto failure = takeFailureLocked(Op::Head)) {
            recordHeadOutcomeForTesting({.performed = true, .transport_ok = *failure != Failure::Transport,
                                         .http_status = *failure == Failure::Transport ? 0L : 503L});
            return std::nullopt;
        }
        const auto* v = latestLocked(key.string());
        if (!v || v->delete_marker) {
            recordHeadOutcomeForTesting({.performed = true, .transport_ok = true, .http_status = 404});
            return std::nullopt;
        }
        recordHeadOutcomeForTesting({.performed = true, .transport_ok = true, .http_status = 200});
        std::unordered_map<std::string, std::string> headers{
            {"ETag", v->etag},
            {"Content-Length", std::to_string(v->size())},
            {"Last-Modified", httpDate(v->last_modified)},
        };
        if (mode_ != Versioning::Unversioned) headers["x-amz-version-id"] = v->version_id;
        if (v->storage_class) headers["x-amz-storage-class"] = *v->storage_class;
        if (v->restore == Version::Restore::Ongoing) headers["x-amz-restore"] = "ongoing-request=\"true\"";
        if (v->restore == Version::Restore::Done)
            headers["x-amz-restore"] = "ongoing-request=\"false\", expiry-date=\"Fri, 02 Jan 2027 00:00:00 GMT\"";
        for (const auto& [name, value] : v->meta) headers["x-amz-meta-" + name] = value;
        return headers;
    }

    std::optional<storage::s3::ObjectVersionHead> headObjectVersion(const std::string& key,
                                                                    const std::string& versionId) const override {
        audit(Op::Head, storage::s3::RequestOp::HeadVersion, key, nullptr, versionId);
        if (versionId.empty()) throw std::invalid_argument("S3 version id is empty for " + key);
        recordRequest(RequestKind::Head);
        std::scoped_lock lock(mutex_);
        ++counters_.head;
        if (const auto failure = takeFailureLocked(Op::Head)) {
            const bool transport = *failure == Failure::Transport;
            recordHeadOutcomeForTesting({.performed = true, .transport_ok = !transport, .http_status = transport ? 0L : 503L});
            throw std::runtime_error(transport ? "S3 HEAD failed: transport (test)" : "S3 HEAD failed (HTTP 503 SlowDown)");
        }
        const auto* v = findLocked(key, versionId);
        if (!v) {
            recordHeadOutcomeForTesting({.performed = true, .transport_ok = true, .http_status = 404});
            return std::nullopt;
        }
        recordHeadOutcomeForTesting({.performed = true, .transport_ok = true, .http_status = v->delete_marker ? 405L : 200L});
        storage::s3::ObjectVersionHead head;
        head.version_id = v->version_id;
        head.last_modified = v->last_modified;
        head.delete_marker = v->delete_marker;
        if (v->delete_marker) return head;
        head.etag = v->etag;
        head.content_length = v->size();
        head.storage_class = v->storage_class;
        head.metadata = v->meta;
        head.object_lock_mode = v->lock_mode;
        head.retain_until = v->retain_until;
        head.legal_hold = v->legal_hold;
        return head;
    }

    void deleteObjectVersion(const std::string& key, const std::string& versionId) const override {
        audit(Op::Delete, storage::s3::RequestOp::DeleteVersion, key, nullptr, versionId);
        if (versionId.empty()) throw std::invalid_argument("S3 version id is empty for " + key);
        recordRequest(RequestKind::Delete);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Delete);
        ++counters_.del;
        const auto it = objects_.find(key);
        if (it == objects_.end()) return;   // 204 for a version that is gone
        auto& stack = it->second;
        const auto v = std::ranges::find_if(stack, [&](const Version& x) { return x.version_id == versionId; });
        if (v == stack.end()) return;
        refuseIfLockedLocked(*v, key);
        stack.erase(v);
        if (stack.empty()) objects_.erase(it);
    }

    // ---- listings --------------------------------------------------------------------------------------------------

    std::u8string listObjects(const std::filesystem::path& prefix) const override {
        audit(Op::List, storage::s3::RequestOp::List, prefix.string());
        const auto p = prefix.string();
        std::vector<std::pair<std::string, Version>> live;
        {
            std::scoped_lock lock(mutex_);
            for (const auto& [key, stack] : objects_)
                if (key.starts_with(p) && !stack.back().delete_marker) live.emplace_back(key, stack.back());
        }
        // ListObjectsV2 pages of 1000: one metered LIST per page, like the real loop.
        const auto pages = std::max<std::size_t>(1, (live.size() + 999) / 1000);
        for (std::size_t i = 0; i < pages; ++i) {
            recordRequest(RequestKind::List);
            std::scoped_lock lock(mutex_);
            failIfInjectedLocked(Op::List);
            ++counters_.list;
        }
        std::string xml = "<ListBucketResult>";
        for (const auto& [key, v] : live) {
            xml += "<Contents><Key>" + xmlEscape(key) + "</Key><LastModified>" + isoTime(v.last_modified) +
                   "</LastModified><ETag>" + xmlEscape(v.etag) + "</ETag><Size>" + std::to_string(v.size()) +
                   "</Size><StorageClass>" + v.storage_class.value_or("STANDARD") + "</StorageClass></Contents>";
        }
        xml += "</ListBucketResult>";
        return {reinterpret_cast<const char8_t*>(xml.data()), xml.size()};
    }

    storage::s3::ObjectKeyPage listObjectKeysPage(const std::string& continuationToken,
                                                  const unsigned int maxKeys) const override {
        audit(Op::List, storage::s3::RequestOp::List, {}, nullptr, continuationToken);
        recordRequest(RequestKind::List);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::List);
        ++counters_.list;
        storage::s3::ObjectKeyPage page;
        const auto limit = std::clamp(maxKeys, 1u, 1000u);
        auto it = continuationToken.empty() ? objects_.begin() : objects_.upper_bound(continuationToken);
        for (; it != objects_.end(); ++it) {
            if (it->second.back().delete_marker) continue;
            if (page.keys.size() == limit) {
                page.next_continuation_token = page.keys.back();
                break;
            }
            page.keys.push_back(it->first);
            const auto& v = it->second.back();
            page.objects.push_back({.key = it->first, .version_id = {}, .etag = v.etag, .size = v.size(),
                                    .last_modified = v.last_modified, .storage_class = v.storage_class,
                                    .is_latest = true, .delete_marker = false});
        }
        return page;
    }

    // Default arguments repeat the base's (they are not inherited by overrides).
    storage::s3::ObjectVersionPage listObjectVersionsPage(const std::string& prefix, const std::string& keyMarker = {},
                                                          const std::string& versionIdMarker = {},
                                                          const unsigned int maxKeys = 1000) const override {
        audit(Op::List, storage::s3::RequestOp::ListVersions, prefix, nullptr, "versions");
        if (!versionIdMarker.empty() && keyMarker.empty())
            throw std::invalid_argument("ListObjectVersions: a version-id-marker needs a key-marker");
        recordRequest(RequestKind::List);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::List);
        ++counters_.list;
        if (versionListingUnsupported.load())
            throw storage::s3::VersionListingUnsupported(
                "ListObjectVersions is not implemented (HTTP 501 NotImplemented, test)");
        if (const auto it = std::ranges::find(versionListingFailures_, prefix,
                                              &std::pair<std::string, Failure>::first);
            it != versionListingFailures_.end()) {
            const auto failure = it->second;
            versionListingFailures_.erase(it);
            throw std::runtime_error(failure == Failure::Transport ? "S3 request failed: transport (test)"
                                                                   : "S3 request failed (HTTP 503 SlowDown)");
        }

        storage::s3::ObjectVersionPage page;
        const auto limit = std::clamp(std::min(maxKeys, versionPageSize.load()), 1u, 1000u);
        // Without a version-id-marker the listing starts after every version of keyMarker; with one, after that
        // version of keyMarker (S3 semantics).
        auto it = keyMarker.empty() ? objects_.begin()
                                    : (versionIdMarker.empty() ? objects_.upper_bound(keyMarker)
                                                               : objects_.lower_bound(keyMarker));
        bool skipping = !versionIdMarker.empty();
        for (; it != objects_.end(); ++it) {
            if (!it->first.starts_with(prefix)) continue;
            const auto& stack = it->second;
            for (auto v = stack.rbegin(); v != stack.rend(); ++v) {
                if (listingLag_ && now_ - v->last_modified < listingLag_) continue;   // A3 broken on purpose
                if (skipping) {
                    if (it->first != keyMarker) skipping = false;
                    else {
                        if (v->version_id == versionIdMarker) skipping = false;
                        continue;
                    }
                }
                if (page.versions.size() == limit) {
                    const auto& last = page.versions.back();
                    page.truncated = true;
                    page.next_key_marker = last.key;
                    page.next_version_id_marker = last.version_id;
                    return page;
                }
                storage::s3::ObjectVersionInfo info;
                info.key = it->first;
                info.version_id = v->version_id;
                info.is_latest = v == stack.rbegin();
                info.last_modified = v->last_modified;
                info.delete_marker = v->delete_marker;
                if (!v->delete_marker) {
                    info.etag = v->etag;
                    info.size = v->size();
                    info.storage_class = v->storage_class.value_or("STANDARD");
                }
                page.versions.push_back(std::move(info));
            }
        }
        return page;
    }

    bool isBucketEmpty() const override {
        recordRequest(RequestKind::List);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::List);
        ++counters_.list;
        return std::ranges::none_of(objects_, [](const auto& kv) { return !kv.second.back().delete_marker; });
    }

    storage::s3::ValidateResult validateAPICredentials() const override { return {true, "fake"}; }

    // ---- copy and delete -------------------------------------------------------------------------------------------

    storage::s3::CopyResult copyObjectVersion(const std::string& sourceKey, const std::string& sourceVersionId,
                                              const std::string& destKey, const uint64_t sourceSize,
                                              const RequestOptions& options,
                                              const std::optional<std::string>& ifSourceMatchEtag = std::nullopt) const override {
        audit(Op::Copy, storage::s3::RequestOp::Copy, sourceKey, &options, destKey);
        resetLastPutOutcome();
        if (sourceVersionId.empty()) throw std::invalid_argument("S3 version id is empty for " + sourceKey);
        if (sourceSize > MAX_SINGLE_COPY_BYTES)
            throw storage::s3::ObjectTooLargeForCopy(fmt::format("{}@{} is {} bytes", sourceKey, sourceVersionId, sourceSize));
        recordRequest(RequestKind::Copy);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Copy, true);
        ++counters_.copy;
        const auto* src = findLocked(sourceKey, sourceVersionId);
        if (!src) throw storage::s3::ObjectNotFound(fmt::format("NoSuchVersion {}@{}", sourceKey, sourceVersionId));
        if (src->delete_marker)
            throw std::runtime_error("S3 copy failed (HTTP 400 InvalidRequest): the source is a delete marker");
        if (ifSourceMatchEtag && *ifSourceMatchEtag != src->etag)
            throw storage::s3::ConditionalRequestFailed("S3 copy source no longer matches " + *ifSourceMatchEtag);
        if (src->archived()) throw storage::s3::archive::refused(*src->storage_class, sourceKey);
        const auto storageClass = storageClassOf(options);
        const bool named = std::ranges::any_of(options.system_headers, [](const auto& h) {
            return h.first == "x-amz-storage-class";   // STANDARD too, which storageClassOf gives as none
        });
        const auto* latest = latestLocked(destKey);
        if (sourceKey == destKey && latest == src && (!named || storageClass == src->storage_class))
            throw std::runtime_error("S3 copy failed (HTTP 400 InvalidRequest): copying an object to itself without "
                                     "changing its metadata, storage class or encryption");
        Version v;
        v.body = src->body;
        v.etag = src->etag;
        v.meta = src->meta;
        v.storage_class = named ? storageClass : src->storage_class;
        v.reported_size = src->reported_size;
        const auto& written = writeLocked(destKey, std::move(v));
        storage::s3::CopyResult result{.etag = written.etag, .version_id = outcomeIdLocked(written)};
        recordPutOutcomeForTesting({.etag = result.etag, .version_id = result.version_id});
        return result;
    }

    storage::s3::CopyResult rewriteObject(const std::string& key, const uint64_t size, const RequestOptions& options,
                                          const std::string& ifMatchEtag) const override {
        std::string current;
        {
            std::scoped_lock lock(mutex_);
            const auto* latest = latestLocked(key);
            if (!latest || latest->delete_marker) throw storage::s3::ObjectNotFound("NoSuchKey " + key);
            current = latest->version_id;
        }
        return copyObjectVersion(key, current, key, size, options, ifMatchEtag);
    }

    void setObjectContentHash(const std::filesystem::path& key, const std::string& hash,
                              const RequestOptions& options) const override {
        audit(Op::Copy, storage::s3::RequestOp::MetadataRewrite, key.string(), &options);
        replaceMetadata(key.string(), {{"content-hash", hash}}, options);
    }

    void setObjectEncryptionMetadata(const std::string& key, const std::string& iv_b64, const unsigned int keyVersion,
                                     const RequestOptions& options) const override {
        audit(Op::Copy, storage::s3::RequestOp::MetadataRewrite, key, &options);
        replaceMetadata(key, {{"vh-encrypted", "true"}, {"vh-iv", iv_b64}, {"vh-algo", "aes256gcm"},
                              {"vh-key-version", std::to_string(keyVersion)}}, options);
    }

    void deleteObject(const std::filesystem::path& key) const override {
        audit(Op::Delete, storage::s3::RequestOp::Delete, key.string());
        recordRequest(RequestKind::Delete);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Delete);
        ++counters_.del;
        if (mode_ == Versioning::Unversioned)
            if (const auto* latest = latestLocked(key.string())) refuseIfLockedLocked(*latest, key.string());
        if (refuseDeletes.load()) throw std::runtime_error("S3 deleteObject failed (HTTP 403 AccessDenied)");
        deleteLocked(key.string());
    }

protected:
    TransportResponse transportGet(const std::filesystem::path& key, const std::optional<std::string>& versionId,
                                   const std::map<std::string, std::string>& extraHeaders,
                                   const TransportBodyFn& onBody) const override {
        TransportResponse response;
        std::vector<uint8_t> bytes;
        std::string etag;
        long status = 200;
        {
            std::scoped_lock lock(mutex_);
            Request audited{.op = Op::Get, .key = key.string(), .second = versionId.value_or(""), .metadata = {}, .headers = {}};
            for (const auto& [name, value] : extraHeaders) audited.headers[name] = value;
            requests_.push_back(std::move(audited));
            ++counters_.get;
            if (const auto failure = takeFailureLocked(Op::Get)) {
                if (*failure == Failure::Transport) {
                    response.transport_ok = false;
                    response.transport_error = "connection reset (test)";
                    return response;
                }
                return deliver(503, "<Error><Code>SlowDown</Code></Error>", onBody);
            }
            const auto* v = versionId ? findLocked(key.string(), *versionId) : latestLocked(key.string());
            if (!v) return deliver(404, versionId ? "<Error><Code>NoSuchVersion</Code></Error>"
                                                  : "<Error><Code>NoSuchKey</Code></Error>", onBody);
            if (v->delete_marker) {
                response = versionId ? deliver(405, "<Error><Code>MethodNotAllowed</Code></Error>", onBody)
                                     : deliver(404, "<Error><Code>NoSuchKey</Code></Error>", onBody);
                response.headers += "x-amz-delete-marker: true\r\n";
                return response;
            }
            if (const auto it = extraHeaders.find("if-match");
                it != extraHeaders.end() && it->second != v->etag && !ignoreGetIfMatch.load())
                return deliver(412, "<Error><Code>PreconditionFailed</Code></Error>", onBody);
            if (v->archived())
                return deliver(403, "<Error><Code>InvalidObjectState</Code><StorageClass>" + *v->storage_class +
                                    "</StorageClass></Error>", onBody);
            etag = v->etag;
            bytes = v->body;
            if (const auto it = extraHeaders.find("range"); it != extraHeaders.end()) {
                const auto spec = it->second.substr(std::string("bytes=").size());
                const auto dash = spec.find('-');
                const auto first = std::stoull(spec.substr(0, dash));
                auto last = std::stoull(spec.substr(dash + 1));
                if (first >= bytes.size()) return deliver(416, "", onBody);
                last = std::min<uint64_t>(last, bytes.size() - 1);
                bytes = {bytes.begin() + static_cast<std::ptrdiff_t>(first),
                         bytes.begin() + static_cast<std::ptrdiff_t>(last + 1)};
                status = 206;
            }
            if (mode_ != Versioning::Unversioned) response.headers += "x-amz-version-id: " + v->version_id + "\r\n";
            ++counters_.body_gets;
            counters_.bytes_served += bytes.size();
        }
        response.http_status = status;
        response.headers += "ETag: " + etag + "\r\n";
        constexpr std::size_t chunk = 16 * 1024;
        for (std::size_t off = 0; off < bytes.size(); off += chunk) {
            const auto n = std::min(chunk, bytes.size() - off);
            if (!onBody(status, {bytes.data() + off, n})) {
                response.transport_ok = false;
                response.transport_error = "aborted";
                break;
            }
            while (blockBodies.load() && !storage::s3::curl::http::cancellationRequested())
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            if (storage::s3::curl::http::cancellationRequested()) {
                response.transport_ok = false;
                response.transport_error = "aborted by a callback";
                break;
            }
        }
        return response;
    }

private:
    void audit(const Op op, const storage::s3::RequestOp policyOp, const std::string& key,
               const RequestOptions* options = nullptr, const std::string& second = {}) const {
        enforceRequestPolicy(policyOp, key, options,
                             policyOp == storage::s3::RequestOp::Copy ? std::string_view(second) : std::string_view{});
        std::scoped_lock lock(mutex_);
        Request r{.op = op, .key = key, .second = second, .metadata = {}, .headers = {}};
        if (options) {
            r.metadata = options->metadata;
            r.headers = options->system_headers;
        }
        requests_.push_back(std::move(r));
    }

    struct Upload {
        std::string key;
        RequestOptions options;
        std::map<int, std::vector<uint8_t>> parts;
    };

    struct InjectedFailure {
        Op op;
        Failure failure;
        unsigned after{0};      // matching requests to let through first
    };

    static TransportResponse deliver(const long status, const std::string& body, const TransportBodyFn& onBody) {
        TransportResponse response;
        response.http_status = status;
        if (!body.empty() && !onBody(status, {reinterpret_cast<const uint8_t*>(body.data()), body.size()})) {
            response.transport_ok = false;
            response.transport_error = "aborted";
        }
        return response;
    }

    static std::array<uint8_t, 16> md5Of(const std::vector<uint8_t>& bytes) {
        std::array<uint8_t, 16> out{};
        unsigned int n = 0;
        if (EVP_Digest(bytes.data(), bytes.size(), out.data(), &n, EVP_md5(), nullptr) != 1 || n != out.size())
            throw std::runtime_error("MD5 failed (test)");
        return out;
    }

    static std::string hexOf(const std::array<uint8_t, 16>& digest) {
        std::string out;
        for (const auto b : digest) out += fmt::format("{:02x}", b);
        return out;
    }

    std::string etagOf(const std::vector<uint8_t>& body) const {
        return md5Etags.load() ? "\"" + hexOf(md5Of(body)) + "\"" : etagFor(body);
    }

    std::string multipartEtagOf(const std::map<int, std::vector<uint8_t>>& parts) const {
        if (!md5Etags.load()) {
            std::vector<uint8_t> all;
            for (const auto& [n, part] : parts) all.insert(all.end(), part.begin(), part.end());
            return etagFor(all, parts.size());
        }
        std::vector<uint8_t> digests;
        for (const auto& [n, part] : parts) {
            const auto d = md5Of(part);
            digests.insert(digests.end(), d.begin(), d.end());
        }
        return "\"" + hexOf(md5Of(digests)) + "-" + std::to_string(parts.size()) + "\"";
    }

    void refuseIfLockedLocked(const Version& v, const std::string& key) const {
        const bool retained = v.retain_until && *v.retain_until > now_;
        if (retained || v.legal_hold || refuseDeletes.load())
            throw storage::s3::DeleteRefused(
                fmt::format("S3 refused DELETE {}@{} (HTTP 403 AccessDenied)", key, v.version_id), "AccessDenied", 403);
    }

    Version* findMutableLocked(const std::string& key, const std::string& versionId) const {
        const auto it = objects_.find(key);
        if (it == objects_.end()) return nullptr;
        for (auto& v : it->second)
            if (v.version_id == versionId) return &v;
        return nullptr;
    }

    static std::string etagFor(const std::vector<uint8_t>& body, const std::size_t parts = 0) {
        // Two FNV-1a passes: a 32-hex-digit content ETag shaped like S3's MD5.
        uint64_t a = 0xcbf29ce484222325ULL, b = 0x84222325cbf29ce4ULL;
        for (const auto byte : body) {
            a = (a ^ byte) * 0x100000001b3ULL;
            b = (b ^ static_cast<uint8_t>(byte + 0x5a)) * 0x100000001b3ULL;
        }
        auto tag = fmt::format("{:016x}{:016x}", a, b);
        if (parts) tag += "-" + std::to_string(parts);
        return "\"" + tag + "\"";
    }

    static std::optional<std::string> storageClassOf(const RequestOptions& options) {
        for (const auto& [name, value] : options.system_headers) {
            std::string lower = name;
            std::ranges::transform(lower, lower.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (lower == "x-amz-storage-class" && value != "STANDARD") return value;
        }
        return std::nullopt;
    }

    static std::string isoTime(const std::time_t t) {
        std::tm tm{};
        gmtime_r(&t, &tm);
        char buf[32];
        std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S.000Z", &tm);
        return buf;
    }

    static std::string httpDate(const std::time_t t) {
        static constexpr const char* kDays[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
        static constexpr const char* kMonths[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
        std::tm tm{};
        gmtime_r(&t, &tm);
        return fmt::format("{}, {:02d} {} {} {:02d}:{:02d}:{:02d} GMT", kDays[tm.tm_wday], tm.tm_mday, kMonths[tm.tm_mon],
                           tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
    }

    static std::string xmlEscape(const std::string& s) {
        std::string out;
        for (const char c : s) {
            switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default: out.push_back(c);
            }
        }
        return out;
    }

    std::string newVersionIdLocked() const {
        // Shaped like AWS ids, including the characters that need percent-encoding.
        const auto n = ++versionSeq_;
        return fmt::format("Vh{:06d}+fake/ver={:x}", n, static_cast<uint32_t>(n * 2654435761u));
    }

    std::time_t stampLocked() const {
        const auto t = now_;
        if (autoTick.load()) ++now_;
        return t;
    }

    const Version* latestLocked(const std::string& key) const {
        const auto it = objects_.find(key);
        if (it == objects_.end() || it->second.empty()) return nullptr;
        return &it->second.back();
    }

    const Version* findLocked(const std::string& key, const std::string& versionId) const {
        const auto it = objects_.find(key);
        if (it == objects_.end()) return nullptr;
        for (const auto& v : it->second)
            if (v.version_id == versionId) return &v;
        return nullptr;
    }

    std::optional<std::string> outcomeIdLocked(const Version& v) const {
        if (mode_ == Versioning::Unversioned) return std::nullopt;
        return v.version_id;
    }

    // Applies a write with the current mode's semantics; returns the stored version. `started`: when its upload started
    // (0: now, or where this thread's holdPut said).
    const Version& writeLocked(const std::string& key, Version v, const uint64_t started = 0) const {
        auto& stack = objects_[key];
        v.last_modified = stampLocked();
        v.started = started ? started : ++startSeq_;
        if (!started)
            if (const auto held = heldAt_.find({key, std::this_thread::get_id()}); held != heldAt_.end()) {
                v.started = held->second;
                heldAt_.erase(held);
            }
        v.delete_marker = false;
        switch (mode_) {
        case Versioning::Unversioned:
            stack.clear();
            v.version_id = "null";
            break;
        case Versioning::Suspended:
            std::erase_if(stack, [](const Version& old) { return old.version_id == "null"; });
            v.version_id = "null";
            break;
        case Versioning::Enabled:
            v.version_id = newVersionIdLocked();
            break;
        }
        if (order_ == Order::Start && mode_ == Versioning::Enabled) {
            const auto at = std::ranges::upper_bound(stack, v.started, {}, &Version::started);
            return *stack.insert(at, std::move(v));
        }
        stack.push_back(std::move(v));
        return stack.back();
    }

    std::string deleteLocked(const std::string& key) const {
        switch (mode_) {
        case Versioning::Unversioned:
            objects_.erase(key);
            return {};
        case Versioning::Suspended: {
            auto& stack = objects_[key];
            std::erase_if(stack, [](const Version& old) { return old.version_id == "null"; });
            Version marker;
            marker.version_id = "null";
            marker.delete_marker = true;
            marker.last_modified = stampLocked();
            marker.started = ++startSeq_;
            stack.push_back(std::move(marker));
            return "null";
        }
        case Versioning::Enabled: {
            Version marker;
            marker.version_id = newVersionIdLocked();
            marker.delete_marker = true;
            marker.last_modified = stampLocked();
            marker.started = ++startSeq_;
            objects_[key].push_back(marker);
            return marker.version_id;
        }
        }
        return {};
    }

    void putVersion(const std::string& key, std::vector<uint8_t> body, const RequestOptions& options,
                    const std::optional<std::string>& ifMatch, const std::optional<std::string>& ifNoneMatch) const {
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Put);
        ++counters_.put;
        const auto* latest = latestLocked(key);
        const bool exists = latest && !latest->delete_marker;
        const auto conditional = conditionalPuts.load();
        if ((ifMatch || ifNoneMatch) && conditional == ConditionalPuts::Reject501)
            throw storage::s3::PreconditionsUnsupported("the bucket does not support conditional writes (HTTP 501 "
                                                        "NotImplemented, test)");
        if (conditional == ConditionalPuts::Supported) {
            if (ifMatch && (!exists || latest->etag != *ifMatch))
                throw storage::s3::ConditionalRequestFailed("Conditional S3 PUT failed (HTTP 412)");
            if (ifNoneMatch && *ifNoneMatch == "*" && exists)
                throw storage::s3::ConditionalRequestFailed("Conditional S3 PUT failed (HTTP 412)");
        }
        Version v;
        v.body = std::move(body);
        if (corruptNextPut.exchange(false) && !v.body.empty()) v.body.back() ^= 1;
        v.etag = etagOf(v.body);
        v.meta = options.metadata;
        v.storage_class = storageClassOf(options);
        putTimeouts_[key] = options.timeout;
        if (!ifMatch && !ifNoneMatch && mode_ == Versioning::Enabled)
            if (const auto lose = loseNext_.find(key); lose != loseNext_.end() && lose->second > 0) {
                --lose->second;
                v.started = ++startSeq_;
                inFlight_[key].push_back(std::move(v));
                throw std::runtime_error("S3 request failed: the reply was lost; the upload is still in flight (test)");
            }
        const auto& written = writeLocked(key, std::move(v));
        recordPutOutcomeForTesting({.etag = written.etag, .version_id = outcomeIdLocked(written),
                                     .checksum = md5Etags.load()});
        loseResponseIfAsked();
    }

    void loseResponseIfAsked() const {
        auto n = loseResponses.load();
        while (n > 0 && !loseResponses.compare_exchange_weak(n, n - 1)) {}
        if (n > 0) throw std::runtime_error("S3 request failed: connection reset after the request was applied (test)");
    }

    void replaceMetadata(const std::string& key, const std::unordered_map<std::string, std::string>& meta,
                         const RequestOptions& options) const {
        recordRequest(RequestKind::Copy);
        std::scoped_lock lock(mutex_);
        failIfInjectedLocked(Op::Copy);
        ++counters_.copy;
        const auto* latest = latestLocked(key);
        if (!latest || latest->delete_marker) throw storage::s3::ObjectNotFound("no such key: " + key);
        if (latest->archived()) throw storage::s3::archive::refused(*latest->storage_class, key);
        Version v = *latest;
        v.restore = Version::Restore::None;
        for (const auto& [name, value] : meta) v.meta[name] = value;
        if (const auto storageClass = storageClassOf(options)) v.storage_class = storageClass;
        writeLocked(key, std::move(v));
    }

    std::optional<Failure> takeFailureLocked(const Op op) const {
        for (auto it = failures_.begin(); it != failures_.end(); ++it) {
            if (it->op == Op::Any || it->op == op) {
                if (it->after > 0) {
                    --it->after;
                    return std::nullopt;
                }
                const auto failure = it->failure;
                failures_.erase(it);
                return failure;
            }
        }
        return std::nullopt;
    }

    // Throws the injected failure the way the network paths surface it.
    void failIfInjectedLocked(const Op op, const bool errorBodyAfter200 = false) const {
        const auto failure = takeFailureLocked(op);
        if (!failure) return;
        switch (*failure) {
        case Failure::Transport:
            throw std::runtime_error("S3 request failed: transport (test)");
        case Failure::Http503:
            throw std::runtime_error("S3 request failed (HTTP 503 SlowDown)");
        case Failure::ErrorAfter200:
            throw std::runtime_error(errorBodyAfter200 ? "S3 request failed after HTTP 200 (InternalError)"
                                                       : "S3 request failed (HTTP 500 InternalError)");
        }
    }

    mutable std::mutex mutex_;
    Versioning mode_;
    std::time_t listingLag_{0};
    Order order_{Order::Commit};
    mutable std::map<std::pair<std::string, std::thread::id>, uint64_t> heldAt_;   // the held PUT's start
    mutable uint64_t startSeq_{0};                                                  // request starts
    mutable std::map<std::string, unsigned> loseNext_;
    mutable std::map<std::string, std::vector<Version>> inFlight_;                  // lost PUTs not landed
    mutable std::map<std::string, std::optional<std::chrono::seconds>> putTimeouts_;
    std::optional<std::string> expirePrefix_;
    unsigned expireDays_{0};
    mutable std::map<std::string, std::vector<Version>> objects_;   // oldest → newest per key
    mutable std::map<std::string, Upload> uploads_;
    mutable std::vector<InjectedFailure> failures_;
    mutable std::vector<std::pair<std::string, Failure>> versionListingFailures_;
    mutable Counters counters_;
    mutable std::time_t now_{1'760'000'000};   // 2025-10-09T08:53:20Z
    mutable uint64_t versionSeq_{0};
    mutable uint64_t uploadSeq_{0};
    mutable std::vector<Request> requests_;
    mutable std::vector<Restore> restores_;
};

}

// ---- DB-backed: a cloud vault on a VersionedBucket, and one sync pass run inline ------------------------------------

#include "../helpers/temp_dir.hpp"

#include "db/Transactions.hpp"
#include "db/query/sync/Event.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Vaults.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Throughput.hpp"
#include "sync/tasks/Download.hpp"
#include "sync/tasks/Follow.hpp"
#include "sync/tasks/Upload.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>

namespace vh::test_support::versioned {

struct CloudVault {
    std::shared_ptr<storage::CloudEngine> engine;
    std::shared_ptr<VersionedBucket> bucket;
    std::string bucketName;
    [[nodiscard]] uint32_t id() const { return engine->vault->id; }
};

// An S3 vault of `owner` (a new API key; `<prefix>_vault_<tag>` on bucket `<prefix>-<tag>`) whose controller is a
// VersionedBucket of that name, every remote fetch allowed, sync strategy `strategy`. With `opaque`, it is made
// opaque_v1 before it holds anything (opaque_v1 is internal: test mode only).
inline CloudVault makeCloudVault(const std::shared_ptr<rbac::identities::User>& owner, const std::string& prefix,
                                 const Versioning mode, const bool opaque,
                                 const sync::model::RemotePolicy::Strategy strategy =
                                     sync::model::RemotePolicy::Strategy::Mirror) {
    auto apiKey = std::make_shared<vault::model::APIKey>(owner->id, prefix + "_key_" + vh::test::uniqueTag('c'),
                                                         vault::model::S3Provider::AWS, "AKIATESTACCESSKEY000",
                                                         "secret-value-0000000000000000000000000", "us-east-1",
                                                         "https://s3.example.com");
    const auto keyId = runtime::Deps::get().apiKeyManager->addAPIKey(apiKey);
    CloudVault v;
    v.bucketName = prefix + "-" + vh::test::uniqueTag('c');
    const auto created = ops::vaults::create(owner, {.name = prefix + "_vault_" + vh::test::uniqueTag('c'),
                                                     .type = vault::model::VaultType::S3,
                                                     .s3 = ops::vaults::S3Spec{.api_key_id = keyId,
                                                                               .bucket = v.bucketName},
                                                     .sync = {.strategy = "cache"}});
    if (opaque)
        db::Transactions::exec("makeCloudVault::opaque", [&](pqxx::work& txn) {
            txn.exec("UPDATE s3 SET storage_layout = 'opaque_v1' WHERE vault_id = $1", pqxx::params{created->id});
        });
    v.engine = std::static_pointer_cast<storage::CloudEngine>(runtime::Deps::get().storageManager->getEngine(created->id));
    if (opaque)
        std::static_pointer_cast<vault::model::S3Vault>(v.engine->vault)->storage_layout =
            vault::model::StorageLayout::OpaqueV1;
    v.bucket = std::make_shared<VersionedBucket>(mode, v.bucketName);
    v.engine->setS3ControllerForTesting(v.bucket);
    v.engine->setRemoteFetchGate([](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
        return std::unique_ptr<storage::RemoteFetchReservation>{};
    });
    v.engine->remote_policy()->strategy = strategy;
    return v;
}

// Every file in the vault's trash has waited its time: the next pass deletes it.
inline void trashTimeIsOver(const uint32_t vaultId) {
    db::Transactions::exec("trashTimeIsOver", [&](pqxx::work& txn) {
        txn.exec("UPDATE files_trashed SET held_since = held_since - INTERVAL '2 years' WHERE vault_id = $1 AND deleted_at IS NULL",
                 pqxx::params{vaultId});
    });
}

struct SyncPassOptions {
    bool purgeTrash = false;         // removeTrashedFiles and processFutures first, as sync::Cloud's regular pass does
    bool remoteOnlyActions = false;  // EnsureDirectories and IndexRemoteOnly run too
    bool downloads = true;           // Download actions run
    bool requireOk = false;          // the index mutation (and manifest) only when every transfer succeeded
    bool expectOk = false;           // and EXPECT that they all did
};

struct SyncPass {
    std::vector<sync::model::Action> plan;
    bool ok = true;
    sync::Cloud::OpaqueTally tally;
};

// One sync pass inline: the real planner and transfer tasks, then the index mutation and the manifest.
inline SyncPass runSyncPass(const std::shared_ptr<storage::CloudEngine>& engine, const SyncPassOptions& options = {}) {
    using AT = sync::model::ActionType;
    using Metric = sync::model::Throughput::Metric;
    auto cloud = std::make_shared<sync::Cloud>(engine);
    cloud->event = std::make_shared<sync::model::Event>();
    cloud->event->vault_id = engine->vault->id;
    cloud->event->timestamp_begin = std::time(nullptr);
    db::query::sync::Event::create(cloud->event);
    if (options.purgeTrash) {
        cloud->removeTrashedFiles();
        cloud->processFutures();
    }
    cloud->initBins();
    SyncPass out;
    out.plan = cloud->planPass();
    const auto run = [&](auto&& task) {
        auto done = task.promise.get_future();
        task();
        out.ok = std::get<bool>(done.get()) && out.ok;
    };
    for (const auto& a : out.plan) {
        const bool follows = !cloud->opaque && ((a.type == AT::Download && options.downloads) || a.type == AT::DeleteLocal ||
                                                (a.type == AT::IndexRemoteOnly && options.remoteOnlyActions));
        if (follows) {
            run(sync::tasks::Follow(engine, cloud->changeOf(a), cloud->op(Metric::DOWNLOAD)));
        } else if (!cloud->opaque && a.type != AT::Upload && a.type != AT::EnsureDirectories) {
            continue;
        } else if (a.type == AT::EnsureDirectories && options.remoteOnlyActions) {
            cloud->ensureDirectoriesFromRemote();
        } else if (a.type == AT::Upload) {
            run(sync::tasks::Upload(engine, engine->onlyRemote(), a.local, cloud->op(Metric::UPLOAD), std::nullopt, {}, {},
                                    cloud->over(*a.local, a.remote)));
        } else if (a.type == AT::Download && options.downloads) {
            run(sync::tasks::Download(engine, engine->onlyRemote(), a.remote, cloud->op(Metric::DOWNLOAD), false));
        } else if (a.type == AT::IndexRemoteOnly && options.remoteOnlyActions) {
            run(sync::tasks::Download(engine, engine->onlyRemote(), a.remote, cloud->op(Metric::INDEX), true));
        }
    }
    if (options.expectOk) {
        EXPECT_TRUE(out.ok) << "every transfer of the pass succeeded";
    }
    if (out.ok || !options.requireOk) engine->onlyRemote().applyRemoteIndexMutation(out.plan);
    out.tally = cloud->opaqueTally;
    cloud->clearBins();
    return out;
}

}
