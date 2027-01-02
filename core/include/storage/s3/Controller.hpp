#pragma once

#include "curl/wrappers.hpp"
#include "diag/Reason.hpp"
#include "storage/upstream/Guard.hpp"
#include "vault/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <atomic>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <chrono>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <curl/curl.h>
#include <unordered_map>

namespace vh::storage {
    class ScopedS3RequestUsageCapture;
}

namespace vh::storage::s3 {
    namespace fs = std::filesystem;

    // "Wed, 12 Oct 2009 17:50:00 GMT" (HTTP Last-Modified and Date, RFC 7231 IMF-fixdate). Locale-independent.
    [[nodiscard]] std::optional<std::time_t> parseHttpDate(const std::string& value);

    struct ValidateResult {
        bool ok;
        std::string msg;
    };

    struct S3RequestMetrics {
        uint64_t list_requests{};
        uint64_t head_requests{};
        uint64_t get_requests{};
        uint64_t put_requests{};
        uint64_t copy_requests{};
        uint64_t delete_requests{};
        uint64_t downloaded_bytes{};
        uint64_t uploaded_bytes{};
        bool budget_exceeded{};
        std::string budget_exceeded_reason;
    };

    struct S3RequestBudget {
        std::optional<uint64_t> max_list_requests;
        std::optional<uint64_t> max_head_requests;
        std::optional<uint64_t> max_get_requests;
        std::optional<uint64_t> max_put_requests;
        std::optional<uint64_t> max_copy_requests;
        std::optional<uint64_t> max_delete_requests;
        std::optional<uint64_t> max_downloaded_bytes;
    };

    struct RequestOptions {
        std::map<std::string, std::string> system_headers;
        std::unordered_map<std::string, std::string> metadata;
        // A buffer upload's deadline for the whole request (connect, body, reply). Past it curl aborts the transfer and
        // closes the connection: the PUT throws and its outcome is unknown (a provider that received the whole body may
        // still commit it). Unset: no total bound, only the stall bound every buffer upload has (connect 30 s, under
        // 1 byte/s for 60 s). The manifest root gets kManifestRootPutDeadline (ManifestStore).
        std::optional<std::chrono::seconds> timeout{};
    };

    class RequestBudgetExceeded final : public std::runtime_error, public diag::Reasoned {
    public:
        explicit RequestBudgetExceeded(const std::string& message, std::string kind = {})
            : std::runtime_error(message), Reasoned(diag::Code::BudgetRequests), kind_(std::move(kind)) {}

        [[nodiscard]] const std::string& kind() const noexcept { return kind_; }

    private:
        std::string kind_;
    };

    class ConditionalRequestFailed final : public std::runtime_error, public diag::Reasoned {
    public:
        explicit ConditionalRequestFailed(const std::string& message, diag::Reason why = {.code = diag::Code::S3Changed})
            : std::runtime_error(message), Reasoned(std::move(why)) {}
    };

    // A conditional PUT (If-Match / If-None-Match) the provider refused to evaluate: HTTP 501, or a 400 whose error
    // code is NotImplemented (Backblaze B2 answers both headers with 501 NotImplemented). Nothing was written. Distinct
    // from ConditionalRequestFailed (the condition was evaluated and did not hold) and from every other failure: the
    // bucket can't do conditional writes at all (design/encryption/06-publish-without-preconditions.md §7).
    class PreconditionsUnsupported final : public std::runtime_error, public diag::Reasoned {
    public:
        explicit PreconditionsUnsupported(const std::string& message, diag::Reason why = {.code = diag::Code::S3Unsupported})
            : std::runtime_error(message), Reasoned(std::move(why)) {}
    };

    class ObjectNotFound final : public std::runtime_error, public diag::Reasoned {
    public:
        explicit ObjectNotFound(const std::string& message, diag::Reason why = {.code = diag::Code::S3NoSuchKey})
            : std::runtime_error(message), Reasoned(std::move(why)) {}
    };

    // A ListObjectVersions the provider doesn't implement: HTTP 501, or an error whose code is NotImplemented
    // (Cloudflare R2 keeps no object versions and answers ?versions so). The bucket has no version history to list,
    // which is not a failed request: ManifestStore reports it as an empty listing (vl-vaultfmt Store.hpp), while every
    // other failure still throws.
    class VersionListingUnsupported final : public std::runtime_error, public diag::Reasoned {
    public:
        explicit VersionListingUnsupported(const std::string& message, diag::Reason why = {.code = diag::Code::S3Unsupported})
            : std::runtime_error(message), Reasoned(std::move(why)) {}
    };

    // A CopyObject whose source is larger than one request may copy (5 GiB). Thrown before anything is sent or
    // metered; the caller falls back to a bounded transfer (GET + PUT).
    class ObjectTooLargeForCopy final : public std::runtime_error, public diag::Reasoned {
    public:
        explicit ObjectTooLargeForCopy(const std::string& message, diag::Reason why = {.code = diag::Code::S3TooLarge})
            : std::runtime_error(message), Reasoned(std::move(why)) {}
    };

    // A streamed GET (Controller::streamObject).
    struct GetObjectOptions {
        std::optional<std::pair<uint64_t, uint64_t>> range;  // inclusive byte range, sent as a signed Range header
        std::optional<std::string> if_match;                 // signed If-Match: the bytes come from that version only
        std::optional<uint64_t> max_body_bytes;              // abort once the body would exceed this many bytes
        // GET ?versionId= (signed, percent-encoded): that provider version instead of the current object. A version
        // that is a delete marker or doesn't exist throws ObjectNotFound.
        std::optional<std::string> version_id{};
    };

    struct GetObjectResult {
        long http_status{};
        uint64_t body_bytes{};
        std::optional<std::string> etag;
        std::optional<std::string> content_range;
    };

    // Receives the body in order; throwing aborts the transfer (the exception propagates from streamObject).
    using BodySink = std::function<void(std::span<const uint8_t>)>;

    // ---- provider object versions (file recovery, .claude/context/recovery.md) ------------------------------------

    // One entry of ListObjectVersions: an object version or a delete marker. Values are as the provider reports
    // them: etag keeps its quotes, version_id is "null" for a version written while the bucket was unversioned or
    // suspended, storage_class is absent for delete markers (and where the provider omits it).
    struct ObjectVersionInfo {
        std::string key, version_id, etag;
        uint64_t size{};
        std::optional<std::time_t> last_modified;
        std::optional<std::string> storage_class;
        bool is_latest{};
        bool delete_marker{};
    };

    // One ListObjectVersions page: keys ascending, each key's versions newest first, in provider order. When
    // truncated, the next page starts after (next_key_marker, next_version_id_marker).
    struct ObjectVersionPage {
        std::vector<ObjectVersionInfo> versions;
        std::string next_key_marker, next_version_id_marker;
        bool truncated{};
    };

    // One ListObjectsV2 page (Controller::listObjectKeysPage).
    struct ObjectKeyPage {
        std::vector<std::string> keys;
        // The same entries with what the listing says about them (key, etag as sent, size, last_modified,
        // storage_class); version_id is empty and is_latest true (an unversioned listing names no versions).
        std::vector<ObjectVersionInfo> objects;
        std::string next_continuation_token;   // empty on the last page
    };

    // HEAD ?versionId= of one version (metadata only, no body).
    struct ObjectVersionHead {
        std::string version_id, etag;               // etag as sent (quoted)
        uint64_t content_length{};
        std::optional<std::time_t> last_modified;
        std::optional<std::string> storage_class;   // absent = the provider's default (STANDARD on AWS)
        bool delete_marker{};                       // the version is a delete marker (AWS: HTTP 405 + x-amz-delete-marker)
        // x-amz-meta-* user metadata: names lower-cased with the prefix stripped (vh-iv, vh-key-version,
        // vh-encrypted, content-hash, ...).
        std::unordered_map<std::string, std::string> metadata;
        // Object Lock (sent only when the caller may read them: s3:GetObjectRetention / s3:GetObjectLegalHold).
        // object_lock_mode GOVERNANCE | COMPLIANCE with retain_until; legal_hold ON. A version under either can't
        // be deleted before the date (or while the hold is on); Vaulthalla never bypasses governance retention.
        std::optional<std::string> object_lock_mode;
        std::optional<std::time_t> retain_until;
        bool legal_hold{false};
    };

    // A DELETE the provider refused for this object or version (HTTP 403/409/400 with an S3 error code, e.g.
    // AccessDenied for a version under Object Lock retention or a legal hold, or a permission the key lacks). Nothing
    // was deleted. Transport failures and 5xx are std::runtime_error (retryable) instead.
    class DeleteRefused final : public std::runtime_error, public diag::Reasoned {
    public:
        DeleteRefused(const std::string& message, std::string code, const long status,
                      diag::Reason why = {.code = diag::Code::S3AccessDenied})
            : std::runtime_error(message), Reasoned(std::move(why)), code_(std::move(code)), status_(status) {}
        [[nodiscard]] const std::string& code() const noexcept { return code_; }
        [[nodiscard]] long status() const noexcept { return status_; }

    private:
        std::string code_;
        long status_{};
    };

    // What a CopyObject produced: the new object's ETag (quoted, from the CopyObjectResult body) and, on a versioned
    // bucket, its version id (x-amz-version-id).
    struct CopyResult {
        std::string etag;
        std::optional<std::string> version_id;
    };

    // A RestoreObject of an archived object (Controller::restoreObject).
    struct RestoreOptions {
        // How long the readable copy stays. Unset for an INTELLIGENT_TIERING object, which moves back to the Frequent
        // Access tier for good (AWS refuses a number of days for it).
        std::optional<unsigned int> days{};
        bool bulk{false};   // retrieval tier Bulk instead of Standard (never Expedited: DEEP_ARCHIVE has none)
    };

    enum class RestoreAnswer {
        Requested,    // 202: the restore has begun (hours)
        Extended,     // 200: already restored; its copy now stays for the days asked
        InProgress,   // 409 RestoreAlreadyInProgress
        NotArchived,  // 403 ObjectAlreadyInActiveTierError or InvalidObjectState: it is read as it is
    };

    // A RestoreObject the provider refused for a reason every other object would meet too (HTTP 400/403/501: no
    // s3:RestoreObject permission, a provider without the operation). Nothing was requested.
    class RestoreRefused final : public std::runtime_error, public diag::Reasoned {
    public:
        RestoreRefused(const std::string& message, std::string code, diag::Reason why = {.code = diag::Code::S3Rejected})
            : std::runtime_error(message), Reasoned(std::move(why)), code_(std::move(code)) {}
        [[nodiscard]] const std::string& code() const noexcept { return code_; }

    private:
        std::string code_;
    };

    // What the calling thread's last successful PUT through a Controller produced (uploadObjectWithMetadata, every
    // buffer upload incl. conditional ones, completeMultipartUpload and so uploadLargeObject, copyObjectVersion):
    // the response ETag (as sent, quoted) and x-amz-version-id (absent on an unversioned bucket; "null" on a
    // suspended one where the provider sends it). Each of those calls resets it first, so a failed or aborted PUT
    // leaves it empty.
    struct PutOutcome {
        std::string etag;
        std::optional<std::string> version_id;
        // Nothing in the answer says the ETag is something else than a checksum of the bytes (s3::etag::proves): with a
        // KMS or customer key it is as long as an MD5 and is none.
        bool checksum{};
    };

    // ---- the opaque_v1 request rules (design/encryption/01-provider-blind-storage.md §4.3) --------------------------

    // A request an opaque_v1 vault must never send. Thrown before anything is sent or metered.
    class OpaqueRequestRefused final : public std::logic_error {
    public:
        explicit OpaqueRequestRefused(const std::string& message) : std::logic_error(message) {}
    };

    // A write of one of the vault's own objects (.vaulthalla/...) that names a storage class. Thrown before anything is
    // sent or metered, whatever the vault's layout.
    class BookkeepingClassRefused final : public std::logic_error {
    public:
        explicit BookkeepingClassRefused(const std::string& message) : std::logic_error(message) {}
    };

    enum class RequestOp {
        Put, Get, Head, Delete, List, ListVersions, HeadVersion, Copy, MetadataRewrite, DeleteVersion, Restore
    };

    // Lets the calling thread GET/HEAD keys outside the opaque_v1 allowlist while it lives: only the explicit import
    // of a foreign object (foreign_objects = import, spec 01 §4.4) reads one. Writes stay refused.
    class ScopedForeignObjectRead {
    public:
        ScopedForeignObjectRead() noexcept;
        ~ScopedForeignObjectRead();
        ScopedForeignObjectRead(const ScopedForeignObjectRead&) = delete;
        ScopedForeignObjectRead& operator=(const ScopedForeignObjectRead&) = delete;
        [[nodiscard]] static bool active() noexcept;

    private:
        bool previous_;
    };

    // The bucket layout migration (#373, vault/LayoutMigration.hpp) on the calling thread while it lives: once a vault
    // is opaque_v1 its controller refuses every legacy (path) key, but the migration's cleanup still has to read the
    // Object Lock state of exactly the legacy versions it inventoried (HEAD ?versionId=) and delete them by version id
    // (or, on an unversioned bucket, HEAD and DELETE the key). Only those four operations are let through, with no
    // metadata; writes (PUT, COPY, rewrites) of a legacy key stay refused.
    class ScopedLegacyLayoutCleanup {
    public:
        ScopedLegacyLayoutCleanup() noexcept;
        ~ScopedLegacyLayoutCleanup();
        ScopedLegacyLayoutCleanup(const ScopedLegacyLayoutCleanup&) = delete;
        ScopedLegacyLayoutCleanup& operator=(const ScopedLegacyLayoutCleanup&) = delete;
        [[nodiscard]] static bool active() noexcept;

    private:
        bool previous_;
    };

    class Controller {
    public:
        static constexpr uintmax_t MIN_PART_SIZE = 5 * 1024 * 1024; // 5 MiB
        // How often one part is sent again after a passing failure (a dropped connection, a 5xx, throttling). The pauses
        // between the tries grow to 30 s and add up to 45-90 s, so a short network outage doesn't end an upload.
        static constexpr unsigned MULTIPART_PART_RETRIES = 6;
        // The retries all parts of one upload may use together: one part's worth, and one more for every 100 parts. The
        // upload's PUT allowance and the cost estimate (sync::Planner) both add it to the requests the upload needs.
        [[nodiscard]] static constexpr uint64_t multipartRetryAllowance(const uint64_t parts) noexcept {
            return MULTIPART_PART_RETRIES + parts / 100;
        }
        // The largest object a single CopyObject request may copy (AWS: 5 GiB); larger ones need UploadPartCopy or
        // a transfer.
        static constexpr uint64_t MAX_SINGLE_COPY_BYTES = 5ULL * 1024 * 1024 * 1024;

        Controller(const std::shared_ptr<vault::model::APIKey> &apiKey, std::string bucket);

        virtual ~Controller();

        virtual void setRequestBudget(const S3RequestBudget& budget) const;
        virtual void clearRequestBudget() const;
        virtual void resetRequestMetrics() const;
        [[nodiscard]] virtual S3RequestMetrics requestMetrics() const;
        // The vault and remote this controller works for: its metered requests also feed the local usage ledger
        // (recovery::usage, vault_upstream_usage_daily; nothing leaves the host). A vault id of 0 (default) = none, a
        // remote id of 0 = the vault, before it has the bucket (an attach).
        void setUsageRemote(const vault::model::RemoteRef remote) noexcept {
            usageRemote_.store(remote, std::memory_order_relaxed);
        }
        [[nodiscard]] vault::model::RemoteRef usageRemote() const noexcept {
            return usageRemote_.load(std::memory_order_relaxed);
        }

        static void pushRequestUsageCapture(ScopedS3RequestUsageCapture* capture);
        static void popRequestUsageCapture(ScopedS3RequestUsageCapture* capture) noexcept;

        // opaque_v1 (spec 01 §4.3): while set, every request through this controller is held to the layout's rules
        // before it is sent or metered (enforceRequestPolicy). CloudEngine sets it for opaque_v1 vaults.
        void setOpaqueLayout(bool opaque) noexcept { opaqueLayout_.store(opaque, std::memory_order_relaxed); }
        [[nodiscard]] bool opaqueLayout() const noexcept { return opaqueLayout_.load(std::memory_order_relaxed); }

        // The one check of what a request may be, called at the top of every operation (the network paths here, and
        // test fakes that override them). Under every layout it refuses a write of a .vaulthalla/ key that names a
        // storage class (BookkeepingClassRefused). The rest applies only while opaqueLayout(). Refuses
        // (OpaqueRequestRefused):
        //   - any key outside the allowlist (o/<uid>, .vaulthalla/{layout.json,root,seg/<sid>,key/<kid>}); a GET or
        //     HEAD of a foreign key only inside a ScopedForeignObjectRead;
        //   - a listing prefix other than "", "o/", ".vaulthalla/…" or one allowlisted key;
        //   - x-amz-meta-* (options.metadata), and any content header besides Content-Type: application/octet-stream
        //     (Content-Disposition, -Encoding, -Language, Cache-Control, Expires, tagging, website redirects);
        //   - metadata rewrites (setObjectContentHash, setObjectEncryptionMetadata) altogether;
        //   - a CopyObject onto another key (secondKey: the destination): only a provider-version restore onto the
        //     same key, directive COPY.
        void enforceRequestPolicy(RequestOp op, std::string_view key, const RequestOptions* options = nullptr,
                                  std::string_view secondKey = {}) const;

        // #########################################################################
        // ########################### FILE OPS ####################################
        // #########################################################################

        virtual void uploadLargeObject(const fs::path &key, const fs::path &filePath,
                                       uintmax_t partSize = MIN_PART_SIZE,
                                       const std::unordered_map<std::string, std::string> &metadata = {}) const;

        virtual void uploadLargeObject(const fs::path &key, const fs::path &filePath,
                                       uintmax_t partSize,
                                       const RequestOptions &options) const;

        virtual void uploadObject(const fs::path &key, const fs::path &filePath) const;

        virtual void uploadObjectWithMetadata(
            const fs::path &key,
            const fs::path &filePath,
            const std::unordered_map<std::string, std::string> &metadata) const;

        virtual void uploadObjectWithMetadata(
            const fs::path &key,
            const fs::path &filePath,
            const RequestOptions &options) const;

        virtual void downloadObject(const fs::path &key, const fs::path &outputPath) const;

        // #########################################################################
        // ########################### BUFFER OPS ##################################
        // #########################################################################

        virtual void uploadLargeObject(const fs::path &key, const std::vector<uint8_t> &buffer,
                                       uintmax_t partSize = MIN_PART_SIZE,
                                       const std::unordered_map<std::string, std::string> &metadata = {}) const;

        virtual void uploadLargeObject(const fs::path &key, const std::vector<uint8_t> &buffer,
                                       uintmax_t partSize,
                                       const RequestOptions &options) const;

        virtual void uploadBufferWithMetadata(
            const fs::path &key,
            const std::vector<uint8_t> &buffer,
            const std::unordered_map<std::string, std::string> &metadata) const;

        virtual void uploadBufferWithMetadata(
            const fs::path &key,
            const std::vector<uint8_t> &buffer,
            const RequestOptions &options) const;

        virtual void uploadBufferWithMetadataConditional(
            const fs::path &key,
            const std::vector<uint8_t> &buffer,
            const std::unordered_map<std::string, std::string> &metadata,
            const std::optional<std::string> &ifMatch,
            const std::optional<std::string> &ifNoneMatch = std::nullopt) const;

        virtual void uploadBufferWithMetadataConditional(
            const fs::path &key,
            const std::vector<uint8_t> &buffer,
            const RequestOptions &options,
            const std::optional<std::string> &ifMatch,
            const std::optional<std::string> &ifNoneMatch = std::nullopt) const;

        // The object's bytes, or a throw with outBuffer empty: ObjectNotFound (404), storage::ContentArchived (the
        // object must be restored first), std::runtime_error (transport failure, any other HTTP status).
        virtual void downloadToBuffer(const fs::path &key, std::vector<uint8_t> &outBuffer) const;

        // Streams an object, or one byte range of it, into sink without buffering the body. One GET is metered
        // before the request is sent and every received body byte as it arrives (recordRequest: the engine-wide
        // budget plus every active per-thread usage capture), so a refusal happens before any body is fetched or
        // mid-stream. Throws ObjectNotFound (404), ConditionalRequestFailed (412: If-Match no longer matches),
        // storage::ContentArchived (403 InvalidObjectState: the object must be restored first), RequestBudgetExceeded,
        // or std::runtime_error (transport failure, other HTTP status, a Range the server ignored, or a body over
        // max_body_bytes).
        // With options.version_id it GETs that provider version (a delete marker's 405 throws ObjectNotFound).
        GetObjectResult streamObject(const fs::path &key, const GetObjectOptions &options, const BodySink &sink) const;

        // #########################################################################
        // ######################## MULTIPART UPLOADS ##############################
        // #########################################################################

        // One attempt over a fixed-size source. Each read fills the requested part at its specified offset.
        using MultipartRead = std::function<std::size_t(uint64_t, std::span<uint8_t>)>;
        void uploadMultipart(const fs::path &key, uint64_t size, uintmax_t partSize,
                             const RequestOptions &options, const MultipartRead &read) const;

        [[nodiscard]] virtual std::string initiateMultipartUpload(
            const fs::path &key,
            const std::unordered_map<std::string, std::string> &metadata = {}) const;

        [[nodiscard]] virtual std::string initiateMultipartUpload(
            const fs::path &key,
            const RequestOptions &options) const;

        virtual void uploadPart(const fs::path &key, const std::string &uploadId,
                        int partNumber, const std::string &partData, std::string &etagOut) const;

        virtual void completeMultipartUpload(const fs::path &key, const std::string &uploadId,
                                     const std::vector<std::string> &etags) const;

        virtual void abortMultipartUpload(const fs::path &key, const std::string &uploadId) const;

        // #########################################################################
        // ######################## METADATA & TAGS ################################
        // #########################################################################

        [[nodiscard]] virtual std::optional<std::unordered_map<std::string, std::string> > getHeadObject(
            const fs::path &key) const;

        // What the calling thread's last HEAD through this class's network path answered. getHeadObject returns
        // nullopt for a 404 and for every failure alike; callers that must not mistake an outage for a deletion
        // (event removals, #96) check this. Test fakes that override getHeadObject never set it (performed=false).
        struct HeadOutcome {
            bool performed = false;
            bool transport_ok = false;
            long http_status = 0;
            diag::Reason why{};   // of an answer that isn't a success
        };
        static void resetLastHeadOutcome() noexcept;
        [[nodiscard]] static HeadOutcome lastHeadOutcome() noexcept;
        // Fakes that override getHeadObject report what their "network" answered (e.g. a 503).
        static void recordHeadOutcomeForTesting(HeadOutcome outcome) noexcept;

        // The thread's last PUT outcome (see PutOutcome). Fakes that override the PUT paths report theirs through
        // recordPutOutcomeForTesting.
        [[nodiscard]] static PutOutcome lastPutOutcome() noexcept;
        static void resetLastPutOutcome() noexcept;
        static void recordPutOutcomeForTesting(PutOutcome outcome) noexcept;

        // #########################################################################
        // ######################## OBJECT VERSIONS ################################
        // #########################################################################

        // One metered ListObjectVersions request (metadata only, never a body) for keys under prefix, starting after
        // (keyMarker, versionIdMarker); maxKeys is clamped to 1-1000. Never returns a partial page: a transport or
        // HTTP error, an unparsable body, or a truncated page without a next key marker throws; a provider that doesn't
        // implement the request throws VersionListingUnsupported. versionIdMarker needs a keyMarker
        // (std::invalid_argument, nothing sent or metered).
        [[nodiscard]] virtual ObjectVersionPage listObjectVersionsPage(const std::string &prefix,
                                                                       const std::string &keyMarker = {},
                                                                       const std::string &versionIdMarker = {},
                                                                       unsigned int maxKeys = 1000) const;

        // One metered HEAD ?versionId=. nullopt only for 404 (no such key/version); a delete marker answers a head
        // with delete_marker=true; anything else that is not a 2xx (400, 403, 5xx, transport) throws, so an outage is
        // never mistaken for absence. Sets lastHeadOutcome like getHeadObject.
        [[nodiscard]] virtual std::optional<ObjectVersionHead> headObjectVersion(const std::string &key,
                                                                                 const std::string &versionId) const;

        // One metered DELETE ?versionId= (permanently removes that version or delete marker; never adds a marker).
        // A 204 for a version that is already gone counts as done (S3 answers it that way). Throws DeleteRefused for
        // a refusal (Object Lock retention, legal hold, a missing permission: nothing deleted, never retried as if
        // it might pass), std::runtime_error for transport failures and 5xx. Governance bypass is never sent.
        virtual void deleteObjectVersion(const std::string &key, const std::string &versionId) const;

        // One metered CopyObject of sourceKey@sourceVersionId onto destKey in this bucket, with directive COPY: the
        // source's user metadata (vh-iv, vh-key-version, vh-encrypted, content-hash) carries over unchanged; only
        // options.system_headers are applied (e.g. x-amz-storage-class from RequestOperation::CopyObjectRewrite),
        // never replacement metadata. ifSourceMatchEtag sends x-amz-copy-source-if-match. sourceSize is the
        // source's size (from a HEAD or the version listing): above MAX_SINGLE_COPY_BYTES it throws
        // ObjectTooLargeForCopy before anything is sent or metered. Copying the version that is already current onto
        // its own key is refused by AWS (400); restoring a noncurrent version onto its key is the documented use.
        // Throws ObjectNotFound (404), ConditionalRequestFailed (412), or std::runtime_error (other failures,
        // including an HTTP 200 whose body is an <Error>, which S3 sends when a copy fails after it started).
        // Records the PutOutcome.
        virtual CopyResult copyObjectVersion(const std::string &sourceKey, const std::string &sourceVersionId,
                                             const std::string &destKey, uint64_t sourceSize,
                                             const RequestOptions &options,
                                             const std::optional<std::string> &ifSourceMatchEtag = std::nullopt) const;

        // One metered CopyObject of the current object at `key` onto itself (directive COPY, no version id, so it works on a
        // bucket without versions too), to give it another storage class: options.system_headers. ifMatchEtag is
        // required, so an object replaced meanwhile is left alone. Size limit, errors and outcome as above; an archived
        // object throws storage::ContentArchived. On a bucket that keeps versions the replaced one stays there.
        virtual CopyResult rewriteObject(const std::string &key, uint64_t size, const RequestOptions &options,
                                         const std::string &ifMatchEtag) const;

        // One metered RestoreObject (POST ?restore, counted as a PUT): asks the provider to make an archived object
        // readable for a while. AWS bills the request, the retrieval and the copy, so only a person's explicit request
        // may call it (ops::fs::restore). Throws ObjectNotFound (404), RestoreRefused, or std::runtime_error (transport
        // failure, throttling, 5xx).
        virtual RestoreAnswer restoreObject(const std::string &key, const RestoreOptions &options) const;

        virtual void setObjectContentHash(const fs::path &key, const std::string &hash,
                                          const RequestOptions &options = {}) const;

        virtual void setObjectEncryptionMetadata(const std::string &key, const std::string &iv_b64,
                                         unsigned int key_version,
                                         const RequestOptions &options = {}) const;

        // #########################################################################
        // ########################### VALIDATION ##################################
        // #########################################################################

        [[nodiscard]] virtual ValidateResult validateAPICredentials() const;

        [[nodiscard]] virtual bool isBucketEmpty() const;

        // #########################################################################
        // ############################### GENERAL #################################
        // #########################################################################

        virtual void deleteObject(const fs::path &key) const;

        [[nodiscard]] virtual std::u8string listObjects(const fs::path &prefix = {}) const;

        // One metered ListObjectsV2 request: up to maxKeys (1-1000) keys from the start of the bucket, or after
        // continuationToken. Unlike listObjects it never returns a partial listing: a transport or HTTP error throws.
        [[nodiscard]] virtual ObjectKeyPage listObjectKeysPage(const std::string &continuationToken = {},
                                                               unsigned int maxKeys = 1000) const;

    protected:
        struct TransportResponse {
            bool transport_ok{true};
            std::string transport_error;
            long http_status{};
            std::string headers;  // raw response header lines
            CURLcode curl{CURLE_OK};   // why transport_ok is false
        };

        // (HTTP status, body bytes) -> false aborts the transfer.
        using TransportBodyFn = std::function<bool(long, std::span<const uint8_t>)>;

        // The signed GET behind streamObject; extraHeaders are lower-case and included in the SigV4 signature;
        // versionId (when set) travels as the signed, percent-encoded ?versionId= query.
        // Test seam: fakes override this and keep streamObject's metering and status handling.
        virtual TransportResponse transportGet(const fs::path &key,
                                               const std::optional<std::string> &versionId,
                                               const std::map<std::string, std::string> &extraHeaders,
                                               const TransportBodyFn &onBody) const;

        // A request signed with vl::sigv4::sign: RFC 3986 encoded path, and a sorted, RFC 3986 encoded query that is
        // also exactly what the URL carries, so version ids with '+', '/', '=' sign and travel identically. key
        // empty = the bucket itself. The version-aware ops send these through curl::http (bounded timeouts).
        struct SignedObjectRequest {
            std::string method;
            std::string url;                                          // scheme://host/encoded-path[?canonical-query]
            std::vector<std::pair<std::string, std::string>> headers; // to send: authorization included, host not
            std::string canonical_request;                            // diagnostics and tests; contains no secret
        };
        [[nodiscard]] SignedObjectRequest signObjectRequest(
            const std::string &method, const std::string &key,
            const std::vector<std::pair<std::string, std::string>> &query,
            const std::map<std::string, std::string> &headers,
            const std::string &payloadHash = "UNSIGNED-PAYLOAD") const;
        // The CopyObject behind copyObjectVersion and rewriteObject (no version: the current object).
        [[nodiscard]] CopyResult copyObject(const std::string &sourceKey, const std::optional<std::string> &sourceVersionId,
                                            const std::string &destKey, uint64_t sourceSize,
                                            const RequestOptions &options,
                                            const std::optional<std::string> &ifSourceMatchEtag) const;

        enum class RequestKind { List, Head, Get, Put, MultipartPut, Copy, Delete, DownloadBytes };
        class RetryableUploadPartError : public std::runtime_error, public diag::Reasoned {
        public:
            // `connection`: the connection failed; false: the provider answered that it is busy.
            explicit RetryableUploadPartError(const std::string& what, const bool connection = true,
                                              diag::Reason why = {.code = diag::Code::NetFailed})
                : std::runtime_error(what), Reasoned(std::move(why)), connection_(connection) {}
            [[nodiscard]] bool connection() const noexcept { return connection_; }

        private:
            bool connection_;
        };
        // The typed failure of a GET the provider answered with a non-2xx status. `headers`: the raw ones of the answer, which alone
        // have the bucket's region after a redirect.
        [[noreturn]] static void throwGetFailed(const std::string &key, long status, const std::string &errorBody, const std::string &headers);
        // Throws before the request is sent when the bucket is protected, the remote's access doesn't allow it, or a
        // budget is spent. Not `gated`: whatever the access.
        void recordRequest(RequestKind kind, uint64_t amount = 1, bool gated = true) const;
        void recordUploadBytes(uint64_t amount) const;
        // Waits before a failed part is sent again; throws curl::http::Cancelled when the thread's work is cancelled
        // meanwhile. Test seam: fakes override it to record the pause instead of sleeping.
        virtual void pauseBeforePartRetry(std::chrono::milliseconds pause) const;
        [[nodiscard]] std::map<std::string, std::string> buildHeaderMap(const std::string &payloadHash) const;
        static void applyRequestOptions(std::map<std::string, std::string>& headers,
                                        const RequestOptions& options,
                                        bool includeMetadata = true);

    private:
        struct CurlCleanup {
            void operator()(CURL* handle) const noexcept { curl_easy_cleanup(handle); }
        };
        using CurlHandle = std::unique_ptr<CURL, CurlCleanup>;

        // What one uploadMultipart call holds on its thread: its own PUT allowance, and the connection its parts share.
        class MultipartScope {
        public:
            MultipartScope(const Controller& owner, uint64_t parts);
            ~MultipartScope();
            MultipartScope(const MultipartScope&) = delete;
            MultipartScope& operator=(const MultipartScope&) = delete;

        private:
            friend class Controller;
            // The calling thread's running upload through `owner`; null for a request outside the driver.
            [[nodiscard]] static MultipartScope* of(const Controller& owner) noexcept;

            static thread_local MultipartScope* current_;
            const Controller& owner_;
            MultipartScope* previous_;
            uint64_t remainingPuts_;
            // The handle of the last part that went through, with its open connection. uploadPart takes it and puts it
            // back only after a success, so a part that failed is always sent again over a new connection.
            CurlHandle connection_;
        };

        void recordPutRequests(RequestKind kind, uint64_t amount) const;
        [[noreturn]] void refusePutBudget(const std::string& reason) const;

        std::shared_ptr<vault::model::APIKey> apiKey_;
        std::string bucket_;
        // Who this controller talks to, for the protection guard (#237): checked before every metered request.
        upstream::BucketIdentity identity_;
        mutable std::mutex metricsMutex_;
        mutable S3RequestMetrics metrics_;
        mutable std::optional<S3RequestBudget> requestBudget_;
        mutable uint64_t ordinaryPutRequests_ = 0;
        std::atomic<vault::model::RemoteRef> usageRemote_{};
        std::atomic<bool> opaqueLayout_{false};

        std::pair<std::string, std::string> constructPaths(CURL *curl, const fs::path &p,
                                                           const std::string &query = "") const;

        [[nodiscard]] SList makeSigHeaders(const std::string &method,
                                           const std::string &canonical,
                                           const std::string &payloadHash,
                                           const std::string &query = "") const;

        // Sets the thread's PutOutcome from a successful PUT's raw response headers (ETag, x-amz-version-id);
        // bodyEtag (CompleteMultipartUpload / CopyObject results carry it in XML) wins over the header.
        static void recordPutResponse(const std::string &rawHeaders,
                                      const std::optional<std::string> &bodyEtag = std::nullopt);

    };
}
