#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "recovery/Fwd.hpp"
#include "storage/Engine.hpp"
#include "storage/Remote.hpp"
#include "storage/RemoteFetch.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "fs/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "vault/Fwd.hpp"

#include <functional>
#include <future>
#include <mutex>
#include <span>
#include <chrono>
#include <exception>
#include <unordered_map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vh::storage {
    namespace s3 {
        class Controller;
        struct CopyResult;
        struct PutOutcome;
    }

    class CloudEngine final : public Engine {
    public:
        struct RemoteEncryptionResolveOptions {
            bool trust_file_encryption_metadata{false};
            bool allow_local_db_recovery{false};

            constexpr RemoteEncryptionResolveOptions() = default;
            constexpr RemoteEncryptionResolveOptions(
                bool trustFileEncryptionMetadata,
                bool allowLocalDbRecovery)
                : trust_file_encryption_metadata(trustFileEncryptionMetadata),
                  allow_local_db_recovery(allowLocalDbRecovery) {}
        };

        CloudEngine() = default;

        ~CloudEngine() override = default;

        // One Remote per row of S3Vault::remotes, in that order. `controllers` replaces the ones made from the remotes'
        // API keys, by position.
        explicit CloudEngine(const std::shared_ptr<vault::model::S3Vault> &vault);
        explicit CloudEngine(const std::shared_ptr<vault::model::S3Vault> &vault,
                             std::shared_ptr<s3::Controller> controller);
        explicit CloudEngine(const std::shared_ptr<vault::model::S3Vault> &vault,
                             std::vector<std::shared_ptr<s3::Controller>> controllers);

        [[nodiscard]] StorageType type() const override { return StorageType::Cloud; }

        // ---- the vault's buckets (storage/Remote.hpp; design/storage/several-buckets.md) ---------------------------
        // In the order they were added; fixed for the engine's life (a change to a vault's remotes rebuilds its
        // engine). Everything that talks to a bucket takes the Remote it works with.
        [[nodiscard]] const std::vector<std::unique_ptr<Remote>> &remotes() const { return remotes_; }
        [[nodiscard]] const Remote &remote(uint32_t id) const;   // std::out_of_range when there is none
        // For what works with one bucket only (group D of the design): throws std::runtime_error unless the vault has
        // exactly one.
        [[nodiscard]] const Remote &onlyRemote() const;
        // Those content may be read from now (the access gate), in the order reads try them.
        [[nodiscard]] std::vector<const Remote *> readableRemotes() const;
        // The same, where a read needs one: when none may be read, the gate's refusal of `method` (remote_access::Restricted).
        [[nodiscard]] std::vector<const Remote *> requireReadable(const char *method) const;

        [[nodiscard]] std::shared_ptr<vault::model::S3Vault> s3Vault() const;

        // ---- storage layout (design/encryption/01-provider-blind-storage.md §4; storage/ObjectKeys.hpp) ------------
        // opaque_v1: objects are o/<file uid> and .vaulthalla/…, requests carry no x-amz-meta-* and no names (the
        // controller enforces §4.3), sync is keyed by file uid, and a rename or move is a manifest-only change.
        [[nodiscard]] bool opaqueLayout() const;
        // The object key of a file's content: o/<object uid> under opaque_v1 (std::runtime_error when the row has no
        // uid), the vault path without its leading slash otherwise.
        [[nodiscard]] std::string objectKeyOf(const vh::fs::model::File &f) const;
        [[nodiscard]] std::string objectKeyOf(const vh::fs::model::file::Trashed &f) const;
        // The object key of the file at rel_path. opaque_v1 resolves the path through the database (the live file,
        // else the newest trashed file that was there): ObjectNotFound-free callers get std::runtime_error when
        // nothing is there. path_v0 / transparent: the path without its leading slash, as before.
        [[nodiscard]] std::string objectKeyForPath(const std::filesystem::path &rel_path) const;

        // opaque_v1, foreign_objects = import (spec 01 §4.4): reads the foreign object at `key` as plaintext (one
        // GET, the only request of an opaque_v1 vault that names a foreign key) and seals it into a new file at
        // /Imported/<key> (a new uid; the next pass uploads it as o/<uid>). The original is left untouched. nullptr
        // when /Imported/<key> exists already (live or in the trash): an object is imported once.
        std::shared_ptr<vh::fs::model::File> importForeignObject(const Remote &remote, const std::string &key);

        void purge(const std::filesystem::path &rel_path) const;

        void purge(const std::shared_ptr<vh::fs::model::file::Trashed> &f) const;

        void removeRemotely(const Remote &remote, const std::filesystem::path &rel_path) const;

        void removeRemotely(const Remote &remote, const std::shared_ptr<vh::fs::model::file::Trashed> &f) const;

        // DELETE of one object as Vaulthalla's own write; rel_path names the file whose derived artifacts go with it.
        void removeRemoteKey(const Remote &remote, const std::string &key, const std::filesystem::path &rel_path) const;

        void upload(const Remote &remote, const std::shared_ptr<vh::fs::model::File> &f) const;
        [[nodiscard]] static uint64_t uploadPutRequests(uint64_t storedSize, bool encryptedUpstream);
        [[nodiscard]] uint64_t uploadPutRequests(const std::shared_ptr<vh::fs::model::File> &f) const;
        // Recover a transparent upload whose recorded version is absent from the cached remote index.
        [[nodiscard]] bool matchesPublishedUpload(const Remote &remote, const std::shared_ptr<vh::fs::model::File> &f,
                                                  const std::string &expectedETag) const;

        void upload(const Remote &remote, const std::shared_ptr<vh::fs::model::File> &f,
                    const std::vector<uint8_t> &buffer, bool isCiphertext = true) const;

        std::shared_ptr<vh::fs::model::File> uploadBufferObject(const Remote &remote,
            const std::filesystem::path &rel_path,
            const std::vector<uint8_t> &plaintext,
            std::optional<std::string> contentHash = std::nullopt) const;

        std::shared_ptr<vh::fs::model::File> downloadFile(const Remote &remote, const std::filesystem::path &rel_path);
        std::shared_ptr<vh::fs::model::File> downloadFile(const Remote &remote,
                                                          const std::shared_ptr<vh::fs::model::File> &remoteFile);

        std::vector<uint8_t> downloadToBuffer(const Remote &remote, const std::filesystem::path &rel_path) const;
        [[nodiscard]] std::vector<uint8_t> decryptRemotePayload(const Remote &remote,
            const std::filesystem::path &rel_path,
            const std::vector<uint8_t> &payload,
            const std::shared_ptr<vh::fs::model::File> &remoteFile = nullptr) const;

        [[nodiscard]] std::vector<uint8_t> decryptRemotePayload(const Remote &remote,
            const std::filesystem::path &rel_path,
            const std::vector<uint8_t> &payload,
            const std::shared_ptr<vh::fs::model::File> &remoteFile,
            RemoteEncryptionResolveOptions options) const;

        // Records a remote object as a local row without a local copy; returns the row as written.
        std::shared_ptr<vh::fs::model::File> indexAndDeleteFile(const Remote &remote,
                                                                const std::shared_ptr<vh::fs::model::File> &remoteFile);

        // Writes the KEV1 envelopes still missing for the key versions this engine holds (vault/RecoveryEnvelopes.hpp;
        // no request when the vault has no usable recovery recipient) and, when it wrote any, requests a manifest
        // publish. Returns how many it wrote; throws on a failed PUT. Run at the start of every sync pass.
        unsigned ensureRecoveryEnvelopes(const Remote &remote) const;

        // ---- bucket layout migration path_v0 -> opaque_v1 (vault/LayoutMigration.hpp, #373) ------------------------
        // One re-sealed object PUT to `key` (o/<uid>) from the sealed file at `source` (size bytes): no metadata, no
        // content headers (spec 01 §4.3) whatever the vault's current layout, multipart with partSizeFor above the
        // threshold, as Vaulthalla's own write (event write intent, and the recovery hook records the version with
        // `generation`'s IV, key version, hash and plaintext size). Returns what the provider stored.
        s3::PutOutcome putMigratedObject(const Remote &remote, const std::string &key,
                                         const std::filesystem::path &source, uint64_t size,
                                         const std::shared_ptr<vh::fs::model::File> &generation) const;
        // A DELETE of `key` (o/<uid>) as Vaulthalla's own write: a delete marker in that object's history, where the
        // legacy key's history had one.
        void deleteMigratedObject(const Remote &remote, const std::string &key) const;
        // After the cutover transaction committed: the vault's layout in memory and the controller's request rules
        // follow the database (opaque_v1 from here on).
        void adoptStorageLayout(vault::model::StorageLayout layout);

        // Why this indexed object's body can't be downloaded now (it is archived), or nullopt. Decided from the index
        // where that is enough; one metered HEAD for an object whose restore was requested and for an
        // Intelligent-Tiering one, whose answer the index then keeps.
        [[nodiscard]] std::optional<ContentArchived> selectedDownloadBlocked(const Remote &remote,
            const std::shared_ptr<vh::fs::model::File>& remoteFile) const;
        // The first of these files that is held only in the bucket and archived there, or nullopt: asked before a
        // download of many files starts, which could only break off at it, and for a HEAD, which reads nothing. Files the
        // index has in an immediate class cost nothing; each other one costs a HEAD, as its restore may have finished
        // or expired since.
        [[nodiscard]] std::optional<ContentArchived> firstArchived(
            const std::vector<std::shared_ptr<vh::fs::model::File>>& files) const;
        // Records what the provider said about an object's restore on its index row (a failure is only logged).
        void noteArchiveState(const Remote &remote, const std::string &objectKey,
                              const s3::archive::Status &status) const;

        std::vector<std::shared_ptr<vh::fs::model::Directory> > extractDirectories(
            const std::vector<std::shared_ptr<vh::fs::model::File> > &files) const;

        [[nodiscard]] bool remoteFileIsEncrypted(const Remote &remote, const std::filesystem::path &rel_path) const;

        std::optional<std::pair<std::string, unsigned int> > getRemoteIVBase64AndVersion(const Remote &remote,
            const std::filesystem::path &rel_path) const;

        std::shared_ptr<sync::model::RemotePolicy> remote_policy() const;

        // On the only remote (made when the engine was built without a vault); Remote has the same for one of several.
        void setS3ControllerForTesting(std::shared_ptr<s3::Controller> controller);
        void setS3ProviderProfileForTesting(s3::provider::ProfilePtr profile);

        // Fetches a remote-only file's object once and keeps it as the local *ciphertext* copy at f->backing_path
        // (never plaintext on disk). Price-preflighted (RemoteFetchGate) before any body is fetched, metered and
        // capped (one HEAD, one GET, exactly the object's bytes), bound to the HEAD's ETag with If-Match, and
        // authenticated (whole GCM message) before the copy becomes visible. An object stored in plaintext
        // (encrypt_upstream off) is sealed on the fly under a fresh IV, recorded in the files row by
        // compare-and-set before the copy is linked in. Concurrent callers for one file share a single fetch.
        // Returns the file as it now reads locally (IV and key version of the stored copy). Throws ContentUnavailable
        // (refused by a budget, archived, missing or changed remotely, or the row changed meanwhile), IntegrityError
        // (the object failed authentication: nothing is kept), or std::runtime_error/std::system_error.
        // The copy stays local afterwards: the Cache strategy has no eviction yet.
        std::shared_ptr<vh::fs::model::File> hydrate(const std::shared_ptr<vh::fs::model::File> &f) const;

        // Key salvage (ops::vault_keys): the whole sealed object at `objectKey` (sealed under `keyVersion`, `ivB64`),
        // in memory, through the metered remote-read path: price preflight (`operation`, one HEAD + one GET + the
        // object's bytes), a usage capture with those caps, the HEAD (which must still name that key version and IV),
        // then one GET with If-Match on its ETag. Nothing is written anywhere. Throws ContentUnavailable when the read
        // was refused (price budget or request caps) or the object is missing, archived or changed.
        [[nodiscard]] std::vector<uint8_t> fetchSealedObject(const Remote &remote, const std::string &objectKey,
                                                             uint64_t storedBytes, const std::string &ivB64,
                                                             unsigned int keyVersion,
                                                             const std::string &operation) const;

        // One metered HEAD of the file at rel_path (objectKeyForPath); nullopt when the object does not exist.
        [[nodiscard]] std::optional<Remote::ObjectHead> headRemoteObject(
            const Remote &remote, const std::filesystem::path &rel_path) const;
        // Like headRemoteObject, but nullopt only for a confirmed absence (404): a refused or failed HEAD throws, so
        // an outage can never read as a deletion.
        [[nodiscard]] std::optional<Remote::ObjectHead> headRemoteObjectStrict(
            const Remote &remote, const std::filesystem::path &rel_path) const;
        // Sync conflict resolution and previews (#187). One metered GET of the object (If-Match `ifMatch` when
        // given: ConditionalRequestFailed when it changed), aborted past `maxBytes`, decrypted (authenticated) with
        // the object's own encryption metadata exactly like a sync download. Returns the plaintext.
        [[nodiscard]] std::vector<uint8_t> fetchRemotePlaintext(const Remote &remote,
                                                                const std::shared_ptr<vh::fs::model::File> &remoteFile,
                                                                const std::optional<std::string> &ifMatch,
                                                                std::optional<uint64_t> maxBytes) const;
        // Writes a downloaded object's plaintext as the file's content, as a sync download does, but only while the
        // local copy is still generation `expectedSourceId` (fs::ContentConflict otherwise).
        std::shared_ptr<vh::fs::model::File> replaceLocalContent(const std::filesystem::path &rel_path,
                                                                 const std::vector<uint8_t> &plaintext,
                                                                 const std::string &expectedSourceId);

        // Local versioning's upstream backlog (storage/CloudEngineBacklog.cpp): PUTs one retained generation at `key`
        // with that generation's OWN metadata (vh-iv, vh-key-version, content-hash, vh-encrypted), never the file's
        // current one. `blob` holds its sealed bytes; a vault that doesn't encrypt upstream gets the plaintext,
        // decrypted in memory with the generation's (possibly retired) key. Goes through noteOwnWrite/done(), so the
        // recovery hook records the version. Returns the provider's version id (nullopt: the bucket kept none).
        // Throws ContentUnavailable (blob or key version gone) or IntegrityError (blob fails authentication) for
        // local problems, anything else for the request.
        std::optional<std::string> uploadGeneration(const Remote &remote, const std::filesystem::path &key,
                                                    const std::filesystem::path &blob,
                                                    const db::query::recovery::GenerationRow &generation) const;

        // Price preflight for remote reads (default: priceBudgetRemoteFetchGate).
        void setRemoteFetchGate(RemoteFetchGate gate);
        // Per-reader request caps for the opt-in ranged reader.
        void setRangedReadLimits(const RangedReadLimits &limits);
        [[nodiscard]] const RangedReadLimits &rangedReadLimits() const { return rangedLimits_; }
        // Test seam for the files-row compare-and-set a hydrate needs when the stored IV changes.
        void setHydrateCatalogCommitForTesting(HydrateCatalogCommit commit);

        // ---- file recovery: provider object versions (CloudEngineRestore.cpp; .claude/context/recovery.md) ------------
        // CopyObject of sourceKey@versionId onto destKey (directive COPY, the vault's storage class,
        // x-amz-copy-source-if-match sourceEtag) as Vaulthalla's own write: a write intent with the object's size while
        // an event subscription is active, and recovery::hooks::afterUpstreamWrite with `generation` (the restored
        // generation's IV, key version, hash and plaintext size) once it succeeded. Throws what copyObjectVersion
        // throws (ObjectTooLargeForCopy before anything is sent).
        s3::CopyResult copyObjectVersionAsOwnWrite(const Remote &remote, const std::string &sourceKey,
                                                   const std::string &versionId, const std::string &destKey,
                                                   uint64_t objectSize, const std::string &sourceEtag,
                                                   const std::shared_ptr<vh::fs::model::File> &generation) const;
        // CopyObject of the file's current object onto itself with the storage class of contentTierFor(generation->path),
        // as Vaulthalla's own write (ops::fs::tier::apply): `generation` is what the object holds, `ifMatchEtag` the ETag
        // it must still have. Throws what s3::Controller::rewriteObject throws, and remote_access::Restricted.
        s3::CopyResult rewriteForTier(const Remote &remote, const std::shared_ptr<vh::fs::model::File> &generation,
                                      uint64_t objectSize, const std::string &ifMatchEtag) const;

    protected:
        // Remote-only file: preview.media.remote (ReaderOptions::remote) hydrate (default) | ranged | off.
        [[nodiscard]] std::unique_ptr<PlaintextReader> openMissingReader(
            const std::shared_ptr<vh::fs::model::File> &f, const ReaderOptions &options) const override;

    private:
        [[nodiscard]] std::shared_ptr<vh::fs::model::File> hydrateNow(
            const Remote &remote, const std::shared_ptr<vh::fs::model::File> &f) const;
        [[nodiscard]] std::unique_ptr<PlaintextReader> openRangedReader(const Remote &remote,
            const std::shared_ptr<vh::fs::model::File> &f) const;
        [[nodiscard]] std::unique_ptr<RemoteFetchReservation> reserveRemoteFetch(const RemoteFetchRequest &request) const;

        struct RemoteEncryptionContext {
            bool encrypted{};
            std::optional<std::pair<std::string, unsigned int>> payload;
        };

        std::vector<std::unique_ptr<Remote>> remotes_;

        RemoteFetchGate fetchGate_;
        HydrateCatalogCommit catalogCommit_;
        RangedReadLimits rangedLimits_;
        // One in-flight hydrate per backing path; waiters share its outcome.
        mutable std::mutex hydrateMutex_;
        mutable std::unordered_map<std::string, std::shared_future<std::shared_ptr<vh::fs::model::File>>> hydrating_;
        // Recent failures (by backing path + row IV + remote): a tampered, mismatched or refused object is not fetched
        // from that remote again on every request; it is retried after kHydrateFailureBackoff or as soon as the row
        // changes.
        struct HydrateFailure {
            std::chrono::steady_clock::time_point at;
            std::exception_ptr error;
            vault::model::RemoteRef remote;
            std::string object_key;   // noteArchiveState forgets it when the object's restore state is learned
        };
        mutable std::unordered_map<std::string, HydrateFailure> hydrateFailures_;
        // What an upload of a content object sends: the provider's mutation and, except under opaque_v1, the file's
        // x-amz-meta-* (opaque_v1 sends none, spec 01 §4.3).
        [[nodiscard]] s3::RequestOptions uploadOptionsFor(const Remote &remote,
                                                          s3::provider::RequestOperation operation,
                                                          const std::shared_ptr<vh::fs::model::File> &f) const;
        // One content object PUT (single request below the multipart threshold, else multipart with the adaptive
        // part size, storage/ObjectKeys.hpp partSizeFor). opaque_v1 records the PUT's ETag and version id on f, for
        // the index row and the manifest's object reference.
        void putContent(const Remote &remote, const std::string &key, const std::shared_ptr<vh::fs::model::File> &f,
                        const std::filesystem::path &source, uint64_t size) const;
        void putContent(const Remote &remote, const std::string &key, const std::shared_ptr<vh::fs::model::File> &f,
                        const std::vector<uint8_t> &bytes) const;
        void putPlaintext(const Remote &remote, const std::string &key, const std::shared_ptr<vh::fs::model::File> &f,
                          PlaintextReader &source) const;
        // opaque_v1 reads (spec 01 §4.4, 03 §4.4): the sealed bytes of the file's object opened against this vault and
        // the file's uid (mandatory), and the generation and key version the row records when it records one; a row
        // without one (indexed from a listing) learns them from the authenticated header.
        [[nodiscard]] std::vector<uint8_t> openOpaqueObject(const std::vector<uint8_t> &sealed,
                                                            const std::shared_ptr<vh::fs::model::File> &f) const;
        // opaque_v1: the generation and key version an o/<uid> object's header names (one ranged GET of the 120-byte
        // header, authenticated against this vault and the uid). Throws IntegrityError when it doesn't authenticate.
        [[nodiscard]] std::pair<std::string, unsigned int> opaqueObjectGeneration(
            const Remote &remote, const crypto::id::ObjectUid &uid) const;
        // opaque_v1: what goes up as o/<uid> must be readable as o/<uid>: its header (the first 120 bytes) must
        // authenticate as this vault's, this generation's and this file's (storage::IntegrityError otherwise, before
        // any request).
        void requireOpaqueHeader(std::span<const uint8_t> sealed, const vh::fs::model::File &f) const;

        std::unordered_map<std::string, std::string> getMetaMapFromFile(
            const std::shared_ptr<vh::fs::model::File> &f) const;

        std::shared_ptr<vh::fs::model::File> downloadFileWithRemoteMetadata(const Remote &remote,
            const std::filesystem::path &rel_path,
            const std::shared_ptr<vh::fs::model::File> &remoteFile);

        [[nodiscard]] RemoteEncryptionContext resolveRemoteEncryptionContext(const Remote &remote,
            const std::filesystem::path &rel_path,
            const std::shared_ptr<vh::fs::model::File> &remoteFile,
            RemoteEncryptionResolveOptions options) const;
    };
} // namespace vh::storage
