#pragma once

#include "protocols/http/Range.hpp"
#include "protocols/s3/Auth.hpp"
#include "protocols/s3/KeyView.hpp"
#include "db/query/s3/Gateway.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/s3/policy/Request.hpp"
#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace vh::protocols::s3 {

struct GatewayAccessContext {
    uint32_t credential_id{};
    std::string access_key;
    std::string scope_mode{"user_access"};
    db::query::s3::GatewayCredential credential;
    bool enforce_budget_for_local_requests{false};
    bool dev_context{false};
};

struct ResolvedBucket {
    std::string bucket_name;
    uint32_t vault_id{};
    std::string mode;
    bool api_exclusive{};
    std::shared_ptr<storage::Engine> engine;
    std::shared_ptr<rbac::identities::User> actor;
    std::optional<GatewayAccessContext> gateway_access;
};

enum class MetadataDirective {
    Copy,
    Replace
};

struct PutObjectOptions {
    std::string content_type{"application/octet-stream"};
    bool content_type_explicit{};
    std::optional<std::string> storage_class;
    std::map<std::string, std::string> metadata;
    MetadataDirective metadata_directive{MetadataDirective::Replace};
    bool multipart{};
    std::optional<uint32_t> part_count;
    std::optional<std::string> etag_override;
};

using ByteRange = protocols::http::range::Spec;

// The bytes of a GET: `length` bytes of `reader` from `offset`, read as the answer is sent and never all at once, so
// an object of any size costs one chunk of memory. `first` holds the leading bytes (at most kFirstBytes), read when the
// object was opened: what can't be read fails there, while the answer can still be an error. Nothing more is read once
// the reader is dropped.
struct ObjectContent {
    static constexpr std::size_t kFirstBytes = 256u * 1024u;

    std::shared_ptr<storage::PlaintextReader> reader;   // unset: `first` is all of it (or there are no bytes)
    uint64_t offset{};
    uint64_t length{};
    std::vector<uint8_t> first;
    // The reader fetches from the vault's bucket as it is read (preview.media.remote: ranged), so the request's
    // upstream usage isn't known before the last byte.
    bool reads_upstream{};

    // Up to out.size() of the bytes from `done` on (0 <= done < length), at least one. Throws what the reader throws,
    // and IntegrityError where the content ends before `length`. The last bytes of a whole object are held back until
    // the reader vouches for all of it (PlaintextReader::requireAuthenticated).
    std::size_t read(uint64_t done, std::span<uint8_t> out) const;
    // All of it, in memory: for a copy's source and for tests. An object is as large as its file.
    [[nodiscard]] std::vector<uint8_t> bytes() const;
};

// What the database says of an object before any byte is read: its state and, where the vault has it, its file.
struct ObjectLookup {
    db::query::s3::ObjectState state;
    std::shared_ptr<fs::model::File> file;
};

struct ObjectBody {
    db::query::s3::ObjectState state;
    std::map<std::string, std::string> metadata;
    ObjectContent content;
    // The size the range was resolved against and Content-Range names: the file's, where there is one.
    uint64_t size_bytes{};
    std::optional<std::pair<uint64_t, uint64_t>> content_range;

    [[nodiscard]] std::vector<uint8_t> bytes() const { return content.bytes(); }
};

// A vault file's object body (whole, or one resolved range).
struct FileObjectBody {
    ObjectContent content;
    std::optional<std::pair<uint64_t, uint64_t>> content_range;

    [[nodiscard]] std::vector<uint8_t> bytes() const { return content.bytes(); }
};

struct BucketEmptyResult {
    bool empty{true};
    uint64_t gateway_objects{};
    uint64_t fs_entries{};
    uint64_t remote_index_objects{};
    uint64_t active_tombstones{};
    std::vector<std::string> reasons;
};

class ObjectStore {
public:
    std::vector<db::query::s3::BucketBinding> listBuckets(const AuthContext& auth) const;
    std::vector<db::query::s3::BucketBinding> listBuckets(const std::shared_ptr<rbac::identities::User>& actor) const;
    ResolvedBucket resolveBucket(const std::string& bucket, const AuthContext& auth) const;
    ResolvedBucket resolveBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor) const;
    ResolvedBucket headBucket(const std::string& bucket, const AuthContext& auth) const;
    ResolvedBucket headBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor) const;
    // A gateway CreateBucket. Where the bucket's vault lives follows the credential's upstream profile, or the profile
    // the request names with `locationConstraint` or its signing region (ops::s3_gateway::profileForCreate); with
    // none, a local vault. An existing bucket answers as HeadBucket does.
    ResolvedBucket createBucket(const std::string& bucket, const AuthContext& auth,
                                const std::string& mode = "local",
                                uintmax_t quotaBytes = 0,
                                const std::string& locationConstraint = {}) const;
    ResolvedBucket createBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor,
                                const std::string& mode = "local",
                                uintmax_t quotaBytes = 0) const;
    ResolvedBucket createBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor,
                                uint32_t ownerUserId,
                                const std::string& mode = "local",
                                uintmax_t quotaBytes = 0) const;
    void deleteBucket(const std::string& bucket, const AuthContext& auth) const;
    void deleteBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor) const;

    // A page of the keys the request sees (KeyView): hidden ones are not there. AccessDenied when it may not list the
    // vault's root.
    db::query::s3::ObjectListResult listObjects(const ResolvedBucket& bucket,
                                                const db::query::s3::ObjectListParams& params) const;
    // Which keys the request sees: by its principal's rules in the vault and, where the gateway key has a role of its
    // own, by that role's. AccessDenied when it may not list the vault's root.
    static KeyView viewOf(const ResolvedBucket& bucket);
    db::query::s3::ObjectListResult listObjectsFromVaulthallaMetadata(
        const ResolvedBucket& bucket,
        const db::query::s3::ObjectListParams& params) const;
    BucketEmptyResult bucketIsEmpty(const ResolvedBucket& bucket) const;
    bool remoteIndexStale(const ResolvedBucket& bucket) const;
    db::query::s3::ObjectState headObject(const ResolvedBucket& bucket, const std::string& key) const;
    // What a GET decides on before it reads: headObject and the GetObject check, plus the file's row, with one read
    // of each from the database. A media player sends a ranged GET every few megabytes.
    ObjectLookup lookupObject(const ResolvedBucket& bucket, const std::string& key) const;
    // What the bucket holds besides the vault's files and the gateway's directory markers (db::query::s3::ObjectState):
    // the objects only its provider has, where the provider's keys are paths; nothing more for an opaque_v1 vault.
    static db::query::s3::Gateway::Upstream upstreamOf(const ResolvedBucket& bucket);
    // The object opened for reading (see ObjectContent). The three-argument form looks it up first.
    ObjectBody getObject(const ResolvedBucket& bucket, const std::string& key, ObjectLookup lookup,
                         std::optional<ByteRange> range = std::nullopt) const;
    ObjectBody getObject(const ResolvedBucket& bucket, const std::string& key,
                         std::optional<ByteRange> range = std::nullopt) const;
    db::query::s3::ObjectState putObject(const ResolvedBucket& bucket, const std::string& key,
                                         const std::vector<uint8_t>& body,
                                         const PutObjectOptions& options = {}) const;
    // Seals `source` (a streamed request body's scratch file, or a completed multipart upload's sealed parts) into the
    // object. Without options.etag_override the ETag is the MD5 of the source, read once more.
    db::query::s3::ObjectState putObjectFromSource(const ResolvedBucket& bucket, const std::string& key,
                                                   const fs::PlaintextSource& source,
                                                   const PutObjectOptions& options = {}) const;
    db::query::s3::ObjectState copyObject(const ResolvedBucket& sourceBucket, const std::string& sourceKey,
                                          const ResolvedBucket& destBucket, const std::string& destKey,
                                          const PutObjectOptions& options = {}) const;
    void deleteObject(const ResolvedBucket& bucket, const std::string& key) const;
    std::vector<std::pair<std::string, std::optional<std::string>>> deleteObjects(
        const ResolvedBucket& bucket,
        const std::vector<std::string>& keys) const;

    static std::filesystem::path keyToVaultPath(const std::string& key);
    static std::string vaultPathToKey(const std::filesystem::path& path);
    static std::string md5Hex(const std::vector<uint8_t>& bytes);
    static std::string multipartEtag(const std::vector<std::vector<uint8_t>>& partMd5s);

    void purgeLocalObjectState(const std::shared_ptr<storage::Engine>& engine,
                               const std::filesystem::path& vaultPath,
                               uint32_t actorUserId) const;
    void requireObjectPermission(const ResolvedBucket& bucket,
                                 const std::string& key,
                                 rbac::permission::vault::FilesystemAction action) const;
    void requireS3Permission(const ResolvedBucket& bucket,
                             const AuthContext& auth,
                             rbac::s3::policy::S3Action action,
                             const std::string& key = {}) const;
    void requireBucketPermission(const ResolvedBucket& bucket,
                                 rbac::permission::vault::FilesystemAction action) const;
    void requireBucketRbacPermission(const ResolvedBucket& bucket,
                                     rbac::permission::vault::FilesystemAction action) const;
    static bool credentialAllows(const AuthContext& auth,
                                 uint32_t vaultId,
                                 rbac::permission::vault::FilesystemAction action);
    static bool credentialAllowsAdmin(const ResolvedBucket& bucket);
    static bool isRemoteBacked(const ResolvedBucket& bucket);
    // Opens a vault file's body through Engine::openPlaintextReader: its local ciphertext copy when there is one
    // (a cloud vault's local copy costs no upstream GET), a remote-only file per preview.media.remote (hydrate by
    // default, which downloads it here). Only the leading bytes are read; a range covers only its own. ContentArchived
    // maps to 403 InvalidObjectState, any other ContentUnavailable to 503 ServiceUnavailable.
    static FileObjectBody openFileObject(const std::shared_ptr<storage::Engine>& engine,
                                         const std::shared_ptr<fs::model::File>& file,
                                         const std::string& key,
                                         std::optional<ByteRange> range);
    static std::shared_ptr<storage::CloudEngine> cloudEngine(const ResolvedBucket& bucket);

private:
    static void requireBucketName(const std::string& bucket);
    static void requireRbacPermission(const ResolvedBucket& bucket, const std::filesystem::path& vaultPath,
                                      rbac::permission::vault::FilesystemAction action);
    static void requirePermission(const ResolvedBucket& bucket, const std::filesystem::path& vaultPath,
                                  rbac::permission::vault::FilesystemAction action);
    static void requireS3Permission(const ResolvedBucket& bucket, const std::filesystem::path& vaultPath,
                                    rbac::s3::policy::S3Action action);
    // The same check for a caller that already knows whether the object exists.
    static void requireS3Permission(const ResolvedBucket& bucket, const std::filesystem::path& vaultPath,
                                    rbac::s3::policy::S3Action action, bool objectExists);
    // A write to a vault held here as another server's copy: 503 ServiceUnavailable (mirror::access).
    static void requireS3Writable(const ResolvedBucket& bucket, rbac::s3::policy::S3Action action);
    static bool isDirectoryMarker(const std::string& key);
    static bool credentialAllows(const GatewayAccessContext& access,
                                 const std::shared_ptr<rbac::identities::User>& principal,
                                 uint32_t vaultId,
                                 rbac::permission::vault::FilesystemAction action);
    static std::map<std::string, std::string> lowerMetadata(const std::map<std::string, std::string>& metadata);
    void ensureParentDirectories(const ResolvedBucket& bucket, const std::filesystem::path& vaultPath) const;
    // Records what a PUT stated about the object it wrote, bound to the file it wrote (nullptr: a directory marker),
    // and answers the object as the bucket now holds it.
    static db::query::s3::ObjectState recordPut(const ResolvedBucket& bucket, const std::string& objectKey,
                                                const std::string& etag, uint64_t size, const PutObjectOptions& options,
                                                const std::shared_ptr<fs::model::File>& file);
};

}
