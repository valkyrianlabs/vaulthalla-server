#include "storage/CloudEngine.hpp"
#include "crypto/SecretKey.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/recovery/Policy.hpp"
#include "recovery/Model.hpp"
#include "vault/EncryptionManager.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/BucketCapability.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/model/Directory.hpp"
#include "vault/model/S3Vault.hpp"
#include "fs/model/Path.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/identities/User.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/ops/file.hpp"
#include "preview/render/Service.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "concurrency/ThreadPool.hpp"
#include "fs/Filesystem.hpp"
#include "runtime/Deps.hpp"
#include "vault/APIKeyManager.hpp"
#include "config/Registry.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "sync/vault_manifest/Service.hpp"
#include <vl/vaultfmt/manifest/Store.hpp>
#include "vault/RecoveryEnvelopes.hpp"
#include "sync/model/Event.hpp"
#include "storage/s3/provider/Registry.hpp"
#include <vl/vaultfmt/ObjectKeys.hpp>
#include "storage/PlaintextReader.hpp"
#include "storage/RemoteAccess.hpp"
#include "db/query/sync/ObjectIdentity.hpp"
#include "vault/Content.hpp"
#include <vl/vaultfmt/vhf1/Format.hpp>
#include "identities/Manager.hpp"
#include "db/query/upstream/WriteIntent.hpp"
#include "sync/events/Subscriptions.hpp"
#include "recovery/local/Versions.hpp"
#include "db/Transactions.hpp"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <fstream>

using namespace vh::fs;
using namespace vh::fs::model;
using namespace vh::storage;
using namespace vh::vault;
using namespace vh::concurrency;
using namespace vh::config;
using namespace vh::sync::model;
using namespace vh::fs::ops;

static constexpr std::string_view META_VH_ENCRYPTED_FLAG = "vh-encrypted";
static constexpr std::string_view META_VH_IV_FLAG = "vh-iv";
static constexpr std::string_view META_VH_KEY_VERSION_FLAG = "vh-key-version";
static constexpr std::string_view META_CONTENT_HASH_FLAG = "content-hash";
static constexpr std::string_view META_VH_ENCRYPTED = "x-amz-meta-vh-encrypted";
static constexpr std::string_view META_VH_IV = "x-amz-meta-vh-iv";
static constexpr std::string_view META_VH_KEY_VERSION = "x-amz-meta-vh-key-version";
static constexpr std::string_view META_CONTENT_HASH = "x-amz-meta-content-hash";

namespace {
    constexpr int REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS = 3;

    std::optional<std::string> header_value(
        const std::unordered_map<std::string, std::string>& headers,
        const std::string_view name) {
        auto target = std::string(name);
        std::ranges::transform(target, target.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });

        for (const auto& [key, value] : headers) {
            auto normalized = key;
            std::ranges::transform(normalized, normalized.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            if (normalized == target) return value;
        }

        return std::nullopt;
    }

    std::optional<bool> parse_encrypted_flag(std::string value) {
        std::ranges::transform(value, value.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (value == "true" || value == "1") return true;
        if (value == "false" || value == "0") return false;
        return std::nullopt;
    }

    std::optional<std::pair<std::string, unsigned int>> encryption_payload_from_file(
        const std::shared_ptr<File>& file,
        const bool trustFileEncryptionMetadata) {
        if (!trustFileEncryptionMetadata || !file) return std::nullopt;
        if (file->encryption_iv.empty() || file->encrypted_with_key_version == 0) return std::nullopt;
        return std::make_pair(file->encryption_iv, file->encrypted_with_key_version);
    }

    std::optional<std::pair<std::string, unsigned int>> encryption_payload_from_headers(
        const std::unordered_map<std::string, std::string>& headers) {
        std::string iv_b64;
        unsigned int key_version = 0;
        if (const auto iv = header_value(headers, META_VH_IV)) iv_b64 = *iv;
        if (const auto version = header_value(headers, META_VH_KEY_VERSION))
            key_version = std::stoul(*version);
        if (iv_b64.empty() || key_version == 0) return std::nullopt;
        return std::make_pair(iv_b64, key_version);
    }

    fs::path resolvedBackingPath(const CloudEngine& engine, const std::shared_ptr<File>& file) {
        if (!file) throw std::invalid_argument("[CloudStorageEngine] Invalid file");
        if (file->backing_path.is_absolute()) return file->backing_path;
        if (!engine.paths) return file->backing_path;
        return engine.paths->absPath(file->backing_path, PathType::BACKING_ROOT);
    }

    uint64_t uploadPartSize(const uint64_t size, const bool encryptedUpstream) {
        const uint64_t formatPartSize = vl::vaultfmt::keys::partSizeFor(size);
        // Large transparent transfers use fewer requests while keeping the buffer for each part bounded.
        // Encrypted objects retain the format's part sizing for deterministic layout migration ETags.
        return !encryptedUpstream && size >= (uint64_t{1} << 30)
            ? std::max(formatPartSize, uint64_t{64} << 20) : formatPartSize;
    }
}

std::unordered_map<std::string, std::string> CloudEngine::getMetaMapFromFile(const std::shared_ptr<File>& f) const {
    std::unordered_map<std::string, std::string> meta;
    const auto encrypt = s3Vault()->encrypt_upstream;
    meta[std::string(META_VH_ENCRYPTED_FLAG)] = encrypt ? "true" : "false";
    if (f->content_hash) meta[std::string(META_CONTENT_HASH_FLAG)] = *f->content_hash;
    if (encrypt) {
        if (f->encryption_iv.empty() || f->encrypted_with_key_version == 0)
            throw std::runtime_error("[CloudStorageEngine] Missing encryption metadata for upload: " + f->path.string());
        meta[std::string(META_VH_KEY_VERSION_FLAG)] = std::to_string(f->encrypted_with_key_version);
        meta[std::string(META_VH_IV_FLAG)] = f->encryption_iv;
    }

    return meta;
}

CloudEngine::CloudEngine(const std::shared_ptr<vh::vault::model::S3Vault>& vault)
    : Engine(vault),
      key_(runtime::Deps::get().apiKeyManager->getAPIKey(vault->api_key_id)),
      s3Provider_(std::make_shared<s3::Controller>(key_, vault->bucket)) {
    resolveS3ProviderConfiguration();
    s3Provider_->setUsageRemote(remote());   // feeds the local usage ledger (recovery cost estimates)
    applyLayoutPolicy();
    remote_access::refresh(vault->id);       // the access gate as the database says (storage/RemoteAccess.hpp)
}

CloudEngine::CloudEngine(const std::shared_ptr<vh::vault::model::S3Vault>& vault, std::shared_ptr<s3::Controller> s3Provider)
    : Engine(vault),
      key_(runtime::Deps::get().apiKeyManager->getAPIKey(vault->api_key_id)),
      s3Provider_(std::move(s3Provider)) {
    resolveS3ProviderConfiguration();
    if (s3Provider_ && vault) s3Provider_->setUsageRemote(remote());
    applyLayoutPolicy();
    if (vault) remote_access::refresh(vault->id);
}

uint64_t CloudEngine::uploadPutRequests(const uint64_t storedSize, const bool encryptedUpstream) {
    if (storedSize < s3::Controller::MIN_PART_SIZE) return 1;
    return vl::vaultfmt::keys::partCountFor(storedSize, uploadPartSize(storedSize, encryptedUpstream)) + 2;
}

uint64_t CloudEngine::uploadPutRequests(const std::shared_ptr<File>& f) const {
    if (!s3Vault()->encrypt_upstream) return uploadPutRequests(f->size_bytes, false);
    std::error_code error;
    const auto backingSize = fs::file_size(resolvedBackingPath(*this, f), error);
    const auto storedSize = error || backingSize == 0 ? vh::vault::content::newSealedSize(f->size_bytes) : backingSize;
    return uploadPutRequests(storedSize, true);
}

void CloudEngine::upload(const std::shared_ptr<File>& f) const {
    remote_access::requireWrite(vault->id, "upload");
    const auto backingPath = resolvedBackingPath(*this, f);
    if (!fs::exists(backingPath) || !fs::is_regular_file(backingPath))
        throw std::runtime_error("[CloudStorageEngine] Invalid file: " + f->path.string());

    const fs::path s3Key = objectKeyOf(*f);
    const auto backingSize = fs::file_size(backingPath);

    if (!s3Vault()->encrypt_upstream) {
        if (backingSize == 0 && f->size_bytes == 0) {
            putContent(s3Key, f, std::vector<uint8_t>{});
            return;
        }
        if (f->encryption_iv.empty())
            throw IntegrityError("Missing encryption metadata for local upload");
        auto snapshot = std::make_shared<File>(*f);
        snapshot->backing_path = backingPath;
        auto reader = openLocalReader(snapshot, {.integrity = IntegrityPolicy::Strict});
        putPlaintext(s3Key, f, *reader);
        return;
    }

    if (backingSize == 0) {
        if (!encryptionManager)
            throw std::runtime_error("[CloudStorageEngine] Encryption manager unavailable for empty encrypted upload");
        const auto ciphertext = encryptionManager->encrypt({}, f);
        if (opaqueLayout()) requireOpaqueHeader(ciphertext, *f);
        putContent(s3Key, f, ciphertext);
        return;
    }

    if (!f->content_hash) f->content_hash = db::query::fs::File::getContentHash(vault->id, f->path);
    if (opaqueLayout()) {
        std::vector<uint8_t> header(std::min<uint64_t>(backingSize, vl::vaultfmt::vhf1::kHeaderSize));
        if (std::ifstream in(backingPath, std::ios::binary);
            !in.read(reinterpret_cast<char*>(header.data()), static_cast<std::streamsize>(header.size())))
            throw std::runtime_error("[CloudStorageEngine] Could not read the sealed header of " + s3Key.string());
        requireOpaqueHeader(header, *f);
    }
    putContent(s3Key, f, backingPath, backingSize);
}

void CloudEngine::upload(const std::shared_ptr<File>& f, const std::vector<uint8_t>& buffer, const bool isCiphertext) const {
    remote_access::requireWrite(vault->id, "upload");
    if (buffer.empty()) throw std::invalid_argument("[CloudStorageEngine] Buffer for upload cannot be empty");
    if (!f) throw std::invalid_argument("[CloudStorageEngine] Invalid file or buffer for upload");

    if (!s3Vault()->encrypt_upstream) {
        const auto key = objectKeyOf(*f);
        if (isCiphertext) putContent(key, f, decrypt(f, buffer));
        else putContent(key, f, buffer);
        return;
    }

    if (opaqueLayout()) requireOpaqueHeader(buffer, *f);
    putContent(objectKeyOf(*f), f, buffer);
}

s3::RequestOptions CloudEngine::uploadOptionsFor(const s3::provider::RequestOperation operation,
                                                 const std::shared_ptr<File>& f) const {
    auto options = requestOptionsFor(operation, objectKeyOf(*f), f->path);
    if (!opaqueLayout()) options.metadata = getMetaMapFromFile(f);
    else if (f->encryption_iv.empty() || f->encrypted_with_key_version == 0)
        // Nothing of it goes on the object (its header carries the generation), but nothing unsealed goes up either.
        throw std::runtime_error("[CloudStorageEngine] Missing encryption metadata for upload: " + objectKeyOf(*f));
    return options;
}

namespace {
    // What the PUT stored, for the index row and the manifest's object reference (spec 03 §3.3).
    void recordStoredObject(const std::shared_ptr<File>& f) {
        const auto outcome = s3::Controller::lastPutOutcome();
        f->remote_etag = outcome.etag.empty() ? std::nullopt : std::make_optional(outcome.etag);
        f->remote_version_id = outcome.version_id && *outcome.version_id != "null" ? outcome.version_id : std::nullopt;
    }
}

bool CloudEngine::matchesPublishedUpload(const std::shared_ptr<File>& f, const std::string& expectedETag) const {
    if (s3Vault()->encrypt_upstream || expectedETag.empty() || !f->content_hash) return false;
    const auto head = s3Provider_->getHeadObject(objectKeyOf(*f));
    if (!head || header_value(*head, "ETag") != expectedETag ||
        header_value(*head, "Content-Length") != std::to_string(f->size_bytes) ||
        header_value(*head, META_CONTENT_HASH) != f->content_hash ||
        header_value(*head, META_VH_ENCRYPTED) != "false")
        return false;
    f->remote_etag = expectedETag;
    f->remote_version_id = header_value(*head, "x-amz-version-id");
    return true;
}

void CloudEngine::putContent(const std::string& key, const std::shared_ptr<File>& f, const fs::path& source,
                             const uint64_t size) const {
    const bool single = size < s3::Controller::MIN_PART_SIZE;
    const auto options = uploadOptionsFor(single ? s3::provider::RequestOperation::PutObject
                                                 : s3::provider::RequestOperation::CreateMultipartUpload, f);
    auto own = noteOwnWrite(key, false, size, f);
    if (single) s3Provider_->uploadObjectWithMetadata(key, source, options);
    else s3Provider_->uploadLargeObject(key, source, uploadPartSize(size, s3Vault()->encrypt_upstream), options);
    own.done();
    if (opaqueLayout()) recordStoredObject(f);
}

void CloudEngine::putContent(const std::string& key, const std::shared_ptr<File>& f,
                             const std::vector<uint8_t>& bytes) const {
    const bool single = bytes.size() < s3::Controller::MIN_PART_SIZE;
    const auto options = uploadOptionsFor(single ? s3::provider::RequestOperation::PutObject
                                                 : s3::provider::RequestOperation::CreateMultipartUpload, f);
    auto own = noteOwnWrite(key, false, bytes.size(), f);
    if (single) s3Provider_->uploadBufferWithMetadata(key, bytes, options);
    else s3Provider_->uploadLargeObject(key, bytes, uploadPartSize(bytes.size(), s3Vault()->encrypt_upstream), options);
    own.done();
    if (opaqueLayout() || !s3Vault()->encrypt_upstream) recordStoredObject(f);
}

void CloudEngine::putPlaintext(const std::string& key, const std::shared_ptr<File>& f, PlaintextReader& source) const {
    const auto size = source.size();
    if (size != f->size_bytes) throw IntegrityError("Upload source size does not match the vault entry");
    if (size < s3::Controller::MIN_PART_SIZE) {
        putContent(key, f, source.readAllAuthenticated(s3::Controller::MIN_PART_SIZE));
        return;
    }

    const auto options = uploadOptionsFor(s3::provider::RequestOperation::CreateMultipartUpload, f);
    auto own = noteOwnWrite(key, false, size, f);
    s3Provider_->uploadMultipart(key, size, uploadPartSize(size, false), options,
                                 [&source, size](const uint64_t offset, const std::span<uint8_t> out) {
        const auto count = source.read(offset, out);
        if (count == out.size() && offset + count == size) source.requireAuthenticated();
        return count;
    });
    own.done();
    recordStoredObject(f);
}

std::shared_ptr<File> CloudEngine::uploadBufferObject(
    const fs::path& rel_path,
    const std::vector<uint8_t>& plaintext,
    std::optional<std::string> contentHash) const {
    auto file = std::make_shared<File>();
    file->vault_id = vault ? vault->id : 0;
    file->path = makeAbsolute(rel_path);
    file->name = file->path.filename();
    file->size_bytes = plaintext.size();
    file->content_hash = std::move(contentHash);
    file->created_at = file->updated_at = std::time(nullptr);
    file->remote_storage_class = writeStorageClass(file->path);
    if (opaqueLayout()) file->object_uid = crypto::id::newObjectUid();   // a new file: its own object

    std::vector<uint8_t> payload;
    if (s3Vault()->encrypt_upstream) {
        if (!encryptionManager)
            throw std::runtime_error("[CloudStorageEngine] Encryption manager unavailable for buffer upload");
        payload = encryptionManager->encrypt(plaintext, file);
        file->remote_encrypted = true;
    } else {
        payload = plaintext;
        file->remote_encrypted = false;
        file->encryption_iv.clear();
        file->encrypted_with_key_version = 0;
    }

    const auto s3Key = objectKeyOf(*file);
    const bool single = payload.size() < s3::Controller::MIN_PART_SIZE;
    const auto options = uploadOptionsFor(single ? s3::provider::RequestOperation::PutObject
                                                 : s3::provider::RequestOperation::CreateMultipartUpload, file);
    auto own = noteOwnWrite(s3Key, false, payload.size());
    if (single) s3Provider_->uploadBufferWithMetadata(s3Key, payload, options);
    else s3Provider_->uploadLargeObject(s3Key, payload, uploadPartSize(payload.size(), s3Vault()->encrypt_upstream), options);
    own.done();
    if (opaqueLayout()) recordStoredObject(file);

    return file;
}

std::vector<uint8_t> CloudEngine::downloadToBuffer(const fs::path& rel_path) const {
    std::vector<uint8_t> buffer;
    s3Provider_->downloadToBuffer(objectKeyForPath(rel_path), buffer);
    return buffer;
}

std::vector<uint8_t> CloudEngine::decryptRemotePayload(
    const fs::path& rel_path,
    const std::vector<uint8_t>& payload,
    const std::shared_ptr<File>& remoteFile) const {
    return decryptRemotePayload(rel_path, payload, remoteFile, RemoteEncryptionResolveOptions{});
}

std::vector<uint8_t> CloudEngine::decryptRemotePayload(
    const fs::path& rel_path,
    const std::vector<uint8_t>& payload,
    const std::shared_ptr<File>& remoteFile,
    const RemoteEncryptionResolveOptions options) const {
    if (opaqueLayout()) {
        // Every object is sealed and carries no metadata (spec 01 §4.3): it is opened against this vault and the
        // file's uid, with the generation the remote row records (trusted) or else the one its header names. The
        // local row's generation describes the local copy, never the object, so it is not used.
        std::shared_ptr<File> bound;
        if (remoteFile && remoteFile->object_uid) {
            bound = std::make_shared<File>(*remoteFile);
            if (!options.trust_file_encryption_metadata) {
                bound->encryption_iv.clear();
                bound->encrypted_with_key_version = 0;
            }
        } else if (const auto uid = db::query::sync::ObjectIdentity::uidAtPath(vault->id, makeAbsolute(rel_path))) {
            bound = std::make_shared<File>();
            bound->object_uid = uid;
        }
        if (!bound) throw IntegrityError("[CloudStorageEngine] no file names this object; it is not read");
        return openOpaqueObject(payload, bound);
    }
    const auto context = resolveRemoteEncryptionContext(rel_path, remoteFile, options);
    if (!context.encrypted) return payload;
    if (!context.payload)
        throw std::runtime_error("[CloudStorageEngine] No IV found for encrypted file: " + rel_path.string());

    const auto& [iv_b64, key_version] = *context.payload;
    return encryptionManager->decrypt(payload, iv_b64, key_version);
}

std::shared_ptr<File> CloudEngine::downloadFile(const fs::path& rel_path) {
    return downloadFileWithRemoteMetadata(rel_path, nullptr);
}

std::shared_ptr<File> CloudEngine::downloadFile(const std::shared_ptr<File>& remoteFile) {
    if (!remoteFile) throw std::invalid_argument("[CloudStorageEngine] Cannot download null remote file");
    return downloadFileWithRemoteMetadata(remoteFile->path, remoteFile);
}

std::shared_ptr<File> CloudEngine::downloadFileWithRemoteMetadata(
    const fs::path& rel_path,
    const std::shared_ptr<File>& remoteFile) {
    std::vector<uint8_t> buffer;
    if (opaqueLayout() && remoteFile && remoteFile->object_uid)
        s3Provider_->downloadToBuffer(vl::vaultfmt::keys::contentKey(*remoteFile->object_uid), buffer);
    else buffer = downloadToBuffer(rel_path);

    buffer = decryptRemotePayload(
        rel_path,
        buffer,
        remoteFile,
        remoteFile
            ? RemoteEncryptionResolveOptions{true, true}
            : RemoteEncryptionResolveOptions{});

    const auto owner = vh::identities::manager().user(vault->owner_id);
    if (!owner) throw std::runtime_error("[CloudStorageEngine] Vault owner not found for file creation");

    // opaque_v1: the row dates the content (the manifest's mtime, set by the apply or the restore); fetching it keeps
    // that date. path_v0 records none: the download's time.
    std::optional<std::time_t> mtime;
    if (opaqueLayout())
        if (const auto row = db::query::fs::File::getFileByPath(vault->id, makeAbsolute(rel_path))) mtime = row->updated_at;

    const auto f = Filesystem::createFile({
            .path = makeAbsolute(rel_path),
            .fuse_path = vaultPathToFusePath(makeAbsolute(rel_path)),
            .buffer = buffer,
            .engine = shared_from_this(),
            .user = owner,
            .overwrite = true,
            .mtime = mtime
        });

    preview::render::enqueueThumbnails(shared_from_this(), f, buffer);

    return f;
}

std::shared_ptr<File> CloudEngine::indexAndDeleteFile(const std::shared_ptr<File>& listed) {
    if (!listed) throw std::invalid_argument("[CloudStorageEngine] Cannot index null remote file");
    auto remoteFile = listed;
    if (opaqueLayout() && listed->object_uid && (listed->encryption_iv.empty() || listed->encrypted_with_key_version == 0)) {
        // A row from a listing or an event: the object's header names its generation (one ranged GET), and its size
        // is the sealed one.
        remoteFile = std::make_shared<File>(*listed);
        std::tie(remoteFile->encryption_iv, remoteFile->encrypted_with_key_version) =
            opaqueObjectGeneration(*listed->object_uid);
        const auto plain = vh::vault::content::plaintextSizeOfGeneration(listed->size_bytes, remoteFile->encryption_iv);
        if (!plain) throw IntegrityError("[CloudStorageEngine] the object's size does not match its generation");
        remoteFile->size_bytes = *plain;
        remoteFile->remote_encrypted = true;
    }

    const auto owner = vh::identities::manager().user(vault->owner_id);
    if (!owner) throw std::runtime_error("[CloudStorageEngine] Vault owner not found for metadata-only indexing");

    const auto rel_path = makeAbsolute(remoteFile->path);
    auto indexed = db::query::fs::File::getFileByPath(vault->id, rel_path);
    const bool existed = indexed != nullptr;
    if (!indexed) {
        indexed = Filesystem::createFile({
            .path = rel_path,
            .fuse_path = vaultPathToFusePath(rel_path),
            .buffer = {},
            .engine = shared_from_this(),
            .user = owner,
            .overwrite = true
        });
    }

    // Under the file's content lock with the row re-read: a seal or overwrite that renamed new bytes over the backing
    // file since the lookup would otherwise be retained (linked) under the old IV, then dropped as "index-only".
    std::scoped_lock contentLock(Filesystem::contentWriteMutex(indexed->id));
    if (auto fresh = db::query::fs::File::getFileById(indexed->id)) indexed = std::move(fresh);
    // The local copy this download replaces (cache strategy: index-only), when it holds other content.
    std::optional<File> replaced;
    if (existed && !(remoteFile->encryption_iv == indexed->encryption_iv &&
                     remoteFile->encrypted_with_key_version == indexed->encrypted_with_key_version))
        replaced = *indexed;

    indexed->size_bytes = remoteFile->size_bytes;
    indexed->content_hash = remoteFile->content_hash;
    indexed->remote_encrypted = remoteFile->remote_encrypted;
    if (!remoteFile->encryption_iv.empty())
        indexed->encryption_iv = remoteFile->encryption_iv;
    if (remoteFile->encrypted_with_key_version > 0)
        indexed->encrypted_with_key_version = remoteFile->encrypted_with_key_version;
    // opaque_v1: the row already holds the file's modification time (the manifest's, set by the apply or the
    // restore); fetching its content doesn't change it. path_v0 has no such record: the time of this download.
    const auto mtime = opaqueLayout() && existed ? std::optional<std::time_t>(indexed->updated_at) : std::nullopt;
    indexed->updated_at = remoteFile->updated_at;
    indexed->last_modified_by = vault->owner_id;
    auto kept = replaced ? vh::recovery::local::versions::retain(*this, *replaced, vh::recovery::local::Reason::Download)
                         : vh::recovery::local::versions::Pending{};
    vh::db::Transactions::exec("CloudEngine::indexAndDeleteFile", [&](pqxx::work& txn) {
        kept.attach(txn);
        db::query::fs::File::updateFile(txn, indexed, mtime);
    });
    kept.committed();

    if (!indexed->backing_path.empty() && fs::exists(indexed->backing_path))
        fs::remove(indexed->backing_path);
    return indexed;
}

std::unordered_map<std::u8string, std::shared_ptr<File>>
CloudEngine::getGroupedFilesFromS3(const fs::path& prefix) const {
    // opaque_v1: the content objects (keyed /o/<uid>) of one whole-bucket listing; foreign objects are not files.
    if (opaqueLayout()) return groupEntriesByPath(listOpaqueBucket().objects);
    auto files = filesFromS3XML(s3Provider_->listObjects(prefix));
    // path_v0: an o/<uid> object is the bucket layout migration's (#373, vault/LayoutMigration.hpp), written before the
    // vault cuts over to opaque_v1, never a vault path: it is not a file of the path-keyed tree.
    std::erase_if(files, [](const std::shared_ptr<File>& f) {
        return vl::vaultfmt::keys::classify(stripLeadingSlash(f->path).string()) == vl::vaultfmt::keys::KeyClass::Content;
    });
    return groupEntriesByPath(std::move(files));
}

vh::vault::model::RemoteRef CloudEngine::remote() const { return s3Vault()->remote(); }

bool CloudEngine::usesManifestV2() const { return opaqueLayout(); }

bool CloudEngine::bucketKeepsVersions() const {
    if (writeCapability() == vl::vaultfmt::manifest::WriteCapability::VersionLog) return true;
    return db::query::recovery::Policy::get(vault->id).mode == recovery::Mode::ProviderVersioning;
}

bool CloudEngine::manifestNamesOtherWriters() const {
    if (!usesManifestV2()) return false;
    const auto self = db::query::device::Devices::nodeId();
    for (const auto& w : db::query::sync::Manifest::state(remote()).writers)
        if (w != self) return true;
    return false;
}

vl::vaultfmt::manifest::WriteCapability CloudEngine::writeCapability() const {
    const auto resolved = bucket_capability::resolve(remote(), *s3Provider_);
    if (resolved.changed)
        throw SyncStalled("the bucket refused a conditional write although its probe found support "
                          "(bucket_capability_changed): check the vault's endpoint, then run vh vault storage probe " +
                          std::to_string(vault->id));
    return resolved.capability;
}

std::shared_ptr<vh::sync::vault_manifest::Service> CloudEngine::manifestV2() const {
    const auto mode = writeCapability();
    std::scoped_lock lock(manifestV2Mutex_);
    if (!manifestV2_ || manifestV2Mode_ != mode) {
        if (!vault->uid) throw std::runtime_error("an opaque_v1 vault without a uid can't publish its manifest");
        manifestV2_ = std::make_shared<vh::sync::vault_manifest::Service>(
            remote(), *vault->uid, std::make_shared<vh::storage::s3::ManifestStore>(s3Provider_, mode), encryptionManager);
        manifestV2Mode_ = mode;
    }
    return manifestV2_;
}

void CloudEngine::publishManifestV2(const bool onlyIfChanged) const {
    try {
        if (onlyIfChanged) (void)manifestV2()->publishIfChanged();
        else (void)manifestV2()->publish();
        remoteIndexPublishPending_ = false;
    } catch (const vl::vaultfmt::manifest::ChainRejected& e) {
        throw SyncStalled(std::string("the bucket's manifest root was refused: ") + e.what());
    } catch (const vl::vaultfmt::manifest::PublishConflict& e) {
        throw SyncStalled(e.what());
    } catch (const vl::vaultfmt::manifest::PublishUnsettled& e) {
        throw SyncStalled(e.what());
    } catch (const vl::vaultfmt::manifest::PublishUnsupported&) {
        // Nothing was written: no segment, no root (spec 06 §7). The pass stalls with the reason; health lists the vault.
        vl::vaultfmt::manifest::WriteCapability mode{};
        {
            std::scoped_lock lock(manifestV2Mutex_);
            mode = manifestV2Mode_;
        }
        throw SyncStalled("manifest_publish_unsupported: " + bucket_capability::unpublishableReason(mode));
    } catch (const vl::vaultfmt::manifest::ConditionsUnsupported& e) {
        throw SyncStalled(bucket_capability::noteChanged(remote(), e.what()));
    } catch (const vl::vaultfmt::manifest::ApplyIncomplete& e) {
        throw SyncStalled(e.what());
    } catch (const vl::vaultfmt::manifest::WriterFloorRefused& e) {
        // Nothing was written; recorded and alerted once by the service. The vault waits for this server's upgrade.
        throw SyncStalled(std::string(vh::sync::vault_manifest::kWriterFloorStop) + ": " + e.what());
    } catch (const vh::sync::vault_manifest::ApplyStopped& e) {
        throw SyncStalled(std::string("manifest_apply_stopped: ") + e.what());
    }
    try {
        (void)manifestV2()->collectSharedOrphans(std::time(nullptr));
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Shared-trash collection failed for vault {}: {}", vault->id,
                                     e.what());
    }
    try {
        (void)manifestV2()->collectGarbageIfDue();
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Manifest segment collection failed for vault {}: {}",
                                     vault->id, e.what());
    }
}

bool CloudEngine::refreshRemoteIndexFromManifestIfChanged() const {
    if (usesManifestV2()) {
        // The v2 manifest is verified (chain rules, operator alert on rollback or fork) and, when another writer's
        // root is the head, applied to the database (design/sync/manifest-applier.md): its index rows are written
        // there, so the pass reads its index as before (never the path-keyed manifest load below).
        try {
            (void)manifestV2()->applyRemote();
        } catch (const vl::vaultfmt::manifest::ChainRejected& e) {
            throw SyncStalled(std::string("the bucket's manifest root was refused: ") + e.what());
        } catch (const vh::sync::vault_manifest::ApplyStopped& e) {
            throw SyncStalled(std::string("manifest_apply_stopped: ") + e.what());
        }
        return false;
    }
    const std::string manifestKey = remote_manifest::INDEX_V1_KEY;
    const auto head = s3Provider_->getHeadObject(manifestKey);
    if (!head) {
        // Expected on a vault's first pass (nothing published yet); an outage reads the same and is logged by the HEAD.
        log::Registry::cloud()->debug("[CloudStorageEngine] No remote index manifest for vault {}", vault->id);
        return false;
    }

    const auto remoteEtag = header_value(*head, "ETag");
    const auto localEtag = db::query::sync::RemoteObjectIndex::getManifestETag(remote(), manifestKey);
    if (remoteEtag && localEtag && *remoteEtag == *localEtag &&
        db::query::sync::RemoteObjectIndex::count(remote()) > 0) {
        db::query::sync::RemoteObjectIndex::upsertManifestETag(remote(), manifestKey, remoteEtag);
        return true;
    }

    std::vector<uint8_t> buffer;
    s3Provider_->downloadToBuffer(manifestKey, buffer);
    const std::string manifest(buffer.begin(), buffer.end());
    const auto metadata = remote_manifest::inspectIndexV1Metadata(manifest, vault->id);
    const auto files = remote_manifest::parseIndexV1(manifest, vault->id);
    db::query::sync::RemoteObjectIndex::replaceFromManifest(remote(), files);
    remoteIndexPublishPending_ = false;   // the index is the manifest's again
    db::query::sync::RemoteObjectIndex::upsertManifestState(
        remote(),
        manifestKey,
        remoteEtag,
        metadata.generated_at == 0 ? std::optional<std::time_t>{} : std::make_optional(metadata.generated_at),
        metadata.object_count,
        metadata.object_checksum);
    return true;
}

void CloudEngine::publishRemoteIndexManifest(const std::optional<std::string>& expectedETag) const {
    remote_access::requireWrite(vault->id, "manifest publish");
    if (usesManifestV2()) {
        publishManifestV2();
        return;
    }
    const auto files = db::query::sync::RemoteObjectIndex::listFiles(remote());
    const auto manifest = remote_manifest::buildIndexV1(vault->id, files);
    const auto metadata = remote_manifest::inspectIndexV1Metadata(manifest, vault->id);
    const std::vector<uint8_t> payload(manifest.begin(), manifest.end());

    // The index is a sync cache one server writes and a full LIST rebuilds: on a bucket without conditional writes
    // (spec 06 §7) it is PUT plainly; elsewhere If-Match / If-None-Match keep a concurrent publish from being lost.
    const bool conditions = vl::vaultfmt::manifest::sendsPreconditions(writeCapability());
    const auto ifMatch = conditions ? expectedETag : std::optional<std::string>{};
    const auto ifNoneMatch = !conditions || ifMatch
        ? std::optional<std::string>{}
        : std::make_optional<std::string>("*");

    auto options = requestOptionsFor(s3::provider::RequestOperation::PutObject, remote_manifest::INDEX_V1_KEY, {});
    options.metadata = {{"vh-manifest-version", std::to_string(remote_manifest::INDEX_V1_VERSION)}};

    try {
        s3Provider_->uploadBufferWithMetadataConditional(
            remote_manifest::INDEX_V1_KEY,
            payload,
            options,
            ifMatch,
            ifNoneMatch);
    } catch (const s3::PreconditionsUnsupported& e) {
        throw SyncStalled(bucket_capability::noteChanged(remote(), e.what()));
    }

    remoteIndexPublishPending_ = false;   // the manifest now carries the whole index

    const auto head = s3Provider_->getHeadObject(remote_manifest::INDEX_V1_KEY);
    db::query::sync::RemoteObjectIndex::upsertManifestState(
        remote(),
        remote_manifest::INDEX_V1_KEY,
        head ? header_value(*head, "ETag") : std::nullopt,
        metadata.generated_at == 0 ? std::optional<std::time_t>{} : std::make_optional(metadata.generated_at),
        metadata.object_count,
        metadata.object_checksum);
}

void CloudEngine::publishRemoteIndexManifestWithRetry() const {
    if (usesManifestV2()) {
        publishManifestV2();  // bounded retries and merges of its own (vl::vaultfmt::manifest::publish)
        return;
    }
    std::string lastConflict;
    auto expectedETag = db::query::sync::RemoteObjectIndex::getManifestETag(
        remote(),
        remote_manifest::INDEX_V1_KEY);

    for (int attempt = 1; attempt <= REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS; ++attempt) {
        try {
            publishRemoteIndexManifest(expectedETag);
            return;
        } catch (const s3::ConditionalRequestFailed& e) {
            lastConflict = e.what();
            log::Registry::cloud()->warn(
                "[CloudStorageEngine] Remote index manifest publish conflict for vault {}; refreshing ETag before retry {}/{}",
                vault->id,
                attempt,
                REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS);

            const auto head = s3Provider_->getHeadObject(remote_manifest::INDEX_V1_KEY);
            expectedETag = head ? header_value(*head, "ETag") : std::nullopt;
            db::query::sync::RemoteObjectIndex::upsertManifestETag(
                remote(),
                remote_manifest::INDEX_V1_KEY,
                expectedETag);
        }
    }

    throw std::runtime_error(
        "remote index manifest publish conflict after " +
        std::to_string(REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS) +
        " attempts" +
        (lastConflict.empty() ? std::string{} : ": " + lastConflict));
}

void CloudEngine::markRemoteIndexRebuilt() const { remoteIndexPublishPending_ = true; }

bool CloudEngine::remoteIndexPublishPending() const { return remoteIndexPublishPending_; }

void CloudEngine::requestManifestPublish() const {
    if (usesManifestV2()) remoteIndexPublishPending_ = true;
}

unsigned CloudEngine::ensureRecoveryEnvelopes() const {
    if (!vault || !encryptionManager) return 0;
    remote_access::requireWrite(vault->id, "recovery envelope PUT");
    const auto& keys = *encryptionManager;
    std::vector<uint32_t> versions;
    for (const auto v : keys.retainedKeyVersions()) versions.push_back(v);
    const auto written = vh::vault::envelopes::ensure(vault->id, versions, [&](const uint32_t v) -> crypto::SecretKeyPtr {
        try {
            return keys.historicalKeySnapshot(v);
        } catch (const std::exception&) {
            return nullptr;  // not held here: nothing to wrap
        }
    });
    if (written > 0) requestManifestPublish();
    return written;
}

void CloudEngine::publishPendingRemoteIndexManifest() const noexcept {
    if (!remoteIndexPublishPending_) return;
    try {
        publishRemoteIndexManifestWithRetry();
    } catch (const std::exception& e) {
        log::Registry::cloud()->error("[CloudStorageEngine] Remote index manifest publish failed for vault {}: {}",
                                      vault->id, e.what());
    } catch (...) {
        log::Registry::cloud()->error("[CloudStorageEngine] Remote index manifest publish failed for vault {}",
                                      vault->id);
    }
}

void CloudEngine::recordOwnUpload(const std::shared_ptr<File>& f) const {
    if (!f) return;
    auto indexed = std::make_shared<File>(*f);
    // opaque_v1: the row is the object o/<uid> (with the ETag and version id the PUT returned).
    if (opaqueLayout()) indexed->path = "/" + objectKeyOf(*f);
    if (s3Vault()->encrypt_upstream) {
        indexed->remote_encrypted = true;
    } else {
        indexed->remote_encrypted = false;
        indexed->encryption_iv.clear();
        indexed->encrypted_with_key_version = 0;
    }
    indexed->remote_storage_class = writeStorageClass(f->path);
    db::query::sync::RemoteObjectIndex::upsertFile(remote(), indexed);
}

void CloudEngine::applyRemoteIndexMutation(const std::vector<Action>& plan) const {
    const auto replayMutation = [&]() {
        bool mutated = false;

        for (const auto& action : plan) {
            switch (action.type) {
            case ActionType::Upload:
                if (action.local) {
                    recordOwnUpload(action.local);
                    mutated = true;
                }
                break;
            case ActionType::DeleteRemote:
                if (action.remote) {
                    db::query::sync::RemoteObjectIndex::deleteKey(
                        remote(), opaqueLayout() && action.remote->object_uid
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
        remote(),
        remote_manifest::INDEX_V1_KEY);
    if (!expectedETag) {
        (void)refreshRemoteIndexFromManifestIfChanged();
        expectedETag = db::query::sync::RemoteObjectIndex::getManifestETag(
            remote(),
            remote_manifest::INDEX_V1_KEY);
    }

    if (!replayMutation()) return;

    for (int attempt = 1; attempt <= REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS; ++attempt) {
        if (attempt > 1) {
            log::Registry::cloud()->warn(
                "[CloudStorageEngine] Remote index manifest publish conflict for vault {}; reloading manifest before retry {}/{}",
                vault->id,
                attempt,
                REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS);
            (void)refreshRemoteIndexFromManifestIfChanged();
            expectedETag = db::query::sync::RemoteObjectIndex::getManifestETag(
                remote(),
                remote_manifest::INDEX_V1_KEY);
            replayMutation();
        }

        try {
            publishRemoteIndexManifest(expectedETag);
            return;
        } catch (const s3::ConditionalRequestFailed& e) {
            lastConflict = e.what();
        }
    }

    throw SyncStalled(
        "remote index manifest update conflict after " +
        std::to_string(REMOTE_MANIFEST_PUBLISH_MAX_ATTEMPTS) +
        " attempts" +
        (lastConflict.empty() ? std::string{} : ": " + lastConflict));
}

std::optional<ContentArchived> CloudEngine::selectedDownloadBlocked(const std::shared_ptr<File>& remoteFile) const {
    namespace archive = s3::archive;
    if (!remoteFile) return std::nullopt;
    auto status = archive::fromIndex(remoteFile->remote_storage_class, remoteFile->remote_restore_status);
    if (status.state == archive::State::Archived) return archive::blocked(status, remoteFile->path.string());
    // Every other class is read as it is. An object whose restore was requested, and an Intelligent-Tiering one (which
    // AWS may have archived since the index saw it), is asked about.
    if (status.state == archive::State::Readable && status.storage_class != "INTELLIGENT_TIERING") return std::nullopt;

    const auto key = opaqueLayout() && remoteFile->object_uid ? vl::vaultfmt::keys::contentKey(*remoteFile->object_uid)
                                                              : objectKeyForPath(remoteFile->path);
    const auto head = headObjectKey(key);
    if (!head) return ContentArchived(status.storage_class, false, "whether the object can be read is unknown (its HEAD "
                                                                   "failed): " + remoteFile->path.string());
    noteArchiveState(key, head->archive);
    if (!head->archive.blocksRead()) return std::nullopt;
    return archive::blocked(head->archive, remoteFile->path.string());
}

std::optional<ContentArchived> CloudEngine::firstArchived(const std::vector<std::shared_ptr<File>>& files) const {
    namespace archive = s3::archive;
    using Index = db::query::sync::RemoteObjectIndex;
    if (!vault) return std::nullopt;

    std::vector<std::pair<std::string, const File*>> notHere;   // by object key: held only in the bucket
    for (const auto& file : files) {
        std::error_code ec;
        if (file && file->size_bytes > 0 && !fs::exists(file->backing_path, ec))
            notHere.emplace_back(objectKeyOf(*file), file.get());
    }
    // One query for many files, instead of one each.
    constexpr std::size_t kLookedUpOneByOne = 64;
    std::unordered_map<std::string, std::shared_ptr<File>> index;
    const bool whole = notHere.size() > kLookedUpOneByOne;
    if (whole)
        for (auto& row : Index::listFiles(remote()))
            if (row) index.emplace(stripLeadingSlash(row->path).string(), row);

    const bool mayAsk = remote_access::allowsReads(remote_access::mode(vault->id));
    for (const auto& [key, file] : notHere) {
        const auto found = whole ? index.find(key) : index.end();
        const auto row = whole ? (found == index.end() ? nullptr : found->second) : Index::getFile(remote(), key);
        if (!row) continue;
        auto status = archive::fromIndex(row->remote_storage_class, row->remote_restore_status);
        if (status.state == archive::State::Readable) continue;
        if (mayAsk)
            if (const auto head = headObjectKey(key)) {
                status = head->archive;
                noteArchiveState(key, status);
            }
        if (status.blocksRead()) return archive::blocked(status, file->path.string());
    }
    return std::nullopt;
}

void CloudEngine::noteArchiveState(const std::string& objectKey, const s3::archive::Status& status) const {
    if (!vault) return;
    {
        // A read refused a moment ago is remembered for a while (hydrate): not past news about the object.
        const auto key = stripLeadingSlash(objectKey);
        std::scoped_lock lock(hydrateMutex_);
        std::erase_if(hydrateFailures_, [&](const auto& item) { return stripLeadingSlash(item.second.object_key) == key; });
    }
    try {
        db::query::sync::RemoteObjectIndex::setRestoreStatus(remote(), stripLeadingSlash(objectKey).string(),
                                                             s3::archive::indexValue(status));
    } catch (const std::exception& e) {
        // Only what the index says about it: the next request for the object asks the provider again.
        log::Registry::cloud()->warn("[CloudStorageEngine] Could not record the restore state of {} in vault {}: {}",
                                     log::path(objectKey), vault->id, e.what());
    }
}

std::string CloudEngine::getRemoteContentHash(const fs::path& rel_path) const {
    if (opaqueLayout()) return "";   // no content-hash metadata (spec 01 §4.3)
    if (const auto head = s3Provider_->getHeadObject(stripLeadingSlash(rel_path)))
        if (const auto hash = header_value(*head, META_CONTENT_HASH)) return *hash;
    return "";
}

bool CloudEngine::remoteFileIsEncrypted(const fs::path& rel_path) const {
    if (opaqueLayout()) return true;   // every object of an opaque_v1 vault is sealed
    return resolveRemoteEncryptionContext(rel_path, nullptr, RemoteEncryptionResolveOptions{}).encrypted;
}

std::vector<std::shared_ptr<Directory>> CloudEngine::extractDirectories(
    const std::vector<std::shared_ptr<File>>& files) const {

    std::unordered_map<std::u8string, std::shared_ptr<Directory>> directories;

    for (const auto& file : files) {
        fs::path current = "/";

        for (const auto& part : file->path.parent_path()) {
            current /= part;

            if (!directories.contains(current.u8string())) {
                const auto dir = std::make_shared<Directory>();
                dir->path = current;
                dir->name = current.filename().string();
                dir->created_by = dir->last_modified_by = vault->owner_id;
                dir->vault_id = vault->id;
                const auto parent_path = current.has_parent_path() ? current.parent_path() : "/";
                dir->parent_id = db::query::fs::Directory::getDirectoryIdByPath(vault->id, parent_path);

                directories[current.u8string()] = dir;
            }
        }
    }

    std::vector<std::shared_ptr<Directory>> result;
    for (const auto& [_, dir] : directories)
        result.push_back(dir);

    std::ranges::sort(result, [](const auto& a, const auto& b) {
        return std::distance(a->path.begin(), a->path.end()) < std::distance(b->path.begin(), b->path.end());
    });

    return result;
}

std::optional<std::pair<std::string, unsigned int>> CloudEngine::getRemoteIVBase64AndVersion(const fs::path& rel_path) const {
    // opaque_v1 objects carry no vh-iv: the header names the generation, and callers fall back to the row's.
    if (opaqueLayout()) return std::nullopt;
    const auto context = resolveRemoteEncryptionContext(rel_path, nullptr, RemoteEncryptionResolveOptions{});
    if (!context.payload) {
        log::Registry::cloud()->error("[CloudStorageEngine] No IV or key version found for encrypted file: {}", log::path(rel_path));
        return std::nullopt;
    }

    return context.payload;
}

CloudEngine::RemoteEncryptionContext CloudEngine::resolveRemoteEncryptionContext(
    const fs::path& rel_path,
    const std::shared_ptr<File>& remoteFile,
    const RemoteEncryptionResolveOptions options) const {
    const auto filePayload = encryption_payload_from_file(remoteFile, options.trust_file_encryption_metadata);

    bool headLoaded = false;
    std::optional<std::unordered_map<std::string, std::string>> head;
    const auto loadHead = [&]() -> const std::optional<std::unordered_map<std::string, std::string>>& {
        if (!headLoaded) {
            head = s3Provider_->getHeadObject(stripLeadingSlash(rel_path));
            headLoaded = true;
        }
        return head;
    };

    const auto localPayload = [&]() -> std::optional<std::pair<std::string, unsigned int>> {
        if (!options.allow_local_db_recovery) return std::nullopt;
        return db::query::fs::File::getEncryptionIVAndVersion(vault->id, rel_path);
    };

    // Whether this vault may take an object that says (or shows) it is plaintext as this file's content. A vault that
    // doesn't encrypt upstream always may. An encrypting one may for a key it has never sealed locally (a new object,
    // an adopted bucket's data) or when its event subscription imports foreign objects; for a file it holds sealed,
    // "plaintext" upstream is a downgrade (a sealed object stripped of its metadata, or relabelled vh-encrypted=false)
    // and stays an authentication failure.
    const auto plaintextAllowed = [&]() {
        const auto s3 = s3Vault();
        if (!s3 || !s3->encrypt_upstream) return true;
        try {
            if (!db::query::fs::File::getEncryptionIVAndVersion(vault->id, rel_path)) return true;
        } catch (const std::exception&) {
            return false;   // unknown: keep the authenticated behaviour
        }
        if (vh::sync::events::subscriptions::importsForeignObjects(vault->id)) {
            log::Registry::cloud()->warn(
                "[CloudStorageEngine] Vault {}: importing '{}' as plaintext over a sealed file: the upstream object "
                "carries no usable Vaulthalla encryption metadata (the event subscription imports foreign objects)",
                vault->id, log::path(rel_path));
            return true;
        }
        log::Registry::cloud()->warn(
            "[CloudStorageEngine] Vault {}: refusing '{}' as plaintext: the vault holds it sealed and encrypts upstream",
            vault->id, log::path(rel_path));
        return false;
    };

    const auto encryptedWith = [](std::optional<std::pair<std::string, unsigned int>> payload = std::nullopt) {
        RemoteEncryptionContext context;
        context.encrypted = true;
        context.payload = std::move(payload);
        return context;
    };

    if (remoteFile && remoteFile->remote_encrypted.has_value()) {
        if (!*remoteFile->remote_encrypted) return {};
        if (filePayload) return encryptedWith(filePayload);

        if (const auto& loadedHead = loadHead()) {
            if (const auto flag = header_value(*loadedHead, META_VH_ENCRYPTED)) {
                const auto encrypted = parse_encrypted_flag(*flag);
                if (encrypted && !*encrypted && plaintextAllowed()) return {};
            }
            if (const auto headPayload = encryption_payload_from_headers(*loadedHead))
                return encryptedWith(headPayload);
        }

        if (const auto recoveryPayload = localPayload()) return encryptedWith(recoveryPayload);
        return encryptedWith();
    }

    if (const auto& loadedHead = loadHead()) {
        if (const auto flag = header_value(*loadedHead, META_VH_ENCRYPTED)) {
            if (const auto encrypted = parse_encrypted_flag(*flag)) {
                if (!*encrypted) {
                    if (plaintextAllowed()) return {};
                    if (filePayload) return encryptedWith(filePayload);
                    if (const auto recoveryPayload = localPayload()) return encryptedWith(recoveryPayload);
                    return encryptedWith();
                }
                if (const auto headPayload = encryption_payload_from_headers(*loadedHead))
                    return encryptedWith(headPayload);
                if (filePayload) return encryptedWith(filePayload);
                if (const auto recoveryPayload = localPayload()) return encryptedWith(recoveryPayload);
                return encryptedWith();
            }
        }

        if (const auto headPayload = encryption_payload_from_headers(*loadedHead))
            return encryptedWith(headPayload);

        // The object is there and carries no Vaulthalla metadata at all: plaintext written by another tool (#96 —
        // e.g. an external overwrite of a file Vaulthalla knows). The local row's IV describes the copy it replaced,
        // so recovering from it would fail authentication on bytes that were never sealed. A vault that doesn't
        // encrypt upstream takes it as plaintext; an encrypting one only when its event subscription explicitly
        // imports foreign objects. Otherwise it stays an authentication failure: a sealed object stripped of its
        // metadata and replaced must not become vault content silently.
        if (plaintextAllowed()) return {};
    }

    // No HEAD answer: fall back to what the index row or the local row recorded.
    if (filePayload) return encryptedWith(filePayload);
    if (const auto recoveryPayload = localPayload()) return encryptedWith(recoveryPayload);

    return {};
}

std::optional<CloudEngine::RemoteObjectHead> CloudEngine::headRemoteObject(const fs::path& rel_path) const {
    if (opaqueLayout()) {
        const auto uid = db::query::sync::ObjectIdentity::uidAtPath(vault->id, makeAbsolute(rel_path));
        if (!uid) return std::nullopt;   // no file there: no object
        return headObjectKey(vl::vaultfmt::keys::contentKey(*uid));
    }
    return headObjectKey(stripLeadingSlash(rel_path).string());
}

std::optional<CloudEngine::RemoteObjectHead> CloudEngine::headObjectKey(const std::string& objectKey) const {
    const auto head = s3Provider_->getHeadObject(stripLeadingSlash(objectKey));
    if (!head) return std::nullopt;

    RemoteObjectHead out;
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
    if (opaqueLayout()) {
        out.encrypted = vl::vaultfmt::keys::classify(stripLeadingSlash(objectKey).string()) == vl::vaultfmt::keys::KeyClass::Content;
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

std::optional<CloudEngine::RemoteObjectHead> CloudEngine::headRemoteObjectStrict(const fs::path& rel_path) const {
    if (opaqueLayout()) {
        const auto uid = db::query::sync::ObjectIdentity::uidAtPath(vault->id, makeAbsolute(rel_path));
        if (!uid) return std::nullopt;
        return headObjectKeyStrict(vl::vaultfmt::keys::contentKey(*uid));
    }
    return headObjectKeyStrict(stripLeadingSlash(rel_path).string());
}

std::optional<CloudEngine::RemoteObjectHead> CloudEngine::headObjectKeyStrict(const std::string& objectKey) const {
    s3::Controller::resetLastHeadOutcome();
    auto head = headObjectKey(objectKey);
    if (head) return head;
    const auto outcome = s3::Controller::lastHeadOutcome();
    if (outcome.performed && !(outcome.transport_ok && outcome.http_status == 404))
        throw std::runtime_error(fmt::format("HEAD of '{}' failed (HTTP {}{}): whether the object exists is unknown",
                                             objectKey, outcome.http_status,
                                             outcome.transport_ok ? "" : ", transport error"));
    return std::nullopt;
}

std::vector<uint8_t> CloudEngine::fetchRemotePlaintext(const std::shared_ptr<File>& remoteFile,
                                                       const std::optional<std::string>& ifMatch,
                                                       const std::optional<uint64_t> maxBytes) const {
    if (!remoteFile) throw std::invalid_argument("[CloudStorageEngine] Cannot fetch a null remote file");
    const auto relPath = makeAbsolute(remoteFile->path);
    std::vector<uint8_t> payload;
    if (remoteFile->size_bytes) payload.reserve(maxBytes ? std::min<uint64_t>(remoteFile->size_bytes, *maxBytes)
                                                         : remoteFile->size_bytes);
    s3Provider_->streamObject(
        opaqueLayout() && remoteFile->object_uid ? vl::vaultfmt::keys::contentKey(*remoteFile->object_uid)
                                                 : objectKeyForPath(relPath),
        s3::GetObjectOptions{.range = std::nullopt, .if_match = ifMatch, .max_body_bytes = maxBytes},
        [&](const std::span<const uint8_t> chunk) { payload.insert(payload.end(), chunk.begin(), chunk.end()); });
    return decryptRemotePayload(relPath, payload, remoteFile, RemoteEncryptionResolveOptions{true, true});
}

std::shared_ptr<File> CloudEngine::replaceLocalContent(const fs::path& rel_path, const std::vector<uint8_t>& plaintext,
                                                       const std::string& expectedSourceId) {
    const auto owner = vh::identities::manager().user(vault->owner_id);
    if (!owner) throw std::runtime_error("[CloudStorageEngine] Vault owner not found for file replacement");
    const auto path = makeAbsolute(rel_path);
    const auto f = Filesystem::createFile({
        .path = path,
        .fuse_path = vaultPathToFusePath(path),
        .buffer = plaintext,
        .engine = shared_from_this(),
        .user = owner,
        .overwrite = true,
        .expected_source_id = expectedSourceId
    });
    preview::render::enqueueThumbnails(shared_from_this(), f, plaintext);
    return f;
}

void CloudEngine::setRemoteFetchGate(RemoteFetchGate gate) { fetchGate_ = std::move(gate); }

void CloudEngine::setRangedReadLimits(const RangedReadLimits& limits) { rangedLimits_ = limits; }

void CloudEngine::setHydrateCatalogCommitForTesting(HydrateCatalogCommit commit) { catalogCommit_ = std::move(commit); }

void CloudEngine::purge(const fs::path& rel_path) const {
    // Before anything goes locally: a purge the bucket can't take leaves both copies as they are.
    remote_access::requireWrite(vault->id, "delete");
    const auto key = objectKeyForPath(rel_path);   // before the row goes: opaque_v1 resolves the uid through it
    removeLocally(rel_path);
    removeRemoteKey(key, rel_path);
}

void CloudEngine::purge(const std::shared_ptr<file::Trashed>& f) const {
    remote_access::requireWrite(vault->id, "delete");
    removeLocally(f);
    removeRemotely(f);
}

void CloudEngine::removeRemotely(const fs::path& rel_path) const { removeRemoteKey(objectKeyForPath(rel_path), rel_path); }

void CloudEngine::removeRemoteKey(const std::string& key, const fs::path& rel_path) const {
    remote_access::requireWrite(vault->id, "delete");
    auto own = noteOwnWrite(key, true, std::nullopt);
    s3Provider_->deleteObject(key);
    own.done();
    // The file may still be indexed (remote-only removal); its derived artifacts go with the remote copy, as the
    // path-keyed thumbnails did. After removeLocally the row (and its artifacts) are already gone.
    if (const auto file = db::query::fs::File::getFileByPath(vault->id, makeAbsolute(rel_path)))
        purgeDerivedArtifacts(file->id);
}

void CloudEngine::removeRemotely(const std::shared_ptr<file::Trashed>& f) const {
    remote_access::requireWrite(vault->id, "delete");
    // Trashing ended the file id and dropped its derived artifacts.
    const auto key = objectKeyOf(*f);
    auto own = noteOwnWrite(key, true, std::nullopt);
    s3Provider_->deleteObject(key);
    own.done();
}

CloudEngine::OwnWrite CloudEngine::noteOwnWrite(const fs::path& key, const bool isDelete,
                                               const std::optional<uint64_t> objectSize,
                                               const std::shared_ptr<File>& file) const {
    if (!vault) return OwnWrite{};
    auto write = recovery::hooks::UpstreamWrite{.remote = remote(), .key = key.string(), .is_delete = isDelete,
                                                .object_size = isDelete ? std::nullopt : objectSize,
                                                .etag = std::nullopt, .version_id = std::nullopt,
                                                .file = isDelete ? nullptr : file};
    s3::Controller::resetLastPutOutcome();
    try {
        if (!vh::sync::events::subscriptions::activeFor(vault->id)) return OwnWrite{std::nullopt, std::move(write)};
        return OwnWrite{db::query::upstream::WriteIntent::record(
                            vault->id, key.string(),
                            isDelete ? vh::storage::upstream::model::WriteOp::Delete
                                     : vh::storage::upstream::model::WriteOp::Put,
                            isDelete ? std::nullopt : objectSize),
                        std::move(write)};
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[CloudStorageEngine] Vault {}: could not record a write intent for '{}': {}",
                                     vault->id, key.string(), e.what());
        return OwnWrite{std::nullopt, std::move(write)};
    }
}

void CloudEngine::OwnWrite::done() {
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

CloudEngine::OwnWrite::~OwnWrite() {
    if (!id_) return;
    try {
        db::query::upstream::WriteIntent::remove(*id_);    // the request failed: nothing of ours will be notified
    } catch (...) {
        // Expires on its own.
    }
}

std::shared_ptr<vh::vault::model::S3Vault> CloudEngine::s3Vault() const { return std::static_pointer_cast<vh::vault::model::S3Vault>(vault); }

void CloudEngine::resolveS3ProviderConfiguration() {
    s3Profile_.reset();
    storageTier_.reset();

    const auto s3 = std::dynamic_pointer_cast<vh::vault::model::S3Vault>(vault);
    if (!s3) return;

    if (key_) s3Profile_ = s3::provider::resolve(key_->provider);
    else s3Profile_ = s3::provider::resolve(vh::vault::model::S3Provider::Other);

    const auto resolution = s3Profile_->normalizeStorageTier(s3->storage_tier_id);
    if (!resolution.ok) throw std::runtime_error(resolution.error);

    storageTier_ = resolution.resolved;
    if (resolution.normalized_id) s3->storage_tier_id = resolution.normalized_id;
    else if (s3->storage_tier_id && s3::provider::isProviderDefaultTierValue(*s3->storage_tier_id)) s3->storage_tier_id.reset();
}

s3::RequestOptions CloudEngine::requestOptionsFor(const s3::provider::RequestOperation operation,
                                                  const std::string& objectKey,
                                                  const std::filesystem::path& vaultPath) const {
    if (!s3Profile_ || remote_manifest::isVaulthallaManifestKey(objectKey)) return {};

    const auto mutation = s3Profile_->requestMutation(operation, contentTierFor(vaultPath));
    s3::RequestOptions options;
    options.system_headers = mutation.system_headers;
    return options;
}

std::shared_ptr<const CloudEngine::DirectoryTiers> CloudEngine::directoryTiers() const {
    using Setting = db::query::fs::DirectoryTier;
    const auto epoch = Setting::epoch();   // before the query: a change meanwhile makes this answer stale, not kept
    {
        std::scoped_lock lock(directoryTiersMutex_);
        if (directoryTiers_ && directoryTiers_->epoch == epoch) return directoryTiers_;
    }
    auto loaded = std::make_shared<DirectoryTiers>();
    loaded->epoch = epoch;
    if (vault && s3Profile_ && db::Transactions::dbPool_ && !s3Profile_->storageTiers().empty())
        for (const auto& row : Setting::list(remote())) {
            auto resolution = s3Profile_->normalizeStorageTier(row.tier_id);
            loaded->entries.push_back({.directory = row.path.string(), .tier = std::move(resolution.resolved),
                                       .error = std::move(resolution.error)});
        }
    std::ranges::sort(loaded->entries, std::ranges::greater{}, [](const auto& e) { return e.directory.size(); });
    std::scoped_lock lock(directoryTiersMutex_);
    directoryTiers_ = loaded;
    return loaded;
}

CloudEngine::ContentTier CloudEngine::contentTierAt(const std::filesystem::path& vaultPath) const {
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

std::optional<s3::provider::StorageTier> CloudEngine::contentTierFor(const std::filesystem::path& vaultPath) const {
    return contentTierAt(vaultPath).tier;
}

std::vector<s3::provider::StorageTier> CloudEngine::directoryTierChoices() const {
    std::vector<s3::provider::StorageTier> out;
    for (const auto& entry : directoryTiers()->entries) {
        if (!entry.tier || (storageTier_ && storageTier_->id == entry.tier->id)) continue;
        if (std::ranges::none_of(out, [&](const auto& t) { return t.id == entry.tier->id; })) out.push_back(*entry.tier);
    }
    return out;
}

std::optional<std::string> CloudEngine::writeStorageClass(const std::filesystem::path& vaultPath) const {
    const auto tier = contentTierFor(vaultPath);
    return tier ? tier->wire_class : std::nullopt;
}

std::shared_ptr<RemotePolicy> CloudEngine::remote_policy() const {
    return std::static_pointer_cast<RemotePolicy>(sync);
}

void CloudEngine::configureS3RequestBudget(const s3::S3RequestBudget& budget) const {
    if (s3Provider_) s3Provider_->setRequestBudget(budget);
}

void CloudEngine::clearS3RequestBudget() const {
    if (s3Provider_) s3Provider_->clearRequestBudget();
}

void CloudEngine::resetS3RequestMetrics() const {
    if (s3Provider_) s3Provider_->resetRequestMetrics();
}

s3::S3RequestMetrics CloudEngine::s3RequestMetrics() const {
    if (!s3Provider_) return {};
    return s3Provider_->requestMetrics();
}

void CloudEngine::setS3ControllerForTesting(std::shared_ptr<s3::Controller> s3Provider) {
    s3Provider_ = std::move(s3Provider);
    if (s3Provider_ && vault) s3Provider_->setUsageRemote(remote());
    applyLayoutPolicy();
    std::scoped_lock lock(manifestV2Mutex_);
    manifestV2_.reset();   // its store wraps the previous controller
}

void CloudEngine::setS3ProviderProfileForTesting(s3::provider::ProfilePtr profile) {
    s3Profile_ = std::move(profile);
    storageTier_.reset();
    {
        std::scoped_lock lock(directoryTiersMutex_);
        directoryTiers_.reset();   // resolved by the previous profile
    }

    const auto s3 = std::dynamic_pointer_cast<vh::vault::model::S3Vault>(vault);
    if (!s3 || !s3Profile_) return;

    const auto resolution = s3Profile_->normalizeStorageTier(s3->storage_tier_id);
    if (!resolution.ok) throw std::runtime_error(resolution.error);
    storageTier_ = resolution.resolved;
    if (resolution.normalized_id) s3->storage_tier_id = resolution.normalized_id;
    else if (s3->storage_tier_id && s3::provider::isProviderDefaultTierValue(*s3->storage_tier_id)) s3->storage_tier_id.reset();
}
