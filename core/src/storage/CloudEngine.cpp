#include "storage/CloudEngine.hpp"
#include "storage/ObjectHeaders.hpp"
#include "storage/Remote.hpp"
#include "crypto/SecretKey.hpp"
#include "trash/Purge.hpp"
#include "vault/EncryptionManager.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ETagProof.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/model/Directory.hpp"
#include "vault/model/S3Vault.hpp"
#include "fs/model/Path.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/identities/User.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/encoding/u8.hpp"
#include "storage/BucketCapability.hpp"
#include "fs/ops/file.hpp"
#include "preview/render/Service.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "concurrency/ThreadPool.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fuse/WorkingCopies.hpp"
#include "runtime/Deps.hpp"
#include "config/Registry.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "vault/Remotes.hpp"
#include "sync/model/Event.hpp"
#include <vl/vaultfmt/ObjectKeys.hpp>
#include "storage/PlaintextReader.hpp"
#include "storage/RemoteAccess.hpp"
#include "db/query/sync/ObjectIdentity.hpp"
#include "vault/Content.hpp"
#include <vl/vaultfmt/vhf1/Format.hpp>
#include "identities/Manager.hpp"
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

namespace {
    std::optional<std::pair<std::string, unsigned int>> encryption_payload_from_file(
        const std::shared_ptr<File>& file,
        const bool trustFileEncryptionMetadata) {
        if (!trustFileEncryptionMetadata || !file) return std::nullopt;
        if (file->encryption_iv.empty() || file->encrypted_with_key_version == 0) return std::nullopt;
        return std::make_pair(file->encryption_iv, file->encrypted_with_key_version);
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
    using namespace vh::storage::object_headers;
    std::unordered_map<std::string, std::string> meta;
    const auto encrypt = s3Vault()->encrypt_upstream;
    meta[std::string(META_VH_ENCRYPTED_FLAG)] = encrypt ? "true" : "false";
    if (f->content_hash) meta[std::string(META_CONTENT_HASH_FLAG)] = *f->content_hash;
    if (encrypt) {
        if (f->encryption_iv.empty() || f->encrypted_with_key_version == 0)
            throw vh::diag::Error({.code = vh::diag::Code::IntegrityMismatch}, "[CloudStorageEngine] Missing encryption metadata for upload: " + f->path.string());
        meta[std::string(META_VH_KEY_VERSION_FLAG)] = std::to_string(f->encrypted_with_key_version);
        meta[std::string(META_VH_IV_FLAG)] = f->encryption_iv;
    }

    return meta;
}

CloudEngine::CloudEngine(const std::shared_ptr<vh::vault::model::S3Vault>& vault)
    : CloudEngine(vault, std::vector<std::shared_ptr<s3::Controller>>{}) {}

CloudEngine::CloudEngine(const std::shared_ptr<vh::vault::model::S3Vault>& vault,
                         std::shared_ptr<s3::Controller> controller)
    : CloudEngine(vault, std::vector{std::move(controller)}) {}

CloudEngine::CloudEngine(const std::shared_ptr<vh::vault::model::S3Vault>& vault,
                         std::vector<std::shared_ptr<s3::Controller>> controllers)
    : Engine(vault) {
    controllers.resize(std::max(controllers.size(), vault->remotes.size()));
    for (std::size_t i = 0; i < controllers.size(); ++i)
        remotes_.push_back(std::make_unique<Remote>(*this, i, std::move(controllers[i])));
}

const Remote& CloudEngine::remote(const uint32_t id) const {
    for (const auto& remote : remotes_)
        if (remote->ref().id == id) return *remote;
    throw std::out_of_range("vault " + std::to_string(vault ? vault->id : 0) + " has no remote " + std::to_string(id));
}

const Remote& CloudEngine::onlyRemote() const {
    if (remotes_.size() == 1) return *remotes_.front();
    ::vh::vault::remotes::requireAtMostOne(vault ? vault->id : 0, remotes_.size());
    throw std::runtime_error("vault " + std::to_string(vault ? vault->id : 0) + " has no remote");
}

std::vector<const Remote*> CloudEngine::readableRemotes() const {
    std::vector<const Remote*> out;
    for (const auto& remote : remotes_)
        if (remote->allowsReads()) out.push_back(remote.get());
    return out;
}

std::vector<const Remote*> CloudEngine::requireReadable(const char* method) const {
    auto readable = readableRemotes();
    if (readable.empty() && !remotes_.empty()) {
        remote_access::requireRead(remotes_.front()->ref(), method);
        throw ContentUnavailable("temporarily unavailable: try again", {.code = vh::diag::Code::BucketRestricted});   // its access was opened meanwhile
    }
    return readable;
}

void CloudEngine::setS3ControllerForTesting(std::shared_ptr<s3::Controller> controller) {
    if (remotes_.empty()) remotes_.push_back(std::make_unique<Remote>(*this, 0));
    (void)onlyRemote();
    remotes_.front()->setS3ControllerForTesting(std::move(controller));
}

void CloudEngine::setS3ProviderProfileForTesting(s3::provider::ProfilePtr profile) {
    if (remotes_.empty()) remotes_.push_back(std::make_unique<Remote>(*this, 0));
    (void)onlyRemote();
    remotes_.front()->setS3ProviderProfileForTesting(std::move(profile));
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

std::optional<bool> CloudEngine::holdsObject(const File& f, const std::string& etag) const {
    const auto wanted = s3::etag::unquoted(etag);
    const auto dash = wanted.find('-');
    const auto digest = wanted.substr(0, dash);
    if (digest.size() != 32 || digest.find_first_not_of("0123456789abcdef") != std::string::npos) return std::nullopt;
    const auto file = std::make_shared<File>(f);
    file->backing_path = resolvedBackingPath(*this, file);
    const bool sealed = s3Vault()->encrypt_upstream;
    const auto size = sealed ? fs::file_size(file->backing_path) : f.size_bytes;
    const auto partSize = dash == std::string::npos ? 0 : uploadPartSize(size, sealed);
    if (partSize && wanted.substr(dash + 1) != std::to_string(vl::vaultfmt::keys::partCountFor(size, partSize))) return std::nullopt;
    if (sealed) {
        const bool same = s3::etag::of(file->backing_path, partSize) == wanted;
        return same || !partSize ? std::optional(same) : std::nullopt;
    }
    s3::etag::Digest actual(partSize);
    if (size) {
        if (f.encryption_iv.empty()) return std::nullopt;
        const auto reader = openLocalReader(file, {.integrity = IntegrityPolicy::Strict});
        std::vector<uint8_t> chunk(std::min<uint64_t>(size, 4 * 1024 * 1024));
        for (uint64_t offset = 0; offset < size;) {
            const auto count = reader->read(offset, std::span(chunk).first(std::min<uint64_t>(chunk.size(), size - offset)));
            if (!count) return std::nullopt;
            actual.update(std::span(chunk).first(count));
            offset += count;
        }
    }
    const bool same = actual.finish() == wanted;
    // Another ETag of one request is another content. Of several, their size may only have been another.
    return same || !partSize ? std::optional(same) : std::nullopt;
}

bool CloudEngine::onDisk(const std::shared_ptr<File>& f) const {
    std::error_code ec;
    return fs::is_regular_file(resolvedBackingPath(*this, f), ec);
}

// An upload that may take the place of one object only.
struct CloudEngine::Bound {
    const Remote& remote;
    std::string key;       // as the vault names it: "/folder/file"
    std::string hash;      // of what is sent
    Over over;
    bool conditions{};     // the bucket checks it itself
    bool moved{};          // something else is there

    Bound(const Remote& to, const File& f, Over what)
        : remote(to), key(db::encoding::to_utf8_string(makeAbsolute(f.path).u8string())), hash(f.content_hash.value_or("")),
          over(std::move(what)), conditions(vl::vaultfmt::manifest::sendsPreconditions(to.writeCapability())) {}

    // Without this an upload that is cut off and still arrives would look like somebody else's change: it isn't sent then.
    void sending(const std::string& etag = {}) const { db::query::sync::BucketRule::sending(remote.ref(), key, hash, etag); }
    void etagIs(const std::string& etag) const { db::query::sync::BucketRule::knowEtag(remote.ref(), key, hash, etag); }

    [[nodiscard]] std::optional<std::string> ifMatch() const {
        if (!over.etag || over.etag->empty()) return std::nullopt;
        return '"' + s3::etag::unquoted(*over.etag) + '"';
    }
    [[nodiscard]] std::optional<std::string> ifNoneMatch() const {
        return over.etag ? std::nullopt : std::make_optional<std::string>("*");
    }
    // Asks, where the bucket doesn't check it, and before a large upload is put together. One HEAD.
    void look() {
        if (over.etag && over.etag->empty()) return;   // nothing to compare it with
        const auto head = remote.headObjectKeyStrict(key);
        const bool same = over.etag ? head && s3::etag::unquoted(head->etag) == s3::etag::unquoted(*over.etag) : !head;
        if (same) return;
        moved = true;
        throw s3::ConditionalRequestFailed("another object is there now");
    }
};

namespace {
[[noreturn]] void anotherIsThere(const Remote& remote, const std::string& key) {
    remote.relearnObject(key);
    throw SyncStalled(fmt::format("{} changed in the bucket while it was being uploaded; the next pass decides what becomes "
                                  "of it", key), {.code = vh::diag::Code::S3Changed, .stage = vh::diag::Stage::Upload});
}
}

void CloudEngine::requireThere(const Remote& remote, const std::string& key, const Over& over) const {
    if (over.etag && over.etag->empty()) return;   // nothing to compare it with
    const auto head = remote.headObjectKeyStrict(key);
    if (over.etag ? !head || s3::etag::unquoted(head->etag) != s3::etag::unquoted(*over.etag) : head.has_value())
        anotherIsThere(remote, key);
}

void CloudEngine::upload(const Remote& remote, const std::shared_ptr<File>& f, const std::optional<Over>& over) const {
    if (!over || opaqueLayout()) {
        uploadTo(remote, f, nullptr);
        return;
    }
    if (!f->content_hash && f->id) f->content_hash = db::query::fs::File::getContentHash(vault->id, f->path);
    Bound bound(remote, *f, *over);
    const auto waits = [&] { anotherIsThere(remote, bound.key); };
    try {
        uploadTo(remote, f, &bound);
    } catch (const s3::ConditionalRequestFailed&) {
        waits();
    } catch (const s3::PreconditionsUnsupported& e) {
        throw SyncStalled(bucket_capability::noteChanged(remote.ref(), e.what()), {.code = vh::diag::Code::S3Unsupported, .stage = vh::diag::Stage::Upload});
    } catch (const std::exception&) {
        if (!bound.moved) throw;   // a multipart upload gives its own reason
        waits();
    }
}

void CloudEngine::uploadTo(const Remote& remote, const std::shared_ptr<File>& f, Bound* bound) const {
    remote.requireWrite("upload");
    const auto backingPath = resolvedBackingPath(*this, f);
    if (!fs::exists(backingPath) || !fs::is_regular_file(backingPath))
        throw std::runtime_error("[CloudStorageEngine] Invalid file: " + f->path.string());
    vh::trash::keepBeforeOverwrite(*this, remote, *f);

    const fs::path s3Key = objectKeyOf(*f);
    const auto backingSize = fs::file_size(backingPath);

    if (!s3Vault()->encrypt_upstream) {
        if (backingSize == 0 && f->size_bytes == 0) {
            putContent(remote, s3Key, f, std::vector<uint8_t>{}, bound);
            return;
        }
        if (f->encryption_iv.empty())
            throw IntegrityError("Missing encryption metadata for local upload");
        auto snapshot = std::make_shared<File>(*f);
        snapshot->backing_path = backingPath;
        auto reader = openLocalReader(snapshot, {.integrity = IntegrityPolicy::Strict});
        putPlaintext(remote, s3Key, f, *reader, bound);
        return;
    }

    if (backingSize == 0) {
        if (!encryptionManager)
            throw vh::diag::Error({.code = vh::diag::Code::KeyMissing}, "[CloudStorageEngine] Encryption manager unavailable for empty encrypted upload");
        const auto ciphertext = encryptionManager->encrypt({}, f);
        if (opaqueLayout()) requireOpaqueHeader(ciphertext, *f);
        putContent(remote, s3Key, f, ciphertext, bound);
        return;
    }

    if (!f->content_hash) f->content_hash = db::query::fs::File::getContentHash(vault->id, f->path);
    if (opaqueLayout()) {
        std::vector<uint8_t> header(std::min<uint64_t>(backingSize, vl::vaultfmt::vhf1::kHeaderSize));
        if (std::ifstream in(backingPath, std::ios::binary);
            !in.read(reinterpret_cast<char*>(header.data()), static_cast<std::streamsize>(header.size())))
            throw vh::diag::Error({.code = vh::diag::Code::DiskFailed}, "[CloudStorageEngine] Could not read the sealed header of " + s3Key.string());
        requireOpaqueHeader(header, *f);
    }
    putContent(remote, s3Key, f, backingPath, backingSize, bound);
}

void CloudEngine::upload(const Remote& remote, const std::shared_ptr<File>& f, const std::vector<uint8_t>& buffer,
                         const bool isCiphertext) const {
    remote.requireWrite("upload");
    if (buffer.empty()) throw std::invalid_argument("[CloudStorageEngine] Buffer for upload cannot be empty");
    if (!f) throw std::invalid_argument("[CloudStorageEngine] Invalid file or buffer for upload");
    vh::trash::keepBeforeOverwrite(*this, remote, *f);

    if (!s3Vault()->encrypt_upstream) {
        const auto key = objectKeyOf(*f);
        if (isCiphertext) putContent(remote, key, f, decrypt(f, buffer));
        else putContent(remote, key, f, buffer);
        return;
    }

    if (opaqueLayout()) requireOpaqueHeader(buffer, *f);
    putContent(remote, objectKeyOf(*f), f, buffer);
}

s3::RequestOptions CloudEngine::uploadOptionsFor(const Remote& remote, const s3::provider::RequestOperation operation,
                                                 const std::shared_ptr<File>& f) const {
    auto options = remote.requestOptionsFor(operation, objectKeyOf(*f), f->path);
    if (!opaqueLayout()) options.metadata = getMetaMapFromFile(f);
    else if (f->encryption_iv.empty() || f->encrypted_with_key_version == 0)
        // Nothing of it goes on the object (its header carries the generation), but nothing unsealed goes up either.
        throw vh::diag::Error({.code = vh::diag::Code::IntegrityMismatch}, "[CloudStorageEngine] Missing encryption metadata for upload: " + objectKeyOf(*f));
    return options;
}

namespace {
    // Whether the bucket's answer to the PUT proves that it holds what was sent (`expected`: S3's ETag of those bytes);
    // a wrong checksum is a failed upload.
    bool proveUpload(const Remote& remote, const std::string& key, const std::string& expected) {
        const auto apiKey = remote.apiKey();
        return s3::etag::proves(s3::Controller::lastPutOutcome(), expected,
                                apiKey ? apiKey->provider : vh::vault::model::S3Provider::Other, key);
    }

    // What the PUT stored, for the index row and the manifest's object reference (spec 03 §3.3).
    void recordStoredObject(const std::shared_ptr<File>& f, const bool verified) {
        const auto outcome = s3::Controller::lastPutOutcome();
        f->remote_verified = verified;
        f->remote_etag = outcome.etag.empty() ? std::nullopt : std::make_optional(outcome.etag);
        f->remote_version_id = outcome.version_id && *outcome.version_id != "null" ? outcome.version_id : std::nullopt;
    }
}

bool CloudEngine::matchesPublishedUpload(const Remote& remote, const std::shared_ptr<File>& f,
                                         const std::string& expectedETag) const {
    using namespace vh::storage::object_headers;
    if (s3Vault()->encrypt_upstream || expectedETag.empty() || !f->content_hash) return false;
    const auto head = remote.controller()->getHeadObject(objectKeyOf(*f));
    if (!head || header_value(*head, "ETag") != expectedETag ||
        header_value(*head, "Content-Length") != std::to_string(f->size_bytes) ||
        header_value(*head, META_CONTENT_HASH) != f->content_hash ||
        header_value(*head, META_VH_ENCRYPTED) != "false")
        return false;
    f->remote_etag = expectedETag;
    f->remote_version_id = header_value(*head, "x-amz-version-id");
    return true;
}

void CloudEngine::putContent(const Remote& remote, const std::string& key, const std::shared_ptr<File>& f,
                             const fs::path& source, const uint64_t size, Bound* bound) const {
    const bool single = size < s3::Controller::MIN_PART_SIZE;
    if (bound && single) {
        std::vector<uint8_t> bytes(size);
        if (std::ifstream in(source, std::ios::binary);
            size && !in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size)))
            throw vh::diag::Error({.code = vh::diag::Code::DiskFailed}, "[CloudStorageEngine] Could not read the sealed file of " + key);
        putContent(remote, key, f, bytes, bound);
        return;
    }
    const auto options = uploadOptionsFor(remote, single ? s3::provider::RequestOperation::PutObject
                                                         : s3::provider::RequestOperation::CreateMultipartUpload, f);
    auto own = remote.noteOwnWrite(key, false, size, f);
    const auto partSize = single ? 0 : uploadPartSize(size, s3Vault()->encrypt_upstream);
    std::string expected;
    if (single) remote.controller()->uploadObjectWithMetadata(key, source, options);
    else if (bound) {
        std::ifstream in(source, std::ios::binary);
        s3::etag::Digest digest(partSize);
        bound->sending();
        remote.controller()->uploadMultipart(key, size, partSize, options,
                                             [&](const uint64_t offset, const std::span<uint8_t> out) -> std::size_t {
            if (!in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()))) return 0;
            digest.update(out);   // the parts are read once each, in order
            if (offset + out.size() == size) {
                bound->look();
                expected = digest.finish();
                bound->etagIs(expected);
            }
            return out.size();
        });
    } else remote.controller()->uploadLargeObject(key, source, partSize, options);
    own.done();
    recordStoredObject(f, proveUpload(remote, key, expected.empty() ? s3::etag::of(source, partSize) : expected));
}

void CloudEngine::putContent(const Remote& remote, const std::string& key, const std::shared_ptr<File>& f,
                             const std::vector<uint8_t>& bytes, Bound* bound) const {
    const bool single = bytes.size() < s3::Controller::MIN_PART_SIZE;
    const auto options = uploadOptionsFor(remote, single ? s3::provider::RequestOperation::PutObject
                                                         : s3::provider::RequestOperation::CreateMultipartUpload, f);
    auto own = remote.noteOwnWrite(key, false, bytes.size(), f);
    const auto partSize = single ? 0 : uploadPartSize(bytes.size(), s3Vault()->encrypt_upstream);
    const auto expected = s3::etag::of(bytes, partSize);
    if (bound) {
        if (!single || !bound->conditions) bound->look();
        bound->sending(expected);
    }
    if (bound && bound->conditions && single)
        remote.controller()->uploadBufferWithMetadataConditional(key, bytes, options, bound->ifMatch(), bound->ifNoneMatch());
    else if (single) remote.controller()->uploadBufferWithMetadata(key, bytes, options);
    else remote.controller()->uploadLargeObject(key, bytes, partSize, options);
    own.done();
    recordStoredObject(f, proveUpload(remote, key, expected));
}

void CloudEngine::putPlaintext(const Remote& remote, const std::string& key, const std::shared_ptr<File>& f,
                               PlaintextReader& source, Bound* bound) const {
    const auto size = source.size();
    if (size != f->size_bytes) throw IntegrityError("Upload source size does not match the vault entry");
    if (size < s3::Controller::MIN_PART_SIZE) {
        putContent(remote, key, f, source.readAllAuthenticated(s3::Controller::MIN_PART_SIZE), bound);
        return;
    }

    const auto options = uploadOptionsFor(remote, s3::provider::RequestOperation::CreateMultipartUpload, f);
    auto own = remote.noteOwnWrite(key, false, size, f);
    const auto partSize = uploadPartSize(size, false);
    s3::etag::Digest digest(partSize);
    std::string expected;
    if (bound) bound->sending();
    remote.controller()->uploadMultipart(key, size, partSize, options,
                                         [&](const uint64_t offset, const std::span<uint8_t> out) {
        const auto count = source.read(offset, out);
        digest.update(out.first(count));   // the parts are read once each, in order
        if (count == out.size() && offset + count == size) {
            source.requireAuthenticated();
            expected = digest.finish();
            if (bound) {
                bound->look();
                bound->etagIs(expected);
            }
        }
        return count;
    });
    own.done();
    recordStoredObject(f, proveUpload(remote, key, expected));
}

std::shared_ptr<File> CloudEngine::uploadBufferObject(
    const Remote& remote,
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
    file->remote_storage_class = remote.writeStorageClass(file->path);
    if (opaqueLayout()) file->object_uid = crypto::id::newObjectUid();   // a new file: its own object

    std::vector<uint8_t> payload;
    if (s3Vault()->encrypt_upstream) {
        if (!encryptionManager)
            throw vh::diag::Error({.code = vh::diag::Code::KeyMissing}, "[CloudStorageEngine] Encryption manager unavailable for buffer upload");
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
    const auto options = uploadOptionsFor(remote, single ? s3::provider::RequestOperation::PutObject
                                                         : s3::provider::RequestOperation::CreateMultipartUpload, file);
    auto own = remote.noteOwnWrite(s3Key, false, payload.size());
    const auto partSize = single ? 0 : uploadPartSize(payload.size(), s3Vault()->encrypt_upstream);
    if (single) remote.controller()->uploadBufferWithMetadata(s3Key, payload, options);
    else remote.controller()->uploadLargeObject(s3Key, payload, partSize, options);
    own.done();
    const bool verified = proveUpload(remote, s3Key, s3::etag::of(payload, partSize));
    if (opaqueLayout()) recordStoredObject(file, verified);

    return file;
}

std::vector<uint8_t> CloudEngine::downloadToBuffer(const Remote& remote, const fs::path& rel_path) const {
    std::vector<uint8_t> buffer;
    remote.controller()->downloadToBuffer(objectKeyForPath(rel_path), buffer);
    return buffer;
}

std::vector<uint8_t> CloudEngine::decryptRemotePayload(
    const Remote& remote,
    const fs::path& rel_path,
    const std::vector<uint8_t>& payload,
    const std::shared_ptr<File>& remoteFile) const {
    return decryptRemotePayload(remote, rel_path, payload, remoteFile, RemoteEncryptionResolveOptions{});
}

std::vector<uint8_t> CloudEngine::decryptRemotePayload(
    const Remote& remote,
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
    const auto context = resolveRemoteEncryptionContext(remote, rel_path, remoteFile, options);
    if (!context.encrypted) return payload;
    if (!context.payload)
        throw vh::diag::Error({.code = vh::diag::Code::IntegrityMismatch}, "[CloudStorageEngine] No IV found for encrypted file: " + rel_path.string());

    const auto& [iv_b64, key_version] = *context.payload;
    return encryptionManager->decrypt(payload, iv_b64, key_version);
}

std::shared_ptr<File> CloudEngine::downloadFile(const Remote& remote, const fs::path& rel_path) {
    return downloadFileWithRemoteMetadata(remote, rel_path, nullptr);
}

std::shared_ptr<File> CloudEngine::downloadFile(const Remote& remote, const std::shared_ptr<File>& remoteFile,
                                                const std::optional<std::string>& expectedSourceId) {
    if (!remoteFile) throw std::invalid_argument("[CloudStorageEngine] Cannot download null remote file");
    return downloadFileWithRemoteMetadata(remote, remoteFile->path, remoteFile, expectedSourceId);
}

std::shared_ptr<File> CloudEngine::downloadFileWithRemoteMetadata(
    const Remote& remote,
    const fs::path& rel_path,
    const std::shared_ptr<File>& remoteFile,
    const std::optional<std::string>& expectedSourceId) {
    std::vector<uint8_t> buffer;
    if (opaqueLayout() && remoteFile && remoteFile->object_uid)
        remote.controller()->downloadToBuffer(vl::vaultfmt::keys::contentKey(*remoteFile->object_uid), buffer);
    else buffer = downloadToBuffer(remote, rel_path);

    buffer = decryptRemotePayload(
        remote,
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
            .expected_source_id = expectedSourceId,
            .version_reason = recovery::local::Reason::Download,
            .mtime = mtime
        });

    preview::render::enqueueThumbnails(shared_from_this(), f, buffer);

    return f;
}

namespace cloud_engine_index_detail {

// The mount, the gateway and the console read a file through its cached entry (size, IV, key version). One whose row was
// written to the database only stayed as it had been cached until the next restart: 0 bytes for a new file, the old size and
// generation for a changed one. Updated in place under the file's content lock, as an overwrite does: a save that waits for
// that lock still finds the same entry.
void refreshCachedRow(const unsigned int fileId, const fs::path& fusePath) {
    const auto& cache = vh::runtime::Deps::get().fsCache;
    if (!cache) return;
    try {
        const auto stored = vh::db::query::fs::File::getFileById(fileId);
        const auto cached = std::dynamic_pointer_cast<File>(cache->getEntry(fusePath));
        if (!stored || !cached || cached->id != fileId) return;   // moved or removed meanwhile, which updated the cache
        vh::fuse::WorkingCopies::instance().updateLiveEntry(*cached, *stored);
        if (cached->parent_id) (void)cache->refreshDirStats(*cached->parent_id);
    } catch (const std::exception& e) {
        vh::log::Registry::cloud()->warn("[CloudStorageEngine] The cached entry of file {} was dropped, not refreshed: {}", fileId,
                                         e.what());
        cache->evictId(fileId);   // read from the database at the next look
    }
}

}

std::shared_ptr<File> CloudEngine::indexAndDeleteFile(const Remote& remote, const std::shared_ptr<File>& listed,
                                                      const std::optional<std::string>& expectedSourceId) {
    if (!listed) throw std::invalid_argument("[CloudStorageEngine] Cannot index null remote file");
    auto remoteFile = listed;
    if (opaqueLayout() && listed->object_uid && (listed->encryption_iv.empty() || listed->encrypted_with_key_version == 0)) {
        // A row from a listing or an event: the object's header names its generation (one ranged GET), and its size
        // is the sealed one.
        remoteFile = std::make_shared<File>(*listed);
        std::tie(remoteFile->encryption_iv, remoteFile->encrypted_with_key_version) =
            opaqueObjectGeneration(remote, *listed->object_uid);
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
    auto expected = expectedSourceId;
    if (!indexed) {
        indexed = Filesystem::createFile({
            .path = rel_path,
            .fuse_path = vaultPathToFusePath(rel_path),
            .buffer = {},
            .engine = shared_from_this(),
            .user = owner,
            .overwrite = true,
            .expected_source_id = expected
        });
        if (expected) expected = generationOf(*indexed).sourceId();
    }

    // Under the file's content lock with the row re-read: a seal or overwrite that renamed new bytes over the backing
    // file since the lookup would otherwise be retained (linked) under the old IV, then dropped as "index-only".
    std::scoped_lock contentLock(Filesystem::contentWriteMutex(indexed->id));
    if (auto fresh = db::query::fs::File::getFileById(indexed->id)) indexed = std::move(fresh);
    else if (expected) throw ContentConflict("The file was removed meanwhile");
    if (expected) {
        if (indexed->path != rel_path || generationOf(*indexed).sourceId() != *expected)
            throw ContentConflict("The file changed meanwhile");
        if (indexed->inode && vh::fuse::WorkingCopies::instance().isOpen(*indexed->inode))
            throw ContentConflict("The file is open through the mounted filesystem");
    }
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
    // After the old copy is gone: nobody reads its bytes as the new generation.
    cloud_engine_index_detail::refreshCachedRow(indexed->id, vaultPathToFusePath(rel_path));
    return indexed;
}

unsigned CloudEngine::ensureRecoveryEnvelopes(const Remote& remote) const {
    if (!vault || !encryptionManager) return 0;
    remote.requireWrite("recovery envelope PUT");
    const auto& keys = *encryptionManager;
    std::vector<uint32_t> versions;
    for (const auto v : keys.retainedKeyVersions()) versions.push_back(v);
    const auto written = vh::vault::envelopes::ensure(vault->id, versions, [&](const uint32_t v) -> crypto::SecretKeyPtr {
        try {
            return keys.historicalKeySnapshot(v);
        } catch (const std::exception&) {
            return nullptr;  // not held here: nothing to wrap
        }
    }, remote.ref()) + (remotes_.size() > 1 ? vh::vault::envelopes::copyMissing(remote.ref()) : 0);
    if (written > 0) remote.requestManifestPublish();
    return written;
}

std::optional<ContentArchived> CloudEngine::selectedDownloadBlocked(const Remote& remote,
                                                                    const std::shared_ptr<File>& remoteFile) const {
    namespace archive = s3::archive;
    if (!remoteFile) return std::nullopt;
    auto status = archive::fromIndex(remoteFile->remote_storage_class, remoteFile->remote_restore_status);
    if (status.state == archive::State::Archived) return archive::blocked(status, remoteFile->path.string());
    // Every other class is read as it is. An object whose restore was requested, and an Intelligent-Tiering one (which
    // AWS may have archived since the index saw it), is asked about.
    if (status.state == archive::State::Readable && status.storage_class != "INTELLIGENT_TIERING") return std::nullopt;

    const auto key = opaqueLayout() && remoteFile->object_uid ? vl::vaultfmt::keys::contentKey(*remoteFile->object_uid)
                                                              : objectKeyForPath(remoteFile->path);
    const auto head = remote.headObjectKey(key);
    if (!head) return ContentArchived(status.storage_class, false, "whether the object can be read is unknown (its HEAD "
                                                                   "failed): " + remoteFile->path.string());
    noteArchiveState(remote, key, head->archive);
    if (!head->archive.blocksRead()) return std::nullopt;
    return archive::blocked(head->archive, remoteFile->path.string());
}

std::optional<ContentArchived> CloudEngine::firstArchived(const std::vector<std::shared_ptr<File>>& files) const {
    using Index = db::query::sync::RemoteObjectIndex;
    if (!vault) return std::nullopt;

    std::vector<const File*> notHere;
    for (const auto& file : files) {
        std::error_code ec;
        if (file && file->size_bytes > 0 && !fs::exists(file->backing_path, ec)) notHere.push_back(file.get());
    }
    // One query for many files, instead of one each.
    constexpr std::size_t kLookedUpOneByOne = 64;
    std::unordered_map<uint32_t, std::unordered_map<std::string, std::shared_ptr<File>>> indexes;   // by remote
    IndexLookup indexed;
    if (notHere.size() > kLookedUpOneByOne) {
        for (const auto& remote : remotes_)
            for (auto& row : Index::listFiles(remote->ref()))
                if (row) indexes[remote->ref().id].emplace(stripLeadingSlash(row->path).string(), row);
        indexed = [&indexes](const Remote& remote, const std::string& key) -> std::shared_ptr<File> {
            const auto& index = indexes[remote.ref().id];
            const auto found = index.find(key);
            return found == index.end() ? nullptr : found->second;
        };
    }

    for (const auto* file : notHere) {
        const auto copies = currentCopies(*file, indexed);
        if (std::ranges::any_of(copies, [](const Copy& c) { return c.archive.state == s3::archive::State::Readable; }))
            continue;   // one that is only out of reach now is no reason to ask for a restore
        std::optional<ContentArchived> refused;
        for (const auto& copy : copies) {
            auto blocked = stillArchived(copy, *file);
            if (!blocked) {
                refused.reset();
                break;
            }
            if (!refused) refused = std::move(blocked);
        }
        if (refused) return refused;
    }
    return std::nullopt;
}

void CloudEngine::noteArchiveState(const Remote& remote, const std::string& objectKey,
                                   const s3::archive::Status& status) const {
    if (!vault) return;
    {
        // A read refused a moment ago is remembered for a while (hydrate): not past news about the object.
        const auto key = stripLeadingSlash(objectKey);
        std::scoped_lock lock(hydrateMutex_);
        std::erase_if(hydrateFailures_, [&](const auto& item) {
            return item.second.remote == remote.ref() && stripLeadingSlash(item.second.object_key) == key;
        });
    }
    try {
        db::query::sync::RemoteObjectIndex::setRestoreStatus(remote.ref(), stripLeadingSlash(objectKey).string(),
                                                             s3::archive::indexValue(status));
    } catch (const std::exception& e) {
        // Only what the index says about it: the next request for the object asks the provider again.
        log::Registry::cloud()->warn("[CloudStorageEngine] Could not record the restore state of {} in vault {}: {}",
                                     log::path(objectKey), vault->id, e.what());
    }
}

bool CloudEngine::remoteFileIsEncrypted(const Remote& remote, const fs::path& rel_path) const {
    if (opaqueLayout()) return true;   // every object of an opaque_v1 vault is sealed
    return resolveRemoteEncryptionContext(remote, rel_path, nullptr, RemoteEncryptionResolveOptions{}).encrypted;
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

std::optional<std::pair<std::string, unsigned int>>
CloudEngine::getRemoteIVBase64AndVersion(const Remote& remote, const fs::path& rel_path) const {
    // opaque_v1 objects carry no vh-iv: the header names the generation, and callers fall back to the row's.
    if (opaqueLayout()) return std::nullopt;
    const auto context = resolveRemoteEncryptionContext(remote, rel_path, nullptr, RemoteEncryptionResolveOptions{});
    if (!context.payload) {
        log::Registry::cloud()->error("[CloudStorageEngine] No IV or key version found for encrypted file: {}", log::path(rel_path));
        return std::nullopt;
    }

    return context.payload;
}

CloudEngine::RemoteEncryptionContext CloudEngine::resolveRemoteEncryptionContext(
    const Remote& remote,
    const fs::path& rel_path,
    const std::shared_ptr<File>& remoteFile,
    const RemoteEncryptionResolveOptions options) const {
    using namespace vh::storage::object_headers;
    const auto filePayload = encryption_payload_from_file(remoteFile, options.trust_file_encryption_metadata);

    bool headLoaded = false;
    std::optional<std::unordered_map<std::string, std::string>> head;
    const auto loadHead = [&]() -> const std::optional<std::unordered_map<std::string, std::string>>& {
        if (!headLoaded) {
            head = remote.controller()->getHeadObject(stripLeadingSlash(rel_path));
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

std::optional<Remote::ObjectHead> CloudEngine::headRemoteObject(const Remote& remote, const fs::path& rel_path) const {
    if (opaqueLayout()) {
        const auto uid = db::query::sync::ObjectIdentity::uidAtPath(vault->id, makeAbsolute(rel_path));
        if (!uid) return std::nullopt;   // no file there: no object
        return remote.headObjectKey(vl::vaultfmt::keys::contentKey(*uid));
    }
    return remote.headObjectKey(stripLeadingSlash(rel_path).string());
}

std::optional<Remote::ObjectHead> CloudEngine::headRemoteObjectStrict(const Remote& remote,
                                                                      const fs::path& rel_path) const {
    if (opaqueLayout()) {
        const auto uid = db::query::sync::ObjectIdentity::uidAtPath(vault->id, makeAbsolute(rel_path));
        if (!uid) return std::nullopt;
        return remote.headObjectKeyStrict(vl::vaultfmt::keys::contentKey(*uid));
    }
    return remote.headObjectKeyStrict(stripLeadingSlash(rel_path).string());
}

std::vector<uint8_t> CloudEngine::fetchRemotePlaintext(const Remote& remote, const std::shared_ptr<File>& remoteFile,
                                                       const std::optional<std::string>& ifMatch,
                                                       const std::optional<uint64_t> maxBytes) const {
    if (!remoteFile) throw std::invalid_argument("[CloudStorageEngine] Cannot fetch a null remote file");
    const auto relPath = makeAbsolute(remoteFile->path);
    std::vector<uint8_t> payload;
    if (remoteFile->size_bytes) payload.reserve(maxBytes ? std::min<uint64_t>(remoteFile->size_bytes, *maxBytes)
                                                         : remoteFile->size_bytes);
    remote.controller()->streamObject(
        opaqueLayout() && remoteFile->object_uid ? vl::vaultfmt::keys::contentKey(*remoteFile->object_uid)
                                                 : objectKeyForPath(relPath),
        s3::GetObjectOptions{.range = std::nullopt, .if_match = ifMatch, .max_body_bytes = maxBytes},
        [&](const std::span<const uint8_t> chunk) { payload.insert(payload.end(), chunk.begin(), chunk.end()); });
    return decryptRemotePayload(remote, relPath, payload, remoteFile, RemoteEncryptionResolveOptions{true, true});
}

std::shared_ptr<File> CloudEngine::replaceLocalContent(const fs::path& rel_path, const std::vector<uint8_t>& plaintext,
                                                       const std::string& expectedSourceId,
                                                       const recovery::local::Reason reason) {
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
        .expected_source_id = expectedSourceId,
        .version_reason = reason
    });
    preview::render::enqueueThumbnails(shared_from_this(), f, plaintext);
    return f;
}

void CloudEngine::setRemoteFetchGate(RemoteFetchGate gate) { fetchGate_ = std::move(gate); }

void CloudEngine::setRangedReadLimits(const RangedReadLimits& limits) { rangedLimits_ = limits; }

void CloudEngine::setHydrateCatalogCommitForTesting(HydrateCatalogCommit commit) { catalogCommit_ = std::move(commit); }

void CloudEngine::purge(const fs::path& rel_path) const {
    // Before anything goes locally: a purge a bucket can't take leaves every copy as it is.
    for (const auto& remote : remotes_) remote->requireWrite("delete");
    const auto key = objectKeyForPath(rel_path);   // before the row goes: opaque_v1 resolves the uid through it
    discardLocally(rel_path);
    for (const auto& remote : remotes_) removeRemoteKey(*remote, key, rel_path);
}

void CloudEngine::purge(const std::shared_ptr<file::Trashed>& f) const {
    for (const auto& remote : remotes_) remote->requireWrite("delete");
    removeLocally(f);
    for (const auto& remote : remotes_) removeRemotely(*remote, f);
}

void CloudEngine::removeRemotely(const Remote& remote, const fs::path& rel_path) const {
    removeRemoteKey(remote, objectKeyForPath(rel_path), rel_path);
}

void CloudEngine::removeRemoteKey(const Remote& remote, const std::string& key, const fs::path& rel_path) const {
    remote.requireWrite("delete");
    auto own = remote.noteOwnWrite(key, true, std::nullopt);
    remote.controller()->deleteObject(key);
    own.done();
    // The file may still be indexed (remote-only removal); its derived artifacts go with the remote copy, as the
    // path-keyed thumbnails did. After removeLocally the row (and its artifacts) are already gone.
    if (const auto file = db::query::fs::File::getFileByPath(vault->id, makeAbsolute(rel_path)))
        purgeDerivedArtifacts(file->id);
}

void CloudEngine::removeRemotely(const Remote& remote, const std::shared_ptr<file::Trashed>& f) const {
    remote.requireWrite("delete");
    // Trashing ended the file id and dropped its derived artifacts.
    const auto key = objectKeyOf(*f);
    auto own = remote.noteOwnWrite(key, true, std::nullopt);
    remote.controller()->deleteObject(key);
    own.done();
}

std::shared_ptr<vh::vault::model::S3Vault> CloudEngine::s3Vault() const { return std::static_pointer_cast<vh::vault::model::S3Vault>(vault); }

std::shared_ptr<RemotePolicy> CloudEngine::remote_policy() const {
    return std::static_pointer_cast<RemotePolicy>(sync);
}
