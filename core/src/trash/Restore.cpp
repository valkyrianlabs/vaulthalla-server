#include "trash/Restore.hpp"

#include "crypto/id/Generator.hpp"
#include "crypto/util/hash.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/sync/ObjectIdentity.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "fs/tree_apply/TreeApply.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "rbac/identities/User.hpp"
#include "recovery/Store.hpp"
#include "recovery/local/Versions.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Archive.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Purge.hpp"
#include "trash/Room.hpp"
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>

#include <system_error>

namespace vh::trash {

namespace restore_detail {

namespace sfs = std::filesystem;
namespace store = recovery::store;
using Q = db::query::fs::Trash;
using fs::model::file::Trashed;

// Files may be in a bucket alone here, as the strategy cache leaves them.
bool mayStayInBucket(const storage::CloudEngine& engine) {
    const auto policy = engine.remote_policy();
    return policy && policy->strategy == sync::model::RemotePolicy::Strategy::Cache;
}

sfs::path nameFor(const sfs::path& wanted, const unsigned attempt) {
    if (attempt == 0) return wanted;
    const auto suffix = attempt == 1 ? std::string(" (restored)") : fmt::format(" (restored {})", attempt);
    const auto name = wanted.filename().string();
    const auto ext = name.starts_with('.') && name.find('.', 1) == std::string::npos ? std::string() : wanted.extension().string();
    return wanted.parent_path() / (name.substr(0, name.size() - ext.size()) + suffix + ext);
}

// What the object in the bucket is sealed as: by the index, or by the row while nothing can have sealed it again since (a
// layout migration does). nullopt: only the object itself says.
struct Generation {
    std::string iv;
    unsigned int keyVersion{};
};
std::optional<Generation> generationOf(const storage::CloudEngine& engine, const Trashed& file, const fs::model::File& indexed) {
    if (!indexed.encryption_iv.empty() && indexed.encrypted_with_key_version)
        return Generation{indexed.encryption_iv, indexed.encrypted_with_key_version};
    if (!file.encryption_iv || file.encryption_iv->empty() || !file.encrypted_with_key_version) return std::nullopt;
    if (engine.opaqueLayout() && !vault::content::isVhf1(*file.encryption_iv)) return std::nullopt;
    return Generation{*file.encryption_iv, file.encrypted_with_key_version};
}

// The blob's sealed bytes at `to` as well: they take no room of their own, but where the file system can't link them.
void linkOrCopy(const store::BlobHandle& blob, const sfs::path& to) {
    std::error_code ec;
    sfs::create_hard_link(blob.path, to, ec);   // sealed files are replaced, never written in place
    if (!ec) return;
    storage::disk::require(sfs::file_size(blob.path));
    sfs::copy_file(blob.path, to);
}

// The sealed bytes at their new place. The generation stays what it was, unless its key has retired since, or the content
// becomes a file of its own: then it is sealed for that one.
void place(const storage::Engine& engine, const store::BlobHandle& blob, const Trashed& file, const sfs::path& to, Q::Place& at) {
    fs::tree_apply::ensureBackingDirectory(to.parent_path());
    if (blob.row.key_version == engine.encryptionManager->currentKey().version && !file.content_of) {
        linkOrCopy(blob, to);
        at.encryption_iv = blob.row.encryption_iv;
        at.key_version = blob.row.key_version;
        at.content_hash = blob.row.content_hash;
    } else {
        const auto sealed = std::make_shared<fs::model::File>();
        sealed->object_uid = file.object_uid;
        storage::disk::require(vault::content::newSealedSize(blob.row.plaintext_bytes));
        engine.encryptionManager->resealFileToCurrent(blob.path, blob.row.encryption_iv, blob.row.key_version, to, sealed);
        at.encryption_iv = sealed->encryption_iv;
        at.key_version = sealed->encrypted_with_key_version;
        at.facts = sealed->facts;
        at.content_hash.reset();   // that was of the bytes as they were sealed before
    }
    if (!at.content_hash) at.content_hash = crypto::hash::blake2b(to);
    fs::ops::fsyncFile(to);
    fs::ops::fsyncDirectory(to.parent_path());
}

}

Source sourceOf(const storage::Engine& engine, const fs::model::file::Trashed& file) {
    using namespace restore_detail;
    namespace archive = storage::s3::archive;
    Source out;
    if (file.size_bytes == 0) {
        out.here = true;
        return out;
    }
    if (file.blob_id)
        if (const auto blob = store::open(store::vaultRef(*engine.vault), *file.blob_id); blob && blob->present) {
            out.here = true;
            return out;
        }
    const auto* cloud = dynamic_cast<const storage::CloudEngine*>(&engine);
    if (!cloud || (cloud->opaqueLayout() && !file.storedUid())) return out;
    const auto key = cloud->objectKeyOf(file);
    const auto current = engine.encryptionManager->currentKey().version;
    for (const auto* remote : cloud->readableRemotes()) {
        const auto row = db::query::sync::RemoteObjectIndex::getFile(remote->ref(), key);
        if (!row || !isObjectOf(*cloud, file, *row)) continue;
        const auto status = archive::fromIndex(row->remote_storage_class, row->remote_restore_status);
        if (out.bucket && status.state == archive::State::Archived) continue;
        out.bucket = remote;
        out.archived = status.state == archive::State::Archived ? status.storage_class : std::string();
        const auto generation = generationOf(*cloud, file, *row);
        out.stays_in_bucket = !file.content_of && generation && (!out.archived.empty() ||
                                             (mayStayInBucket(*cloud) && generation->keyVersion == current));
        if (status.state == archive::State::Readable) break;
    }
    return out;
}

std::unordered_map<uint32_t, Whereabouts> whereabouts(const storage::Engine& engine,
                                                      const std::vector<std::shared_ptr<fs::model::file::Trashed>>& files) {
    std::unordered_map<uint32_t, Whereabouts> out;
    for (const auto& f : files) out[f->id].here = f->blob_id || f->size_bytes == 0;
    const auto* cloud = dynamic_cast<const storage::CloudEngine*>(&engine);
    if (!cloud || files.empty()) return out;
    std::unordered_map<uint32_t, std::string> keys;
    std::vector<std::string> all;
    for (const auto& f : files)
        if (!cloud->opaqueLayout() || f->storedUid()) all.push_back(keys[f->id] = cloud->objectKeyOf(*f));
    for (const auto& remote : cloud->remotes()) {
        const auto indexed = db::query::sync::RemoteObjectIndex::getFiles(remote->ref(), all);
        for (const auto& f : files) {
            const auto key = keys.find(f->id);
            const auto row = key == keys.end() ? indexed.end() : indexed.find(key->second);
            if (row == indexed.end() || !isObjectOf(*cloud, *f, *row->second)) continue;
            auto& w = out[f->id];
            ++w.buckets;
            w.bucket_bytes += row->second->size_bytes;
            w.bucket = remote->row().name;
        }
    }
    return out;
}

Restored restore(const std::shared_ptr<storage::Engine>& engine, const fs::model::file::Trashed& file,
                 const std::shared_ptr<rbac::identities::User>& user) {
    using namespace restore_detail;
    const Reading reading(file.id);
    const auto& cache = runtime::Deps::get().fsCache;
    const auto ref = store::vaultRef(*engine->vault);
    const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(engine);

    // Its folders, as they were.
    const auto folder = file.path.parent_path();
    for (sfs::path at = "/"; const auto& part : folder.relative_path()) {
        at /= part;
        const auto entry = cache->getEntry(engine->vaultPathToFusePath(at));
        if (entry && !entry->isDirectory())
            throw ops::Conflict(at.string() + " is a file now, so " + file.path.string() + " can't come back into it. Move it "
                                "away first");
    }
    if (!cache->entryExists(engine->vaultPathToFusePath(folder))) engine->mkdir(folder, user);
    const auto parent = cache->getEntry(engine->vaultPathToFusePath(folder));
    if (!parent) throw std::runtime_error("the folder " + folder.string() + " could not be made again");

    auto row = std::make_shared<Trashed>(file);
    if (file.content_of) row->object_uid = crypto::id::newObjectUid();   // a file of its own
    for (unsigned attempt = 0; attempt < 1000; ++attempt) {
        const auto path = nameFor(file.path, attempt);
        const auto fusePath = engine->vaultPathToFusePath(path);
        if (cache->entryExists(fusePath)) continue;

        // Content only a bucket has comes here first, but where files may stay there: under the same key.
        const auto source = sourceOf(*engine, *row);
        if (!source.any()) {
            if (const auto at = whereabouts(*engine, {row}).at(row->id); at.buckets)
                throw ops::Conflict("the content of " + file.path.string() + " is only in remote " + at.bucket +
                                    ", which can't be read now");
            throw ops::Refused("trash_content_gone", "nobody holds the content of " + file.path.string() + " any more");
        }
        const bool inBucket = !source.here && source.stays_in_bucket && (cloud->opaqueLayout() || attempt == 0);
        if (!source.here && !inBucket) {
            cloud->fetchTrashed(*source.bucket, *row);
            row = Q::get(file.id);
            if (!row || !row->blob_id) throw ops::Conflict(file.path.string() + " is not in the trash any more");
            if (file.content_of) row->object_uid = crypto::id::newObjectUid();
        }

        Q::Place at{.parent_id = static_cast<unsigned int>(parent->id), .name = path.filename().string(),
                    .path = path.generic_string(),
                    .base32_alias = crypto::id::Generator({.namespace_token = path.filename().string()}).generate(),
                    .inode = cache->assignInode(fusePath), .encryption_iv = {}, .key_version = 0,
                    .content_hash = row->content_hash, .user_id = static_cast<unsigned int>(user->id)};
        const auto backing = parent->backing_path / at.base32_alias;
        if (row->size_bytes == 0) {
            fs::tree_apply::ensureBackingDirectory(backing.parent_path());
            fs::ops::writeFileAtomic(backing, {});
        } else if (inBucket) {
            const auto indexed = db::query::sync::RemoteObjectIndex::getFile(source.bucket->ref(), cloud->objectKeyOf(*row));
            const auto generation = indexed ? generationOf(*cloud, *row, *indexed) : std::nullopt;
            if (!generation) continue;   // the object went a moment ago
            at.encryption_iv = generation->iv;
            at.key_version = generation->keyVersion;
        } else {
            const auto blob = store::open(ref, *row->blob_id);
            if (!blob || !blob->present)
                throw ops::Refused("trash_content_gone", "the content of " + file.path.string() + " is missing on this server");
            place(*engine, *blob, *row, backing, at);
        }

        std::optional<unsigned int> id;
        try {
            id = db::Transactions::exec("trash::restore", [&](pqxx::work& txn) { return Q::bringBack(txn, *row, at); });
        } catch (...) {
            std::error_code ec;
            sfs::remove(backing, ec);
            throw;
        }
        if (!id) {
            std::error_code ec;
            sfs::remove(backing, ec);
            const auto now = Q::get(file.id);
            if (!now || now->deleted_at || now->emptied_at)
                throw ops::Conflict(file.path.string() + " is not in the trash any more");
            continue;   // the name was taken a moment ago
        }
        if (row->blob_id) (void)store::removeBlobs(ref, {*row->blob_id});   // the file has the bytes now
        fs::tree_apply::cacheFresh(fs::tree_apply::Target::of(engine->vault->id), *id);
        log::Registry::storage()->info("[Trash] Vault {}: {} is back{}", engine->vault->id, log::file(*id, path),
                                       attempt ? " under another name, as its own is in use" : "");
        return {.id = *id, .path = path, .renamed = attempt > 0, .only_in_bucket = inBucket,
                .archived = inBucket ? source.archived : std::string()};
    }
    throw ops::Conflict("no free name for " + file.path.string());
}

std::shared_ptr<fs::model::File> fileOf(const fs::model::file::Trashed& content) {
    return content.content_of ? db::query::sync::ObjectIdentity::fileByUid(content.vault_id, *content.content_of) : nullptr;
}

Restored putBack(const std::shared_ptr<storage::Engine>& engine, const fs::model::file::Trashed& content,
                 const fs::model::File& into, const std::shared_ptr<rbac::identities::User>& user) {
    using namespace restore_detail;
    const Reading reading(content.id);
    const auto ref = store::vaultRef(*engine->vault);
    auto row = std::make_shared<Trashed>(content);
    if (!row->blob_id) {
        const auto source = sourceOf(*engine, *row);
        if (!source.bucket)
            throw ops::Refused("trash_content_gone", "nobody holds the content of " + content.path.string() + " any more");
        std::static_pointer_cast<storage::CloudEngine>(engine)->fetchTrashed(*source.bucket, *row);
        row = Q::get(content.id);
        if (!row || !row->blob_id) throw ops::Conflict(content.path.string() + " is not in the trash any more");
    }
    const auto blob = store::open(ref, *row->blob_id);
    if (!blob || !blob->present)
        throw ops::Refused("trash_content_gone", "the content of " + content.path.string() + " is missing on this server");

    fs::NewFileContext ctx{.path = into.path, .fuse_path = engine->vaultPathToFusePath(into.path), .engine = engine, .user = user,
                           .overwrite = true, .expected_source_id = storage::generationOf(into).sourceId(),
                           .version_reason = recovery::local::Reason::Restore, .asked = true, .must_keep = true};
    ctx.sealed = [&](const sfs::path& dst) -> fs::SealedContent {
        const auto& b = blob->row;
        if (b.key_version == engine->encryptionManager->currentKey().version && row->storedUid() == into.object_uid) {
            linkOrCopy(*blob, dst);
            return {.encryption_iv = b.encryption_iv, .key_version = b.key_version, .plaintext_size = b.plaintext_bytes,
                    .mime_type = row->mime_type, .content_hash = b.content_hash, .facts = {}};
        }
        const auto sealed = std::make_shared<fs::model::File>();
        sealed->object_uid = into.object_uid;
        storage::disk::require(vault::content::newSealedSize(b.plaintext_bytes));
        engine->encryptionManager->resealFileToCurrent(blob->path, b.encryption_iv, b.key_version, dst, sealed);
        return {.encryption_iv = sealed->encryption_iv, .key_version = sealed->encrypted_with_key_version,
                .plaintext_size = b.plaintext_bytes, .mime_type = row->mime_type, .content_hash = std::nullopt,
                .facts = sealed->facts};
    };
    std::shared_ptr<fs::model::File> now;
    try {
        now = fs::Filesystem::createFile(ctx);
    } catch (const fs::ContentConflict& e) {
        throw ops::Conflict(into.path.string() + " was not changed: " + e.what());
    }
    if (Q::finishRestored(content.id)) (void)store::removeBlobs(ref, {*row->blob_id});   // the file has the bytes now
    log::Registry::storage()->info("[Trash] Vault {}: {} has the content of trash entry {} again", engine->vault->id,
                                   log::file(now->id, now->path), content.id);
    return {.id = now->id, .path = now->path, .in_place = true};
}

}
