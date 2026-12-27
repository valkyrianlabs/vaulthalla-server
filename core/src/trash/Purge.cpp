#include "trash/Purge.hpp"

#include "config/Config.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/ETagProof.hpp"
#include "trash/Hold.hpp"
#include "trash/Restore.hpp"
#include "trash/Room.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <filesystem>
#include <optional>
#include <ranges>
#include <stdexcept>

namespace vh::trash {

namespace purge_detail {

using Q = db::query::fs::Trash;
using Index = db::query::sync::RemoteObjectIndex;

}

std::unordered_set<uint32_t> provenInBucket(const storage::CloudEngine& engine, const std::vector<purge_detail::Q::Row>& files) {
    std::unordered_map<uint32_t, std::string> keys;
    std::vector<std::string> all;
    for (const auto& f : files)
        if (!f->content_of && f->encryption_iv && !f->encryption_iv->empty() && (!engine.opaqueLayout() || f->object_uid))
            all.push_back(keys[f->id] = engine.objectKeyOf(*f));
    std::unordered_set<uint32_t> out;
    for (const auto& remote : engine.remotes()) {
        if (!remote->allowsReads()) continue;
        const auto indexed = purge_detail::Index::getFiles(remote->ref(), all);
        for (const auto& f : files) {
            const auto key = keys.find(f->id);
            const auto it = key == keys.end() ? indexed.end() : indexed.find(key->second);
            if (it == indexed.end()) continue;
            const auto& row = it->second;
            if (row->remote_verified && row->encryption_iv == *f->encryption_iv &&
                row->encrypted_with_key_version == f->encrypted_with_key_version && isObjectOf(engine, *f, *row) &&
                storage::s3::archive::fromIndex(row->remote_storage_class, row->remote_restore_status).state ==
                    storage::s3::archive::State::Readable)
                out.insert(f->id);
        }
    }
    return out;
}

void freeContent(const recovery::store::VaultRef& vault, const std::vector<uint32_t>& ids) noexcept {
    try {
        recovery::store::removeBlobs(vault, purge_detail::Q::releaseBlobs(ids));
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[Trash] Vault {}: the content of {} file(s) was not freed yet: {}", vault.id,
                                       ids.size(), e.what());   // the next pass finds them (expire)
    }
}

std::vector<uint32_t> empty(const storage::Engine& engine, const std::vector<uint32_t>& ids, const purge_detail::Q::Why why) {
    const auto ended = purge_detail::Q::empty(ids, why);
    if (!ended.empty()) freeContent(recovery::store::vaultRef(*engine.vault), ended);
    return ended;
}

namespace purge_detail {

// What a trash row says of the object that was under the file's name (files_trashed.remote_etag).
struct NotedObject {
    std::string etag, iv, hash;   // at most one of them
};

NotedObject notedObject(const std::string& text) {
    if (text.starts_with("iv:")) return {.etag = {}, .iv = text.substr(3), .hash = {}};
    if (text.starts_with("hash:")) return {.etag = {}, .iv = {}, .hash = text.substr(5)};
    return {.etag = storage::s3::etag::unquoted(text), .iv = {}, .hash = {}};
}

// Whether an object that shows these is the noted one; nothing when they don't say.
std::optional<bool> isNoted(const NotedObject& noted, const std::string& etag, const std::string& iv,
                            const std::optional<std::string>& hash) {
    if (!noted.etag.empty() && !etag.empty()) return noted.etag == storage::s3::etag::unquoted(etag);
    if (!noted.iv.empty() && !iv.empty()) return noted.iv == iv;
    if (!noted.hash.empty() && hash && !hash->empty()) return noted.hash == *hash;
    return std::nullopt;
}

}

bool isObjectOf(const storage::CloudEngine& engine, const fs::model::file::Trashed& file, const fs::model::File& indexed) {
    using namespace purge_detail;
    // What a file held before is there only until the file is sent again, under the same key.
    if (engine.opaqueLayout())
        return !file.content_of || indexed.encryption_iv.empty() || indexed.encryption_iv == file.encryption_iv.value_or("");
    // Its content is sealed under a generation of its own: the same one is the same object, whatever its ETag.
    if (file.encryption_iv && !file.encryption_iv->empty() && indexed.encryption_iv == *file.encryption_iv) return true;
    if (!file.remote_etag) return false;   // nothing was there when it was deleted: somebody else put it there since
    const auto noted = notedObject(*file.remote_etag);
    const auto etag = indexed.remote_etag.value_or("");
    if (const auto same = isNoted(noted, etag, indexed.encryption_iv, indexed.content_hash)) return *same;
    if (!noted.etag.empty() && file.encryption_iv && !file.encryption_iv->empty() && !indexed.encryption_iv.empty())
        return false;   // another generation sent from here since
    // A listing gives an ETag and a date: an object from after the delete took its place.
    return !noted.etag.empty() || etag.empty() || indexed.updated_at <= file.trashed_at;
}

namespace purge_detail {

// The index can be older than what another client put under the name since: the object itself says whose it is.
bool isObjectInBucket(const storage::CloudEngine& engine, const storage::Remote& remote, const fs::model::file::Trashed& file,
                      const std::string& key) {
    const auto head = remote.headObjectKeyStrict(key);
    if (!head) {
        Index::deleteKey(remote.ref(), key);
        return false;
    }
    const auto asListed = [&] {   // the index says what a listing would now
        const auto now = std::make_shared<fs::model::File>(key, head->content_length.value_or(0), std::time(nullptr));
        now->remote_etag = head->etag;
        if (!head->archive.storage_class.empty()) now->remote_storage_class = head->archive.storage_class;
        Index::upsertFile(remote.ref(), now, "event");
    };
    if (engine.opaqueLayout()) {   // an object belongs to one file for good
        if (!Index::getFile(remote.ref(), key)) asListed();
        return true;
    }
    if (!head->iv_b64.empty() && file.encryption_iv == head->iv_b64) return true;
    if (file.remote_etag) {
        const auto noted = notedObject(*file.remote_etag);
        // What was sent sealed says its generation, and what was sent with a hash says that: an object without isn't it.
        if (isNoted(noted, head->etag, head->iv_b64, head->content_hash).value_or(noted.iv.empty() && noted.hash.empty()))
            return true;
    }
    log::Registry::sync()->info("[Trash] Vault {}: trash entry {} is over, and the object under its name in remote {} is not "
                                "its own any more: it stays", engine.vault->id, file.id, remote.row().name);
    asListed();   // the index said it was; the pass takes it for the new file it is
    return false;
}

}

bool hasObjectToDelete(const storage::CloudEngine& engine, const storage::Remote& remote,
                       const fs::model::file::Trashed& file, const std::string& key) {
    using namespace purge_detail;
    if (file.content_of) return false;   // the object is the file's, which goes on
    const auto indexed = Index::getFile(remote.ref(), key);
    if (engine.opaqueLayout()) {
        if (file.object_uid && Q::isLive(file.vault_id, *file.object_uid)) return false;   // another writer has it again
        return indexed || file.cause != "sync";   // sync took it away because it was gone there
    }
    if (!indexed || !isObjectOf(engine, file, *indexed)) return false;
    if (db::query::fs::File::getFileByPath(file.vault_id, file.path)) return false;
    if (std::ranges::any_of(Q::unfinishedAt(file.vault_id, file.path.generic_string()), [&](const auto& other) {
            return other->id > file.id && isObjectOf(engine, *other, *indexed);
        }))
        return false;
    return isObjectInBucket(engine, remote, file, key);
}

namespace purge_detail {

// What waits in the trash and is only in the bucket, where an object of this file or name may be all there is of it: what the
// file held before, and where objects lie under their files' names, what others of its name left there. With the index's row.
struct OnlyThere {
    Q::Row file;
    std::shared_ptr<fs::model::File> object;
};
std::vector<OnlyThere> onlyThere(const storage::CloudEngine& engine, const storage::Remote& remote,
                                 const std::optional<crypto::id::ObjectUid>& uid, const std::string& path) {
    const auto id = engine.vault->id;
    std::vector<Q::Row> only;
    if (uid) only = Q::contentInBucketOnly(id, *uid);
    if (!engine.opaqueLayout())
        for (auto& file : Q::waitingAt(id, path))
            if (!file->blob_id && file->size_bytes > 0 && std::ranges::none_of(only, [&](const auto& o) { return o->id == file->id; }))
                only.push_back(std::move(file));
    // Where the object is now: a file that was renamed since is still under its old name there.
    std::vector<OnlyThere> out;
    for (auto& file : only) {
        auto indexed = Index::getFile(remote.ref(), engine.objectKeyOf(*file));
        if (indexed && isObjectOf(engine, *file, *indexed)) out.push_back({std::move(file), std::move(indexed)});
    }
    return out;
}

}

bool keepBeforeDelete(const storage::CloudEngine& engine, const storage::Remote& remote, const fs::model::file::Trashed& file,
                      const std::string& key) {
    using namespace purge_detail;
    for (const auto& [content, object] : onlyThere(engine, remote, file.object_uid, file.path.generic_string())) {
        if (engine.objectKeyOf(*content) != key) continue;
        const auto stays = [&](const std::string& why) {
            log::Registry::storage()->info("[Trash] Vault {}: the object of trash entry {} stays in remote {} until entry {}, whose "
                                           "content is only there, has left the trash too: {}", engine.vault->id, file.id,
                                           remote.row().name, content->id, why);
            return false;
        };
        if (storage::s3::archive::fromIndex(object->remote_storage_class, object->remote_restore_status).blocksRead())
            return stays("it is archived");
        try {
            engine.fetchTrashed(remote, *content);
        } catch (const storage::s3::ObjectNotFound&) {
            continue;   // nothing is there to be kept
        } catch (const std::exception& e) {
            return stays(e.what());
        }
    }
    return true;
}

void keepBeforeOverwrite(const storage::CloudEngine& engine, const storage::Remote& remote, const fs::model::File& sent) {
    using namespace purge_detail;
    if (!engine.vault || !db::Transactions::dbPool_) return;   // (no database: a unit test)
    const auto id = engine.vault->id;
    const auto path = fs::model::makeAbsolute(sent.path).generic_string();
    for (const auto& [file, indexed] : onlyThere(engine, remote, sent.object_uid, path)) {
        if (storage::s3::archive::fromIndex(indexed->remote_storage_class, indexed->remote_restore_status).blocksRead())
            throw std::runtime_error(fmt::format(
                "{} is not uploaded yet: in remote {} it would take the place of {} whose only copy is archived there. It is "
                "uploaded once that has left the trash. To go on now, delete that for good (vh trash empty {} {}){}", path,
                remote.row().name, file->content_of ? "its own earlier content, which is in the trash and" : "a file in the trash",
                id, file->id, file->content_of ? "" : ", or rename this one"));
        engine.fetchTrashed(remote, *file);
        log::Registry::storage()->info("[Trash] Vault {}: the content of trash entry {} came to this server: another content takes "
                                       "its place in the bucket", id, file->id);
    }
}

namespace purge_detail {

constexpr std::size_t kAskPerPass = 50;   // files a pass asks the buckets about

// Content that isn't on this disk any more. Only while the store itself is there: a disk that isn't mounted says nothing.
void letGoOfLost(const storage::Engine& engine) {
    const auto ref = recovery::store::vaultRef(*engine.vault);
    const auto held = Q::heldHere(ref.id);
    std::error_code ec;
    if (held.empty() || !std::filesystem::is_directory(recovery::store::vaultDir(ref), ec)) return;
    std::vector<uint32_t> lost;
    for (const auto& h : held)
        if (!std::filesystem::exists(recovery::store::blobPath(ref, h.storage_name), ec) && !ec) lost.push_back(h.id);
    if (lost.empty()) return;
    log::Registry::storage()->warn("[Trash] Vault {}: the content of {} file(s) in the trash is not on this disk any more",
                                   ref.id, lost.size());
    freeContent(ref, lost);
}

// Every bucket of the vault says that it hasn't got the file's object. False too when one can't be asked.
bool isInNoBucket(const storage::CloudEngine& engine, const fs::model::file::Trashed& file) {
    if (engine.opaqueLayout() && !file.storedUid()) return true;
    const auto key = engine.objectKeyOf(file);
    return std::ranges::none_of(engine.remotes(), [&](const auto& remote) {
        if (file.content_of)   // the file's next content took its place there
            if (const auto now = Index::getFile(remote->ref(), key); now && !isObjectOf(engine, file, *now)) return false;
        return !remote->allowsReads() || isObjectInBucket(engine, *remote, file, key);
    });
}

// No bucket's index knows of these: the buckets themselves decide, once, as the index then says what they said.
uint64_t endMissing(const storage::CloudEngine& engine) {
    auto rows = Q::waiting(engine.vault->id);
    std::erase_if(rows, [](const Q::Row& r) { return r->blob_id || r->size_bytes == 0; });
    if (rows.empty()) return 0;
    const auto where = whereabouts(engine, rows);
    std::erase_if(rows, [&](const Q::Row& r) { return where.at(r->id).any(); });
    std::vector<uint32_t> gone;
    try {
        for (const auto& row : rows | std::views::take(kAskPerPass))
            if (isInNoBucket(engine, *row)) gone.push_back(row->id);
    } catch (const std::exception& e) {
        log::Registry::storage()->info("[Trash] Vault {}: a bucket doesn't say whether it has a file of the trash, and is asked "
                                       "again in the next pass: {}", engine.vault->id, e.what());
    }
    return Q::empty(gone, Q::Why::Missing).size();
}

}

void expire(const storage::Engine& engine) {
    using purge_detail::Q;
    const auto id = engine.vault->id;
    if (mirror::access::held(id)) {   // another server's vault: its files wait as long as that server says
        keepWithinLimits(engine);
        return;
    }
    const auto keep = keepOf(engine);
    if (const auto due = Q::endDue(id, keep.time.count()))
        log::Registry::storage()->info("[Trash] Vault {}: {} file(s) have been in the trash for {} and go now", id, due,
                                       config::keepTimeToString(keep.time));
    purge_detail::letGoOfLost(engine);
    const auto* cloud = dynamic_cast<const storage::CloudEngine*>(&engine);
    if (const auto gone = Q::endWithoutContent(id) + (cloud ? purge_detail::endMissing(*cloud) : 0))
        log::Registry::storage()->warn("[Trash] Vault {}: {} file(s) left the trash because nobody holds their content", id, gone);
    std::vector<uint32_t> held;
    for (const auto& row : Q::emptied(id))
        if (row->blob_id) held.push_back(row->id);
    if (!held.empty()) freeContent(recovery::store::vaultRef(*engine.vault), held);

    keepWithinLimits(engine);
    Q::finishContent(id);   // after the freeing: no bucket has anything to delete for these
}

}
