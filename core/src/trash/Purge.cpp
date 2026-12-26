#include "trash/Purge.hpp"

#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/ETagProof.hpp"
#include "trash/Hold.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <filesystem>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <ranges>
#include <stdexcept>

namespace vh::trash {

namespace purge_detail {

using Q = db::query::fs::Trash;
using Index = db::query::sync::RemoteObjectIndex;

std::vector<uint32_t> idsOf(const std::vector<Q::Row>& rows) {
    std::vector<uint32_t> out;
    for (const auto& r : rows) out.push_back(r->id);
    return out;
}

// A bucket holds this very content, checked against its checksum when it was sent, and gives it back at once.
bool provenInBucket(const storage::CloudEngine& engine, const fs::model::file::Trashed& file) {
    if (file.content_of || !file.encryption_iv || file.encryption_iv->empty()) return false;   // (replaced: not for long)
    const auto key = engine.objectKeyOf(file);
    return std::ranges::any_of(engine.remotes(), [&](const auto& remote) {
        if (!remote->allowsReads()) return false;
        const auto row = Index::getFile(remote->ref(), key);
        return row && row->remote_verified && row->encryption_iv == *file.encryption_iv &&
               row->encrypted_with_key_version == file.encrypted_with_key_version && isObjectOf(engine, file, *row) &&
               storage::s3::archive::fromIndex(row->remote_storage_class, row->remote_restore_status).state ==
                   storage::s3::archive::State::Readable;
    });
}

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

void expire(const storage::Engine& engine) {
    using purge_detail::Q;
    const auto id = engine.vault->id;
    if (mirror::access::held(id)) return;   // another server's vault: its files wait as long as that server says
    const auto keep = keepOf(engine);
    if (const auto due = Q::endDue(id, keep.time.count()))
        log::Registry::storage()->info("[Trash] Vault {}: {} file(s) have been in the trash for {} hour(s) and go now", id, due,
                                       keep.time.count() / 3600);
    Q::endWithoutContent(id);
    std::vector<uint32_t> held;
    for (const auto& row : Q::emptied(id))
        if (row->blob_id) held.push_back(row->id);
    if (!held.empty()) freeContent(recovery::store::vaultRef(*engine.vault), held);
    Q::finishContent(id);

    // A disk that is nearly full: the database and every other write need it too.
    std::error_code ec;
    if (!engine.paths) return;
    if (const auto disk = std::filesystem::space(engine.paths->backingRoot, ec); !ec)
        makeRoomOnDisk(engine, std::min<uintmax_t>(disk.capacity / 20, kLowDisk));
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
    if (!head->iv_b64.empty() && file.encryption_iv == head->iv_b64) return true;
    if (file.remote_etag) {
        const auto noted = notedObject(*file.remote_etag);
        // What was sent sealed says its generation, and what was sent with a hash says that: an object without isn't it.
        if (isNoted(noted, head->etag, head->iv_b64, head->content_hash).value_or(noted.iv.empty() && noted.hash.empty()))
            return true;
    }
    log::Registry::sync()->info("[Trash] Vault {}: trash entry {} is over, and the object under its name in remote {} is not "
                                "its own any more: it stays", engine.vault->id, file.id, remote.row().name);
    // The index said it was: it says what a listing would now, and the pass takes that for the new file it is.
    const auto now = std::make_shared<fs::model::File>(key, head->content_length.value_or(0), std::time(nullptr));
    now->remote_etag = head->etag;
    if (!head->archive.storage_class.empty()) now->remote_storage_class = head->archive.storage_class;
    Index::upsertFile(remote.ref(), now, "event");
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

void keepBeforeOverwrite(const storage::CloudEngine& engine, const storage::Remote& remote, const fs::model::File& sent) {
    using namespace purge_detail;
    if (!engine.vault || !db::Transactions::dbPool_) return;   // (no database: a unit test)
    const auto id = engine.vault->id;
    std::vector<Q::Row> only;
    if (sent.object_uid) only = Q::contentInBucketOnly(id, *sent.object_uid);
    const auto path = fs::model::makeAbsolute(sent.path).generic_string();
    if (!engine.opaqueLayout())
        for (auto& file : Q::waitingAt(id, path))
            if (!file->blob_id && file->size_bytes > 0 && std::ranges::none_of(only, [&](const auto& o) { return o->id == file->id; }))
                only.push_back(std::move(file));
    if (only.empty()) return;

    // Where the object is now: a file that was renamed since is still under its old name there.
    for (const auto& file : only) {
        const auto indexed = Index::getFile(remote.ref(), engine.objectKeyOf(*file));
        if (!indexed || !isObjectOf(engine, *file, *indexed)) continue;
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

std::mutex& oneAtATime() {
    static std::mutex m;
    return m;
}

struct Part {
    Q::Held held;
    std::shared_ptr<const storage::Engine> engine;
    bool elsewhere{};   // a bucket holds the same content, proven and readable
};
struct Reserve {
    std::vector<Part> parts;   // in the order they go
    uintmax_t bytes{};
};

// What of the trash can go early: of one vault, or of all that have their files on this disk.
Reserve reserveOf(const storage::Engine& engine, const std::optional<uint32_t> vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    const auto engineOf = [&](const uint32_t id) -> std::shared_ptr<const storage::Engine> {
        if (id == engine.vault->id) return engine.shared_from_this();
        return manager ? manager->getEngine(id) : nullptr;
    };
    Reserve out;
    for (const auto& held : Q::heldHere(vaultId)) {
        if (held.shared) continue;   // a snapshot or an earlier version keeps the same bytes
        auto of = engineOf(held.vault_id);
        if (!of || !of->vault) continue;
        const auto cloud = std::dynamic_pointer_cast<const storage::CloudEngine>(of);
        const auto row = cloud ? Q::get(held.id) : nullptr;
        const bool elsewhere = row && provenInBucket(*cloud, *row);
        if (!elsewhere && held.age_seconds < kFloor.count()) continue;
        out.bytes += held.bytes;
        out.parts.push_back({held, std::move(of), elsewhere});
    }
    std::ranges::stable_partition(out.parts, [](const Part& p) { return p.elsewhere; });
    return out;
}

// Frees until `free()` reaches `needed`; nothing at all when everything together wouldn't do.
uintmax_t release(const storage::Engine& engine, const std::optional<uint32_t> vaultId, const uintmax_t needed,
                  const std::function<uintmax_t()>& freeNow) {
    std::scoped_lock lock(oneAtATime());
    auto free = freeNow();
    if (free >= needed) return free;
    const auto reserve = reserveOf(engine, vaultId);
    if (free + reserve.bytes < needed) return free;

    uint64_t copies = 0, ended = 0;
    for (const auto& part : reserve.parts) {
        if (free >= needed) break;
        if (part.elsewhere) {
            freeContent(recovery::store::vaultRef(*part.engine->vault), {part.held.id});
            ++copies;
        } else if (!empty(*part.engine, {part.held.id}, Q::Why::Room).empty()) {
            ++ended;
            log::Registry::audit()->info("[trash] vault {}: trash entry {} went early, after {} hour(s): the server ran out of "
                                         "space", part.held.vault_id, part.held.id, part.held.age_seconds / 3600);
        }
        free = freeNow();
    }
    log::Registry::storage()->warn("[Trash] {} was low on space: {} file(s) that a bucket holds too left this disk, {} left the "
                                   "trash early", vaultId ? "The vault's quota" : "The disk", copies, ended);
    return free;
}

// What may be written to the disk of the engine's files.
uintmax_t diskFree(const storage::Engine& engine) {
    std::error_code ec;
    const auto info = std::filesystem::space(engine.paths->backingRoot, ec);
    if (ec) return std::numeric_limits<uintmax_t>::max();   // not known: no reason to delete anything
    return info.available > storage::Engine::MIN_FREE_SPACE ? info.available - storage::Engine::MIN_FREE_SPACE : 0;
}

}

uintmax_t makeRoom(const storage::Engine& engine, const uintmax_t needed) {
    const auto free = engine.freeSpace();
    if (free >= needed || !engine.vault || !engine.paths) return free;
    // A quota is the vault's own; without one its disk is every vault's.
    return purge_detail::release(engine, engine.vault->quota ? std::make_optional(engine.vault->id) : std::nullopt, needed,
                                 [&] { return engine.freeSpace(); });
}

uintmax_t roomFor(const storage::Engine& engine, const uintmax_t needed) {
    const auto free = engine.freeSpace();
    if (free >= needed || !engine.vault || !engine.paths) return free;
    return free + purge_detail::reserveOf(engine, engine.vault->quota ? std::make_optional(engine.vault->id) : std::nullopt).bytes;
}

void makeRoomOnDisk(const storage::Engine& engine, const uintmax_t needed) noexcept {
    try {
        if (!engine.vault || !engine.paths || purge_detail::diskFree(engine) >= needed) return;
        purge_detail::release(engine, std::nullopt, needed, [&] { return purge_detail::diskFree(engine); });
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[Trash] Vault {}: could not make room on the disk: {}", engine.vault->id, e.what());
    }
}

}
