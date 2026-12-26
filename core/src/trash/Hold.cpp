#include "trash/Hold.hpp"

#include "config/Registry.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "recovery/local/Versions.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Engine.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Purge.hpp"
#include "trash/Restore.hpp"
#include "trash/Room.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <stdexcept>

namespace vh::trash {

namespace hold_detail {

using TrashQuery = db::query::fs::Trash;

// A bucket provably holds the file's content.
bool isInBucket(const storage::Engine& engine, const fs::model::File& file) {
    const auto* cloud = dynamic_cast<const storage::CloudEngine*>(&engine);
    if (!cloud) return false;
    const auto as = std::make_shared<fs::model::file::Trashed>();
    as->id = file.id;
    as->vault_id = engine.vault->id;
    as->path = file.path;
    as->object_uid = file.object_uid;
    as->encryption_iv = file.encryption_iv;
    as->encrypted_with_key_version = file.encrypted_with_key_version;
    return !provenInBucket(*cloud, {as}).empty();
}

}

bool syncReplaces(const storage::Engine& engine) {
    using Strategy = sync::model::RemotePolicy::Strategy;
    const auto policy = std::dynamic_pointer_cast<sync::model::RemotePolicy>(engine.sync);
    return policy && (policy->strategy == Strategy::Cache || policy->strategy == Strategy::Sync);
}

Keep keepWith(const storage::Engine& engine, const std::optional<int64_t> setting) {
    Keep k;
    k.setting = setting;
    k.server = config::Registry::trash().keep;
    k.floor = syncReplaces(engine);
    k.time = setting ? std::chrono::seconds(*setting) : k.server;
    if (k.floor) k.time = std::max(k.time, kFloor);
    return k;
}

Keep keepOf(const storage::Engine& engine) {
    return keepWith(engine, engine.vault ? db::query::fs::Trash::setting(engine.vault->id).keep_seconds : std::nullopt);
}

bool needsNoRoom(const storage::Engine& engine, const fs::model::File& file) {
    if (!engine.vault || file.encryption_iv.empty()) return false;
    if (!mirror::access::held(engine.vault->id) && recovery::local::versioningPolicy(engine.vault->id).enabled) return true;
    return hold_detail::TrashQuery::keptByVersion(engine.vault->id, file.encryption_iv, file.encrypted_with_key_version);
}

bool isKeptElsewhere(const storage::Engine& engine, const fs::model::File& file) {
    std::error_code ec;
    return !std::filesystem::is_regular_file(file.backing_path, ec) || needsNoRoom(engine, file) ||
           hold_detail::isInBucket(engine, file);
}

Hold Hold::stage(const storage::Engine& engine, const fs::model::File& file, const How& how) {
    Hold h;
    h.how_ = how;
    h.file_ = std::make_shared<fs::model::File>(file);
    if (!engine.vault || file.id == 0) return h;
    h.engine_ = engine.shared_from_this();
    h.vault_ = recovery::store::vaultRef(*engine.vault);
    h.ends_ = fs::isUploadStagingName(file.name);
    h.copy_ = mirror::access::held(engine.vault->id);
    if (h.ends_ || file.size_bytes == 0) return h;
    if (!h.copy_ && keepOf(engine).time.count() == 0) return h;

    std::error_code ec;
    const auto bytes = file.backing_path.empty() || !std::filesystem::is_regular_file(file.backing_path, ec)
                           ? 0 : std::filesystem::file_size(file.backing_path, ec);
    if (ec || bytes == 0) return h;
    const auto fits = needsNoRoom(engine, file) ? Fits::Yes
        : makeRoomInTrash(engine, bytes, !h.copy_ && how.cause == "sync" && syncReplaces(engine),
                          [&] { return h.copy_ || hold_detail::isInBucket(engine, file); });
    switch (fits) {
    case Fits::Yes: break;
    case Fits::TooLarge:
        h.too_large_ = true;
        return h;
    case Fits::Later:
        throw sync::model::SyncStalled(fmt::format(
            "waiting for room in the trash of {}: files that sync replaced or removed within the last hour fill it, and they stay "
            "for that hour. Sync goes on when it is over, or with a higher limit (vh trash server --max-size)", engine.vault->name));
    }
    try {
        if (file.encryption_iv.empty()) {
            // The store never holds plaintext: a file an older build left unsealed is sealed first (repairAtRest).
            const auto sealed = file.backing_path.parent_path() /
                                (file.backing_path.filename().string() + ".vh-seal-" + fs::ops::generate_random_suffix(8));
            try {
                engine.encryptionManager->encryptFileToFile(file.backing_path, sealed, h.file_);
                h.file_->content_hash.reset();
                h.resealed_ = true;
                h.capture_.emplace(recovery::store::captureMove(
                    h.vault_, sealed, {.encryption_iv = h.file_->encryption_iv,
                                       .key_version = h.file_->encrypted_with_key_version,
                                       .plaintext_bytes = file.size_bytes, .content_hash = std::nullopt}));
            } catch (...) {
                std::filesystem::remove(sealed, ec);
                throw;
            }
            return h;
        }
        h.capture_.emplace(recovery::store::captureLink(
            h.vault_, file.backing_path, {.encryption_iv = file.encryption_iv, .key_version = file.encrypted_with_key_version,
                                          .plaintext_bytes = file.size_bytes, .content_hash = file.content_hash}));
    } catch (const std::exception& e) {
        log::Registry::storage()->error("[Trash] Vault {}: {} was not deleted: its content could not be kept: {}",
                                        engine.vault->id, log::file(file.id, file.path), e.what());
        throw std::runtime_error(std::string("not deleted: the trash could not keep the file's content (") + e.what() + ")");
    }
    return h;
}

void Hold::trash(pqxx::work& txn, const std::optional<uint32_t> user) {
    using hold_detail::TrashQuery;
    if (ends_) {
        db::query::fs::File::deleteFile(txn, user, file_);
        return;
    }
    db::query::fs::File::Trashing row{.blob_id = std::nullopt, .cause = how_.cause, .by_program = how_.by_program};
    if (capture_) row.blob_id = capture_->attach(txn);
    if (resealed_)
        txn.exec("UPDATE files SET encryption_iv = $2, encrypted_with_key_version = $3, content_hash = NULL WHERE fs_entry_id = $1",
                 pqxx::params{file_->id, file_->encryption_iv, file_->encrypted_with_key_version});
    db::query::fs::File::markFileAsTrashed(txn, user, file_->id, file_->backing_path, row);
    if (how_.by_program && !copy_) superseded_ = TrashQuery::thin(txn, vault_.id, file_->path.generic_string());
}

void Hold::note(pqxx::work& txn) {
    if (!capture_ || !file_->object_uid) return;
    hold_detail::TrashQuery::noteContent(txn, vault_.id, *file_, capture_->attach(txn));
}

void Hold::committed() noexcept {
    if (capture_) capture_->committed();
    if (!superseded_.empty()) freeContent(vault_, superseded_);
    if (too_large_ && !copy_) endIfNowhere();
}

// Too large to be kept here: it waits in a bucket that has it, or it is over.
void Hold::endIfNowhere() const noexcept {
    try {
        for (const auto& row : hold_detail::TrashQuery::waitingAt(vault_.id, file_->path.generic_string())) {
            if (row->object_uid != file_->object_uid || row->blob_id) continue;
            if (whereabouts(*engine_, {row}).at(row->id).any()) break;
            (void)hold_detail::TrashQuery::empty({row->id}, hold_detail::TrashQuery::Why::Size);
            log::Registry::audit()->info("[trash] vault {}: {} is larger than the trash may be, and is not kept", vault_.id,
                                         log::file(row->id, file_->path));
            break;
        }
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[Trash] Vault {}: a file too large for the trash was not ended yet: {}", vault_.id, e.what());
    }
}

}
