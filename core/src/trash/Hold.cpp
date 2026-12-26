#include "trash/Hold.hpp"

#include "config/Registry.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "fs/ops/file.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "storage/Engine.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Purge.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/model/Vault.hpp"

#include <algorithm>
#include <stdexcept>

namespace vh::trash {

namespace hold_detail {

using TrashQuery = db::query::fs::Trash;

// Cache and sync: what changed in a bucket comes here by itself, and can take a file's place or take it away.
bool bothInCharge(const storage::Engine& engine) {
    using Strategy = sync::model::RemotePolicy::Strategy;
    const auto policy = std::dynamic_pointer_cast<sync::model::RemotePolicy>(engine.sync);
    return policy && (policy->strategy == Strategy::Cache || policy->strategy == Strategy::Sync);
}

}

Keep keepWith(const storage::Engine& engine, const std::optional<int64_t> setting) {
    Keep k;
    k.setting = setting;
    k.server = std::chrono::hours(config::Registry::get().trash.keep_hours);
    k.floor = hold_detail::bothInCharge(engine);
    k.time = setting ? std::chrono::seconds(*setting) : k.server;
    if (k.floor) k.time = std::max(k.time, kFloor);
    return k;
}

Keep keepOf(const storage::Engine& engine) {
    return keepWith(engine, engine.vault ? db::query::fs::Trash::keepSetting(engine.vault->id) : std::nullopt);
}

Hold Hold::stage(const storage::Engine& engine, const fs::model::File& file) {
    Hold h;
    h.file_ = std::make_shared<fs::model::File>(file);
    if (!engine.vault || file.id == 0) return h;
    h.vault_ = recovery::store::vaultRef(*engine.vault);
    h.ends_ = fs::isUploadStagingName(file.name);
    h.copy_ = mirror::access::held(engine.vault->id);
    if (h.ends_ || file.size_bytes == 0) return h;
    if (!h.copy_ && keepOf(engine).time.count() == 0) return h;

    std::error_code ec;
    if (file.backing_path.empty() || !std::filesystem::is_regular_file(file.backing_path, ec) ||
        std::filesystem::file_size(file.backing_path, ec) == 0)
        return h;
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

void Hold::trash(pqxx::work& txn, const std::optional<uint32_t> user, const How& how) {
    using hold_detail::TrashQuery;
    if (ends_) {
        db::query::fs::File::deleteFile(txn, user, file_);
        return;
    }
    db::query::fs::File::Trashing row{.blob_id = std::nullopt, .cause = how.cause, .by_program = how.by_program};
    if (capture_) row.blob_id = capture_->attach(txn);
    if (resealed_)
        txn.exec("UPDATE files SET encryption_iv = $2, encrypted_with_key_version = $3, content_hash = NULL WHERE fs_entry_id = $1",
                 pqxx::params{file_->id, file_->encryption_iv, file_->encrypted_with_key_version});
    db::query::fs::File::markFileAsTrashed(txn, user, file_->id, file_->backing_path, row);
    if (how.by_program && !copy_) superseded_ = TrashQuery::thin(txn, vault_.id, file_->path.generic_string());
}

void Hold::note(pqxx::work& txn) {
    if (!capture_ || !file_->object_uid) return;
    hold_detail::TrashQuery::noteContent(txn, vault_.id, *file_, capture_->attach(txn));
}

void Hold::committed() noexcept {
    if (capture_) capture_->committed();
    if (!superseded_.empty()) freeContent(vault_, superseded_);
}

}
