#include "trash/Hold.hpp"

#include "config/Registry.hpp"
#include "db/query/fs/ContentFacts.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "fs/ops/file.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "recovery/provider/State.hpp"
#include "storage/Engine.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Purge.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/Facts.hpp"
#include "vault/model/Vault.hpp"

#include <algorithm>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace vh::trash {

namespace hold_detail {

using TrashQuery = db::query::fs::Trash;

// Cache and sync: what changed in a bucket comes here by itself, and can take a file's place or take it away.
bool bothInCharge(const storage::Engine& engine) {
    using Strategy = sync::model::RemotePolicy::Strategy;
    const auto policy = std::dynamic_pointer_cast<sync::model::RemotePolicy>(engine.sync);
    return policy && (policy->strategy == Strategy::Cache || policy->strategy == Strategy::Sync);
}

// The bytes the file has here, into the store; sealed first when an older build left them unsealed (the store never holds
// plaintext). nullopt: it has none here.
struct Staged {
    recovery::store::Capture capture;
    std::optional<std::pair<std::string, unsigned int>> resealed;
};
std::optional<Staged> stageBytes(const storage::Engine& engine, const recovery::store::VaultRef& vault,
                                 const fs::model::File& file) {
    std::error_code ec;
    if (file.backing_path.empty() || !std::filesystem::is_regular_file(file.backing_path, ec) ||
        std::filesystem::file_size(file.backing_path, ec) == 0)
        return std::nullopt;
    if (!file.encryption_iv.empty())
        return Staged{.capture = recovery::store::captureLink(
                          vault, file.backing_path, {.encryption_iv = file.encryption_iv, .key_version = file.encrypted_with_key_version,
                                                     .plaintext_bytes = file.size_bytes, .content_hash = file.content_hash}),
                      .resealed = std::nullopt};
    const auto sealed = file.backing_path.parent_path() /
                        (file.backing_path.filename().string() + ".vh-seal-" + fs::ops::generate_random_suffix(8));
    try {
        const auto now = std::make_shared<fs::model::File>(file);
        engine.encryptionManager->encryptFileToFile(file.backing_path, sealed, now);
        return Staged{.capture = recovery::store::captureMove(
                          vault, sealed, {.encryption_iv = now->encryption_iv, .key_version = now->encrypted_with_key_version,
                                          .plaintext_bytes = file.size_bytes, .content_hash = std::nullopt}),
                      .resealed = std::make_pair(now->encryption_iv, now->encrypted_with_key_version)};
    } catch (...) {
        std::filesystem::remove(sealed, ec);
        throw;
    }
}

// Whether the new content is what the file holds already.
bool same(const storage::Engine& engine, const fs::model::File& prior, const vault::facts::Facts& next) {
    if (!next.digest || prior.encryption_iv.empty()) return false;
    const auto known = db::query::fs::ContentFacts::of(engine.vault->id, {prior.encryption_iv});
    const auto it = known.find(prior.encryption_iv);
    if (it == known.end() || !it->second.fingerprint) return false;
    try {
        const auto key = engine.encryptionManager->historicalKeySnapshot(prior.encrypted_with_key_version);
        return vault::facts::equal(*it->second.fingerprint, vault::facts::fingerprint(*key, prior.encryption_iv, *next.digest));
    } catch (const std::exception&) {
        return false;   // not known, so it is kept
    }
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

    try {
        auto staged = hold_detail::stageBytes(engine, h.vault_, file);
        if (!staged) return h;
        if (staged->resealed) {
            std::tie(h.file_->encryption_iv, h.file_->encrypted_with_key_version) = *staged->resealed;
            h.file_->content_hash.reset();
            h.resealed_ = true;
        }
        h.capture_.emplace(std::move(staged->capture));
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

Replaced Replaced::stage(const storage::Engine& engine, const fs::model::File& prior, const Why& why) {
    using namespace hold_detail;
    Replaced r;
    if (!engine.vault || prior.id == 0 || prior.size_bytes == 0 || fs::isUploadStagingName(prior.name)) return r;
    if (mirror::access::held(engine.vault->id) || keepOf(engine).time.count() == 0) return r;
    if (why.next && same(engine, prior, *why.next)) return r;

    r.vault_ = recovery::store::vaultRef(*engine.vault);
    r.path_ = prior.path.generic_string();
    r.user_ = why.user;
    r.sync_ = why.sync;
    r.thin_ = !why.asked && !why.sync;   // what sync replaces is what the trash's least hour is there for
    try {
        auto staged = stageBytes(engine, r.vault_, prior);
        if (staged) {
            r.capture_.emplace(std::move(staged->capture));
            r.resealed_ = std::move(staged->resealed);
        } else {
            // Only a bucket has it. What sync brings has taken its place there already; a bucket that keeps its objects'
            // earlier versions keeps this one too. Else the file's next upload fetches it first (keepBeforeOverwrite).
            if (why.sync || engine.type() != storage::StorageType::Cloud || prior.encryption_iv.empty() ||
                recovery::provider::bucketVersioningForVault(engine.vault->id).status == "enabled")
                return r;
        }
    } catch (const std::exception& e) {
        log::Registry::storage()->error("[Trash] Vault {}: {} was not replaced: what it holds could not be kept: {}", engine.vault->id,
                                        log::file(prior.id, prior.path), e.what());
        throw std::runtime_error(std::string("not replaced: the trash could not keep what the file holds (") + e.what() + ")");
    }
    r.file_ = prior.id;
    return r;
}

void Replaced::attach(pqxx::work& txn) {
    using hold_detail::TrashQuery;
    if (!active()) return;
    TrashQuery::addContent(txn, {.file_id = file_, .user = sync_ ? std::nullopt : user_,
                                 .blob_id = capture_ ? std::make_optional(capture_->attach(txn)) : std::nullopt,
                                 .cause = sync_ ? "sync" : "replaced", .by_program = thin_, .sealed = resealed_});
    if (thin_) superseded_ = TrashQuery::thin(txn, vault_.id, path_);
}

void Replaced::committed() noexcept {
    if (capture_) capture_->committed();
    if (!superseded_.empty()) freeContent(vault_, superseded_);
}

void Replaced::abort() noexcept {
    if (capture_) capture_->abort();
    superseded_.clear();
    file_ = 0;
}

}
