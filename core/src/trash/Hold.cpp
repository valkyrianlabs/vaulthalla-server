#include "trash/Hold.hpp"

#include "config/Registry.hpp"
#include "db/query/fs/ContentFacts.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "recovery/local/Versions.hpp"
#include "recovery/provider/State.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Engine.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Purge.hpp"
#include "trash/Restore.hpp"
#include "trash/Room.hpp"
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/Facts.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <stdexcept>
#include <tuple>
#include <utility>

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

namespace hold_detail {

uintmax_t bytesHere(const fs::model::File& file) {
    std::error_code ec;
    if (file.backing_path.empty() || !std::filesystem::is_regular_file(file.backing_path, ec)) return 0;
    const auto bytes = std::filesystem::file_size(file.backing_path, ec);
    return ec ? 0 : bytes;
}

[[noreturn]] void waitForRoom(const storage::Engine& engine) {
    throw sync::model::SyncStalled(fmt::format(
        "waiting for room in the trash of {}: files that sync replaced or removed within the last hour fill it, and they stay "
        "for that hour. Sync goes on when it is over, or with a higher limit (vh trash server --max-size)", engine.vault->name));
}

// The bytes the file has here, into the store; sealed first when an older build left them unsealed (the store never holds
// plaintext). nullopt: it has none here.
struct Staged {
    recovery::store::Capture capture;
    std::optional<std::pair<std::string, unsigned int>> resealed;
};
std::optional<Staged> stageBytes(const storage::Engine& engine, const recovery::store::VaultRef& vault,
                                 const fs::model::File& file) {
    if (bytesHere(file) == 0) return std::nullopt;
    if (!file.encryption_iv.empty())
        return Staged{.capture = recovery::store::captureLink(
                          vault, file.backing_path, {.encryption_iv = file.encryption_iv, .key_version = file.encrypted_with_key_version,
                                                     .plaintext_bytes = file.size_bytes, .content_hash = file.content_hash}),
                      .resealed = std::nullopt};
    if (!engine.encryptionManager) throw std::runtime_error("Vault has no encryption key loaded");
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
        std::error_code ec;
        std::filesystem::remove(sealed, ec);
        throw;
    }
}

// The file's content is only in a bucket that keeps its objects' earlier versions.
bool bucketKeepsVersions(const storage::Engine& engine) {
    return engine.type() == storage::StorageType::Cloud &&
           recovery::provider::bucketVersioningForVault(engine.vault->id).status == "enabled";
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

    const auto bytes = hold_detail::bytesHere(file);
    if (bytes == 0) return h;
    const auto fits = needsNoRoom(engine, file) ? Fits::Yes
        : makeRoomInTrash(engine, bytes, !h.copy_ && how.cause == "sync" && syncReplaces(engine),
                          [&] { return h.copy_ || hold_detail::isInBucket(engine, file); });
    switch (fits) {
    case Fits::Yes: break;
    case Fits::TooLarge:
        h.too_large_ = true;
        return h;
    case Fits::Later: hold_detail::waitForRoom(engine);
    }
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

WhenReplaced::WhenReplaced(const storage::Engine& engine) : engine_(engine), time_(keepOf(engine).time) {
    if (!engine.vault) return;
    versions_ = !mirror::access::held(engine.vault->id) && recovery::local::versioningPolicy(engine.vault->id).enabled;
    bucketVersions_ = hold_detail::bucketKeepsVersions(engine);
    if (time_.count() > 0) largest_ = largestThatFits(engine);
}

std::optional<WhenReplaced::Fate> WhenReplaced::fateOf(const fs::model::File& file) const {
    if (file.size_bytes == 0) return std::nullopt;
    const auto here = hold_detail::bytesHere(file);
    if (here ? versions_ && !file.encryption_iv.empty() : bucketVersions_) return Fate::Version;
    if (time_.count() == 0) return Fate::Lost;
    if (largest_ && (here ? here : vault::content::newSealedSize(file.size_bytes)) > *largest_ &&
        !(here && needsNoRoom(engine_, file)))
        return Fate::TooLarge;
    return Fate::Trash;
}

Replaced Replaced::stage(const storage::Engine& engine, const fs::model::File& prior, const Why& why) {
    using namespace hold_detail;
    Replaced r;
    if (!engine.vault || prior.id == 0 || prior.size_bytes == 0 || fs::isUploadStagingName(prior.name)) return r;
    if (why.next && same(engine, prior, *why.next)) return r;
    const auto notKept = [&](const std::string& reason) {
        if (why.must_keep)
            throw ops::Refused("not_kept", "What " + prior.path.string() + " holds now " + reason + ", so it would be gone for good. "
                                           "Nothing was changed. Restore the earlier content beside the file instead");
    };
    if (mirror::access::held(engine.vault->id) || keepOf(engine).time.count() == 0) {
        notKept("can't go to the trash, as this vault has none");
        return r;
    }
    const auto tooLarge = [&] {   // whoever was asked was told (ops::replace::check)
        notKept("is larger than the trash may be");
        log::Registry::audit()->info("[trash] vault {}: what {} held before is larger than the trash may be, and is not kept",
                                     engine.vault->id, log::file(prior.id, prior.path));
    };
    if (const auto bytes = bytesHere(prior); bytes && !needsNoRoom(engine, prior)) {
        switch (makeRoomInTrash(engine, bytes, why.sync && syncReplaces(engine))) {
        case Fits::Yes: break;
        case Fits::TooLarge: tooLarge(); return r;
        case Fits::Later: waitForRoom(engine);
        }
    }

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
            if (why.sync || engine.type() != storage::StorageType::Cloud || prior.encryption_iv.empty() || bucketKeepsVersions(engine))
                return r;
            // It would have to come here, only to be let go again at once.
            if (const auto limit = limitsOf(engine).least(); limit && vault::content::newSealedSize(prior.size_bytes) > *limit) {
                tooLarge();
                return r;
            }
        }
    } catch (const ops::Refused&) {
        throw;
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
