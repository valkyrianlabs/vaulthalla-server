#include "sync/rotation/Runtime.hpp"
#include "crypto/SecretKey.hpp"
#include "fs/Filesystem.hpp"

#include "crypto/util/encrypt.hpp"
#include "db/query/fs/ChangeLog.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "fs/ops/file.hpp"
#include "fuse/WorkingCopies.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "recovery/local/Backlog.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <sodium.h>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace vh::sync::rotation {

namespace {

namespace s3 = storage::s3;

// In-memory authentication through EncryptionManager, which alone holds the previous key during a rotation. The
// plaintext never leaves this frame and is wiped.
bool authenticatesInMemory(const vault::EncryptionManager& em, const std::vector<uint8_t>& bytes,
                           const EncryptionState& state) {
    if (!state.encrypted() || bytes.size() < crypto::util::AES_TAG_SIZE) return false;
    try {
        auto plaintext = em.decrypt(bytes, state.iv_b64, state.key_version);
        sodium_memzero(plaintext.data(), plaintext.size());
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool fileAuthenticatesWith(const vault::EncryptionManager& em, const std::filesystem::path& path,
                           const EncryptionState& state) {
    if (!state.encrypted()) return false;
    if (state.key_version != em.get_key_version())
        return authenticatesInMemory(em, fs::ops::readFileToVector(path), state);

    // Current key: stream it (either format), nothing but a wiped scratch buffer ever holds plaintext.
    try {
        return vh::vault::content::verifyWholeFile(
            path, {.vaultUid = em.vaultUid(), .generation = state.iv_b64, .keyVersion = state.key_version},
            *em.keySnapshot(state.key_version));
    } catch (const std::invalid_argument&) {
        return false;  // a generation id that is neither an IV nor a salt
    }
}

// FUSE opens decrypt with the cached row: give it the committed IV, version and sealed-bytes hash.
void refreshCachedEncryption(const FileSP& file) {
    if (!file || !file->inode) return;
    const auto& cache = runtime::Deps::get().fsCache;
    if (!cache) return;
    const auto cached = std::dynamic_pointer_cast<fs::model::File>(cache->getEntry(static_cast<vh::fs::Inode>(*file->inode)));
    if (!cached || cached == file || cached->path != file->path) return;
    cached->encryption_iv = file->encryption_iv;
    cached->encrypted_with_key_version = file->encrypted_with_key_version;
    // The re-sealed bytes' hash the row now records (a stale one would read as a local change against the baseline).
    cached->content_hash = file->content_hash;
}

// What the seams of one pass share: which buckets were asked for their envelopes, and whether anything was fetched yet.
struct PassState {
    std::mutex mutex;
    std::set<uint32_t> enveloped;
    bool cleaned{};
    std::atomic<bool> fetched{};
};

// Where a pass keeps the object it is re-keying: one, and beside it the re-sealed one.
std::filesystem::path stagingDir(const uint32_t vaultId) {
    auto dir = vault::remotes::stagingDir({.vault_id = vaultId, .id = 0});
    dir.replace_filename(std::to_string(vaultId) + "-rotate");
    return dir;
}

// The sources whose request budget the download still fits in; the pass goes on next time otherwise. A file no pass could
// ever fetch within it goes alone, first of its pass: how much a vault with several buckets downloads was shown before
// the rotation started.
void keepWithinBudget(storage::ReadSources& sources, const uint64_t bytes, const s3::S3RequestBudget& budget, PassState& pass) {
    if (sources.remotes.empty()) return;
    const auto fits = [&](const storage::Remote* from) {
        const auto used = from->s3RequestMetrics();
        return (!budget.max_get_requests || used.get_requests < *budget.max_get_requests) &&
               (!budget.max_downloaded_bytes || used.downloaded_bytes + bytes <= *budget.max_downloaded_bytes);
    };
    const auto* first = sources.remotes.front();
    std::erase_if(sources.remotes, std::not_fn(fits));
    if (!sources.remotes.empty()) return;
    if (!sources.several || pass.fetched)
        throw s3::RequestBudgetExceeded(fmt::format("S3 request budget used up by the key rotation's downloads; the next one is "
                                                    "{} bytes", bytes));
    // On top of the budget, so that the rest of the pass still has its own.
    constexpr uint64_t kErrorBody = uint64_t{1} << 20;
    auto raised = budget;
    if (raised.max_get_requests) ++*raised.max_get_requests;
    if (raised.max_downloaded_bytes) *raised.max_downloaded_bytes += bytes + kErrorBody;
    first->configureS3RequestBudget(raised);
    sources.remotes = {first};
}

// A file without a local copy, from a bucket (opaque_v1).
Fetched fetchObject(const storage::CloudEngine& cloud, const FileSP& file, PassState& pass) {
    using Index = db::query::sync::RemoteObjectIndex;
    namespace archive = s3::archive;
    if (!file->object_uid) throw std::runtime_error("the file has no object uid");
    const bool several = cloud.remotes().size() > 1;
    const auto dir = stagingDir(cloud.vault->id);
    if (std::scoped_lock lock(pass.mutex); !std::exchange(pass.cleaned, true)) {   // what an interrupted pass left there
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    Fetched out{.sealed = dir / vl::keykit::toBase32(*file->object_uid), .stored = std::nullopt, .stayReadable = false};
    const auto take = [&](const fs::model::File& as, storage::ReadSources sources) {
        keepWithinBudget(sources, vault::content::newSealedSize(as.size_bytes),
                         cloud.remote_policy()->s3_request_budget, pass);
        pass.fetched = true;
        std::tie(file->encryption_iv, file->encrypted_with_key_version) = cloud.fetchForRekey(as, std::move(sources), out.sealed);
    };

    // Stored by a pass that stopped before the row moved. A row on an older key says that nobody wrote the file since the
    // current key exists, so an object of this file under that key holds the same content.
    const auto current = cloud.encryptionManager->get_key_version();
    std::shared_ptr<fs::model::File> only;   // the index row, of a vault with one bucket
    for (const auto& remote : cloud.remotes()) {
        const auto row = Index::getFile(remote->ref(), cloud.objectKeyOf(*file));
        if (!several) only = row;
        if (!row || row->encryption_iv.empty() || row->encrypted_with_key_version != current ||
            row->size_bytes != file->size_bytes || !remote->allowsReads() ||
            archive::fromIndex(row->remote_storage_class, row->remote_restore_status).blocksRead())
            continue;
        auto as = *file;
        as.encryption_iv = row->encryption_iv;
        as.encrypted_with_key_version = row->encrypted_with_key_version;
        try {
            take(as, {.remotes = {remote.get()}, .several = several, .held_back = false, .failures = {}});
        } catch (const s3::RequestBudgetExceeded&) {
            throw;
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[KeyRotation] {}: what an interrupted pass stored could not be taken up: {}",
                                        log::file(file->id, file->path), e.what());
            continue;
        }
        file->remote_etag = row->remote_etag;
        out.stored = remote->ref().id;
        return out;
    }

    // An object the index knows to be archived, with no restore requested, is not asked for on every pass.
    if (only && only->requiresArchiveRestoreForBodyGet())
        throw archive::blocked(archive::fromIndex(only->remote_storage_class, only->remote_restore_status), file->path.string());
    auto sources = cloud.readSources(*file, "GET");
    if (several) {
        if (sources.remotes.empty() && sources.held_back) throw Waiting("the bucket that has it can't be read now");
        out.stayReadable = std::ranges::any_of(cloud.currentCopies(*file), [](const auto& copy) {
            return copy.archive.state == archive::State::Readable;
        });
        // Asked before anything is downloaded.
        if (!sources.remotes.empty() && cloud.storeOrder(*file, out.stayReadable).empty())
            throw Waiting("no bucket that can be read at once takes uploads now");
    }
    take(*file, std::move(sources));
    return out;
}

// Uploads a new generation: to the vault's bucket, or to the first of several that takes it.
uint32_t storeObject(const storage::CloudEngine& cloud, const FileSP& file, const std::filesystem::path& sealed,
                     const bool stayReadable, PassState& pass) {
    // Publishing the file's content writes its key: local versioning's backlog goes first, as for a sync upload
    // (recovery/local/Backlog). A replay that can't be sent fails this file's rotation; the next pass retries.
    if (const auto replay = recovery::local::backlog::replayBeforeUpload(cloud, *file); replay.blocked)
        throw diag::Error(replay.why, "earlier versions could not be replayed upstream first: " +
                                 replay.error.value_or("unknown"));
    const bool several = cloud.remotes().size() > 1;
    const auto targets = several ? cloud.storeOrder(*file, stayReadable)
                                 : std::vector<const storage::Remote*>{&cloud.onlyRemote()};
    if (targets.empty()) throw Waiting("no bucket takes uploads now");
    std::exception_ptr first;
    for (const auto* remote : targets) {
        try {
            if (several) {
                // Nothing goes under a new key into a bucket that lacks the key's recovery envelopes.
                std::scoped_lock lock(pass.mutex);
                if (!pass.enveloped.contains(remote->ref().id)) (void)cloud.ensureRecoveryEnvelopes(*remote);
                pass.enveloped.insert(remote->ref().id);
            }
            const auto copy = std::make_shared<fs::model::File>(*file);
            copy->backing_path = sealed;
            cloud.upload(*remote, copy);
            copy->backing_path = file->backing_path;
            *file = *copy;   // the ETag and version the PUT returned
            // opaque_v1: the index row (and so the next manifest) names the object the bucket now holds. Path-keyed
            // layouts are reconciled after the pass (reconcileRemoteIndex), which can't match o/<uid> rows by path.
            if (cloud.opaqueLayout()) remote->recordOwnUpload(file);
            return remote->ref().id;
        } catch (const std::exception& e) {
            if (!first) first = std::current_exception();
            if (remote != targets.back())
                log::Registry::sync()->warn("[KeyRotation] {}: remote {} did not take it ({}); trying the next one",
                                            log::file(file->id, file->path), remote->row().name, e.what());
        }
    }
    std::rethrow_exception(first);
}

std::optional<Remote> remoteFor(const std::shared_ptr<storage::Engine>& engine) {
    if (engine->type() != storage::StorageType::Cloud) return std::nullopt;
    const auto cloud = std::static_pointer_cast<storage::CloudEngine>(engine);
    const auto bound = std::dynamic_pointer_cast<vault::model::S3Vault>(engine->vault);
    const auto pass = std::make_shared<PassState>();

    Remote remote;
    remote.encryptUpstream = !bound || bound->encrypt_upstream;
    remote.store = [cloud, pass](const FileSP& file, const std::filesystem::path& sealed, const bool stayReadable) {
        return storeObject(*cloud, file, sealed, stayReadable, *pass);
    };
    if (cloud->opaqueLayout() && remote.encryptUpstream)
        remote.fetch = [cloud, pass](const FileSP& file) { return fetchObject(*cloud, file, *pass); };
    if (cloud->remotes().size() > 1) return remote;

    // The older layouts, and a key salvage: whole objects in memory, of the only bucket.
    remote.id = cloud->onlyRemote().ref().id;
    remote.download = [cloud](const FileSP& file) {
        // An object the index knows to be archived, with no restore requested, is not asked for on every pass.
        if (cloud->vault)
            if (const auto row = db::query::sync::RemoteObjectIndex::getFile(cloud->onlyRemote().ref(),
                                                                                 cloud->objectKeyOf(*file));
                row && row->requiresArchiveRestoreForBodyGet())
                throw storage::s3::archive::blocked(
                    storage::s3::archive::fromIndex(row->remote_storage_class, row->remote_restore_status),
                    file->path.string());
        return cloud->downloadToBuffer(cloud->onlyRemote(), file->path);
    };
    remote.objectState = [cloud](const FileSP& file) -> std::optional<EncryptionState> {
        if (!cloud->remoteFileIsEncrypted(cloud->onlyRemote(), file->path)) return std::nullopt;
        if (const auto payload = cloud->getRemoteIVBase64AndVersion(cloud->onlyRemote(), file->path))
            return EncryptionState{.iv_b64 = payload->first, .key_version = payload->second};
        return std::nullopt;  // flagged encrypted without IV metadata: the caller tries the row's IV
    };
    remote.upload = [cloud](const FileSP& file, const std::vector<uint8_t>& bytes, const bool isCiphertext) {
        // Publishing the file's content writes its key: local versioning's backlog goes first, as for a sync upload
        // (recovery/local/Backlog). A replay that can't be sent fails this file's rotation; the next pass retries.
        if (const auto replay = recovery::local::backlog::replayBeforeUpload(*cloud, *file); replay.blocked)
            throw diag::Error(replay.why, "earlier versions could not be replayed upstream first: " +
                                     replay.error.value_or("unknown"));
        cloud->upload(cloud->onlyRemote(), file, bytes, isCiphertext);
        // opaque_v1: the index row (and so the next manifest) names the object the bucket now holds. Path-keyed
        // layouts are reconciled after the pass (reconcileRemoteIndex), which can't match o/<uid> rows by path.
        if (cloud->opaqueLayout() && isCiphertext) cloud->onlyRemote().recordOwnUpload(file);
    };
    return remote;
}

}

PassDeps passDeps(const std::shared_ptr<storage::Engine>& engine, std::shared_ptr<const Deps> deps,
                  std::function<BatchResult(const std::vector<FileSP>&)> rotateAll) {
    const auto em = engine->encryptionManager;
    const auto vaultId = engine->vault->id;
    PassDeps pass;
    pass.inProgress = [em] { return em && em->rotation_in_progress(); };
    pass.keyVersion = [em] { return em->get_key_version(); };
    pass.recover = [engine, deps] { return recoverVault(engine, *deps); };
    pass.pending = [vaultId](const unsigned int keyVersion) {
        return db::query::fs::File::getFilesOlderThanKeyVersion(vaultId, keyVersion);
    };
    pass.rotateAll = std::move(rotateAll);
    if (engine->type() == storage::StorageType::Cloud)
        pass.reconcile = [engine, em] { reconcileRemoteIndex(engine, em->get_key_version()); };
    if (const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(engine); cloud && cloud->remotes().size() > 1)
        pass.behind = [cloud](const unsigned int keyVersion) {
            std::vector<Behind> out;
            for (const auto& use : vault::remotes::olderKeyUse(*cloud, keyVersion)) {
                const auto& remote = *use.remote;
                // Nothing left to send there: the manifest is written once more, under the current key.
                if (!use.objects && remote.syncs()) remote.requestManifestPublish();
                const bool closed = remote.syncs() && !remote.allowsWrites();
                out.push_back({.remote = remote.row().name,
                               .state = closed ? "restricted" : std::string(vault::model::to_string(remote.state())),
                               .objects = use.objects, .manifest = use.manifest});
            }
            return out;
        };
    pass.finish = [em, vaultId] {
        em->finish_key_rotation();
        std::error_code ec;
        std::filesystem::remove_all(stagingDir(vaultId), ec);
    };
    pass.resealed = [vaultId] { db::query::fs::ChangeLog::notifyResealed(vaultId); };
    return pass;
}

Deps runtimeDeps(const std::shared_ptr<storage::Engine>& engine) {
    if (!engine || !engine->vault || !engine->encryptionManager)
        throw std::invalid_argument("key rotation needs an engine with a vault and an encryption manager");

    const auto em = engine->encryptionManager;
    Deps deps;

    deps.crypto.currentKeyVersion = [em] { return em->get_key_version(); };
    deps.crypto.reseal = [em](const std::vector<uint8_t>& ciphertext, const FileSP& file) {
        return em->rotateDecryptEncrypt(ciphertext, file);
    };
    deps.crypto.resealFile = [em](const std::filesystem::path& from, const std::filesystem::path& to, const FileSP& file) {
        const auto source = stateOf(*file);
        em->resealFileToCurrent(from, source.iv_b64, source.key_version, to, file);
    };
    deps.crypto.seal = [em](const std::vector<uint8_t>& plaintext, const FileSP& file) {
        return em->encrypt(plaintext, file);
    };
    deps.crypto.open = [em](const std::vector<uint8_t>& ciphertext, const EncryptionState& state) {
        return em->decrypt(ciphertext, state.iv_b64, state.key_version);
    };
    deps.crypto.bufferAuthenticates = [em](const std::vector<uint8_t>& bytes, const EncryptionState& state) {
        return authenticatesInMemory(*em, bytes, state);
    };
    deps.crypto.fileAuthenticates = [em](const std::filesystem::path& path, const EncryptionState& state) {
        return fileAuthenticatesWith(*em, path, state);
    };

    deps.catalog.commit = [cloud = std::dynamic_pointer_cast<storage::CloudEngine>(engine)](
                              const fs::model::File& file, const EncryptionState& expected,
                              const std::optional<uint32_t> published) {
        // The rotated copy's sealed-bytes hash (rotateLocalCopy sets it) goes in the same update, with the sync
        // baseline and (when this rotation uploaded it) the remote index moved along.
        return db::query::fs::File::compareAndSetEncryptionIVAndVersion(file, expected.iv_b64, expected.key_version,
                                                                         file.content_hash,
                                                                         published && cloud
                                                                             ? std::optional(cloud->remote(*published).ref())
                                                                             : std::nullopt);
    };
    deps.catalog.committed = [](const FileSP& file) { refreshCachedEncryption(file); };
    deps.catalog.lock = [](const FileSP& file) { return std::unique_lock(fs::Filesystem::contentWriteMutex(file->id)); };
    deps.catalog.current = [](const FileSP& file) -> std::optional<EncryptionState> {
        const auto stored = db::query::fs::File::getEncryptionIVAndVersion(
            static_cast<unsigned int>(file->vault_id.value_or(0)), file->path);
        if (!stored) return std::nullopt;
        return EncryptionState{.iv_b64 = stored->first, .key_version = stored->second};
    };
    deps.catalog.busy = [](const FileSP& file) {
        return file->inode && fuse::WorkingCopies::instance().isOpen(*file->inode);
    };

    deps.remote = remoteFor(engine);
    return deps;
}

bool sealUnderOwnUid(const std::shared_ptr<storage::Engine>& engine, const FileSP& file) {
    if (!engine || !engine->encryptionManager || !file || !file->object_uid) return false;
    if (!vh::vault::content::isVhf1(file->encryption_iv)) return false;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(file->backing_path, ec)) return false;
    const auto& em = *engine->encryptionManager;
    try {
        const auto named = vh::vault::content::objectUidIn(
            file->backing_path, {.vaultUid = em.vaultUid(), .generation = file->encryption_iv,
                                 .keyVersion = file->encrypted_with_key_version},
            em.historicalKeySnapshot(file->encrypted_with_key_version));
        if (named == *file->object_uid) return false;
    } catch (const storage::IntegrityError&) {
        return false;
    }
    storage::disk::require(vh::vault::content::newSealedSize(file->size_bytes));
    const auto outcome = resealLocalCopy(file, runtimeDeps(engine));
    if (outcome != Outcome::Rotated)
        throw std::runtime_error(fmt::format("its local copy was sealed as another file's and could not be sealed again now "
                                             "({}); the next pass tries again", to_string(outcome)));
    log::Registry::sync()->info("[KeyRotation] Vault {}: {} was stored under another file's identity; it is sealed under "
                                "its own again", engine->vault->id, log::file(file->id, file->path));
    return true;
}

RecoveryReport recoverVault(const std::shared_ptr<storage::Engine>& engine, const Deps& deps) {
    if (!engine || !engine->vault || !engine->paths) return {};

    const auto vaultId = engine->vault->id;
    std::unordered_map<std::string, FileSP> byBacking;
    bool loaded = false;
    const BackingLookup lookup = [&](const std::filesystem::path& backing) -> FileSP {
        if (!loaded) {
            for (const auto& file : db::query::fs::File::getAllFiles(vaultId))
                if (file) byBacking[file->backing_path.lexically_normal().string()] = file;
            loaded = true;
        }
        const auto it = byBacking.find(backing.lexically_normal().string());
        return it == byBacking.end() ? nullptr : it->second;
    };

    const auto report = recoverSidecars(engine->paths->backingVaultRoot, lookup, deps);
    if (report.promoted || report.discarded || report.unresolved)
        log::Registry::sync()->info(
            "[KeyRotation] Vault {}: recovered rotation sidecars: {} promoted, {} discarded, {} unresolved",
            vaultId, report.promoted, report.discarded, report.unresolved);
    return report;
}

void reconcileRemoteIndex(const std::shared_ptr<storage::Engine>& engine, const unsigned int keyVersion) {
    if (!engine || !engine->vault || engine->type() != storage::StorageType::Cloud) return;
    const auto cloud = std::static_pointer_cast<storage::CloudEngine>(engine);
    if (const auto bound = std::dynamic_pointer_cast<vault::model::S3Vault>(engine->vault); bound && !bound->encrypt_upstream)
        return;
    if (cloud->opaqueLayout()) return;   // each upload recorded its own row; those rows have no paths

    const auto vaultId = engine->vault->id;
    std::unordered_map<std::string, FileSP> rows;
    bool rowsLoaded = false;
    for (const auto& remote : cloud->remotes()) {
        std::vector<model::Action> plan;
        std::size_t unmatched = 0;

        for (const auto& object : db::query::sync::RemoteObjectIndex::listFiles(remote->ref())) {
            if (!object || !object->remote_encrypted.value_or(false)) continue;
            if (object->encryption_iv.empty() || object->encrypted_with_key_version >= keyVersion) continue;

            if (!rowsLoaded) {
                for (const auto& row : db::query::fs::File::listFilesInDir(vaultId, "/", true))
                    if (row) rows[row->path.string()] = row;
                rowsLoaded = true;
            }

            const auto it = rows.find(object->path.string());
            if (it == rows.end()) {
                ++unmatched;
                continue;
            }
            const auto& row = it->second;
            // Not rotated yet: the pass is incomplete anyway and comes back here.
            if (row->encryption_iv.empty() || row->encrypted_with_key_version != keyVersion) continue;
            // A rotation that uploaded moved this entry's hash with the row's (File::compareAndSetEncryptionIVAndVersion);
            // a different one means the content changed, which a regular sync upload (and its own index update) owns.
            if (!row->content_hash || !object->content_hash || *row->content_hash != *object->content_hash) {
                ++unmatched;
                continue;
            }

            model::Action action;
            action.type = model::ActionType::Upload;
            action.local = row;
            plan.push_back(std::move(action));
        }

        if (unmatched)
            log::Registry::sync()->warn(
                "[KeyRotation] Vault {}: {} remote index entr{} still record an older key version for content this "
                "rotation did not re-encrypt; a regular sync refreshes them",
                vaultId, unmatched, unmatched == 1 ? "y" : "ies");

        if (plan.empty()) continue;
        remote->applyRemoteIndexMutation(plan);
        log::Registry::sync()->info("[KeyRotation] Vault {}: updated {} remote index entr{} to key version {}", vaultId,
                                    plan.size(), plan.size() == 1 ? "y" : "ies", keyVersion);
    }
}

}
