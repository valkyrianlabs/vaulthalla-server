#include "sync/BucketChange.hpp"

#include "db/query/fs/File.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "recovery/local/Versions.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/ETagProof.hpp"
#include "sync/Outside.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/tasks/Baseline.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/model/S3Vault.hpp"

namespace vh::sync::bucket_change {

namespace {

using FilePtr = std::shared_ptr<fs::model::File>;
using Outcome = Result::Outcome;

bool isStill(const FilePtr& previous) {
    const auto now = db::query::fs::File::getFileById(previous->id);
    return now && now->path == previous->path &&
           storage::generationOf(*now).sourceId() == storage::generationOf(*previous).sourceId();
}

Result later(const Change& c, const char* why) {
    log::Registry::sync()->info("[BucketChange] {} is left as it is until the next pass: {}", log::path(c.key), why);
    return {};
}

Result remove(storage::CloudEngine& engine, const Change& c) {
    if (c.remote.relearnObject(c.key)) return later(c, "its object is in the bucket after all");
    if (!engine.removeLocally(c.previous->path, storage::generationOf(*c.previous).sourceId()))
        return later(c, "it changed here meanwhile");
    return {.outcome = Outcome::Followed, .file = nullptr};
}

// In a vault that encrypts, an object that isn't sealed with one of its keys isn't somebody's new version of the file.
bool canBeOurs(const storage::CloudEngine& engine, const storage::Remote::ObjectHead& head) {
    if (!engine.s3Vault()->encrypt_upstream) return true;
    if (!head.encrypted || head.iv_b64.empty() || !head.key_version || !engine.encryptionManager) return false;
    try {
        return engine.encryptionManager->historicalKeySnapshot(head.key_version) != nullptr;
    } catch (const std::exception&) {
        return false;
    }
}

Result putBack(storage::CloudEngine& engine, const Change& c, const std::string& etag, const char* why) {
    if (!engine.onDisk(c.previous))
        throw storage::IntegrityError("the object of " + c.key + " can't be read any more, and this server has no copy of it");
    log::Registry::sync()->warn("[BucketChange] Vault {}: the object of {} {}; the file is sent again", engine.vault->id,
                                log::path(c.key), why);
    engine.upload(c.remote, c.previous, storage::Over{etag});
    c.remote.recordOwnUpload(c.previous);
    c.remote.markRemoteIndexRebuilt();
    tasks::recordBaseline(c.remote.ref(), tasks::at(engine, model::Baseline::afterUpload(*c.previous), c.previous->path));
    return {.outcome = Outcome::PutBack, .file = c.previous};
}

Result replace(storage::CloudEngine& engine, const Change& c) {
    const auto head = c.remote.headObjectKeyStrict(c.key);
    if (!head) {
        db::query::sync::RemoteObjectIndex::deleteKey(c.remote.ref(), c.key);
        return later(c, "its object is gone");
    }
    if (c.object->remote_etag && storage::s3::etag::unquoted(*c.object->remote_etag) != storage::s3::etag::unquoted(head->etag)) {
        db::query::sync::RemoteObjectIndex::upsertEventFile(c.remote.ref(), storage::Remote::indexRowOf(c.key, *head));
        return later(c, "its object changed again");
    }
    if (head->requires_restore) throw storage::s3::archive::blocked(head->archive, c.key);
    if (!isStill(c.previous)) return later(c, "it changed here meanwhile");
    if (!canBeOurs(engine, *head)) return putBack(engine, c, head->etag, "isn't one of this vault's");

    auto object = std::make_shared<fs::model::File>(*c.object);
    object->remote_encrypted = head->encrypted;
    if (head->encrypted) {
        object->encryption_iv = head->iv_b64;
        object->encrypted_with_key_version = head->key_version;
    }
    object->remote_etag = head->etag;
    FilePtr now;
    if (c.record_only) {
        try {
            now = engine.indexAndDeleteFile(c.remote, object, storage::generationOf(*c.previous).sourceId());
        } catch (const fs::ContentConflict&) {
            return later(c, "it changed here meanwhile");
        }
    } else {
        std::vector<uint8_t> plaintext;
        try {
            plaintext = engine.fetchRemotePlaintext(c.remote, object, head->etag, std::nullopt);
        } catch (const storage::s3::ConditionalRequestFailed&) {
            (void)c.remote.relearnObject(c.key);
            return later(c, "its object changed again");
        } catch (const storage::s3::ObjectNotFound&) {
            (void)c.remote.relearnObject(c.key);
            return later(c, "its object is gone");
        } catch (const storage::IntegrityError&) {
            return putBack(engine, c, head->etag, "can't be opened with this vault's keys");
        }
        try {
            now = engine.replaceLocalContent(c.previous->path, plaintext, storage::generationOf(*c.previous).sourceId(),
                                             c.changed_here ? recovery::local::Reason::Conflict : recovery::local::Reason::Download);
        } catch (const fs::ContentConflict&) {
            return later(c, "it changed here meanwhile");
        }
    }
    tasks::recordBaseline(c.remote.ref(), tasks::at(engine, model::Baseline::afterDownload(*now, *object), now->path));
    return {.outcome = Outcome::Followed, .file = now};
}

Result add(storage::CloudEngine& engine, const Change& c) {
    if (db::query::fs::File::getFileByPath(engine.vault->id, c.object->path))
        return later(c, "a file of that name was saved here meanwhile");
    FilePtr now;
    try {
        if (c.record_only) {
            now = engine.indexAndDeleteFile(c.remote, c.object, "");
        } else {
            if (const auto blocked = engine.selectedDownloadBlocked(c.remote, c.object)) throw *blocked;
            now = engine.downloadFile(c.remote, c.object, "");
        }
    } catch (const fs::ContentConflict&) {   // a download can take long
        return later(c, "a file of that name was saved here meanwhile");
    }
    if (now)
        tasks::recordBaseline(c.remote.ref(), tasks::at(engine, model::Baseline::afterDownload(*now, *c.object), now->path));
    return {.outcome = Outcome::Followed, .file = now};
}

}

Result follow(storage::CloudEngine& engine, const Change& change) {
    outside::Recording recording(engine, change);   // what it replaces or removes waits for a person's decision
    auto result = change.what == Change::What::Added      ? add(engine, change)
                  : change.what == Change::What::Replaced ? replace(engine, change)
                                                          : remove(engine, change);
    if (result.outcome == Outcome::Followed) recording.followed(result.file);
    if (result.outcome == Outcome::Followed && change.what != Change::What::Added)
        log::Registry::audit()->info("[bucket] vault {}: {} was {} here because it was in remote {} (pass {})", engine.vault->id,
                                     log::file(change.previous->id, change.previous->path),
                                     change.what == Change::What::Removed ? "removed" : "replaced",
                                     change.remote.row().name, change.event.id);
    return result;
}

void beforeOverwrite(storage::CloudEngine& engine, const Change& change) {
    log::Registry::audit()->info("[bucket] vault {}: {} was changed in remote {}, and this server's version goes over it (pass {})",
                                 engine.vault->id, log::file(change.previous->id, change.previous->path),
                                 change.remote.row().name, change.event.id);
    outside::keepTheirs(engine, change);
}

}
