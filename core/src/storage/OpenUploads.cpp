#include "storage/OpenUploads.hpp"

#include "crypto/util/uuid.hpp"
#include "db/query/sync/OpenUpload.hpp"
#include "diag/Catalog.hpp"
#include "log/Registry.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Controller.hpp"
#include "vault/model/S3Vault.hpp"

#include <mutex>
#include <set>
#include <utility>

namespace vh::storage::open_uploads {

namespace {

using Record = db::query::sync::OpenUpload;

struct InProgress {
    std::mutex mutex;
    std::set<std::pair<uint32_t, std::string>> uploads;   // remote, upload id
};

InProgress& inProgress() {
    static InProgress all;
    return all;
}

bool isRunning(const vault::model::RemoteRef remote, const Record::Row& upload) {
    if (upload.server_run != serverRun()) return false;
    std::scoped_lock lock(inProgress().mutex);
    return inProgress().uploads.contains({remote.id, upload.upload_id});
}

}

const std::string& serverRun() {
    static const auto id = crypto::util::uuid4_hex();
    return id;
}

Recorded::Running::Running(const vault::model::RemoteRef r, std::string id) : remote(r), upload_id(std::move(id)) {
    std::scoped_lock lock(inProgress().mutex);
    inProgress().uploads.emplace(remote.id, upload_id);
}

Recorded::Running::~Running() {
    std::scoped_lock lock(inProgress().mutex);
    inProgress().uploads.erase({remote.id, upload_id});
}

Recorded::Recorded(const vault::model::RemoteRef remote, const std::string& bucket, const std::string& key, std::string uploadId)
    : running_(remote, std::move(uploadId)) {
    if (remote.id) Record::add(remote, bucket, {.object_key = key, .upload_id = running_.upload_id, .server_run = serverRun()});
}

Recorded::~Recorded() = default;

void Recorded::ended() const noexcept {
    if (!running_.remote.id) return;
    try {
        Record::remove(running_.remote, running_.upload_id);
    } catch (const std::exception& e) {   // the next pass finds that the bucket has no such upload
        log::Registry::cloud()->debug("[OpenUploads] Vault {}: the record of an upload that ended stays for now: {}",
                                      running_.remote.vault_id, e.what());
    }
}

Cleared clearLeftBehind(const Remote& remote, const std::optional<uint64_t> limit, const std::function<bool()>& stop) {
    Cleared out;
    for (const auto& upload : Record::list(remote.ref(), remote.row().bucket)) {
        if (isRunning(remote.ref(), upload)) continue;
        if ((limit && out.aborted + out.kept >= *limit) || stop()) break;
        try {
            remote.controller()->abortMultipartUpload(upload.object_key, upload.upload_id);
        } catch (const std::exception& e) {
            ++out.kept;
            auto why = diag::failureOf(e, diag::Stage::Multipart);
            const bool unreachable = why.cause == diag::Cause::Network;
            if (!out.why) out.why = std::move(why);
            if (unreachable) break;
            continue;
        }
        Record::remove(remote.ref(), upload.upload_id);
        ++out.aborted;
    }
    return out;
}

}
