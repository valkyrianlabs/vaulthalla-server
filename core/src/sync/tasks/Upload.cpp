#include "sync/tasks/Upload.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Controller.hpp"
#include "db/query/fs/File.hpp"
#include "fs/model/File.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "recovery/local/Backlog.hpp"
#include "sync/model/ScopedOp.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/tasks/Baseline.hpp"
#include "storage/s3/TransferObserver.hpp"

using namespace vh::sync::tasks;
using namespace vh::storage;
using namespace vh::fs::model;

namespace {

// An upload can wait for hours behind the pass's large ones. A file whose content was replaced since the plan was made
// goes up as it is now: the planned row names a generation and a key version that the bytes on disk no longer have.
void takeCurrentContent(const CloudEngine& engine, File& file) {
    if (file.id == 0) return;
    const auto now = vh::db::query::fs::File::getFileById(file.id);
    if (!now || generationOf(*now).sourceId() == generationOf(file).sourceId()) return;
    if (now->path != file.path && !engine.opaqueLayout()) return;   // its key moved too: the next pass plans that
    file = *now;
}

}

Upload::Upload(std::shared_ptr<CloudEngine> eng, const Remote& to, std::shared_ptr<File> f,
               std::shared_ptr<model::ScopedOp> op,
               std::optional<std::string> previousETag, progress::Pass::Transfer shown,
               std::function<void(const std::shared_ptr<File>&)> sent)
    : engine(std::move(eng)), remote(to), file(std::move(f)), op(std::move(op)),
        previousETag(std::move(previousETag)), shown(std::move(shown)), sent(std::move(sent)) {}

void Upload::operator()() {
    shown.start();
    try {
        if (!op) throw std::runtime_error("UploadTask: null scoped operation");
        takeCurrentContent(*engine, *file);
        op->start(file->size_bytes);
        // Local versioning's backlog first: the provider's history keeps the local order (recovery.md). A failed
        // replay holds this upload back; the next pass retries both.
        if (const auto replay = vh::recovery::local::backlog::replayBeforeUpload(*engine, *file); replay.blocked)
            throw std::runtime_error("earlier versions could not be replayed upstream: " + replay.error.value_or("unknown"));
        const bool there = previousETag && engine->matchesPublishedUpload(remote, file, *previousETag);
        if (there) op->size_bytes = 0;
        else {
            const s3::ScopedTransferObserver watched(shown);
            engine->upload(remote, file);
        }
        op->success = true;
        recordBaseline(remote.ref(), vh::sync::model::Baseline::afterUpload(*file));
        shown.done(!there);
        if (sent) sent(file);
    } catch (const storage::s3::RequestBudgetExceeded& e) {
        // Not done, not an error of its own: the pass stops as STALLED with the budget's reason (Local::processFutures).
        log::Registry::sync()->debug("[UploadTask] Not uploaded (request budget): {} - {}", log::file(file->id, file->path),
                                     e.what());
        shown.notDone();
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[UploadTask] Failed to upload file: {} - {}", log::file(file->id, file->path), e.what());
        shown.failed(e.what());
    }

    if (op) op->stop();
    promise.set_value(op && op->success);
}
