#include "sync/tasks/Download.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/s3/Controller.hpp"
#include "fs/model/File.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "sync/Stop.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/ScopedOp.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/tasks/Baseline.hpp"
#include "storage/s3/TransferObserver.hpp"

using namespace vh::sync::tasks;
using namespace vh::storage;
using namespace vh::fs::model;

Download::Download(std::shared_ptr<CloudEngine> eng,
                           const Remote& from,
                           std::shared_ptr<File> f,
                           std::shared_ptr<model::ScopedOp> op,
                           const bool freeAfter,
                           progress::Pass::Transfer shown)
    : engine(std::move(eng)), remote(from), file(std::move(f)), op(std::move(op)), freeAfterDownload(freeAfter),
      shown(std::move(shown)) {}

void Download::operator()() {
    std::exception_ptr waits;
    shown.start();
    try {
        if (!op) throw std::runtime_error("DownloadTask: null scoped operation");
        op->start(file->size_bytes);
        const s3::ScopedTransferObserver watched(shown);
        std::shared_ptr<File> local;
        if (freeAfterDownload) local = engine->indexAndDeleteFile(remote, file);
        else {
            if (const auto blocked = engine->selectedDownloadBlocked(remote, file)) throw *blocked;
            local = engine->downloadFile(remote, file);
        }
        op->success = true;
        if (local) recordBaseline(remote.ref(), vh::sync::model::Baseline::afterDownload(*local, *file));
        shown.done();
    } catch (const storage::s3::RequestBudgetExceeded& e) {
        if (op) op->not_done = true;
        log::Registry::sync()->debug("[DownloadTask] Not downloaded (request budget): {} - {}",
                                     log::file(file->id, file->path), e.what());
        shown.notDone();
    } catch (const storage::ContentArchived& e) {
        // Not an error of the object or the vault: nothing was stored, and it stays remote until it is restored.
        if (op) op->failure = vh::diag::failureOf(e, vh::diag::Stage::Download);
        log::Registry::sync()->warn("[DownloadTask] Not downloaded: {} - {}", log::file(file->id, file->path), e.what());
        shown.notDone();
    } catch (const model::SyncStalled&) {
        if (op) op->not_done = true;
        waits = std::current_exception();   // no room in the trash for what is there now: the pass says so (Local::processFutures)
        shown.notDone();
    } catch (const std::exception& e) {
        if (vh::sync::isCutOff(e, remote.ref())) {
            if (op) op->cutOff();   // counted for the run (Local::processFutures)
            shown.notDone();
        } else {
            if (op) op->failed(e, vh::diag::Stage::Download);
            log::Registry::sync()->error("[DownloadTask] Failed to download file: {} - {}", log::file(file->id, file->path), e.what());
            shown.failed(e.what());
        }
    }

    if (op) op->stop();
    if (waits) promise.set_exception(waits);
    else promise.set_value(op && op->success);
}
