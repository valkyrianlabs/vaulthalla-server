#include "sync/tasks/Relay.hpp"

#include "fs/model/File.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "storage/CloudEngine.hpp"
#include "vault/model/S3Vault.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Controller.hpp"
#include "sync/Stop.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/ScopedOp.hpp"
#include "sync/tasks/Baseline.hpp"
#include "storage/s3/TransferObserver.hpp"

#include <exception>
#include <utility>

namespace vh::sync::tasks {

Relay::Relay(std::shared_ptr<storage::CloudEngine> eng, const storage::Remote& to, std::shared_ptr<fs::model::File> f,
             std::filesystem::path dir_, std::shared_ptr<model::ScopedOp> op_, progress::Pass::Transfer shown_)
    : engine(std::move(eng)), remote(to), file(std::move(f)), dir(std::move(dir_)), op(std::move(op_)),
      shown(std::move(shown_)) {}

void Relay::operator()() {
    shown.start();
    try {
        op->start(file->size_bytes);
        {
            const storage::s3::ScopedTransferObserver watched(shown);
            engine->relay(remote, file, dir);
        }
        op->success = true;
        recordBaseline(remote.ref(), model::Baseline::afterUpload(*file));
        shown.done();
    } catch (const storage::s3::RequestBudgetExceeded& e) {
        if (op) op->not_done = true;
        // As for an upload: the pass stops as STALLED with the budget's reason.
        log::Registry::sync()->debug("[RelayTask] Not sent (request budget): {} - {}", log::file(file->id, file->path),
                                     e.what());
        shown.notDone();
    } catch (const std::exception& e) {
        if (isCutOff(e, remote.ref())) {
            if (op) op->cutOff();   // counted for the run (Local::processFutures)
            shown.notDone();
        } else {
            if (op) op->failed(e, diag::Stage::Upload);
            log::Registry::sync()->error("[RelayTask] Not sent to remote {}: {} - {}", remote.row().name,
                                         log::file(file->id, file->path), e.what());
            shown.failed(e.what());
        }
    }
    op->stop();
    promise.set_value(op->success);
}

}
