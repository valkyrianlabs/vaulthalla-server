#include "sync/tasks/Follow.hpp"

#include "fs/model/File.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/TransferObserver.hpp"
#include "sync/Stop.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/ScopedOp.hpp"

#include <exception>
#include <utility>

namespace vh::sync::tasks {

Follow::Follow(std::shared_ptr<storage::CloudEngine> eng, bucket_change::Change what, std::shared_ptr<model::ScopedOp> op_,
               progress::Pass::Transfer shown_, std::function<void(bucket_change::Result::Outcome)> done_)
    : engine(std::move(eng)), change(std::move(what)), op(std::move(op_)), shown(std::move(shown_)), done(std::move(done_)) {}

void Follow::operator()() {
    shown.start();
    std::exception_ptr waits;
    try {
        op->start(change.object ? change.object->size_bytes : change.previous->size_bytes);
        bucket_change::Result result;
        {
            const storage::s3::ScopedTransferObserver watched(shown);
            result = bucket_change::follow(*engine, change);
        }
        op->success = true;
        if (result.outcome == bucket_change::Result::Outcome::Followed) shown.done();
        else shown.notDone();
        if (done) done(result.outcome);
    } catch (const storage::s3::RequestBudgetExceeded& e) {
        if (op) op->not_done = true;
        // The pass stops as STALLED with the budget's reason (Local::processFutures).
        log::Registry::sync()->debug("[FollowTask] Not done (request budget): {} - {}", log::path(change.key), e.what());
        shown.notDone();
    } catch (const model::SyncStalled&) {
        if (op) op->not_done = true;
        waits = std::current_exception();   // no failure: the pass says what it waits for
        shown.notDone();
    } catch (const storage::ContentArchived& e) {
        if (op) op->failure = diag::failureOf(e, diag::Stage::Download);
        log::Registry::sync()->warn("[FollowTask] Not taken over: {} - {}", log::path(change.key), e.what());
        shown.notDone();
    } catch (const std::exception& e) {
        if (isCutOff(e, change.remote.ref())) {
            if (op) op->cutOff();   // counted for the run (Local::processFutures)
            shown.notDone();
        } else {
            if (op) op->failed(e, diag::Stage::Download);
            log::Registry::sync()->error("[FollowTask] The bucket's change of {} was not followed: {}", log::path(change.key), e.what());
            shown.failed(e.what());
        }
    }
    op->stop();
    if (waits) promise.set_exception(waits);
    else promise.set_value(op->success);
}

}
