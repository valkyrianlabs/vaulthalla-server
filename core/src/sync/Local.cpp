#include "sync/Local.hpp"
#include "rbac/Mirrored.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "concurrency/ThreadPool.hpp"
#include "sync/Controller.hpp"
#include "storage/Engine.hpp"
#include "storage/CloudEngine.hpp"
#include "vault/model/S3Vault.hpp"
#include "storage/ScopedS3RequestBudget.hpp"
#include "sync/model/Policy.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/Vault.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/model/Path.hpp"
#include "fs/ops/file.hpp"
#include "db/query/fs/ChangeLog.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Trash.hpp"
#include "vault/EncryptionManager.hpp"
#include "fs/Filesystem.hpp"
#include "runtime/Deps.hpp"
#include "health/Evidence.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/Throughput.hpp"
#include "sync/model/ScopedOp.hpp"
#include "db/query/sync/Policy.hpp"
#include "sync/tasks/RotateKey.hpp"
#include "sync/rotation/Rotation.hpp"
#include "sync/rotation/Runtime.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/curl/Http.hpp"
#include "trash/Purge.hpp"
#include "trash/Room.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/sync/ManifestApply.hpp"
#include "db/query/sync/TrashPurge.hpp"
#include "preview/cache/Store.hpp"

#include <algorithm>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace vh::sync;
using namespace vh::sync::model;
using namespace vh::storage;
using namespace vh::services;
using namespace vh::vault::model;
using namespace vh::concurrency;
using namespace std::chrono;
using namespace vh::fs;
using namespace vh::fs::model;
using namespace vh::fs::ops;

Local::Local(const std::shared_ptr<Engine>& engine)
    : engine(engine),
      event(std::make_shared<Event>()) {
    next_run = system_clock::now() + Policy::DEFAULT_SYNC_INTERVAL;
    if (!engine) return;
    std::shared_lock lock(engine->mutex);
    if (const auto& policy = engine->sync)
        next_run = system_clock::from_time_t(policy->last_sync_at) + Policy::clampInterval(policy->interval);
}

void Local::operator()() {
    // A task for a retired engine or disabled policy can be stopped while it waits on the pass pool.
    if (isInterrupted()) return;
    const auto id = engine && engine->vault ? engine->vault->id : 0u;
    const auto controller = id ? runtime::Deps::get().syncController : nullptr;
    if (controller && !controller->tryAcquirePass(id)) {
        next_run = system_clock::now() + seconds(2);
        requeue(true);
        return;
    }
    struct ReleaseWhenDone {
        std::shared_ptr<Controller> controller;
        unsigned int id;
        ~ReleaseWhenDone() { if (controller) controller->releasePass(id); }
    } const lease{controller, id};
    const RunGuard finish(*this);
    try {
        startTask();

        const Stage stages[] = {
            {"shared",   [this]{ processSharedOps(); }}
        };

        runStages(stages);
    } catch (...) {
        recordEscapedException(std::current_exception());
    }
}

std::optional<StopSignal::Stopped> Local::stopped() const {
    return stop_->observe(engine && engine->vault ? remoteRef() : RemoteRef{});
}

void Local::handleInterrupt() const {
    handleStop();
    if (isInterrupted()) throw SyncCancelled(interruptedFor_.load());
}

void Local::handleStop() const {
    if (const auto stop = stopped()) throw SyncCancelled(stop->reason);
}

void Local::handleLeftUndone() const {
    if (leftUndone_) handleStop();
}

bool Local::isRunning() const { return runningFlag.load(); }

void Local::interrupt(const StopReason reason) {
    if (reason != StopReason::Replaced) stop_->request(reason);
    else if (!isInterrupted()) interruptedFor_.store(reason);
    interruptFlag.store(true);
}

bool Local::isInterrupted() const { return interruptFlag.load(); }

bool Local::passEnded() const {
    if (!isRunning()) return true;
    if (!event) return false;
    return event->status == Event::Status::ERROR || event->status == Event::Status::STALLED ||
           event->status == Event::Status::CANCELLED;
}

void Local::runStages(const std::span<const Stage> stages) const {
    for (const auto& [name, fn, step] : stages) {
        // A stage that failed without throwing (handleError) ends the pass too: nothing after it runs on top of it.
        if (passEnded()) break;
        try {
            handleInterrupt();
            fn();
            if (markBudgetExceededIfAny()) break;
            if (event) event->heartbeat();
        } catch (const SyncCancelled& e) {
            event->cancel(e.what());
            break;
        } catch (const vh::storage::s3::RequestBudgetExceeded& e) {
            event->stall(e.what(), e.reason(), step);
            break;
        } catch (const SyncStalled& e) {
            event->stall(e.what(), e.reason(), step);
            break;
        } catch (const std::exception& e) {
            handleError(fmt::format("[FSTask:{}] {}", std::string(name), e.what()), vh::diag::reasonOf(e), step);
            break;
        } catch (...) {
            handleError(fmt::format("[FSTask:{}] unknown error", std::string(name)), {}, step);
            break;
        }
    }
}

void Local::startTask() {
    // A fresh, unsaved event until this run's own exists: a failure before then is recorded on it, never on the
    // previous run's event (which finishRun would otherwise save again with this run's error).
    event = std::make_shared<Event>();
    stop_->beginRun();
    leftUndone_ = false;
    if (!engine || !engine->sync) throw std::runtime_error("[FSTask] the vault's storage engine or sync policy is gone");

    log::Registry::sync()->debug("[FSTask] Starting sync for vault '{}'", engine->vault->id);

    runningFlag = true;
    db::query::sync::Policy::reportSyncStarted(engine->sync->id);
    noteSyncTimes(false);

    newEvent();
}

void Local::processSharedOps() {
    struct NamedOp { const char* name; std::function<void()> fn; vh::diag::Stage step; };

    // A vault held here as another server's copy (a mirror, or an orphaned copy; rbac::mirrored) changes only by what
    // its core's log says (design/peers/mirror.md "Background work on the mirror"): none of this pass's jobs that
    // change content run here (the at-rest repair re-seals files, the trash purge, key rotation). A file re-sealed here
    // would carry a generation the core never wrote, and the next group naming it would stop the vault as diverged.
    // What its trash holds here is only a copy, though, and gives way on this server's disk like any other.
    if (engine && engine->vault && vh::rbac::mirrored::find(engine->vault->id)) {
        vh::trash::keepWithinLimits(*engine);
        return;
    }

    const std::vector<NamedOp> ops = {
        {"Checking the stored files", [this]{ repairAtRestOnce(); }, vh::diag::Stage::LocalRead},
        {"Emptying the trash", [this]{ removeTrashedFiles(); }, vh::diag::Stage::Trash},
        {"The key rotation", [this]{ handleVaultKeyRotation(); }, vh::diag::Stage::KeyRotation},
      };

    struct Quiet {
        std::atomic<bool>& on;
        explicit Quiet(std::atomic<bool>& flag) : on(flag) { on = true; }
        ~Quiet() { on = false; }
    } quiet(quietWork_);

    for (const auto& [name, op, step] : ops) {
        if (passEnded()) break;

        try {
            handleInterrupt();
            op();
            if (markBudgetExceededIfAny()) break;
            event->heartbeat();
        } catch (const SyncCancelled& e) {
            event->cancel(e.what());
            break;
        } catch (const vh::storage::s3::RequestBudgetExceeded& e) {
            event->stall(e.what(), e.reason(), step);
            break;
        } catch (const SyncStalled& e) {
            event->stall(e.what(), e.reason(), step);
            break;
        } catch (const std::exception& e) {
            handleError(fmt::format("{} failed: {}", name, e.what()), vh::diag::reasonOf(e), step);
            break;
        }
    }
}

bool Local::markBudgetExceededIfAny() const {
    const auto* remote = passRemote();
    if (!event || !remote) return false;

    const auto metrics = remote->s3RequestMetrics();
    event->applyS3RequestMetrics(metrics);
    if (!metrics.budget_exceeded) return false;

    event->stall(metrics.budget_exceeded_reason, {.code = vh::diag::Code::BudgetRequests}, vh::diag::Stage::Unknown);
    event->error_code.clear();
    event->error_message.clear();
    return true;
}

void Local::handleError(const std::string& message, const vh::diag::Reason& why, const vh::diag::Stage at) const {
    log::Registry::sync()->error("[FSTask] {}", message);
    event->error_message = Event::readableError(message);   // printed as it is (vh vault sync runs)
    event->status = Event::Status::ERROR;
    event->failure = vh::diag::failure(why, at, event->error_message);
}

// The engine's copy of the policy follows what reportSyncStarted/reportSyncSuccess store (it was loaded with the
// vault and never refreshed: `vh vault sync info` and the console showed 1970-01-01).
void Local::noteSyncTimes(const bool success) const {
    const auto now = std::time(nullptr);
    std::unique_lock lock(engine->mutex);
    if (!engine->sync) return;
    engine->sync->last_sync_at = now;
    if (success) engine->sync->last_success_at = now;
}

void Local::recordEscapedException(const std::exception_ptr error) const {
    std::string what = "unknown exception";
    vh::diag::Reason why;
    try {
        if (error) std::rethrow_exception(error);
    } catch (const std::exception& e) {
        what = e.what();
        why = vh::diag::reasonOf(e);
    } catch (...) {
    }
    const auto id = engine && engine->vault ? engine->vault->id : 0u;
    log::Registry::sync()->error("[FSTask] Sync pass for vault '{}' stopped by an exception: {}", id, what);
    if (event) handleError(fmt::format("[FSTask] {}", what), why, vh::diag::Stage::Preparing);
}

std::chrono::seconds Local::retryDelay(const uint8_t status, const std::chrono::seconds interval,
                                       const unsigned int consecutiveFailures) {
    const auto base = std::max(interval, seconds(1));
    switch (static_cast<Event::Status>(status)) {
    case Event::Status::SUCCESS:
    case Event::Status::STALLED:
    case Event::Status::CANCELLED:
        return base;
    default:
        break;
    }
    const auto cap = std::max(base, duration_cast<seconds>(kErrorBackoffCap));
    const unsigned int doublings = std::min(consecutiveFailures > 0 ? consecutiveFailures - 1 : 0u, 30u);
    // base x 2^doublings without overflowing: stop doubling once the cap is reached.
    auto delay = base;
    for (unsigned int i = 0; i < doublings && delay < cap; ++i) delay *= 2;
    return std::min(delay, cap);
}

void Local::settleStop() const {
    if (!event || event->status == Event::Status::STALLED || event->status == Event::Status::SUCCESS) return;
    const auto stop = stopped();
    if (!stop) return;
    event->computeDashboardStats();
    if (event->status == Event::Status::RUNNING && event->num_failed_ops == 0) return;   // it was through by then
    event->cancel(toString(stop->reason));
}

void Local::finishRun() noexcept {
    runningFlag = false;
    futures.clear();
    const auto id = engine && engine->vault ? engine->vault->id : 0u;
    try {
        if (!event) event = std::make_shared<Event>();
        settleStop();
        event->stop();
        event->parseCurrentStatus();
        event->countWhatWasDone();
        // Only the event this run created is saved (startTask may have failed before it existed).
        if (engine && event->id != 0) engine->saveSyncEvent(event);
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[FSTask] Vault '{}': the sync event could not be saved: {}", id, e.what());
    } catch (...) {
        log::Registry::sync()->error("[FSTask] Vault '{}': the sync event could not be saved", id);
    }

    try {
        if (event->status == Event::Status::SUCCESS) {
            if (engine && engine->sync) {
                db::query::sync::Policy::reportSyncSuccess(engine->sync->id);
                noteSyncTimes(true);
            }
            log::Registry::sync()->info("[FSTask] Sync completed for vault '{}' in {}s", id, event->durationSeconds());
        } else if (event->status == Event::Status::STALLED) {
            log::Registry::sync()->warn("[FSTask] Sync stalled for vault '{}': {}", id, event->stall_reason);
        } else if (event->status == Event::Status::CANCELLED) {
            log::Registry::sync()->info("[FSTask] Sync cancelled for vault '{}' after {} operation(s): {}", id, event->num_ops_total,
                                        event->stall_reason);
        } else {
            log::Registry::sync()->error("[FSTask] Sync failed for vault '{}': {}", id, event->error_message);
        }
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[FSTask] Vault '{}': the sync outcome could not be recorded: {}", id, e.what());
    } catch (...) {
        log::Registry::sync()->error("[FSTask] Vault '{}': the sync outcome could not be recorded", id);
    }

    try {
        rescheduleAfterRun();
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[FSTask] Vault '{}': the next sync pass could not be scheduled: {}", id, e.what());
    } catch (...) {
        log::Registry::sync()->error("[FSTask] Vault '{}': the next sync pass could not be scheduled", id);
    }
}

// A regular task runs again after every outcome; a scoped pass never does, and neither does a task that was
// interrupted (stopped or replaced by a new engine).
void Local::rescheduleAfterRun() {
    if (!requeueAfterRun() || isInterrupted() || !engine || !engine->sync || !engine->vault) return;

    const auto status = event ? event->status : Event::Status::ERROR;
    const bool failed = status != Event::Status::SUCCESS && status != Event::Status::STALLED && status != Event::Status::CANCELLED;
    if (status == Event::Status::SUCCESS) consecutiveFailures = 0;
    else if (failed) ++consecutiveFailures;

    const auto delay = retryDelay(static_cast<uint8_t>(status), Policy::clampInterval(engine->sync->interval),
                                  consecutiveFailures);
    next_run = system_clock::now() + delay;
    requeue(failed);
    if (status == Event::Status::SUCCESS)
        log::Registry::sync()->debug("[FSTask] Sync task requeued for vault '{}'", engine->vault->id);
    else
        log::Registry::sync()->info("[FSTask] Vault '{}': next sync pass in {}s{}", engine->vault->id,
                                    delay.count(),
                                    consecutiveFailures > 1 && failed
                                        ? fmt::format(" ({} failed passes in a row)", consecutiveFailures)
                                        : std::string{});
}

void Local::newEvent() {
    auto runNowTrigger = static_cast<uint8_t>(Event::Trigger::SCHEDULE);
    (void)consumePendingRunNow(runNowTrigger);
    event = engine->newSyncEvent(runNowTrigger, remoteRef().id);
}

void Local::processFutures() {
    std::size_t failed = 0;
    std::vector<std::string> failures;
    std::vector<vh::diag::FailedOperations> thrown;   // of a task that couldn't record its own
    std::string waitsFor;
    vh::diag::Reason waitsWhy;
    futureOutcomes.assign(futures.size(), false);
    for (std::size_t i = 0; i < futures.size(); ++i) {
        auto& f = futures[i];
        try {
            while (f.wait_for(kWaitBeat) != std::future_status::ready) whileWaiting();
            const auto result = f.get();
            const auto* ok = std::get_if<bool>(&result);
            if (ok && !*ok) {
                ++failed;
                failures.emplace_back();
            } else {
                futureOutcomes[i] = true;
            }
        } catch (const SyncStalled& e) {
            waitsFor = e.what();
            waitsWhy = e.reason();
        } catch (const std::exception& e) {
            ++failed;
            failures.emplace_back(e.what());
            vh::diag::addTo(thrown, {}, vh::diag::failureOf(e, vh::diag::Stage::Unknown));
        } catch (...) {
            ++failed;
            failures.emplace_back();
        }
        betweenOperations();
    }
    futures.clear();
    // What waits (for room in the trash) isn't done and no failure: the next pass plans it again.
    if (!waitsFor.empty() && event && event->status != Event::Status::ERROR) {
        event->stall(waitsFor, waitsWhy, vh::diag::Stage::Unknown);
    }
    if (failed == 0) return;

    // Somebody stopped the pass: what it left isn't done, which is no failure. What failed of something else has said so itself, and
    // counts (Event::cancel).
    if (const auto stop = stopped()) {
        leftUndone_ = true;
        if (const auto cut = event ? event->cutOffSoFar() : std::string{}; !cut.empty())
            log::Registry::sync()->info("[FSTask] Vault '{}': {} stopped: {}", vaultId(), cut, toString(stop->reason));
        return;
    }

    // The request budget ran out: the operations it refused are simply not done (they are planned again next
    // pass). The phase barrier stops the pass as STALLED with the budget's reason (Executor::run); one line here,
    // not an error per object, and no ERROR status on top of the stall.
    if (const auto* remote = passRemote(); remote && remote->s3RequestMetrics().budget_exceeded) {
        log::Registry::sync()->warn("[FSTask] Vault '{}': {} operation(s) not done: the S3 request budget is used up",
                                    engine->vault ? engine->vault->id : 0u, failed);
        return;
    }

    for (const auto& what : failures) {
        if (what.empty()) log::Registry::sync()->error("[FSTask] Future failed");
        else log::Registry::sync()->error("[FSTask] Future failed: {}", what);
    }
    if (event && event->status != Event::Status::ERROR &&
        event->status != Event::Status::STALLED &&
        event->status != Event::Status::CANCELLED) {
        std::optional<std::string> answer;
        for (const auto& t : event->throughputs)
            for (const auto& op : t->scoped_ops)
                if (!answer && op && !op->success) answer = Event::providerAnswer(op->error);
        for (const auto& what : failures)
            if (!answer) answer = Event::providerAnswer(what);
        handleError(health::counted(failed, "operation") + " failed" + (answer ? ": " + *answer : ""));
        // The run failed of what most of its operations failed of.
        auto kinds = event->failuresSoFar();
        if (kinds.empty()) kinds = std::move(thrown);
        vh::diag::settle(kinds);
        if (!kinds.empty()) {
            event->failure = kinds.front().failure;
            event->failure->detail = event->error_message;
        }
    }
}

unsigned int Local::vaultId() const { return engine->vault->id; }

const vh::storage::Remote* Local::passRemote() const {
    if (remote_ || !engine || engine->type() != StorageType::Cloud) return remote_;
    const auto& remotes = std::static_pointer_cast<CloudEngine>(engine)->remotes();
    return remotes.size() == 1 ? remotes.front().get() : nullptr;
}

vh::vault::model::RemoteRef Local::remoteRef() const {
    const auto* remote = passRemote();
    return {.vault_id = vaultId(), .id = remote ? remote->ref().id : 0};
}

void Local::requeue(const bool deferChanges) {
    if (const auto& controller = runtime::Deps::get().syncController) controller->requeue(shared_from_this(), deferChanges);
}

void Local::runNow(const uint8_t trigger) {
    std::scoped_lock lock(runNowMutex_);
    runNowFlag = true;
    this->trigger = trigger;
}

bool Local::consumePendingRunNow(uint8_t& pendingTrigger) {
    std::scoped_lock lock(runNowMutex_);
    if (!runNowFlag) return false;
    pendingTrigger = trigger;
    runNowFlag = false;
    return true;
}

namespace {

// An operation of a pass: dropped when the pass must end before its turn comes, and its requests broken off when that happens while
// it runs (the multipart driver still takes back the parts it sent).
struct StoppableTask final : Task {
    std::shared_ptr<Task> task;
    std::shared_ptr<vh::sync::StopSignal> stop;
    RemoteRef remote;

    StoppableTask(std::shared_ptr<Task> t, std::shared_ptr<vh::sync::StopSignal> s, const RemoteRef r)
        : task(std::move(t)), stop(std::move(s)), remote(r) {}

    void operator()() override {
        if (stop->observe(remote)) return;
        const vh::storage::s3::curl::http::ScopedCancellation cancellation(stop->requested());
        (*task)();
        (void)stop->observe(remote);   // what refused it may be over when the pass looks
    }
};

}

void Local::push(const std::shared_ptr<Task>& task) {
    futures.push_back(task->getFuture().value());
    ThreadPoolManager::instance().syncPool()->submit(std::make_shared<StoppableTask>(task, stop_, engine && engine->vault ? remoteRef() : RemoteRef{}));
}

std::shared_ptr<ScopedOp> Local::op(const Throughput::Metric& metric) const {
    return event->getOrCreateThroughput(metric).newOp();
}

// Copy, move and rename write their bytes themselves, at the alias backing layout (fs::Filesystem). A sync pass
// used to replay 'pending' operation rows by re-encrypting into BACKING_VAULT_ROOT/<vault path>, the layout from
// before alias backing paths; nothing has queued such a row since Filesystem became the primary handler, and the
// operations table now only records activity (#167).

// Once per vault per daemon start: files older builds left in plaintext (or with ciphertext sizes) are brought to
// the at-rest format before anything else reads them (#173).
void Local::repairAtRestOnce() const {
    static std::mutex mutex;
    static std::set<unsigned int> repaired;
    {
        std::scoped_lock lock(mutex);
        if (!repaired.insert(engine->vault->id).second) return;
    }

    // Settle what an interrupted key rotation left behind (`<backing>.vh-rotate`) before anything reads those files.
    bool resealed = false;
    if (engine->encryptionManager) {
        try {
            resealed = rotation::recoverVault(engine, rotation::runtimeDeps(engine)).promoted > 0;
        } catch (const std::exception& e) {
            log::Registry::sync()->error("[FSTask] Key rotation sidecar recovery failed for vault '{}': {}",
                                         engine->vault->id, e.what());
        }
    }

    resealed = fs::Filesystem::repairAtRest(engine).encrypted > 0 || resealed;
    // Neither is journaled (the plaintext did not change): the vault's opaque copies are told directly.
    if (resealed) db::query::fs::ChangeLog::notifyResealed(engine->vault->id);
}

namespace {

// Rotates files on the sync pool, one RotateKey task per contiguous range, and waits for all of them.
vh::sync::rotation::BatchResult rotateFilesOnSyncPool(const std::shared_ptr<const vh::sync::rotation::Deps>& deps,
                                                     const std::vector<std::shared_ptr<File>>& files) {
    const auto shared = std::make_shared<const vh::sync::tasks::RotateKey::Files>(files);
    const std::size_t workers = std::max(1u, std::thread::hardware_concurrency());
    const auto ranges = vh::sync::rotation::splitRanges(files.size(), std::min(workers, std::max<std::size_t>(1, files.size() / 2)));

    std::vector<std::shared_ptr<vh::sync::tasks::RotateKey>> tasks;
    std::vector<std::future<ExpectedFuture>> pending;
    tasks.reserve(ranges.size());
    pending.reserve(ranges.size());
    for (const auto& [begin, end] : ranges) {
        auto task = std::make_shared<vh::sync::tasks::RotateKey>(deps, shared, begin, end);
        pending.push_back(task->getFuture().value());
        tasks.push_back(task);
        ThreadPoolManager::instance().syncPool()->submit(task);
    }

    vh::sync::rotation::BatchResult total;
    for (std::size_t i = 0; i < tasks.size(); ++i) {
        try {
            (void)pending[i].get();
            total.merge(tasks[i]->result);
        } catch (const std::exception& e) {
            total.failures.push_back({{}, std::string("rotation task did not report: ") + e.what(), vh::diag::reasonOf(e)});
        }
    }
    return total;
}

}

// A rotation finishes (and the previous key is dropped) only when every file on an older key version was re-encrypted
// and committed, nothing an interrupted pass left behind is unresolved, and re-querying the files table finds none
// left. Anything less keeps the rotation in progress with both keys loaded, so every file stays readable, and the
// next sync pass retries (see sync/rotation/Rotation.hpp for the per-file protocol and crash recovery).
void Local::handleVaultKeyRotation() {
    try {
        const auto em = engine->encryptionManager;
        if (!em || !em->rotation_in_progress()) return;

        const auto vaultId = engine->vault->id;
        // Every bucket the rotation may ask gets the pass's budget; the pass's own remote is on it already.
        std::vector<std::unique_ptr<ScopedS3RequestBudget>> budgets;
        const auto cloud = std::dynamic_pointer_cast<CloudEngine>(engine);
        if (cloud && cloud->remotes().size() > 1)
            for (const auto& remote : cloud->remotes())
                if (remote.get() != passRemote())
                    budgets.push_back(std::make_unique<ScopedS3RequestBudget>(*remote, cloud->remote_policy()->s3_request_budget));

        const auto deps = std::make_shared<const rotation::Deps>(rotation::runtimeDeps(engine));
        const auto pass = rotation::passDeps(engine, deps, [deps](std::vector<std::shared_ptr<File>> files) {
            if (!deps->remote || !deps->remote->fetch) return rotateFilesOnSyncPool(deps, files);
            // A file that has to be fetched takes room on the disk twice: one at a time, after the others.
            const auto fetched = std::ranges::stable_partition(files, [](const auto& f) {
                std::error_code ec;
                return f && std::filesystem::is_regular_file(f->backing_path, ec);
            });
            std::vector<std::shared_ptr<File>> away(fetched.begin(), fetched.end());
            // Smallest first: the pass ends at the first one that doesn't fit in its budget, and with one bucket a file larger
            // than the whole budget would otherwise keep every one behind it from its turn.
            std::ranges::stable_sort(away, {}, [](const auto& f) { return f ? f->size_bytes : 0; });
            files.erase(fetched.begin(), fetched.end());
            auto total = rotateFilesOnSyncPool(deps, files);
            if (!total.aborted) total.merge(rotation::rotateRange(away, 0, away.size(), *deps));
            return total;
        });

        const auto result = rotation::runPass(pass);
        if (result.status == rotation::PassStatus::Idle) return;

        if (result.status == rotation::PassStatus::Finished) {
            log::Registry::audit()->info(
                "[FSTask] Vault key rotation finished for vault '{}' (key version {}): {} file(s) re-encrypted, {} "
                "rotation sidecar(s) recovered",
                vaultId, result.keyVersion, result.batch.rotated, result.recovery.promoted + result.recovery.discarded);
            // Derived artifacts sealed under the retired key can never be opened again: drop them now rather than
            // one lookup at a time.
            try {
                if (const auto purged = vh::preview::cache::Store::purgeRetiredKeys(engine); purged > 0)
                    log::Registry::sync()->info("[FSTask] Dropped {} derived artifact(s) sealed under a retired key "
                                                "of vault '{}'", purged, vaultId);
            } catch (const std::exception& e) {
                log::Registry::sync()->warn("[FSTask] Failed to drop retired-key derived artifacts of vault '{}': {}",
                                            vaultId, e.what());
            }
            return;
        }

        const auto& batch = result.batch;
        const bool clean = batch.failures.empty() && result.recovery.unresolved == 0 && result.reconcileError.empty();
        if (clean && !result.behind.empty()) {
            // Every file is on the new key; the old one stays for what these buckets still hold.
            std::string waiting;
            for (const auto& b : result.behind)
                waiting += fmt::format("{}remote {} ({}): {}{}{}", waiting.empty() ? "" : "; ", b.remote, b.state,
                                       b.objects ? fmt::format("{} object(s)", b.objects) : std::string{},
                                       b.objects && b.manifest ? " and " : "", b.manifest ? "its manifest" : "");
            log::Registry::sync()->info("[FSTask] Vault '{}': every file is on key version {}. The previous key stays until no "
                                        "bucket needs it any more: {}", vaultId, result.keyVersion, waiting);
            return;
        }

        const auto message = fmt::format(
            "Vault key rotation for vault '{}' is not finished (key version {}): {} of {} file(s) re-encrypted, {} "
            "failed, {} deferred (open), {} changed mid-rotation, {} archived (each needs a restore first: vh fs "
            "restore), {} waiting for a paused or restricted remote, {} still on an older key, {} unresolved rotation "
            "sidecar(s){}{}. The previous key stays loaded, so every file remains readable; the next sync pass retries.",
            vaultId, result.keyVersion, batch.rotated, result.attempted, batch.failures.size(), batch.deferred, batch.conflicts,
            batch.archived, batch.waiting, result.remaining, result.recovery.unresolved,
            batch.aborted ? ", stopped early (" + batch.abortReason + ")" : "",
            result.reconcileError.empty() ? "" : ", remote index not updated: " + result.reconcileError);

        if (clean) {
            // Also when the budget ended it: where this pass's own is used up, the pass stops on that by itself.
            log::Registry::sync()->warn("[FSTask] {}", message);
            return;
        }

        log::Registry::audit()->warn("[FSTask] {}", message);
        handleError(message, batch.failures.empty() ? result.reconcileWhy : batch.failures.front().why, vh::diag::Stage::KeyRotation);
    } catch (const std::exception& e) {
        handleError(fmt::format("The key rotation failed: {}", e.what()), vh::diag::reasonOf(e), vh::diag::Stage::KeyRotation);
    } catch (...) {
        handleError("The key rotation failed: unknown error", {}, vh::diag::Stage::KeyRotation);
    }
}

// One remote's part of the trash: its own DELETEs and publish, recorded in trash_remote_purge, so a bucket that fails
// holds up nothing but its own part and what it did is not asked for again. Only the pass's own remote can fail the pass.
void Local::purgeTrashIn(const vh::storage::Remote& remote,
                         const std::vector<std::shared_ptr<vh::fs::model::file::Trashed>>& files, const bool shared) {
    using Purge = db::query::sync::TrashPurge;
    const auto cloud = std::static_pointer_cast<CloudEngine>(engine);
    const bool own = &remote == passRemote();
    const auto deleted = Purge::deletedIn(remote.ref());
    std::vector<std::shared_ptr<vh::fs::model::file::Trashed>> todo;
    bool unpublished = false;   // deleted by an earlier pass that couldn't publish
    for (const auto& file : files) {
        const auto done = file ? deleted.find(file->id) : deleted.end();
        if (done == deleted.end()) todo.push_back(file);
        else if (!done->second) unpublished = true;
    }
    if (todo.empty() && !unpublished) return;

    // The pass's own remote is on the pass's request budget already.
    std::optional<ScopedS3RequestBudget> budget;
    if (!own) budget.emplace(remote, cloud->remote_policy()->s3_request_budget);

    const auto name = [](const auto& file) { return file ? log::file(file->id, file->path) : std::string{"<null>"}; };
    std::vector<std::shared_ptr<ScopedOp>> purged;
    std::size_t failed = 0;
    bool cutOff = false;         // the pass was stopped: the rest waits for a later one
    vh::diag::Reason firstWhy;   // of the first that failed
    for (const auto& file : todo) {
        std::shared_ptr<ScopedOp> scoped;
        std::string error;
        try {
            if (!file) throw std::runtime_error("null trashed file");
            const auto key = cloud->objectKeyOf(*file);   // o/<uid> under opaque_v1, else the path
            const bool there = vh::trash::hasObjectToDelete(*cloud, remote, *file, key);
            if (there && !vh::trash::keepBeforeDelete(*cloud, remote, *file, key)) continue;
            if (own) scoped = op(Throughput::Metric::DELETE);
            if (scoped) scoped->start(file->size_bytes);
            if (!there) {
                // Sync took the file away because the bucket had lost it, or the name is another file's by now.
                cloud->removeLocally(file);
                Purge::noteDeleted(remote.ref(), file->id);
                if (scoped) purged.push_back(scoped);
                unpublished = true;
                continue;
            }
            if (shared) {
                cloud->removeLocally(file);
                db::query::sync::ManifestApply::notePurgedLocally(file->vault_id, key);   // collected later
            } else {
                // Before anything goes locally: a purge the bucket can't take leaves the local copy as it is.
                remote.requireWrite("delete");
                cloud->removeLocally(file);
                cloud->removeRemotely(remote, file);
            }
            db::query::sync::RemoteObjectIndex::deleteKey(remote.ref(), key);
            Purge::noteDeleted(remote.ref(), file->id);
            if (scoped) purged.push_back(scoped);
            unpublished = true;
            continue;
        } catch (const vh::storage::s3::RequestBudgetExceeded& e) {
            if (scoped) scoped->not_done = true;
            error = e.what();
            if (!failed) firstWhy = e.reason();
        } catch (const std::exception& e) {
            if (own && vh::sync::isCutOff(e, remote.ref())) {
                if (scoped) {
                    scoped->cutOff();
                    scoped->stop();
                }
                cutOff = true;
                break;
            }
            error = e.what();
            if (scoped) scoped->failed(e, vh::diag::Stage::Delete);
            if (!failed) firstWhy = vh::diag::reasonOf(e);
        } catch (...) {
            error = "unknown error";
        }
        if (scoped) scoped->stop();
        ++failed;
        if (own) {
            log::Registry::sync()->error("[FSTask] Failed to purge trashed file {}: {}", name(file), error);
            continue;
        }
        log::Registry::sync()->warn("[FSTask] Vault '{}': remote {} did not delete trashed file {}, and is asked again in "
                                    "a later pass: {}", engine->vault->id, remote.row().name, name(file), error);
        break;   // the bucket is down or refuses: not every file's DELETE is tried
    }

    bool published = false;
    std::optional<vh::diag::Failure> unsent;   // what kept the deletions from being published
    if (unpublished) {
        std::string error;
        try {
            remote.publishRemoteIndexManifestWithRetry();
            Purge::notePublished(remote.ref());
            published = true;
        } catch (const std::exception& e) {
            cutOff = own && vh::sync::isCutOff(e, remote.ref());
            error = e.what();
            unsent = vh::diag::failureOf(e, vh::diag::Stage::Manifest);
            if (!failed) firstWhy = vh::diag::reasonOf(e);
        } catch (...) {
            error = "unknown error";
        }
        if (!published && !cutOff) {
            ++failed;
            if (own) log::Registry::sync()->error("[FSTask] Failed to publish remote index manifest after trash purge: {}",
                                                  error);
            else log::Registry::sync()->warn("[FSTask] Vault '{}': remote {} did not publish its manifest after the trash "
                                             "purge: {}", engine->vault->id, remote.row().name, error);
        }
    }
    for (const auto& scoped : purged) {
        scoped->success = published;
        if (cutOff && !published) scoped->cutOff();   // a later pass publishes it
        else scoped->failure = unsent;
        scoped->stop();
    }
    if (failed > 0 && own) handleError(health::counted(failed, "file") + " in the trash could not be removed from the bucket", firstWhy, vh::diag::Stage::Trash);
}

void Local::removeTrashedFiles() {
    // A file waits in the trash for the vault's time, here and in every bucket: only what has ended goes.
    vh::trash::expire(*engine);
    auto files = db::query::fs::Trash::emptied(engine->vault->id);
    std::erase_if(files, [](const auto& f) { return f->content_of.has_value(); });   // nothing of it is anywhere else
    if (files.empty()) return;

    if (engine->type() == StorageType::Cloud) {
        const auto cloud = std::static_pointer_cast<CloudEngine>(engine);
        // Another writer names this vault (design/sync/manifest-applier.md, "Trash with another writer"): it may
        // restore the file and name the same object live again, so the purge stays local and no remote DELETE goes
        // out. A vault this server alone writes keeps purging remotely (its own restore ends the trash row first).
        const bool shared = std::ranges::any_of(cloud->remotes(),
                                                [](const auto& r) { return r->manifestNamesOtherWriters(); });
        for (const auto& remote : cloud->remotes())
            if (remote->syncs()) purgeTrashIn(*remote, files, shared);   // a paused one's part waits
        db::query::sync::TrashPurge::finish(engine->vault->id);
        return;
    }

    // No bucket: with its content gone from this disk (expire) the file is.
    for (const auto& file : files) {
        const auto scoped = op(Throughput::Metric::DELETE);
        scoped->start(file->size_bytes);
        engine->removeLocally(file);
        db::query::fs::File::markTrashedFileDeleted(file->id);
        scoped->success = true;
        scoped->stop();
    }
}
