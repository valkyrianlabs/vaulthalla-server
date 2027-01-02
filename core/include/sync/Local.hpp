#pragma once

#include "concurrency/Task.hpp"
#include "diag/Failure.hpp"
#include "fs/Fwd.hpp"
#include "sync/model/Throughput.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "sync/Stop.hpp"
#include "vault/model/RemoteRef.hpp"

#include <memory>
#include <chrono>
#include <future>
#include <functional>
#include <atomic>
#include <exception>
#include <span>
#include <mutex>
#include <vector>

namespace vh::services {
class SyncController;
}

namespace vh::sync {

struct Stage {
    const char* name;
    std::function<void()> fn;
    diag::Stage step{diag::Stage::Unknown};   // what a failure that doesn't say where it happened is put down to
};

struct Local : concurrency::Task, std::enable_shared_from_this<Local> {
    std::chrono::system_clock::time_point next_run;
    std::shared_ptr<storage::Engine> engine;
    std::vector<std::future<ExpectedFuture>> futures;
    std::atomic<bool> runningFlag{false};
    bool runNowFlag{false};
    std::atomic<bool> interruptFlag{false};
    std::atomic<bool> quietWork_{false};
    std::shared_ptr<model::Event> event;
    uint8_t trigger{1};
    mutable std::mutex runNowMutex_;
    // What processFutures() saw of each future it last waited on, in push order (true: the operation succeeded).
    std::vector<bool> futureOutcomes;
    // Regular passes in a row that ended in ERROR (reset by a SUCCESS): the next one backs off (retryDelay).
    unsigned int consecutiveFailures{0};

    // Longest wait after failed passes, unless the vault's own interval is longer.
    static constexpr std::chrono::hours kErrorBackoffCap{1};
    // When the next regular pass runs after one that ended with `status`: the interval after SUCCESS and STALLED (a
    // request budget, a stale index, a skipped vault), interval x 2^(failures - 1) after anything else, up to
    // max(interval, kErrorBackoffCap).
    [[nodiscard]] static std::chrono::seconds retryDelay(uint8_t status, std::chrono::seconds interval,
                                                         unsigned int consecutiveFailures);

    Local() = default;
    ~Local() override = default;

    explicit Local(const std::shared_ptr<storage::Engine>& engine);

    void operator()() override;

    // A scoped (event) pass runs once; only the vault's regular task is rescheduled after it runs.
    [[nodiscard]] virtual bool requeueAfterRun() const { return true; }

    [[nodiscard]] unsigned int vaultId() const;

    // The bucket this pass works with; null for a local vault's pass.
    [[nodiscard]] const storage::Remote* passRemote() const;
    // The vault and that bucket (id 0 without one): what the pass is scheduled and leased by.
    [[nodiscard]] vault::model::RemoteRef remoteRef() const;

    [[nodiscard]] bool isRunning() const;
    // At work that may take hours without a word (re-encrypting for a key rotation, emptying the trash): its silence means nothing.
    [[nodiscard]] bool quietWork() const { return quietWork_.load(); }

    // The task has no further run. Replaced: one under way ends at its next stage. Anything else ends it now: what waits is left, and
    // the requests that run are broken off.
    void interrupt(StopReason reason = StopReason::Replaced);
    // That it must end now, or that its bucket was paused or taken away meanwhile.
    [[nodiscard]] std::optional<StopSignal::Stopped> stopped() const;

    [[nodiscard]] bool isInterrupted() const;

    void requeue(bool deferChanges = false);

    void runNow(uint8_t trigger = 1);  // sync::Event::Trigger::MANUAL

    [[nodiscard]] bool consumePendingRunNow(uint8_t& trigger);

    std::shared_ptr<model::ScopedOp> op(const model::Throughput::Metric& metric) const;

    virtual void processFutures();
    // Called every kWaitBeat while processFutures() waits for one operation.
    static constexpr std::chrono::seconds kWaitBeat{10};
    virtual void whileWaiting() {}
    // Called after each operation it waited for: many quick ones never make it wait a whole beat. Must not throw.
    virtual void betweenOperations() {}

    // To the sync pool, where it is dropped (its promise broken) once the pass must end.
    void push(const std::shared_ptr<Task>& task);
    // Throw SyncCancelled: when the task was interrupted or must end now; when it must end now; when operations were left for that.
    void handleInterrupt() const;
    void handleStop() const;
    void handleLeftUndone() const;
    void repairAtRestOnce() const;

    void handleVaultKeyRotation();
    void removeTrashedFiles();
    void purgeTrashIn(const storage::Remote& remote, const std::vector<std::shared_ptr<vh::fs::model::file::Trashed>>& files,
                      bool shared);

    void startTask();
    void processSharedOps();
    [[nodiscard]] bool markBudgetExceededIfAny() const;
    void handleError(const std::string& message, const diag::Reason& why = {}, diag::Stage at = diag::Stage::Unknown) const;
    // An exception that escaped the pass's stages (startTask included): logged and recorded as the pass's error.
    void recordEscapedException(std::exception_ptr error) const;
    // A run that failed, or left something, because somebody stopped it is cancelled.
    void settleStop() const;
    // The end of every run, however it ended (RunGuard): not running any more, the event saved, the outcome reported,
    // and a regular task that was not interrupted or replaced rescheduled (rescheduleAfterRun). Never throws.
    void finishRun() noexcept;
    void rescheduleAfterRun();
    void noteSyncTimes(bool success) const;
    void newEvent();
    // Runs the stages in order and stops at the first that fails or stalls (an exception, or the event left in
    // ERROR, STALLED or CANCELLED), before the next once the task was interrupted, or once it is no longer running.
    void runStages(std::span<const Stage> stages) const;
    [[nodiscard]] bool passEnded() const;

protected:
    const storage::Remote* remote_{};   // of `engine`; unset: its only one
    std::shared_ptr<StopSignal> stop_ = std::make_shared<StopSignal>();
    std::atomic<StopReason> interruptedFor_{StopReason::Replaced};
    bool leftUndone_{};   // by processFutures(), as somebody stopped the pass

public:
    // Calls finishRun() when a run's scope ends, on every path.
    struct RunGuard {
        Local& task;
        explicit RunGuard(Local& t) : task(t) {}
        RunGuard(const RunGuard&) = delete;
        RunGuard& operator=(const RunGuard&) = delete;
        ~RunGuard() { task.finishRun(); }
    };
};

}
