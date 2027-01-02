#pragma once

#include "concurrency/AsyncService.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <mutex>

namespace vh::sync {

struct Local;

class Controller final : public concurrency::AsyncService, std::enable_shared_from_this<Controller> {
public:
    using Clock = std::chrono::steady_clock;
    explicit Controller(std::function<Clock::time_point()> now = Clock::now);
    ~Controller() override = default;

    void requeue(const std::shared_ptr<Local>& task, bool deferChanges = false);

    void interruptTask(unsigned int vaultId);

    // The server stops: every pass ends now, each as cancelled with what it did, and none starts any more. Doesn't wait for them.
    void stopPasses();

    // What an early-sync request actually did, so callers can report it truthfully.
    enum class RunNowResult {
        Started,      // the vault's regular task was made immediately due
        Rerun,        // a sync was already dispatched; one immediate follow-up was requested
        NoTask        // no sync task exists for the vault (unknown vault, or its engine isn't loaded)
    };

    // `trigger` is what the run is recorded with (Event::Trigger): manual (1), a person asked for it or for what needs it;
    // webhook (3) only for what a bucket's notifications cause.
    RunNowResult runNow(unsigned int vaultId, uint8_t trigger = 1);
    // The pass of one of its remotes only.
    RunNowResult runNow(vault::model::RemoteRef remote, uint8_t trigger = 1);

    // Ends the pass of a remote that stands still, as the server's own stop ends one, and starts the next with a new task. It
    // begins when the old one has given its lease back. NoTask: none is running. Its settings and its schedule stay.
    RunNowResult restartPass(vault::model::RemoteRef remote, uint8_t trigger = 1);
    // A pass of the remote runs in this process, at work that tells when it moves something (Local::quietWork doesn't).
    [[nodiscard]] bool tellsProgress(vault::model::RemoteRef remote) const;

    // Coalesce writes per vault. An open upload sends progress for a bounded checkpoint, then Change at completion. The run is
    // recorded as the schedule's own (Trigger::SCHEDULE).
    enum class Write { Change, OpenBatch };
    void requestSync(unsigned int vaultId, Write write = Write::Change);
    static constexpr std::chrono::seconds kWriteQuiet{2};
    static constexpr std::chrono::seconds kWriteMaxDelay{30};

    // Event-driven sync (#96): reconcile only the keys in `scope` on the sync pool, recorded as a webhook-triggered
    // sync event. Busy while another pass of the vault runs (the caller retries; nothing is lost); Disabled when the
    // vault's sync is off; NoEngine for unknown or non-S3 vaults.
    enum class ScopedResult { Started, Busy, Disabled, NoEngine };
    ScopedResult runScoped(unsigned int vaultId, std::shared_ptr<model::PassScope> scope);

    // Pass leases. A vault has one exclusive lease and one lease per remote:
    //   - exclusive (by vault id): nothing else of the vault runs. For what runs once per vault: a local vault's pass,
    //     event batches and scoped passes, provider restore, detach, attach, layout migration, tier apply, and the
    //     maintenance part of a cloud pass (at-rest repair, trash, key rotation).
    //   - of one remote (by RemoteRef): that remote's regular pass, beside the other remotes' passes.
    // Lease order: exclusive first, then a remote's. The exclusive lease becomes a remote's lease (sharePass), never the
    // reverse, and nobody waits for a lease while holding one: every acquisition answers at once, and a refused caller
    // gives its thread back and tries again. So no two holders can wait for each other. An exclusive caller refused by
    // running remote passes leaves a mark: for kExclusiveWaitBound no further remote pass starts beside a running one,
    // so the vault runs out of passes and the caller's next attempt succeeds. scheduleMutex_ and passMutex_ are never
    // held together, and neither is held while a task runs or the database is asked.
    [[nodiscard]] bool tryAcquirePass(unsigned int vaultId);
    void releasePass(unsigned int vaultId);
    [[nodiscard]] bool tryAcquirePass(vault::model::RemoteRef remote);
    void releasePass(vault::model::RemoteRef remote);
    // The exclusive lease becomes this remote's, in one step: other remotes' passes may start.
    void sharePass(vault::model::RemoteRef remote);
    // Whether any pass of the vault holds a lease.
    [[nodiscard]] bool passRunning(unsigned int vaultId) const;
    static constexpr std::chrono::seconds kExclusiveWaitBound{30};

    // How a remote's regular pass starts. The vault's maintenance runs once for every round of its remotes' passes: it
    // is due until one pass did it, and again when a remote that had its pass since then comes for the next one. The
    // pass that finds it due while nothing else runs gets the exclusive lease, does the maintenance, then calls
    // sharePass. Beside a running pass it is left due and the pass runs without it. With one remote every pass does it.
    enum class PassStart { Busy, Remote, Maintenance };
    [[nodiscard]] PassStart startPass(vault::model::RemoteRef remote);

    // A regular pass found the lease taken and is waiting for it (retrying every 2 s). The event applier yields to it,
    // so sustained event traffic cannot starve uploads, trash purge and rotation. Bounded: a mark older than
    // kRegularWaitBound (the waiting task went away) no longer counts.
    void markRegularWaiting(unsigned int vaultId);
    void clearRegularWaiting(unsigned int vaultId);
    [[nodiscard]] bool regularWaiting(unsigned int vaultId) const;
    static constexpr std::chrono::seconds kRegularWaitBound{30};

    void refreshEngines();

    // When a remote's next regular pass starts, as things stand now.
    struct NextPass {
        enum class State {
            None,        // no pass is planned: sync is off, or its engine isn't loaded
            Scheduled,   // at `at`
            Started      // it was handed to the pool: running, or waiting for a free place there
        };
        State state{State::None};
        std::chrono::system_clock::time_point at{};
        Clock::time_point due{};   // `at`, on the scheduler's clock: moves only when the pass is moved
    };
    [[nodiscard]] NextPass nextPass(vault::model::RemoteRef remote) const;

    // The tasks waiting in the run queue, earliest first (tests and diagnostics).
    [[nodiscard]] std::vector<std::shared_ptr<Local>> queuedTasks() const;

protected:
    void runLoop() override;
    void onStop() override;

private:
    friend struct Local;
    friend struct Cloud;
    friend struct ControllerTestAccess;

    struct WriteWindow {
        Clock::time_point cap, due;
    };
    struct Scheduled {
        std::shared_ptr<Local> task;
        std::optional<Clock::time_point> periodic;  // empty from dispatch until the task finishes or defers
        std::optional<WriteWindow> writes;
        std::optional<uint8_t> immediate;
        bool deferChanges{};

        [[nodiscard]] std::optional<Clock::time_point> due(Clock::time_point now) const;
    };

    std::function<Clock::time_point()> now_;
    mutable std::mutex scheduleMutex_;
    std::condition_variable scheduleCv_;
    // One task per remote of a cloud vault; id 0 for a local vault's.
    std::map<vault::model::RemoteRef, Scheduled> tasks_;
    // Every task handed to the pool that may still run, those the schedule no longer knows too (an engine was replaced under them).
    std::vector<std::weak_ptr<Local>> dispatched_;
    bool closing_{};   // stopPasses()
    bool dispatch(const std::shared_ptr<Local>& task);
    // The vault's entries of tasks_. Caller holds scheduleMutex_.
    [[nodiscard]] std::vector<Scheduled*> tasksOf(unsigned int vaultId);
    RunNowResult runNow(unsigned int vaultId, std::optional<unsigned int> remoteId, uint8_t trigger);
    std::mutex refreshMutex_;

    mutable std::mutex passMutex_;
    struct Passes {
        bool exclusive{};
        std::unordered_set<unsigned int> remotes;               // whose passes run
        std::unordered_set<unsigned int> round;                 // that had a pass since the last maintenance, its own too
        std::optional<Clock::time_point> exclusiveWaiting;      // when an exclusive caller was last refused

        [[nodiscard]] bool idle() const { return !exclusive && remotes.empty(); }
    };
    std::unordered_map<unsigned int, Passes> passes_;
    [[nodiscard]] bool startRemoteLocked(Passes& passes, unsigned int remoteId) const;   // caller holds passMutex_
    std::unordered_map<unsigned int, std::chrono::steady_clock::time_point> regularWaiting_;

    // Caller holds scheduleMutex_. Returns the earliest eligible task and marks it dispatched when it is due.
    std::shared_ptr<Local> takeDue(Clock::time_point now, Clock::time_point& wakeAt);
    [[nodiscard]] Clock::time_point scheduledTime(const Local& task) const;

    // The regular tasks an engine needs: one for a local vault, one per remote of a cloud vault.
    static std::vector<std::shared_ptr<Local>> createTasks(const std::shared_ptr<storage::Engine>& engine);
};

}
