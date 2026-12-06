#pragma once

#include "concurrency/AsyncService.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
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

    // What an early-sync request actually did, so callers can report it truthfully.
    enum class RunNowResult {
        Started,      // the vault's regular task was made immediately due
        Rerun,        // a sync was already dispatched; one immediate follow-up was requested
        NoTask        // no sync task exists for the vault (unknown vault, or its engine isn't loaded)
    };

    RunNowResult runNow(unsigned int vaultId, uint8_t trigger = 3); // Event::Trigger::WEBHOOK

    // Coalesce writes per vault. An open upload sends progress for a bounded checkpoint, then Change at completion.
    enum class Write { Change, OpenBatch };
    void requestSync(unsigned int vaultId, Write write = Write::Change);
    static constexpr std::chrono::seconds kWriteQuiet{2};
    static constexpr std::chrono::seconds kWriteMaxDelay{30};

    // Event-driven sync (#96): reconcile only the keys in `scope` on the sync pool, recorded as a webhook-triggered
    // sync event. Busy while another pass of the vault runs (the caller retries; nothing is lost); Disabled when the
    // vault's sync is off; NoEngine for unknown or non-S3 vaults.
    enum class ScopedResult { Started, Busy, Disabled, NoEngine };
    ScopedResult runScoped(unsigned int vaultId, std::shared_ptr<model::PassScope> scope);

    // One pass per vault at a time, regular or scoped. Regular Cloud passes take it when they start; runScoped takes
    // it before submitting. Released by the pass when it ends.
    [[nodiscard]] bool tryAcquirePass(unsigned int vaultId);
    void releasePass(unsigned int vaultId);
    [[nodiscard]] bool passRunning(unsigned int vaultId) const;

    // A regular pass found the lease taken and is waiting for it (retrying every 2 s). The event applier yields to it,
    // so sustained event traffic cannot starve uploads, trash purge and rotation. Bounded: a mark older than
    // kRegularWaitBound (the waiting task went away) no longer counts.
    void markRegularWaiting(unsigned int vaultId);
    void clearRegularWaiting(unsigned int vaultId);
    [[nodiscard]] bool regularWaiting(unsigned int vaultId) const;
    static constexpr std::chrono::seconds kRegularWaitBound{30};

    void refreshEngines();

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
    std::unordered_map<unsigned int, Scheduled> tasks_;
    std::mutex refreshMutex_;

    mutable std::mutex passMutex_;
    std::unordered_set<unsigned int> activePasses_;
    std::unordered_map<unsigned int, std::chrono::steady_clock::time_point> regularWaiting_;

    // Caller holds scheduleMutex_. Returns the earliest eligible task and marks it dispatched when it is due.
    std::shared_ptr<Local> takeDue(Clock::time_point now, Clock::time_point& wakeAt);
    [[nodiscard]] Clock::time_point scheduledTime(const Local& task) const;

    std::shared_ptr<Local> createTask(const std::shared_ptr<storage::Engine>& engine);

    template <typename T>
    std::shared_ptr<T> createTask(const std::shared_ptr<storage::Engine>& engine) {
        auto task = std::make_shared<T>(engine);
        return task;
    }
};

}
