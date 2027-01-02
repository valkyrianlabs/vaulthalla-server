#include "db/query/sync/Event.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "sync/Controller.hpp"
#include "sync/Local.hpp"
#include "sync/model/Event.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <stdexcept>
#include <utility>

namespace vh::sync {

struct ControllerTestAccess {
    static void dispatched(Controller& controller, const std::shared_ptr<Local>& task) { controller.dispatched_.push_back(task); }
    static std::shared_ptr<Local> take(Controller& controller, const Controller::Clock::time_point now) {
        std::scoped_lock lock(controller.scheduleMutex_);
        auto wakeAt = Controller::Clock::time_point::max();
        return controller.takeDue(now, wakeAt);
    }
};

namespace test_sync_write_scheduling {

using namespace std::chrono_literals;

class SyncWriteScheduling : public ::testing::Test {
protected:
    Controller::Clock::time_point now{};
    Controller controller{[this] { return now; }};

    std::shared_ptr<Local> addVault(const unsigned int id) {
        auto task = std::make_shared<Local>();
        task->engine = std::make_shared<storage::Engine>();
        task->engine->vault = std::make_shared<vault::model::Vault>();
        task->engine->vault->id = id;
        task->next_run = std::chrono::system_clock::now() + 1h;
        controller.requeue(task);
        return task;
    }

    std::shared_ptr<Local> take() { return ControllerTestAccess::take(controller, now); }
};

TEST_F(SyncWriteScheduling, ACommitBurstRunsOnceAfterQuietAndEachVaultHasItsOwnDeadline) {
    const auto first = addVault(1);
    const auto second = addVault(2);
    controller.requestSync(2);
    for (unsigned int i = 0; i < 100; ++i) {
        now += 20ms;
        controller.requestSync(1);
    }
    EXPECT_EQ(take(), second);
    EXPECT_FALSE(take());
    now += Controller::kWriteQuiet;
    EXPECT_EQ(take(), first);
    EXPECT_FALSE(take());
    EXPECT_FALSE(first->isInterrupted());
}

TEST_F(SyncWriteScheduling, AnOpenBatchWaitsForCompletionOrItsCheckpoint) {
    const auto task = addVault(1);
    controller.requestSync(1, Controller::Write::OpenBatch);
    now += Controller::kWriteQuiet + 1ms;
    EXPECT_FALSE(take());

    now += Controller::kWriteMaxDelay - Controller::kWriteQuiet - 2ms;
    controller.requestSync(1, Controller::Write::OpenBatch);
    EXPECT_FALSE(take());
    now += 1ms;
    ASSERT_EQ(take(), task); // The last file in a long session did not move the original checkpoint.
    controller.requeue(task);

    controller.requestSync(1, Controller::Write::OpenBatch);
    now += 1s;
    controller.requestSync(1); // the session's final commit
    controller.requestSync(1, Controller::Write::OpenBatch); // another file's completion arrived out of order
    now += Controller::kWriteQuiet - 1ms;
    EXPECT_FALSE(take());
    now += 1ms;
    EXPECT_EQ(take(), task);
    EXPECT_FALSE(take());
}

TEST_F(SyncWriteScheduling, ContinuousUnbatchedWritesReachTheMaximumDelay) {
    const auto task = addVault(1);
    controller.requestSync(1);
    for (auto elapsed = 1s; elapsed < Controller::kWriteMaxDelay; elapsed += 1s) {
        now += 1s;
        controller.requestSync(1);
        EXPECT_FALSE(take());
    }
    now += 1s;
    EXPECT_EQ(take(), task);
}

// A person's request is `manual`, a bucket's notification `webhook`, and what the server starts by itself `schedule`.
TEST_F(SyncWriteScheduling, ARunIsRecordedWithWhatStartedIt) {
    using Trigger = model::Event::Trigger;
    const auto task = addVault(1);
    const auto started = [&]() -> std::string {
        EXPECT_EQ(take(), task);
        auto trigger = static_cast<uint8_t>(Trigger::SCHEDULE);
        (void)task->consumePendingRunNow(trigger);
        controller.requeue(task);
        return std::string(model::Event::toString(static_cast<Trigger>(trigger)));
    };
    (void)controller.runNow(1);
    EXPECT_EQ(started(), "manual");
    (void)controller.runNow(1, static_cast<uint8_t>(Trigger::WEBHOOK));
    EXPECT_EQ(started(), "webhook");
    controller.requestSync(1);
    now += Controller::kWriteQuiet;
    EXPECT_EQ(started(), "schedule") << "files were written here: nobody asked, and no bucket told";
    (void)controller.runNow(1);
    (void)controller.runNow(1, static_cast<uint8_t>(Trigger::WEBHOOK));
    EXPECT_EQ(started(), "manual") << "somebody waits for this one";
    now += 2h;
    EXPECT_EQ(started(), "schedule");
}

TEST_F(SyncWriteScheduling, ADispatchedPassKeepsOnlyOneWriteFollowUp) {
    const auto task = addVault(1);
    ASSERT_EQ(controller.runNow(1), Controller::RunNowResult::Started);
    ASSERT_EQ(take(), task);
    ASSERT_FALSE(task->isRunning()); // dispatched to the pool, but operator() has not started
    for (unsigned int i = 0; i < 100; ++i) controller.requestSync(1);
    now += Controller::kWriteQuiet;
    EXPECT_FALSE(take());
    EXPECT_FALSE(task->isInterrupted());

    controller.requeue(task);
    EXPECT_EQ(take(), task);
    EXPECT_FALSE(take());
    EXPECT_FALSE(task->isInterrupted());
}

TEST_F(SyncWriteScheduling, WritesRespectFailureBackoffAndManualRequestsStillRunNow) {
    const auto task = addVault(1);
    ASSERT_EQ(controller.runNow(1), Controller::RunNowResult::Started);
    ASSERT_EQ(take(), task);
    controller.requeue(task, true);
    controller.requestSync(1);
    now += Controller::kWriteMaxDelay;
    EXPECT_FALSE(take());

    ASSERT_EQ(controller.runNow(1), Controller::RunNowResult::Started);
    EXPECT_EQ(take(), task);
    EXPECT_EQ(controller.runNow(1), Controller::RunNowResult::Rerun);
    EXPECT_FALSE(take());
    controller.requeue(task);
    EXPECT_EQ(take(), task);
    EXPECT_FALSE(take());
}

TEST_F(SyncWriteScheduling, ARestartEndsThePassThatRunsAndNoOther) {
    // No engines but these: another suite's would take the place of the tasks.
    struct NoEngines {
        std::shared_ptr<storage::Manager> held = std::exchange(runtime::Deps::get().storageManager, nullptr);
        ~NoEngines() { runtime::Deps::get().storageManager = held; }
    } const none;
    const auto stuck = addVault(1);
    const auto other = addVault(2);
    EXPECT_EQ(controller.restartPass({.vault_id = 1}), Controller::RunNowResult::NoTask) << "none runs";
    EXPECT_FALSE(stuck->isInterrupted());

    for (const auto& task : {stuck, other}) {
        (void)controller.runNow(task->vaultId());
        ASSERT_EQ(take(), task);
        ControllerTestAccess::dispatched(controller, task);
        task->runningFlag = true;
    }
    EXPECT_TRUE(controller.tellsProgress({.vault_id = 1}));
    stuck->quietWork_ = true;
    EXPECT_FALSE(controller.tellsProgress({.vault_id = 1})) << "a key rotation may take hours without a word";
    stuck->quietWork_ = false;

    (void)controller.restartPass({.vault_id = 1});   // no engine is loaded here, so there is no next task to make
    EXPECT_TRUE(stuck->isInterrupted());
    ASSERT_TRUE(stuck->stopped());
    EXPECT_EQ(stuck->stopped()->reason, StopReason::Restarted);
    EXPECT_FALSE(other->isInterrupted());
}

TEST(SyncEventIdentity, AnUnassignedUuidIsRejectedBeforeWriting) {
    const auto event = std::make_shared<model::Event>();
    event->id = 1;
    EXPECT_THROW(db::query::sync::Event::upsert(event), std::logic_error);
    EXPECT_THROW(db::query::sync::Event::heartbeat(event), std::logic_error);
}

}
}
