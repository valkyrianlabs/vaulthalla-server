#include "sync/Controller.hpp"
#include "storage/Manager.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "sync/Local.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/Policy.hpp"
#include "concurrency/ThreadPool.hpp"
#include "storage/CloudEngine.hpp"
#include "vault/model/Vault.hpp"
#include "runtime/Deps.hpp"
#include "log/Registry.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/Scope.hpp"

#include <algorithm>
#include <shared_mutex>
#include <unordered_set>
#include <utility>

namespace vh::sync {

namespace {
// Upper bound on one idle wait, so shouldStop() and the periodic engine refresh are honored even without a notify.
constexpr std::chrono::seconds kMaxIdleWait{1};
}

using vh::concurrency::AsyncService;
using vh::concurrency::ThreadPoolManager;
using vh::storage::Engine;
using vh::storage::StorageType;

Controller::Controller(std::function<Clock::time_point()> now)
    : AsyncService("SyncController"), now_(std::move(now)) {}

std::optional<Controller::Clock::time_point> Controller::Scheduled::due(const Clock::time_point now) const {
    if (!periodic || task->isInterrupted()) return std::nullopt;
    if (immediate) return now;
    return writes && !deferChanges ? std::min(*periodic, writes->due) : *periodic;
}

Controller::Clock::time_point Controller::scheduledTime(const Local& task) const {
    // Convert the persisted wall-clock-based regular interval once. Write debouncing and subsequent waits are
    // monotonic, even when the wall clock is corrected.
    const auto wait = std::max(task.next_run - std::chrono::system_clock::now(), std::chrono::system_clock::duration::zero());
    return now_() + std::chrono::duration_cast<Clock::duration>(wait);
}

void Controller::requeue(const std::shared_ptr<Local>& task, const bool deferChanges) {
    {
        std::scoped_lock lock(scheduleMutex_);
        if (task->isInterrupted()) return;
        const auto [entry, inserted] = tasks_.try_emplace(task->vaultId());
        if (inserted) entry->second.task = task;
        if (entry->second.task != task) return; // a replaced task must not reschedule itself
        entry->second.periodic = scheduledTime(*task);
        entry->second.deferChanges = deferChanges;
    }
    scheduleCv_.notify_one();
}

void Controller::onStop() {
    // Under the lock: the run loop re-checks shouldStop() while holding it before it waits, so this can't be lost.
    std::scoped_lock lock(scheduleMutex_);
    scheduleCv_.notify_all();
}

void Controller::interruptTask(const unsigned int vaultId) {
    {
        std::scoped_lock lock(scheduleMutex_);
        const auto it = tasks_.find(vaultId);
        if (it == tasks_.end()) return;
        it->second.task->interrupt();
        tasks_.erase(it);
    }
    scheduleCv_.notify_one();
}

std::shared_ptr<Local> Controller::takeDue(const Clock::time_point now, Clock::time_point& wakeAt) {
    Scheduled* earliest = nullptr;
    auto firstDue = Clock::time_point::max();
    for (auto& [_, entry] : tasks_) {
        if (const auto due = entry.due(now); due && *due < firstDue) {
            earliest = &entry;
            firstDue = *due;
        }
    }
    wakeAt = std::min(wakeAt, firstDue);
    if (!earliest || firstDue > now) return {};

    // No next dispatch for this vault until this call's task reports back, including time spent queued on the pool.
    earliest->periodic.reset();
    if (earliest->immediate) earliest->task->runNow(*earliest->immediate);
    else if (earliest->writes && earliest->writes->due <= now) earliest->task->runNow();
    earliest->immediate.reset();
    earliest->writes.reset();
    return earliest->task;
}

void Controller::runLoop() {
    auto nextRefresh = now_();
    while (!shouldStop()) {
        const auto now = now_();
        if (now >= nextRefresh) {
            refreshEngines();
            nextRefresh = now_() + std::chrono::minutes(5);
        }

        std::shared_ptr<Local> task;
        {
            std::unique_lock lock(scheduleMutex_);
            if (shouldStop()) break;
            auto wakeAt = std::min(nextRefresh, now + kMaxIdleWait);
            task = takeDue(now, wakeAt);
            if (!task) {
                scheduleCv_.wait_until(lock, wakeAt);
                continue;
            }
        }
        ThreadPoolManager::instance().syncPassPool()->submit(task);
    }
}

Controller::RunNowResult Controller::runNow(const unsigned int vaultId, const uint8_t trigger) {
    const auto request = [&]() -> RunNowResult {
        std::scoped_lock lock(scheduleMutex_);
        const auto it = tasks_.find(vaultId);
        if (it == tasks_.end() || it->second.task->isInterrupted()) return RunNowResult::NoTask;
        auto& entry = it->second;
        entry.immediate = trigger;
        scheduleCv_.notify_one();
        return entry.periodic ? RunNowResult::Started : RunNowResult::Rerun;
    };
    const auto result = request();
    if (result != RunNowResult::NoTask) return result;
    refreshEngines();
    return request();
}

void Controller::requestSync(const unsigned int vaultId, const Write write) {
    std::unique_lock lock(scheduleMutex_);
    auto it = tasks_.find(vaultId);
    if (it == tasks_.end()) {
        // An engine can be installed before the controller's next refresh. Disabled vaults never need one.
        lock.unlock();
        const auto& manager = runtime::Deps::get().storageManager;
        const auto engine = manager ? manager->getEngine(vaultId) : nullptr;
        if (!engine) return;
        {
            std::shared_lock policyLock(engine->mutex);
            if (!engine->sync || !engine->sync->enabled) return;
        }
        refreshEngines();
        lock.lock();
        it = tasks_.find(vaultId);
    }
    if (it == tasks_.end() || it->second.task->isInterrupted()) return;

    auto& entry = it->second;
    const auto now = now_();
    if (!entry.writes) {
        const auto cap = now + kWriteMaxDelay;
        entry.writes = WriteWindow{.cap = cap, .due = cap};
        if (write == Write::Change) entry.writes->due = now + kWriteQuiet;
        scheduleCv_.notify_one();
    } else if (write == Write::Change) {
        const auto due = std::min(entry.writes->cap, now + kWriteQuiet);
        if (due < entry.writes->due) scheduleCv_.notify_one();
        entry.writes->due = due;
    }
    // Progress within an open batch leaves the checkpoint fixed. Starting another batch never postpones a
    // write already waiting to sync.
}

Controller::ScopedResult Controller::runScoped(const unsigned int vaultId, std::shared_ptr<model::PassScope> scope) {
    if (!scope) return ScopedResult::NoEngine;
    const auto& storage = runtime::Deps::get().storageManager;
    const auto engine = storage ? storage->getEngine(vaultId) : nullptr;
    if (!engine || engine->type() != StorageType::Cloud) return ScopedResult::NoEngine;
    {
        std::shared_lock lock(engine->mutex);
        if (!engine->sync || !engine->sync->enabled) return ScopedResult::Disabled;
    }
    if (!tryAcquirePass(vaultId)) return ScopedResult::Busy;

    try {
        auto task = std::make_shared<Cloud>(engine, std::move(scope));
        task->runNow(static_cast<uint8_t>(model::Event::Trigger::WEBHOOK));
        // The task owns the lease from here: it releases it when it runs, or when it is destroyed unrun (a pool that
        // drops queued work while stopping).
        task->adoptPassLease();
        ThreadPoolManager::instance().syncPassPool()->submit(task);
    } catch (...) {
        releasePass(vaultId);
        throw;
    }
    log::Registry::sync()->debug("[SyncController] Scoped (event) sync started for vault ID: {}", vaultId);
    return ScopedResult::Started;
}

std::vector<std::shared_ptr<Local>> Controller::queuedTasks() const {
    std::scoped_lock lock(scheduleMutex_);
    const auto now = now_();
    std::vector<std::pair<Clock::time_point, std::shared_ptr<Local>>> sorted;
    for (const auto& [_, entry] : tasks_)
        if (const auto due = entry.due(now)) sorted.emplace_back(*due, entry.task);
    std::ranges::sort(sorted, {}, &decltype(sorted)::value_type::first);
    std::vector<std::shared_ptr<Local>> out;
    out.reserve(sorted.size());
    for (const auto& [_, task] : sorted) out.push_back(task);
    return out;
}

bool Controller::tryAcquirePass(const unsigned int vaultId) {
    std::scoped_lock lock(passMutex_);
    return activePasses_.insert(vaultId).second;
}

void Controller::releasePass(const unsigned int vaultId) {
    std::scoped_lock lock(passMutex_);
    activePasses_.erase(vaultId);
}

bool Controller::passRunning(const unsigned int vaultId) const {
    std::scoped_lock lock(passMutex_);
    return activePasses_.contains(vaultId);
}

void Controller::markRegularWaiting(const unsigned int vaultId) {
    std::scoped_lock lock(passMutex_);
    regularWaiting_.try_emplace(vaultId, std::chrono::steady_clock::now());
}

void Controller::clearRegularWaiting(const unsigned int vaultId) {
    std::scoped_lock lock(passMutex_);
    regularWaiting_.erase(vaultId);
}

bool Controller::regularWaiting(const unsigned int vaultId) const {
    std::scoped_lock lock(passMutex_);
    const auto it = regularWaiting_.find(vaultId);
    return it != regularWaiting_.end() && std::chrono::steady_clock::now() - it->second < kRegularWaitBound;
}

void Controller::refreshEngines() {
    std::scoped_lock refresh(refreshMutex_);
    const auto& manager = runtime::Deps::get().storageManager;
    if (!manager) return;

    std::unordered_set<unsigned int> enabled;
    for (const auto& engine : manager->getEngines()) {
        if (!engine || !engine->vault) continue;
        {
            std::shared_lock lock(engine->mutex);
            if (!engine->sync || !engine->sync->enabled) continue;
        }
        const auto id = engine->vault->id;
        enabled.insert(id);
        {
            std::scoped_lock lock(scheduleMutex_);
            const auto it = tasks_.find(id);
            if (it != tasks_.end() && it->second.task->engine == engine && !it->second.task->isInterrupted()) continue;
        }
        auto task = createTask(engine);
        std::scoped_lock lock(scheduleMutex_);
        auto& entry = tasks_[id];
        if (entry.task) entry.task->interrupt();
        entry.periodic = scheduledTime(*task);
        entry.task = std::move(task);
        entry.deferChanges = false;
    }
    {
        std::scoped_lock lock(scheduleMutex_);
        std::erase_if(tasks_, [&](const auto& kv) {
            if (enabled.contains(kv.first)) return false;
            kv.second.task->interrupt();
            return true;
        });
    }
    scheduleCv_.notify_one();
}

std::shared_ptr<Local> Controller::createTask(const std::shared_ptr<Engine>& engine) {
    if (engine->type() == StorageType::Local) return createTask<Local>(engine);
    if (engine->type() == StorageType::Cloud) return createTask<Cloud>(engine);
    throw std::runtime_error("Unsupported StorageType: " + std::to_string(static_cast<int>(engine->type())));
}

}
