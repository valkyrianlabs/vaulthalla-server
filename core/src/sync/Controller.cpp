#include "sync/Controller.hpp"
#include "storage/Manager.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "sync/Local.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/Policy.hpp"
#include "concurrency/ThreadPool.hpp"
#include "storage/CloudEngine.hpp"
#include "vault/Remotes.hpp"
#include "vault/model/Vault.hpp"
#include "runtime/Deps.hpp"
#include "log/Registry.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/Scope.hpp"

#include <algorithm>
#include <set>
#include <shared_mutex>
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
        const auto [entry, inserted] = tasks_.try_emplace(task->remoteRef());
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
        std::erase_if(tasks_, [&](const auto& kv) {
            if (kv.first.vault_id != vaultId) return false;
            kv.second.task->interrupt();
            return true;
        });
    }
    scheduleCv_.notify_one();
}

void Controller::stopPasses() {
    {
        std::scoped_lock lock(scheduleMutex_);
        closing_ = true;
        for (const auto& [_, entry] : tasks_) entry.task->interrupt(StopReason::ServerStopped);
        for (const auto& pass : dispatched_)
            if (const auto task = pass.lock()) task->interrupt(StopReason::ServerStopped);
    }
    scheduleCv_.notify_one();
}

bool Controller::dispatch(const std::shared_ptr<Local>& task) {
    {
        std::scoped_lock lock(scheduleMutex_);
        if (closing_) return false;
        std::erase_if(dispatched_, [](const auto& pass) { return pass.expired(); });
        if (std::ranges::none_of(dispatched_, [&](const auto& pass) { return pass.lock() == task; })) dispatched_.push_back(task);
    }
    return ThreadPoolManager::instance().syncPassPool()->submit(task);
}

std::vector<Controller::Scheduled*> Controller::tasksOf(const unsigned int vaultId) {
    std::vector<Scheduled*> out;
    for (auto& [remote, entry] : tasks_)
        if (remote.vault_id == vaultId && !entry.task->isInterrupted()) out.push_back(&entry);
    return out;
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

    // No next dispatch of this task until it reports back, including time spent queued on the pool.
    earliest->periodic.reset();
    if (earliest->immediate) earliest->task->runNow(*earliest->immediate);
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
        dispatch(task);
    }
}

Controller::RunNowResult Controller::runNow(const unsigned int vaultId, const uint8_t trigger) {
    return runNow(vaultId, std::nullopt, trigger);
}

Controller::RunNowResult Controller::runNow(const vault::model::RemoteRef remote, const uint8_t trigger) {
    return runNow(remote.vault_id, remote.id, trigger);
}

Controller::RunNowResult Controller::runNow(const unsigned int vaultId, const std::optional<unsigned int> remoteId,
                                            const uint8_t trigger) {
    const auto request = [&]() -> RunNowResult {
        std::scoped_lock lock(scheduleMutex_);
        auto result = RunNowResult::NoTask;
        for (auto* entry : tasksOf(vaultId)) {
            if (remoteId && entry->task->remoteRef().id != *remoteId) continue;
            // Somebody who asked waits for this run, whatever else would have started it.
            if (entry->immediate != static_cast<uint8_t>(model::Event::Trigger::MANUAL)) entry->immediate = trigger;
            if (entry->periodic) result = RunNowResult::Started;
            else if (result == RunNowResult::NoTask) result = RunNowResult::Rerun;
        }
        if (result != RunNowResult::NoTask) scheduleCv_.notify_one();
        return result;
    };
    const auto result = request();
    if (result != RunNowResult::NoTask) return result;
    refreshEngines();
    return request();
}

bool Controller::tellsProgress(const vault::model::RemoteRef remote) const {
    std::scoped_lock lock(scheduleMutex_);
    return std::ranges::any_of(dispatched_, [&](const auto& pass) {
        const auto task = pass.lock();
        return task && task->isRunning() && !task->quietWork() && task->remoteRef() == remote;
    });
}

Controller::RunNowResult Controller::restartPass(const vault::model::RemoteRef remote, const uint8_t trigger) {
    {
        std::scoped_lock lock(scheduleMutex_);
        bool any = false;
        for (const auto& pass : dispatched_)
            if (const auto task = pass.lock(); task && task->isRunning() && task->remoteRef() == remote) {
                task->interrupt(StopReason::Restarted);
                any = true;
            }
        if (!any) return RunNowResult::NoTask;
        // An interrupted task never runs again: the engines' refresh makes a new one.
        if (const auto it = tasks_.find(remote); it != tasks_.end() && it->second.task->isInterrupted()) tasks_.erase(it);
    }
    refreshEngines();
    return runNow(remote, trigger);
}

void Controller::requestSync(const unsigned int vaultId, const Write write) {
    std::unique_lock lock(scheduleMutex_);
    auto entries = tasksOf(vaultId);
    if (entries.empty()) {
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
        entries = tasksOf(vaultId);
    }

    const auto now = now_();
    for (auto* entry : entries) {
        if (!entry->writes) {
            const auto cap = now + kWriteMaxDelay;
            entry->writes = WriteWindow{.cap = cap, .due = cap};
            if (write == Write::Change) entry->writes->due = now + kWriteQuiet;
            scheduleCv_.notify_one();
        } else if (write == Write::Change) {
            const auto due = std::min(entry->writes->cap, now + kWriteQuiet);
            if (due < entry->writes->due) scheduleCv_.notify_one();
            entry->writes->due = due;
        }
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
    vault::remotes::requireAtMostOne(vaultId, std::static_pointer_cast<storage::CloudEngine>(engine)->remotes().size(),
                                     "a sync pass limited to some files");
    if (!tryAcquirePass(vaultId)) return ScopedResult::Busy;

    try {
        auto task = std::make_shared<Cloud>(engine, std::move(scope));
        task->runNow(static_cast<uint8_t>(model::Event::Trigger::WEBHOOK));
        // The task owns the lease from here: it releases it when it runs, or when it is destroyed unrun (a pool that
        // drops queued work while stopping).
        task->adoptPassLease();
        dispatch(task);   // refused while the server stops: dropped here, as by the pool
    } catch (...) {
        releasePass(vaultId);
        throw;
    }
    log::Registry::sync()->debug("[SyncController] Scoped (event) sync started for vault ID: {}", vaultId);
    return ScopedResult::Started;
}

Controller::NextPass Controller::nextPass(const vault::model::RemoteRef remote) const {
    std::scoped_lock lock(scheduleMutex_);
    const auto it = tasks_.find(remote);
    if (it == tasks_.end() || it->second.task->isInterrupted()) return {};
    if (!it->second.periodic) return {.state = NextPass::State::Started};
    const auto now = now_();
    const auto due = *it->second.due(now);
    const auto wait = std::max(due - now, Clock::duration::zero());
    return {.state = NextPass::State::Scheduled,
            .at = std::chrono::system_clock::now() + std::chrono::duration_cast<std::chrono::system_clock::duration>(wait),
            .due = it->second.immediate ? Clock::time_point{} : due};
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
    auto& passes = passes_[vaultId];
    if (!passes.idle()) {
        passes.exclusiveWaiting = now_();
        return false;
    }
    passes.exclusive = true;
    passes.exclusiveWaiting.reset();
    return true;
}

void Controller::releasePass(const unsigned int vaultId) {
    std::scoped_lock lock(passMutex_);
    passes_[vaultId].exclusive = false;
}

bool Controller::startRemoteLocked(Passes& passes, const unsigned int remoteId) const {
    if (passes.exclusive || passes.remotes.contains(remoteId)) return false;
    if (!passes.remotes.empty() && passes.exclusiveWaiting && now_() - *passes.exclusiveWaiting < kExclusiveWaitBound)
        return false;   // someone waits for the vault to be alone with it
    passes.remotes.insert(remoteId);
    return true;
}

bool Controller::tryAcquirePass(const vault::model::RemoteRef remote) {
    std::scoped_lock lock(passMutex_);
    return startRemoteLocked(passes_[remote.vault_id], remote.id);
}

void Controller::releasePass(const vault::model::RemoteRef remote) {
    std::scoped_lock lock(passMutex_);
    passes_[remote.vault_id].remotes.erase(remote.id);
}

void Controller::sharePass(const vault::model::RemoteRef remote) {
    std::scoped_lock lock(passMutex_);
    auto& passes = passes_[remote.vault_id];
    passes.exclusive = false;
    passes.remotes.insert(remote.id);
    passes.round = {remote.id};
}

Controller::PassStart Controller::startPass(const vault::model::RemoteRef remote) {
    std::scoped_lock lock(passMutex_);
    auto& passes = passes_[remote.vault_id];
    if (passes.idle() && (passes.round.empty() || passes.round.contains(remote.id))) {
        passes.exclusive = true;
        return PassStart::Maintenance;
    }
    if (!startRemoteLocked(passes, remote.id)) return PassStart::Busy;
    passes.round.insert(remote.id);
    return PassStart::Remote;
}

bool Controller::passRunning(const unsigned int vaultId) const {
    std::scoped_lock lock(passMutex_);
    const auto it = passes_.find(vaultId);
    return it != passes_.end() && !it->second.idle();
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

    std::set<vault::model::RemoteRef> enabled;
    std::set<unsigned int> loaded, syncing;   // vaults
    for (const auto& engine : manager->getEngines()) {
        if (!engine || !engine->vault) continue;
        loaded.insert(engine->vault->id);
        {
            std::shared_lock lock(engine->mutex);
            if (!engine->sync || !engine->sync->enabled) continue;
        }
        syncing.insert(engine->vault->id);
        for (auto& task : createTasks(engine)) {
            const auto ref = task->remoteRef();
            enabled.insert(ref);
            std::scoped_lock lock(scheduleMutex_);
            if (closing_) return;
            auto& entry = tasks_[ref];
            if (entry.task && entry.task->engine == engine && !entry.task->isInterrupted()) continue;
            if (entry.task) entry.task->interrupt(StopReason::Replaced);
            entry.periodic = scheduledTime(*task);
            entry.task = std::move(task);
            entry.deferChanges = false;
        }
    }
    {
        const auto gone = [&](const vault::model::RemoteRef ref) {
            return !loaded.contains(ref.vault_id)    ? StopReason::VaultRemoved
                   : !syncing.contains(ref.vault_id) ? StopReason::SyncOff
                                                     : StopReason::BucketRemoved;
        };
        std::scoped_lock lock(scheduleMutex_);
        std::erase_if(tasks_, [&](const auto& kv) {
            if (enabled.contains(kv.first)) return false;
            kv.second.task->interrupt(gone(kv.first));
            return true;
        });
        for (const auto& pass : dispatched_)
            if (const auto task = pass.lock(); task && task->isRunning())
                if (const auto ref = task->remoteRef(); !enabled.contains(ref)) task->interrupt(gone(ref));
    }
    scheduleCv_.notify_one();
}

std::vector<std::shared_ptr<Local>> Controller::createTasks(const std::shared_ptr<Engine>& engine) {
    if (engine->type() == StorageType::Local) return {std::make_shared<Local>(engine)};
    if (engine->type() != StorageType::Cloud)
        throw std::runtime_error("Unsupported StorageType: " + std::to_string(static_cast<int>(engine->type())));
    std::vector<std::shared_ptr<Local>> tasks;
    for (const auto& remote : std::static_pointer_cast<storage::CloudEngine>(engine)->remotes())
        tasks.push_back(std::make_shared<Cloud>(engine, *remote));
    return tasks;
}

}
