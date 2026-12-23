#include "ops/FsLocalJobs.hpp"

#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "storage/s3/curl/Http.hpp"

#include <algorithm>
#include <chrono>
#include <utility>

namespace vh::ops::fs::local {

// ---- one run ---------------------------------------------------------------------------------------------------------------

Job Jobs::Run::snapshot() const {
    std::scoped_lock lock(mutex_);
    auto job = job_;
    if (arriving_) job.done.bytes += std::min(arriving_->size_, arriving_->meter_.usage().downloaded_bytes);
    job.stopping = !job.finished_at && (stoppedBy_ || cancelled_);
    return job;
}

bool Jobs::Run::ended() const {
    std::scoped_lock lock(mutex_);
    return job_.finished_at.has_value();
}

std::optional<std::string> Jobs::Run::stopped() const {
    if (cancelled_) return "this server is shutting down";
    std::scoped_lock lock(mutex_);
    return stoppedBy_ ? std::make_optional(*stoppedBy_ + " stopped it") : std::nullopt;
}

void Jobs::Run::stop(const std::string& by) {
    std::scoped_lock lock(mutex_);
    if (!stoppedBy_) stoppedBy_ = by;
}

void Jobs::Run::advance(const Count& done) {
    std::scoped_lock lock(mutex_);
    job_.done = done;
}

Jobs::Run::Arriving::Arriving(Run& run, const storage::CloudEngine& engine, const uint64_t size)
    : run_(run), meter_(engine), size_(size) {
    std::scoped_lock lock(run_.mutex_);
    run_.arriving_ = this;
}

Jobs::Run::Arriving::~Arriving() {
    std::scoped_lock lock(run_.mutex_);
    run_.arriving_ = nullptr;
}

void Jobs::Run::finish(KeepReport report) {
    std::scoped_lock lock(mutex_);
    job_.keep = std::move(report);
    end();
}

void Jobs::Run::finish(FreeReport report) {
    std::scoped_lock lock(mutex_);
    job_.free = std::move(report);
    end();
}

void Jobs::Run::fail(const std::string& error) {
    std::scoped_lock lock(mutex_);
    if (job_.finished_at) return;
    job_.error = error;
    end();
}

void Jobs::Run::end() { job_.finished_at = std::time(nullptr); }

// ---- all of them -----------------------------------------------------------------------------------------------------------

// Ids go on after a restart, so that a client never takes another run for the one it started.
Jobs::Jobs() : AsyncService("LocalSpaceJobs"), nextId_(static_cast<uint64_t>(std::time(nullptr)) * 1000) {}

Jobs::~Jobs() {
    Jobs::onStop();
    stop();
    join(true);
}

const std::shared_ptr<Jobs>& Jobs::instance() {
    static const auto jobs = std::make_shared<Jobs>();
    return jobs;
}

Jobs::Claim Jobs::claim(const uint32_t vaultId, Job job) {
    std::scoped_lock lock(mutex_);
    if (stopping_) throw Conflict("this server is shutting down");
    auto& slot = runs_[vaultId];
    if (slot && !slot->ended()) return {.run = nullptr, .busy = slot->snapshot()};
    job.id = nextId_++;
    job.started_at = std::time(nullptr);
    slot = std::make_shared<Run>(vaultId, std::move(job));
    return {.run = slot, .busy = std::nullopt};
}

void Jobs::release(const RunPtr& run) {
    std::scoped_lock lock(mutex_);
    if (const auto it = runs_.find(run->vaultId_); it != runs_.end() && it->second == run) runs_.erase(it);
}

Jobs::RunPtr Jobs::of(const uint32_t vaultId) const {
    std::scoped_lock lock(mutex_);
    const auto it = runs_.find(vaultId);
    return it == runs_.end() ? nullptr : it->second;
}

void Jobs::here(Run& run, const Work& work) {
    const storage::s3::curl::http::ScopedCancellation cancellation(&run.cancelled_);
    constexpr auto kFailed = "something failed on this server, see its log";
    try {
        work(run);
        run.fail(kFailed);   // unless it finished
    } catch (const std::exception& e) {
        log::Registry::storage()->error("[LocalSpace] Vault {}: the run failed: {}", run.vaultId_, e.what());
        run.fail(kFailed);
        throw;
    }
}

void Jobs::start(const RunPtr& run, Work work) {
    join(false);
    std::scoped_lock lock(mutex_);
    try {
        if (stopping_) throw Conflict("this server is shutting down");
        auto through = std::make_shared<std::atomic<bool>>(false);
        workers_.push_back({.thread = std::thread([run, through, work = std::move(work)] {
                                try {
                                    here(*run, work);
                                } catch (const std::exception&) {}   // logged, and the run says so
                                *through = true;
                            }),
                            .through = through});
    } catch (const std::exception& e) {
        run->fail(e.what());
        throw;
    }
}

void Jobs::join(const bool all) {
    std::list<Worker> done;
    {
        std::scoped_lock lock(mutex_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            const auto at = it++;
            if (all || *at->through) done.splice(done.end(), workers_, at);
        }
    }
    for (auto& worker : done) worker.thread.join();
}

void Jobs::resetForTesting() {
    join(true);
    std::scoped_lock lock(mutex_);
    runs_.clear();
    stopping_ = false;
}

void Jobs::onStop() {
    std::scoped_lock lock(mutex_);
    stopping_ = true;
    for (const auto& [vault, run] : runs_) run->cancelled_ = true;
}

void Jobs::runLoop() {
    {
        std::scoped_lock lock(mutex_);
        stopping_ = shouldStop();
    }
    while (lazySleep(std::chrono::minutes(1))) join(false);
    join(true);
}

}
