#pragma once

#include "concurrency/AsyncService.hpp"
#include "ops/FsLocal.hpp"
#include "storage/ScopedS3RequestUsageCapture.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace vh::ops::fs::local {

// The runs that download files to this server's disk or free it of them (FsLocal.hpp): one per vault at a time, whoever
// asked. A ws request starts its run on a thread of its own and answers at once; `vh` runs it on its connection's thread.
//
// In memory only: each file is whole or not there, so after a restart nothing is wrong and somebody starts the run again.
// The last run of a vault stays readable until the next one. On shutdown a run ends at once, within a file too: its
// request is aborted and its hashing given up (http::ScopedCancellation).
class Jobs final : public concurrency::AsyncService {
public:
    class Run {
    public:
        Run(uint32_t vaultId, Job job) : vaultId_(vaultId), job_(std::move(job)) {}

        [[nodiscard]] Job snapshot() const;
        [[nodiscard]] bool ended() const;
        // Why it must begin no further file; nullopt: go on.
        [[nodiscard]] std::optional<std::string> stopped() const;
        void stop(const std::string& by);   // between files
        void advance(const Count& done);

        // The bytes this thread downloads while it lives count as progress, up to the file's size.
        class Arriving {
        public:
            Arriving(Run& run, const storage::CloudEngine& engine, uint64_t size);
            ~Arriving();
            Arriving(const Arriving&) = delete;
            Arriving& operator=(const Arriving&) = delete;

        private:
            friend class Run;
            Run& run_;
            storage::ScopedS3RequestUsageCapture meter_;
            uint64_t size_;
        };

        void finish(KeepReport report);
        void finish(FreeReport report);

    private:
        friend class Jobs;
        void fail(const std::string& error);
        void end();

        const uint32_t vaultId_;
        std::atomic<bool> cancelled_{false};   // the server is shutting down
        mutable std::mutex mutex_;
        Job job_;
        std::optional<std::string> stoppedBy_;
        const Arriving* arriving_{};
    };
    using RunPtr = std::shared_ptr<Run>;
    using Work = std::function<void(Run&)>;

    Jobs();
    ~Jobs() override;
    static const std::shared_ptr<Jobs>& instance();

    // The vault is this run's until it ended or was released.
    struct Claim {
        RunPtr run;                // null: another one has the vault
        std::optional<Job> busy;   // that one
    };
    // Throws Conflict while the server shuts down.
    [[nodiscard]] Claim claim(uint32_t vaultId, Job job);
    void release(const RunPtr& run);   // it did nothing
    [[nodiscard]] RunPtr of(uint32_t vaultId) const;   // the running or last one

    // `work` ends with finish(). What it throws fails the run; here() throws it on.
    static void here(Run& run, const Work& work);
    using AsyncService::start;
    void start(const RunPtr& run, Work work);

    void resetForTesting();   // nothing runs; it takes runs again after a stop

protected:
    void runLoop() override;
    void onStop() override;

private:
    struct Worker {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> through;
    };
    void join(bool all);

    mutable std::mutex mutex_;
    std::map<uint32_t, RunPtr> runs_;   // by vault
    std::list<Worker> workers_;
    uint64_t nextId_;
    bool stopping_{false};
};

}
