// Sync passes: where they run, how they end and when they run again (production, 2026-11-24: nine S3 mirror vaults on
// a 12-core host stopped syncing for good whenever about six passes were due together, after every start included).
//
//   SyncPassPool*        passes run on a pool of their own (ThreadPoolManager::syncPassPool), never on the pool of
//                        the operations they wait for; with one pool, six waiting passes held every worker.
//   SyncPoolSizing.*, DbPoolSize.*, SyncRetryDelay.*   the sizes and the backoff, DB-free.
//   SyncPassSchedulingDb.*   real passes (sync::Cloud / sync::Local) on in-memory buckets: every outcome reschedules a
//                        regular task (SUCCESS and STALLED at the interval, ERROR with backoff), never a scoped or an
//                        interrupted one, also when startTask or the event save throws; a failed stage ends the pass;
//                        the uploads that succeeded are recorded when another failed; byte counters above 2^31 are
//                        stored; database.pool_size reaches the pool; listings hold one connection, not two.

#include "../helpers/db_suite.hpp"
#include "../helpers/temp_dir.hpp"
#include "../helpers/versioned_bucket.hpp"
#include "../helpers/remote_of.hpp"

#include "ops/APIKeys.hpp"
#include "ops/SyncStatus.hpp"
#include "ops/Vaults.hpp"
#include "storage/RemoteAccess.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include "concurrency/Task.hpp"
#include "concurrency/ThreadPool.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "config/Config.hpp"
#include "db/DBPool.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/Entry.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/OpenUpload.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/sync/Stats.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/OpenUploads.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Controller.hpp"
#include "sync/Cloud.hpp"
#include "sync/Controller.hpp"
#include "sync/Local.hpp"
#include "sync/Progress.hpp"
#include "stats/model/VaultSyncHealth.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Scope.hpp"
#include "sync/model/Throughput.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <spdlog/sinks/ringbuffer_sink.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <latch>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace vh::test_sync_pass_scheduling {

using Status = sync::model::Event::Status;
using concurrency::ThreadPoolManager;
using std::chrono::seconds;
using std::chrono::system_clock;
using test_support::versioned::CloudVault;
using test_support::versioned::Versioning;

bool waitUntil(const std::function<bool()>& done, const std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!done()) {
        if (std::chrono::steady_clock::now() > deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
}

// The process-wide pools, sized for one test and put back to the defaults after it.
struct PoolSizing {
    explicit PoolSizing(const ThreadPoolManager::Sizing sizing) {
        ThreadPoolManager::instance().shutdown();
        ThreadPoolManager::instance().init(sizing);
    }
    PoolSizing(const PoolSizing&) = delete;
    PoolSizing& operator=(const PoolSizing&) = delete;
    ~PoolSizing() {
        ThreadPoolManager::instance().shutdown();
        ThreadPoolManager::instance().init();
    }
};

// A pass's operation (an upload, say): a short piece of work that reports success.
struct Operation final : concurrency::PromisedTask {
    void operator()() override {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        promise.set_value(true);
    }
};

// A pass as sync::Local runs one: its operations go to the sync pool (Local::push) and it waits for all of them
// (Local::processFutures) on whatever thread runs the pass.
struct WaitingPass final : sync::Local {
    unsigned operations;
    std::atomic<unsigned>* finished;
    WaitingPass(const unsigned ops, std::atomic<unsigned>* done) : operations(ops), finished(done) {}
    void operator()() override {
        for (unsigned i = 0; i < operations; ++i) push(std::make_shared<Operation>());
        processFutures();
        if (futureOutcomes.size() == operations && std::ranges::all_of(futureOutcomes, [](const bool ok) { return ok; }))
            ++*finished;
    }
};

// ---------------------------------------------------------------------------------------------------- DB-free

TEST(SyncPoolSizing, OperationWorkersFollowTheCoresAndPassesHaveTheirOwnPool) {
    using M = ThreadPoolManager;
    EXPECT_EQ(M::syncWorkersFor(0, 12), 12u) << "a 12-core host: one operation worker per core (1.25.0: 6 for everything)";
    EXPECT_EQ(M::syncWorkersFor(0, 18), 18u);
    EXPECT_EQ(M::syncWorkersFor(0, 2), 4u);
    EXPECT_EQ(M::syncWorkersFor(0, 0), 4u);
    EXPECT_EQ(M::syncWorkersFor(0, 200), 64u);
    EXPECT_EQ(M::syncWorkersFor(8, 12), 8u);
    EXPECT_EQ(M::syncWorkersFor(1, 12), 1u);
    EXPECT_EQ(M::syncWorkersFor(100000, 12), 256u);
    EXPECT_EQ(M::syncPassesFor(0), 4u);
    EXPECT_EQ(M::syncPassesFor(6), 6u);
    EXPECT_EQ(M::syncPassesFor(1000), 64u);

    const PoolSizing sizing({.syncWorkers = 5, .syncPasses = 3});
    auto& pools = ThreadPoolManager::instance();
    EXPECT_EQ(pools.syncPool()->workerCount(), 5u);
    EXPECT_EQ(pools.syncPassPool()->workerCount(), 3u);
    EXPECT_NE(pools.syncPool(), pools.syncPassPool());
    const auto snapshots = pools.snapshotPools();
    EXPECT_TRUE(std::ranges::any_of(snapshots, [](const auto& s) { return s.name == "sync_pass" && s.present; }));
}

TEST(DbPoolSize, ConfiguredSizesAreKeptWithinBounds) {
    std::string warning = "stale";
    EXPECT_EQ(db::DBPool::resolveSize(10, &warning), 10u);
    EXPECT_TRUE(warning.empty());
    EXPECT_EQ(db::DBPool::resolveSize(config::DatabaseConfig{}.pool_size, &warning), 24u) << "the default";
    EXPECT_TRUE(warning.empty());
    for (const long long nonsense : {0LL, -5LL, 1LL, 3LL}) {
        EXPECT_EQ(db::DBPool::resolveSize(nonsense, &warning), db::DBPool::kMinPoolSize) << nonsense;
        EXPECT_NE(warning.find("database.pool_size " + std::to_string(nonsense)), std::string::npos) << warning;
    }
    EXPECT_EQ(db::DBPool::resolveSize(100000, &warning), db::DBPool::kMaxPoolSize);
    EXPECT_NE(warning.find("using 256"), std::string::npos) << warning;
}

TEST(SyncRetryDelay, FailuresBackOffFromTheIntervalUpToTheCap) {
    const auto delay = [](const Status s, const seconds interval, const unsigned failures) {
        return sync::Local::retryDelay(static_cast<uint8_t>(s), interval, failures);
    };
    EXPECT_EQ(delay(Status::SUCCESS, seconds(300), 0), seconds(300));
    EXPECT_EQ(delay(Status::STALLED, seconds(300), 3), seconds(300)) << "a stall is not a failure";
    EXPECT_EQ(delay(Status::ERROR, seconds(300), 1), seconds(300));
    EXPECT_EQ(delay(Status::ERROR, seconds(300), 2), seconds(600));
    EXPECT_EQ(delay(Status::ERROR, seconds(300), 3), seconds(1200));
    EXPECT_EQ(delay(Status::ERROR, seconds(300), 4), seconds(2400));
    EXPECT_EQ(delay(Status::ERROR, seconds(300), 5), seconds(3600)) << "capped at an hour";
    EXPECT_EQ(delay(Status::ERROR, seconds(300), 1000), seconds(3600));
    EXPECT_EQ(delay(Status::CANCELLED, seconds(300), 2), seconds(300)) << "somebody stopped it: no failure either";
    EXPECT_EQ(delay(Status::RUNNING, seconds(300), 1), seconds(300)) << "a pass that never got its status";
    EXPECT_EQ(delay(Status::ERROR, seconds(7200), 4), seconds(7200)) << "never sooner than the vault's own interval";
}

// The 1.25.0 layout, for the record: passes and their operations on one pool of 6 workers. Six passes take every
// worker and wait on operations queued behind them; nothing finishes until the pool is stopped (the "Broken promise"
// errors seen at shutdown).
TEST(SyncPassPool, PassesWaitingOnTheirOwnPoolHang) {
    constexpr unsigned kWorkers = 6;
    const auto shared = std::make_shared<concurrency::ThreadPool>(kWorkers);
    std::atomic<unsigned> started{0}, finished{0};

    struct SharedPoolPass final : concurrency::Task {
        concurrency::ThreadPool* pool = nullptr;
        std::atomic<unsigned>* started = nullptr;
        std::atomic<unsigned>* finished = nullptr;
        void operator()() override {
            ++*started;
            while (started->load() < kWorkers) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            std::vector<std::future<ExpectedFuture>> pending;
            for (int i = 0; i < 3; ++i) {
                auto op = std::make_shared<Operation>();
                pending.push_back(op->getFuture().value());
                pool->submit(op);
            }
            for (auto& f : pending) {
                try {
                    (void)f.get();
                } catch (...) {
                }
            }
            ++*finished;
        }
    };
    for (unsigned i = 0; i < kWorkers; ++i) {
        auto pass = std::make_shared<SharedPoolPass>();
        pass->pool = shared.get();
        pass->started = &started;
        pass->finished = &finished;
        shared->submit(pass);
    }
    ASSERT_TRUE(waitUntil([&] { return started.load() == kWorkers; }, std::chrono::seconds(10)));
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    EXPECT_EQ(finished.load(), 0u) << "every worker holds a pass; the operations they wait for never run";
    EXPECT_EQ(shared->queueDepth(), 3u * kWorkers);

    shared->requestStop();   // drops the queued operations: the waiting passes see broken promises and end
    EXPECT_EQ(shared->join(std::chrono::steady_clock::now() + std::chrono::seconds(10)), 0u);
    EXPECT_EQ(finished.load(), kWorkers);
}

// Nine vaults due together (production) on a 12-core host's sizes: 12 operation workers, 4 passes at a time.
TEST(SyncPassPool, NinePassesDueTogetherCompleteOnA12CoreHost) {
    const PoolSizing sizing({.syncWorkers = ThreadPoolManager::syncWorkersFor(0, 12), .syncPasses = 0});
    std::atomic<unsigned> finished{0};
    for (int i = 0; i < 9; ++i)
        ThreadPoolManager::instance().syncPassPool()->submit(std::make_shared<WaitingPass>(8, &finished));
    EXPECT_TRUE(waitUntil([&] { return finished.load() == 9; }, std::chrono::seconds(60)))
        << finished.load() << " of 9 passes finished";
}

// However few operation workers there are, passes can't take them: six passes, one worker, all complete.
TEST(SyncPassPool, MorePassesThanOperationWorkersStillComplete) {
    const PoolSizing sizing({.syncWorkers = 1, .syncPasses = 6});
    std::atomic<unsigned> finished{0};
    for (int i = 0; i < 6; ++i)
        ThreadPoolManager::instance().syncPassPool()->submit(std::make_shared<WaitingPass>(3, &finished));
    EXPECT_TRUE(waitUntil([&] { return finished.load() == 6; }, std::chrono::seconds(60)))
        << finished.load() << " of 6 passes finished";
}

// ---------------------------------------------------------------------------------------------------- DB-backed

class SyncPassSchedulingDb : public vh::test::db::Suite {
protected:
    // Never started: what the passes queue stays in its run queue, where the tests look.
    inline static std::shared_ptr<sync::Controller> controller;
    inline static std::shared_ptr<sync::Controller> previousController;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_sync_pass_scheduling")) return;
        ThreadPoolManager::instance().shutdown();
        ThreadPoolManager::instance().init();
        previousController = runtime::Deps::get().syncController;
        controller = std::make_shared<sync::Controller>();
        runtime::Deps::setSyncController(controller);
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        sync::Cloud::setEventHooks({});
        storage::remote_access::clear();
        runtime::Deps::setSyncController(previousController);
        controller.reset();
        ThreadPoolManager::instance().shutdown();
        tearDownDbSuite();
    }

    void TearDown() override {
        sync::Cloud::setEventHooks({});
        sync::Cloud::setBeatForTesting(std::nullopt);
    }

    static db::query::sync::Event::Run lastRun(const CloudVault& v) { return db::query::sync::Event::runs(v.id(), {.limit = 1}).at(0); }

    // A dozen files to send, and what happens when the third of them starts.
    static constexpr uint64_t kFiles = 12;
    static CloudVault dozen(const std::function<void(const CloudVault&)>& atTheThird) {
        const auto v = vault();
        for (uint64_t i = 0; i < kFiles; ++i) write(v, "/" + std::to_string(i) + ".txt", "twelve bytes");
        // Without a hold on the bucket, which has the hook.
        v.bucket->beforePut = [engine = std::weak_ptr(v.engine), atTheThird, started = std::make_shared<std::atomic<int>>(0)](const std::string&) {
            if (++*started == 3) atTheThird({engine.lock(), nullptr, {}});
        };
        return v;
    }

    static CloudVault vault() {
        return test_support::versioned::makeCloudVault(superUser, "sps", Versioning::Unversioned, false);
    }

    static void write(const CloudVault& v, const std::string& path, const std::string& text) {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = v.engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = v.engine,
                                          .user = superUser, .overwrite = true});
    }

    using Op = test_support::versioned::VersionedBucket::Op;
    using BucketFailure = test_support::versioned::VersionedBucket::Failure;

    // The uploads on record for the vault's bucket.
    static std::vector<db::query::sync::OpenUpload::Row> left(const CloudVault& v) {
        return db::query::sync::OpenUpload::list(remoteOf(v.id()), v.bucketName);
    }

    // One that a server was sending when it was killed.
    static void abandon(const CloudVault& v, const std::string& key) {
        const auto id = v.bucket->initiateMultipartUpload(key);
        db::query::sync::OpenUpload::add(remoteOf(v.id()), v.bucketName, {.object_key = key, .upload_id = id, .server_run = "killed"});
    }

    // What the sync's log says while it is alive, as "[level] line".
    struct SyncLog {
        std::shared_ptr<spdlog::logger> logger = log::Registry::sync();
        std::shared_ptr<spdlog::sinks::ringbuffer_sink_mt> sink = std::make_shared<spdlog::sinks::ringbuffer_sink_mt>(1024);
        spdlog::level::level_enum previous = logger->level();
        SyncLog() {
            sink->set_pattern("[%l] %v");
            logger->sinks().push_back(sink);
            logger->set_level(spdlog::level::info);
        }
        ~SyncLog() {
            std::erase(logger->sinks(), std::static_pointer_cast<spdlog::sinks::sink>(sink));
            logger->set_level(previous);
        }
        SyncLog(const SyncLog&) = delete;
        SyncLog& operator=(const SyncLog&) = delete;
        [[nodiscard]] std::vector<std::string> with(const std::string& a, const std::string& b = {}) const {
            auto lines = sink->last_formatted();
            std::erase_if(lines, [&](const std::string& line) { return !line.contains(a) || !line.contains(b); });
            return lines;
        }
    };

    static seconds intervalOf(const std::shared_ptr<storage::Engine>& engine) {
        return seconds(engine->sync->interval.count());
    }

    static std::size_t timesQueued(const std::shared_ptr<sync::Local>& task) {
        const auto queued = controller->queuedTasks();
        return static_cast<std::size_t>(std::ranges::count(queued, task));
    }

    // Not running, queued once, and due no sooner than `delay` after `before`.
    static void expectRescheduled(const std::shared_ptr<sync::Local>& task,
                                  const system_clock::time_point before, const seconds delay) {
        EXPECT_FALSE(task->isRunning()) << "a finished pass must not stay marked running";
        EXPECT_EQ(timesQueued(task), 1u) << "the regular task is queued again";
        EXPECT_GT(task->next_run, system_clock::now()) << "and due in the future";
        EXPECT_GE(task->next_run, before + delay - seconds(2));
        EXPECT_LE(task->next_run, system_clock::now() + delay + seconds(2));
    }

    // What a pass of the vault would upload now (the real planner, nothing executed).
    static std::vector<std::string> plannedUploads(const CloudVault& v) {
        auto cloud = std::make_shared<sync::Cloud>(v.engine);
        cloud->event = std::make_shared<sync::model::Event>();
        cloud->event->vault_id = v.id();
        cloud->event->timestamp_begin = std::time(nullptr);
        db::query::sync::Event::create(cloud->event);
        cloud->initBins();
        std::vector<std::string> out;
        for (const auto& a : cloud->planPass())
            if (a.type == sync::model::ActionType::Upload && a.local) out.push_back(a.local->path.string());
        cloud->clearBins();
        return out;
    }

    // An S3 vault as the S3 gateway's upstream profile vl-b2 makes them (production, 1.25.0): transparent layout
    // (readable keys, plaintext objects), strategy mirror, conflict policy keep_local, on a bucket that keeps versions.
    static CloudVault mirroredTransparentVault() {
        auto apiKey = std::make_shared<vault::model::APIKey>(superUser->id, "spm_key_" + vh::test::uniqueTag('m'),
                                                             vault::model::S3Provider::AWS, "AKIATESTACCESSKEY000",
                                                             "secret-value-0000000000000000000000000", "us-east-1",
                                                             "https://s3.example.com");
        const auto keyId = runtime::Deps::get().apiKeyManager->addAPIKey(apiKey);
        CloudVault v;
        v.bucketName = "spm-" + vh::test::uniqueTag('m');
        const auto created = ops::vaults::create(superUser, {.name = "spm_vault_" + vh::test::uniqueTag('m'),
                                                             .type = vault::model::VaultType::S3,
                                                             .s3 = ops::vaults::S3Spec{.api_key_id = keyId,
                                                                                       .bucket = v.bucketName,
                                                                                       .encrypt_upstream = false}});
        v.engine = std::static_pointer_cast<storage::CloudEngine>(runtime::Deps::get().storageManager->getEngine(created->id));
        v.bucket = std::make_shared<test_support::versioned::VersionedBucket>(Versioning::Enabled, v.bucketName);
        v.engine->setS3ControllerForTesting(v.bucket);
        v.engine->setRemoteFetchGate([](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
            return std::unique_ptr<storage::RemoteFetchReservation>{};
        });
        const auto policy = v.engine->remote_policy();
        policy->strategy = sync::model::RemotePolicy::Strategy::Mirror;
        policy->conflict_policy = sync::model::RemotePolicy::ConflictPolicy::KeepLocal;
        return v;
    }

    // Every transfer a pass of the vault would plan now (the real planner, nothing executed).
    static std::vector<std::string> plannedTransfers(const CloudVault& v) {
        auto cloud = std::make_shared<sync::Cloud>(v.engine);
        cloud->event = std::make_shared<sync::model::Event>();
        cloud->event->vault_id = v.id();
        cloud->event->timestamp_begin = std::time(nullptr);
        db::query::sync::Event::create(cloud->event);
        cloud->initBins();
        std::vector<std::string> out;
        for (const auto& a : cloud->planPass()) {
            if (a.type == sync::model::ActionType::EnsureDirectories) continue;
            const auto& f = a.local ? a.local : a.remote;
            const char* kind = "other";
            switch (a.type) {
            case sync::model::ActionType::Upload: kind = "upload"; break;
            case sync::model::ActionType::Download: kind = "download"; break;
            case sync::model::ActionType::IndexRemoteOnly: kind = "index"; break;
            case sync::model::ActionType::DeleteLocal: kind = "delete-local"; break;
            case sync::model::ActionType::DeleteRemote: kind = "delete-remote"; break;
            case sync::model::ActionType::EnsureDirectories: break;
            }
            out.push_back(std::string(kind) + " " + (f ? f->path.string() : std::string{"?"}));
        }
        cloud->clearBins();
        return out;
    }

    static std::string keyOf(const CloudVault& v, const std::string& path) {
        return v.engine->objectKeyOf(*db::query::fs::File::getFileByPath(v.id(), path));
    }

    static bool indexed(const CloudVault& v, const std::string& path) {
        const auto rows = db::query::sync::RemoteObjectIndex::listFiles(remoteOf(v.id()));
        return std::ranges::any_of(rows, [&](const auto& f) { return f && f->path == path; });
    }

    static std::shared_ptr<storage::Engine> localEngine() {
        for (const auto& engine : runtime::Deps::get().storageManager->getEngines())
            if (engine && engine->type() == storage::StorageType::Local && engine->sync) return engine;
        return nullptr;
    }
};

// One upload fails (the provider refuses it): the pass is an ERROR, the upload that succeeded is still recorded, so
// the next pass plans only the failure; the task backs off from the interval and is back to it after a success.
TEST_F(SyncPassSchedulingDb, AFailedUploadIsRetriedAloneAndTheTaskBacksOff) {
    const auto v = vault();
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    const auto interval = intervalOf(v.engine);

    auto before = system_clock::now();
    (*task)();
    ASSERT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    expectRescheduled(task, before, interval);

    write(v, "/a.txt", "alpha");
    write(v, "/b.txt", "bravo");
    const auto refused = keyOf(v, "/b.txt");
    v.bucket->beforePut = [refused](const std::string& key) {
        if (key == refused) throw std::runtime_error("upload refused (test)");
    };

    before = system_clock::now();
    (*task)();
    EXPECT_EQ(task->event->status, Status::ERROR);
    EXPECT_EQ(task->event->num_failed_ops, 1u);
    EXPECT_EQ(task->consecutiveFailures, 1u);
    expectRescheduled(task, before, interval);
    EXPECT_TRUE(indexed(v, "/a.txt")) << "the upload that succeeded is recorded in the remote index";
    EXPECT_FALSE(indexed(v, "/b.txt"));
    EXPECT_EQ(plannedUploads(v), std::vector<std::string>{"/b.txt"}) << "the next pass retries only the failure";

    before = system_clock::now();
    (*task)();
    EXPECT_EQ(task->event->status, Status::ERROR);
    EXPECT_EQ(task->consecutiveFailures, 2u);
    expectRescheduled(task, before, 2 * interval);

    v.bucket->beforePut = nullptr;
    before = system_clock::now();
    (*task)();
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    EXPECT_EQ(task->consecutiveFailures, 0u);
    expectRescheduled(task, before, interval);
    EXPECT_TRUE(indexed(v, "/b.txt"));
    EXPECT_TRUE(plannedUploads(v).empty());
}

// More to upload than one pass's PUT budget (production: 1,984 pending, budget 1,000): each pass uploads what the
// budget allows, records it although the budget stopped the pass, and the next pass uploads only the rest. On a
// versioned bucket every object ends with exactly one version: nothing recorded is uploaded again.
TEST_F(SyncPassSchedulingDb, APlanLargerThanThePutBudgetConvergesWithoutUploadingAnythingTwice) {
    auto v = test_support::versioned::makeCloudVault(superUser, "spb", Versioning::Enabled, true);
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    (*task)();
    ASSERT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;

    constexpr int kFiles = 8;
    constexpr uint64_t kPutBudget = 3;
    std::vector<std::string> keys;
    for (int i = 0; i < kFiles; ++i) {
        write(v, "/p" + std::to_string(i) + ".txt", "pending " + std::to_string(i));
        keys.push_back(v.engine->objectKeyOf(*db::query::fs::File::getFileByPath(v.id(), "/p" + std::to_string(i) + ".txt")));
    }
    const auto uploaded = [&] {
        std::set<std::string> out;
        for (const auto& key : keys) {
            const auto versions = v.bucket->history(key).size();
            EXPECT_LE(versions, 1u) << key << " was uploaded again";
            if (versions > 0) out.insert(key);
        }
        return out;
    };

    v.engine->remote_policy()->s3_request_budget.max_put_requests = kPutBudget;
    std::set<std::string> before;
    int passes = 0;
    while (uploaded().size() < keys.size() && passes < 8) {
        ++passes;
        (*task)();
        const auto after = uploaded();
        EXPECT_TRUE(std::ranges::includes(after, before));
        EXPECT_GT(after.size(), before.size()) << "pass " << passes << " uploaded nothing new ("
                                               << sync::model::Event::toString(task->event->status) << ")";
        EXPECT_LE(after.size() - before.size(), kPutBudget) << "pass " << passes;
        EXPECT_NE(task->event->status, Status::ERROR) << "a budget stop is a stall: " << task->event->error_message;
        EXPECT_EQ(task->consecutiveFailures, 0u);
        if (after.size() < keys.size()) {
            EXPECT_EQ(task->event->status, Status::STALLED);
            const auto left = plannedUploads(v);
            EXPECT_EQ(left.size(), keys.size() - after.size()) << "the next pass plans only what is left";
        }
        before = after;
    }
    v.engine->remote_policy()->s3_request_budget.max_put_requests.reset();
    EXPECT_EQ(uploaded().size(), keys.size()) << "after " << passes << " passes";
    EXPECT_LE(passes, (kFiles + static_cast<int>(kPutBudget) - 1) / static_cast<int>(kPutBudget) + 1);
    EXPECT_TRUE(plannedUploads(v).empty());

    (*task)();   // with the budget lifted: nothing to upload, the manifest catches up
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    for (const auto& key : keys) EXPECT_EQ(v.bucket->history(key).size(), 1u) << key;
}

// The pass stops in a later phase (here: in the download that follows the uploads), by an
// exception out of Executor::run: the uploads it completed are recorded all the same and not planned again.
TEST_F(SyncPassSchedulingDb, APassStoppedAfterItsUploadsRecordsThem) {
    const auto v = vault();
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    (*task)();
    ASSERT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;

    write(v, "/up1.txt", "one");
    write(v, "/up2.txt", "two");
    // A remote-only object (another writer's): a sync-strategy pass downloads it, after its uploads.
    auto remote = std::make_shared<fs::model::File>();
    remote->vault_id = v.id();
    remote->path = "/remote.txt";
    remote->name = "remote.txt";
    remote->size_bytes = 6;
    remote->updated_at = std::time(nullptr);
    (void)v.bucket->seed("remote.txt", std::string("remote"));
    remote->remote_etag = v.bucket->current("remote.txt")->etag;
    db::query::sync::RemoteObjectIndex::upsertFile(remoteOf(v.id()), remote, "manifest");

    v.bucket->beforeGet = [](const std::string& key) {
        if (key == "remote.txt") throw sync::model::SyncStalled("no more GET requests (test)");
    };
    (*task)();
    v.bucket->beforeGet = nullptr;
    EXPECT_EQ(task->event->status, Status::STALLED) << task->event->error_message;
    EXPECT_NE(task->event->stall_reason.find("GET"), std::string::npos) << task->event->stall_reason;
    EXPECT_TRUE(task->event->error_message.empty()) << "refused operations are not errors: " << task->event->error_message;
    EXPECT_TRUE(indexed(v, "/up1.txt"));
    EXPECT_TRUE(indexed(v, "/up2.txt"));
    EXPECT_TRUE(plannedUploads(v).empty()) << "the uploads before the stop are not planned again";
}

// Production, 1.25.0: a fully mirrored vault (transparent layout, mirror + keep_local, written through the S3
// gateway) uploaded every object again on every pass, adding a version of each on B2. A pass after a successful one
// plans nothing, for a small object and for one above the multipart part size alike.
TEST_F(SyncPassSchedulingDb, AnUnchangedMirroredVaultPlansNothingAfterAPass) {
    const auto v = mirroredTransparentVault();
    ASSERT_EQ(std::static_pointer_cast<vault::model::S3Vault>(v.engine->vault)->storage_layout,
              vault::model::StorageLayout::Transparent);
    write(v, "/small.txt", "a small object");
    write(v, "/big.bin", std::string(6 * 1024 * 1024 + 17, 'b'));   // above s3::Controller::MIN_PART_SIZE
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    (*task)();
    ASSERT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    ASSERT_EQ(task->event->num_ops_total, 2u);
    EXPECT_EQ(v.bucket->history(keyOf(v, "/small.txt")).size(), 1u);
    EXPECT_EQ(v.bucket->history(keyOf(v, "/big.bin")).size(), 1u);

    EXPECT_EQ(plannedTransfers(v), std::vector<std::string>{});
    for (int pass = 0; pass < 2; ++pass) {
        (*task)();
        EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
        EXPECT_EQ(task->event->num_ops_total, 0u) << "pass " << pass << " transferred something";
        EXPECT_EQ(task->event->s3_put_requests, 0u) << "pass " << pass;
    }
    EXPECT_EQ(v.bucket->history(keyOf(v, "/small.txt")).size(), 1u) << "uploaded again";
    EXPECT_EQ(v.bucket->history(keyOf(v, "/big.bin")).size(), 1u) << "uploaded again";

    // A changed object (same size too) is uploaded, exactly once, and nothing else.
    write(v, "/small.txt", "a SMALL object");
    EXPECT_EQ(plannedTransfers(v), std::vector<std::string>{"upload /small.txt"});
    (*task)();
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    EXPECT_EQ(task->event->num_ops_total, 1u);
    EXPECT_EQ(v.bucket->history(keyOf(v, "/small.txt")).size(), 2u);
    EXPECT_EQ(v.bucket->history(keyOf(v, "/big.bin")).size(), 1u);
    EXPECT_EQ(plannedTransfers(v), std::vector<std::string>{});
}

// What a pass sends to the bucket, request by request, for the vault of one bucket whose catalogue is keyed by remote: the
// first pass, a pass with nothing to do, and one with an overwrite and a purge. The list is what 1.40.0 sent (recorded
// there), before migration 203, and since migration 212 one look more at the root in the first pass after a start, before
// anything is written (storage/BucketAhead.hpp).
TEST_F(SyncPassSchedulingDb, APassSendsTheRequestsItSentBeforeRemotes) {
    using Op = test_support::versioned::VersionedBucket::Op;
    const auto v = test_support::versioned::makeCloudVault(superUser, "sps", Versioning::Enabled, true);
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    // "PUT o/": the names of data objects and manifest segments differ from run to run, their folders don't.
    const auto pass = [&] {
        v.bucket->clearRequests();
        (*task)();
        EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
        std::vector<std::string> out;
        for (const auto& r : v.bucket->requests()) {
            static const std::map<Op, std::string> kNames{{Op::List, "LIST"}, {Op::Head, "HEAD"}, {Op::Get, "GET"},
                                                          {Op::Put, "PUT"}, {Op::Copy, "COPY"}, {Op::Delete, "DELETE"}};
            out.push_back(kNames.at(r.op) + " " + r.key.substr(0, r.key.rfind('/') + 1));
        }
        return out;
    };
    using Requests = std::vector<std::string>;

    write(v, "/a.txt", "alpha");
    EXPECT_EQ(pass(), (Requests{"GET .vaulthalla/", "GET .vaulthalla/", "LIST ", "PUT o/", "GET .vaulthalla/",
                                "PUT .vaulthalla/seg/", "PUT .vaulthalla/", "PUT .vaulthalla/", "LIST .vaulthalla/seg/"}));
    EXPECT_EQ(pass(), (Requests{"HEAD .vaulthalla/"}));
    write(v, "/b.txt", "bravo");
    EXPECT_EQ(pass(), (Requests{"HEAD .vaulthalla/", "PUT o/", "PUT .vaulthalla/seg/", "PUT .vaulthalla/"}));
    write(v, "/a.txt", "ALPHA");
    fs::Filesystem::remove(v.engine->vaultPathToFusePath("/b.txt"), superUser->id);
    test_support::versioned::trashTimeIsOver(v.id());
    EXPECT_EQ(pass(), (Requests{"DELETE o/", "PUT .vaulthalla/seg/", "PUT .vaulthalla/", "HEAD .vaulthalla/", "PUT o/",
                                "PUT .vaulthalla/seg/", "PUT .vaulthalla/"}));
}

// The index these production vaults have: rows written by the upload (CloudEngine::recordOwnUpload) and the
// baselines Baseline::afterUpload and noteInSync wrote, all unchanged since 1.25.0, here also rebuilt from a full
// LIST (hashless rows with the bucket's ETags, as `vh vault sync reconcile` or an empty index leaves them). Nothing
// is uploaded again.
TEST_F(SyncPassSchedulingDb, AMirroredVaultIndexedBy125ConvergesWithoutUploads) {
    const auto v = mirroredTransparentVault();
    for (int i = 0; i < 3; ++i) write(v, "/f" + std::to_string(i) + ".txt", "object " + std::to_string(i));
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    (*task)();
    ASSERT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    EXPECT_TRUE(plannedTransfers(v).empty());

    const auto listed = v.engine->onlyRemote().getGroupedFilesFromS3();
    ASSERT_EQ(listed.size(), 3u);
    std::vector<std::shared_ptr<fs::model::File>> rows;
    for (const auto& [_, f] : listed) {
        EXPECT_FALSE(f->content_hash) << "a LIST row has no content hash";
        rows.push_back(f);
    }
    db::query::sync::RemoteObjectIndex::replaceFromListObjects(remoteOf(v.id()), rows);
    EXPECT_EQ(plannedTransfers(v), std::vector<std::string>{});
    (*task)();
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    EXPECT_EQ(task->event->num_ops_total, 0u);
    for (int i = 0; i < 3; ++i) EXPECT_EQ(v.bucket->history(keyOf(v, "/f" + std::to_string(i) + ".txt")).size(), 1u);
}

// A stage that fails ends the pass: nothing after it runs.
TEST_F(SyncPassSchedulingDb, AStageThatFailsEndsThePass) {
    const auto v = vault();
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    task->startTask();
    bool later = false;
    const sync::Stage stages[] = {
        {"fails", [&] { task->handleError("stage failed (test)"); }},
        {"later", [&] { later = true; }},
    };
    task->runStages(stages);
    EXPECT_FALSE(later) << "a stage after a failed one ran";
    EXPECT_EQ(task->event->status, Status::ERROR);
    task->finishRun();
    EXPECT_FALSE(task->isRunning());
}

// The same through a real pass: initBins throws, so nothing is planned or uploaded, and the task is rescheduled.
TEST_F(SyncPassSchedulingDb, AFailedStageIsRescheduledWithoutRunningTheRest) {
    const auto v = vault();
    write(v, "/pending.txt", "waits for the next pass");
    sync::Cloud::setEventHooks({.baselineNeeded = [](uint32_t) -> bool { throw std::runtime_error("initBins failed (test)"); },
                                .baselineListed = {},
                                .indexFresh = {}});
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    const auto before = system_clock::now();
    (*task)();
    sync::Cloud::setEventHooks({});
    EXPECT_EQ(task->event->status, Status::ERROR);
    EXPECT_NE(task->event->error_message.find("initBins failed (test)"), std::string::npos) << task->event->error_message;
    expectRescheduled(task, before, intervalOf(v.engine));
    EXPECT_FALSE(indexed(v, "/pending.txt")) << "the sync stage ran after initBins failed";
}

// A request budget and a restricted remote stall the pass: rescheduled at the interval, not counted as a failure.
TEST_F(SyncPassSchedulingDb, StallsAreRescheduledAtTheInterval) {
    const auto v = vault();
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    const auto interval = intervalOf(v.engine);
    (*task)();
    ASSERT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;

    write(v, "/over-budget.txt", "one PUT too many");
    v.engine->remote_policy()->s3_request_budget.max_put_requests = 0;
    auto before = system_clock::now();
    (*task)();
    v.engine->remote_policy()->s3_request_budget.max_put_requests.reset();
    EXPECT_EQ(task->event->status, Status::STALLED) << task->event->error_message;
    EXPECT_NE(task->event->stall_reason.find("budget"), std::string::npos) << task->event->stall_reason;
    EXPECT_EQ(task->consecutiveFailures, 0u);
    expectRescheduled(task, before, interval);

    (void)storage::remote_access::set(remoteOf(v.id()), storage::remote_access::Mode::ReadOnly, std::string("test"),
                                      "system:test");
    before = system_clock::now();
    (*task)();
    (void)storage::remote_access::set(remoteOf(v.id()), storage::remote_access::Mode::Full, std::nullopt,
                                      "system:test");
    EXPECT_EQ(task->event->status, Status::STALLED);
    EXPECT_EQ(task->consecutiveFailures, 0u);
    expectRescheduled(task, before, interval);
}

// startTask throws (here: no statement is prepared on the pool's connections), after the task was marked running.
// It used to be dropped silently with runningFlag set, and every later trigger answered "already running".
TEST_F(SyncPassSchedulingDb, AThrowInStartTaskLeavesTheTaskRescheduledAndNotRunning) {
    const auto v = vault();
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    const auto saved = db::Transactions::dbPool_;
    struct Restore {
        std::shared_ptr<db::DBPool> pool;
        ~Restore() { db::Transactions::dbPool_ = pool; }
    } restore{saved};
    db::Transactions::dbPool_ = std::make_shared<db::DBPool>(2, std::chrono::seconds(5));

    const auto before = system_clock::now();
    EXPECT_NO_THROW((*task)());
    db::Transactions::dbPool_ = saved;
    EXPECT_EQ(task->event->status, Status::ERROR);
    EXPECT_EQ(task->consecutiveFailures, 1u);
    expectRescheduled(task, before, intervalOf(v.engine));
    EXPECT_FALSE(controller->passRunning(v.id())) << "the pass lease was released";

    (*task)();
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    EXPECT_EQ(task->consecutiveFailures, 0u);
}

TEST_F(SyncPassSchedulingDb, AFailedEventInsertLeavesTheLastPersistedEventInPlace) {
    const auto v = vault();
    v.engine->newSyncEvent();
    const auto persisted = v.engine->latestSyncEvent;
    ASSERT_TRUE(persisted);
    ASSERT_FALSE(persisted->run_uuid.empty());

    const auto saved = db::Transactions::dbPool_;
    struct Restore {
        std::shared_ptr<db::DBPool> pool;
        ~Restore() { db::Transactions::dbPool_ = pool; }
    } restore{saved};
    db::Transactions::dbPool_ = std::make_shared<db::DBPool>(2, std::chrono::seconds(5));
    EXPECT_THROW(v.engine->newSyncEvent(), std::exception);
    EXPECT_EQ(v.engine->latestSyncEvent, persisted);
}

// A failed final save leaves the task rescheduled. The next pass retries the save once and proceeds.
TEST_F(SyncPassSchedulingDb, AThrowInTheEventSaveNeitherDropsTheTaskNorPoisonsTheNextPass) {
    const auto v = vault();
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    task->startTask();
    ASSERT_TRUE(task->isRunning());
    ASSERT_EQ(task->event, v.engine->latestSyncEvent);
    task->event->run_uuid = "not-a-uuid";   // every upsert of this event fails

    const auto before = system_clock::now();
    EXPECT_NO_THROW(task->finishRun());
    expectRescheduled(task, before, intervalOf(v.engine));

    (*task)();
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    EXPECT_NE(task->event->run_uuid, "not-a-uuid");
}

// Only the vault's regular task is rescheduled: a scoped (event) pass runs once, an interrupted or replaced task
// leaves the queue to its successor, before it starts or mid-pass.
TEST_F(SyncPassSchedulingDb, ScopedAndInterruptedPassesAreNotRescheduled) {
    const auto v = vault();

    auto scope = std::make_shared<sync::model::PassScope>();
    scope->keys.insert(u8"/scoped.txt");
    std::atomic<int> finished{0};
    scope->on_finish = [&](bool, const std::string&) { ++finished; };
    const auto scoped = std::make_shared<sync::Cloud>(v.engine, scope);
    ASSERT_TRUE(controller->tryAcquirePass(v.id()));   // as runScoped does
    scoped->adoptPassLease();
    (*scoped)();
    EXPECT_EQ(finished.load(), 1);
    EXPECT_FALSE(scoped->isRunning());
    EXPECT_EQ(timesQueued(scoped), 0u);
    EXPECT_FALSE(controller->passRunning(v.id()));

    const auto replaced = std::make_shared<sync::Cloud>(v.engine);
    replaced->interrupt();
    (*replaced)();
    EXPECT_FALSE(replaced->isRunning());
    EXPECT_EQ(timesQueued(replaced), 0u);
    EXPECT_EQ(replaced->event->timestamp_begin, 0) << "an interrupted task never starts";

    const auto midPass = std::make_shared<sync::Cloud>(v.engine);
    sync::Cloud::setEventHooks({.baselineNeeded = [midPass](uint32_t) { midPass->interrupt(); return false; },
                                .baselineListed = {},
                                .indexFresh = {}});
    (*midPass)();
    sync::Cloud::setEventHooks({});
    EXPECT_TRUE(midPass->isInterrupted());
    EXPECT_FALSE(midPass->isRunning());
    EXPECT_EQ(timesQueued(midPass), 0u);
}

// Whoever puts a key right starts a sync next, and the fix for a wrong region does so itself.
TEST_F(SyncPassSchedulingDb, AChangedApiKeyIsTheOneTheNextPassHas) {
    const auto v = vault();
    const auto own = std::make_shared<sync::Controller>();
    runtime::Deps::setSyncController(own);
    own->refreshEngines();
    const auto keyOfTask = [&] {
        for (const auto& task : own->queuedTasks())
            if (task->remoteRef() == remoteOf(v.id())) return std::static_pointer_cast<storage::CloudEngine>(task->engine)->onlyRemote().apiKey();
        return std::shared_ptr<vault::model::APIKey>{};
    };
    ASSERT_TRUE(keyOfTask());
    (void)ops::api_keys::update(superUser, keyOfTask()->id, {.region = "eu-north-1"});
    runtime::Deps::setSyncController(controller);
    ASSERT_TRUE(keyOfTask());
    EXPECT_EQ(keyOfTask()->region, "eu-north-1");
}

// Whoever stops a pass: it is cancelled at that moment, says why, and keeps what it did. No failure, and no backing off.
TEST_F(SyncPassSchedulingDb, AStoppedPassIsCancelledWithWhatItDid) {
    using sync::StopReason;
    struct Case {
        const char* reason;
        std::function<void(const CloudVault&, sync::Local&)> stop;
    };
    const PoolSizing sizing({.syncWorkers = 2, .syncPasses = 0});
    const auto live = sync::progress::registry();
    const auto own = std::make_shared<sync::Controller>();
    for (const auto& [reason, stop] : {
             // On another engine of the vault than the pass has, as after a change of its settings.
             Case{"The bucket was paused.", [](const CloudVault& v, sync::Local&) {
                      const storage::CloudEngine now(std::static_pointer_cast<vault::model::S3Vault>(db::query::vault::Vault::getVault(v.id())));
                      now.remotes().front()->setState(vault::model::RemoteState::Paused);
                  }},
             Case{"The server was stopped.", [](const CloudVault&, sync::Local& pass) { pass.interrupt(StopReason::ServerStopped); }},
             Case{"Sync was turned off for this vault.", [&](const CloudVault& v, sync::Local&) {
                      v.engine->sync->enabled = false;
                      own->refreshEngines();
                  }},
         }) {
        SCOPED_TRACE(reason);
        std::shared_ptr<sync::Local> pass;
        const auto v = dozen([&](const CloudVault& vault) { stop(vault, *pass); });
        own->refreshEngines();
        for (const auto& task : own->queuedTasks())
            if (task->engine == v.engine) pass = task;
        ASSERT_TRUE(pass);

        (*pass)();
        v.bucket->beforePut = {};

        const auto run = lastRun(v);
        EXPECT_EQ(run.status, "cancelled") << run.error_message.value_or("") << run.stall_reason.value_or("");
        EXPECT_EQ(run.stall_reason, reason);
        EXPECT_FALSE(run.error_message || run.error_code);
        EXPECT_TRUE(run.ended_at);
        EXPECT_EQ(run.num_failed_ops, 0u) << "what was left failed at nothing";
        EXPECT_EQ(pass->consecutiveFailures, 0u);
        const auto sent = run.num_ops_total;
        EXPECT_GE(sent, 1u);
        EXPECT_LT(sent, kFiles);
        EXPECT_GT(run.bytes_up, 0u);

        const auto health = db::query::sync::Stats::getVaultSyncHealth(v.id());
        EXPECT_EQ(health->errorCount24h, 0u);
        EXPECT_EQ(health->failedOps24h, 0u);

        const auto shown = live->read(remoteOf(v.id())).last;
        ASSERT_TRUE(shown);
        EXPECT_EQ(shown->status, "cancelled");
        EXPECT_EQ(shown->reason, reason);
        EXPECT_EQ(shown->total.files, kFiles);
        EXPECT_EQ(shown->done.files, sent);
        EXPECT_EQ(shown->failed.files, 0u);

        // The next process knows as much, from the row.
        live->forget(v.id());
        ops::sync_status::restoreCutShort();
        const auto restored = live->read(remoteOf(v.id())).last;
        ASSERT_TRUE(restored);
        EXPECT_EQ(restored->run_uuid, shown->run_uuid);
        EXPECT_EQ(restored->status, "cancelled");
        EXPECT_EQ(restored->reason, reason);
        EXPECT_EQ(restored->total.files, kFiles);
        EXPECT_EQ(restored->total.bytes, shown->total.bytes);
        EXPECT_EQ(restored->done.files, sent);
        EXPECT_EQ(restored->done.bytes, run.bytes_up);
        EXPECT_EQ(restored->failed.files, 0u);
    }
}

// What was being sent at that moment is cut off, which is no error: one line for the run says how many, and nothing counts or shows
// them as failed. An upload that fails of something else in the same run does.
TEST_F(SyncPassSchedulingDb, WhatAStopCutsOffIsNoErrorAndARealFailureStaysOne) {
    const PoolSizing sizing({.syncWorkers = 3, .syncPasses = 0});
    for (const bool paused : {true, false}) {
        const std::string reason = paused ? "The bucket was paused." : "The server was stopped.";
        SCOPED_TRACE(reason);
        const auto v = vault();
        for (const auto* name : {"/one.bin", "/two.bin", "/broken.bin"}) write(v, name, std::string(6 * 1024 * 1024, name[1]));
        const auto pass = std::make_shared<sync::Cloud>(v.engine);
        std::latch sending(3);
        std::once_flag stop;
        v.bucket->beforePart = [&](const std::string& key, const int part) {
            if (part != 1) return;
            sending.arrive_and_wait();
            std::call_once(stop, [&] {
                if (paused) v.engine->onlyRemote().setState(vault::model::RemoteState::Paused);
                else pass->interrupt(sync::StopReason::ServerStopped);
            });
            if (key.ends_with("broken.bin")) throw diag::Error(diag::Code::S3AccessDenied, "HTTP 403 AccessDenied");
        };
        const SyncLog said;
        (*pass)();
        v.bucket->beforePart = {};

        const auto run = lastRun(v);
        EXPECT_EQ(run.status, "cancelled");
        EXPECT_EQ(run.stall_reason, reason);
        EXPECT_EQ(run.num_failed_ops, 1u);
        ASSERT_EQ(run.failed_operations.size(), 1u);
        EXPECT_EQ(run.failed_operations[0].count, 1u);
        EXPECT_EQ(run.failed_operations[0].failure.code, diag::Code::S3AccessDenied);
        const auto shown = sync::progress::registry()->read(remoteOf(v.id())).last;
        ASSERT_TRUE(shown);
        EXPECT_EQ(shown->failed.files, 1u);

        EXPECT_EQ(said.with("[error]").size(), 1u) << "the one that failed";
        EXPECT_EQ(said.with("2 upload(s) stopped: " + reason).size(), 1u);
        EXPECT_EQ(said.with("[info]", " stopped: ").size(), 1u);
        EXPECT_EQ(v.bucket->openUploads(), 0u) << "their parts were taken back";
        EXPECT_TRUE(left(v).empty());
    }
}

// Uploads nobody is at any more: one of a server that was killed, and one whose own abort the bucket didn't take. The next pass takes
// back exactly those, before it plans anything. Another writer's upload is none of its business.
TEST_F(SyncPassSchedulingDb, WhatAStoppedRunWasUploadingIsTakenBackByTheNextPass) {
    const auto v = vault();
    (void)v.bucket->initiateMultipartUpload("/somebody-elses.bin");
    abandon(v, "/killed.bin");
    v.bucket->failAfter(Op::Put, BucketFailure::Http503, 1);
    v.bucket->failNext(Op::Delete, BucketFailure::Transport);
    EXPECT_ANY_THROW(v.bucket->uploadLargeObject("/own.bin", std::vector<uint8_t>(10), 4, storage::s3::RequestOptions{}));
    ASSERT_EQ(v.bucket->openUploads(), 3u);
    ASSERT_EQ(left(v).size(), 2u);

    write(v, "/new.txt", "planned after them");
    std::size_t openAtThePlan = 0;
    v.bucket->beforePut = [&](const std::string&) { openAtThePlan = v.bucket->openUploads(); };
    const SyncLog said;
    const auto pass = std::make_shared<sync::Cloud>(v.engine);
    (*pass)();
    v.bucket->beforePut = {};
    EXPECT_EQ(pass->event->status, Status::SUCCESS) << pass->event->error_message;
    EXPECT_EQ(openAtThePlan, 1u);
    EXPECT_EQ(v.bucket->openUploads(), 1u) << "the one this server didn't record stays";
    EXPECT_TRUE(left(v).empty());
    EXPECT_EQ(pass->event->s3_delete_requests, 2u) << "counted as the requests they are";
    EXPECT_EQ(said.with("[info]", "2 unfinished upload(s) of a stopped run were cleared from the bucket").size(), 1u);

    (*pass)();
    EXPECT_EQ(said.with("unfinished upload").size(), 1u) << "nothing to clear, nothing to say";
}

// An abort the bucket refuses is tried again by the next pass, and never ends one. Neither does a budget that is used up.
TEST_F(SyncPassSchedulingDb, AnUploadThatCannotBeTakenBackWaitsForTheNextPass) {
    const auto v = vault();
    for (const auto* key : {"/a.bin", "/b.bin", "/c.bin"}) abandon(v, key);
    const auto pass = std::make_shared<sync::Cloud>(v.engine);
    const auto run = [&] {
        (*pass)();
        EXPECT_EQ(pass->event->status, Status::SUCCESS) << pass->event->error_message << pass->event->stall_reason;
        return left(v).size();
    };
    auto& most = v.engine->remote_policy()->s3_request_budget.max_delete_requests;
    const auto before = most;

    most = 0;
    EXPECT_EQ(run(), 3u);
    most = 2;
    EXPECT_EQ(run(), 2u) << "half of the pass's deletions";
    most = before;
    v.bucket->failNext(Op::Delete, BucketFailure::Http503);
    const SyncLog said;
    EXPECT_EQ(run(), 1u);
    EXPECT_EQ(said.with("[warning]", "1 unfinished upload(s) of a stopped run could not be cleared").size(), 1u);
    EXPECT_EQ(run(), 0u);
    EXPECT_EQ(v.bucket->openUploads(), 0u);
}

// A remote that was given another bucket has no such upload there, and what the old one has is not asked for with the new one's name.
TEST_F(SyncPassSchedulingDb, AnUploadToTheBucketItHadBeforeIsLeftAlone) {
    const auto v = vault();
    db::query::sync::OpenUpload::add(remoteOf(v.id()), "the-one-before", {.object_key = "/a.bin", .upload_id = "u", .server_run = "before"});
    const auto pass = std::make_shared<sync::Cloud>(v.engine);
    (*pass)();
    EXPECT_EQ(pass->event->s3_delete_requests, 0u);
    EXPECT_EQ(db::query::sync::OpenUpload::list(remoteOf(v.id()), "the-one-before").size(), 1u);
}

// A second pass that starts while the first still uploads leaves that upload alone, and the first completes it.
TEST_F(SyncPassSchedulingDb, AnUploadInProgressIsLeftAloneByAnotherPass) {
    const PoolSizing sizing({.syncWorkers = 2, .syncPasses = 0});
    const auto v = vault();
    write(v, "/tape.bin", std::string(6 * 1024 * 1024, 't'));
    abandon(v, "/killed.bin");
    std::shared_ptr<sync::Cloud> second;
    std::size_t recorded = 0, openAfter = 0;
    v.bucket->beforePart = [&](const std::string&, int) {
        if (second) return;
        abandon(v, "/killed-too.bin");
        recorded = left(v).size();
        second = std::make_shared<sync::Cloud>(v.engine, std::make_shared<sync::model::PassScope>());   // plans nothing of its own
        (*second)();
        openAfter = v.bucket->openUploads();
    };
    const auto first = std::make_shared<sync::Cloud>(v.engine);
    (*first)();
    v.bucket->beforePart = {};

    ASSERT_TRUE(second);
    EXPECT_EQ(second->event->status, Status::SUCCESS) << second->event->error_message;
    EXPECT_EQ(recorded, 2u) << "the first pass's own, and the one left behind since";
    EXPECT_EQ(openAfter, 1u);
    EXPECT_EQ(first->event->status, Status::SUCCESS) << first->event->error_message;
    EXPECT_TRUE(v.bucket->current("tape.bin"));
    EXPECT_EQ(v.bucket->openUploads(), 0u);
    EXPECT_TRUE(left(v).empty());
}

// The record of a run nobody ended (kill -9) has what its last heartbeat stored.
TEST_F(SyncPassSchedulingDb, ARunCutShortKeepsWhatItHadDone) {
    const PoolSizing sizing({.syncWorkers = 2, .syncPasses = 0});
    sync::Cloud::setBeatForTesting(std::chrono::milliseconds(0));
    std::atomic<int> started{0};
    std::optional<db::query::sync::Event::Run> closed;
    std::vector<db::query::sync::Event::CutShort> known;
    const auto v = vault();
    for (uint64_t i = 0; i < kFiles; ++i) write(v, "/" + std::to_string(i) + ".txt", "twelve bytes");
    v.bucket->beforePut = [&](const std::string&) {
        if (++started != static_cast<int>(kFiles)) return;
        const auto until = std::chrono::steady_clock::now() + seconds(5);
        while (lastRun(v).bytes_up == 0 && std::chrono::steady_clock::now() < until) std::this_thread::yield();
        db::query::sync::Event::closeInterrupted();   // as the next start does
        closed = lastRun(v);
        known = db::query::sync::Event::cutShort();
    };
    const auto pass = std::make_shared<sync::Cloud>(v.engine);
    (*pass)();
    v.bucket->beforePut = {};

    ASSERT_TRUE(closed);
    EXPECT_EQ(closed->status, "cancelled");
    EXPECT_EQ(closed->stall_reason, db::query::sync::Event::kServerStopped);
    EXPECT_GT(closed->bytes_up, 0u);
    EXPECT_GE(closed->num_ops_total, 1u);
    EXPECT_LT(closed->num_ops_total, kFiles);
    EXPECT_EQ(closed->num_failed_ops, 0u) << "what waits or runs is no failure";
    const auto it = std::ranges::find(known, v.id(), [](const auto& run) { return run.remote.vault_id; });
    ASSERT_NE(it, known.end());
    EXPECT_EQ(it->files_planned, kFiles);
    EXPECT_GE(it->files, closed->num_ops_total);
    EXPECT_LT(it->files, kFiles);

    // Its own end counts as it always did.
    EXPECT_EQ(pass->event->status, Status::SUCCESS) << pass->event->error_message;
    EXPECT_EQ(lastRun(v).num_ops_total, kFiles);
    EXPECT_TRUE(std::ranges::none_of(db::query::sync::Event::cutShort(), [&](const auto& run) { return run.remote.vault_id == v.id(); }));
}

// The server's own stop: the passes the controller handed out end by themselves, and it hands out no more.
TEST_F(SyncPassSchedulingDb, StoppingTheServerEndsTheRunningPasses) {
    const PoolSizing sizing({.syncWorkers = 2, .syncPasses = 0});
    const auto before = runtime::Deps::get().syncController;
    const auto own = std::make_shared<sync::Controller>();
    runtime::Deps::setSyncController(own);
    std::promise<void> under, go;
    const auto wait = go.get_future().share();
    const auto v = dozen([&](const CloudVault&) {
        under.set_value();
        wait.wait();
    });
    own->start();
    (void)own->runNow(v.id());
    const bool ran = under.get_future().wait_for(seconds(10)) == std::future_status::ready;
    own->stopPasses();
    go.set_value();
    const auto until = std::chrono::steady_clock::now() + seconds(10);
    while (own->passRunning(v.id()) && std::chrono::steady_clock::now() < until) std::this_thread::yield();
    own->stop();
    (void)ThreadPoolManager::instance().syncPassPool()->waitIdle(std::chrono::steady_clock::now() + seconds(10));
    runtime::Deps::setSyncController(before);
    v.bucket->beforePut = {};

    ASSERT_TRUE(ran);
    const auto run = lastRun(v);
    EXPECT_EQ(run.status, "cancelled");
    EXPECT_EQ(run.stall_reason, "The server was stopped.");
    EXPECT_LT(run.num_ops_total, kFiles);
    EXPECT_TRUE(own->queuedTasks().empty());
}

// sync::Local (a local vault's pass) runs under the same guard.
TEST_F(SyncPassSchedulingDb, ALocalVaultPassIsRescheduled) {
    const auto engine = localEngine();
    ASSERT_TRUE(engine) << "the seed has a local vault";
    const auto task = std::make_shared<sync::Local>(engine);
    const auto before = system_clock::now();
    (*task)();
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message;
    expectRescheduled(task, before, intervalOf(engine));
    EXPECT_GE(engine->sync->last_sync_at, system_clock::to_time_t(before)) << "the engine's copy follows the sync table";
    EXPECT_GE(engine->sync->last_success_at, system_clock::to_time_t(before));
}

// "value "2862478462" is out of range for type integer": COALESCE($n, 0) made every counter an integer parameter.
TEST_F(SyncPassSchedulingDb, ByteCountsAbove2GiBAreStored) {
    const auto v = vault();
    auto event = std::make_shared<sync::model::Event>();
    event->vault_id = v.id();
    event->timestamp_begin = std::time(nullptr);
    db::query::sync::Event::create(event);

    event->status = Status::SUCCESS;
    event->timestamp_end = std::time(nullptr);
    event->bytes_up = 2'862'478'462ULL;
    event->bytes_down = 5'000'000'000ULL;
    event->num_ops_total = 3'000'000'000ULL;
    event->s3_downloaded_bytes = 6'000'000'000ULL;
    event->s3_estimated_body_download_bytes = 7'000'000'000ULL;
    event->s3_estimated_upload_bytes = 8'000'000'000ULL;
    event->s3_archive_downloads_skipped = 4'294'967'296ULL;
    auto& up = event->getOrCreateThroughput(sync::model::Throughput::Metric::UPLOAD);
    up.size_bytes = 9'000'000'000ULL;
    up.num_ops = 3'000'000'000ULL;
    up.failed_ops = 2'500'000'000ULL;
    up.duration_ms = 4'000'000'000ULL;
    ASSERT_NO_THROW(db::query::sync::Event::upsert(event));

    const auto stored = db::query::sync::Event::getLatest(v.id());
    ASSERT_TRUE(stored);
    EXPECT_EQ(stored->run_uuid, event->run_uuid);
    EXPECT_EQ(stored->bytes_up, 2'862'478'462ULL);
    EXPECT_EQ(stored->bytes_down, 5'000'000'000ULL);
    EXPECT_EQ(stored->num_ops_total, 3'000'000'000ULL);
    EXPECT_EQ(stored->s3_downloaded_bytes, 6'000'000'000ULL);
    EXPECT_EQ(stored->s3_estimated_body_download_bytes, 7'000'000'000ULL);
    EXPECT_EQ(stored->s3_estimated_upload_bytes, 8'000'000'000ULL);
    EXPECT_EQ(stored->s3_archive_downloads_skipped, 4'294'967'296ULL);
    const auto it = std::ranges::find_if(stored->throughputs, [](const auto& t) {
        return t && t->metric_type == sync::model::Throughput::Metric::UPLOAD;
    });
    ASSERT_NE(it, stored->throughputs.end());
    EXPECT_EQ((*it)->size_bytes, 9'000'000'000ULL);
    EXPECT_EQ((*it)->num_ops, 3'000'000'000ULL);
    EXPECT_EQ((*it)->failed_ops, 2'500'000'000ULL);
    EXPECT_EQ((*it)->duration_ms, 4'000'000'000ULL);
}

// database.pool_size was parsed and then ignored: every install got 4 connections.
TEST_F(SyncPassSchedulingDb, PoolSizeFromTheConfigReachesThePool) {
    const vh::test::TempDir dir("vh_sps_config");
    const auto path = dir.path() / "config.yaml";
    std::ofstream(path) << "database:\n  pool_size: 7\n";
    const auto cfg = config::loadConfig(path.string());
    ASSERT_EQ(cfg.database.pool_size, 7);

    const auto defaults = dir.path() / "defaults.yaml";
    std::ofstream(defaults) << "database:\n  host: localhost\n";
    EXPECT_EQ(config::loadConfig(defaults.string()).database.pool_size, 24);

    const auto saved = db::Transactions::dbPool_;
    struct Restore {
        std::shared_ptr<db::DBPool> pool;
        ~Restore() { db::Transactions::dbPool_ = pool; }
    } restore{saved};
    db::Transactions::initFromConfig(cfg.database.pool_size);
    ASSERT_TRUE(db::Transactions::dbPool_);
    EXPECT_NE(db::Transactions::dbPool_, saved);
    EXPECT_EQ(db::Transactions::dbPool_->stats().size, 7u);
    db::Transactions::initFromConfig(0);
    EXPECT_EQ(db::Transactions::dbPool_->stats().size, db::DBPool::kMinPoolSize);
}

// A listing reads every row's parent chain in its own transaction: with one pooled connection it completes (it used
// to wait for a second connection while holding the only one, until the acquire timeout).
TEST_F(SyncPassSchedulingDb, ListingsHoldOneConnection) {
    const auto v = vault();
    ASSERT_EQ(fs::Filesystem::mkdir({.path = v.engine->vaultPathToFusePath("/d1"), .engine = v.engine, .user = superUser}), 0);
    ASSERT_EQ(fs::Filesystem::mkdir({.path = v.engine->vaultPathToFusePath("/d1/d2"), .engine = v.engine, .user = superUser}), 0);
    write(v, "/d1/one.txt", "one");
    write(v, "/d1/d2/two.txt", "two");
    write(v, "/d1/d2/three.txt", "three");
    const auto d1 = db::query::fs::Directory::getDirectoryIdByPath(v.id(), "/d1");
    ASSERT_TRUE(d1);

    const auto saved = db::Transactions::dbPool_;
    struct Restore {
        std::shared_ptr<db::DBPool> pool;
        ~Restore() { db::Transactions::dbPool_ = pool; }
    } restore{saved};
    const auto one = std::make_shared<db::DBPool>(1, std::chrono::seconds(3));
    one->initPreparedStatements();
    db::Transactions::dbPool_ = one;

    std::vector<std::shared_ptr<fs::model::File>> files;
    ASSERT_NO_THROW(files = db::query::fs::File::listFilesInDir(v.id()));
    EXPECT_EQ(files.size(), 3u);
    for (const auto& f : files) EXPECT_EQ(f->fuse_path.filename(), f->path.filename()) << f->path;
    EXPECT_NO_THROW((void)db::query::fs::File::getAllFiles(v.id()));
    EXPECT_NO_THROW((void)db::query::fs::Directory::listDirectoriesInDir(*d1, true));
    EXPECT_NO_THROW((void)db::query::fs::Entry::listDir(*d1, true));
    std::vector<std::shared_ptr<fs::model::Entry>> subtree;
    EXPECT_NO_THROW(subtree = db::query::fs::Entry::listSubtree(*d1));
    EXPECT_EQ(subtree.size(), 4u) << "d2 and the three files";
    EXPECT_EQ(one->stats().acquireTimeouts, 0u);
}

// The production hang end to end: seven S3 vaults with files to upload and the seeded local vault, all due at once,
// run by a started sync::Controller with the sync pool of 1.25.0 on a 12-core host (6 workers) for the operations
// and 4 pass threads, over this suite's 4 database connections. Every pass finishes.
TEST_F(SyncPassSchedulingDb, SevenVaultsDueTogetherAllSyncThroughTheController) {
    const PoolSizing sizing({.syncWorkers = 6, .syncPasses = 0});
    std::vector<CloudVault> vaults;
    for (int i = 0; i < 7; ++i) {
        vaults.push_back(vault());
        for (int f = 0; f < 3; ++f) write(vaults.back(), "/f" + std::to_string(f) + ".txt", "file " + std::to_string(f));
    }

    const auto running = std::make_shared<sync::Controller>();
    runtime::Deps::setSyncController(running);
    running->start();
    struct Stop {
        std::shared_ptr<sync::Controller> running;
        ~Stop() {
            running->stop();
            (void)ThreadPoolManager::instance().syncPassPool()->waitIdle(std::chrono::steady_clock::now() + seconds(60));
            runtime::Deps::setSyncController(controller);
        }
    } stop{running};

    const auto synced = [&](const CloudVault& v) {
        const auto latest = db::query::sync::Event::getLatest(v.id());
        return latest && latest->status == Status::SUCCESS &&
               db::query::sync::RemoteObjectIndex::listFiles(remoteOf(v.id())).size() == 3;
    };
    const bool all = waitUntil([&] { return std::ranges::all_of(vaults, synced); }, std::chrono::seconds(240));
    for (const auto& v : vaults) {
        const auto latest = db::query::sync::Event::getLatest(v.id());
        EXPECT_TRUE(synced(v)) << "vault " << v.id() << ": "
                               << (latest ? std::string(sync::model::Event::toString(latest->status)) + " " +
                                                latest->error_message
                                          : std::string("no sync event"));
    }
    EXPECT_TRUE(all);
}

}
