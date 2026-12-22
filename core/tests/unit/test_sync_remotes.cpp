// One engine, several remotes (design/storage/several-buckets.md, "Engine" and "Sync pass and jobs"): the lease a pass
// takes, what a pass of one remote touches, and the order content is read in. No vault can have two remotes outside this
// suite: its tests drop vault_remote_one_per_vault from the suite's own schema.

#include "../helpers/db_suite.hpp"
#include "../helpers/versioned_bucket.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Remote.hpp"
#include "storage/RemoteAccess.hpp"
#include "sync/Cloud.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <vl/vaultfmt/manifest/Session.hpp>

#include <gtest/gtest.h>
#include <pqxx/pqxx>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_sync_remotes {

using sync::Controller;
using test_support::versioned::CloudVault;
using test_support::versioned::VersionedBucket;
using test_support::versioned::Versioning;
using vault::model::RemoteRef;
using PassStart = Controller::PassStart;

class PassLeases : public ::testing::Test {
protected:
    static constexpr uint32_t kVault = 41;
    static constexpr RemoteRef kA{.vault_id = kVault, .id = 1};
    static constexpr RemoteRef kB{.vault_id = kVault, .id = 2};

    Controller::Clock::time_point now{};
    Controller controller{[this] { return now; }};
};

TEST_F(PassLeases, RemotePassesRunBesideEachOtherAndNeverBesideTheExclusiveLease) {
    ASSERT_TRUE(controller.tryAcquirePass(kA));
    EXPECT_FALSE(controller.tryAcquirePass(kA)) << "one pass per remote";
    EXPECT_TRUE(controller.tryAcquirePass(kB));
    EXPECT_FALSE(controller.tryAcquirePass(kVault)) << "two passes run";
    controller.releasePass(kA);
    EXPECT_FALSE(controller.tryAcquirePass(kVault)) << "one still does";
    EXPECT_TRUE(controller.passRunning(kVault));
    controller.releasePass(kB);
    EXPECT_FALSE(controller.passRunning(kVault));

    ASSERT_TRUE(controller.tryAcquirePass(kVault));
    EXPECT_FALSE(controller.tryAcquirePass(kA));
    EXPECT_EQ(controller.startPass(kB), PassStart::Busy);
    EXPECT_FALSE(controller.tryAcquirePass(kVault));
    controller.releasePass(kVault);
    EXPECT_TRUE(controller.tryAcquirePass(kB));
}

// Remote passes that overlap for ever would keep an exclusive caller out for ever.
TEST_F(PassLeases, ARefusedExclusiveCallerKeepsFurtherPassesFromStartingBesideARunningOne) {
    ASSERT_TRUE(controller.tryAcquirePass(kA));
    ASSERT_FALSE(controller.tryAcquirePass(kVault));
    EXPECT_FALSE(controller.tryAcquirePass(kB));
    EXPECT_EQ(controller.startPass(kB), PassStart::Busy);
    controller.releasePass(kA);
    EXPECT_TRUE(controller.tryAcquirePass(kVault)) << "the vault ran out of passes";
    controller.releasePass(kVault);

    // Served: nothing is held back any more.
    ASSERT_TRUE(controller.tryAcquirePass(kA));
    EXPECT_TRUE(controller.tryAcquirePass(kB));
    controller.releasePass(kB);

    // A caller that gave up holds passes back only so long.
    ASSERT_FALSE(controller.tryAcquirePass(kVault));
    now += Controller::kExclusiveWaitBound;
    EXPECT_TRUE(controller.tryAcquirePass(kB));
}

TEST_F(PassLeases, TheVaultsMaintenanceRunsAloneAndOncePerRoundOfItsRemotes) {
    ASSERT_EQ(controller.startPass(kA), PassStart::Maintenance);
    EXPECT_EQ(controller.startPass(kB), PassStart::Busy) << "nothing runs beside maintenance";
    controller.sharePass(kA);
    EXPECT_EQ(controller.startPass(kA), PassStart::Busy);
    controller.releasePass(kA);

    EXPECT_EQ(controller.startPass(kB), PassStart::Remote) << "A's pass did it for this round";
    EXPECT_EQ(controller.startPass(kA), PassStart::Remote) << "due again, but B's pass runs: left due";
    controller.releasePass(kA);
    controller.releasePass(kB);
    EXPECT_EQ(controller.startPass(kB), PassStart::Maintenance) << "whoever finds the vault idle does it";
    controller.releasePass(kVault);

    // A pass that ended before its maintenance did (skipped, failed) leaves it due.
    EXPECT_EQ(controller.startPass(kA), PassStart::Maintenance);
    controller.sharePass(kA);
    controller.releasePass(kA);
}

TEST_F(PassLeases, WithOneRemoteEveryPassMaintains) {
    for (int pass = 0; pass < 3; ++pass) {
        ASSERT_EQ(controller.startPass(kA), PassStart::Maintenance) << pass;
        controller.sharePass(kA);
        controller.releasePass(kA);
    }
}

class SyncRemotesDb : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_sync_remotes")) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        concurrency::ThreadPoolManager::instance().init();
        previousController = runtime::Deps::get().syncController;
        runtime::Deps::setSyncController(std::make_shared<Controller>());
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        runtime::Deps::setSyncController(previousController);
        concurrency::ThreadPoolManager::instance().shutdown();
        tearDownDbSuite();
    }

    // Making a vault needs the index (Remote::bind).
    void TearDown() override {
        if (IsSkipped()) return;
        db::Transactions::exec("test_sync_remotes::allowOne", [](pqxx::work& txn) {
            for (const auto& extra : txn.exec("SELECT vault_id, max(id) AS id FROM vault_remote GROUP BY vault_id "
                                              "HAVING count(*) > 1"))
                db::query::vault::Remote::remove(txn, {.vault_id = extra["vault_id"].as<uint32_t>(),
                                                       .id = extra["id"].as<uint32_t>()});
            txn.exec("CREATE UNIQUE INDEX IF NOT EXISTS vault_remote_one_per_vault ON vault_remote (vault_id)");
        });
    }

    inline static std::shared_ptr<Controller> previousController;

    struct TwoRemotes {
        CloudVault first;                              // the engine the storage manager has: what files are written through
        std::shared_ptr<storage::CloudEngine> engine;  // of the same vault, with both remotes
        std::shared_ptr<VersionedBucket> a, b;

        [[nodiscard]] uint32_t id() const { return engine->vault->id; }
        [[nodiscard]] const storage::Remote& remoteA() const { return *engine->remotes()[0]; }
        [[nodiscard]] const storage::Remote& remoteB() const { return *engine->remotes()[1]; }
    };

    static TwoRemotes twoRemotes() {
        TwoRemotes t;
        t.first = test_support::versioned::makeCloudVault(superUser, "sr", Versioning::Enabled, true);
        t.a = t.first.bucket;
        const auto bucketName = t.first.bucketName + "-b";
        db::Transactions::exec("test_sync_remotes::second", [&](pqxx::work& txn) {
            txn.exec("DROP INDEX vault_remote_one_per_vault");
            txn.exec("INSERT INTO vault_remote (vault_id, api_key_id, bucket) "
                     "SELECT vault_id, api_key_id, $2 FROM vault_remote WHERE vault_id = $1",
                     pqxx::params{t.first.id(), bucketName});
        });
        t.b = std::make_shared<VersionedBucket>(Versioning::Enabled, bucketName);
        t.engine = std::make_shared<storage::CloudEngine>(
            std::static_pointer_cast<vault::model::S3Vault>(db::query::vault::Vault::getVault(t.first.id())),
            std::vector<std::shared_ptr<storage::s3::Controller>>{t.a, t.b});
        t.engine->setRemoteFetchGate([](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
            return std::unique_ptr<storage::RemoteFetchReservation>{};
        });
        t.engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Sync;
        return t;
    }

    static void write(const TwoRemotes& t, const std::string& path, const std::string& text) {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = t.first.engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = t.first.engine,
                                          .user = superUser, .overwrite = true});
    }

    static std::shared_ptr<fs::model::File> row(const TwoRemotes& t, const std::string& path) {
        return db::query::fs::File::getFileByPath(t.id(), path);
    }

    // The regular pass of one remote; its event.
    static std::shared_ptr<sync::model::Event> pass(const TwoRemotes& t, const storage::Remote& remote) {
        const auto task = std::make_shared<sync::Cloud>(t.engine, remote);
        (*task)();
        EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS)
            << task->event->error_message << task->event->stall_reason;
        EXPECT_EQ(task->event->remote_id, std::optional(remote.ref().id));
        return task->event;
    }

    // Everything recorded about one bucket that a pass writes: its object index and its place in the manifest chain.
    struct Recorded {
        std::set<std::string> index;
        std::optional<std::pair<uint64_t, std::string>> root;
        bool operator==(const Recorded&) const = default;
    };
    static Recorded recorded(const storage::Remote& remote) {
        Recorded r;
        for (const auto& f : db::query::sync::RemoteObjectIndex::listFiles(remote.ref()))
            r.index.insert(f->path.string() + " " + f->encryption_iv);
        const auto state = db::query::sync::Manifest::state(remote.ref());
        if (state.epoch && state.root_sha256) r.root = std::pair(*state.epoch, *state.root_sha256);
        return r;
    }
};

TEST_F(SyncRemotesDb, EachPassTouchesOnlyItsRemotesIndexManifestAndEvent) {
    const auto t = twoRemotes();
    ASSERT_EQ(t.engine->remotes().size(), 2u);
    EXPECT_THROW((void)t.engine->onlyRemote(), std::runtime_error) << "there is no default remote";
    EXPECT_EQ(&t.engine->remote(t.remoteB().ref().id), &t.remoteB());
    write(t, "/a.txt", "alpha");
    const auto key = t.engine->objectKeyOf(*row(t, "/a.txt"));

    const auto first = pass(t, t.remoteA());
    EXPECT_TRUE(t.a->current(key));
    EXPECT_TRUE(t.b->requests().empty()) << "A's pass asked nothing of B";
    const auto a = recorded(t.remoteA());
    EXPECT_EQ(a.index.size(), 1u);
    ASSERT_TRUE(a.root);
    EXPECT_EQ(recorded(t.remoteB()), Recorded{});

    t.a->clearRequests();
    const auto second = pass(t, t.remoteB());
    ASSERT_TRUE(t.b->current(key));
    EXPECT_EQ(t.b->current(key)->body, t.a->current(key)->body) << "the same sealed bytes";
    EXPECT_TRUE(t.a->requests().empty()) << "B's pass asked nothing of A";
    EXPECT_EQ(recorded(t.remoteA()), a);
    const auto b = recorded(t.remoteB());
    EXPECT_EQ(b.index, a.index);
    ASSERT_TRUE(b.root);
    EXPECT_NE(b.root->second, a.root->second) << "a chain of its own";

    EXPECT_NE(first->id, second->id);
    EXPECT_EQ(first->s3_put_requests, second->s3_put_requests);

    // Nothing is left to do in either.
    EXPECT_EQ(pass(t, t.remoteA())->s3_put_requests, 0u);
    EXPECT_EQ(pass(t, t.remoteB())->s3_put_requests, 0u);
}

// The trash is the vault's: the pass that does the maintenance deletes the object from every bucket and publishes each.
TEST_F(SyncRemotesDb, ATrashedFileIsDoneWhenEveryRemoteDeletedAndPublished) {
    const auto t = twoRemotes();
    write(t, "/gone.txt", "soon");
    write(t, "/kept.txt", "stays");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto key = t.engine->objectKeyOf(*row(t, "/gone.txt"));
    fs::Filesystem::remove(t.first.engine->vaultPathToFusePath("/gone.txt"), superUser->id);
    const auto waiting = [&] { return db::query::fs::File::listTrashedFiles(t.id()).size(); };
    ASSERT_EQ(waiting(), 1u);
    const auto before = recorded(t.remoteB());

    t.b->refuseDeletes = true;
    const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteA());
    (*task)();
    EXPECT_EQ(waiting(), 1u) << "B still has the object";
    EXPECT_EQ(recorded(t.remoteB()).root, before.root);

    t.b->refuseDeletes = false;
    (void)pass(t, t.remoteA());   // B had no pass since: the round's maintenance is A's again
    EXPECT_FALSE(t.a->current(key));
    EXPECT_FALSE(t.b->current(key));
    EXPECT_EQ(waiting(), 0u);
    EXPECT_EQ(recorded(t.remoteA()).index, recorded(t.remoteB()).index);
    EXPECT_NE(recorded(t.remoteB()).root, before.root) << "published by both";
}

TEST_F(SyncRemotesDb, AReadTakesTheNextRemoteWhenOneFailsAndRemembersWhichFailed) {
    const auto t = twoRemotes();
    write(t, "/a.txt", "alpha");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto file = row(t, "/a.txt");
    const auto backing = file->backing_path;
    const auto withoutLocalCopy = [&] {
        std::filesystem::remove(backing);
        t.a->resetCounters();
        t.b->resetCounters();
    };

    withoutLocalCopy();
    t.a->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Http503, 100);
    EXPECT_TRUE(std::filesystem::exists(t.engine->hydrate(file)->backing_path));
    EXPECT_GT(t.b->counters().body_gets, 0u);
    t.a->clearFailures();

    // The backoff is A's for this file, not the file's: A is left alone, B still serves.
    withoutLocalCopy();
    EXPECT_NO_THROW((void)t.engine->hydrate(file));
    EXPECT_EQ(t.a->counters().get + t.a->counters().head, 0u);
    EXPECT_GT(t.b->counters().body_gets, 0u);

    // A remote the access gate closes is not a candidate.
    withoutLocalCopy();
    (void)storage::remote_access::set(t.remoteB().ref(), storage::remote_access::Mode::None, std::nullopt, "system:test");
    EXPECT_THROW((void)t.engine->hydrate(file), std::exception) << "A failed a moment ago";
    EXPECT_EQ(t.b->counters().get + t.b->counters().head, 0u);
    (void)storage::remote_access::set(t.remoteB().ref(), storage::remote_access::Mode::Full, std::nullopt, "system:test");
}

// The order and the outcome, without a vault: the first remote that answers, else the first one's failure.
TEST(ReadFrom, TriesTheRemotesInOrder) {
    const storage::CloudEngine engine;
    const storage::Remote a(engine, 0), b(engine, 1);
    const std::vector<const storage::Remote*> both{&a, &b};
    std::vector<const storage::Remote*> asked;
    const auto read = [&](const std::set<const storage::Remote*>& failing) {
        asked.clear();
        return storage::readFrom(both, [&](const storage::Remote& remote) {
            asked.push_back(&remote);
            if (failing.contains(&remote)) throw std::runtime_error(&remote == &a ? "a is down" : "b is down");
            return &remote;
        });
    };
    EXPECT_EQ(read({}), &a);
    EXPECT_EQ(asked, (std::vector<const storage::Remote*>{&a}));
    EXPECT_EQ(read({&a}), &b);
    EXPECT_EQ(asked, both);
    try {
        (void)read({&a, &b});
        FAIL() << "neither could be read";
    } catch (const std::runtime_error& e) {
        EXPECT_STREQ(e.what(), "a is down");
    }
}

}
