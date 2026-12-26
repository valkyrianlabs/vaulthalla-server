// One vault, several remotes (design/storage/several-buckets.md): the lease a pass takes, what a pass of one remote
// touches, how a bucket gets what it lacks, which bucket content is read from and when a file counts as archived, the
// trash, and what refuses such a vault. Bucket A is AWS-like (conditional PUTs, archive classes), bucket B Backblaze-like
// (no conditional PUTs, a version log).

#include "../helpers/db_suite.hpp"
#include "../helpers/versioned_bucket.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "crypto/util/encrypt.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/File.hpp"
#include "fs/tree_apply/TreeApply.hpp"
#include "fuse/WorkingCopies.hpp"
#include "ops/Error.hpp"
#include "ops/ReadGrants.hpp"
#include "ops/Recovery.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/Upstream.hpp"
#include "ops/VaultLayout.hpp"
#include "ops/VaultRemote.hpp"
#include "ops/Vaults.hpp"
#include "recovery/Store.hpp"
#include "recovery/provider/Restore.hpp"
#include "recovery/provider/Versions.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/ETagProof.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "storage/s3/Capability.hpp"
#include "sync/Cloud.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Scope.hpp"
#include "sync/model/ScopedOp.hpp"
#include "sync/tasks/Upload.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/Remotes.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <vl/keykit/kev1.hpp>
#include <vl/keykit/seed.hpp>
#include <vl/keykit/uid.hpp>
#include <vl/vaultfmt/manifest/Session.hpp>

#include <fcntl.h>
#include <gtest/gtest.h>
#include <pqxx/pqxx>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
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

    inline static std::shared_ptr<Controller> previousController;

    struct TwoRemotes {
        CloudVault first;                              // the engine the storage manager has: what files are written through
        std::shared_ptr<storage::CloudEngine> engine;  // of the same vault, with both remotes
        std::shared_ptr<VersionedBucket> a, b;

        // The engine as a restart would build it: the remotes as the database has them now.
        void load() {
            engine = std::make_shared<storage::CloudEngine>(
                std::static_pointer_cast<vault::model::S3Vault>(db::query::vault::Vault::getVault(first.id())),
                std::vector<std::shared_ptr<storage::s3::Controller>>{a, b});
            engine->setRemoteFetchGate([](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
                return std::unique_ptr<storage::RemoteFetchReservation>{};
            });
            engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Sync;
            engine->setDownloadPriceForTesting([](const storage::Remote&) { return std::optional<double>{}; });
        }

        [[nodiscard]] uint32_t id() const { return engine->vault->id; }
        [[nodiscard]] const storage::Remote& remoteA() const { return *engine->remotes()[0]; }
        [[nodiscard]] const storage::Remote& remoteB() const { return *engine->remotes()[1]; }
    };

    struct Setup {
        std::optional<std::string> tierA{};                                           // the storage tier of bucket A
        vault::model::RemoteState stateB = vault::model::RemoteState::Active;
    };

    static vault::model::VaultRemote remoteRow(const uint32_t keyId, const std::string& bucket,
                                               const vault::model::RemoteState state = vault::model::RemoteState::Active) {
        vault::model::VaultRemote r;
        r.api_key_id = keyId;
        r.bucket = bucket;
        r.state = state;
        return r;
    }

    static TwoRemotes twoRemotes() { return twoRemotes(Setup{}); }
    static TwoRemotes twoRemotes(const Setup& setup) {
        TwoRemotes t;
        t.first = test_support::versioned::makeCloudVault(superUser, "sr", Versioning::Enabled, true);
        t.a = t.first.bucket;
        auto key = std::make_shared<vault::model::APIKey>(
            superUser->id, "sr_b2_" + vh::test::uniqueTag('c'), vault::model::S3Provider::BackblazeB2,
            "0044testkeyid0000000000", "K004secret-value-000000000000000", "us-west-004", "https://s3.us-west-004.backblazeb2.com");
        const auto keyId = runtime::Deps::get().apiKeyManager->addAPIKey(key);
        const auto bucketName = t.first.bucketName + "-b";
        const auto vaultId = t.first.id();
        db::Transactions::exec("test_sync_remotes::second", [&](pqxx::work& txn) {
            txn.exec("UPDATE vault_remote SET storage_tier_id = $2 WHERE vault_id = $1", pqxx::params{vaultId, setup.tierA});
            (void)db::query::vault::Remote::insert(txn, vaultId, remoteRow(keyId, bucketName, setup.stateB));
        });
        t.b = std::make_shared<VersionedBucket>(Versioning::Enabled, bucketName, key);
        t.b->backblaze();
        t.load();
        db::query::vault::BucketCapability::record(t.remoteB().ref(), storage::s3::probeBucket(*t.b));
        t.b->clearRequests();
        t.b->resetCounters();
        return t;
    }

    static void sql(const std::string& text, const pqxx::params& params) {
        db::Transactions::exec("test_sync_remotes::sql", [&](pqxx::work& txn) { txn.exec(text, params); });
    }

    // The file's local copy goes, as a cache that made room would have it.
    static std::shared_ptr<fs::model::File> withoutLocalCopy(const TwoRemotes& t, const std::string& path) {
        const auto file = row(t, path);
        std::filesystem::remove(file->backing_path);
        t.a->resetCounters();
        t.b->resetCounters();
        t.a->clearRequests();
        t.b->clearRequests();
        return file;
    }

    // The bucket loses the object, and its next listing shows it.
    static void lose(const storage::Remote& remote, VersionedBucket& bucket, const std::string& key) {
        for (const auto& v : bucket.history(key)) (void)bucket.purgeVersion(key, v.version_id);
        db::query::sync::RemoteObjectIndex::deleteKey(remote.ref(), key);
        ASSERT_FALSE(bucket.current(key));
    }

    // GETs of files' objects, not of the manifest's.
    static std::size_t contentGets(const VersionedBucket& bucket) {
        return static_cast<std::size_t>(std::ranges::count_if(bucket.requests(), [](const auto& r) {
            return r.op == VersionedBucket::Op::Get && r.key.starts_with("o/");
        }));
    }

    static void write(const TwoRemotes& t, const std::string& path, const std::string& text) {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = t.first.engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = t.first.engine,
                                          .user = superUser, .overwrite = true});
    }

    static void mkdir(const TwoRemotes& t, const std::string& path) {
        (void)fs::Filesystem::mkdir({.path = t.first.engine->vaultPathToFusePath(path), .engine = t.first.engine,
                                     .user = superUser});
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
    EXPECT_THROW((void)t.engine->onlyRemote(), vault::remotes::Several) << "there is no default remote";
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
    const auto gone = row(t, "/gone.txt");
    const auto key = t.engine->objectKeyOf(*gone);
    fs::Filesystem::remove(t.first.engine->vaultPathToFusePath("/gone.txt"), superUser->id);
    const auto waiting = [&] { return db::query::fs::File::listTrashedFiles(t.id()).size(); };
    ASSERT_EQ(waiting(), 1u);
    test_support::versioned::trashTimeIsOver(t.id());
    const auto before = recorded(t.remoteB());

    t.b->refuseDeletes = true;
    const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteA());
    (*task)();
    EXPECT_EQ(waiting(), 1u) << "B still has the object";
    EXPECT_EQ(recorded(t.remoteB()).root, before.root);

    EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS) << "A's pass is not held up by B";
    EXPECT_FALSE(t.a->current(key));
    // One bucket has deleted it: what would come back could not be read from there.
    db::Transactions::exec("test_sync_remotes::locate", [&](pqxx::work& txn) {
        EXPECT_FALSE(fs::tree_apply::locate(txn, t.id(), crypto::id::toUuid(*gone->object_uid)));
    });

    t.b->refuseDeletes = false;
    t.a->resetCounters();
    (void)pass(t, t.remoteA());   // B had no pass since: the round's maintenance is A's again
    EXPECT_EQ(t.a->counters().del, 0u) << "A did its part already";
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

// ---- filling and repairing a bucket ---------------------------------------------------------------------------------

TEST_F(SyncRemotesDb, BothChainsNameTheSameTreeAndEachAloneIsEnough) {
    const auto t = twoRemotes();
    mkdir(t, "/docs");
    write(t, "/docs/a.txt", "alpha");
    write(t, "/docs/b.txt", "beta");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto names = [](const storage::Remote& remote) {
        std::set<std::string> out;
        for (const auto& e : remote.loadManifestFromBucket().entries)
            out.insert(e.name + " " + e.uid);
        return out;
    };
    const auto a = names(t.remoteA());
    EXPECT_GE(a.size(), 3u) << "the folder and both files";
    EXPECT_EQ(names(t.remoteB()), a);
}

TEST_F(SyncRemotesDb, AnObjectABucketLostIsSentAgainAndTheFileIsNeverDeleted) {
    const auto t = twoRemotes();
    write(t, "/a.txt", "alpha");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto key = t.engine->objectKeyOf(*row(t, "/a.txt"));
    const auto sealed = t.a->current(key)->body;

    // From disk.
    lose(t.remoteB(), *t.b, key);
    t.a->clearRequests();
    (void)pass(t, t.remoteB());
    ASSERT_TRUE(t.b->current(key));
    EXPECT_EQ(t.b->current(key)->body, sealed);
    EXPECT_TRUE(t.a->requests().empty());

    // From the other bucket, through a temporary file: the vault gets no local copy by it.
    lose(t.remoteB(), *t.b, key);
    const auto file = withoutLocalCopy(t, "/a.txt");
    (void)pass(t, t.remoteB());
    ASSERT_TRUE(t.b->current(key));
    EXPECT_EQ(t.b->current(key)->body, sealed);
    EXPECT_EQ(t.a->counters().body_gets, 1u);
    EXPECT_FALSE(std::filesystem::exists(file->backing_path));
    ASSERT_TRUE(row(t, "/a.txt"));
    const auto relayed = recovery::store::root().parent_path() / ".vh-relay";
    for (const auto& entry : std::filesystem::recursive_directory_iterator(relayed))
        EXPECT_FALSE(entry.is_regular_file()) << entry.path();
    EXPECT_EQ(pass(t, t.remoteB())->s3_put_requests, 0u) << "nothing is left to do";
}

TEST_F(SyncRemotesDb, AnEmptyFileAndAReplacedOneReachTheSecondBucket) {
    const auto t = twoRemotes();
    write(t, "/empty", "");
    write(t, "/a.txt", "one");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    ASSERT_TRUE(t.b->current(t.engine->objectKeyOf(*row(t, "/empty"))));

    write(t, "/a.txt", "two");
    (void)pass(t, t.remoteA());
    const auto file = withoutLocalCopy(t, "/a.txt");   // B holds the older generation, A the current one
    (void)pass(t, t.remoteB());
    const auto key = t.engine->objectKeyOf(*file);
    EXPECT_EQ(t.b->current(key)->body, t.a->current(key)->body);
}

// `cp` into the mount: the file is in the catalogue at 0 bytes until its first seal, and a pass may start meanwhile.
TEST_F(SyncRemotesDb, AFileStillBeingWrittenIsLeftToTheNextPass) {
    const auto two = twoRemotes();
    const auto one = test_support::versioned::makeCloudVault(superUser, "sr1", Versioning::Enabled, true);
    auto& copies = fuse::WorkingCopies::instance();
    std::filesystem::create_directories(copies.root());

    const auto check = [&](const CloudVault& vault, const std::shared_ptr<storage::CloudEngine>& engine) {
        const std::string path = "/film.mkv";
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = vault.engine->vaultPathToFusePath(path),
                                          .buffer = {}, .engine = vault.engine, .user = superUser, .overwrite = true});
        const auto file = db::query::fs::File::getFileByPath(vault.id(), path);
        ASSERT_TRUE(file && file->inode);
        const auto key = engine->objectKeyOf(*file);
        const auto run = [&] {
            const auto task = std::make_shared<sync::Cloud>(engine, *engine->remotes()[0]);
            (*task)();
            EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS) << task->event->error_message;
            EXPECT_EQ(task->event->num_failed_ops, 0u);
        };

        auto handle = copies.open(*file->inode, file, O_WRONLY);
        ASSERT_EQ(copies.write(handle, "frames", 6, 0, static_cast<int32_t>(superUser->id)), 6);
        run();
        EXPECT_FALSE(vault.bucket->current(key)) << "an empty object for a file that is not empty";

        copies.release(handle);   // sealed
        run();
        ASSERT_TRUE(vault.bucket->current(key));
        const auto sealed = db::query::fs::File::getFileByPath(vault.id(), path);
        EXPECT_EQ(sealed->size_bytes, 6u);
        EXPECT_EQ(vault.bucket->current(key)->body.size(), std::filesystem::file_size(sealed->backing_path));
    };
    check(one, one.engine);
    check(two.first, two.engine);
}

// A pass can take hours to get to a file. One replaced since the plan was made goes up as it is then.
TEST_F(SyncRemotesDb, AFileReplacedAfterThePlanGoesUpAsItIsNow) {
    const auto t = twoRemotes();
    write(t, "/empty-then", "");
    write(t, "/a.txt", "one");
    for (const std::string path : {"/empty-then", "/a.txt"}) {
        const auto planned = row(t, path);
        write(t, path, "the current content");
        const auto now = row(t, path);
        ASSERT_NE(planned->encryption_iv, now->encryption_iv);

        sync::tasks::Upload task(t.engine, t.remoteA(), planned, std::make_shared<sync::model::ScopedOp>());
        auto done = task.getFuture();
        task();
        EXPECT_TRUE(std::get<bool>(done->get())) << path;
        const auto object = t.a->current(t.engine->objectKeyOf(*now));
        ASSERT_TRUE(object) << path;
        EXPECT_EQ(object->body.size(), std::filesystem::file_size(now->backing_path));
        EXPECT_EQ(planned->encryption_iv, now->encryption_iv) << "what the pass then records in the index";
        EXPECT_EQ(planned->size_bytes, now->size_bytes);
    }
    EXPECT_EQ(pass(t, t.remoteA())->num_failed_ops, 0u);
}

// What isn't on disk and is archived everywhere waits for a restore, which is never requested by a pass.
TEST_F(SyncRemotesDb, AFillCountsArchivedFilesAsWaitingAndFetchesThemOnceRestored) {
    const auto t = twoRemotes({.tierA = "deep_archive", .stateB = vault::model::RemoteState::Filling});
    write(t, "/cold.txt", "archived");
    write(t, "/warm.txt", "on disk");
    (void)pass(t, t.remoteA());
    const auto cold = withoutLocalCopy(t, "/cold.txt");
    const auto key = t.engine->objectKeyOf(*cold);
    ASSERT_TRUE(t.a->current(key)->archived());

    const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteB());
    (*task)();
    EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS);
    EXPECT_EQ(task->fillTally.waiting_for_restore, 1u);
    EXPECT_FALSE(t.b->current(key));
    EXPECT_TRUE(t.b->current(t.engine->objectKeyOf(*row(t, "/warm.txt"))));
    EXPECT_TRUE(t.a->requests().empty()) << "an archived object is not asked about";
    EXPECT_TRUE(t.a->restores().empty());
    (void)pass(t, t.remoteB());
    EXPECT_EQ(t.remoteB().state(), vault::model::RemoteState::Filling) << "it still lacks a file";
    const auto status = vault::remotes::fillStatus(*t.engine, t.remoteB());
    EXPECT_EQ(status.files, 2u);
    EXPECT_EQ(status.pending_files, 0u);
    EXPECT_EQ(status.waiting_for_restore, 1u);
    EXPECT_GT(status.waiting_bytes, 0u);

    // Restored outside of any pass (vh fs restore records the state).
    (void)t.a->restoreObject(key, {});
    t.a->finishRestore(key);
    db::query::sync::RemoteObjectIndex::setRestoreStatus(t.remoteA().ref(), key, "ongoing-request=\"false\"");
    (void)pass(t, t.remoteB());
    ASSERT_TRUE(t.b->current(key));
    EXPECT_EQ(t.b->current(key)->body, t.a->current(key)->body);
    (void)pass(t, t.remoteB());
    EXPECT_EQ(t.remoteB().state(), vault::model::RemoteState::Active);
}

TEST_F(SyncRemotesDb, ANewBucketIsActiveOnceItIsShownToHoldEverything) {
    using vault::model::RemoteState;
    auto t = twoRemotes({.stateB = RemoteState::Filling});
    write(t, "/a.txt", "alpha");
    mkdir(t, "/docs");
    write(t, "/docs/b.txt", "beta");
    write(t, "/empty", "");
    (void)pass(t, t.remoteA());
    auto status = vault::remotes::fillStatus(*t.engine, t.remoteB());
    EXPECT_EQ(status.pending_files, 3u);
    EXPECT_EQ(status.pending_bytes, status.bytes);
    EXPECT_FALSE(status.last_error);
    (void)pass(t, t.remoteB());
    EXPECT_EQ(t.remoteB().state(), RemoteState::Filling) << "sent, not checked yet";

    // The bucket lost one since: the listing shows it, and it is sent again.
    const auto key = t.engine->objectKeyOf(*row(t, "/a.txt"));
    for (const auto& v : t.b->history(key)) (void)t.b->purgeVersion(key, v.version_id);
    (void)pass(t, t.remoteB());
    EXPECT_EQ(t.remoteB().state(), RemoteState::Filling);
    EXPECT_EQ(vault::remotes::fillStatus(*t.engine, t.remoteB()).pending_files, 1u);
    (void)pass(t, t.remoteB());
    ASSERT_TRUE(t.b->current(key));

    // An object that isn't the vault's.
    t.b->seed("holiday.jpg", std::vector<uint8_t>{1, 2, 3});
    const auto stopped = std::make_shared<sync::Cloud>(t.engine, t.remoteB());
    (*stopped)();
    EXPECT_EQ(stopped->event->status, sync::model::Event::Status::ERROR);
    EXPECT_EQ(t.remoteB().state(), RemoteState::Filling);
    status = vault::remotes::fillStatus(*t.engine, t.remoteB());
    ASSERT_TRUE(status.last_error);
    EXPECT_NE(status.last_error->find("holiday.jpg"), std::string::npos) << *status.last_error;
    for (const auto& v : t.b->history("holiday.jpg")) (void)t.b->purgeVersion("holiday.jpg", v.version_id);

    // This bucket's ETags are no checksums: every object is read back, and proven from then on.
    t.b->resetCounters();
    (void)pass(t, t.remoteB());
    EXPECT_EQ(t.remoteB().state(), RemoteState::Active);
    EXPECT_GE(t.b->counters().body_gets, 2u);
    EXPECT_TRUE(db::query::sync::RemoteObjectIndex::getFile(t.remoteB().ref(), key)->remote_verified);
    status = vault::remotes::fillStatus(*t.engine, t.remoteB());
    EXPECT_EQ(status.pending_files, 0u);
    EXPECT_FALSE(status.last_error);
    t.load();
    EXPECT_EQ(t.remoteB().state(), RemoteState::Active);
    EXPECT_TRUE(t.remoteB().row().active_at);
}

TEST_F(SyncRemotesDb, AFillEndsAlthoughItsFilesAreLargerThanAPassMayDownload) {
    using vault::model::RemoteState;
    const auto t = twoRemotes({.stateB = RemoteState::Filling});
    for (const auto* path : {"/a.bin", "/b.bin", "/c.bin"}) write(t, path, std::string(200'000, 'x'));
    (void)pass(t, t.remoteA());
    // Two of them are only in bucket A: fetched from there, each larger than a pass may download.
    for (const auto* path : {"/b.bin", "/c.bin"}) (void)withoutLocalCopy(t, path);
    t.engine->remote_policy()->s3_request_budget.max_downloaded_bytes = 100'000;
    const auto run = [&] {
        const auto before = contentGets(*t.a) + contentGets(*t.b);
        const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteB());
        (*task)();
        EXPECT_NE(task->event->status, sync::model::Event::Status::ERROR) << task->event->error_message;
        return contentGets(*t.a) + contentGets(*t.b) - before;
    };
    EXPECT_EQ(run(), 1u) << "one relay";
    EXPECT_EQ(run(), 1u) << "the other";
    EXPECT_EQ(vault::remotes::fillStatus(*t.engine, t.remoteB()).pending_files, 0u);
    // This bucket's ETags are no checksums: each object is read back, one in a pass.
    EXPECT_EQ(run(), 1u);
    EXPECT_EQ(run(), 1u);
    EXPECT_EQ(t.remoteB().state(), RemoteState::Filling);
    EXPECT_EQ(run(), 1u);
    EXPECT_EQ(t.remoteB().state(), RemoteState::Active);

    // Once the bucket is active the limit holds for a single file too.
    lose(t.remoteB(), *t.b, t.engine->objectKeyOf(*row(t, "/b.bin")));
    const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteB());
    (*task)();
    EXPECT_EQ(task->event->status, sync::model::Event::Status::STALLED);
}

TEST_F(SyncRemotesDb, AFillReadsBackOnlyASampleOfWhatChecksumsProved) {
    const auto t = twoRemotes({.stateB = vault::model::RemoteState::Filling});
    t.b->md5Etags = true;
    write(t, "/large.bin", std::string(200'000, 'x'));
    write(t, "/small.txt", "small");
    (void)pass(t, t.remoteA());
    t.engine->remote_policy()->s3_request_budget.max_downloaded_bytes = 100'000;
    (void)pass(t, t.remoteB());
    t.b->clearRequests();
    (void)pass(t, t.remoteB());
    EXPECT_EQ(t.remoteB().state(), vault::model::RemoteState::Active);
    EXPECT_EQ(contentGets(*t.b), 1u) << "the large one is proven, and doesn't fit the pass's budget";
}

TEST_F(SyncRemotesDb, ANewBucketWithADamagedObjectStaysFilling) {
    const auto t = twoRemotes({.stateB = vault::model::RemoteState::Filling});
    write(t, "/a.txt", "alpha");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto key = t.engine->objectKeyOf(*row(t, "/a.txt"));
    t.b->tamper(key, t.b->current(key)->version_id, 130);
    const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteB());
    (*task)();
    EXPECT_EQ(task->event->status, sync::model::Event::Status::ERROR);
    EXPECT_EQ(t.remoteB().state(), vault::model::RemoteState::Filling);
    (void)pass(t, t.remoteB());   // sent again
    (void)pass(t, t.remoteB());
    EXPECT_EQ(t.remoteB().state(), vault::model::RemoteState::Active);
}

TEST_F(SyncRemotesDb, EveryObjectGetsTheTierOfItsBucket) {
    const auto t = twoRemotes({.tierA = "deep_archive"});
    write(t, "/a.txt", "alpha");
    mkdir(t, "/warm");
    write(t, "/warm/b.txt", "beta");
    const auto warm = db::query::fs::Directory::getDirectoryByPath(t.id(), "/warm");
    ASSERT_TRUE(warm);
    ASSERT_TRUE(db::query::fs::DirectoryTier::set(t.remoteA().ref(), warm->id, "standard_ia"));
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto classes = [&](const std::string& path) {
        const auto key = t.engine->objectKeyOf(*row(t, path));
        return std::pair(t.a->current(key)->storage_class, t.b->current(key)->storage_class);
    };
    EXPECT_EQ(classes("/a.txt").first, "DEEP_ARCHIVE");
    EXPECT_EQ(classes("/warm/b.txt").first, "STANDARD_IA");
    EXPECT_EQ(classes("/a.txt").second, classes("/warm/b.txt").second) << "B has no tiers";
    EXPECT_NE(classes("/a.txt").second, "DEEP_ARCHIVE");

    // A repair out of B is an upload like any other.
    const auto file = withoutLocalCopy(t, "/a.txt");
    lose(t.remoteA(), *t.a, t.engine->objectKeyOf(*file));
    (void)pass(t, t.remoteA());
    EXPECT_EQ(classes("/a.txt").first, "DEEP_ARCHIVE");
}

// ---- recovery envelopes ---------------------------------------------------------------------------------------------

TEST_F(SyncRemotesDb, EveryBucketGetsTheRecoveryEnvelopes) {
    const auto t = twoRemotes();
    vault::envelopes::setStoreFactoryForTesting([&t](const RemoteRef bucket) {
        using vl::vaultfmt::manifest::WriteCapability;
        if (bucket.id == t.remoteA().ref().id)
            return std::make_shared<storage::s3::ManifestStore>(t.a, WriteCapability::Conditional);
        return std::make_shared<storage::s3::ManifestStore>(t.b, WriteCapability::VersionLog);
    });
    struct Reset {
        ~Reset() { vault::envelopes::setStoreFactoryForTesting({}); }
    } const reset;
    const auto enroll = [&](const std::string& label) {
        const auto seed = vl::keykit::RecoverySeed::generate();
        (void)ops::recovery_recipients::add(superUser, {.vault_id = t.id(),
                                                        .public_key = crypto::util::b64_encode(seed.x25519PublicKey()),
                                                        .label = label},
                                            ops::vault_keys::Channel::Cli);
    };
    const auto held = [](const VersionedBucket& bucket) {
        std::map<std::string, std::vector<uint8_t>> out;
        for (const auto& key : bucket.keys())
            if (key.starts_with(vl::keykit::kev1::kObjectPrefix)) out[key] = bucket.current(key)->body;
        return out;
    };
    write(t, "/a.txt", "alpha");
    enroll("Recovery kit");
    ASSERT_EQ(held(*t.a).size(), 1u);
    EXPECT_TRUE(held(*t.b).empty());

    (void)pass(t, t.remoteB());
    EXPECT_EQ(held(*t.b), held(*t.a)) << "a copy, byte for byte";
    t.a->clearRequests();
    t.b->clearRequests();
    (void)pass(t, t.remoteB());
    EXPECT_TRUE(t.a->requests().empty()) << "nothing is missing: nothing is asked";

    // A recipient added while the first bucket can't be written goes into the other one, and reaches it later.
    (void)storage::remote_access::set(t.remoteA().ref(), storage::remote_access::Mode::None, std::nullopt, "system:test");
    enroll("Second kit");
    EXPECT_EQ(held(*t.a).size(), 1u);
    EXPECT_EQ(held(*t.b).size(), 2u);
    (void)storage::remote_access::set(t.remoteA().ref(), storage::remote_access::Mode::Full, std::nullopt, "system:test");
    (void)pass(t, t.remoteA());
    EXPECT_EQ(held(*t.a), held(*t.b));
    const auto named = [](const storage::Remote& remote) {
        std::set<std::string> kids;
        for (const auto& k : remote.loadManifestFromBucket().keys)
            if (k.envelopes) kids.insert(k.envelopes->begin(), k.envelopes->end());
        return kids.size();
    };
    EXPECT_EQ(named(t.remoteA()), 2u);
    (void)pass(t, t.remoteB());
    EXPECT_EQ(named(t.remoteB()), 2u);
}

// ---- proof of an upload ---------------------------------------------------------------------------------------------

TEST_F(SyncRemotesDb, AnUploadIsProvenByItsChecksumAndAWrongOneFails) {
    const auto t = twoRemotes();
    t.a->md5Etags = true;
    write(t, "/a.txt", "alpha");
    const auto key = t.engine->objectKeyOf(*row(t, "/a.txt"));
    const auto indexed = [&](const storage::Remote& remote) {
        return db::query::sync::RemoteObjectIndex::getFile(remote.ref(), key);
    };
    t.a->corruptNextPut = true;
    const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteA());
    (*task)();
    EXPECT_EQ(task->event->num_failed_ops, 1u);
    EXPECT_FALSE(indexed(t.remoteA()));

    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    ASSERT_TRUE(indexed(t.remoteA()));
    EXPECT_TRUE(indexed(t.remoteA())->remote_verified);
    ASSERT_TRUE(indexed(t.remoteB()));
    EXPECT_FALSE(indexed(t.remoteB())->remote_verified) << "its ETags say nothing: unproven, and no failure";

    // A listing says nothing about it: the same object stays proven, another one isn't.
    const auto listed = std::make_shared<fs::model::File>(*indexed(t.remoteA()));
    listed->remote_verified = false;
    db::query::sync::RemoteObjectIndex::replaceFromListObjects(t.remoteA().ref(), {listed});
    EXPECT_TRUE(indexed(t.remoteA())->remote_verified);
    listed->remote_etag = "\"another\"";
    db::query::sync::RemoteObjectIndex::replaceFromListObjects(t.remoteA().ref(), {listed});
    EXPECT_FALSE(indexed(t.remoteA())->remote_verified);
}

TEST_F(SyncRemotesDb, OneBucketThatFailsLeavesTheOtherAloneAndCatchesUp) {
    using Op = VersionedBucket::Op;
    const auto t = twoRemotes();
    for (const auto op : {Op::Put, Op::Get, Op::Head, Op::List}) {
        const auto path = "/f" + std::to_string(static_cast<int>(op));
        write(t, path, "content");
        const auto key = t.engine->objectKeyOf(*row(t, path));
        t.b->failNext(op, VersionedBucket::Failure::Http503, 200);
        const auto failing = std::make_shared<sync::Cloud>(t.engine, t.remoteB());
        (*failing)();
        (void)pass(t, t.remoteA());
        EXPECT_TRUE(t.a->current(key)) << path;
        t.b->clearFailures();
        (void)pass(t, t.remoteB());
        ASSERT_TRUE(t.b->current(key)) << path;
        EXPECT_EQ(t.b->current(key)->body, t.a->current(key)->body);
    }
    EXPECT_EQ(recorded(t.remoteA()).index, recorded(t.remoteB()).index);
}

TEST_F(SyncRemotesDb, APausedRemotesPassDoesNothing) {
    auto t = twoRemotes();
    write(t, "/a.txt", "alpha");
    t.remoteB().setState(vault::model::RemoteState::Paused);
    const auto events = [&] {
        return db::Transactions::exec("test_sync_remotes::events", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM sync_event WHERE vault_id = $1", pqxx::params{t.id()})
                .one_field_ref().as<int>();
        });
    };
    const auto before = events();
    const auto task = std::make_shared<sync::Cloud>(t.engine, t.remoteB());
    (*task)();
    EXPECT_TRUE(t.b->requests().empty());
    EXPECT_EQ(events(), before);
    EXPECT_FALSE(runtime::Deps::get().syncController->passRunning(t.id()));

    t.load();   // the state is the row's
    EXPECT_FALSE(t.remoteB().syncs());
    t.remoteB().setState(vault::model::RemoteState::Active);
    (void)pass(t, t.remoteB());
    EXPECT_TRUE(t.b->current(t.engine->objectKeyOf(*row(t, "/a.txt"))));
}

// ---- which bucket is read, and when a file is archived --------------------------------------------------------------

TEST_F(SyncRemotesDb, ReadsGoByRankThenPriceThenAge) {
    auto t = twoRemotes();
    write(t, "/a.txt", "alpha");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto servedByB = [&] {
        const auto file = withoutLocalCopy(t, "/a.txt");
        (void)t.engine->hydrate(file);
        EXPECT_EQ(t.a->counters().body_gets + t.b->counters().body_gets, 1u);
        return t.b->counters().body_gets == 1;
    };
    EXPECT_FALSE(servedByB()) << "no price known: the one added first";
    const auto priced = [&](const std::optional<double> a, const std::optional<double> b) {
        t.engine->setDownloadPriceForTesting([a, b, &t](const storage::Remote& r) { return &r == &t.remoteA() ? a : b; });
    };
    priced(0.09, 0.01);
    EXPECT_TRUE(servedByB());
    priced(0.0, 0.01);
    EXPECT_FALSE(servedByB());
    priced(std::nullopt, 0.01);
    EXPECT_TRUE(servedByB()) << "an unknown price comes last";

    db::query::vault::Remote::setReadRank(t.remoteA().ref(), 1);
    t.load();
    priced(0.09, 0.01);
    EXPECT_FALSE(servedByB()) << "a rank comes before any price";
    db::query::vault::Remote::setReadRank(t.remoteB().ref(), 0);
    t.load();
    EXPECT_TRUE(servedByB());
}

TEST_F(SyncRemotesDb, ABucketThatIsBehindIsNotReadFrom) {
    auto t = twoRemotes();
    write(t, "/a.txt", "one");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    write(t, "/a.txt", "two");
    (void)pass(t, t.remoteA());
    db::query::vault::Remote::setReadRank(t.remoteB().ref(), 0);
    t.load();
    auto file = withoutLocalCopy(t, "/a.txt");
    (void)t.engine->hydrate(file);
    EXPECT_TRUE(t.b->requests().empty()) << "it holds the older content";

    file = withoutLocalCopy(t, "/a.txt");
    t.a->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Http503, 100);
    EXPECT_THROW((void)t.engine->hydrate(file), std::exception);
    EXPECT_TRUE(t.b->requests().empty()) << "and is no way out either";
    t.a->clearFailures();
}

// The one rule (design section 4): archived only when no bucket has a readable copy, whether or not it answers now.
TEST_F(SyncRemotesDb, AFileIsArchivedOnlyWhenNoBucketShouldHaveAReadableCopy) {
    auto t = twoRemotes({.tierA = "deep_archive"});
    write(t, "/a.txt", "alpha");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    ASSERT_TRUE(t.a->current(t.engine->objectKeyOf(*row(t, "/a.txt")))->archived());

    // What each surface sees: an exception of this kind.
    enum class Seen { Content, Unavailable, Archived };
    const auto read = [&] {
        t.load();   // forgets what failed a moment ago
        const auto file = withoutLocalCopy(t, "/a.txt");
        const bool asked = t.engine->firstArchived({file}).has_value();
        auto seen = Seen::Content;
        try {
            (void)t.engine->hydrate(file);
        } catch (const storage::ContentArchived&) {
            seen = Seen::Archived;
        } catch (const storage::ContentUnavailable&) {
            seen = Seen::Unavailable;
        }
        EXPECT_EQ(asked, seen == Seen::Archived) << "a folder download is refused exactly when the file is archived";
        EXPECT_EQ(t.a->counters().get, 0u) << "an archived object is never requested";
        return seen;
    };

    EXPECT_EQ(read(), Seen::Content);
    EXPECT_TRUE(t.a->requests().empty());

    t.b->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Http503, 100);
    EXPECT_EQ(read(), Seen::Unavailable) << "B is down";
    t.b->clearFailures();

    db::query::vault::Remote::setState(t.remoteB().ref(), vault::model::RemoteState::Paused);
    EXPECT_EQ(read(), Seen::Unavailable) << "B is paused";
    db::query::vault::Remote::setState(t.remoteB().ref(), vault::model::RemoteState::Active);

    (void)storage::remote_access::set(t.remoteB().ref(), storage::remote_access::Mode::None, std::nullopt, "system:test");
    EXPECT_EQ(read(), Seen::Unavailable) << "B's access gate is closed";
    (void)storage::remote_access::set(t.remoteB().ref(), storage::remote_access::Mode::Full, std::nullopt, "system:test");

    lose(t.remoteB(), *t.b, t.engine->objectKeyOf(*row(t, "/a.txt")));
    EXPECT_EQ(read(), Seen::Archived) << "only A has it";
    EXPECT_TRUE(t.a->restores().empty());
}

TEST_F(SyncRemotesDb, AReadThatFindsAnObjectGoneIsServedByTheOtherBucketAndGetsItSentAgain) {
    const auto t = twoRemotes();
    write(t, "/a.txt", "alpha");
    (void)pass(t, t.remoteA());
    (void)pass(t, t.remoteB());
    const auto file = withoutLocalCopy(t, "/a.txt");
    const auto key = t.engine->objectKeyOf(*file);
    for (const auto& v : t.a->history(key)) (void)t.a->purgeVersion(key, v.version_id);

    EXPECT_NO_THROW((void)t.engine->hydrate(file));
    EXPECT_FALSE(db::query::sync::RemoteObjectIndex::getFile(t.remoteA().ref(), key)) << "A is known not to have it";
    (void)pass(t, t.remoteA());
    EXPECT_TRUE(t.a->current(key));
}

// ---- what a vault with several remotes is refused, and what is in the way of the second one -------------------------

TEST_F(SyncRemotesDb, WhatWorksWithOneBucketRefusesTheVaultWithOneCodeAndSentence) {
    const auto t = twoRemotes();
    const auto refused = [&](const std::string& what, const std::function<void()>& call) {
        try {
            call();
            ADD_FAILURE() << what << " was not refused";
        } catch (const ops::Refused& e) {
            EXPECT_EQ(e.code, "several_remotes_unsupported") << what;
            EXPECT_NE(std::string(e.what()).find("has several remotes"), std::string::npos) << e.what();
        } catch (const std::exception& e) {
            ADD_FAILURE() << what << ": " << e.what();
        }
    };
    const auto id = t.id();
    const auto name = t.engine->vault->name;
    runtime::Deps::get().storageManager->reloadEngine(id);   // the ops ask the manager's engine
    refused("scoped pass", [&] {
        (void)runtime::Deps::get().syncController->runScoped(id, std::make_shared<sync::model::PassScope>());
    });
    refused("layout migration", [&] { (void)ops::vault_layout::start(superUser, {.vault_id = id}); });
    refused("detach", [&] { (void)ops::vault_remote::detach(superUser, {.vault_id = id, .confirm = name}); });
    refused("events", [&] { (void)ops::upstream::enableEvents(superUser, id, {}); });
    refused("read grant", [&] { (void)ops::read_grants::issue(superUser, {.vault_id = id}); });
    refused("provider versioning", [&] { (void)ops::recovery::versioningDisclosure(superUser, id, std::nullopt); });
    refused("version costs", [&] { (void)ops::recovery::costs(superUser, id); });
    refused("version listing", [&] { (void)recovery::provider::versions::refresh(t.engine, "", {}); });
    refused("provider restore", [&] { (void)recovery::provider::planOne(t.engine, 1, std::nullopt); });
    refused("point in time", [&] { (void)recovery::provider::planAt(t.engine, "/", 1, std::nullopt, false); });
    refused("delete with bucket", [&] {
        (void)ops::vaults::remove(superUser, {.id = id, .delete_upstream = true});
    });
    refused("mirror", [&] {
        (void)ops::vaults::updateSync(superUser, id, {.strategy = "mirror", .conflict_policy = "keep_remote"});
    });
    // What names no bucket keeps working.
    EXPECT_NO_THROW((void)ops::vaults::get(superUser, id));
    EXPECT_NO_THROW((void)ops::vaults::update(superUser, {.id = id, .description = "two buckets"}));
    EXPECT_FALSE(ops::recovery::status(superUser, id, false).provider.supported);
    EXPECT_NO_THROW((void)ops::vault_remote::status(superUser, id));
}

TEST_F(SyncRemotesDb, WhatIsRefusedWithSeveralIsInTheWayOfTheSecond) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "sra", Versioning::Enabled, true);
    const auto id = v.id();
    const auto codes = [&] {
        std::set<std::string> out;
        for (const auto& b : vault::remotes::addBlockers(id)) out.insert(b.code);
        return out;
    };
    EXPECT_EQ(codes(), std::set<std::string>{});
    const auto blockedBy = [&](const std::string& code, const std::string& on, const std::string& off) {
        sql(on, pqxx::params{id});
        EXPECT_TRUE(codes().contains(code)) << code;
        sql(off, pqxx::params{id});
        EXPECT_EQ(codes(), std::set<std::string>{}) << code;
    };
    blockedBy("layout_not_opaque", "UPDATE s3 SET storage_layout = 'path_v0' WHERE vault_id = $1",
              "UPDATE s3 SET storage_layout = 'opaque_v1' WHERE vault_id = $1");
    blockedBy("mirror_not_local", "UPDATE rsync SET strategy = 'mirror', conflict_policy = 'keep_remote' WHERE sync_id = "
                                  "(SELECT id FROM sync WHERE vault_id = $1)",
              "UPDATE rsync SET strategy = 'sync' WHERE sync_id = (SELECT id FROM sync WHERE vault_id = $1)");
    blockedBy("provider_versioning", "INSERT INTO vault_recovery_policy (vault_id, mode) VALUES ($1, 'provider_versioning') "
                                     "ON CONFLICT (vault_id) DO UPDATE SET mode = 'provider_versioning'",
              "UPDATE vault_recovery_policy SET mode = 'off' WHERE vault_id = $1");

    // The bucket it has already, also through another key; a bucket nobody uses is fine.
    const auto key = [&](const std::string& tag) {
        auto k = std::make_shared<vault::model::APIKey>(
            superUser->id, "sra_" + tag + "_" + vh::test::uniqueTag('c'), vault::model::S3Provider::AWS, "AKIATESTACCESSKEY001",
            "secret-value-0000000000000000000000000", "us-east-1", "https://s3.example.com");
        (void)runtime::Deps::get().apiKeyManager->addAPIKey(k);
        return k;
    };
    const auto other = key("other");
    try {
        vault::remotes::requireAddable(id, *other, v.bucketName);
        ADD_FAILURE() << "the same bucket twice";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "bucket_in_use");
    }
    EXPECT_NO_THROW(vault::remotes::requireAddable(id, *other, v.bucketName + "-new"));
}

TEST_F(SyncRemotesDb, ANewRemoteGetsANameAStateAndTimesOfItsOwn) {
    const auto t = twoRemotes({.stateB = vault::model::RemoteState::Filling});
    EXPECT_EQ(t.remoteA().row().name, "aws");
    EXPECT_EQ(t.remoteB().row().name, "b2");
    EXPECT_EQ(t.remoteB().state(), vault::model::RemoteState::Filling);
    EXPECT_FALSE(t.remoteB().row().active_at);
    const auto third = db::Transactions::exec("test_sync_remotes::third", [&](pqxx::work& txn) {
        return db::query::vault::Remote::insert(txn, t.id(), remoteRow(t.remoteB().row().api_key_id, t.first.bucketName + "-c"));
    });
    t.remoteB().setState(vault::model::RemoteState::Active);
    const auto v = std::static_pointer_cast<vault::model::S3Vault>(db::query::vault::Vault::getVault(t.id()));
    ASSERT_EQ(v->remotes.size(), 3u);
    EXPECT_EQ(v->remotes[2].id, third.id);
    EXPECT_EQ(v->remotes[2].name, "b2-2");
    EXPECT_TRUE(v->remotes[1].active_at);
    EXPECT_THROW(db::Transactions::exec("test_sync_remotes::bind", [&](pqxx::work& txn) {
        (void)db::query::vault::Remote::bind(txn, t.id(), t.remoteA().row().api_key_id, "x", std::nullopt);
    }), vault::remotes::Several);
}

TEST(ETagProof, OnlyAKnownChecksumProvesOrDisproves) {
    using vault::model::S3Provider;
    namespace etag = storage::s3::etag;
    const std::vector<uint8_t> body{'a', 'b', 'c', 'd', 'e'};
    const auto single = etag::of(body, 0);
    EXPECT_EQ(single, "ab56b4d92b40713acc5af89985d4b786");
    const auto parts = etag::of(body, 2);
    EXPECT_TRUE(parts.ends_with("-3")) << parts;
    EXPECT_NE(etag::of(body, 5), single) << "one part is still multipart";

    const auto answer = [](const std::string& tag, const bool checksum = true) {
        return storage::s3::PutOutcome{.etag = '"' + tag + '"', .version_id = std::nullopt, .checksum = checksum};
    };
    const std::string other(32, '0');
    EXPECT_TRUE(etag::proves(answer(single), single, S3Provider::AWS, "k"));
    EXPECT_TRUE(etag::proves(answer(parts), parts, S3Provider::BackblazeB2, "k"));
    EXPECT_THROW((void)etag::proves(answer(other), single, S3Provider::AWS, "k"), storage::IntegrityError);
    EXPECT_THROW((void)etag::proves(answer(other + "-3"), parts, S3Provider::AWS, "k"), storage::IntegrityError);
    EXPECT_THROW((void)etag::proves(answer(other), single, S3Provider::BackblazeB2, "k"), storage::IntegrityError);
    EXPECT_THROW((void)etag::proves(answer(other + "-3"), parts, S3Provider::BackblazeB2, "k"), storage::IntegrityError);
    EXPECT_FALSE(etag::proves(answer(other), single, S3Provider::Other, "k"));
    EXPECT_FALSE(etag::proves(answer(other, false), single, S3Provider::AWS, "k")) << "SSE-KMS or a customer key";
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
