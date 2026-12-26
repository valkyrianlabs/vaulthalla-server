// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The trash keeps a deleted file, with its content, for the vault's time: here and in every bucket, whatever sync does
// meanwhile. DB-backed; skipped without the VH_TEST_DB_* environment.

#include "../helpers/before_trash_keeps.hpp"
#include "../helpers/vault_buckets.hpp"

#include "config/Registry.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/mirror/Log.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "health/Catalog.hpp"
#include "ops/Config.hpp"
#include "ops/Recovery.hpp"
#include "ops/Trash.hpp"
#include "protocols/ws/handler/Trash.hpp"
#include "recovery/Store.hpp"
#include "seed/include/SqlDeployer.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/DiskSpace.hpp"
#include "sync/Local.hpp"
#include "sync/model/Throughput.hpp"
#include "sync/tasks/Delete.hpp"
#include "trash/Purge.hpp"
#include "trash/Room.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/Retention.hpp"

#include <paths.h>

namespace vh::test_trash {

namespace sfs = std::filesystem;
using test_support::versioned::Versioning;

class TrashTest : public test_buckets::VaultBucketsTest {
protected:
    static std::string text(const std::string& path) { return "content of " + path; }

    static void put(const std::shared_ptr<storage::Engine>& engine, const std::string& path, const std::string& body) {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(body.begin(), body.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
    }
    static void del(const std::shared_ptr<storage::Engine>& engine, const std::string& path) {
        fs::Filesystem::remove(engine->vaultPathToFusePath(path), superUser->id);
    }
    static std::shared_ptr<storage::Engine> localVault() {
        const auto v = ops::vaults::create(superUser, {.name = "trash_" + vh::test::parity::tag(),
                                                       .type = vault::model::VaultType::Local});
        return runtime::Deps::get().storageManager->getEngine(v->id);
    }
    // An ordinary pass, as the controller runs it.
    template <typename Task>
    static void run(const std::shared_ptr<storage::Engine>& engine) {
        const auto task = std::make_shared<Task>(engine);
        (*task)();
        ASSERT_TRUE(task->event);
        EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS)
            << task->event->error_message << task->event->stall_reason;
    }
    static uint64_t waiting(const uint32_t vaultId) {
        return count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL", pqxx::params{vaultId});
    }
    // Sealed files the server holds of a vault, wherever they are kept.
    static unsigned held(const std::shared_ptr<storage::Engine>& engine) {
        unsigned n = 0;
        for (const auto& dir : {sfs::path(engine->paths->backingVaultRoot),
                                recovery::store::vaultDir(recovery::store::vaultRef(*engine->vault))})
            if (sfs::exists(dir))
                for (const auto& e : sfs::recursive_directory_iterator(dir))
                    n += e.is_regular_file() && sfs::file_size(e.path()) > 0;
        return n;
    }
    // As if this much time had passed since.
    static void age(const uint32_t vaultId, const std::string& interval) {
        db::Transactions::exec("test_trash::age", [&](pqxx::work& txn) {
            txn.exec("UPDATE files_trashed SET held_since = held_since - $2::interval WHERE vault_id = $1 AND deleted_at IS NULL",
                     pqxx::params{vaultId, interval});
        });
    }
    // What a listing (or the bucket's event) notes of an object: its ETag and date, nothing of what is in it.
    static void listed(const test_support::versioned::CloudVault& v, const std::string& key) {
        const auto object = v.bucket->current(key);
        ASSERT_TRUE(object) << key;
        const auto row = std::make_shared<fs::model::File>(key, object->body.size(), object->last_modified);
        row->remote_etag = object->etag;
        db::query::sync::RemoteObjectIndex::upsertFile(v.engine->onlyRemote().ref(), row, "list_objects_v2");
    }
    static uint32_t idOf(const uint32_t vaultId, const std::string& path) {
        const auto rows = db::query::fs::Trash::waitingAt(vaultId, path);
        EXPECT_FALSE(rows.empty()) << path << " isn't in the trash";
        return rows.empty() ? 0 : rows.front()->id;
    }
    static std::string body(const std::shared_ptr<storage::Engine>& engine, const std::string& path) {
        const auto file = db::query::fs::File::getFileByPath(engine->vault->id, path);
        if (!file) return "(no such file)";
        const auto reader = engine->openPlaintextReader(file, {.remote = storage::RemoteFetchPolicy::Hydrate});
        const auto bytes = storage::readAll(*reader, 1 << 24);
        return {bytes.begin(), bytes.end()};
    }
    static ops::trash::RestoreReport::One back(const uint32_t vaultId, const std::string& path, const test_buckets::UserPtr& user = superUser) {
        const auto report = ops::trash::restore(user, vaultId, {idOf(vaultId, path)});
        EXPECT_EQ(report.files.size(), 1u);
        EXPECT_EQ(report.files.front().error.value_or(""), "");
        return report.files.front();
    }
    static test_buckets::UserPtr stranger() {
        const auto roles = db::query::rbac::role::Admin::list();
        const auto none = std::ranges::find(roles, std::string("unprivileged"), [](const auto& r) { return r->name; });
        const auto user = vh::test::identities::createUser("trash_" + vh::test::parity::tag(), *none,
                                                           vh::test::parity::tag() + "@vaulthalla.test");
        return identities::manager().user(user->id);
    }
    static void inCache(const std::shared_ptr<storage::CloudEngine>& engine) {
        engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Cache;
    }

    static constexpr uint64_t kMegabyte = 1 << 20;
    static std::string megabyte() { return std::string(kMegabyte, 'x'); }
    // The server's trash.* (config.yaml), as `vh trash server` sets it.
    static void server(const std::string& keep, const std::string& maxSize = "5%", const std::string& lowSpace = "10%") {
        (void)ops::trash::setServer(superUser, {.keep = keep, .max_size = maxSize, .low_space = lowSpace, .confirm = true});
    }
    // A disk of 100 GB with this much free.
    static void disk(const std::function<uint64_t()>& free) {
        trash::setDiskForTesting([free] {
            const auto n = free();
            return sfs::space_info{.capacity = 100ULL << 30, .free = n, .available = n};
        });
    }
    static bool inTrash(const uint32_t vaultId, const std::string& path) {
        return !db::query::fs::Trash::waitingAt(vaultId, path).empty();
    }
    static std::string whyGone(const uint32_t vaultId, const std::string& path) {
        return db::Transactions::exec("test_trash::why", [&](pqxx::work& txn) {
            const auto res = txn.exec("SELECT emptied_why FROM files_trashed WHERE vault_id = $1 AND path = $2 "
                                      "ORDER BY id DESC LIMIT 1", pqxx::params{vaultId, path});
            return res.empty() || res.one_field_ref().is_null() ? std::string{} : res.one_field_ref().as<std::string>();
        });
    }
    // A row as every server before the trash kept anything left it: the content went with the delete.
    static void leftBehind(const uint32_t vaultId, const std::string& path) {
        db::Transactions::exec("test_trash::leftBehind", [&](pqxx::work& txn) {
            txn.exec("INSERT INTO files_trashed (vault_id, path, backing_path, base32_alias, object_uid, size_bytes, trashed_at) "
                     "VALUES ($1, $2, '/x', md5($2), gen_random_uuid(), 1000, now() - interval '20 days')",
                     pqxx::params{vaultId, path});
        });
    }

    // The limits are those of all vaults together, so what an earlier test left is over.
    void SetUp() override {
        VaultBucketsTest::SetUp();
        if (skipTests) return;
        db::Transactions::exec("test_trash::over", [&](pqxx::work& txn) {
            db::query::mirror::Log::markMirrorLocal(txn);
            txn.exec("UPDATE files_trashed SET deleted_at = CURRENT_TIMESTAMP WHERE deleted_at IS NULL");
        });
    }
    void TearDown() override {
        if (skipTests) return;
        auto config = config::Registry::get();
        config.trash = {};
        config.save();
        config::Registry::set(config);
        trash::setDiskForTesting([] {
            return sfs::space_info{.capacity = 1ULL << 40, .free = 1ULL << 39, .available = 1ULL << 39};
        });
        VaultBucketsTest::TearDown();
    }
};

TEST_F(TrashTest, ADeletedFileOfALocalVaultIsKeptThroughAPass) {
    const auto engine = localVault();
    put(engine, "/a.txt", text("/a.txt"));
    ASSERT_EQ(held(engine), 1u);
    del(engine, "/a.txt");
    run<sync::Local>(engine);
    EXPECT_EQ(waiting(engine->vault->id), 1u);
    EXPECT_EQ(held(engine), 1u) << "the only copy is gone";
}

TEST_F(TrashTest, ADeletedFileIsKeptInEveryBucketThroughAPass) {
    const auto f = withTwo({"/a.txt"});
    const auto key = keyOf(f, "/a.txt");
    del(f.engine(), "/a.txt");
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_EQ(waiting(f.vault), 1u);
    EXPECT_TRUE(f.a->current(key));
    EXPECT_TRUE(f.b->current(key));
    EXPECT_FALSE(row(f, "/a.txt")) << "it came back by itself";
}

TEST_F(TrashTest, ADeletedFileOfAPathNamedBucketIsKeptAndDoesNotComeBack) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    put(v.engine, "/a.txt", text("/a.txt"));
    run<sync::Cloud>(v.engine);
    ASSERT_TRUE(v.bucket->current("a.txt"));
    del(v.engine, "/a.txt");
    for (int i = 0; i < 2; ++i) run<sync::Cloud>(v.engine);
    EXPECT_EQ(waiting(v.id()), 1u);
    EXPECT_TRUE(v.bucket->current("a.txt"));
    EXPECT_FALSE(db::query::fs::File::getFileByPath(v.id(), "/a.txt")) << "it came back by itself";
}

// A pass records what it uploaded when it ends, hours later with large files. What is deleted until then has its object all
// the same: also an empty file, and one that was changed since, whose generation isn't the object's.
TEST_F(TrashTest, AFileDeletedBeforeThePassThatSentItEndsLeavesNothingBehind) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    std::vector<sync::model::Action> sent;
    for (const auto& [path, content] : {std::pair{"/empty.txt", ""}, {"/changed.txt", "first"}, {"/plain.txt", "plain"}}) {
        put(v.engine, path, content);
        const auto file = db::query::fs::File::getFileByPath(v.id(), path);
        v.engine->upload(v.engine->onlyRemote(), file);
        sync::model::Action action;
        action.type = sync::model::ActionType::Upload;
        action.local = file;
        sent.push_back(action);
    }
    put(v.engine, "/changed.txt", "second");
    for (const auto* p : {"/empty.txt", "/changed.txt", "/plain.txt"}) del(v.engine, p);
    v.engine->onlyRemote().applyRemoteIndexMutation(sent);

    v.engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Sync;
    run<sync::Cloud>(v.engine);
    for (const auto* p : {"/empty.txt", "/changed.txt", "/plain.txt"}) {
        EXPECT_FALSE(db::query::fs::File::getFileByPath(v.id(), p)) << p << " came back by itself";
        EXPECT_TRUE(v.bucket->current(std::string(p).substr(1))) << p;
    }
    age(v.id(), "25 hours");
    for (int i = 0; i < 2; ++i) run<sync::Cloud>(v.engine);
    for (const auto* p : {"empty.txt", "changed.txt", "plain.txt"}) EXPECT_FALSE(v.bucket->current(p)) << p;
    EXPECT_EQ(waiting(v.id()), 0u);
}

// ---- the end of the wait ----

TEST_F(TrashTest, AfterItsTimeAFileGoesHereAndFromEveryBucket) {
    const auto f = withTwo({"/a.txt"});
    const auto key = keyOf(f, "/a.txt");
    del(f.engine(), "/a.txt");
    age(f.vault, "23 hours");
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_EQ(waiting(f.vault), 1u);
    age(f.vault, "2 hours");
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);   // one round: the vault's maintenance runs in it once
    EXPECT_EQ(held(f.engine()), 0u);
    EXPECT_FALSE(f.a->current(key));
    EXPECT_FALSE(f.b->current(key));
    EXPECT_EQ(waiting(f.vault), 0u);
}

TEST_F(TrashTest, AVaultHasATimeOfItsOwn) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    EXPECT_EQ(ops::trash::keep(superUser, id).seconds, 24 * 3600);
    EXPECT_EQ(ops::trash::keep(superUser, id).least_seconds, 0);
    EXPECT_EQ(ops::trash::setKeep(superUser, id, 7 * 86400).seconds, 7 * 86400);
    put(engine, "/a.txt", "a");
    del(engine, "/a.txt");
    age(id, "3 days");
    run<sync::Local>(engine);
    EXPECT_EQ(waiting(id), 1u);

    try {
        (void)ops::trash::setKeep(superUser, id, 0);
        FAIL() << "less time has to be confirmed";
    } catch (const ops::NeedsConfirmation& e) {
        EXPECT_EQ(e.code, ops::trash::KEEP_CONFIRM);
        EXPECT_NE(std::string(e.what()).find("no trash"), std::string::npos) << e.what();
    }
    EXPECT_EQ(ops::trash::keep(superUser, id).seconds, 7 * 86400);
    const auto off = ops::trash::setKeep(superUser, id, 0, true);
    EXPECT_EQ(off.seconds, 0);
    EXPECT_FALSE(off.warning.empty());
    run<sync::Local>(engine);
    EXPECT_EQ(waiting(id), 0u);
    put(engine, "/b.txt", "b");
    del(engine, "/b.txt");
    EXPECT_EQ(held(engine), 0u) << "without a trash nothing is held";
    EXPECT_EQ(ops::trash::setKeep(superUser, id, std::nullopt).seconds, 24 * 3600);
    EXPECT_THROW((void)ops::trash::setKeep(superUser, id, 8761LL * 3600), ops::Invalid);
    // The recovery settings live in the same row, and leave it alone.
    (void)ops::trash::setKeep(superUser, id, 5 * 86400);
    ops::recovery::Update update;
    update.mode = recovery::Mode::LocalSnapshots;
    (void)ops::recovery::update(superUser, id, update);
    EXPECT_EQ(ops::trash::keep(superUser, id).seconds, 5 * 86400);
}

TEST_F(TrashTest, WhereSyncReplacesFilesAnHourIsTheLeast) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    EXPECT_EQ(ops::trash::keep(superUser, v.id()).least_seconds, 3600);
    EXPECT_THROW((void)ops::trash::setKeep(superUser, v.id(), 0, true), ops::Invalid);
    EXPECT_THROW((void)ops::trash::setKeep(superUser, v.id(), 1800, true), ops::Invalid);
    EXPECT_EQ(ops::trash::setKeep(superUser, v.id(), 3600, true).seconds, 3600);
    // A setting from when the bucket had no say counts as an hour now.
    v.engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Mirror;
    EXPECT_EQ(ops::trash::setKeep(superUser, v.id(), 60, true).seconds, 60);
    v.engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Sync;
    EXPECT_EQ(ops::trash::keep(superUser, v.id()).seconds, 3600);
}

TEST_F(TrashTest, EmptiedByHandItIsGoneForGood) {
    const auto f = withTwo({"/a.txt", "/b.txt", "/c.txt"});
    const auto a = keyOf(f, "/a.txt"), b = keyOf(f, "/b.txt");
    for (const auto* p : {"/a.txt", "/b.txt"}) del(f.engine(), p);
    const auto id = idOf(f.vault, "/a.txt");
    EXPECT_THROW((void)ops::trash::empty(superUser, f.vault, {.ids = {id}}), ops::NeedsConfirmation);
    EXPECT_EQ(waiting(f.vault), 2u);
    EXPECT_EQ(ops::trash::empty(superUser, f.vault, {.ids = {id}, .confirm = true}).files, 1u);
    EXPECT_EQ(held(f.engine()), 2u) << "b.txt in the trash, and c.txt";
    EXPECT_THROW((void)ops::trash::restore(superUser, f.vault, {id}), ops::NotFound);
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_FALSE(f.a->current(a));
    EXPECT_FALSE(f.b->current(a));
    EXPECT_TRUE(f.a->current(b));
    const auto [code, out] = cli("trash empty " + f.id() + " --all --yes");
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find("Deleted 1 file"), std::string::npos) << out;
    EXPECT_EQ(audited("trash.empty", f), 2u);
}

// ---- restore ----

TEST_F(TrashTest, ARestoredFileIsTheOneItWasAndNothingIsSent) {
    const auto f = withTwo({});
    f.engine()->mkdir("/docs", superUser);
    f.engine()->mkdir("/docs/deep", superUser);
    put(f.engine(), "/docs/deep/a.txt", text("/docs/deep/a.txt"));
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    const auto before = row(f, "/docs/deep/a.txt");
    fs::Filesystem::remove(f.engine()->vaultPathToFusePath("/docs"), superUser->id);
    ASSERT_FALSE(row(f, "/docs/deep/a.txt"));
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    const auto listed = ops::trash::list(superUser, f.vault);
    ASSERT_EQ(listed.items.size(), 1u);
    EXPECT_EQ(listed.items[0].path, "/docs/deep/a.txt");
    EXPECT_EQ(listed.items[0].content, "here");
    EXPECT_EQ(listed.items[0].trashed_by, superUser->name());
    EXPECT_GT(listed.items[0].seconds_left.value_or(0), 23 * 3600);

    forget(f);
    EXPECT_EQ(back(f.vault, "/docs/deep/a.txt").restored_to, "/docs/deep/a.txt");
    const auto after = row(f, "/docs/deep/a.txt");
    ASSERT_TRUE(after);
    EXPECT_EQ(after->object_uid, before->object_uid);
    EXPECT_EQ(after->encryption_iv, before->encryption_iv);
    EXPECT_EQ(after->created_at, before->created_at);
    EXPECT_EQ(after->created_by, before->created_by);
    EXPECT_EQ(body(f.engine(), "/docs/deep/a.txt"), "content of /docs/deep/a.txt");
    EXPECT_EQ(held(f.engine()), 1u) << "once, at its place";
    age(f.vault, "2 days");
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    for (const auto& bucket : {f.a, f.b})
        for (const auto& r : bucket->requests())
            EXPECT_FALSE(r.op == test_support::versioned::VersionedBucket::Op::Put && r.key.starts_with("o/")) << r.key;
    EXPECT_TRUE(f.a->current(keyOf(f, "/docs/deep/a.txt")));
    EXPECT_TRUE(f.b->current(keyOf(f, "/docs/deep/a.txt")));
    EXPECT_EQ(body(f.engine(), "/docs/deep/a.txt"), "content of /docs/deep/a.txt");
}

TEST_F(TrashTest, ANameInUseIsNeverReplaced) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "one");
    del(engine, "/a.txt");
    put(engine, "/a.txt", "two");
    EXPECT_TRUE(ops::trash::list(superUser, id).items.at(0).name_in_use);
    EXPECT_EQ(back(id, "/a.txt").restored_to, "/a (restored).txt");
    del(engine, "/a.txt");
    put(engine, "/a.txt", "three");
    EXPECT_EQ(back(id, "/a.txt").restored_to, "/a (restored 2).txt");
    EXPECT_EQ(body(engine, "/a.txt"), "three");
    EXPECT_EQ(body(engine, "/a (restored).txt"), "one");
    EXPECT_EQ(body(engine, "/a (restored 2).txt"), "two");

    // Its folder's name is a file's now.
    engine->mkdir("/x", superUser);
    put(engine, "/x/b.txt", "b");
    fs::Filesystem::remove(engine->vaultPathToFusePath("/x"), superUser->id);
    put(engine, "/x", "a file");
    const auto report = ops::trash::restore(superUser, id, {idOf(id, "/x/b.txt")});
    EXPECT_EQ(report.failed, 1u);
    EXPECT_NE(report.files.at(0).error.value_or("").find("is a file now"), std::string::npos);
    EXPECT_EQ(body(engine, "/x"), "a file");
}

TEST_F(TrashTest, ContentThatOnlyABucketHasComesBackFromThere) {
    for (const bool cache : {false, true}) {
        const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
        if (cache) inCache(v.engine);
        put(v.engine, "/a.txt", text("/a.txt"));
        run<sync::Cloud>(v.engine);
        ASSERT_TRUE(sfs::remove(db::query::fs::File::getFileByPath(v.id(), "/a.txt")->backing_path));
        del(v.engine, "/a.txt");
        EXPECT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "bucket");
        run<sync::Cloud>(v.engine);
        EXPECT_EQ(back(v.id(), "/a.txt").restored_to, "/a.txt");
        EXPECT_EQ(held(v.engine), cache ? 0u : 1u);
        EXPECT_EQ(body(v.engine, "/a.txt"), text("/a.txt"));
        run<sync::Cloud>(v.engine);
        EXPECT_TRUE(v.bucket->current(v.engine->objectKeyOf(*db::query::fs::File::getFileByPath(v.id(), "/a.txt"))));
    }
}

TEST_F(TrashTest, ArchivedContentComesBackAsAFileThatNeedsARestore) {
    const auto f = withTwo({"/a.txt"}, "deep_archive");
    const auto a = *row(f, "/a.txt");
    evict(f, "/a.txt");
    f.b->deleteObject(keyOf(f, "/a.txt"));
    for (const auto& r : f.engine()->remotes())
        if (r->row().name == "b2") db::query::sync::RemoteObjectIndex::deleteKey(r->ref(), keyOf(f, "/a.txt"));
    del(f.engine(), "/a.txt");
    const auto item = ops::trash::list(superUser, f.vault).items.at(0);
    EXPECT_EQ(item.content, "archived");
    EXPECT_FALSE(item.conditions.empty());
    const auto one = back(f.vault, "/a.txt");
    EXPECT_EQ(one.archived, "DEEP_ARCHIVE");
    EXPECT_EQ(row(f, "/a.txt")->encryption_iv, a.encryption_iv);
    EXPECT_THROW((void)read(f, "/a.txt"), std::exception);
}

TEST_F(TrashTest, OnlyWhoeverMaySeeAndDeleteAFileCan) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "a");
    del(engine, "/a.txt");
    const auto other = stranger();
    EXPECT_THROW((void)ops::trash::list(other, id), ops::Denied);
    EXPECT_THROW((void)ops::trash::keep(other, id), ops::Denied);
    EXPECT_THROW((void)ops::trash::setKeep(other, id, 60, true), ops::Denied);
    EXPECT_THROW((void)ops::trash::restore(other, id, {idOf(id, "/a.txt")}), ops::NotFound) << "and no word that it exists";
    EXPECT_THROW((void)ops::trash::empty(other, id, {.ids = {idOf(id, "/a.txt")}, .confirm = true}), ops::NotFound);
    EXPECT_EQ(ops::trash::empty(other, id, {.all = true, .confirm = true}).files, 0u);
    EXPECT_EQ(waiting(id), 1u);
}

TEST_F(TrashTest, WhatEndsFilesForGoodNeedsAFreshSignInAndNoAgentHasIt) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "a");
    del(engine, "/a.txt");
    const std::vector ids{idOf(id, "/a.txt")};
    {
        const auth::stepup::Scope scope(auth::stepup::Channel::Agent);
        EXPECT_THROW((void)ops::trash::empty(superUser, id, {.ids = ids, .confirm = true}), ops::StepUpRequired);
        EXPECT_THROW((void)ops::trash::setKeep(superUser, id, 3600, true), ops::StepUpRequired);
        EXPECT_NO_THROW((void)ops::trash::setKeep(superUser, id, 7 * 86400)) << "longer deletes nothing";
    }
    {
        const protocols::shell::AgentCallScope agent;
        const auto vault = std::to_string(id);
        for (const auto& line : {"trash empty " + vault + " --all --yes", "trash keep " + vault + " 1h --yes"})
            EXPECT_NE(cli(line).second.find("not available to agents"), std::string::npos) << line;
        EXPECT_NE(cli("trash list " + vault).second.find("/a.txt"), std::string::npos);
        const auto [code, out] = cli("trash restore " + vault + " " + std::to_string(ids[0]));
        EXPECT_EQ(code, 0) << out;
    }
    EXPECT_EQ(waiting(id), 0u);
    EXPECT_EQ(body(engine, "/a.txt"), "a");
}

// `vh trash` and the console's commands say the same.
TEST_F(TrashTest, TheCommandLineAndTheConsoleSeeTheSame) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "a");
    put(engine, "/b.txt", "bb");
    del(engine, "/a.txt");
    del(engine, "/b.txt");
    const auto session = vh::test::parity::ws(superUser);
    const auto ws = protocols::ws::handler::Trash::list({{"vault_id", id}}, session);
    EXPECT_EQ(cliJson("trash list " + std::to_string(id) + ""), ws.at("trash"));
    EXPECT_EQ(ws.at("trash").at("files"), 2);
    EXPECT_EQ(ws.at("trash").at("items").at(0).at("path"), "/b.txt") << "the newest first";
    const auto one = protocols::ws::handler::Trash::list({{"vault_id", id}, {"limit", 1}}, session).at("trash");
    EXPECT_EQ(one.at("items").size(), 1u);
    const auto rest = protocols::ws::handler::Trash::list({{"vault_id", id}, {"before", one.at("next")}}, session).at("trash");
    EXPECT_EQ(rest.at("items").at(0).at("path"), "/a.txt");
    EXPECT_EQ(protocols::ws::handler::Trash::list({{"vault_id", id}, {"path", "/a.txt"}}, session).at("trash").at("files"), 1);
    EXPECT_EQ(cliJson("trash keep " + std::to_string(id) + " 7d").at("seconds"), 7 * 86400);
    EXPECT_EQ(protocols::ws::handler::Trash::keepGet({{"vault_id", id}}, session).at("keep").at("setting_seconds"), 7 * 86400);
    EXPECT_NE(cli("trash keep " + std::to_string(id) + " sometimes").first, 0);
    EXPECT_NE(cli("trash empty " + std::to_string(id)).first, 0) << "neither ids nor --all";
}

// ---- objects under their files' names ----

TEST_F(TrashTest, AnotherFileWithTheNameTakesItsPlaceInTheBucketOnlyOnceItsContentIsSafe) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "one");
    run<sync::Cloud>(v.engine);
    ASSERT_TRUE(sfs::remove(db::query::fs::File::getFileByPath(v.id(), "/a.txt")->backing_path));
    del(v.engine, "/a.txt");
    ASSERT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "bucket");
    put(v.engine, "/a.txt", "two");
    run<sync::Cloud>(v.engine);
    EXPECT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "here") << "it was fetched before the upload";
    EXPECT_EQ(back(v.id(), "/a.txt").restored_to, "/a (restored).txt");
    EXPECT_EQ(body(v.engine, "/a (restored).txt"), "one");
    EXPECT_EQ(body(v.engine, "/a.txt"), "two");
}

TEST_F(TrashTest, TheEndOfAFileLeavesAnotherFilesObjectAlone) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "one");
    run<sync::Cloud>(v.engine);
    del(v.engine, "/a.txt");
    put(v.engine, "/a.txt", "two");
    run<sync::Cloud>(v.engine);
    age(v.id(), "2 days");
    for (int i = 0; i < 2; ++i) run<sync::Cloud>(v.engine);
    EXPECT_EQ(waiting(v.id()), 0u);
    EXPECT_TRUE(v.bucket->current("a.txt"));
    EXPECT_EQ(body(v.engine, "/a.txt"), "two");
    // Two in the trash that had the name one after the other: the first one's end doesn't take the second one's object.
    del(v.engine, "/a.txt");
    age(v.id(), "20 hours");
    put(v.engine, "/a.txt", "three");
    run<sync::Cloud>(v.engine);
    del(v.engine, "/a.txt");
    age(v.id(), "5 hours");
    run<sync::Cloud>(v.engine);
    EXPECT_EQ(waiting(v.id()), 1u);
    EXPECT_TRUE(v.bucket->current("a.txt"));
    EXPECT_EQ(back(v.id(), "/a.txt").restored_to, "/a.txt");
    EXPECT_EQ(body(v.engine, "/a.txt"), "three");
    run<sync::Cloud>(v.engine);
    EXPECT_TRUE(v.bucket->current("a.txt"));
}

// Deleted before it was ever sent: what comes to the bucket under its name later is somebody else's.
TEST_F(TrashTest, AnObjectThatCameAfterTheDeleteIsNotTheTrashedFiles) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "mine");
    del(v.engine, "/a.txt");
    (void)v.bucket->seed("a.txt", std::string("theirs"));
    run<sync::Cloud>(v.engine);
    EXPECT_TRUE(db::query::fs::File::getFileByPath(v.id(), "/a.txt")) << "it is hidden";
    age(v.id(), "2 days");
    run<sync::Cloud>(v.engine);
    EXPECT_EQ(waiting(v.id()), 0u);
    EXPECT_TRUE(v.bucket->current("a.txt"));
}

// Sent and deleted before the bucket was ever listed again: the object is still the file's own, and the file stays deleted.
// One that came under the name afterwards is not.
// An empty file has no content to keep and no generation, and its object is its own all the same.
TEST_F(TrashTest, AnEmptyFilesObjectGoesWithIt) {
    for (const bool opaque : {false, true}) {
        const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, opaque);
        put(v.engine, "/empty.txt", "");
        run<sync::Cloud>(v.engine);
        const auto key = v.engine->objectKeyOf(*db::query::fs::File::getFileByPath(v.id(), "/empty.txt"));
        ASSERT_TRUE(v.bucket->current(key));
        del(v.engine, "/empty.txt");
        EXPECT_EQ(ops::trash::list(superUser, v.id()).files, 1u);
        run<sync::Cloud>(v.engine);
        EXPECT_TRUE(v.bucket->current(key));
        EXPECT_EQ(ops::trash::empty(superUser, v.id(), {.all = true, .confirm = true}).files, 1u);
        run<sync::Cloud>(v.engine);
        EXPECT_FALSE(v.bucket->current(key));
    }
}

TEST_F(TrashTest, AnObjectSentJustBeforeTheDeleteIsTheFilesOwn) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    for (const auto* p : {"/a.txt", "/b.txt"}) put(v.engine, p, "mine");
    run<sync::Cloud>(v.engine);
    for (const auto* p : {"/a.txt", "/b.txt"}) del(v.engine, p);
    v.bucket->setNow(std::time(nullptr) + 60);
    (void)v.bucket->seed("b.txt", std::string("theirs"));
    run<sync::Cloud>(v.engine);   // from the index, which doesn't know of it yet
    EXPECT_FALSE(db::query::fs::File::getFileByPath(v.id(), "/a.txt")) << "a deleted file came back";
    age(v.id(), "2 days");
    run<sync::Cloud>(v.engine);
    EXPECT_EQ(waiting(v.id()), 0u);
    EXPECT_FALSE(v.bucket->current("a.txt"));
    EXPECT_TRUE(v.bucket->current("b.txt")) << "somebody else's object";
    EXPECT_TRUE(db::query::fs::File::getFileByPath(v.id(), "/b.txt"));
    EXPECT_FALSE(db::query::fs::File::getFileByPath(v.id(), "/a.txt"));
}

// Edited after it was sent, then deleted: the bucket's older content is its own too, and doesn't come back as a file.
TEST_F(TrashTest, AnOlderContentInTheBucketIsTheFilesOwn) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "one");
    run<sync::Cloud>(v.engine);
    put(v.engine, "/a.txt", "two");
    del(v.engine, "/a.txt");
    run<sync::Cloud>(v.engine);
    EXPECT_FALSE(db::query::fs::File::getFileByPath(v.id(), "/a.txt"));
    age(v.id(), "2 days");
    run<sync::Cloud>(v.engine);
    EXPECT_EQ(waiting(v.id()), 0u);
    EXPECT_FALSE(v.bucket->current("a.txt"));
}

// The same, seen by a listing while both wait.
TEST_F(TrashTest, AListingTellsWhoseTheObjectIsWhileTheFileWaits) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    for (const auto* p : {"/a.txt", "/b.txt"}) put(v.engine, p, "mine");
    run<sync::Cloud>(v.engine);
    for (const auto* p : {"/a.txt", "/b.txt"}) del(v.engine, p);
    v.bucket->setNow(std::time(nullptr) + 60);
    (void)v.bucket->seed("b.txt", std::string("theirs"));
    for (const auto* key : {"a.txt", "b.txt"}) listed(v, key);
    run<sync::Cloud>(v.engine);
    EXPECT_FALSE(db::query::fs::File::getFileByPath(v.id(), "/a.txt")) << "a deleted file came back";
    EXPECT_TRUE(db::query::fs::File::getFileByPath(v.id(), "/b.txt")) << "somebody else's file is hidden";
}

TEST_F(TrashTest, AnArchivedOnlyCopyHoldsUpAFileOfItsNameAndSaysWhy) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "one");
    run<sync::Cloud>(v.engine);
    ASSERT_TRUE(sfs::remove(db::query::fs::File::getFileByPath(v.id(), "/a.txt")->backing_path));
    del(v.engine, "/a.txt");
    db::Transactions::exec("test_trash::archived", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET storage_class = 'DEEP_ARCHIVE' WHERE vault_id = $1", pqxx::params{v.id()});
    });
    put(v.engine, "/a.txt", "two");
    try {
        trash::keepBeforeOverwrite(*v.engine, v.engine->onlyRemote(), "/a.txt");
        FAIL() << "the only copy would be written over";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("vh trash empty"), std::string::npos) << e.what();
    }
}

// ---- sync, programs, room ----

TEST_F(TrashTest, WhatSyncTakesAwayWaitsToo) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    put(v.engine, "/a.txt", text("/a.txt"));
    v.engine->removeLocally(sfs::path("/a.txt"));
    const auto item = ops::trash::list(superUser, v.id()).items.at(0);
    EXPECT_EQ(item.cause, "sync");
    EXPECT_EQ(item.content, "here");
    EXPECT_FALSE(item.trashed_by);
    EXPECT_EQ(back(v.id(), "/a.txt").restored_to, "/a.txt");
    EXPECT_EQ(body(v.engine, "/a.txt"), text("/a.txt"));
}

TEST_F(TrashTest, OfAProgramsManySavesOneAnHourAndTheNewestStay) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/doc.txt", "save 0");
    const auto save = [&](const int n) {   // as an editor does: a new file, and a rename over the old one
        put(engine, "/doc.tmp", "save " + std::to_string(n));
        EXPECT_EQ(fs::Filesystem::rename(engine->vaultPathToFusePath("/doc.tmp"), engine->vaultPathToFusePath("/doc.txt"),
                                         superUser, engine, fs::RenameMode::Replace), 0);
    };
    for (int n = 1; n <= 6; ++n) save(n);
    EXPECT_EQ(body(engine, "/doc.txt"), "save 6");
    EXPECT_EQ(db::query::fs::Trash::waitingAt(id, "/doc.txt").size(), 2u);
    EXPECT_EQ(held(engine), 3u) << "the file, the first save and the last one";
    age(id, "61 minutes");
    save(7);
    save(8);
    EXPECT_EQ(db::query::fs::Trash::waitingAt(id, "/doc.txt").size(), 3u) << "the first, what an hour ended with, the last";
    // What a person deletes always stays.
    del(engine, "/doc.txt");
    put(engine, "/doc.txt", "again");
    del(engine, "/doc.txt");
    EXPECT_EQ(db::query::fs::Trash::waitingAt(id, "/doc.txt").size(), 5u);
}

TEST_F(TrashTest, RoomComesFromTheOldest) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    for (const auto* p : {"/old", "/older", "/new"}) put(engine, p, megabyte());
    engine->vault->quota = storage::Engine::MIN_FREE_SPACE + (7 << 19);   // room for three and a half of them
    del(engine, "/older");
    age(id, "1 hour");
    del(engine, "/old");
    age(id, "1 hour");
    del(engine, "/new");
    recovery::store::invalidateUsage(id);
    ASSERT_LT(engine->freeSpace(), kMegabyte);

    EXPECT_LT(engine->freeSpaceFor(4 << 20), 4u << 20) << "what may go isn't enough";
    EXPECT_EQ(waiting(id), 3u) << "so nothing goes";
    EXPECT_GE(trash::roomFor(*engine, 2 << 20), 2u << 20);
    EXPECT_EQ(waiting(id), 3u) << "a question frees nothing";
    EXPECT_GE(engine->freeSpaceFor(1 << 20), 1u << 20);
    EXPECT_FALSE(inTrash(id, "/older"));
    EXPECT_TRUE(inTrash(id, "/old"));
    EXPECT_TRUE(inTrash(id, "/new"));
    EXPECT_EQ(whyGone(id, "/older"), "room");
    EXPECT_GE(engine->freeSpaceFor(3 << 20), 3u << 20) << "what a person deleted may go within the hour";
    EXPECT_FALSE(inTrash(id, "/new"));
}

TEST_F(TrashTest, OnAFullDiskACopyGoesBeforeAFile) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    const std::string megabyte(1 << 20, 'x');
    put(v.engine, "/a", megabyte);
    run<sync::Cloud>(v.engine);
    del(v.engine, "/a");
    db::Transactions::exec("test_trash::verified", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET verified = true WHERE vault_id = $1", pqxx::params{v.id()});
    });
    v.engine->vault->quota = storage::Engine::MIN_FREE_SPACE + (3 << 19);
    recovery::store::invalidateUsage(v.id());
    EXPECT_GE(v.engine->freeSpaceFor(1 << 20), 1u << 20);
    EXPECT_EQ(waiting(v.id()), 1u) << "it still waits, in the bucket";
    EXPECT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "bucket");
    v.engine->vault->quota = 0;
    EXPECT_EQ(back(v.id(), "/a").restored_to, "/a");
    EXPECT_EQ(body(v.engine, "/a"), megabyte);
}

// ---- how much the trash may take ----

TEST_F(TrashTest, TheOldestGoWhenTheTrashOfAllVaultsIsFull) {
    server("24h", "3MB");
    const auto one = localVault(), two = localVault();
    for (const auto* p : {"/1", "/2"}) put(one, p, megabyte());
    for (const auto* p : {"/3", "/4"}) put(two, p, megabyte());
    del(one, "/1");
    age(one->vault->id, "10 minutes");
    del(one, "/2");
    EXPECT_TRUE(inTrash(one->vault->id, "/1"));
    del(two, "/3");
    EXPECT_FALSE(inTrash(one->vault->id, "/1")) << "sealed, three of them are more than 3 MB";
    EXPECT_EQ(whyGone(one->vault->id, "/1"), "size");
    EXPECT_TRUE(inTrash(one->vault->id, "/2"));
    EXPECT_TRUE(inTrash(two->vault->id, "/3"));

    // A vault's own limit is below the server's, and concerns only that vault.
    const auto id = two->vault->id;
    EXPECT_EQ(ops::trash::setMaxBytes(superUser, id, 3 * kMegabyte / 2).limit_bytes, 3 * kMegabyte / 2);
    del(two, "/4");
    EXPECT_FALSE(inTrash(id, "/3"));
    EXPECT_TRUE(inTrash(id, "/4"));
    EXPECT_TRUE(inTrash(one->vault->id, "/2"));
    EXPECT_EQ(ops::trash::setMaxBytes(superUser, id, std::nullopt).limit_bytes, 3 * kMegabyte);

    // A lower limit counts for what is there, with the next pass, and says so before.
    try {
        (void)ops::trash::setServer(superUser, {.max_size = "1MB"});
        FAIL() << "files would go without a word";
    } catch (const ops::NeedsConfirmation& e) {
        EXPECT_NE(std::string(e.what()).find("oldest files go"), std::string::npos) << e.what();
    }
    server("24h", "2MB");
    run<sync::Local>(two);
    EXPECT_FALSE(inTrash(one->vault->id, "/2")) << "sealed, two are more than 2 MB";
    EXPECT_TRUE(inTrash(id, "/4"));
}

TEST_F(TrashTest, AFileLargerThanTheTrashIsNotKeptAndThatIsSaidBefore) {
    server("24h", "2MB");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/small", text("/small"));
    engine->mkdir("/dir", superUser);
    put(engine, "/dir/large", megabyte() + megabyte() + megabyte());
    put(engine, "/dir/other", text("/dir/other"));

    const auto small = ops::trash::check(superUser, id, {"/small"});
    EXPECT_TRUE(small.undo);
    EXPECT_NE(small.text.find("24 hours"), std::string::npos) << small.text;
    const auto large = ops::trash::check(superUser, id, {"/dir/large"});
    EXPECT_FALSE(large.undo);
    EXPECT_NE(large.text.find("too large for the trash"), std::string::npos) << large.text;
    EXPECT_NE(large.text.find("undone"), std::string::npos) << large.text;
    const auto folder = ops::trash::check(superUser, id, {"/dir"});
    EXPECT_TRUE(folder.undo);
    EXPECT_EQ(folder.files, 2u);
    EXPECT_EQ(folder.too_large, 1u);

    del(engine, "/small");
    del(engine, "/dir/large");
    EXPECT_TRUE(inTrash(id, "/small")) << "nothing goes for a file that can't stay";
    EXPECT_FALSE(inTrash(id, "/dir/large"));
    EXPECT_EQ(whyGone(id, "/dir/large"), "size");
    EXPECT_EQ(held(engine), 2u) << "/small in the trash, and /dir/other";
}

// Its bucket still has it: it waits there.
TEST_F(TrashTest, AFileTooLargeForTheTrashWaitsInItsBucket) {
    server("24h", "2MB");
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    const auto large = megabyte() + megabyte() + megabyte();
    put(v.engine, "/sent", large);
    run<sync::Cloud>(v.engine);
    put(v.engine, "/unsent", large);
    db::Transactions::exec("test_trash::verified", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET verified = true WHERE vault_id = $1", pqxx::params{v.id()});
    });
    EXPECT_TRUE(ops::trash::check(superUser, v.id(), {"/sent"}).undo);
    EXPECT_FALSE(ops::trash::check(superUser, v.id(), {"/unsent"}).undo);
    del(v.engine, "/sent");
    del(v.engine, "/unsent");
    EXPECT_EQ(whyGone(v.id(), "/unsent"), "size");
    ASSERT_TRUE(inTrash(v.id(), "/sent"));
    EXPECT_EQ(held(v.engine), 0u);
    const auto list = ops::trash::list(superUser, v.id());
    EXPECT_EQ(list.items.at(0).content, "bucket");
    EXPECT_EQ(list.here_bytes, 0u);
    EXPECT_GE(list.bucket_bytes, large.size());
    EXPECT_EQ(back(v.id(), "/sent").restored_to, "/sent");
    EXPECT_EQ(body(v.engine, "/sent"), large);
}

// Nobody was asked about what sync replaces or removes: that stays for an hour, and sync waits when there is no room.
TEST_F(TrashTest, WhatSyncTookAwayWithinTheHourStaysAndSyncWaits) {
    server("24h", "2MB");
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    for (const auto* p : {"/1", "/2", "/mine"}) put(v.engine, p, megabyte());
    v.engine->removeLocally(sfs::path("/1"));
    EXPECT_THROW(v.engine->removeLocally(sfs::path("/2")), sync::model::SyncStalled);
    EXPECT_TRUE(db::query::fs::File::getFileByPath(v.id(), "/2")) << "nothing was removed";
    del(v.engine, "/mine");
    EXPECT_TRUE(inTrash(v.id(), "/1")) << "what a person deletes doesn't push it out";
    EXPECT_EQ(whyGone(v.id(), "/mine"), "size");
    server("24h", "1MB");
    run<sync::Local>(v.engine);
    EXPECT_TRUE(inTrash(v.id(), "/1")) << "nor does a lower limit";

    age(v.id(), "61 minutes");
    v.engine->removeLocally(sfs::path("/2"));
    EXPECT_FALSE(inTrash(v.id(), "/1"));
    EXPECT_TRUE(inTrash(v.id(), "/2")) << "larger than the whole limit, and kept for its hour";
}

// A pass that has to wait says so, and isn't one that failed.
TEST_F(TrashTest, APassThatWaitsForTheTrashSaysWhatFor) {
    server("24h", "2MB");
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    for (const auto* p : {"/1", "/2"}) put(v.engine, p, megabyte());
    v.engine->removeLocally(sfs::path("/1"));
    const auto task = std::make_shared<sync::Local>(v.engine);
    task->event = std::make_shared<sync::model::Event>();
    task->push(std::make_shared<sync::tasks::Delete>(v.engine, db::query::fs::File::getFileByPath(v.id(), "/2"),
                                                     task->op(sync::model::Throughput::Metric::DELETE), sync::tasks::Delete::Type::LOCAL));
    task->processFutures();
    EXPECT_EQ(task->event->status, sync::model::Event::Status::STALLED);
    EXPECT_NE(task->event->stall_reason.find("room in the trash"), std::string::npos) << task->event->stall_reason;
    EXPECT_TRUE(task->event->error_message.empty()) << task->event->error_message;
}

// ---- a disk that is low ----

TEST_F(TrashTest, ALowDiskEmptiesTheTrashEarlyUntilThereIsRoomAgain) {
    server("24h", "off", "10%");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    for (const auto* p : {"/1", "/2", "/3"}) {
        put(engine, p, megabyte());
        del(engine, p);
        age(id, "1 minute");
    }
    const auto gone = [id] { return 3 - db::query::fs::Trash::waiting(id).size(); };
    disk([&] { return (10ULL << 30) - 2 * kMegabyte + gone() * kMegabyte; });   // two short of a tenth
    const auto text = ops::trash::check(superUser, id, {"/"}).text;
    EXPECT_NE(text.find("low on disk space"), std::string::npos) << text;
    EXPECT_TRUE(ops::trash::server(superUser).disk->low);
    run<sync::Local>(engine);
    EXPECT_FALSE(inTrash(id, "/1"));
    EXPECT_FALSE(inTrash(id, "/2"));
    EXPECT_TRUE(inTrash(id, "/3")) << "there is room again";
    EXPECT_EQ(whyGone(id, "/1"), "disk");
    disk([] { return 1ULL << 30; });
    run<sync::Local>(engine);
    EXPECT_EQ(waiting(id), 0u) << "all of it, when it stays low";
}

TEST_F(TrashTest, OnALowDiskWhatSyncTookAwayStaysForItsHourAndSyncWaits) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    for (const auto* p : {"/sync", "/mine"}) put(v.engine, p, megabyte());
    v.engine->removeLocally(sfs::path("/sync"));
    EXPECT_NO_THROW(trash::requireRoomForSync(*v.engine));
    del(v.engine, "/mine");
    disk([] { return 8ULL << 30; });   // low, and more than what always stays free
    trash::expire(*v.engine);
    EXPECT_TRUE(inTrash(v.id(), "/sync"));
    EXPECT_FALSE(inTrash(v.id(), "/mine"));
    EXPECT_THROW(trash::requireRoomForSync(*v.engine), sync::model::SyncStalled);
    age(v.id(), "61 minutes");
    trash::expire(*v.engine);
    EXPECT_FALSE(inTrash(v.id(), "/sync"));
    EXPECT_NO_THROW(trash::requireRoomForSync(*v.engine)) << "nothing is left that it could wait for";
}

// Some file systems show freed space only later: until then it isn't freed a second time.
TEST_F(TrashTest, SpaceThatIsStillComingIsNotFreedAgain) {
    server("24h", "off", "10%");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    for (const auto* p : {"/1", "/2", "/3"}) {
        put(engine, p, megabyte());
        del(engine, p);
        age(id, "1 minute");
    }
    disk([] { return (10ULL << 30) - kMegabyte / 2; });   // whatever goes
    for (int i = 0; i < 3; ++i) trash::keepWithinLimits(*engine);
    EXPECT_FALSE(inTrash(id, "/1"));
    EXPECT_TRUE(inTrash(id, "/2"));
    EXPECT_TRUE(inTrash(id, "/3"));
}

// What a bucket has as well makes room only from other such copies.
TEST_F(TrashTest, ACopyOfWhatABucketHoldsPushesNoLastCopyOut) {
    server("24h", "3MB");
    const auto local = localVault();
    for (const auto* p : {"/1", "/2"}) {
        put(local, p, megabyte());
        del(local, p);
    }
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    put(v.engine, "/sent", megabyte());
    run<sync::Cloud>(v.engine);
    db::Transactions::exec("test_trash::verified", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET verified = true WHERE vault_id = $1", pqxx::params{v.id()});
    });
    del(v.engine, "/sent");
    EXPECT_TRUE(inTrash(local->vault->id, "/1"));
    EXPECT_TRUE(inTrash(local->vault->id, "/2"));
    ASSERT_TRUE(inTrash(v.id(), "/sent"));
    EXPECT_EQ(held(v.engine), 0u) << "it waits in its bucket";
    EXPECT_EQ(back(v.id(), "/sent").restored_to, "/sent");
    put(v.engine, "/unsent", megabyte());
    del(v.engine, "/unsent");
    EXPECT_FALSE(inTrash(local->vault->id, "/1")) << "a last copy is worth as much as another";
    EXPECT_TRUE(inTrash(v.id(), "/unsent"));
}

// The trash of a deleted vault that can be restored takes the same disk, counts, and gives way like any other.
TEST_F(TrashTest, ADeletedVaultsTrashDoesNotBlockTheOthers) {
    server("24h", "3MB");
    const auto gone = localVault(), engine = localVault();
    const auto was = gone->vault->id;
    for (const auto* p : {"/1", "/2"}) {
        put(gone, p, megabyte());
        del(gone, p);
        age(was, "1 minute");
    }
    (void)vault::retention::schedule(was, superUser->id, false, false);
    EXPECT_GE(ops::trash::server(superUser).here_bytes, 2 * kMegabyte);
    put(engine, "/mine", megabyte());
    EXPECT_TRUE(ops::trash::check(superUser, engine->vault->id, {"/mine"}).undo);
    del(engine, "/mine");
    EXPECT_TRUE(inTrash(engine->vault->id, "/mine"));
    EXPECT_FALSE(inTrash(was, "/1"));
    EXPECT_TRUE(inTrash(was, "/2"));
    ASSERT_TRUE(vault::retention::restore(was));
    EXPECT_EQ(back(was, "/2").restored_to, "/2");
}

// An earlier version keeps the content already: the trash takes no room for it, and the size limit has no say.
TEST_F(TrashTest, WhatAnEarlierVersionKeepsNeedsNoRoom) {
    server("24h", "2MB");
    const auto other = localVault(), engine = localVault();
    const auto id = engine->vault->id;
    put(other, "/last", megabyte());
    del(other, "/last");
    db::Transactions::exec("test_trash::versioning", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO vault_recovery_policy (vault_id, local_versioning) VALUES ($1, true) "
                 "ON CONFLICT (vault_id) DO UPDATE SET local_versioning = true", pqxx::params{id});
    });
    recovery::local::invalidatePolicy(id);
    const auto large = megabyte() + megabyte() + megabyte();
    put(engine, "/large", large);
    EXPECT_TRUE(ops::trash::check(superUser, id, {"/large"}).undo);
    del(engine, "/large");
    EXPECT_TRUE(inTrash(other->vault->id, "/last"));
    ASSERT_TRUE(inTrash(id, "/large"));
    EXPECT_EQ(ops::trash::list(superUser, id).here_bytes, 0u);
    EXPECT_EQ(back(id, "/large").restored_to, "/large");
    EXPECT_EQ(body(engine, "/large"), large);
}

// The limit is for what lies on the disk, sealed: a file just below it in plain bytes is above it.
TEST_F(TrashTest, TheQuestionWeighsAFileAsTheTrashDoes) {
    server("24h", "2MB");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/edge", std::string(2 * kMegabyte - 8, 'x'));
    ASSERT_GT(sfs::file_size(db::query::fs::File::getFileByPath(id, "/edge")->backing_path), 2 * kMegabyte);
    EXPECT_FALSE(ops::trash::check(superUser, id, {"/edge"}).undo);
    del(engine, "/edge");
    EXPECT_FALSE(inTrash(id, "/edge"));
}

// ---- the warning, and what always stays free ----

TEST_F(TrashTest, ALowDiskIsToldAlsoWhenTheTrashMadeRoomAgain) {
    server("24h", "off", "10%");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    db::Transactions::exec("test_trash::forget", [](pqxx::work& txn) {
        txn.exec("UPDATE files_trashed SET emptied_at = emptied_at - interval '2 days' WHERE emptied_why = 'disk'");
    });
    const auto finding = [] {
        stats::model::DashboardCardSummary card;
        card.severity = "healthy";
        stats::model::addLowDiskFinding(card, trash::diskState());
        return card;
    };
    disk([] { return 50ULL << 30; });
    EXPECT_TRUE(finding().warnings.empty());
    EXPECT_EQ(ops::trash::server(superUser).disk->warning, "");

    for (const auto* p : {"/1", "/2"}) {
        put(engine, p, megabyte());
        del(engine, p);
        age(id, "1 minute");
    }
    const auto gone = [id] { return 2 - db::query::fs::Trash::waiting(id).size(); };
    disk([&] { return (10ULL << 30) - kMegabyte / 2 + gone() * kMegabyte; });
    auto card = finding();
    ASSERT_EQ(card.warnings.size(), 1u);
    EXPECT_EQ(card.warnings[0].code, "system.storage.low_disk");
    EXPECT_NE(card.warnings[0].message.find("is low on disk space"), std::string::npos) << card.warnings[0].message;
    EXPECT_EQ(card.warnings[0].message.find("emptied early"), std::string::npos) << card.warnings[0].message;
    EXPECT_EQ(card.severity, "warning");

    trash::keepWithinLimits(*engine);
    ASSERT_FALSE(trash::disk()->low()) << "one file was enough";
    card = finding();
    ASSERT_EQ(card.warnings.size(), 1u) << "nobody would hear of it otherwise";
    EXPECT_NE(card.warnings[0].message.find("1MB of trash was emptied early"), std::string::npos) << card.warnings[0].message;
    EXPECT_EQ(card.severity, "healthy");
    EXPECT_EQ(ops::trash::server(superUser).disk->warning, card.warnings[0].message) << "the same words everywhere";
    EXPECT_NE(cli("trash server").second.find(card.warnings[0].message), std::string::npos);

    db::Transactions::exec("test_trash::later", [](pqxx::work& txn) {
        txn.exec("UPDATE files_trashed SET emptied_at = emptied_at - interval '25 hours' WHERE emptied_why = 'disk'");
    });
    EXPECT_TRUE(finding().warnings.empty()) << "it goes by itself";
    ASSERT_TRUE(health::findClass("system.storage.low_disk"));
    EXPECT_TRUE(health::findClass("system.storage.low_disk")->notifies);
}

TEST_F(TrashTest, ADiskThatIsLowWithNothingToEmptyIsToldToo) {
    disk([] { return 6ULL << 30; });
    const auto state = trash::diskState();
    ASSERT_TRUE(state);
    EXPECT_NE(trash::describe(*state).find("Nothing is left in the trash"), std::string::npos) << trash::describe(*state);
    EXPECT_EQ(trash::describe(*state).find("wait until"), std::string::npos);
}

TEST_F(TrashTest, BelowWhatStaysFreeNothingNewIsWrittenAndTheRestGoesOn) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/old", "content");
    put(engine, "/other", "content");
    disk([] { return 4ULL << 30; });              // of 100 GB, 5 GB stay free
    ASSERT_TRUE(trash::disk()->full());
    EXPECT_EQ(engine->freeSpace(), 0u);
    try {
        put(engine, "/new", "x");
        FAIL() << "it was written";
    } catch (const storage::disk::Full& e) {
        EXPECT_EQ(e.code().value(), ENOSPC);
        EXPECT_NE(std::string(e.what()).find("disk.keep_free"), std::string::npos) << e.what();
    }
    EXPECT_FALSE(db::query::fs::File::getFileByPath(id, "/new"));
    EXPECT_FALSE(storage::disk::fitsNow(1)) << "the mounted drive";
    EXPECT_NE(engine->whyNoRoom(1).find("disk space"), std::string::npos) << engine->whyNoRoom(1);
    stats::model::DashboardCardSummary card;
    card.severity = "healthy";
    stats::model::addLowDiskFinding(card, trash::diskState());
    ASSERT_EQ(card.errors.size(), 1u);
    EXPECT_NE(card.errors[0].message.find("New files"), std::string::npos) << card.errors[0].message;

    EXPECT_EQ(body(engine, "/old"), "content");
    del(engine, "/old");
    ASSERT_TRUE(inTrash(id, "/old"));
    EXPECT_EQ(back(id, "/old").restored_to, "/old") << "its content is here, nothing is written";
    del(engine, "/other");
    EXPECT_EQ(ops::trash::empty(superUser, id, {.all = true, .confirm = true}).files, 1u);
    disk([] { return 6ULL << 30; });
    put(engine, "/new", "x");
    EXPECT_EQ(body(engine, "/new"), "x");
}

// The disk's reserve is the disk's: a small quota loses nothing to it, and a large one promises nothing the disk hasn't got.
TEST_F(TrashTest, WhatStaysFreeIsNotTakenFromAQuota) {
    const auto engine = localVault();
    engine->vault->quota = 1ULL << 30;
    disk([] { return 50ULL << 30; });
    EXPECT_GT(engine->freeSpace(), 900ULL << 20);
    EXPECT_EQ(engine->whyNoRoom(2ULL << 30), "Not enough space in the vault");
    engine->vault->quota = 80ULL << 30;
    EXPECT_EQ(engine->freeSpace(), 45ULL << 30);
}

// An upload is staged, then sealed beside its staged body: both are asked for when it begins, and its commit isn't refused.
TEST_F(TrashTest, AnUploadIsTakenOrRefusedWhenItBegins) {
    server("24h", "off", "1%");
    const auto engine = localVault();
    disk([] { return 13ULL << 30; });             // 8 GB above what stays free
    EXPECT_TRUE(engine->takes(3ULL << 30, 3ULL << 30));
    EXPECT_FALSE(engine->takes(6ULL << 30, 6ULL << 30));
    EXPECT_TRUE(engine->takes(6ULL << 30, 0));
    disk([] { return 4ULL << 30; });
    const auto body = std::vector<uint8_t>{'x'};
    fs::NewFileContext ctx{.path = "/taken", .fuse_path = engine->vaultPathToFusePath("/taken"), .buffer = body, .engine = engine,
                           .user = superUser};
    EXPECT_THROW(fs::Filesystem::createFile(ctx), storage::disk::Full);
    ctx.accepted = true;
    EXPECT_TRUE(fs::Filesystem::createFile(ctx));
}

TEST_F(TrashTest, ADiskThatDoesntSayLeavesAVaultItsQuota) {
    const auto engine = localVault();
    trash::setDiskForTesting([] { return sfs::space_info{}; });
    EXPECT_EQ(engine->freeSpace(), 0u);
    engine->vault->quota = 1ULL << 30;
    EXPECT_GT(engine->freeSpace(), 900ULL << 20);
    EXPECT_TRUE(engine->takes(1 << 20, 1 << 20));
}

TEST_F(TrashTest, TheMountCreatesAFileOnceTheTrashGaveWay) {
    server("24h", "off", "1%");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    for (const auto* p : {"/1", "/2"}) {
        put(engine, p, megabyte() + megabyte());
        del(engine, p);
    }
    fuse::resolver::Resolved resolved;
    resolved.user = superUser;
    resolved.engine = engine;
    resolved.path = engine->vaultPathToFusePath("/new");
    resolved.parentEntry = runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath("/"));
    ASSERT_TRUE(resolved.parentEntry);
    disk([&] { return (5ULL << 30) + (2 - db::query::fs::Trash::waiting(id).size()) * 2 * kMegabyte; });
    EXPECT_EQ(fs::Filesystem::createFile(fs::FuseCreateFileContext{.resolved = resolved}).first, 0);
    EXPECT_EQ(db::query::fs::Trash::waiting(id).size(), 1u) << "one was enough";
    del(engine, "/new");
    ops::trash::empty(superUser, id, {.all = true, .confirm = true});
    disk([] { return 5ULL << 30; });
    EXPECT_EQ(fs::Filesystem::createFile(fs::FuseCreateFileContext{.resolved = resolved}).first, -ENOSPC);
}

TEST_F(TrashTest, AFullQuotaIsNoWaitForTheDisk) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    inCache(v.engine);
    v.engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Sync;
    (void)v.bucket->seed("big.bin", megabyte());
    const auto pass = [&] {
        const auto task = std::make_shared<sync::Cloud>(v.engine);
        (*task)();
        return task->event->status;
    };
    v.engine->vault->quota = storage::Engine::MIN_FREE_SPACE + 1000;
    disk([] { return 8ULL << 30; });              // low, with room for it
    EXPECT_EQ(pass(), sync::model::Event::Status::ERROR);
    v.engine->vault->quota = 0;
    disk([] { return 4ULL << 30; });
    EXPECT_EQ(pass(), sync::model::Event::Status::STALLED);
}

TEST_F(TrashTest, SyncWaitsForDiskSpaceAndSaysWhy) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    disk([] { return 4ULL << 30; });
    try {
        trash::requireRoomForSync(*v.engine);
        FAIL() << "sync went on";
    } catch (const sync::model::SyncStalled& e) {
        EXPECT_NE(std::string(e.what()).find("waiting for disk space"), std::string::npos) << e.what();
    }
    disk([] { return 20ULL << 30; });
    EXPECT_NO_THROW(trash::requireRoomForSync(*v.engine));
}

TEST(DiskConfig, WhatStaysFreeFollowsTheDiskUnlessItIsSet) {
    config::DiskConfig c;
    EXPECT_EQ(c.keptOf(1ULL << 40), 5ULL << 30);
    EXPECT_EQ(c.keptOf(20ULL << 30), 1ULL << 30);
    c.keep_free = config::parseDiskShare("20GB");
    EXPECT_EQ(c.keptOf(1ULL << 40), 20ULL << 30);
    EXPECT_EQ(c.keptOf(10ULL << 30), 5ULL << 30) << "never more than half";
    EXPECT_NO_THROW(config::validateDisk(c));
    c.keep_free = config::parseDiskShare("off");
    EXPECT_THROW(config::validateDisk(c), std::invalid_argument);
    c.keep_free = config::parseDiskShare("60%");
    EXPECT_THROW(config::validateDisk(c), std::invalid_argument);
}

// ---- who may know ----

TEST_F(TrashTest, TheQuestionNamesNoFileTheCallerDidNotName) {
    server("24h", "2MB");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    engine->mkdir("/shared", superUser);
    put(engine, "/shared/offer.pdf", megabyte() + megabyte() + megabyte());
    const auto folder = ops::trash::check(superUser, id, {"/shared"});
    EXPECT_FALSE(folder.undo);
    EXPECT_EQ(folder.text.find("offer"), std::string::npos) << folder.text;
    EXPECT_NE(ops::trash::check(superUser, id, {"/shared/offer.pdf"}).text.find("offer.pdf"), std::string::npos);
}

// ---- the server's setting ----

TEST_F(TrashTest, VaultsFollowTheServersTimeAsItChangesAndTheChangeSaysWhatGoes) {
    const auto follows = localVault(), own = localVault();
    const auto sync = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    (void)ops::trash::setKeep(superUser, own->vault->id, 7 * 86400);
    for (const auto& engine : {follows, own, std::static_pointer_cast<storage::Engine>(sync.engine)}) {
        put(engine, "/a", megabyte());
        del(engine, "/a");
        age(engine->vault->id, "3 hours");
    }
    std::string said;
    try {
        (void)ops::trash::setServer(superUser, {.keep = "2h"});
    } catch (const ops::NeedsConfirmation& e) {
        said = e.what();
    }
    EXPECT_NE(said.find("2 files (2MB)"), std::string::npos) << said;
    EXPECT_NE(said.find("2 hours instead of 24 hours"), std::string::npos) << said;
    EXPECT_EQ(ops::trash::server(superUser).keep, "24h") << "nothing changed yet";
    EXPECT_THROW((void)ops::trash::setServer(stranger(), {.keep = "2h", .confirm = true}), ops::Denied);
    EXPECT_THROW((void)ops::trash::server(stranger()), ops::Denied);
    {
        const auth::stepup::Scope scope(auth::stepup::Channel::Agent);
        EXPECT_THROW((void)ops::trash::setServer(superUser, {.keep = "2h", .confirm = true}), ops::StepUpRequired);
    }
    EXPECT_EQ(ops::trash::setServer(superUser, {.keep = "2h", .confirm = true}).keep, "2h");
    EXPECT_EQ(config::loadConfig(paths::getConfigPath()).trash.keep, std::chrono::hours(2)) << "and config.yaml has it";
    EXPECT_EQ(ops::trash::keep(superUser, follows->vault->id).seconds, 7200);
    EXPECT_EQ(ops::trash::keep(superUser, own->vault->id).seconds, 7 * 86400);
    run<sync::Local>(follows);
    run<sync::Local>(own);
    run<sync::Cloud>(sync.engine);
    EXPECT_FALSE(inTrash(follows->vault->id, "/a"));
    EXPECT_TRUE(inTrash(own->vault->id, "/a"));
    EXPECT_FALSE(inTrash(sync.id(), "/a"));

    // Off is an hour where sync can replace a file.
    server("off");
    EXPECT_EQ(ops::trash::keep(superUser, follows->vault->id).seconds, 0);
    EXPECT_EQ(ops::trash::keep(superUser, sync.id()).seconds, 3600);
    EXPECT_FALSE(ops::trash::check(superUser, follows->vault->id, {"/"}).undo);
    for (const auto* bad : {"2", "30s", "400d", "soon"})
        EXPECT_THROW((void)ops::trash::setServer(superUser, {.keep = bad, .confirm = true}), ops::Invalid) << bad;
}

// Saving the console's settings page, whose document has no trash in it, leaves the trash alone.
TEST_F(TrashTest, SavingOtherSettingsLeavesTheTrashAlone) {
    server("2h", "7%");
    nlohmann::json settings = config::Registry::get();
    EXPECT_FALSE(settings.contains("trash"));
    (void)ops::config::saveSettings(superUser, settings);
    EXPECT_EQ(ops::trash::server(superUser).keep, "2h");
    EXPECT_EQ(ops::trash::server(superUser).max_size, "7%");
}

// An edit of config.yaml counts without a restart, and no other setting's save undoes it. One that can't be read changes nothing.
TEST_F(TrashTest, AnEditOfTheConfigFileCountsWithoutARestart) {
    server("24h");
    const auto path = paths::getConfigPath();
    const auto edit = [&](const std::string& from, const std::string& to) {
        std::ifstream in(path);
        std::string all{std::istreambuf_iterator<char>(in), {}};
        in.close();
        const auto at = all.find(from);
        ASSERT_NE(at, std::string::npos) << from << " in\n" << all;
        const auto was = sfs::last_write_time(path);
        std::ofstream(path) << all.replace(at, from.size(), to);
        sfs::last_write_time(path, was + std::chrono::seconds(1));
    };
    edit("keep: 24h", "keep: 2h");
    EXPECT_EQ(config::Registry::trash(true).keep, std::chrono::hours(2));
    edit("keep: 2h", "keep: 3h");
    (void)ops::config::saveSettings(superUser, nlohmann::json(config::Registry::get()));
    EXPECT_EQ(config::loadConfig(path).trash.keep, std::chrono::hours(3));
    EXPECT_EQ(config::Registry::trash(true).keep, std::chrono::hours(3));
    edit("keep_free: auto", "keep_free: 7GB");
    (void)ops::config::saveSettings(superUser, nlohmann::json(config::Registry::get()));
    ASSERT_TRUE(config::loadConfig(path).disk.keep_free);
    EXPECT_EQ(config::loadConfig(path).disk.keep_free->bytes, 7ULL << 30);
    edit("keep_free: 7GB", "keep_free: auto");
    (void)ops::config::saveSettings(superUser, nlohmann::json(config::Registry::get()));
    edit("keep: 3h", "keep: sometimes");
    EXPECT_EQ(config::Registry::trash(true).keep, std::chrono::hours(3));
    edit("keep: sometimes", "keep: 4h");
    EXPECT_EQ(config::Registry::trash(true).keep, std::chrono::hours(4));
}

// Scripts can't be asked; what was deleted for good is said.
TEST_F(TrashTest, DeletingFromTheCommandLineSaysWhatCantBeUndone) {
    server("24h", "2MB");
    const auto engine = localVault();
    const auto vault = std::to_string(engine->vault->id);
    put(engine, "/small", "small");
    put(engine, "/large", megabyte() + megabyte() + megabyte());
    const auto [code, small] = cli("fs rm " + vault + " /small");
    EXPECT_EQ(code, 0) << small;
    EXPECT_NE(small.find("moved /small to the vault's trash"), std::string::npos) << small;
    const auto [other, large] = cli("fs rm " + vault + " /large");
    EXPECT_EQ(other, 0) << large;
    EXPECT_NE(large.find("deleted /large for good"), std::string::npos) << large;
    EXPECT_NE(large.find("too large for the trash"), std::string::npos) << large;
}

TEST_F(TrashTest, TheServersTrashIsShownBesideTheDiskInBothPlaces) {
    server("24h", "10GB");
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    const auto before = ops::trash::server(superUser);
    put(v.engine, "/a", megabyte());
    run<sync::Cloud>(v.engine);
    del(v.engine, "/a");
    const auto now = ops::trash::server(superUser);
    EXPECT_EQ(now.files, before.files + 1);
    EXPECT_GE(now.here_bytes, before.here_bytes + kMegabyte);
    EXPECT_GE(now.bucket_bytes, before.bucket_bytes + kMegabyte) << "the bucket bills it too";
    EXPECT_EQ(now.limit_bytes, 10ULL << 30);
    ASSERT_TRUE(now.disk);
    EXPECT_EQ(now.disk->size_bytes, 1ULL << 40);
    EXPECT_EQ(now.disk->used_bytes, 1ULL << 39);
    EXPECT_FALSE(now.disk->low);
    const auto session = vh::test::parity::ws(superUser);
    const auto ws = protocols::ws::handler::Trash::serverGet(session).at("server");
    EXPECT_EQ(cliJson("trash server"), ws);
    EXPECT_EQ(cliJson("trash server --keep 48h --max-size 20GB").at("keep"), "2d");
    EXPECT_EQ(cliJson("trash keep " + std::to_string(v.id()) + " --max-size 5GB").at("limit_bytes"), 5ULL << 30);
    const auto check = protocols::ws::handler::Trash::check({{"vault_id", v.id()}, {"paths", {"/"}}}, session).at("check");
    EXPECT_EQ(check.at("undo"), true);
    const auto [code, out] = cli("trash server");
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find("free"), std::string::npos) << out;
}

// ---- rows whose file is gone ----

TEST_F(TrashTest, ARowWhoseContentNobodyHasIsNotOfferedAndEndsWithThePass) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    for (int n = 0; n < 5; ++n) leftBehind(id, "/lost" + std::to_string(n));
    put(engine, "/a.txt", "a");
    del(engine, "/a.txt");
    EXPECT_EQ(ops::trash::list(superUser, id).files, 1u);
    run<sync::Local>(engine);
    EXPECT_EQ(waiting(id), 1u);
    EXPECT_EQ(whyGone(id, "/lost0"), "missing");
    EXPECT_EQ(count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NOT NULL", pqxx::params{id}), 5u);

    // The same when the content is lost under the trash's own row.
    for (const auto& e : sfs::recursive_directory_iterator(recovery::store::vaultDir(recovery::store::vaultRef(*engine->vault))))
        if (e.is_regular_file()) sfs::remove(e.path());
    run<sync::Local>(engine);
    EXPECT_EQ(waiting(id), 0u);
    EXPECT_EQ(whyGone(id, "/a.txt"), "missing");
}

// Upgraded from 1.43.0 with a server time of two hours: every vault follows it, whatever its kind. A file that only its
// bucket has gets two hours from the upgrade; what a vault without a bucket deleted is long gone, and over.
TEST_F(TrashTest, UpgradedFrom1430WithTwoHoursEveryVaultFollows) {
    using Strategy = sync::model::RemotePolicy::Strategy;
    const auto local = localVault();
    std::vector<test_support::versioned::CloudVault> clouds;
    for (const auto& [strategy, opaque] : {std::pair{Strategy::Sync, true}, {Strategy::Cache, true}, {Strategy::Mirror, true},
                                           {Strategy::Sync, false}, {Strategy::Mirror, false}}) {
        clouds.push_back(test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, opaque));
        const auto policy = clouds.back().engine->remote_policy();
        policy->strategy = strategy;
        if (strategy == Strategy::Mirror) policy->conflict_policy = sync::model::RemotePolicy::ConflictPolicy::KeepLocal;
    }
    std::vector<std::vector<std::string>> keys;
    for (const auto* p : {"/a.txt", "/b.txt"}) put(local, p, text(p));
    for (const auto& v : clouds) {
        for (const auto* p : {"/a.txt", "/b.txt"}) put(v.engine, p, text(p));
        run<sync::Cloud>(v.engine);
        auto& of = keys.emplace_back();
        for (const auto* p : {"/a.txt", "/b.txt"}) of.push_back(v.engine->objectKeyOf(*db::query::fs::File::getFileByPath(v.id(), p)));
        for (const auto& key : of) ASSERT_TRUE(v.bucket->current(key)) << key;
    }

    // As 1.43.0 left them: a delete took the content off this disk, and its rows know nothing of the time.
    std::vector<std::shared_ptr<storage::Engine>> engines{local};
    for (const auto& v : clouds) engines.push_back(v.engine);
    for (const auto& engine : engines) {
        for (const auto* p : {"/a.txt", "/b.txt"}) del(engine, p);
        sfs::remove_all(recovery::store::vaultDir(recovery::store::vaultRef(*engine->vault)));
    }
    db::Transactions::exec("test_trash::as1430", [&](pqxx::work& txn) {
        vh::test::undoTrashKeeps(txn);
        txn.exec("UPDATE files_trashed SET trashed_at = trashed_at - INTERVAL '9 days' WHERE deleted_at IS NULL");
    });
    // Its config.yaml has no trash section, only the old key that says how long records are kept; and the new one, added.
    {
        std::ifstream in(paths::getConfigPath());
        std::string yaml{std::istreambuf_iterator<char>(in), {}};
        in.close();
        const auto from = yaml.find("\ntrash:") + 1;
        ASSERT_NE(from, 0u);
        auto to = from + 1;
        while (to < yaml.size() && !(yaml[to - 1] == '\n' && std::isalpha(static_cast<unsigned char>(yaml[to])))) ++to;
        yaml.erase(from, to - from);
        ASSERT_NE(yaml.find("files_trashed:"), std::string::npos);
        const auto old = root / "config-1.43.0.yaml";
        std::ofstream(old) << yaml;
        EXPECT_EQ(config::loadConfig(old).trash.keep, std::chrono::hours(24)) << "never the 60 days of the old key";
        EXPECT_EQ(config::loadConfig(old).auditing.files_trashed.retention_days, std::chrono::days(60));
        std::ofstream(old) << yaml << "\ntrash:\n  keep: 2h\n";
        auto config = config::loadConfig(old);
        EXPECT_EQ(config.trash.keep, std::chrono::hours(2));
        EXPECT_EQ(config.trash.max_size.percent, 5u);
        config::Registry::set(config);
    }
    db::Transactions::exec("test_trash::upgrade", [&](pqxx::work& txn) {
        EXPECT_EQ(db::seed::SqlDeployer::applyDir(txn, VH_PSQL_TEST_SCHEMAS_PATH).applied, std::vector<std::string>{"209_trash_keeps.sql"});
    });

    EXPECT_EQ(waiting(local->vault->id), 0u);
    EXPECT_EQ(ops::trash::keep(superUser, local->vault->id).seconds, 7200);
    EXPECT_EQ(ops::trash::server(superUser).files, 2 * clouds.size());
    for (const auto& v : clouds) {
        EXPECT_EQ(ops::trash::keep(superUser, v.id()).seconds, 7200);
        const auto list = ops::trash::list(superUser, v.id());
        ASSERT_EQ(list.items.size(), 2u);
        EXPECT_EQ(list.items.at(0).content, "bucket");
        EXPECT_GT(list.items.at(0).seconds_left.value_or(0), 7000);
        age(v.id(), "110 minutes");
        run<sync::Cloud>(v.engine);
        EXPECT_EQ(back(v.id(), "/b.txt").restored_to, "/b.txt");
        EXPECT_EQ(body(v.engine, "/b.txt"), text("/b.txt"));
        age(v.id(), "11 minutes");
        run<sync::Cloud>(v.engine);
    }
    for (std::size_t i = 0; i < clouds.size(); ++i) {
        EXPECT_EQ(waiting(clouds[i].id()), 0u) << i;
        EXPECT_FALSE(clouds[i].bucket->current(keys[i][0])) << i << ": still in the bucket";
        EXPECT_TRUE(clouds[i].bucket->current(keys[i][1])) << i << ": it is a file again";
    }
}

TEST_F(TrashTest, ABucketIsAskedBeforeAFileOfTheTrashIsCalledGone) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, true);
    for (const auto* p : {"/there", "/gone"}) put(v.engine, p, text(p));
    run<sync::Cloud>(v.engine);
    for (const std::string p : {"/there", "/gone"}) {
        const auto file = db::query::fs::File::getFileByPath(v.id(), p);
        const auto key = v.engine->objectKeyOf(*file);
        ASSERT_TRUE(sfs::remove(file->backing_path));
        del(v.engine, p);
        db::query::sync::RemoteObjectIndex::deleteKey(v.engine->onlyRemote().ref(), key);
        if (p == "/gone") v.bucket->deleteObject(key);
    }
    v.bucket->failHeads = true;
    trash::expire(*v.engine);
    EXPECT_EQ(waiting(v.id()), 2u) << "a bucket that doesn't answer hasn't said no";
    v.bucket->failHeads = false;
    trash::expire(*v.engine);
    EXPECT_TRUE(inTrash(v.id(), "/there"));
    EXPECT_FALSE(inTrash(v.id(), "/gone"));
    EXPECT_EQ(whyGone(v.id(), "/gone"), "missing");
    EXPECT_EQ(back(v.id(), "/there").restored_to, "/there");
    EXPECT_EQ(body(v.engine, "/there"), text("/there"));
}

// ---- keys, buckets and vaults that go ----

TEST_F(TrashTest, ARotatedKeyStillOpensWhatWaits) {
    const auto engine = localVault();
    put(engine, "/a.txt", "under the first key");
    del(engine, "/a.txt");
    const auto id = engine->vault->id;
    engine->encryptionManager->prepare_key_rotation();
    engine->encryptionManager->finish_key_rotation();
    EXPECT_EQ(back(id, "/a.txt").restored_to, "/a.txt");
    const auto file = db::query::fs::File::getFileByPath(id, "/a.txt");
    EXPECT_EQ(file->encrypted_with_key_version, engine->encryptionManager->currentKey().version);
    EXPECT_EQ(body(engine, "/a.txt"), "under the first key");
}

TEST_F(TrashTest, AVaultThatComesBackGivesItsTrashTheFullTimeAgain) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "a");
    del(engine, "/a.txt");
    age(id, "23 hours");
    db::query::fs::Trash::restartWait(id);
    EXPECT_GT(ops::trash::list(superUser, id).items.at(0).seconds_left.value_or(0), 23 * 3600);
}

TEST_F(TrashTest, ABucketThatHoldsTheOnlyCopyOfATrashedFileStays) {
    const auto f = withTwo({"/a.txt"});
    const auto key = keyOf(f, "/a.txt");
    evict(f, "/a.txt");
    del(f.engine(), "/a.txt");
    f.a->deleteObject(key);
    for (const auto& r : f.engine()->remotes())
        if (r->row().name == "aws") db::query::sync::RemoteObjectIndex::deleteKey(r->ref(), key);
    const auto text = refusal(f, "b2");
    EXPECT_NE(text.find("vh trash"), std::string::npos) << text;
}

}
