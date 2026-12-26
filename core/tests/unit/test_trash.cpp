// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The trash keeps a deleted file, with its content, for the vault's time: here and in every bucket, whatever sync does
// meanwhile. DB-backed; skipped without the VH_TEST_DB_* environment.

#include "../helpers/vault_buckets.hpp"

#include "db/query/fs/Trash.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "ops/Recovery.hpp"
#include "ops/Trash.hpp"
#include "protocols/ws/handler/Trash.hpp"
#include "recovery/Store.hpp"
#include "sync/Local.hpp"
#include "trash/Purge.hpp"
#include "vault/EncryptionManager.hpp"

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

TEST_F(TrashTest, RoomComesFromTheOldestButNeverFromTheLastHour) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    const std::string megabyte(1 << 20, 'x');
    for (const auto* p : {"/old", "/older", "/new"}) put(engine, p, megabyte);
    engine->vault->quota = storage::Engine::MIN_FREE_SPACE + (7 << 19);   // room for three and a half of them
    del(engine, "/older");
    age(id, "1 hour");
    del(engine, "/old");
    age(id, "1 hour");
    del(engine, "/new");
    recovery::store::invalidateUsage(id);
    ASSERT_LT(engine->freeSpace(), megabyte.size());

    EXPECT_LT(engine->freeSpaceFor(3 << 20), 3u << 20) << "what may go isn't enough";
    EXPECT_EQ(waiting(id), 3u) << "so nothing goes";
    EXPECT_GE(trash::roomFor(*engine, 2 << 20), 2u << 20);
    EXPECT_EQ(waiting(id), 3u) << "a question frees nothing";
    EXPECT_GE(engine->freeSpaceFor(1 << 20), 1u << 20);
    EXPECT_TRUE(db::query::fs::Trash::waitingAt(id, "/older").empty());
    EXPECT_FALSE(db::query::fs::Trash::waitingAt(id, "/old").empty());
    EXPECT_FALSE(db::query::fs::Trash::waitingAt(id, "/new").empty());
    EXPECT_EQ(count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND emptied_why = 'room'", pqxx::params{id}), 1u);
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
