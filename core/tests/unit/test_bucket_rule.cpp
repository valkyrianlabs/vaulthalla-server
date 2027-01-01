// A vault and its bucket follow each other (.claude/context/bucket-rule.md), with whole passes against an in-memory bucket
// whose files have readable names: what changed on one side the other follows, and where both changed the setting decides.

#include "../helpers/local_space.hpp"

#include "db/query/fs/Directory.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/ops/file.hpp"
#include "ops/BucketRule.hpp"
#include "storage/Engine.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Scope.hpp"
#include "trash/Room.hpp"

namespace vh::test_bucket_rule {

using test_support::versioned::VersionedBucket;
using Setting = sync::model::RemotePolicy::ConflictPolicy;
using Strategy = sync::model::RemotePolicy::Strategy;
using Status = sync::model::Event::Status;
using Rule = db::query::sync::BucketRule;
using Index = db::query::sync::RemoteObjectIndex;
constexpr auto kManifest = sync::model::remote_manifest::INDEX_V1_KEY;

class BucketRuleTest : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() {
        if (!setUpDbSuite("bucket_rule")) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        concurrency::ThreadPoolManager::instance().init();
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        tearDownDbSuite();
    }

    struct Vault {
        std::shared_ptr<storage::CloudEngine> engine;
        std::shared_ptr<VersionedBucket> bucket;
        std::shared_ptr<sync::model::Event> last;

        [[nodiscard]] uint32_t id() const { return engine->vault->id; }
        [[nodiscard]] vault::model::RemoteRef ref() const { return engine->onlyRemote().ref(); }
        [[nodiscard]] std::shared_ptr<sync::model::RemotePolicy> policy() const { return engine->remote_policy(); }

        void write(const std::string& path, const std::string& text) const {
            const auto folder = std::filesystem::path(path).parent_path();
            if (folder != "/" && !db::query::fs::Directory::getDirectoryIdByPath(id(), folder)) engine->mkdir(folder, superUser);
            (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                              .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                              .user = superUser, .overwrite = true});
        }
        [[nodiscard]] std::shared_ptr<fs::model::File> row(const std::string& path) const {
            return db::query::fs::File::getFileByPath(id(), path);
        }
        // "-" when there is no such file.
        [[nodiscard]] std::string here(const std::string& path) const {
            const auto file = row(path);
            if (!file) return "-";
            if (file->size_bytes && !engine->onDisk(file)) return "(record)";
            const auto reader = engine->openPlaintextReader(file);
            const auto bytes = storage::readAll(*reader, 1 << 20);
            return {bytes.begin(), bytes.end()};
        }
        [[nodiscard]] std::string there(const std::string& path) const {
            const auto object = bucket->current(path.substr(1));
            return object ? std::string(object->body.begin(), object->body.end()) : "-";
        }
        void put(const std::string& path, const std::string& text) const { bucket->seed(path.substr(1), text); }
        void drop(const std::string& path) const { bucket->seedDeleteMarker(path.substr(1)); }
        void remove(const std::string& path) const { engine->remove(path, superUser->id); }

        // Where the test says so every pass lists the bucket, as an hour later.
        std::shared_ptr<sync::model::Event> pass(const bool lists = true) {
            if (lists) sql("UPDATE vault_remote SET listed_at = NULL WHERE vault_id = $1");
            const auto task = std::make_shared<sync::Cloud>(engine);
            (*task)();
            last = task->event;
            return last;
        }
        void sync() {
            const auto e = pass();
            EXPECT_EQ(e->status, Status::SUCCESS) << e->error_message << e->stall_reason;
        }
        // A pass for a notification about these objects.
        void told(const std::vector<std::string>& paths) {
            auto scope = std::make_shared<sync::model::PassScope>();
            for (const auto& p : paths) {
                scope->changed.insert(std::filesystem::path(p).u8string());
                scope->keys.insert(std::filesystem::path(p).u8string());
                (void)engine->onlyRemote().relearnObject(p);
            }
            const auto task = std::make_shared<sync::Cloud>(engine, scope);
            (*task)();
            last = task->event;
        }
        void sql(const std::string& text) const {
            db::Transactions::exec("BucketRuleTest::sql", [&](pqxx::work& txn) { txn.exec(text, pqxx::params{id()}); });
        }
        [[nodiscard]] uint64_t count(const std::string& text) const {
            return db::Transactions::exec("BucketRuleTest::count", [&](pqxx::work& txn) {
                return txn.exec(text, pqxx::params{id()}).one_field_ref().as<uint64_t>();
            });
        }
        // What the bucket took away or replaced here, and can be had back.
        [[nodiscard]] uint64_t trashed() const {
            return count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL AND cause = 'sync' "
                         "AND blob_id IS NOT NULL");
        }
        [[nodiscard]] std::map<std::string, std::string> notTaken() const {
            std::map<std::string, std::string> out;
            for (const auto& n : Rule::notTaken(ref(), 100).first) out[n.key] = n.why;
            return out;
        }
        [[nodiscard]] uint64_t transfers() const {
            return static_cast<uint64_t>(std::ranges::count_if(bucket->requests(), [](const auto& r) {
                return (r.op == VersionedBucket::Op::Put || r.op == VersionedBucket::Op::Get) && !r.key.starts_with(".vaulthalla/");
            }));
        }
    };

    static Vault vault(const std::map<std::string, std::string>& files = {}, const Setting setting = Setting::Auto,
                       const Strategy strategy = Strategy::Mirror, const bool md5 = true) {
        const auto v = test_support::versioned::makeCloudVault(superUser, "br", test_support::versioned::Versioning::Enabled, false,
                                                               strategy);
        const auto s3 = std::static_pointer_cast<vault::model::S3Vault>(v.engine->vault);
        s3->encrypt_upstream = false;
        s3->storage_layout = vault::model::StorageLayout::Transparent;
        db::Transactions::exec("BucketRuleTest::plain", [&](pqxx::work& txn) {
            txn.exec("UPDATE s3 SET encrypt_upstream = FALSE, storage_layout = 'transparent' WHERE vault_id = $1", pqxx::params{v.id()});
        });
        v.engine->remote_policy()->conflict_policy = setting;
        v.bucket->md5Etags = md5;
        Vault out{.engine = v.engine, .bucket = v.bucket, .last = nullptr};
        for (const auto& [path, text] : files) out.write(path, text);
        if (!files.empty()) out.sync();
        return out;
    }
    void TearDown() override {
        if (!skipTests) vh::test::db::resetIdKeyedState();   // a full disk a test made
    }
};

// ---- one side changed --------------------------------------------------------------------------------------------------

// The same under every setting but the one that says this server wins, whatever ETags the provider has.
TEST_F(BucketRuleTest, WhatChangesInTheBucketTheVaultFollows) {
    for (const auto setting : {Setting::Auto, Setting::KeepRemote, Setting::Ask})
        for (const bool md5 : {true, false}) {
            SCOPED_TRACE(to_string(setting) + (md5 ? " md5" : ""));
            auto v = vault({{"/same.txt", "same"}, {"/edited.txt", "old"}, {"/deleted.txt", "gone"}}, setting, Strategy::Mirror, md5);
            v.put("/edited.txt", "new");
            v.put("/folder/new.txt", "hello");
            v.drop("/deleted.txt");
            v.sync();
            EXPECT_EQ(v.here("/edited.txt"), "new");
            EXPECT_EQ(v.here("/folder/new.txt"), "hello");
            EXPECT_EQ(v.here("/deleted.txt"), "-");
            EXPECT_EQ(v.here("/same.txt"), "same");
            EXPECT_EQ(v.there("/deleted.txt"), "-");
            EXPECT_EQ(v.trashed(), 2u) << "what was replaced and what was removed";
            EXPECT_EQ(v.last->bucket_followed, 3u);
            EXPECT_EQ(v.last->bucket_put_back, 0u);
            const auto before = v.transfers();
            v.sync();
            v.sync();
            EXPECT_EQ(v.last->bucket_followed, 0u);
            EXPECT_EQ(v.transfers(), before) << "both sides are the same, so nothing goes either way";
        }
}

TEST_F(BucketRuleTest, KeepLocalPutsBackWhatWasChangedThere) {
    auto v = vault({{"/edited.txt", "old"}, {"/deleted.txt", "here"}}, Setting::KeepLocal);
    v.put("/edited.txt", "theirs");
    v.drop("/deleted.txt");
    v.put("/new.txt", "taken in all the same");
    v.sync();
    EXPECT_EQ(v.there("/edited.txt"), "old");
    EXPECT_EQ(v.there("/deleted.txt"), "here");
    EXPECT_EQ(v.here("/new.txt"), "taken in all the same");
    EXPECT_EQ(v.last->bucket_put_back, 2u);
    v.sync();
    EXPECT_EQ(v.last->bucket_put_back, 0u);
}

TEST_F(BucketRuleTest, WhatChangesHereTheBucketFollows) {
    auto v = vault({{"/edited.txt", "old"}, {"/deleted.txt", "x"}, {"/renamed.txt", "stays"}});
    v.write("/edited.txt", "new");
    v.write("/new.txt", "hello");
    v.remove("/deleted.txt");
    v.engine->rename("/renamed.txt", "/other.txt", superUser);
    v.sync();
    EXPECT_EQ(v.there("/edited.txt"), "new");
    EXPECT_EQ(v.there("/new.txt"), "hello");
    EXPECT_EQ(v.there("/other.txt"), "stays");
    EXPECT_EQ(v.there("/renamed.txt"), "-") << "once the new name is there";
    EXPECT_EQ(v.there("/deleted.txt"), "x") << "it waits in the trash";
    EXPECT_EQ(v.here("/deleted.txt"), "-") << "and isn't taken for a new file meanwhile";
    test_support::versioned::trashTimeIsOver(v.id());
    v.sync();
    v.sync();
    EXPECT_EQ(v.there("/deleted.txt"), "-");
    EXPECT_EQ(v.here("/deleted.txt"), "-");
    EXPECT_EQ(v.here("/other.txt"), "stays");
}

// A cache keeps no content of what nobody opened here.
TEST_F(BucketRuleTest, ACacheLearnsOfItWithoutDownloading) {
    auto v = vault({{"/edited.txt", "old"}, {"/deleted.txt", "x"}}, Setting::Auto, Strategy::Cache);
    v.put("/new.txt", "hello");
    v.drop("/deleted.txt");
    const auto gets = v.bucket->counters().get;
    v.sync();
    EXPECT_EQ(v.here("/new.txt"), "(record)");
    EXPECT_EQ(v.here("/deleted.txt"), "-");
    EXPECT_EQ(v.bucket->counters().get, gets);
    v.drop("/new.txt");
    v.sync();
    EXPECT_EQ(v.here("/new.txt"), "-") << "the record goes with its object";
}

TEST_F(BucketRuleTest, ANotificationIsFollowedAtOnce) {
    auto v = vault({{"/edited.txt", "old"}, {"/deleted.txt", "x"}, {"/other.txt", "y"}});
    v.put("/edited.txt", "new");
    v.put("/new.txt", "hello");
    v.drop("/deleted.txt");
    v.drop("/other.txt");
    const auto lists = v.bucket->counters().list;
    v.told({"/edited.txt", "/new.txt", "/deleted.txt"});
    EXPECT_EQ(v.last->status, Status::SUCCESS) << v.last->error_message << v.last->stall_reason;
    EXPECT_EQ(v.here("/edited.txt"), "new");
    EXPECT_EQ(v.here("/new.txt"), "hello");
    EXPECT_EQ(v.here("/deleted.txt"), "-");
    EXPECT_EQ(v.here("/other.txt"), "y") << "nobody said so yet";
    EXPECT_EQ(v.bucket->counters().list, lists);
}

// One check is one event, for whoever has to tell somebody or keep the versions together.
TEST_F(BucketRuleTest, OneCheckOfTheBucketIsOneEvent) {
    using Event = sync::bucket_change::Event;
    EXPECT_FALSE((Event{.id = {}, .changes = 19, .vault_files = 19}.large()));
    EXPECT_FALSE((Event{.id = {}, .changes = 20, .vault_files = 200}.large()));
    EXPECT_TRUE((Event{.id = {}, .changes = 20, .vault_files = 199}.large()));

    auto v = vault({{"/edited.txt", "old"}, {"/deleted.txt", "x"}, {"/both.txt", "old"}, {"/mine.txt", "old"}, {"/same.txt", "y"}});
    v.bucket->setNow(std::time(nullptr) - 3600);
    v.put("/edited.txt", "new");
    v.put("/both.txt", "from there");
    v.put("/new.txt", "takes nothing away here");
    v.drop("/deleted.txt");
    v.write("/both.txt", "from here, and later");
    v.write("/mine.txt", "new");
    v.sql("UPDATE vault_remote SET listed_at = NULL WHERE vault_id = $1");
    using What = sync::bucket_change::Change::What;
    std::map<std::string, std::pair<What, bool>> seen;   // what each is handed on as, and whether it changed here too
    const auto planned = std::make_shared<sync::Cloud>(v.engine);
    planned->event = std::make_shared<sync::model::Event>();
    planned->event->vault_id = v.id();
    planned->event->timestamp_begin = std::time(nullptr);
    db::query::sync::Event::create(planned->event);
    planned->initBins();
    for (const auto& a : planned->planPass()) {
        if (a.type == sync::model::ActionType::EnsureDirectories || (a.type == sync::model::ActionType::Upload && !a.overrules)) continue;
        const auto change = planned->changeOf(a);
        seen[change.key] = {change.what, change.changed_here};
    }
    planned->clearBins();
    EXPECT_EQ(seen, (std::map<std::string, std::pair<What, bool>>{{"/edited.txt", {What::Replaced, false}},
                                                                 {"/deleted.txt", {What::Removed, false}},
                                                                 {"/both.txt", {What::Overruled, true}},
                                                                 {"/new.txt", {What::Added, false}}}));
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    (*task)();
    EXPECT_EQ(task->event->status, Status::SUCCESS) << task->event->error_message << task->event->stall_reason;
    EXPECT_EQ(v.there("/both.txt"), "from here, and later");
    EXPECT_EQ(task->bucketEvent().id, task->event->run_uuid);
    EXPECT_EQ(task->bucketEvent().changes, 3u) << "replaced, removed, and overruled by this server's later version";
    EXPECT_EQ(task->bucketEvent().vault_files, 5u);
    (*task)();
    EXPECT_EQ(task->bucketEvent().changes, 0u);

    v.put("/edited.txt", "newer");   // a notification names only some of the vault's files
    (void)v.engine->onlyRemote().relearnObject("/edited.txt");
    auto scope = std::make_shared<sync::model::PassScope>();
    scope->changed.insert(u8"/edited.txt");
    scope->keys.insert(u8"/edited.txt");
    const auto told = std::make_shared<sync::Cloud>(v.engine, scope);
    (*told)();
    EXPECT_EQ(told->bucketEvent().changes, 1u);
    EXPECT_EQ(told->bucketEvent().vault_files, 5u);
}

// ---- both changed ------------------------------------------------------------------------------------------------------

TEST_F(BucketRuleTest, WhereBothChangedTheSettingDecides) {
    const auto both = [](const Setting setting, const bool hereLater) {
        auto v = vault({{"/a.txt", "old"}}, setting);
        v.bucket->setNow(std::time(nullptr) + (hereLater ? -3600 : 3600));
        v.write("/a.txt", "from here");
        v.put("/a.txt", "from there");
        (void)v.pass();
        return v;
    };
    for (const bool later : {true, false}) {
        SCOPED_TRACE(later);
        auto v = both(Setting::KeepLocal, later);
        EXPECT_EQ(v.here("/a.txt") + "|" + v.there("/a.txt"), "from here|from here");
        v = both(Setting::KeepRemote, later);
        EXPECT_EQ(v.here("/a.txt") + "|" + v.there("/a.txt"), "from there|from there");
        EXPECT_EQ(v.trashed(), 1u) << "the version of this server is kept";
        v = both(Setting::Auto, later);
        EXPECT_EQ(v.here("/a.txt"), later ? "from here" : "from there");
        EXPECT_EQ(v.there("/a.txt"), v.here("/a.txt"));

        v = both(Setting::Ask, later);
        EXPECT_EQ(v.here("/a.txt") + "|" + v.there("/a.txt"), "from here|from there") << "neither is touched";
        EXPECT_EQ(v.last->status, Status::STALLED) << "a pass that leaves files unsent is no success";
        EXPECT_NE(v.last->stall_reason.find("wait for your decision"), std::string::npos) << v.last->stall_reason;
        EXPECT_EQ(db::query::sync::Conflict::openForVault(v.id()).size(), 1u);
        EXPECT_EQ(Rule::held().size(), 1u);
        v.sql("DELETE FROM sync_event WHERE vault_id = $1");
    }
}

TEST_F(BucketRuleTest, ChangedHereAndDeletedThere) {
    for (const auto setting : {Setting::Auto, Setting::KeepLocal, Setting::KeepRemote, Setting::Ask}) {
        SCOPED_TRACE(to_string(setting));
        auto v = vault({{"/a.txt", "old"}}, setting);
        v.write("/a.txt", "changed here");
        v.drop("/a.txt");
        v.sync();
        const bool follows = setting == Setting::KeepRemote;
        EXPECT_EQ(v.here("/a.txt"), follows ? "-" : "changed here");
        EXPECT_EQ(v.there("/a.txt"), follows ? "-" : "changed here") << "a change is never lost to a deletion";
        EXPECT_EQ(v.trashed(), follows ? 1u : 0u);
    }
}

TEST_F(BucketRuleTest, DeletedHereAndChangedThereComesBack) {
    auto v = vault({{"/a.txt", "old"}});
    v.remove("/a.txt");
    v.sync();
    v.put("/a.txt", "a newer version");
    test_support::versioned::trashTimeIsOver(v.id());
    v.sync();
    v.sync();
    EXPECT_EQ(v.there("/a.txt"), "a newer version") << "only what was deleted here is deleted there";
    EXPECT_EQ(v.here("/a.txt"), "a newer version");
}

// ---- nothing agreed yet ------------------------------------------------------------------------------------------------

TEST_F(BucketRuleTest, AFirstSyncDeletesNothingOnEitherSide) {
    auto v = vault({}, Setting::KeepRemote);
    v.write("/only-here.txt", "here");
    v.write("/same.txt", "same");
    v.put("/only-there.txt", "there");
    v.put("/same.txt", "same");
    v.sync();
    EXPECT_EQ(v.there("/only-here.txt"), "here");
    EXPECT_EQ(v.here("/only-there.txt"), "there");
    EXPECT_EQ(v.trashed(), 0u);
    EXPECT_EQ(v.bucket->history("same.txt").size(), 1u) << "the same content isn't sent again";
}

// ---- how a deletion is proven ------------------------------------------------------------------------------------------

TEST_F(BucketRuleTest, AListThatCannotBeReadIsNoEmptyBucket) {
    auto v = vault({{"/a.txt", "a"}, {"/b.txt", "b"}});
    v.bucket->failNext(VersionedBucket::Op::List, VersionedBucket::Failure::Http503, 10);
    EXPECT_NE(v.pass()->status, Status::SUCCESS);
    v.bucket->clearFailures();
    EXPECT_EQ(v.here("/a.txt") + v.here("/b.txt"), "ab");
    EXPECT_ANY_THROW((void)fs::model::filesFromS3XML(u8"<html>maintenance</html>"));
    EXPECT_ANY_THROW((void)fs::model::filesFromS3XML(u8"<ListBucketResult><Contents>"));
    EXPECT_TRUE(fs::model::filesFromS3XML(u8"<ListBucketResult></ListBucketResult>").empty());
}

TEST_F(BucketRuleTest, ALateListTakesNothingAway) {
    auto v = vault({{"/a.txt", "a"}, {"/b.txt", "b"}});
    const auto task = std::make_shared<sync::Cloud>(v.engine);
    // The index lost a row, as an incomplete list would: the bucket itself is asked before the file goes.
    v.sql("DELETE FROM remote_object_index WHERE vault_id = $1 AND object_key = 'a.txt'");
    v.sql("UPDATE vault_remote SET listed_at = CURRENT_TIMESTAMP WHERE vault_id = $1");
    (void)v.pass(false);
    EXPECT_EQ(v.here("/a.txt"), "a");
    v.sync();
    EXPECT_EQ(v.here("/a.txt"), "a");
}

TEST_F(BucketRuleTest, AnEmptiedBucketIsFollowedAsLongAsItIsTheSameOne) {
    std::map<std::string, std::string> files;
    for (int i = 0; i < 30; ++i) files["/f/" + std::to_string(i)] = std::to_string(i);
    auto v = vault(files);
    for (const auto& [path, _] : files) v.drop(path);
    v.sync();
    EXPECT_EQ(v.count("SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE e.vault_id = $1"), 0u);
    EXPECT_EQ(v.trashed(), 30u) << "all of them can be had back";
}

TEST_F(BucketRuleTest, AnotherBucketTakesNothingAwayAndStopsTheSync) {
    auto v = vault({{"/a.txt", "a"}, {"/b.txt", "b"}});
    for (const auto& key : v.bucket->keys()) v.bucket->seedDeleteMarker(key);
    v.write("/c.txt", "c");
    EXPECT_EQ(v.pass()->status, Status::STALLED);
    EXPECT_NE(v.last->stall_reason.find("isn't the bucket this vault knew"), std::string::npos) << v.last->stall_reason;
    EXPECT_EQ(v.here("/a.txt") + v.here("/b.txt") + v.here("/c.txt"), "abc");
    EXPECT_EQ(v.there("/c.txt"), "-") << "nothing is sent into it either";
    EXPECT_FALSE(v.bucket->current(std::string(kManifest))) << "nor is it marked as the vault's";
    EXPECT_TRUE(Rule::bucket(v.ref()).stopped_at);
    EXPECT_EQ(v.pass()->status, Status::STALLED) << "and that stays so";

    ASSERT_TRUE(Rule::startOver(v.ref()));
    EXPECT_FALSE(Rule::startOver(v.ref()));
    v.sync();
    EXPECT_EQ(v.there("/a.txt") + v.there("/b.txt") + v.there("/c.txt"), "abc");
    EXPECT_FALSE(Rule::bucket(v.ref()).stopped_at);
    v.drop("/a.txt");
    v.sync();
    EXPECT_EQ(v.here("/a.txt"), "-") << "it is the vault's bucket now";
}

TEST_F(BucketRuleTest, WhatOnlyTheOtherBucketHadIsNamedBeforeAnybodyDecides) {
    auto v = vault({{"/a.txt", "a"}}, Setting::Auto, Strategy::Cache);
    v.put("/there.txt", "there");
    v.sync();
    ASSERT_EQ(v.here("/there.txt"), "(record)");
    for (const auto& key : v.bucket->keys()) v.bucket->seedDeleteMarker(key);
    EXPECT_EQ(v.pass()->status, Status::STALLED);
    EXPECT_EQ(v.here("/there.txt"), "(record)");
    const auto s = ops::bucket_rule::get(superUser, v.id());
    EXPECT_EQ(s.lost_first, (std::vector<std::pair<std::string, uint64_t>>{{"/there.txt", 5}}));
    EXPECT_EQ(s.to_send.files, 1u);
    EXPECT_EQ(s.to_send.bytes, 1u);
}

// Whatever else may write the index, on a provider with conditional writes or without: only a pass that has looked does it.
TEST_F(BucketRuleTest, NothingMarksAnotherBucketAsTheVaults) {
    for (const bool conditional : {true, false}) {
        SCOPED_TRACE(conditional);
        auto v = vault({{"/a.txt", "a"}});
        if (!conditional) {
            v.bucket->conditionalPuts = VersionedBucket::ConditionalPuts::Reject501;
            v.sql("UPDATE vault_remote SET manifest_publish = 'version_log', bucket_probe = '{}' WHERE vault_id = $1");
        }
        for (const auto& key : v.bucket->keys()) v.bucket->seedDeleteMarker(key);
        v.engine->onlyRemote().publishRemoteIndexManifestWithRetry();
        v.engine->onlyRemote().markRemoteIndexRebuilt();
        v.engine->onlyRemote().publishPendingRemoteIndexManifest();
        EXPECT_FALSE(v.bucket->current(std::string(kManifest)));
        EXPECT_EQ(v.pass()->status, Status::STALLED);
        EXPECT_EQ(v.here("/a.txt"), "a");
    }
}

TEST_F(BucketRuleTest, OnlyTheIndexIsGone) {
    auto v = vault({{"/a.txt", "a"}});
    v.bucket->seedDeleteMarker(std::string(kManifest));
    v.sync();
    EXPECT_EQ(v.here("/a.txt"), "a");
    EXPECT_TRUE(v.bucket->current(std::string(kManifest))) << "it is written again";
    EXPECT_FALSE(Rule::bucket(v.ref()).stopped_at);
}

// ---- this server's own uploads -----------------------------------------------------------------------------------------

// The upload arrived and nobody noted that: a crash, a lost answer. The newer save here isn't lost to it.
TEST_F(BucketRuleTest, ANewerSaveNeverLosesToThisServersOwnOlderUpload) {
    for (const bool md5 : {true, false})
        for (const auto setting : {Setting::Auto, Setting::KeepRemote, Setting::Ask}) {
            SCOPED_TRACE(to_string(setting) + (md5 ? " md5" : ""));
            auto v = vault({{"/a.txt", "first"}}, setting, Strategy::Mirror, md5);
            v.bucket->setNow(std::time(nullptr) + 3600);   // and the provider's clock is ahead
            v.write("/a.txt", "second");
            v.bucket->loseNextPut("a.txt");
            (void)v.pass();
            ASSERT_EQ(v.there("/a.txt"), "second");
            v.write("/a.txt", "third");
            v.sync();
            v.sync();
            EXPECT_EQ(v.here("/a.txt"), "third");
            EXPECT_EQ(v.there("/a.txt"), "third");
            EXPECT_TRUE(db::query::sync::Conflict::openForVault(v.id()).empty());
        }
}

// Somebody saves the object between the plan and the upload.
TEST_F(BucketRuleTest, AnUploadReplacesOnlyWhatThePassKnew) {
    auto v = vault({{"/a.txt", "old"}}, Setting::Ask);
    v.write("/a.txt", "from here");
    v.bucket->beforePut = [&, done = false](const std::string& key) mutable {
        if (key == "a.txt" && !std::exchange(done, true)) v.put("/a.txt", "from there");
    };
    EXPECT_EQ(v.pass()->status, Status::STALLED);
    EXPECT_EQ(v.there("/a.txt"), "from there");
    EXPECT_EQ(v.here("/a.txt"), "from here");
    (void)v.pass();
    EXPECT_EQ(db::query::sync::Conflict::openForVault(v.id()).size(), 1u) << "the next pass knows of it";
    v.bucket->beforePut = {};
}

// The same for a file nobody knew of there, which a pass that doesn't list can't see: with conditional writes and without.
TEST_F(BucketRuleTest, ANewFileReplacesNothingSomebodyElsePutThere) {
    for (const bool conditional : {true, false}) {
        SCOPED_TRACE(conditional);
        auto v = vault({{"/x.txt", "x"}}, Setting::Ask);
        if (!conditional) {
            v.bucket->conditionalPuts = VersionedBucket::ConditionalPuts::Reject501;
            v.sql("UPDATE vault_remote SET manifest_publish = 'version_log', bucket_probe = '{}' WHERE vault_id = $1");
        }
        v.put("/report.txt", "from there");
        v.write("/report.txt", "from here");
        EXPECT_EQ(v.pass(false)->status, Status::STALLED);
        EXPECT_EQ(v.there("/report.txt"), "from there");
        EXPECT_EQ(v.here("/report.txt"), "from here");
        (void)v.pass(false);
        EXPECT_EQ(db::query::sync::Conflict::openForVault(v.id()).size(), 1u) << "the next pass knows of it";
    }
}

// A download can take long, and what is saved here meanwhile stays.
TEST_F(BucketRuleTest, TakingInAFileReplacesNothingSavedHereMeanwhile) {
    auto v = vault({{"/x.txt", "x"}}, Setting::Ask);
    v.put("/video.mov", "from there");
    v.bucket->beforeGet = [&, done = false](const std::string& key) mutable {
        if (key == "video.mov" && !std::exchange(done, true)) v.write("/video.mov", "from here");
    };
    (void)v.pass();
    v.bucket->beforeGet = {};
    EXPECT_EQ(v.here("/video.mov"), "from here");
    EXPECT_EQ(v.there("/video.mov"), "from there");
    (void)v.pass();
    EXPECT_EQ(db::query::sync::Conflict::openForVault(v.id()).size(), 1u) << "the next pass knows of both";
}

TEST_F(BucketRuleTest, ARecordReplacesOnlyTheContentItWasMeantFor) {
    auto v = vault({{"/x.txt", "x"}}, Setting::Auto, Strategy::Cache);
    v.put("/x.txt", "from there");
    const auto& remote = v.engine->onlyRemote();
    ASSERT_TRUE(remote.relearnObject("/x.txt"));
    const auto object = Index::getFile(v.ref(), "x.txt");
    ASSERT_TRUE(object);
    const auto old = storage::generationOf(*v.row("/x.txt")).sourceId();
    v.write("/x.txt", "saved here");
    EXPECT_THROW((void)v.engine->indexAndDeleteFile(remote, object, old), fs::ContentConflict);
    EXPECT_THROW((void)v.engine->indexAndDeleteFile(remote, object, ""), fs::ContentConflict);
    EXPECT_EQ(v.here("/x.txt"), "saved here");
    (void)v.engine->indexAndDeleteFile(remote, object, storage::generationOf(*v.row("/x.txt")).sourceId());
    EXPECT_EQ(v.here("/x.txt"), "(record)");
}

// Deleted or renamed while the upload was under way: the object is this server's own, not somebody's new file.
TEST_F(BucketRuleTest, AnOwnUploadWithoutAFileIsNoNewFile) {
    auto v = vault({{"/x.txt", "x"}});
    v.write("/a.txt", "sent");
    v.bucket->loseNextPut("a.txt");
    (void)v.pass();
    ASSERT_EQ(v.there("/a.txt"), "sent");
    v.engine->rename("/a.txt", "/b.txt", superUser);
    v.sync();
    v.sync();
    EXPECT_EQ(v.here("/a.txt"), "-");
    EXPECT_EQ(v.there("/a.txt"), "-");
    EXPECT_EQ(v.there("/b.txt"), "sent");
}

// Each upload is recorded at once, the index only with the pass's end: a kill in between is nobody's change in the bucket.
TEST_F(BucketRuleTest, WhatWasSentBeforeAKillWasDeletedByNobody) {
    auto v = vault({{"/a.txt", "a"}, {"/b.txt", "b"}});
    v.write("/c.txt", "sent, and then the server went away");
    v.write("/d.txt", "sent, and deleted there since");
    v.sync();
    v.drop("/d.txt");
    v.sql("DELETE FROM remote_object_index WHERE vault_id = $1 AND object_key IN ('c.txt', 'd.txt')");
    v.sql("UPDATE remote_object_index SET indexed_at = indexed_at - INTERVAL '1 minute' WHERE vault_id = $1");
    const auto before = v.transfers();
    EXPECT_EQ(v.pass(/*lists=*/false)->status, Status::SUCCESS) << v.last->error_message << v.last->stall_reason;
    EXPECT_EQ(v.last->bucket_followed, 1u) << "only the one that is gone";
    EXPECT_EQ(v.transfers(), before) << "nothing is sent again";
    EXPECT_EQ(v.here("/c.txt"), "sent, and then the server went away");
    EXPECT_EQ(v.here("/d.txt"), "-");
    EXPECT_EQ(v.count("SELECT count(*) FROM remote_object_index WHERE vault_id = $1 AND object_key = 'c.txt'"), 1u);
}

// Finished uploads of a pass that was stopped are in the index here; the bucket's own is written by a later pass, after a restart too.
TEST_F(BucketRuleTest, TheBucketsIndexCatchesUpWithTheOneHere) {
    auto v = vault({{"/a.txt", "a"}, {"/b.txt", "b"}});
    v.sql("UPDATE remote_manifest_state SET object_count = 1 WHERE vault_id = $1");
    const auto written = [&] {
        return std::ranges::count_if(v.bucket->requests(), [](const auto& r) {
            return r.op == VersionedBucket::Op::Put && r.key == ".vaulthalla/index-v1.json";
        });
    };
    const auto before = written();
    (void)v.pass(/*lists=*/false);
    EXPECT_EQ(written(), before + 1);
    (void)v.pass(/*lists=*/false);
    EXPECT_EQ(written(), before + 1) << "once";
}

TEST_F(BucketRuleTest, ARenameLeavesAFormerNameThatSomebodyChanged) {
    auto v = vault({{"/a.txt", "old"}});
    v.engine->rename("/a.txt", "/b.txt", superUser);
    v.put("/a.txt", "a new one there");
    v.sync();
    v.sync();
    EXPECT_EQ(v.here("/b.txt") + "|" + v.there("/b.txt"), "old|old");
    EXPECT_EQ(v.here("/a.txt") + "|" + v.there("/a.txt"), "a new one there|a new one there");
}

// Changed there since the bucket was last listed.
TEST_F(BucketRuleTest, ARenameAsksBeforeItDeletesTheFormerName) {
    auto v = vault({{"/a.txt", "old"}});
    v.put("/a.txt", "a new one there");
    v.engine->rename("/a.txt", "/b.txt", superUser);
    EXPECT_EQ(v.pass(false)->status, Status::STALLED);
    EXPECT_EQ(v.there("/b.txt") + "|" + v.there("/a.txt"), "old|a new one there");
    (void)v.pass(false);
    EXPECT_EQ(v.here("/b.txt") + "|" + v.here("/a.txt"), "old|a new one there");
}

// Where objects are named after their files, one whose content isn't here can't be renamed: nothing could be sent.
TEST_F(BucketRuleTest, ARecordCannotBeRenamed) {
    auto v = vault({{"/x.txt", "x"}}, Setting::Auto, Strategy::Cache);
    v.put("/folder/new.txt", "hello");
    v.sync();
    ASSERT_EQ(v.here("/folder/new.txt"), "(record)");
    EXPECT_ANY_THROW(v.engine->rename("/folder/new.txt", "/other.txt", superUser));
    EXPECT_ANY_THROW(v.engine->rename("/folder", "/moved", superUser));
    v.sync();
    EXPECT_EQ(v.here("/folder/new.txt"), "(record)");
    EXPECT_EQ(v.here("/other.txt"), "-");
    EXPECT_EQ(v.count("SELECT count(*) FROM file_lost l JOIN fs_entry e ON e.id = l.file_id WHERE e.vault_id = $1"), 0u);
}

// ---- a server restored from a backup -----------------------------------------------------------------------------------

TEST_F(BucketRuleTest, ARestoredServerTakesInWhatItPublishedLater) {
    for (const auto setting : {Setting::Auto, Setting::KeepLocal, Setting::Ask}) {
        SCOPED_TRACE(to_string(setting));
        auto v = vault({{"/edited.txt", "one"}, {"/deleted.txt", "x"}, {"/theirs.txt", "y"}}, setting);
        const auto remote = v.engine->onlyRemote().ref();
        db::Transactions::exec("BucketRuleTest::backup", [&](pqxx::work& txn) {
            for (const std::string table : {"remote_object_index", "sync_file_baseline", "remote_manifest_state"}) {
                txn.exec("DROP TABLE IF EXISTS kept_" + table);
                txn.exec("CREATE TABLE kept_" + table + " AS SELECT * FROM " + table + " WHERE vault_id = " + std::to_string(v.id()));
            }
        });
        // Later on, and lost with the database: an edit, a new file, a deletion. What somebody else deleted isn't its own.
        v.write("/edited.txt", "two");
        v.write("/new.txt", "later");
        v.remove("/deleted.txt");
        v.sync();
        test_support::versioned::trashTimeIsOver(v.id());
        v.sync();
        ASSERT_EQ(v.there("/deleted.txt"), "-");

        v.write("/edited.txt", "one");
        v.remove("/new.txt");
        v.write("/deleted.txt", "x");
        db::Transactions::exec("BucketRuleTest::restore", [&](pqxx::work& txn) {
            txn.exec("DELETE FROM files_trashed WHERE vault_id = $1", pqxx::params{v.id()});
            txn.exec("DELETE FROM sync_sent WHERE remote_id = $1", pqxx::params{remote.id});
            txn.exec("DELETE FROM sync_left WHERE remote_id = $1", pqxx::params{remote.id});
            for (const std::string table : {"remote_object_index", "remote_manifest_state"}) {
                txn.exec("DELETE FROM " + table + " WHERE vault_id = $1", pqxx::params{v.id()});
                txn.exec("INSERT INTO " + table + " SELECT * FROM kept_" + table);
            }
            // The files have the ids and hashes they have now; what was agreed on is as the backup has it.
            txn.exec("DELETE FROM sync_file_baseline WHERE remote_id = $1", pqxx::params{remote.id});
            txn.exec("UPDATE kept_sync_file_baseline b SET file_id = e.id, content_hash = f.content_hash "
                     "FROM fs_entry e JOIN files f ON f.fs_entry_id = e.id WHERE e.vault_id = $1 AND e.path = b.object_key",
                     pqxx::params{v.id()});
            txn.exec("INSERT INTO sync_file_baseline SELECT * FROM kept_sync_file_baseline");
        });
        v.drop("/theirs.txt");
        v.sync();
        EXPECT_EQ(v.here("/edited.txt"), "two") << "its own later upload";
        EXPECT_EQ(v.here("/new.txt"), "later");
        EXPECT_EQ(v.here("/deleted.txt"), "-") << "its own later deletion";
        EXPECT_EQ(v.here("/theirs.txt"), setting == Setting::KeepLocal ? "y" : "-") << "deleted in the bucket directly";
        // That deletion was this one: a file saved under the name since is followed or put back as any other.
        v.write("/deleted.txt", "again");
        v.sync();
        v.drop("/deleted.txt");
        v.sync();
        EXPECT_EQ(v.here("/deleted.txt"), setting == Setting::KeepLocal ? "again" : "-");
        EXPECT_TRUE(db::query::sync::Conflict::openForVault(v.id()).empty());
    }
}

// ---- what isn't taken over ---------------------------------------------------------------------------------------------

TEST_F(BucketRuleTest, WhatDoesNotFitIsListedAndStays) {
    auto v = vault({{"/a.txt", "a"}});
    v.put("/name", "a file");
    v.put("/name/and-a-folder", "in it");
    v.put("/bad/../name.txt", "x");
    v.put("/marker/", "");
    v.bucket->seed("cold.bin", std::vector<uint8_t>{'c'}, {}, std::string("DEEP_ARCHIVE"));
    v.sync();
    EXPECT_EQ(v.notTaken(), (std::map<std::string, std::string>{{"/bad/../name.txt", "name"}, {"/name/and-a-folder", "name"},
                                                                {"/cold.bin", "archived"}}));
    EXPECT_EQ(v.here("/name"), "a file");
    EXPECT_EQ(v.here("/cold.bin"), "-");
    EXPECT_TRUE(v.bucket->restores().empty()) << "an archived object is never restored by itself";

    v.put("/big.bin", std::string(5000, 'x'));
    v.policy()->s3_request_budget.max_downloaded_bytes = 1000;
    v.sync();
    EXPECT_EQ(v.notTaken()["/big.bin"], "budget");
    v.policy()->s3_request_budget.max_downloaded_bytes.reset();

    trash::setDiskForTesting([] {
        return std::filesystem::space_info{.capacity = 1ULL << 40, .free = 1 << 10, .available = 1 << 10};
    });
    v.put("/small.txt", "s");
    (void)v.pass();
    EXPECT_EQ(v.notTaken()["/big.bin"], "no_space");
    vh::test::db::resetIdKeyedState();

    for (const auto* key : {"/big.bin", "/bad/../name.txt", "/name/and-a-folder", "/cold.bin"})
        EXPECT_TRUE(v.bucket->current(std::string(key).substr(1))) << key;
}

TEST_F(BucketRuleTest, AFileWhoseNewVersionDoesNotFitWaits) {
    auto v = vault({{"/a.txt", "a"}});
    v.put("/a.txt", std::string(5000, 'x'));
    v.policy()->s3_request_budget.max_downloaded_bytes = 1000;
    EXPECT_EQ(v.pass()->status, Status::STALLED);
    EXPECT_EQ(v.here("/a.txt"), "a");
    EXPECT_EQ(v.there("/a.txt").size(), 5000u);
    EXPECT_EQ(v.last->bucket_held, 1u);
}

// ---- upgrades and settings ---------------------------------------------------------------------------------------------

TEST_F(BucketRuleTest, AnUpgradedMirrorSaysWhatItSendsForTheFirstTime) {
    auto v = vault({}, Setting::Ask, Strategy::Mirror);
    v.policy()->tell_unsent = true;
    v.write("/a.txt", "12345");
    v.write("/b.txt", "67890");
    v.sync();
    const auto told = Rule::bucket(v.ref()).unsent;
    ASSERT_TRUE(told);
    EXPECT_EQ(told->files, 2u);
    EXPECT_EQ(told->bytes, 10u);
    EXPECT_EQ(v.there("/a.txt"), "12345");
    v.write("/c.txt", "x");
    v.sync();
    EXPECT_EQ(Rule::bucket(v.ref()).unsent->files, 2u) << "said once";
}

TEST_F(BucketRuleTest, TheBucketIsListedWhenItIsTime) {
    auto v = vault({{"/a.txt", "a"}});
    const auto lists = [&] { return v.bucket->counters().list; };
    auto before = lists();
    (void)v.pass(false);
    EXPECT_EQ(lists(), before) << "less than an hour ago";
    v.sql("UPDATE vault_remote SET listed_at = CURRENT_TIMESTAMP - INTERVAL '61 minutes' WHERE vault_id = $1");
    (void)v.pass(false);
    EXPECT_GT(lists(), before);
    before = lists();
    v.sql("UPDATE vault_remote SET listed_at = CURRENT_TIMESTAMP - INTERVAL '2 days' WHERE vault_id = $1");
    v.policy()->list_every = std::chrono::hours(72);
    (void)v.pass(false);
    v.policy()->list_every = std::chrono::seconds(0);
    (void)v.pass(false);
    EXPECT_EQ(lists(), before);
    v.policy()->list_every = std::chrono::hours(1);
    v.policy()->s3_request_budget.max_list_requests = 0;
    (void)v.pass(false);
    EXPECT_EQ(lists(), before) << "within the budget";
}

}
