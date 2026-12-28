// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// What somebody changes in a bucket without Vaulthalla (.claude/context/outside-changes.md): the version this server had stays
// until somebody decides or the room is needed. Whole passes against an in-memory bucket whose files have readable names.

#include "../helpers/trash.hpp"

#include "db/query/fs/Directory.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/OutsideChange.hpp"
#include "notifications/OperatorNotificationBus.hpp"
#include "ops/Outside.hpp"
#include "ops/Trash.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/PlaintextReader.hpp"
#include "sync/Outside.hpp"
#include "sync/model/RemotePolicy.hpp"

#include <atomic>
#include <thread>

namespace vh::test_outside {

using Changes = db::query::sync::OutsideChange;
using test_support::versioned::VersionedBucket;
using Setting = sync::model::RemotePolicy::ConflictPolicy;
using Strategy = sync::model::RemotePolicy::Strategy;
using ops::outside::Decision;

class OutsideChangesTest : public test_trash::TrashTest {
protected:
    struct Vault {
        std::shared_ptr<storage::CloudEngine> engine;
        std::shared_ptr<VersionedBucket> bucket;

        [[nodiscard]] uint32_t id() const { return engine->vault->id; }
        void write(const std::string& path, const std::string& text) const {
            const auto folder = std::filesystem::path(path).parent_path();
            if (folder != "/" && !db::query::fs::Directory::getDirectoryIdByPath(id(), folder)) engine->mkdir(folder, superUser);
            put(engine, path, text);
        }
        [[nodiscard]] std::shared_ptr<fs::model::File> row(const std::string& path) const {
            return db::query::fs::File::getFileByPath(id(), path);
        }
        // "-" when there is no such file.
        [[nodiscard]] std::string here(const std::string& path) const {
            const auto file = row(path);
            if (!file) return "-";
            if (file->size_bytes && !engine->onDisk(file)) return "(record)";
            const auto bytes = storage::readAll(*engine->openPlaintextReader(file), 1 << 24);
            return {bytes.begin(), bytes.end()};
        }
        [[nodiscard]] std::string there(const std::string& path) const {
            const auto object = bucket->current(path.substr(1));
            return object ? std::string(object->body.begin(), object->body.end()) : "-";
        }
        void outside(const std::string& path, const std::string& text) const { bucket->seed(path.substr(1), text); }
        void drop(const std::string& path) const { bucket->seedDeleteMarker(path.substr(1)); }

        std::shared_ptr<sync::model::Event> pass() const {
            db::Transactions::exec("test_outside::pass", [&](pqxx::work& txn) {
                txn.exec("UPDATE vault_remote SET listed_at = NULL WHERE vault_id = $1", pqxx::params{id()});
            });
            const auto task = std::make_shared<sync::Cloud>(engine);
            (*task)();
            return task->event;
        }
        void sync() const {
            const auto e = pass();
            EXPECT_EQ(e->status, sync::model::Event::Status::SUCCESS) << e->error_message << e->stall_reason;
            sync::outside::settle();
        }
        [[nodiscard]] std::vector<ops::outside::Event> events() const { return ops::outside::list(superUser, id()); }
        [[nodiscard]] ops::outside::Event event() const {
            const auto all = events();
            EXPECT_EQ(all.size(), 1u);
            return all.empty() ? ops::outside::Event{} : all.front();
        }
        [[nodiscard]] ops::outside::File file(const std::string& path) const {
            for (const auto& e : events())
                for (const auto& f : ops::outside::files(superUser, e.id).files)
                    if (f.path == path) return f;
            ADD_FAILURE() << path << " isn't listed";
            return {};
        }
        ops::outside::Report decide(const Decision decision, const std::vector<std::string>& paths = {}) const {
            ops::outside::Ask ask{.ids = {}, .decision = decision, .confirm = true};
            for (const auto& p : paths) ask.ids.push_back(file(p).id);
            return ops::outside::decide(superUser, event().id, ask);
        }
        // Rows of the trash that hold content.
        [[nodiscard]] uint64_t trashed() const {
            return count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL AND emptied_at IS NULL "
                         "AND blob_id IS NOT NULL", pqxx::params{id()});
        }
    };

    static Vault vault(const std::map<std::string, std::string>& files = {}, const Setting setting = Setting::Auto,
                       const Strategy strategy = Strategy::Mirror) {
        const auto v = test_support::versioned::makeCloudVault(superUser, "os", test_support::versioned::Versioning::Enabled, false,
                                                               strategy);
        const auto s3 = std::static_pointer_cast<vault::model::S3Vault>(v.engine->vault);
        s3->encrypt_upstream = false;
        s3->storage_layout = vault::model::StorageLayout::Transparent;
        db::Transactions::exec("test_outside::plain", [&](pqxx::work& txn) {
            txn.exec("UPDATE s3 SET encrypt_upstream = FALSE, storage_layout = 'transparent' WHERE vault_id = $1", pqxx::params{v.id()});
        });
        v.engine->remote_policy()->conflict_policy = setting;
        v.bucket->md5Etags = true;
        Vault out{.engine = v.engine, .bucket = v.bucket};
        for (const auto& [path, text] : files) out.write(path, text);
        if (!files.empty()) out.sync();
        return out;
    }
    static void sql(const std::string& text) {
        db::Transactions::exec("test_outside::sql", [&](pqxx::work& txn) { txn.exec(text); });
    }
    static void limit(const double gigabytes) {
        auto c = config::Registry::get();
        c.vaults.smart_versioning.limit_gb = gigabytes;
        config::Registry::save(c);
    }
    static constexpr double kKilobyte = 1024 / 1e9;   // of limit_gb
    static std::string kilobytes(const std::size_t n, const char c = 'x') { return std::string(n << 10, c); }
    // Of a disk of 100 GB (disk()), what is always kept free, and below what it is low.
    static constexpr uint64_t kReserve = 5'000'000'000, kLow = 10ULL << 30;
    static uint32_t keptOf(const Vault& v, const std::string& path) {
        for (const auto& e : Changes::openEvents(v.id()))
            for (const auto& r : Changes::openChanges(e.id))
                if (r.path == path) return r.server_won ? r.theirs_kept.value_or(0) : r.mine_kept.value_or(0);
        return 0;
    }

    void SetUp() override {
        TrashTest::SetUp();
        if (skipTests) return;
        sql("DELETE FROM outside_event");   // of an earlier test: the limit is for all vaults together
        (void)notifications::OperatorNotificationBus::instance().drain(1000);
    }
    void TearDown() override {
        if (!skipTests) limit(25);
        TrashTest::TearDown();
    }
};

// ---- what is kept, and how it is decided ----

TEST_F(OutsideChangesTest, TheVersionFromHereStaysUntilSomebodyDecides) {
    auto v = vault({{"/edited.txt", "mine"}, {"/deleted.txt", "gone there"}, {"/same.txt", "same"}});
    v.outside("/edited.txt", "theirs");
    v.outside("/new.txt", "only there");
    v.drop("/deleted.txt");
    v.sync();
    EXPECT_EQ(v.here("/edited.txt"), "theirs") << "the vault follows its bucket";
    EXPECT_EQ(v.here("/deleted.txt"), "-");
    const auto e = v.event();
    EXPECT_EQ(e.files, 2u) << "a file that is new there took nothing away here";
    EXPECT_EQ(e.changed, 1u);
    EXPECT_EQ(e.deleted, 1u);
    EXPECT_EQ(e.kept_files, 2u);
    EXPECT_GT(e.kept_bytes, 0u);
    EXPECT_FALSE(e.large);
    EXPECT_FALSE(e.ends_at) << "it fits, so nothing ends it";
    EXPECT_TRUE(e.may_decide);
    EXPECT_NEAR(e.share.value_or(0), 100.0 * 2 / 3, 0.1);
    const auto f = v.file("/edited.txt");
    EXPECT_EQ(f.what + f.now + f.state, "changedbucketkept");
    EXPECT_EQ(f.mine->bytes, 4u);
    EXPECT_EQ(f.theirs->bytes, 6u);
    EXPECT_FALSE(v.file("/deleted.txt").theirs);

    age(v.id(), "90 days");
    trash::expire(*v.engine);
    EXPECT_EQ(v.event().kept_files, 2u) << "no time of the trash ends it";
    EXPECT_EQ(db::query::fs::Trash::countedBytes(v.id()), 0u) << "and it counts for no limit of the trash";

    const auto report = v.decide(Decision::Mine);
    EXPECT_EQ(report.files, 2u);
    EXPECT_EQ(report.back, 2u);
    EXPECT_EQ(report.failed + report.left + report.no_version, 0u);
    EXPECT_EQ(v.here("/edited.txt"), "mine");
    EXPECT_EQ(v.here("/deleted.txt"), "gone there");
    EXPECT_TRUE(v.events().empty());
    v.sync();
    EXPECT_EQ(v.there("/edited.txt"), "mine");
    EXPECT_EQ(v.there("/deleted.txt"), "gone there");
    EXPECT_TRUE(v.events().empty()) << "this server's own upload is no outside change";
    EXPECT_EQ(v.trashed(), 1u) << "what the bucket had is in the trash now";
    v.sync();
    EXPECT_EQ(v.here("/edited.txt"), "mine");
}

TEST_F(OutsideChangesTest, KeepingTheChangeLeavesTheOldVersionInTheTrashForItsTime) {
    auto v = vault({{"/a.txt", "mine"}, {"/b.txt", "mine"}});
    v.outside("/a.txt", "theirs");
    v.outside("/b.txt", "theirs");
    v.sync();
    age(v.id(), "90 days");
    EXPECT_EQ(v.decide(Decision::Keep, {"/a.txt"}).files, 1u);
    EXPECT_EQ(v.event().files, 1u);
    trash::expire(*v.engine);
    EXPECT_EQ(v.trashed(), 2u) << "whoever decided wrongly still finds it there";
    EXPECT_GT(db::query::fs::Trash::countedBytes(v.id()), 0u) << "as an ordinary file of the trash";
    age(v.id(), "25 hours");
    trash::expire(*v.engine);
    EXPECT_EQ(v.trashed(), 1u) << "the undecided one stays";
    EXPECT_EQ(v.here("/a.txt") + v.here("/b.txt"), "theirstheirs");
    EXPECT_EQ(v.event().kept_files, 1u);
}

TEST_F(OutsideChangesTest, WhereBothChangedTheOtherVersionIsKeptWhoeverWon) {
    for (const bool hereLater : {true, false}) {
        SCOPED_TRACE(hereLater);
        auto v = vault({{"/a.txt", "old"}});
        v.bucket->setNow(std::time(nullptr) + (hereLater ? -3600 : 3600));
        v.write("/a.txt", "from here");
        v.outside("/a.txt", "from there");
        v.sync();
        const auto f = v.file("/a.txt");
        EXPECT_EQ(f.what, "both");
        EXPECT_EQ(f.now, hereLater ? "server" : "bucket");
        EXPECT_EQ(f.state, "kept");
        EXPECT_EQ(v.here("/a.txt"), hereLater ? "from here" : "from there");
        EXPECT_EQ(v.there("/a.txt"), v.here("/a.txt"));
        const auto report = v.decide(hereLater ? Decision::Theirs : Decision::Mine);
        EXPECT_EQ(report.back, 1u);
        v.sync();
        EXPECT_EQ(v.here("/a.txt"), hereLater ? "from there" : "from here");
        EXPECT_EQ(v.there("/a.txt"), v.here("/a.txt"));
        EXPECT_TRUE(v.events().empty());
    }
}

// The bucket's version is here before this server's goes over it, also when the upload fails and is tried again.
TEST_F(OutsideChangesTest, TheBucketsVersionIsHereBeforeItIsOverwritten) {
    auto v = vault({{"/a.txt", "old"}});
    v.bucket->setNow(std::time(nullptr) - 3600);
    v.write("/a.txt", "from here");
    v.outside("/a.txt", "from there");
    uint64_t atPut = 0, puts = 0;
    v.bucket->beforePut = [&](const std::string& key) {
        if (key != "a.txt") return;
        atPut = v.event().kept_files;
        if (++puts == 1) throw std::runtime_error("the connection broke");
    };
    (void)v.pass();
    EXPECT_EQ(atPut, 1u);
    EXPECT_EQ(v.there("/a.txt"), "from there");
    const auto gets = v.bucket->counters().body_gets;
    v.sync();
    EXPECT_EQ(puts, 2u);
    EXPECT_EQ(v.there("/a.txt"), "from here");
    EXPECT_EQ(v.bucket->counters().body_gets, gets) << "it isn't fetched twice";
    EXPECT_EQ(v.event().kept_files, 1u);
    EXPECT_EQ(v.event().files, 1u);
    EXPECT_EQ(v.file("/a.txt").in_between, 0u);
}

// Somebody copies an earlier object back in a bucket whose objects are sealed: it is this vault's, and opens.
TEST_F(OutsideChangesTest, AnEncryptedBucketsVersionIsKeptAsItIsSealed) {
    for (const bool hereLater : {false, true}) {
        SCOPED_TRACE(hereLater);
        const auto made = test_support::versioned::makeCloudVault(superUser, "os", test_support::versioned::Versioning::Enabled, false,
                                                                  Strategy::Mirror);
        ASSERT_TRUE(made.engine->s3Vault()->encrypt_upstream);
        made.engine->remote_policy()->conflict_policy = Setting::Auto;   // not what an earlier suite left as the default
        made.bucket->md5Etags = true;
        const Vault v{.engine = made.engine, .bucket = made.bucket};
        v.write("/a.txt", "first");
        v.sync();
        const auto first = *v.bucket->current("a.txt");
        v.write("/a.txt", "second one");
        v.sync();
        if (hereLater) v.write("/a.txt", "the third");
        v.bucket->setNow(std::time(nullptr) + (hereLater ? -3600 : 3600));
        v.bucket->seed("a.txt", first.body, first.meta);
        v.sync();
        EXPECT_EQ(v.here("/a.txt"), hereLater ? "the third" : "first");
        EXPECT_EQ(v.file("/a.txt").state, "kept");
        EXPECT_EQ(v.file("/a.txt").theirs->bytes, 5u) << "the size of the file, not of the sealed object";
        EXPECT_EQ(v.decide(hereLater ? Decision::Theirs : Decision::Mine).back, 1u);
        EXPECT_EQ(v.here("/a.txt"), hereLater ? "first" : "second one");
        v.sync();
        EXPECT_TRUE(v.events().empty());
    }
}

TEST_F(OutsideChangesTest, ABucketsVersionThatDoesNotFitIsListedAndLosesAllTheSame) {
    auto v = vault({{"/a.txt", "old"}});
    limit(4 * kKilobyte);
    v.bucket->setNow(std::time(nullptr) - 3600);
    v.write("/a.txt", "from here");
    v.outside("/a.txt", kilobytes(8));
    const auto gets = v.bucket->counters().body_gets;
    v.sync();
    EXPECT_EQ(v.there("/a.txt"), "from here");
    EXPECT_EQ(v.bucket->counters().body_gets, gets) << "nothing is paid for what can't be kept";
    EXPECT_EQ(v.file("/a.txt").state, "not_fetched");
    EXPECT_EQ(v.event().not_fetched, 1u);
}

// A cache has no content of its own: there was nothing here to keep, and that is what it says.
TEST_F(OutsideChangesTest, WhatWasOnlyInTheBucketIsListedPlainly) {
    auto v = vault({}, Setting::Auto, Strategy::Cache);
    v.outside("/a.txt", "never here");
    v.outside("/b.txt", "never here");
    v.sync();
    ASSERT_EQ(v.here("/a.txt"), "(record)");
    EXPECT_TRUE(v.events().empty());
    v.outside("/a.txt", "another");
    v.drop("/b.txt");
    v.sync();
    const auto e = v.event();
    EXPECT_EQ(e.files, 2u);
    EXPECT_EQ(e.not_here, 2u);
    EXPECT_EQ(e.kept_files, 0u);
    EXPECT_EQ(v.file("/a.txt").state, "not_here");
    const auto report = v.decide(Decision::Mine);
    EXPECT_EQ(report.no_version, 2u);
    EXPECT_EQ(report.back, 0u);
    EXPECT_TRUE(v.events().empty());
}

TEST_F(OutsideChangesTest, OnlyVaultsThatDecideByTimeAndKeepNoVersionsDoIt) {
    for (const auto setting : {Setting::KeepLocal, Setting::KeepRemote, Setting::Ask}) {
        auto v = vault({{"/a.txt", "mine"}, {"/b.txt", "mine"}}, setting);
        v.outside("/a.txt", "theirs");
        v.drop("/b.txt");
        (void)v.pass();
        EXPECT_TRUE(v.events().empty()) << to_string(setting);
    }
    auto off = vault({{"/a.txt", "mine"}});
    limit(0);
    off.outside("/a.txt", "theirs");
    off.sync();
    EXPECT_TRUE(off.events().empty());
    EXPECT_EQ(off.trashed(), 1u) << "the trash's own day is left";
    limit(25);

    auto versions = vault({{"/a.txt", "mine"}});
    ops::recovery::Update update;
    update.local_versioning = {.enabled = true, .keep_last = std::nullopt, .max_age_days = std::nullopt, .quota_bytes = std::nullopt};
    (void)ops::recovery::update(superUser, versions.id(), update);
    versions.outside("/a.txt", "theirs");
    versions.sync();
    EXPECT_TRUE(versions.events().empty()) << "its versions are the safety net";
}

// ---- more than one change ----

TEST_F(OutsideChangesTest, ASecondChangeKeepsTheVersionFromHereAndTheOneInBetween) {
    auto v = vault({{"/a.txt", "mine"}});
    v.outside("/a.txt", "theirs 1");
    v.sync();
    v.outside("/a.txt", "theirs 2");
    v.sync();
    EXPECT_EQ(v.event().files, 1u);
    auto f = v.file("/a.txt");
    EXPECT_EQ(f.in_between, 1u);
    EXPECT_EQ(f.mine->bytes, 4u) << "the one from here is the one to come back to";
    v.drop("/a.txt");
    v.sync();
    f = v.file("/a.txt");
    EXPECT_EQ(f.what, "deleted");
    EXPECT_EQ(f.in_between, 2u);
    v.outside("/a.txt", "theirs 3");   // back again, as a new file here
    v.sync();
    EXPECT_EQ(v.event().files, 1u);
    EXPECT_EQ(v.file("/a.txt").what, "changed");
    EXPECT_EQ(v.here("/a.txt"), "theirs 3");
    EXPECT_EQ(v.decide(Decision::Mine).back, 1u);
    EXPECT_EQ(v.here("/a.txt"), "mine");
    v.sync();
    EXPECT_EQ(v.there("/a.txt"), "mine");
    EXPECT_TRUE(v.events().empty());
}

TEST_F(OutsideChangesTest, WhatWasSavedHereInBetweenIsTheVersionToComeBackTo) {
    auto v = vault({{"/a.txt", "mine"}});
    v.outside("/a.txt", "theirs 1");
    v.sync();
    v.write("/a.txt", "mine again");
    v.sync();
    EXPECT_EQ(v.there("/a.txt"), "mine again");
    // Nobody has decided, but the file is from here again: bringing back all of an event leaves it alone.
    const auto report = v.decide(Decision::Mine);
    EXPECT_EQ(report.failed, 1u);
    EXPECT_EQ(v.here("/a.txt"), "mine again");
    v.outside("/a.txt", "theirs 2");
    v.sync();
    EXPECT_EQ(v.file("/a.txt").mine->bytes, 10u);
    EXPECT_EQ(v.decide(Decision::Mine).back, 1u);
    EXPECT_EQ(v.here("/a.txt"), "mine again");
}

TEST_F(OutsideChangesTest, ARenamedFileGetsItsVersionBackWhereItIsNow) {
    auto v = vault({{"/a.txt", "mine"}});
    v.outside("/a.txt", "theirs");
    v.sync();
    v.engine->rename("/a.txt", "/b.txt", superUser);
    sync::outside::settle();
    EXPECT_EQ(v.file("/b.txt").state, "kept");
    EXPECT_EQ(v.decide(Decision::Mine).back, 1u);
    EXPECT_EQ(v.here("/b.txt"), "mine");
}

TEST_F(OutsideChangesTest, ADeletedFileWhoseNameIsUsedAgainComesBackBesideIt) {
    auto v = vault({{"/a.txt", "mine"}});
    v.drop("/a.txt");
    v.sync();
    v.write("/a.txt", "another one");
    EXPECT_EQ(v.decide(Decision::Mine).failed, 1u) << "all of an event leaves alone what was made here since";
    EXPECT_EQ(v.decide(Decision::Mine, {"/a.txt"}).back, 1u);
    EXPECT_EQ(v.here("/a.txt"), "another one");
    EXPECT_EQ(v.here("/a (restored).txt"), "mine");
}

// The trash shows the same files, and may be used for them.
TEST_F(OutsideChangesTest, WhatIsDoneInTheTrashCounts) {
    auto v = vault({{"/a.txt", "mine"}, {"/b.txt", "mine"}, {"/c.txt", "mine"}});
    for (const auto* p : {"/a.txt", "/b.txt", "/c.txt"}) v.outside(p, "theirs");
    v.sync();
    EXPECT_EQ(ops::trash::restore(superUser, v.id(), {idOf(v.id(), "/a.txt")}, true).restored, 1u);
    EXPECT_EQ(ops::trash::empty(superUser, v.id(), {.ids = {idOf(v.id(), "/b.txt")}, .all = false, .confirm = true}).files, 1u);
    sync::outside::settle();
    EXPECT_EQ(v.event().files, 1u);
    EXPECT_EQ(v.file("/c.txt").state, "kept");
}

// ---- crashes ----

// Everything about a change is one transaction, after its content is in the store: what fails there changes nothing.
TEST_F(OutsideChangesTest, WhatCannotBeNotedIsNotReplaced) {
    auto v = vault({{"/a.txt", "mine"}, {"/b.txt", "mine"}});
    sql("CREATE FUNCTION test_outside_no() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'power cut'; END $$ LANGUAGE plpgsql");
    sql("CREATE TRIGGER test_outside_no BEFORE INSERT ON outside_change FOR EACH ROW EXECUTE FUNCTION test_outside_no()");
    v.outside("/a.txt", "theirs");
    v.drop("/b.txt");
    (void)v.pass();
    EXPECT_EQ(v.here("/a.txt") + v.here("/b.txt"), "minemine");
    EXPECT_EQ(v.trashed(), 0u);
    sql("DROP TRIGGER test_outside_no ON outside_change");
    sql("DROP FUNCTION test_outside_no()");
    v.sync();
    EXPECT_EQ(v.here("/a.txt") + v.here("/b.txt"), "theirs-");
    EXPECT_EQ(v.event().kept_files, 2u);
}

// The server stops after a file was replaced and before anything else about it was noted.
TEST_F(OutsideChangesTest, AStopAfterTheReplacementDoesNotTakeTheBucketsVersionForOurs) {
    auto v = vault({{"/a.txt", "mine"}});
    const auto id = v.row("/a.txt")->id;
    const auto before = db::query::sync::Conflict::baseline(v.engine->onlyRemote().ref(), id);
    ASSERT_TRUE(before);
    v.outside("/a.txt", "theirs 1");
    v.sync();
    db::query::sync::Conflict::upsertBaseline(v.engine->onlyRemote().ref(), *before);
    sql("UPDATE outside_change SET theirs_source = NULL");
    v.sync();
    EXPECT_EQ(v.here("/a.txt"), "theirs 1");
    EXPECT_EQ(v.event().files, 1u);
    v.outside("/a.txt", "theirs 2");
    v.sync();
    const auto f = v.file("/a.txt");
    EXPECT_EQ(f.mine->bytes, 4u);
    EXPECT_EQ(f.in_between, 1u);
    EXPECT_EQ(v.decide(Decision::Mine).back, 1u);
    EXPECT_EQ(v.here("/a.txt"), "mine");
}

// ---- two people ----

TEST_F(OutsideChangesTest, OfTwoDevicesOneDecides) {
    for (int round = 0; round < 8; ++round) {
        auto v = vault({{"/a.txt", "mine"}});
        v.outside("/a.txt", "theirs");
        v.sync();
        const auto event = v.event().id;
        std::atomic<int> ready{0}, decided{0}, told{0};
        const auto device = [&](const Decision d) {
            ++ready;
            while (ready < 2) std::this_thread::yield();
            try {
                decided += static_cast<int>(ops::outside::decide(superUser, event, {.ids = {}, .decision = d, .confirm = true}).files);
            } catch (const ops::Error&) {   // somebody else is at it, or was
                ++told;
            }
        };
        {
            const std::jthread one(device, Decision::Mine), two(device, Decision::Keep);
        }
        EXPECT_EQ(decided, 1);
        EXPECT_EQ(told, 1);
        const auto as = db::Transactions::exec("test_outside::as", [&](pqxx::work& txn) {
            return txn.exec("SELECT decision FROM outside_change WHERE event_id = $1", pqxx::params{event}).one_field_ref().as<std::string>();
        });
        EXPECT_EQ(v.here("/a.txt"), as == "keep" ? "theirs" : "mine") << "the file is what the one who was first said";
        if (HasFailure()) break;
    }
}

TEST_F(OutsideChangesTest, WhoMayNotSeeAFileLearnsNothingOfIt) {
    auto v = vault({{"/a.txt", "mine"}});
    v.outside("/a.txt", "theirs");
    v.sync();
    const auto who = stranger();
    EXPECT_TRUE(ops::outside::list(who).empty());
    EXPECT_THROW((void)ops::outside::files(who, v.event().id), ops::NotFound);
    EXPECT_THROW((void)ops::outside::decide(who, v.event().id, {}), ops::NotFound);
    EXPECT_THROW(ops::outside::hold(who, v.event().id), ops::NotFound);
}

TEST_F(OutsideChangesTest, ALargeUploadIsAskedAbout) {
    auto v = vault({{"/a.txt", "mine"}});
    v.outside("/a.txt", "theirs");
    v.sync();
    sql("UPDATE outside_change SET mine_bytes = 3221225472 WHERE decided_at IS NULL");
    try {
        (void)ops::outside::decide(superUser, v.event().id, {.ids = {}, .decision = Decision::Mine, .confirm = false});
        FAIL();
    } catch (const ops::NeedsConfirmation& e) {
        EXPECT_EQ(e.code, ops::outside::UPLOAD_CONFIRM);
        EXPECT_NE(std::string(e.what()).find("1 file (3"), std::string::npos) << e.what();
    }
    EXPECT_EQ(v.here("/a.txt"), "theirs");
    EXPECT_EQ(ops::outside::decide(superUser, v.event().id, {.ids = {}, .decision = Decision::Keep, .confirm = false}).files, 1u);
}

// ---- room ----

// In the middle of another vault's upload: what is kept counts as free space, and gives way at once.
TEST_F(OutsideChangesTest, WhatIsKeptGivesWayToAnotherVaultsUpload) {
    auto v = vault({{"/a.bin", kilobytes(512, 'a')}, {"/b.bin", kilobytes(512, 'b')}});
    v.outside("/a.bin", "1");
    v.sync();
    v.outside("/a.bin", "2");
    v.outside("/b.bin", "1");
    v.sync();
    ASSERT_EQ(v.trashed(), 3u);
    const auto kept = [&] { return db::query::fs::Trash::hereBytes(std::nullopt); };
    const auto all = kept();
    // Little more is free than what is always kept free (disk.keep_free): what gives way makes the room.
    const auto other = localVault();
    const uint64_t left = 300 << 10;
    disk([&] { return kReserve + left + (all - kept()); });
    EXPECT_GE(trash::roomFor(*other, 700 << 10), 700u << 10) << "it counts as free";
    put(other, "/upload.bin", kilobytes(600));
    EXPECT_EQ(body(other, "/upload.bin").size(), 600u << 10);
    const auto e = v.event();
    EXPECT_EQ(e.files, 2u) << "they are still listed";
    EXPECT_EQ(e.let_go, 1u);
    EXPECT_EQ(e.kept_files, 1u) << "and not more went than was needed";
    EXPECT_EQ(v.file("/a.bin").in_between, 0u) << "the version in between went first";
    EXPECT_EQ(v.file("/b.bin").state, "kept");
    const auto report = v.decide(Decision::Mine);
    EXPECT_EQ(report.no_version, 1u);
}

TEST_F(OutsideChangesTest, TheOrdinaryTrashGoesFirst) {
    auto v = vault({{"/a.bin", kilobytes(512)}, {"/mine.bin", kilobytes(512)}});
    v.outside("/a.bin", "theirs");
    v.sync();
    del(v.engine, "/mine.bin");
    ASSERT_EQ(v.trashed(), 2u);
    const auto all = db::query::fs::Trash::hereBytes(std::nullopt);
    disk([&] { return kLow - (100 << 10) + all - db::query::fs::Trash::hereBytes(std::nullopt); });
    trash::keepWithinLimits(*v.engine);
    EXPECT_FALSE(inTrash(v.id(), "/mine.bin") && db::query::fs::Trash::waitingAt(v.id(), "/mine.bin").front()->blob_id);
    EXPECT_EQ(v.event().kept_files, 1u);
}

// "Keep the changes" of a large event: what the trash can't take is said before, and what people deleted stays.
TEST_F(OutsideChangesTest, WhatADecisionLetsGoPushesNothingOutOfTheTrash) {
    auto v = vault({{"/a.bin", kilobytes(900)}, {"/b.bin", kilobytes(900)}, {"/mine.bin", kilobytes(900)}, {"/later.bin", kilobytes(1000)}});
    del(v.engine, "/mine.bin");   // the oldest in the trash
    age(v.id(), "2 hours");
    v.outside("/a.bin", "theirs");
    v.outside("/b.bin", "theirs");
    v.sync();
    EXPECT_FALSE(v.event().trash_room_bytes) << "all of it fits";
    server("24h", "2MiB");
    const auto e = v.event();
    ASSERT_TRUE(e.trash_room_bytes);
    EXPECT_GT(*e.trash_room_bytes, 1000u << 10);
    EXPECT_LT(*e.trash_room_bytes, 1200u << 10) << "what the file that somebody deleted leaves";
    EXPECT_NE(cli("vault sync outside").second.find("the rest is gone"), std::string::npos);

    const auto content = [&](const std::string& path) {
        const auto rows = db::query::fs::Trash::waitingAt(v.id(), path);
        return !rows.empty() && rows.front()->blob_id;
    };
    EXPECT_EQ(v.decide(Decision::Keep).files, 2u);
    trash::keepWithinLimits(*v.engine);
    EXPECT_TRUE(content("/mine.bin")) << "somebody deleted it, and it waits its time";
    EXPECT_EQ(v.trashed(), 2u) << "one of the two versions fits as well";
    del(v.engine, "/later.bin");
    trash::keepWithinLimits(*v.engine);
    EXPECT_TRUE(content("/mine.bin") && content("/later.bin")) << "the other version made room";
    EXPECT_EQ(v.trashed(), 2u);
}

// A version that is being read back stays, whoever needs the room: also when it is the restore itself.
TEST_F(OutsideChangesTest, AVersionThatIsBeingBroughtBackStays) {
    auto v = vault({{"/a.bin", kilobytes(512)}});
    v.outside("/a.bin", "theirs");
    v.sync();
    const auto id = keptOf(v, "/a.bin");
    ASSERT_TRUE(id);
    const auto all = db::query::fs::Trash::hereBytes(std::nullopt);
    disk([&] { return kLow - (100 << 10) + all - db::query::fs::Trash::hereBytes(std::nullopt); });
    {
        const trash::Reading reading(id);
        trash::keepWithinLimits(*v.engine);
        trash::makeRoomOnDisk(*v.engine, 1ULL << 30);
        EXPECT_TRUE(db::query::fs::Trash::get(id)->blob_id);
    }
    v.bucket->beforePut = {};
    EXPECT_EQ(v.decide(Decision::Mine).back, 1u);
    EXPECT_EQ(v.here("/a.bin").size(), 512u << 10);
    trash::keepWithinLimits(*v.engine);
    EXPECT_TRUE(v.events().empty());
}

TEST_F(OutsideChangesTest, WhatDoesNotFitEndsAfterADayAndSaysSoThreeTimes) {
    auto& bus = notifications::OperatorNotificationBus::instance();
    auto small = vault({{"/a.txt", "mine"}});
    small.outside("/a.txt", "theirs");
    small.sync();
    auto v = vault({{"/a.bin", kilobytes(16)}, {"/b.bin", kilobytes(16)}});
    v.outside("/a.bin", "theirs");
    v.outside("/b.bin", "theirs");
    limit(20 * kKilobyte);
    v.sync();
    EXPECT_FALSE(small.event().ends_at) << "what fits stays";
    const auto e = v.event();
    ASSERT_TRUE(e.ends_at);
    EXPECT_NEAR(static_cast<double>(*e.ends_at - std::time(nullptr)), 86400, 5);
    EXPECT_TRUE(e.can_hold);
    EXPECT_TRUE(e.free_bytes.value_or(0)) << "whoever wants to keep them longer sees what is free";
    EXPECT_FALSE(small.event().free_bytes);

    const auto notices = [&] {
        sync::outside::tick();
        return bus.drain(100);
    };
    auto n = notices();
    ASSERT_EQ(n.size(), 1u);
    EXPECT_NE(n[0].rendered.text.find("2 files of the vault"), std::string::npos) << n[0].rendered.text;
    EXPECT_EQ(n[0].rendered.text.find("a.bin"), std::string::npos) << "no file names in an email";
    EXPECT_TRUE(notices().empty());
    const auto later = [&](const std::string& by) {
        sql("UPDATE outside_event SET started_at = started_at - interval '" + by + "', last_at = last_at - interval '" + by +
            "', ends_at = ends_at - interval '" + by + "', ends_since = ends_since - interval '" + by + "' WHERE ends_at IS NOT NULL");
        sql("UPDATE outside_change c SET changed_at = changed_at - interval '" + by + "' FROM outside_event e "
            "WHERE e.id = c.event_id AND e.ends_at IS NOT NULL");
        age(v.id(), by);
    };
    later("13 hours");
    EXPECT_EQ(notices().size(), 1u) << "half of it is over";
    later("10 hours 10 minutes");
    n = notices();
    ASSERT_EQ(n.size(), 1u) << "the last hour";
    EXPECT_NE(n[0].rendered.subject.find("Last hour"), std::string::npos) << n[0].rendered.subject;
    EXPECT_EQ(v.event().kept_files, 2u);
    later("51 minutes");
    EXPECT_TRUE(notices().empty());
    EXPECT_TRUE(v.events().empty());
    trash::expire(*v.engine);
    EXPECT_EQ(v.trashed(), 0u);
    EXPECT_EQ(v.here("/a.bin"), "theirs");
}

TEST_F(OutsideChangesTest, AFileRewrittenAgainAndAgainStaysWithinTheLimit) {
    auto v = vault({{"/a.bin", kilobytes(16)}});
    limit(40 * kKilobyte);
    v.outside("/a.bin", kilobytes(16, 'a'));
    v.sync();
    v.outside("/a.bin", kilobytes(16, 'b'));
    v.sync();
    EXPECT_EQ(v.file("/a.bin").in_between, 1u);
    v.outside("/a.bin", kilobytes(16, 'c'));
    v.sync();
    EXPECT_EQ(v.file("/a.bin").in_between, 0u);
    EXPECT_FALSE(v.event().ends_at) << "what is left of it fits";
    EXPECT_EQ(v.trashed(), 3u) << "the versions in between have the day of everything a bucket replaced";
    age(v.id(), "25 hours");
    trash::expire(*v.engine);
    EXPECT_EQ(v.trashed(), 1u);

    // Asked to be held, the event keeps what it had then, and not what comes after without an end.
    limit(4 * kKilobyte);
    sync::outside::settle();
    ops::outside::hold(superUser, v.event().id);
    v.outside("/a.bin", kilobytes(16, 'd'));
    v.sync();
    EXPECT_EQ(v.file("/a.bin").in_between, 0u);
    EXPECT_TRUE(v.event().held);
    EXPECT_EQ(v.decide(Decision::Mine).back, 1u);
    EXPECT_EQ(v.here("/a.bin"), kilobytes(16));
}

TEST_F(OutsideChangesTest, LaterChangesDoNotPutTheEndOffForEver) {
    auto v = vault({{"/a.bin", kilobytes(16)}});
    limit(4 * kKilobyte);
    v.outside("/a.bin", "theirs 1");
    v.sync();
    ASSERT_TRUE(v.event().ends_at);
    sql("UPDATE outside_event SET started_at = started_at - interval '47 hours', ends_since = ends_since - interval '23 hours', "
        "ends_at = ends_at - interval '23 hours', last_at = last_at - interval '23 hours'");
    v.outside("/a.bin", "theirs 2");
    v.sync();
    ASSERT_TRUE(v.event().ends_at);
    EXPECT_LE(*v.event().ends_at, std::time(nullptr) + 3700);
}

TEST_F(OutsideChangesTest, ANoticeThatCouldNotBeSentIsSentLater) {
    auto& bus = notifications::OperatorNotificationBus::instance();
    auto v = vault({{"/a.bin", kilobytes(16)}});
    limit(4 * kKilobyte);
    v.outside("/a.bin", "theirs");
    v.sync();
    while (bus.enqueue({})) {}
    sync::outside::tick();
    (void)bus.drain(10000);
    sync::outside::tick();
    ASSERT_EQ(bus.drain(100).size(), 1u);
    sync::outside::tick();
    EXPECT_TRUE(bus.drain(100).empty());
}

TEST_F(OutsideChangesTest, NobodyIsAskedAboutAVaultThatCannotBeDecidedOn) {
    auto deleted = vault({{"/a.bin", kilobytes(16)}});
    deleted.outside("/a.bin", "theirs");
    limit(4 * kKilobyte);
    deleted.sync();
    ASSERT_EQ(sync::outside::pressing().size(), 1u);
    const auto id = std::to_string(deleted.id());
    sql("UPDATE vault SET deleted_at = NOW() WHERE id = " + id);
    EXPECT_TRUE(sync::outside::pressing().empty());
    sync::outside::tick();
    EXPECT_TRUE(notifications::OperatorNotificationBus::instance().drain(100).empty());
    sql("UPDATE vault SET deleted_at = NULL WHERE id = " + id);
    EXPECT_EQ(sync::outside::pressing().size(), 1u) << "it is back, and so is the question";

    // Without a bucket the kept version has the day of everything a bucket replaced, and then goes.
    sql("UPDATE vault SET type = 'local' WHERE id = " + id);
    age(deleted.id(), "25 hours");
    sync::outside::settle();
    EXPECT_TRUE(sync::outside::pressing().empty());
    trash::expire(*deleted.engine);
    EXPECT_EQ(deleted.trashed(), 1u);
    age(deleted.id(), "25 hours");
    trash::expire(*deleted.engine);
    EXPECT_EQ(deleted.trashed(), 0u);
    sql("UPDATE vault SET type = 's3' WHERE id = " + id);
}

TEST_F(OutsideChangesTest, OldEventsOfAVaultAnotherServerTookOverGoToo) {
    auto v = vault({{"/a.txt", "mine"}, {"/b.txt", "mine"}});
    v.outside("/a.txt", "theirs");
    v.sync();
    (void)v.decide(Decision::Keep);
    v.outside("/b.txt", "theirs");
    v.sync();
    sql("UPDATE outside_event SET last_at = last_at - interval '2 minutes'");
    const auto id = std::to_string(v.id());
    sql("INSERT INTO peer (node_id, name, spki_sha256, wrap_public_key) VALUES ('test-214-node', 'other', repeat('d4', 32), "
        "decode(repeat('00', 32), 'hex'))");
    sql("INSERT INTO mirror_vault (vault_id, peer_id, role) SELECT " + id + ", id, 'mirror' FROM peer WHERE node_id = 'test-214-node'");
    ASSERT_EQ(count("SELECT count(*) FROM mirror_vault WHERE vault_id = $1", pqxx::params{v.id()}), 1u);
    EXPECT_NO_THROW(sync::outside::settle());   // the open one is over
    const auto left = [&] { return count("SELECT count(*) FROM outside_event WHERE vault_id = $1", pqxx::params{v.id()}); };
    EXPECT_GT(left(), 0u);
    sql("UPDATE outside_event SET closed_at = closed_at - interval '91 days'");
    auto other = vault({{"/c.txt", "mine"}});
    other.outside("/c.txt", "theirs");
    EXPECT_NO_THROW(other.sync());
    EXPECT_EQ(left(), 0u);
    sql("DELETE FROM mirror_vault WHERE vault_id = " + id);
    sql("DELETE FROM peer WHERE node_id = 'test-214-node'");
}

TEST_F(OutsideChangesTest, SomebodyCanAskToKeepWhatDoesNotFit) {
    auto v = vault({{"/a.bin", kilobytes(16)}});
    v.outside("/a.bin", "theirs");
    limit(4 * kKilobyte);
    v.sync();
    ASSERT_TRUE(v.event().ends_at);
    ops::outside::hold(superUser, v.event().id);
    sync::outside::settle();
    EXPECT_FALSE(v.event().ends_at);
    EXPECT_TRUE(v.event().held);
    EXPECT_FALSE(v.event().can_hold);
    age(v.id(), "90 days");
    trash::expire(*v.engine);
    EXPECT_EQ(v.event().kept_files, 1u);
    // A later change is another event, with a time of its own.
    v.write("/b.bin", kilobytes(16));
    v.sync();
    v.outside("/b.bin", "theirs");
    v.sync();
    EXPECT_EQ(v.events().size(), 2u);
}

TEST_F(OutsideChangesTest, ALargeChangeIsToldAtOnce) {
    std::map<std::string, std::string> files;
    for (int i = 0; i < 25; ++i) files["/f/" + std::to_string(i)] = "mine " + std::to_string(i);
    auto v = vault(files);
    for (int i = 0; i < 20; ++i) v.drop("/f/" + std::to_string(i));
    v.sync();
    const auto e = v.event();
    EXPECT_TRUE(e.large);
    EXPECT_EQ(e.files, 20u);
    EXPECT_FALSE(e.ends_at);
    sync::outside::tick();
    const auto n = notifications::OperatorNotificationBus::instance().drain(100);
    ASSERT_EQ(n.size(), 1u);
    EXPECT_NE(n[0].rendered.text.find("20 files"), std::string::npos) << n[0].rendered.text;
    EXPECT_EQ(sync::outside::pressing().size(), 1u);
    EXPECT_EQ(v.decide(Decision::Mine).back, 20u);
    v.sync();
    EXPECT_EQ(v.there("/f/7"), "mine 7");
    EXPECT_TRUE(sync::outside::pressing().empty());
}

// Told about, and nothing to decide: it doesn't stay on the page for ever.
TEST_F(OutsideChangesTest, WhatHasNothingLeftToDecideGoesByItself) {
    auto v = vault({}, Setting::Auto, Strategy::Cache);
    v.outside("/a.txt", "x");
    v.sync();
    v.outside("/a.txt", "another");
    v.sync();
    EXPECT_EQ(v.event().not_here, 1u);
    sql("UPDATE outside_change SET changed_at = changed_at - interval '8 days'");
    sync::outside::settle();
    EXPECT_TRUE(v.events().empty());
}

// ---- where people meet it ----

TEST_F(OutsideChangesTest, WhoeverGoesAroundVaulthallaOftenGetsAnAdvice) {
    auto v = vault({{"/a.txt", "mine"}});
    for (int i = 0; i < 3; ++i) {
        EXPECT_TRUE(ops::outside::often(superUser).empty()) << i;
        v.outside("/a.txt", "theirs " + std::to_string(i));
        v.sync();
        (void)v.decide(Decision::Keep);
        sql("UPDATE outside_event SET last_at = last_at - interval '2 hours'; "
            "UPDATE outside_change SET changed_at = changed_at - interval '2 hours'");
        sync::outside::settle();
    }
    const auto often = ops::outside::often(superUser, v.id());
    ASSERT_EQ(often.size(), 1u);
    EXPECT_EQ(often[0].events, 3u);
    v.engine->remote_policy()->conflict_policy = Setting::KeepRemote;
    EXPECT_TRUE(ops::outside::often(superUser).empty()) << "it was followed";
}

TEST_F(OutsideChangesTest, TheTrashSaysThatItWaitsForADecisionAndEmptyingItLeavesItOut) {
    auto v = vault({{"/a.txt", "mine"}, {"/b.txt", "b"}});
    v.outside("/a.txt", "theirs");
    v.sync();
    del(v.engine, "/b.txt");
    const auto l = ops::trash::list(superUser, v.id());
    ASSERT_EQ(l.items.size(), 2u);
    for (const auto& i : l.items) {
        EXPECT_EQ(i.undecided, i.path == "/a.txt") << i.path;
        EXPECT_EQ(i.seconds_left.has_value(), !i.undecided) << i.path;
    }
    EXPECT_GT(l.undecided_bytes, 0u);
    EXPECT_GT(l.here_bytes, l.undecided_bytes);
    EXPECT_EQ(ops::trash::server(superUser).undecided_bytes, l.undecided_bytes);
    const auto r = ops::trash::empty(superUser, v.id(), {.all = true, .confirm = true});
    EXPECT_EQ(r.files, 1u);
    EXPECT_EQ(r.undecided, 1u);
    EXPECT_EQ(v.event().kept_files, 1u);
    // Named by its id it goes: that is a decision too.
    EXPECT_EQ(ops::trash::empty(superUser, v.id(), {.ids = {keptOf(v, "/a.txt")}, .confirm = true}).files, 1u);
    sync::outside::settle();
    EXPECT_TRUE(v.events().empty());
}

// What was decided waits for the vault's own time, and the trash may not promise more than that.
TEST_F(OutsideChangesTest, AfterADecisionTheTrashShowsTheTimeThatIsLeft) {
    auto v = vault({{"/a.txt", "mine"}, {"/b.txt", "b"}});
    (void)ops::trash::setKeep(superUser, v.id(), 3600, true);
    v.outside("/a.txt", "theirs");
    v.sync();
    (void)v.decide(Decision::Keep);
    const auto left = [&](const std::string& path) {
        for (const auto& i : ops::trash::list(superUser, v.id()).items) if (i.path == path) return i.seconds_left.value_or(-1);
        return int64_t{-2};
    };
    EXPECT_GT(left("/a.txt"), 3500);
    EXPECT_LE(left("/a.txt"), 3600);
    sql("UPDATE files_trashed SET held_since = held_since - interval '61 minutes'");
    EXPECT_EQ(left("/a.txt"), 0);
    EXPECT_EQ(db::query::fs::Trash::endDue(v.id(), 3600), 1u) << "and then it goes";
}

TEST_F(OutsideChangesTest, TheCommandLineListsAndDecides) {
    auto v = vault({{"/a.txt", "mine a"}, {"/b.txt", "mine b"}});
    v.outside("/a.txt", "theirs a");
    v.drop("/b.txt");
    v.sync();
    const auto id = std::to_string(v.event().id);
    const auto run = [](const std::string& line) {
        const auto [code, out] = cli("vault sync outside" + line);
        EXPECT_EQ(code, 0) << out;
        return out;
    };
    for (const auto& line : {std::string{}, std::string(" list"), " list " + std::to_string(v.id())}) {
        const auto out = run(line);
        EXPECT_NE(out.find("Event " + id), std::string::npos) << out;
        EXPECT_NE(out.find("1 with new content, 1 deleted"), std::string::npos) << out;
    }
    const auto files = run(" show " + id);
    EXPECT_NE(files.find("/a.txt"), std::string::npos) << files;
    EXPECT_NE(run(" keep " + id + " " + std::to_string(v.file("/b.txt").id)).find("1 file stays"), std::string::npos);
    EXPECT_NE(run(" mine " + id).find("1 file has your version again"), std::string::npos);
    EXPECT_EQ(v.here("/a.txt"), "mine a");
    EXPECT_EQ(v.here("/b.txt"), "-");
    EXPECT_NE(run("").find("Nothing was changed"), std::string::npos);
    EXPECT_NE(cli("vault sync outside mine " + id).first, 0) << "nothing is left to decide";
}

TEST_F(OutsideChangesTest, TheHealthOfTheServerNamesTheVaultButNoFile) {
    std::map<std::string, std::string> files;
    for (int i = 0; i < 25; ++i) files["/secret-" + std::to_string(i)] = "mine";
    auto v = vault(files);
    const auto finding = [] {
        stats::model::DashboardCardSummary card;
        card.severity = "healthy";
        stats::model::addOutsideChangesFinding(card, sync::outside::pressing());
        return card.warnings.empty() ? std::string{} : card.warnings.front().message;
    };
    v.drop("/secret-0");
    v.sync();
    EXPECT_EQ(finding(), "") << "a small change is only on the Sync page";
    for (int i = 1; i < 25; ++i) v.drop("/secret-" + std::to_string(i));
    v.sync();
    const auto text = finding();
    EXPECT_NE(text.find("vault " + std::to_string(v.id())), std::string::npos) << text;
    EXPECT_EQ(text.find("secret-"), std::string::npos) << text;
    EXPECT_EQ(v.decide(Decision::Keep).files, 25u);
    EXPECT_EQ(finding(), "");
}

}
