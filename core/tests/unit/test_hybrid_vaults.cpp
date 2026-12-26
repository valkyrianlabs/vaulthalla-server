// Hybrid vaults (.claude/context/hybrid-vaults.md): each top-level entry is stored on disk or in the cloud, where a file's only
// copy is in a bucket, an archived one at that. First what must never happen to such a file, then when it leaves the disk, then
// who chooses, and what everything else does with it. Becoming and leaving hybrid: test_hybrid_convert.cpp.

#include "../helpers/local_space.hpp"

#include "db/query/fs/Directory.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/recovery/Snapshot.hpp"
#include "config/Registry.hpp"
#include "preview/render/Service.hpp"
#include "sync/Parity.hpp"
#include "sync/model/Scope.hpp"
#include "vault/LocalSpaceMover.hpp"

#include <turbojpeg.h>

namespace vh::test_hybrid_vaults {

using namespace vh::test_local_space;
using Setting = Settings::Setting;
using Index = db::query::sync::RemoteObjectIndex;
using Op = VersionedBucket::Op;
using space::Mover;

class HybridVaultTest : public LocalSpaceTest {
protected:
    void SetUp() override {
        LocalSpaceTest::SetUp();
        if (!IsSkipped()) Mover::instance()->resetForTesting();
    }
    void TearDown() override {
        sync::Cloud::setFirstRecordingForTesting({});
        LocalSpaceTest::TearDown();
    }

    // A hybrid vault with one bucket, an archive unless said otherwise, holding these files, all of them on disk too.
    static Fixture vault(const std::vector<std::string>& files, const std::string& tier = "deep_archive") {
        const auto f = fixture();
        if (!tier.empty()) {
            EXPECT_EQ(cli("vault update " + f.id() + " --storage-tier " + tier).first, 0);
        }
        strategy(f, "hybrid");
        folders(f, files);
        for (const auto& path : files) write(f, path, "content of " + path);
        (void)pass(f, "aws");
        forget(f);
        return f;
    }
    static uint32_t idOf(const Fixture& f, const std::string& path) {
        const auto entry = runtime::Deps::get().fsCache->getEntry(f.engine()->vaultPathToFusePath(path));
        EXPECT_TRUE(entry) << path;
        return entry ? entry->id : 0;
    }
    static void cloud(const Fixture& f, const std::string& path, const bool agreed = true) {
        ASSERT_TRUE(Settings::setPin(f.vault, idOf(f, path), Setting::Cloud, agreed ? std::make_optional(superUser->id) : std::nullopt));
    }
    static bool inCloud(const Fixture& f, const std::string& path) { return space::Pins(f.vault).inCloud(path); }
    // What the service does in one turn.
    static space::MoveOut move(const Fixture& f, const std::time_t now = std::time(nullptr)) {
        const auto out = space::moveOut(f.engine(), 60, {}, now);
        EXPECT_TRUE(out) << "nothing is set";
        return out.value_or(space::MoveOut{});
    }
    static std::string reasons(const space::MoveOut& run) {
        std::string out;
        for (const auto& [why, count] : run.stays)
            out += (out.empty() ? "" : " ") + std::string(space::code(why)) + ":" + std::to_string(count.files);
        return out;
    }
    static vault::model::RemoteRef refOf(const Fixture& f) { return f.engine()->s3Vault()->refOf(f.remote("aws")); }

    // The files' own objects, not the vault's index objects.
    static uint64_t requests(const Fixture& f, const Op op) {
        uint64_t out = 0;
        for (const auto& r : f.a->requests()) out += r.op == op && r.key.starts_with("o/");
        return out;
    }
    static void nothingMoved(const Fixture& f, const std::string& after) {
        EXPECT_EQ(requests(f, Op::Put), 0u) << after << ": an upload";
        EXPECT_EQ(requests(f, Op::Delete), 0u) << after << ": a deletion in the bucket";
        EXPECT_EQ(requests(f, Op::Get), 0u) << after << ": a download";
    }
    static std::shared_ptr<sync::model::Event> scoped(const Fixture& f, const std::string& path, const bool removed) {
        auto scope = std::make_shared<sync::model::PassScope>();
        const auto key = "/" + keyOf(f, path);
        const std::u8string named(key.begin(), key.end());
        scope->keys.insert(named);
        (removed ? scope->removed : scope->changed).insert(named);
        const auto task = std::make_shared<sync::Cloud>(f.engine(), scope);
        (*task)();
        return task->event;
    }
    static void reconcile(const Fixture& f) {
        (void)f.engine();
        const auto [code, text] = cli("vault sync reconcile " + f.id() + " --allow-list-scan");
        ASSERT_EQ(code, 0) << text;
    }
    static void restart(const Fixture& f) {
        runtime::Deps::get().storageManager->swapEngine(f.vault);
        space::resetForTesting();
        Mover::instance()->resetForTesting();
        (void)f.engine();
    }
    static std::string content(const std::string& path) { return "content of " + path; }

    // A file only in the bucket of a vault of each strategy: `gone` of a hybrid one, stored in the cloud; or one a cache had
    // freed before it became what it is.
    static void everyStrategy(const std::vector<std::string>& files, const std::string& gone, const std::string& tier,
                              const std::function<void(const Fixture& f)>& test) {
        for (const std::string how : {"hybrid", "cache", "sync", "mirror"})
            for (const std::string policy : {"keep_local", "keep_remote", "keep_newest", "ask"}) {
                const bool oneWay = how == "hybrid" || how == "mirror";
                if (oneWay && policy != "keep_local") continue;
                SCOPED_TRACE(how + (oneWay ? "" : " " + policy));
                const auto f = how == "hybrid" ? vault(files, tier) : one(files, tier);
                if (how == "hybrid") {
                    cloud(f, space::topOf(gone).string());
                    ASSERT_GE(move(f).freed.files, 1u);
                } else {
                    ASSERT_EQ(freeOne(f, gone, {.archived_ok = true}), "");
                    strategy(f, how, oneWay ? "" : policy);
                }
                ASSERT_FALSE(here(f, gone));
                forget(f);
                test(f);
            }
    }
};

// ---- a file whose only copy is in the bucket: what must never happen to it --------------------------------------------

// Whatever the vault's settings are or become, and however a pass learns what is in the bucket.
TEST_F(HybridVaultTest, NoPassSendsDeletesOrFetchesIt) {
    everyStrategy({"/gone.txt", "/d/here.txt"}, "/gone.txt", "deep_archive", [](const Fixture& f) {
        const auto key = keyOf(f, "/gone.txt");
        const auto object = f.a->current(key)->version_id;
        const auto fine = [&](const std::string& after) {
            nothingMoved(f, after);
            ASSERT_TRUE(row(f, "/gone.txt")) << after;
            EXPECT_FALSE(here(f, "/gone.txt")) << after;
            ASSERT_TRUE(f.a->current(key)) << after;
            EXPECT_EQ(f.a->current(key)->version_id, object) << after;
            EXPECT_TRUE(Settings::lost(f.vault).empty()) << after;
            EXPECT_TRUE(db::query::sync::Conflict::openForVault(f.vault).empty()) << after;
        };
        for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
        fine("two passes");
        reconcile(f);
        (void)pass(f, "aws");
        fine("a listing");
        restart(f);
        (void)pass(f, "aws");
        fine("a restart");
        (void)scoped(f, "/gone.txt", false);
        fine("an event about it");
        EXPECT_EQ(count("SELECT count(*) FROM files_trashed WHERE vault_id = $1", pqxx::params{f.vault}), 0u);
        EXPECT_TRUE(here(f, "/d/here.txt"));
    });
}

// Its object was deleted behind the server's back. That is damage, not a deletion: the entry stays, and it is said.
TEST_F(HybridVaultTest, AnObjectThatDisappearedIsReportedAndNothingIsDoneAboutTheFile) {
    for (const std::string noticed : {"listing", "event"})
        everyStrategy({"/d/gone.txt", "/here.txt"}, "/d/gone.txt", "", [&](const Fixture& f) {
            SCOPED_TRACE(noticed);
            const auto key = keyOf(f, "/d/gone.txt");
            const auto file = row(f, "/d/gone.txt");
            const auto body = f.a->current(key)->body;
            ASSERT_TRUE(f.a->purgeVersion(key, f.a->current(key)->version_id));
            forget(f);
            if (noticed == "listing") {
                reconcile(f);
                (void)pass(f, "aws");
            } else {
                Index::deleteEventKey(refOf(f), key, std::nullopt);
                (void)scoped(f, "/d/gone.txt", true);
            }
            nothingMoved(f, noticed);
            ASSERT_TRUE(row(f, "/d/gone.txt")) << "the entry is gone too";
            EXPECT_EQ(row(f, "/d/gone.txt")->id, file->id);
            const auto lost = Settings::lost(f.vault);
            ASSERT_EQ(lost.size(), 1u);
            EXPECT_EQ(lost[0].file_id, file->id);
            EXPECT_EQ(lost[0].what, Settings::Lost::Missing);
            EXPECT_TRUE(here(f, "/here.txt"));

            // A second pass finds the same and keeps the date; once the object is back the file is found again.
            (void)pass(f, "aws");
            EXPECT_EQ(Settings::lost(f.vault).size(), 1u);
            nothingMoved(f, "a second pass");
            (void)f.a->seed(key, body);
            reconcile(f);
            (void)pass(f, "aws");
            EXPECT_TRUE(Settings::lost(f.vault).empty());
            EXPECT_EQ(read(f, "/d/gone.txt"), content("/d/gone.txt"));
        });
}

// Another object in its place: neither is it taken for the file's content, nor is the file's record given up for it.
TEST_F(HybridVaultTest, AnotherObjectInItsPlaceIsReportedAndNotTakenForIt) {
    everyStrategy({"/gone.txt"}, "/gone.txt", "", [](const Fixture& f) {
        const auto iv = row(f, "/gone.txt")->encryption_iv;
        (void)f.a->seed(keyOf(f, "/gone.txt"), std::string("somebody else's bytes, and more of them than there were"));
        forget(f);
        reconcile(f);
        (void)pass(f, "aws");
        nothingMoved(f, "a listing");
        ASSERT_TRUE(row(f, "/gone.txt"));
        EXPECT_EQ(row(f, "/gone.txt")->encryption_iv, iv);
        const auto lost = Settings::lost(f.vault);
        ASSERT_EQ(lost.size(), 1u);
        EXPECT_EQ(lost[0].what, Settings::Lost::Changed);
        EXPECT_THROW((void)read(f, "/gone.txt"), std::exception);
    });
}

// Whatever somebody does in the bucket, and whether an event or a listing tells: what is on this disk is what counts, and what
// was dropped into a cloud folder a moment ago never gives way to the object it replaces.
TEST_F(HybridVaultTest, NothingInTheBucketChangesAFileHere) {
    for (const std::string noticed : {"listing", "event"}) {
        SCOPED_TRACE(noticed);
        const auto f = vault({"/films/a.txt", "/films/b.txt", "/photos/a.txt", "/photos/b.txt"}, "");
        cloud(f, "/films");   // nothing of it has left yet
        write(f, "/films/a.txt", "edited here");
        write(f, "/photos/a.txt", "edited here too");
        for (const std::string path : {"/films/a.txt", "/photos/a.txt"})
            (void)f.a->seed(keyOf(f, path), std::string("written into the bucket by somebody else, later than that"));
        for (const std::string path : {"/films/b.txt", "/photos/b.txt"})
            ASSERT_TRUE(f.a->purgeVersion(keyOf(f, path), f.a->current(keyOf(f, path))->version_id));
        const std::vector<std::string> all{"/films/a.txt", "/films/b.txt", "/photos/a.txt", "/photos/b.txt"};
        if (noticed == "listing") {
            reconcile(f);
            (void)pass(f, "aws");
        } else {
            for (const auto& path : all) {
                const bool removed = path.ends_with("b.txt");
                if (removed) Index::deleteEventKey(refOf(f), keyOf(f, path), std::nullopt);
                (void)scoped(f, path, removed);
            }
        }
        (void)pass(f, "aws");
        EXPECT_EQ(read(f, "/films/a.txt"), "edited here");
        EXPECT_EQ(read(f, "/photos/a.txt"), "edited here too");
        for (const std::string path : {"/films/b.txt", "/photos/b.txt"}) EXPECT_EQ(read(f, path), content(path));
        for (const auto& path : all) EXPECT_TRUE(here(f, path)) << path;
        EXPECT_TRUE(db::query::sync::Conflict::openForVault(f.vault).empty());
        EXPECT_TRUE(Settings::lost(f.vault).empty());

        // Everything is in the bucket again as it is here: what is to go goes, and reads back as it was.
        space::resetForTesting();
        for (const auto& path : all) sql("DELETE FROM file_local_use WHERE file_id = $1", {idOf(f, path)});
        const auto run = move(f);
        EXPECT_EQ(run.freed.files, 2u) << reasons(run);
        EXPECT_EQ(read(f, "/films/a.txt"), "edited here");
        EXPECT_EQ(read(f, "/films/b.txt"), content("/films/b.txt"));
    }
}

// The other bucket still has it: nothing is lost, and nothing is said to be.
TEST_F(HybridVaultTest, AFileThatOneOfTwoBucketsLostIsReadFromTheOther) {
    const auto f = two({"/d/a.txt"});
    strategy(f, "hybrid");
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    const auto key = keyOf(f, "/d/a.txt");
    ASSERT_TRUE(f.a->purgeVersion(key, f.a->current(key)->version_id));
    (void)f.engine();
    ASSERT_EQ(cli("vault sync reconcile " + f.id() + " --remote aws --allow-list-scan").first, 0);
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    ASSERT_TRUE(row(f, "/d/a.txt"));
    EXPECT_TRUE(Settings::lost(f.vault).empty());
    EXPECT_EQ(read(f, "/d/a.txt"), content("/d/a.txt"));
}

// Health says it and somebody is notified; the person who may see the file finds its name.
TEST_F(HybridVaultTest, ALostFileIsAHealthFindingWithoutItsName) {
    const auto f = vault({"/d/secret-name.txt"}, "");
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    const auto key = keyOf(f, "/d/secret-name.txt");
    ASSERT_TRUE(f.a->purgeVersion(key, f.a->current(key)->version_id));
    reconcile(f);
    (void)pass(f, "aws");
    stats::model::DashboardCardSummary card;
    stats::model::addFilesLostFinding(card, Settings::lost());
    ASSERT_EQ(card.errors.size() + card.warnings.size(), 1u);
    const auto& issue = card.errors.empty() ? card.warnings.front() : card.errors.front();
    EXPECT_EQ(issue.code, "system.storage.files_lost");
    EXPECT_EQ(issue.message.find("secret-name"), std::string::npos) << issue.message;
    EXPECT_NE(issue.message.find("vault " + f.id()), std::string::npos) << issue.message;
    const auto* known = health::findClass(issue.code);
    ASSERT_TRUE(known);
    const auto shown = cli("fs store " + f.id() + " /").second;
    EXPECT_NE(shown.find("/d/secret-name.txt"), std::string::npos) << shown;
    const auto status = WsLocal::status({{"vault_id", f.vault}}, ws()).at("status");
    EXPECT_EQ(status.at("lost").at("files"), 1);

    // Deleting the entry settles it.
    ASSERT_EQ(cli("fs rm " + f.id() + " /d/secret-name.txt").first, 0);
    EXPECT_TRUE(Settings::lost(f.vault).empty());
}

// What is on this disk is another matter: its bytes are here, and the bucket gets them again.
TEST_F(HybridVaultTest, AFileThatIsStillHereIsSentAgainWhenItsObjectDisappears) {
    const auto f = vault({"/d/a.txt"}, "");
    cloud(f, "/d");
    const auto key = keyOf(f, "/d/a.txt");
    ASSERT_TRUE(f.a->purgeVersion(key, f.a->current(key)->version_id));
    EXPECT_EQ(reasons(move(f)), "changed_in_bucket:1") << "the index still says that it is there";
    EXPECT_TRUE(here(f, "/d/a.txt"));
    reconcile(f);
    (void)pass(f, "aws");
    EXPECT_TRUE(f.a->current(key));
    EXPECT_TRUE(Settings::lost(f.vault).empty());
    space::resetForTesting();   // a failed proof is remembered for a day
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_EQ(read(f, "/d/a.txt"), content("/d/a.txt"));
}

// A listing names neither the content of an object nor its key: what the server knew of the same object stays known, and the
// bucket's own list of the vault's files goes on naming it, without which nothing may leave this disk.
TEST_F(HybridVaultTest, AListingForgetsNothingAboutTheObjectsItFindsAgain) {
    const auto f = vault({"/d/a.txt", "/d/b.txt"});
    const auto before = Index::getFile(refOf(f), keyOf(f, "/d/a.txt"));
    ASSERT_TRUE(before && !before->encryption_iv.empty());
    (void)f.a->seed(keyOf(f, "/d/b.txt"), std::string(f.a->current(keyOf(f, "/d/b.txt"))->body.size(), 'x'));
    reconcile(f);
    const auto after = Index::getFile(refOf(f), keyOf(f, "/d/a.txt"));
    ASSERT_TRUE(after);
    EXPECT_EQ(after->encryption_iv, before->encryption_iv);
    EXPECT_EQ(after->encrypted_with_key_version, before->encrypted_with_key_version);
    EXPECT_EQ(after->size_bytes, before->size_bytes);
    EXPECT_TRUE(Index::getFile(refOf(f), keyOf(f, "/d/b.txt"))->encryption_iv.empty()) << "another object of the same size";
    cloud(f, "/d");
    const auto run = move(f);
    EXPECT_EQ(run.freed.files, 1u);
    EXPECT_TRUE(here(f, "/d/b.txt")) << reasons(run);
}

// The Sync page counts what a bucket holds, wherever else it is.
TEST_F(HybridVaultTest, TheSyncPageDoesNotCountItAsMissing) {
    const auto f = vault({"/d/a.txt", "/d/b.txt"});
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 2u);
    (void)pass(f, "aws");
    const auto engine = f.engine();
    const auto table = sync::parity::survey(*engine, *engine->remotes().front());
    ASSERT_EQ(table.rows.size(), 2u);
    for (const auto& r : table.rows) EXPECT_TRUE(r.held) << r.path << ": " << sync::parity::toString(r.missing);
}

TEST_F(HybridVaultTest, WritingOverItSendsTheNewContentWhichThenGoesToo) {
    const auto f = vault({"/d/a.txt"}, "");
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    write(f, "/d/a.txt", "written over it");
    EXPECT_EQ(reasons(move(f)), "not_uploaded:1");
    (void)pass(f, "aws");
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_EQ(read(f, "/d/a.txt"), "written over it");
}

// ---- the case it is for ------------------------------------------------------------------------------------------------

// One vault with one archived bucket: two folders are on this server and in it, two are only in it. What is dropped into those is
// sent, proven, and leaves the disk by itself.
TEST_F(HybridVaultTest, TwoFoldersStayAndTwoAreInTheCloud) {
    const auto f = vault({"/photos/1.txt", "/letters/1.txt", "/films/1.txt", "/scans/raw/1.txt"});
    ASSERT_TRUE(f.a->current(keyOf(f, "/films/1.txt"))->archived());
    const auto line = [&](const std::string& path, const std::string& where = "cloud") {
        return "fs store " + f.id() + " " + path + " " + where;
    };
    const auto asked = cli(line("/films"));
    EXPECT_EQ(asked.first, 0) << asked.second;
    EXPECT_NE(asked.second.find("restore"), std::string::npos) << asked.second;
    EXPECT_NE(asked.second.find("hours"), std::string::npos) << "the wait: " << asked.second;
    EXPECT_NE(asked.second.find("only copies left would be in: aws"), std::string::npos) << asked.second;
    EXPECT_FALSE(space::Pins(f.vault).anyCloud()) << "only asked";
    EXPECT_NE(cli(line("/films") + " --yes").first, 0) << "archived, and nobody agreed to that";
    const auto [refused, why] = cli(line("/scans/raw") + " --yes --archived-ok");
    EXPECT_NE(refused, 0);
    EXPECT_NE(why.find("/scans/raw is stored as /scans is"), std::string::npos) << why;
    EXPECT_FALSE(space::Pins(f.vault).anyCloud());
    for (const std::string folder : {"/films", "/scans"}) {
        (void)f.engine();
        const auto [code, text] = cli(line(folder) + " --yes --archived-ok");
        ASSERT_EQ(code, 0) << text;
    }
    EXPECT_EQ(audited("fs.store.set", f), 2u);
    EXPECT_TRUE(here(f, "/films/1.txt")) << "setting it deletes nothing";

    for (const std::string path : {"/photos/2.txt", "/films/2.txt", "/scans/raw/2.txt"}) write(f, path, content(path));
    (void)f.engine();
    auto run = Mover::instance()->turn(f.vault);
    ASSERT_TRUE(run);
    EXPECT_EQ(run->freed.files, 2u);
    EXPECT_EQ(reasons(*run), "not_uploaded:2");
    (void)pass(f, "aws");
    (void)f.engine();
    run = Mover::instance()->turn(f.vault);
    ASSERT_TRUE(run);
    EXPECT_EQ(run->freed.files, 2u) << reasons(*run);

    const std::vector<std::string> away{"/films/1.txt", "/films/2.txt", "/scans/raw/1.txt", "/scans/raw/2.txt"};
    const std::vector<std::string> stay{"/photos/1.txt", "/photos/2.txt", "/letters/1.txt"};
    forget(f);
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    restart(f);
    (void)pass(f, "aws");
    nothingMoved(f, "passes and a restart");
    for (const auto& path : away) {
        EXPECT_FALSE(here(f, path)) << path;
        ASSERT_TRUE(row(f, path)) << path;
        EXPECT_TRUE(f.a->current(keyOf(f, path))) << path;
    }
    for (const auto& path : stay) EXPECT_TRUE(here(f, path)) << path;
    const auto turn = Mover::instance()->turn(f.vault);
    ASSERT_TRUE(turn);
    EXPECT_EQ(turn->here.files, 0u);
    EXPECT_TRUE(Settings::lost(f.vault).empty());

    // How the vault looks at a glance.
    const auto [code, glance] = cli("fs store " + f.id());
    EXPECT_EQ(code, 0);
    for (const std::string text : {"/films/", "/photos/", "cloud", "disk"}) EXPECT_NE(glance.find(text), std::string::npos) << glance;

    // Opening one takes a restore, as was said; then it is what it was.
    EXPECT_THROW((void)read(f, "/films/1.txt"), storage::ContentUnavailable);
    (void)f.engine();
    ASSERT_EQ(cli("fs restore " + f.id() + " /films/1.txt --yes").first, 0);
    f.a->finishRestore(keyOf(f, "/films/1.txt"));
    ASSERT_EQ(cli("fs restore " + f.id() + " /films/1.txt").first, 0) << "it asks how far that is";
    EXPECT_EQ(read(f, "/films/1.txt"), content("/films/1.txt"));
    EXPECT_TRUE(here(f, "/films/1.txt"));
}

// ---- when they go ------------------------------------------------------------------------------------------------------

// Whoever drops a file in may look at it, and what took hours to restore doesn't go the moment it is there.
TEST_F(HybridVaultTest, AnOpenedFileStaysForADayAndOneFetchedFromAnArchiveForAWeek) {
    constexpr std::time_t kHour = 3600, kDay = 24 * kHour;
    const auto now = std::time(nullptr);
    const auto archived = vault({"/t/opened.txt", "/t/fetched.txt", "/t/both.txt", "/t/new.txt"});
    cloud(archived, "/t");
    Settings::noteUse(idOf(archived, "/t/opened.txt"), now - kHour);
    Settings::noteFetched(idOf(archived, "/t/fetched.txt"), now - kHour);
    Settings::noteFetched(idOf(archived, "/t/both.txt"), now - 6 * kDay);
    Settings::noteUse(idOf(archived, "/t/both.txt"), now - 2 * kDay);
    auto run = move(archived, now);
    EXPECT_EQ(run.freed.files, 1u) << "nobody opened what was only dropped in";
    EXPECT_EQ(reasons(run), "opened_lately:3");
    EXPECT_FALSE(here(archived, "/t/new.txt"));
    run = move(archived, now + kDay);
    EXPECT_EQ(run.freed.files, 2u);
    EXPECT_FALSE(here(archived, "/t/opened.txt"));
    EXPECT_FALSE(here(archived, "/t/both.txt")) << "fetched a week ago, and not opened since the day before yesterday";
    EXPECT_TRUE(here(archived, "/t/fetched.txt"));
    EXPECT_EQ(move(archived, now + 7 * kDay).freed.files, 1u);

    // Read again at once and for the price of the traffic: a day is enough.
    const auto plain = vault({"/t/fetched.txt"}, "");
    cloud(plain, "/t");
    Settings::noteFetched(idOf(plain, "/t/fetched.txt"), now - kHour);
    EXPECT_EQ(move(plain, now).freed.files, 0u);
    EXPECT_EQ(move(plain, now + kDay).freed.files, 1u);

    // A person who frees by hand means now.
    const auto byHand = vault({"/t/a.txt"});
    cloud(byHand, "/t");
    Settings::noteUse(idOf(byHand, "/t/a.txt"), now);
    EXPECT_EQ(freeAt(byHand, "/t/a.txt").freed.files, 1u);
}

TEST_F(HybridVaultTest, OpeningOneFetchesItAndCountsAsUse) {
    const auto f = vault({"/d/a.txt"}, "");
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    EXPECT_EQ(read(f, "/d/a.txt"), content("/d/a.txt"));
    const auto use = Settings::useOf(idOf(f, "/d/a.txt"));
    ASSERT_TRUE(use);
    EXPECT_TRUE(use->fetched);
    EXPECT_EQ(reasons(move(f)), "opened_lately:1");
    (void)pass(f, "aws");
    EXPECT_TRUE(here(f, "/d/a.txt"));
}

// The folder's tier became an archive after it was set, and nobody agreed to that: files stay, and it says why.
TEST_F(HybridVaultTest, WithoutTheAgreementNothingGoesThatWouldOnlyBeArchived) {
    const auto f = vault({"/d/before.txt"}, "");
    (void)f.engine();
    ASSERT_EQ(cli("fs store " + f.id() + " /d cloud --yes").first, 0) << "nothing is archived: nothing to agree to";
    ASSERT_EQ(cli("vault update " + f.id() + " --storage-tier deep_archive").first, 0);
    write(f, "/d/after.txt", "later");
    (void)pass(f, "aws");
    ASSERT_TRUE(f.a->current(keyOf(f, "/d/after.txt"))->archived());
    const auto run = move(f);
    EXPECT_EQ(run.freed.files, 1u) << "the one that can be read at once";
    EXPECT_EQ(reasons(run), "archived_not_agreed:1");
    EXPECT_TRUE(here(f, "/d/after.txt"));
    (void)f.engine();
    const auto shown = cli("fs store " + f.id() + " /d");
    EXPECT_NE(shown.second.find("/d/after.txt"), std::string::npos) << shown.second;
    EXPECT_NE(shown.second.find("agreed"), std::string::npos) << shown.second;

    // The finding says how many; the server can't end it by itself.
    (void)Mover::instance()->turn(f.vault);
    const auto stuck = Mover::instance()->stuck();
    ASSERT_EQ(stuck.size(), 1u);
    stats::model::DashboardCardSummary card;
    stats::model::addCloudStaysFinding(card, stuck);
    ASSERT_EQ(card.warnings.size(), 1u);
    EXPECT_EQ(card.warnings.front().code, "system.storage.cloud_stays");
    ASSERT_TRUE(health::findClass(card.warnings.front().code));

    EXPECT_NE(cli("fs store " + f.id() + " /d cloud --yes").first, 0) << "now it is asked for";
    (void)f.engine();
    ASSERT_EQ(cli("fs store " + f.id() + " /d cloud --archived-ok --yes").first, 0);
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_TRUE(Mover::instance()->turn(f.vault));
    EXPECT_TRUE(Mover::instance()->stuck().empty());
}

// A folder below with an archive tier of its own asks for the agreement too.
TEST_F(HybridVaultTest, ATierBelowTheFolderIsAskedAbout) {
    const auto f = vault({"/d/cold/a.txt", "/other/a.txt"}, "");
    ASSERT_EQ(cli("fs tier set " + f.id() + " /d/cold deep_archive").first, 0);
    (void)f.engine();
    EXPECT_TRUE(local_ops::storeInCloud(superUser, f.vault, "/d", {}).archived);
    EXPECT_FALSE(local_ops::storeInCloud(superUser, f.vault, "/other", {}).archived);
}

// Everything in a folder is stored as the folder is, and the choice stays with it when it is renamed.
TEST_F(HybridVaultTest, TheChoiceIsTheTopFoldersAndStaysWithIt) {
    const auto f = vault({"/d/a.txt", "/d/deep/er/b.txt", "/e/d.txt"}, "");
    cloud(f, "/d");
    EXPECT_EQ(move(f).freed.files, 2u);
    EXPECT_TRUE(here(f, "/e/d.txt"));
    for (const std::string path : {"/d/deep", "/d/deep/er/b.txt", "/d/a.txt"}) EXPECT_TRUE(inCloud(f, path)) << path;

    ASSERT_EQ(rename(f, "/d", "/moved"), 0);
    write(f, "/moved/new.txt", "new");
    mkdir(f, "/d");
    write(f, "/d/new.txt", "new");
    (void)pass(f, "aws");
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_FALSE(here(f, "/moved/new.txt"));
    EXPECT_TRUE(here(f, "/d/new.txt")) << "a new folder of that name is a new one: on disk";
}

// Between top-level entries: what goes into a cloud folder leaves the disk once it is proven; what comes out of one stays where
// it is, which is the bucket, until somebody opens it.
TEST_F(HybridVaultTest, MovingInTakesItOffTheDiskAndMovingOutFetchesNothing) {
    const auto f = vault({"/films/a.txt", "/films/sub/b.txt", "/photos/c.txt"}, "");
    cloud(f, "/films");
    ASSERT_EQ(move(f).freed.files, 2u);
    ASSERT_EQ(rename(f, "/photos/c.txt", "/films/c.txt"), 0);
    EXPECT_TRUE(here(f, "/films/c.txt")) << "not before it is proven";
    EXPECT_EQ(move(f).freed.files, 1u);
    ASSERT_EQ(rename(f, "/films/a.txt", "/photos/a.txt"), 0);
    ASSERT_EQ(rename(f, "/films/sub", "/photos/sub"), 0);
    forget(f);
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    restart(f);
    (void)pass(f, "aws");
    nothingMoved(f, "the moves");
    EXPECT_TRUE(Settings::lost(f.vault).empty());
    for (const std::string path : {"/photos/a.txt", "/photos/sub/b.txt"}) {
        EXPECT_FALSE(inCloud(f, path)) << path;
        EXPECT_FALSE(here(f, path)) << path;
    }
    const auto view = local_ops::show(superUser, f.vault, "/photos");
    EXPECT_FALSE(view.cloud.value_or(true));
    EXPECT_EQ(view.files.files - view.on_disk.files, 2u) << "shown as what it is";

    // Opened: it is here, and stays.
    EXPECT_EQ(read(f, "/photos/a.txt"), content("/films/a.txt"));
    EXPECT_FALSE(space::moveOut(f.engine(), 10, {}, std::time(nullptr) + 30 * 24 * 3600)->freed.files);
    EXPECT_TRUE(here(f, "/photos/a.txt"));
    EXPECT_EQ(read(f, "/films/c.txt"), content("/photos/c.txt"));
}

// To the top of the vault and from there: what comes up stays stored as it was, whatever new entries start with, and what goes
// into a folder is stored as that one is.
TEST_F(HybridVaultTest, WhatComesToTheTopStaysStoredAsItWas) {
    const auto f = vault({"/films/a.txt", "/films/sub/b.txt", "/photos/c.txt", "/top.txt"}, "");
    cloud(f, "/films");
    ASSERT_EQ(move(f).freed.files, 2u);
    ASSERT_EQ(rename(f, "/films/a.txt", "/a.txt"), 0);
    ASSERT_EQ(rename(f, "/films/sub", "/sub"), 0);
    EXPECT_TRUE(inCloud(f, "/a.txt"));
    EXPECT_TRUE(inCloud(f, "/sub/b.txt"));

    (void)f.engine();
    ASSERT_EQ(cli("fs store " + f.id() + " / cloud --yes").first, 0);
    EXPECT_FALSE(inCloud(f, "/photos")) << "what is there stays as it is";
    EXPECT_FALSE(inCloud(f, "/top.txt"));
    ASSERT_EQ(rename(f, "/photos/c.txt", "/c.txt"), 0);
    EXPECT_FALSE(inCloud(f, "/c.txt")) << "it was on disk";
    write(f, "/new.txt", "new");
    EXPECT_TRUE(inCloud(f, "/new.txt"));

    ASSERT_EQ(rename(f, "/top.txt", "/films/top.txt"), 0);
    EXPECT_TRUE(inCloud(f, "/films/top.txt"));
    ASSERT_EQ(rename(f, "/sub", "/photos/sub"), 0);
    EXPECT_FALSE(inCloud(f, "/photos/sub/b.txt"));
    ASSERT_EQ(rename(f, "/photos/sub", "/again"), 0);
    EXPECT_FALSE(inCloud(f, "/again/b.txt")) << "no trace of the setting it had before";
    forget(f);
    (void)pass(f, "aws");
    EXPECT_EQ(requests(f, Op::Get), 0u);
    EXPECT_TRUE(Settings::lost(f.vault).empty());
}

// How editors save: the new file under the old name goes as the old one did.
TEST_F(HybridVaultTest, SavingOverItKeepsTheSettingAndTheAgreement) {
    const auto f = vault({"/doc.txt"});
    cloud(f, "/doc.txt");
    write(f, "/doc.tmp", "saved again");
    ASSERT_EQ(rename(f, "/doc.tmp", "/doc.txt", true), 0);
    const auto found = space::Pins(f.vault).at("/doc.txt");
    ASSERT_TRUE(found);
    EXPECT_EQ(found->setting, Setting::Cloud);
    EXPECT_TRUE(found->archived_ok);
    (void)pass(f, "aws");
    EXPECT_EQ(move(f).freed.files, 1u);
}

// What a file is shown by is never made from a freed one, so it is made before.
TEST_F(HybridVaultTest, ItsPreviewsAreMadeBeforeItGoes) {
    using preview::derive::DeriveStatus;
    const auto f = vault({"/d/x.txt"});
    std::vector<uint8_t> rgb(64 * 48 * 3, 120);
    tjhandle tj = tjInitCompress();
    unsigned char* buffer = nullptr;
    unsigned long size = 0;
    ASSERT_EQ(tjCompress2(tj, rgb.data(), 64, 0, 48, TJPF_RGB, &buffer, &size, TJSAMP_444, 90, 0), 0);
    write(f, "/d/photo.jpg", std::string(reinterpret_cast<const char*>(buffer), size));
    tjFree(buffer);
    tjDestroy(tj);
    (void)pass(f, "aws");
    cloud(f, "/d");
    EXPECT_EQ(move(f).freed.files, 2u);
    ASSERT_FALSE(here(f, "/d/photo.jpg"));
    auto& queue = preview::derive::Queue::instance();
    EXPECT_EQ(queue.request(f.engine(), row(f, "/d/photo.jpg"), "image-meta-json").status, DeriveStatus::Ready);
    const auto decoded = preview::render::decodesForTesting();
    const auto shown = preview::render::render(f.engine(), row(f, "/d/photo.jpg"),
                                               {.size = config::Registry::get().caching.thumbnails.sizes.front()},
                                               storage::RemoteFetchPolicy::Off);
    EXPECT_FALSE(shown.jpeg.empty());
    EXPECT_EQ(preview::render::decodesForTesting(), decoded);
    queue.shutdown();
}

// ---- a stop at any point -----------------------------------------------------------------------------------------------

TEST_F(HybridVaultTest, ACrashAtAnyStepAndARestartLeaveNothingWrong) {
    for (const std::string at : {"proven", "locked", "unlinked"}) {
        SCOPED_TRACE(at);
        const auto f = vault({"/d/a.txt", "/d/b.txt"});
        cloud(f, "/d");
        const auto files = space::onDisk(*f.engine(), "/d").files;
        ASSERT_EQ(files.size(), 2u);
        space::Decider::setStepForTesting([&](const std::string_view step) {
            if (step == at) throw std::runtime_error("crash");
        });
        EXPECT_THROW((void)space::Decider(f.engine(), {.automatic = true}).free(*files.front()), std::runtime_error);
        space::Decider::setStepForTesting({});
        restart(f);
        EXPECT_EQ(here(f, files.front()->path), at != "unlinked");
        forget(f);
        (void)pass(f, "aws");
        nothingMoved(f, "a pass after it");
        reconcile(f);
        (void)pass(f, "aws");
        nothingMoved(f, "a listing after it");
        const auto run = move(f);
        EXPECT_EQ(run.freed.files, at == "unlinked" ? 1u : 2u) << reasons(run) << run.stopped.value_or("");
        (void)pass(f, "aws");
        for (const std::string path : {"/d/a.txt", "/d/b.txt"}) {
            ASSERT_TRUE(row(f, path));
            EXPECT_TRUE(f.a->current(keyOf(f, path)));
        }
        EXPECT_TRUE(Settings::lost(f.vault).empty());
    }
}

// The server went down after the last byte of an upload and before it was recorded: the file is here and is sent again.
TEST_F(HybridVaultTest, WhatWasSentButNotRecordedStays) {
    const auto f = vault({"/d/a.txt"});
    cloud(f, "/d");
    write(f, "/d/new.txt", "new");
    const auto file = row(f, "/d/new.txt");
    (void)f.a->seed(keyOf(f, "/d/new.txt"), std::string("the bytes that arrived"));
    const auto run = move(f);
    EXPECT_EQ(run.freed.files, 1u);
    EXPECT_EQ(reasons(run), "not_uploaded:1");
    EXPECT_TRUE(here(f, "/d/new.txt"));
    (void)pass(f, "aws");
    EXPECT_EQ(move(f).freed.files, 1u);
}

// ---- a long pass --------------------------------------------------------------------------------------------------------

// Hundreds of gigabytes take days to send. What is through leaves while the rest is on its way.
TEST_F(HybridVaultTest, FinishedFilesGoWhileLaterOnesAreStillSent) {
    const auto f = vault({"/d/0.txt"}, "");
    cloud(f, "/d");
    write(f, "/d/1.txt", "one");
    write(f, "/d/2.txt", "two, which takes long");
    sync::Cloud::setFirstRecordingForTesting(std::chrono::milliseconds(0));
    std::atomic<bool> freedMeanwhile{false};
    const auto slow = keyOf(f, "/d/2.txt");
    const auto engine = f.engine();
    f.a->beforePut = [&](const std::string& key) {
        if (key != slow) return;
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (!freedMeanwhile && std::chrono::steady_clock::now() < until) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            if (!here(f, "/d/1.txt")) freedMeanwhile = true;
            else (void)space::moveOut(engine, 5);
        }
    };
    const auto event = pass(f, "aws");
    f.a->beforePut = {};
    EXPECT_TRUE(freedMeanwhile) << "it waited for the whole pass";
    ASSERT_TRUE(event);
    EXPECT_FALSE(here(f, "/d/1.txt"));
    EXPECT_TRUE(here(f, "/d/2.txt"));
    EXPECT_EQ(read(f, "/d/1.txt"), "one");
    EXPECT_EQ(move(f).freed.files, 1u);
    forget(f);
    (void)pass(f, "aws");
    nothingMoved(f, "the pass after it");
    EXPECT_EQ(read(f, "/d/2.txt"), "two, which takes long");
}

// No upload of many small ones takes long enough for the pass to wait a beat for it.
TEST_F(HybridVaultTest, ManyQuickUploadsAreRecordedMeanwhileToo) {
    const auto f = vault({"/d/0.txt"}, "");
    cloud(f, "/d");
    std::vector<std::string> paths;
    for (int i = 1; i <= 40; ++i) write(f, paths.emplace_back("/d/" + std::to_string(i) + ".txt"), "file " + std::to_string(i));
    sync::Cloud::setFirstRecordingForTesting(std::chrono::milliseconds(0));
    const auto ref = refOf(f);
    std::atomic<int> puts{0};
    std::atomic<bool> recorded{false};
    f.a->beforePut = [&](const std::string& key) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        if (!key.starts_with("o/") || ++puts < 30 || recorded) return;
        for (const auto& path : paths)
            if (key != keyOf(f, path) && db::query::sync::RemoteObjectIndex::getFile(ref, keyOf(f, path))) recorded = true;
    };
    (void)pass(f, "aws");
    f.a->beforePut = {};
    EXPECT_TRUE(recorded) << "none of the first ones was known to be in the bucket before the last ones went";
    EXPECT_EQ(move(f).freed.files, 41u);
}

// Asking the bucket about files that are to go must not use up what a pass may ask.
TEST_F(HybridVaultTest, ItsRequestsAreNotThoseOfARunningPass) {
    const auto f = vault({"/d/1.txt", "/d/2.txt", "/d/3.txt"}, "");
    cloud(f, "/d");
    storage::s3::S3RequestBudget budget;
    budget.max_head_requests = 1;
    const auto engine = f.engine();
    f.a->resetRequestMetrics();
    f.a->setRequestBudget(budget);   // a pass's, which is running
    const auto run = space::moveOut(engine, 30);
    f.a->clearRequestBudget();
    ASSERT_TRUE(run);
    EXPECT_EQ(run->freed.files, 3u) << reasons(*run) << run->stopped.value_or("");
    EXPECT_EQ(f.a->requestMetrics().head_requests, 0u);
    EXPECT_GE(requests(f, Op::Head), 6u);
}

TEST_F(HybridVaultTest, ItWaitsWhileSomebodyKeepsOrFreesByHand) {
    const auto f = vault({"/d/1.txt"}, "");
    cloud(f, "/d");
    const auto& mover = Mover::instance();
    {
        const Mover::ByHand hand(f.vault);
        const auto run = mover->turn(f.vault);
        ASSERT_TRUE(run);
        EXPECT_EQ(run->freed.files, 0u);
        EXPECT_EQ(run->left.files, 1u);
    }
    const auto run = mover->turn(f.vault);
    ASSERT_TRUE(run);
    EXPECT_EQ(run->freed.files, 1u);
    EXPECT_FALSE(mover->turn(two().vault)) << "nothing is set there";
}

// The service itself: woken when a pass ends, and gone within a file when the server stops.
TEST_F(HybridVaultTest, TheServiceDoesItAfterAPassAndStopsAtOnce) {
    const auto f = vault({"/d/1.txt"}, "");
    cloud(f, "/d");
    const auto& mover = Mover::instance();
    mover->setFirstForTesting(std::chrono::milliseconds(0));
    mover->start();
    write(f, "/d/2.txt", "two");
    (void)pass(f, "aws");
    for (int i = 0; i < 2000 && (here(f, "/d/1.txt") || here(f, "/d/2.txt")); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    EXPECT_FALSE(here(f, "/d/1.txt") || here(f, "/d/2.txt"));

    write(f, "/d/3.txt", "three");
    {
        const Mover::ByHand notYet(f.vault);
        (void)pass(f, "aws");
        f.a->headEntered = false;
        f.a->blockHeads = true;
    }
    for (int i = 0; i < 2000 && !f.a->headEntered; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    EXPECT_TRUE(f.a->headEntered) << "it goes on after somebody's hands are off";
    const auto begun = std::chrono::steady_clock::now();
    mover->stop();
    EXPECT_LT(std::chrono::steady_clock::now() - begun, std::chrono::seconds(5));
    f.a->blockHeads = false;
    EXPECT_TRUE(here(f, "/d/3.txt"));
    mover->setFirstForTesting({});
}

// ---- who sets it, and where ---------------------------------------------------------------------------------------------

TEST_F(HybridVaultTest, OnlyWhoMayChangeTheVaultChooses) {
    const auto f = vault({"/d/a.txt"}, "");
    const auto viewer = member(f, "power_user");
    EXPECT_THROW((void)local_ops::storeInCloud(viewer, f.vault, "/d", {}), ops::Denied);
    EXPECT_THROW((void)local_ops::storeInCloud(member(f, ""), f.vault, "/d", {}), ops::Error);
    EXPECT_THROW((void)local_ops::storeInCloud(superUser, f.vault, "/none", {}), ops::NotFound);
    EXPECT_THROW((void)local_ops::storeInCloud(superUser, f.vault, "/d/a.txt", {}), ops::Invalid);
    cloud(f, "/d");
    EXPECT_TRUE(local_ops::show(viewer, f.vault, "/d/a.txt").cloud.value_or(false)) << "who sees it sees why it goes";
    EXPECT_THROW((void)local_ops::storeOnDisk(viewer, f.vault, "/d", true), ops::Denied);
    EXPECT_EQ(local_ops::entries(viewer, f.vault).size(), 1u);
}

// What a cache vault has instead means nothing here, and the other way round.
TEST_F(HybridVaultTest, KeepAndStoreAreForTheirOwnVaults) {
    const auto f = vault({"/d/a.txt"}, "");
    for (const std::string how : {"set", "clear"}) {
        const auto [code, text] = cli("fs keep " + how + " " + f.id() + " /d");
        EXPECT_NE(code, 0) << how;
        EXPECT_NE(text.find("vh fs store"), std::string::npos) << text;
    }
    EXPECT_NE(cli("vault update " + f.id() + " --local-limit 1G").first, 0) << "a limit frees what nobody chose";
    const auto cache = one({"/d/a.txt"});
    const auto [code, text] = cli("fs store " + cache.id() + " /d cloud --yes");
    EXPECT_NE(code, 0);
    EXPECT_NE(text.find("hybrid"), std::string::npos) << text;
    EXPECT_FALSE(space::Pins(cache.vault).anyCloud());
}

// Where files couldn't be only in the bucket, for a reason that doesn't end by itself, it is refused with that reason.
TEST_F(HybridVaultTest, WhereItCannotBeItIsRefusedWithTheReason) {
    const auto why = [](const Fixture& f) {
        (void)f.engine();
        const auto said = WsLocal::status({{"vault_id", f.vault}}, ws()).at("status").at("hybrid").at("unavailable");
        std::string text;
        try {
            (void)local_ops::storeInCloud(superUser, f.vault, "/", {});
        } catch (const ops::Refused& e) {
            EXPECT_EQ(e.code, "cloud_unavailable");
            text = e.what();
        }
        EXPECT_EQ(said.is_null() ? "" : said.get<std::string>(), text);
        return text;
    };
    const auto f = vault({"/a.txt"}, "");
    EXPECT_EQ(why(f), "");

    sql("INSERT INTO vault_recovery_policy (vault_id, local_versioning) VALUES ($1, TRUE)", {f.vault});
    recovery::local::invalidatePolicy(f.vault);
    EXPECT_NE(why(f), "") << "local versioning";
    // Chosen before that began: nothing goes, and it says why.
    cloud(f, "/a.txt");
    const auto run = space::moveOut(f.engine(), 10);
    ASSERT_TRUE(run);
    EXPECT_EQ(reasons(*run), "local_versioning:1");
    EXPECT_TRUE(here(f, "/a.txt"));
    sql("DELETE FROM vault_recovery_policy WHERE vault_id = $1", {f.vault});
    recovery::local::invalidatePolicy(f.vault);

    const auto peer = db::query::peer::Peers::insert({.node_id = "node-" + tag(), .name = "p-" + tag(),
                                                      .spki_sha256 = std::string(40, 'b') + digits(tag())});
    (void)db::query::mirror::MirrorVaults::startCore(f.vault, peer.id);
    EXPECT_NE(why(f), "") << "a linked server is served from the copy here";
    (void)db::query::mirror::MirrorVaults::remove(f.vault);

    const auto local = ops::vaults::create(superUser, {.name = "bo_local_" + tag(), .type = vault::model::VaultType::Local});
    EXPECT_THROW((void)local_ops::storeInCloud(superUser, local->id, "/", {}), ops::Invalid);
}

// The console and Desktop: what they are told, and what one from before this keeps getting.
TEST_F(HybridVaultTest, WhatTheConsoleIsTold) {
    using protocols::ws::handler::fs::Storage;
    const auto f = vault({"/scans/1.txt", "/photos/1.txt"});
    const auto entry = [&](const std::string& folder, const std::string& name) {
        const auto listed = Storage::listDir({{"vault_id", f.vault}, {"path", folder}}, ws());
        for (const auto& e : listed.at("files"))
            if (e.at("name") == name) return e;
        ADD_FAILURE() << name;
        return json{};
    };
    EXPECT_EQ(entry("/", "scans").at("store"), "disk");
    EXPECT_FALSE(entry("/", "scans").contains("leaving"));
    EXPECT_FALSE(entry("/", "scans").contains("kept")) << "a Desktop that only knows keep and free offers neither here";

    auto payload = ask(f, "/scans");
    payload["where"] = "cloud";
    const auto asked = WsLocal::storeSet(payload, ws()).at("cloud");
    EXPECT_FALSE(asked.at("set").get<bool>());
    EXPECT_TRUE(asked.at("archived").get<bool>());
    EXPECT_FALSE(asked.at("archived_conditions").empty());
    EXPECT_EQ(asked.at("goes").at("files"), 1) << asked.dump();
    EXPECT_EQ(asked.at("buckets"), json::array({"aws"}));
    payload["apply"] = true;
    EXPECT_THROW((void)WsLocal::storeSet(payload, ws()), ops::NeedsConfirmation);
    payload["archived_ok"] = true;
    const auto done = WsLocal::storeSet(payload, ws()).at("cloud");
    EXPECT_TRUE(done.at("set").get<bool>());
    EXPECT_EQ(done.at("view").at("store"), "cloud");
    EXPECT_EQ(done.at("view").at("archived_ok").at("by"), superUser->name());
    payload["where"] = "somewhere";
    EXPECT_THROW((void)WsLocal::storeSet(payload, ws()), ops::Invalid);

    EXPECT_EQ(entry("/", "scans").at("store"), "cloud");
    EXPECT_TRUE(entry("/", "scans").at("leaving").get<bool>()) << "set to go, still here";
    EXPECT_TRUE(entry("/scans", "1.txt").at("leaving").get<bool>());
    EXPECT_EQ(entry("/scans", "1.txt").at("store"), "cloud");
    EXPECT_NE(cli("fs ls " + f.id() + " /scans").second.find("leaving"), std::string::npos);
    ASSERT_EQ(move(f).freed.files, 1u);
    EXPECT_FALSE(entry("/", "scans").at("leaving").get<bool>()) << "gone";
    EXPECT_FALSE(entry("/scans", "1.txt").at("leaving").get<bool>());
    EXPECT_FALSE(entry("/scans", "1.txt").at("on_disk").get<bool>());
    EXPECT_EQ(entry("/photos", "1.txt").at("store"), "disk");
    EXPECT_TRUE(entry("/photos", "1.txt").at("on_disk").get<bool>());

    (void)Mover::instance()->turn(f.vault);
    const auto status = WsLocal::status({{"vault_id", f.vault}}, ws()).at("status");
    EXPECT_FALSE(status.at("cannot").is_null()) << "a client from before this offers no keep and free here";
    EXPECT_EQ(status.at("hybrid").at("new_entries"), "disk");
    EXPECT_EQ(status.at("hybrid").at("files").at("files"), 1);
    EXPECT_EQ(status.at("hybrid").at("leaving").at("files"), 0);
    EXPECT_EQ(status.at("hybrid").at("away").at("files"), 1);
    EXPECT_EQ(status.at("hybrid").at("away").at("bytes"), status.at("hybrid").at("files").at("bytes"));
    EXPECT_FALSE(status.at("hybrid").at("last_run").is_null());
    EXPECT_TRUE(WsLocal::status({{"vault_id", one().vault}}, ws()).at("status").at("hybrid").is_null());
}

// "Store on disk": what was only in the bucket is downloaded, by a job, and stays from then on.
TEST_F(HybridVaultTest, StoringOnDiskBringsFilesBack) {
    const auto f = vault({"/d/a.txt", "/d/b.txt", "/e/c.txt"}, "");
    cloud(f, "/d");
    cloud(f, "/e");
    ASSERT_EQ(move(f).freed.files, 3u);
    auto payload = ask(f, "/d");
    payload["where"] = "disk";
    const auto asked = WsLocal::storeSet(payload, ws());
    EXPECT_EQ(asked.at("disk").at("to_fetch").at("files"), 2);
    EXPECT_TRUE(asked.at("job").is_null());
    EXPECT_TRUE(inCloud(f, "/d")) << "only asked";
    payload["apply"] = true;
    ASSERT_TRUE(WsLocal::storeSet(payload, ws()).at("job").is_object());
    EXPECT_EQ(ended(f).at("keep").at("fetched").at("files"), 2);
    EXPECT_FALSE(inCloud(f, "/d"));
    for (const std::string path : {"/d/a.txt", "/d/b.txt"}) EXPECT_TRUE(here(f, path)) << path;
    EXPECT_FALSE(here(f, "/e/c.txt"));
    EXPECT_EQ(move(f, std::time(nullptr) + 30 * 24 * 3600).here.files, 0u) << "it stays";
    EXPECT_EQ(audited("fs.store.set", f), 1u);

    // Freeing by hand is about what is stored in the cloud.
    EXPECT_THROW((void)freeAt(f, "/d/a.txt"), ops::Invalid);
    EXPECT_EQ(freeAt(f, "/").freed.files, 0u);
    EXPECT_TRUE(here(f, "/d/a.txt"));
}

// ---- what everything else does with such files ---------------------------------------------------------------------------

TEST_F(HybridVaultTest, AKeyRotationTakesItAlongOrWaitsForItsRestore) {
    const auto rotating = [](const Fixture& f) { return db::query::vault::Key::keyRotationInProgress(f.vault); };
    const auto plain = vault({"/a.txt", "/d/here.txt"}, "");
    cloud(plain, "/a.txt");
    ASSERT_EQ(move(plain).freed.files, 1u);
    ASSERT_EQ(cli("vault keys rotate " + plain.id() + " --yes").first, 0);
    cloud(plain, "/d");
    EXPECT_EQ(reasons(move(plain)), "key_rotation:1") << "nothing goes meanwhile";
    for (int i = 0; i < 5 && rotating(plain); ++i) (void)pass(plain, "aws");
    EXPECT_FALSE(rotating(plain));
    EXPECT_EQ(row(plain, "/a.txt")->encrypted_with_key_version, 2u);
    EXPECT_EQ(read(plain, "/a.txt"), content("/a.txt"));
    EXPECT_TRUE(Settings::lost(plain.vault).empty());

    const auto archived = vault({"/d/a.txt"});
    cloud(archived, "/d");
    ASSERT_EQ(move(archived).freed.files, 1u);
    EXPECT_NE(cli("vault keys rotate " + archived.id()).second.find("archived only: 1 file(s)"), std::string::npos);
    (void)archived.engine();
    ASSERT_EQ(cli("vault keys rotate " + archived.id() + " --yes").first, 0);
    for (int i = 0; i < 2; ++i) (void)pass(archived, "aws");
    EXPECT_EQ(row(archived, "/d/a.txt")->encrypted_with_key_version, 1u) << "it keeps its key until it is restored";
    EXPECT_TRUE(archived.a->current(keyOf(archived, "/d/a.txt")));
    EXPECT_TRUE(Settings::lost(archived.vault).empty());
}

// Without a bucket there is nothing it could be in: everything comes back first, and the setting goes.
TEST_F(HybridVaultTest, DetachingBringsEverythingBackAndEndsTheSetting) {
    const auto f = vault({"/d/a.txt", "/b.txt"}, "");
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    (void)f.engine();
    const auto [code, text] = cli("vault remote detach " + f.id() + " --confirm " + f.name);
    ASSERT_EQ(code, 0) << text;
    EXPECT_EQ(space::moveOut(f.engine(), 10)->freed.files, 0u);
    const auto done = removal(f);
    ASSERT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
    for (const std::string path : {"/d/a.txt", "/b.txt"}) EXPECT_TRUE(here(f, path)) << path;
    EXPECT_FALSE(space::Pins(f.vault).anyCloud());
}

// What is only archived can't come back at once: the vault keeps its bucket.
TEST_F(HybridVaultTest, DetachingStopsAtWhatIsOnlyArchived) {
    const auto f = vault({"/d/a.txt"});
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    (void)f.engine();
    const auto [code, text] = cli("vault remote detach " + f.id() + " --confirm " + f.name);
    if (code == 0) {
        EXPECT_NE(removal(f).state, vault::remote::detach::State::Done);
    } else {
        EXPECT_NE(text.find("archive"), std::string::npos) << text;
    }
    EXPECT_FALSE(f.engine()->remotes().empty());
    EXPECT_TRUE(f.a->current(keyOf(f, "/d/a.txt")));
    EXPECT_TRUE(space::Pins(f.vault).anyCloud());
}

// With two buckets every one of them has to have it; one is taken away only while the other holds what isn't here.
TEST_F(HybridVaultTest, WithSeveralBucketsEveryOneHasToHaveIt) {
    const auto f = two({"/d/a.txt"});
    strategy(f, "hybrid");
    cloud(f, "/d");
    write(f, "/d/b.txt", "b");
    (void)pass(f, "aws");
    auto run = move(f);
    EXPECT_EQ(run.freed.files, 1u);
    EXPECT_EQ(reasons(run), "not_uploaded:1") << "b2 lacks it";
    (void)pass(f, "b2");
    EXPECT_EQ(move(f).freed.files, 1u);
    forget(f);
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_EQ(bodies(f), 0u);
    EXPECT_EQ(take(f, "b2").state, vault::remote::detach::State::Done);
    EXPECT_TRUE(space::Pins(f.vault).anyCloud()) << "the vault still has a bucket";
    EXPECT_EQ(read(f, "/d/b.txt"), "b");
}

// A snapshot of a folder leaves there what is only in the bucket; one of the file itself was asked for that file.
TEST_F(HybridVaultTest, ASnapshotOfAFolderDoesNotFetchIt) {
    const auto f = vault({"/d/gone.txt", "/d/here.txt"}, "");
    cloud(f, "/d");
    Settings::noteUse(idOf(f, "/d/here.txt"), std::time(nullptr));
    ASSERT_EQ(move(f).freed.files, 1u);
    snapshots(f);
    forget(f);
    (void)f.engine();
    const auto taken = ops::recovery::createSnapshot(superUser, f.vault, {.path = "/d", .name = "folder"});
    EXPECT_EQ(requests(f, Op::Get), 0u);
    EXPECT_FALSE(here(f, "/d/gone.txt"));
    std::string skipped;
    for (const auto& line : taken.skipped) skipped += line + "\n";
    EXPECT_NE(skipped.find("only_in_bucket"), std::string::npos) << skipped;
    EXPECT_EQ(skipped.find("here.txt"), std::string::npos) << skipped;

    (void)f.engine();
    (void)ops::recovery::createSnapshot(superUser, f.vault, {.path = "/d/gone.txt", .name = "file"});
    EXPECT_TRUE(here(f, "/d/gone.txt"));
    EXPECT_EQ(reasons(move(f, std::time(nullptr) + 30 * 24 * 3600)), "snapshot:2") << "the snapshot holds its bytes here";
}

// The vault comes back from its bucket alone. The setting is this server's and isn't in the bucket; no file is lost, sent
// or fetched because of that.
TEST_F(HybridVaultTest, AVaultRecoveredFromTheBucketHasTheFilesAndIsACache) {
    const auto f = vault({"/d/a.txt", "/b.txt"}, "");
    const auto exported = exportOf(f);
    cloud(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    (void)pass(f, "aws");
    const auto keyId = f.remote("aws").api_key_id;
    lose(f.vault);
    const auto got = recover(f.bucketA, f.a, keyId, &exported);
    ASSERT_TRUE(got.vault_id);
    EXPECT_FALSE(space::Pins(*got.vault_id).anyCloud());
    const auto policy = std::dynamic_pointer_cast<sync::model::RemotePolicy>(db::query::sync::Policy::getSync(*got.vault_id));
    ASSERT_TRUE(policy);
    EXPECT_EQ(policy->strategy, Strategy::Cache) << "nothing says any more what was stored where";
    Fixture g = f;
    g.vault = *got.vault_id;
    g.name = db::query::vault::Vault::getVault(g.vault)->name;
    EXPECT_FALSE(here(g, "/d/a.txt"));
    forget(g);
    (void)pass(g, "aws");
    EXPECT_TRUE(Settings::lost(g.vault).empty());
    EXPECT_EQ(requests(g, Op::Put) + requests(g, Op::Delete), 0u);
    EXPECT_EQ(read(g, "/d/a.txt"), content("/d/a.txt"));
}

}
