// "Only in the bucket" (design/storage/several-buckets.md §5): files whose only copy is in a bucket, an archived one at that.
// First what must never happen to them, then when they go, then who sets it and what everything else does with them.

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

namespace vh::test_bucket_only {

using namespace vh::test_local_space;
using Setting = Settings::Setting;
using Index = db::query::sync::RemoteObjectIndex;
using Op = VersionedBucket::Op;
using space::Mover;

class BucketOnlyTest : public LocalSpaceTest {
protected:
    void SetUp() override {
        LocalSpaceTest::SetUp();
        if (!IsSkipped()) Mover::instance()->resetForTesting();
    }
    void TearDown() override {
        sync::Cloud::setFirstRecordingForTesting({});
        LocalSpaceTest::TearDown();
    }

    // One vault with one bucket, holding these files. As it is asked for: a mirror of this server in an archive.
    static Fixture vault(const std::vector<std::string>& files, const std::string& tier = "deep_archive",
                         const std::string& how = "mirror", const std::string& policy = "keep_local") {
        const auto f = fixture();
        if (!tier.empty()) {
            EXPECT_EQ(cli("vault update " + f.id() + " --storage-tier " + tier).first, 0);
        }
        strategy(f, how, policy);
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
    static void set(const Fixture& f, const std::string& path, const Setting to = Setting::BucketOnly, const bool agreed = true) {
        ASSERT_TRUE(Settings::setPin(f.vault, idOf(f, path), to,
                                     to == Setting::BucketOnly && agreed ? std::make_optional(superUser->id) : std::nullopt));
    }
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

    // Every strategy and conflict policy a vault can have.
    static void everyPolicy(const std::function<void(const std::string& how, const std::string& policy)>& test) {
        for (const std::string how : {"cache", "sync", "mirror"})
            for (const std::string policy : {"keep_local", "keep_remote", "keep_newest", "ask"}) {
                if (how == "mirror" && (policy == "ask" || policy == "keep_newest")) continue;
                SCOPED_TRACE(how + " " + policy);
                test(how, policy);
            }
    }
};

// ---- a file whose only copy is in the bucket: what must never happen to it --------------------------------------------

// Whatever the vault's settings are or become, and however a pass learns what is in the bucket.
TEST_F(BucketOnlyTest, NoPassSendsDeletesOrFetchesIt) {
    everyPolicy([](const std::string& how, const std::string& policy) {
        const auto f = vault({"/d/gone.txt", "/d/here.txt"});
        set(f, "/d/gone.txt");
        ASSERT_EQ(move(f).freed.files, 1u);
        ASSERT_FALSE(here(f, "/d/gone.txt"));
        strategy(f, how, policy);
        const auto key = keyOf(f, "/d/gone.txt");
        const auto object = f.a->current(key)->version_id;
        forget(f);

        const auto fine = [&](const std::string& after) {
            nothingMoved(f, after);
            ASSERT_TRUE(row(f, "/d/gone.txt")) << after;
            EXPECT_FALSE(here(f, "/d/gone.txt")) << after;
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
        (void)scoped(f, "/d/gone.txt", false);
        fine("an event about it");
        EXPECT_EQ(count("SELECT count(*) FROM files_trashed WHERE vault_id = $1", pqxx::params{f.vault}), 0u);
        EXPECT_TRUE(here(f, "/d/here.txt"));
    });
}

// Its object was deleted behind the server's back. That is damage, not a deletion: the entry stays, and it is said.
TEST_F(BucketOnlyTest, AnObjectThatDisappearedIsReportedAndNothingIsDoneAboutTheFile) {
    everyPolicy([](const std::string& how, const std::string& policy) {
        for (const std::string noticed : {"listing", "event"}) {
            SCOPED_TRACE(noticed);
            const auto f = vault({"/d/gone.txt", "/d/here.txt"}, "");
            set(f, "/d/gone.txt");
            ASSERT_EQ(move(f).freed.files, 1u);
            strategy(f, how, policy);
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
            EXPECT_TRUE(here(f, "/d/here.txt"));

            // A second pass finds the same and keeps the date; once the object is back the file is found again.
            (void)pass(f, "aws");
            EXPECT_EQ(Settings::lost(f.vault).size(), 1u);
            nothingMoved(f, "a second pass");
            (void)f.a->seed(key, body);
            reconcile(f);
            (void)pass(f, "aws");
            EXPECT_TRUE(Settings::lost(f.vault).empty());
            EXPECT_EQ(read(f, "/d/gone.txt"), content("/d/gone.txt"));
        }
    });
}

// Another object in its place: neither is it taken for the file's content, nor is the file's record given up for it.
TEST_F(BucketOnlyTest, AnotherObjectInItsPlaceIsReportedAndNotTakenForIt) {
    everyPolicy([](const std::string& how, const std::string& policy) {
        const auto f = vault({"/gone.txt"}, "");
        set(f, "/gone.txt");
        ASSERT_EQ(move(f).freed.files, 1u);
        strategy(f, how, policy);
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

// Health says it and somebody is notified; the person who may see the file finds its name.
TEST_F(BucketOnlyTest, ALostFileIsAHealthFindingWithoutItsName) {
    const auto f = vault({"/d/secret-name.txt"}, "");
    set(f, "/d");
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
    const auto shown = cli("fs keep show " + f.id() + " /").second;
    EXPECT_NE(shown.find("/d/secret-name.txt"), std::string::npos) << shown;
    const auto status = WsLocal::status({{"vault_id", f.vault}}, ws()).at("status");
    EXPECT_EQ(status.at("lost").at("files"), 1);

    // Deleting the entry settles it.
    ASSERT_EQ(cli("fs rm " + f.id() + " /d/secret-name.txt").first, 0);
    EXPECT_TRUE(Settings::lost(f.vault).empty());
}

// What is on this disk is another matter: its bytes are here, and a mirror of this server gets them back into the bucket.
TEST_F(BucketOnlyTest, AFileThatIsStillHereIsSentAgainWhenItsObjectDisappears) {
    const auto f = vault({"/d/a.txt"}, "");
    set(f, "/d");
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
TEST_F(BucketOnlyTest, AListingForgetsNothingAboutTheObjectsItFindsAgain) {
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
    set(f, "/d/a.txt");
    EXPECT_EQ(move(f).freed.files, 1u);
}

// The Sync page counts what a bucket holds, wherever else it is.
TEST_F(BucketOnlyTest, TheSyncPageDoesNotCountItAsMissing) {
    const auto f = vault({"/d/a.txt", "/d/b.txt"});
    set(f, "/d");
    ASSERT_EQ(move(f).freed.files, 2u);
    (void)pass(f, "aws");
    const auto engine = f.engine();
    const auto table = sync::parity::survey(*engine, *engine->remotes().front());
    ASSERT_EQ(table.rows.size(), 2u);
    for (const auto& r : table.rows) EXPECT_TRUE(r.held) << r.path << ": " << sync::parity::toString(r.missing);
}

TEST_F(BucketOnlyTest, WritingOverItSendsTheNewContentWhichThenGoesToo) {
    const auto f = vault({"/d/a.txt"}, "");
    set(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    write(f, "/d/a.txt", "written over it");
    EXPECT_EQ(reasons(move(f)), "not_uploaded:1");
    (void)pass(f, "aws");
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_EQ(read(f, "/d/a.txt"), "written over it");
}

// ---- the case it is for ------------------------------------------------------------------------------------------------

// One vault, a mirror of this server in one archived bucket: two folders stay as they were, two are only in the bucket. What
// is dropped into those is sent, proven, and leaves the disk by itself.
TEST_F(BucketOnlyTest, TwoFoldersStayAndTwoAreOnlyInTheBucket) {
    const auto f = vault({"/photos/1.txt", "/letters/1.txt", "/films/1.txt", "/scans/raw/1.txt"});
    ASSERT_TRUE(f.a->current(keyOf(f, "/films/1.txt"))->archived());
    const auto line = [&](const std::string& folder) {
        return "fs bucket-only " + f.id() + " " + folder;
    };
    const auto asked = cli(line("/films"));
    EXPECT_EQ(asked.first, 0) << asked.second;
    EXPECT_NE(asked.second.find("restore"), std::string::npos) << asked.second;
    EXPECT_NE(asked.second.find("hours"), std::string::npos) << "the wait: " << asked.second;
    EXPECT_FALSE(space::Pins(f.vault).anyBucketOnly()) << "only asked";
    for (const std::string& wrong : {std::string(" --yes"), std::string(" --yes --archived-ok"),
                                     std::string(" --yes --archived-ok --confirm other"), " --yes --confirm " + f.name})
        EXPECT_NE(cli(line("/films") + wrong).first, 0) << wrong;
    EXPECT_FALSE(space::Pins(f.vault).anyBucketOnly());
    for (const std::string folder : {"/films", "/scans"}) {
        (void)f.engine();
        const auto [code, text] = cli(line(folder) + " --yes --archived-ok --confirm " + f.name);
        ASSERT_EQ(code, 0) << text;
    }
    EXPECT_EQ(audited("fs.keep.set", f), 2u);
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
TEST_F(BucketOnlyTest, AnOpenedFileStaysForADayAndOneFetchedFromAnArchiveForAWeek) {
    constexpr std::time_t kHour = 3600, kDay = 24 * kHour;
    const auto now = std::time(nullptr);
    const auto archived = vault({"/t/opened.txt", "/t/fetched.txt", "/t/both.txt", "/t/new.txt"});
    set(archived, "/t");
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
    set(plain, "/t");
    Settings::noteFetched(idOf(plain, "/t/fetched.txt"), now - kHour);
    EXPECT_EQ(move(plain, now).freed.files, 0u);
    EXPECT_EQ(move(plain, now + kDay).freed.files, 1u);

    // A person who frees by hand means now.
    const auto byHand = vault({"/t/a.txt"});
    set(byHand, "/t");
    Settings::noteUse(idOf(byHand, "/t/a.txt"), now);
    EXPECT_EQ(freeAt(byHand, "/t/a.txt").freed.files, 1u);
}

TEST_F(BucketOnlyTest, OpeningOneFetchesItAndCountsAsUse) {
    const auto f = vault({"/d/a.txt"}, "");
    set(f, "/d");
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
TEST_F(BucketOnlyTest, WithoutTheAgreementNothingGoesThatWouldOnlyBeArchived) {
    const auto f = vault({"/d/before.txt"}, "");
    (void)f.engine();
    ASSERT_EQ(cli("fs bucket-only " + f.id() + " /d --yes").first, 0) << "nothing is archived: nothing to agree to";
    ASSERT_EQ(cli("vault update " + f.id() + " --storage-tier deep_archive").first, 0);
    write(f, "/d/after.txt", "later");
    (void)pass(f, "aws");
    ASSERT_TRUE(f.a->current(keyOf(f, "/d/after.txt"))->archived());
    const auto run = move(f);
    EXPECT_EQ(run.freed.files, 1u) << "the one that can be read at once";
    EXPECT_EQ(reasons(run), "archived_not_agreed:1");
    EXPECT_TRUE(here(f, "/d/after.txt"));
    (void)f.engine();
    const auto shown = cli("fs keep show " + f.id() + " /d");
    EXPECT_NE(shown.second.find("/d/after.txt"), std::string::npos) << shown.second;
    EXPECT_NE(shown.second.find("agreed"), std::string::npos) << shown.second;

    // The finding says how many; the server can't end it by itself.
    (void)Mover::instance()->turn(f.vault);
    const auto stuck = Mover::instance()->stuck();
    ASSERT_EQ(stuck.size(), 1u);
    stats::model::DashboardCardSummary card;
    stats::model::addBucketOnlyStaysFinding(card, stuck);
    ASSERT_EQ(card.warnings.size(), 1u);
    EXPECT_EQ(card.warnings.front().code, "system.storage.bucket_only_stays");
    ASSERT_TRUE(health::findClass(card.warnings.front().code));

    EXPECT_NE(cli("fs bucket-only " + f.id() + " /d --yes").first, 0) << "now it is asked for";
    (void)f.engine();
    ASSERT_EQ(cli("fs bucket-only " + f.id() + " /d --archived-ok --yes --confirm " + f.name).first, 0);
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_TRUE(Mover::instance()->turn(f.vault));
    EXPECT_TRUE(Mover::instance()->stuck().empty());
}

// A folder below with an archive tier of its own asks for the agreement too.
TEST_F(BucketOnlyTest, ATierBelowTheFolderIsAskedAbout) {
    const auto f = vault({"/d/cold/a.txt", "/other/a.txt"}, "");
    ASSERT_EQ(cli("fs tier set " + f.id() + " /d/cold deep_archive").first, 0);
    (void)f.engine();
    EXPECT_TRUE(local_ops::bucketOnly(superUser, f.vault, "/d", {}).archived);
    EXPECT_FALSE(local_ops::bucketOnly(superUser, f.vault, "/other", {}).archived);
    set(f, "/d/cold", Setting::Keep);
    EXPECT_FALSE(local_ops::bucketOnly(superUser, f.vault, "/d", {}).archived) << "another setting decides there";
}

TEST_F(BucketOnlyTest, TheNearestSettingHoldsAndStaysWithItsEntry) {
    const auto f = vault({"/d/a.txt", "/d/keep/b.txt", "/d/own/c.txt", "/e/d.txt"}, "");
    set(f, "/d");
    set(f, "/d/keep", Setting::Keep);
    set(f, "/d/own", Setting::Vault);
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_FALSE(here(f, "/d/a.txt"));
    for (const std::string path : {"/d/keep/b.txt", "/d/own/c.txt", "/e/d.txt"}) EXPECT_TRUE(here(f, path)) << path;

    // The setting goes along with its folder; the vault's own behaviour holds at the old place.
    ASSERT_EQ(rename(f, "/d", "/moved"), 0);
    write(f, "/moved/new.txt", "new");
    mkdir(f, "/d");
    write(f, "/d/new.txt", "new");
    (void)pass(f, "aws");
    EXPECT_EQ(move(f).freed.files, 1u);
    EXPECT_FALSE(here(f, "/moved/new.txt"));
    EXPECT_TRUE(here(f, "/d/new.txt"));

    // A file moved in goes; one moved out stays where it is, which is the bucket, and nothing fetches it.
    ASSERT_EQ(rename(f, "/d/new.txt", "/moved/in.txt"), 0);
    ASSERT_EQ(rename(f, "/moved/a.txt", "/d/out.txt"), 0);
    EXPECT_EQ(move(f).freed.files, 1u);
    forget(f);
    (void)pass(f, "aws");
    nothingMoved(f, "a move");
    EXPECT_FALSE(here(f, "/d/out.txt"));
    EXPECT_EQ(read(f, "/d/out.txt"), content("/d/a.txt"));
    EXPECT_EQ(read(f, "/moved/in.txt"), "new");
}

// How editors save: the new file under the old name goes as the old one did.
TEST_F(BucketOnlyTest, SavingOverItKeepsTheSettingAndTheAgreement) {
    const auto f = vault({"/doc.txt"});
    set(f, "/doc.txt");
    write(f, "/doc.tmp", "saved again");
    ASSERT_EQ(rename(f, "/doc.tmp", "/doc.txt", true), 0);
    const auto found = space::Pins(f.vault).at("/doc.txt");
    ASSERT_TRUE(found);
    EXPECT_EQ(found->setting, Setting::BucketOnly);
    EXPECT_TRUE(found->archived_ok);
    (void)pass(f, "aws");
    EXPECT_EQ(move(f).freed.files, 1u);
}

// What a file is shown by is never made from a freed one, so it is made before.
TEST_F(BucketOnlyTest, ItsPreviewsAreMadeBeforeItGoes) {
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
    set(f, "/d");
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

TEST_F(BucketOnlyTest, ACrashAtAnyStepAndARestartLeaveNothingWrong) {
    for (const std::string at : {"proven", "locked", "unlinked"}) {
        SCOPED_TRACE(at);
        const auto f = vault({"/d/a.txt", "/d/b.txt"});
        set(f, "/d");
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
TEST_F(BucketOnlyTest, WhatWasSentButNotRecordedStays) {
    const auto f = vault({"/d/a.txt"});
    set(f, "/d");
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
TEST_F(BucketOnlyTest, FinishedFilesGoWhileLaterOnesAreStillSent) {
    const auto f = vault({"/d/0.txt"}, "");
    set(f, "/d");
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
TEST_F(BucketOnlyTest, ManyQuickUploadsAreRecordedMeanwhileToo) {
    const auto f = vault({"/d/0.txt"}, "");
    set(f, "/d");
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
TEST_F(BucketOnlyTest, ItsRequestsAreNotThoseOfARunningPass) {
    const auto f = vault({"/d/1.txt", "/d/2.txt", "/d/3.txt"}, "");
    set(f, "/d");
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

TEST_F(BucketOnlyTest, ItWaitsWhileSomebodyKeepsOrFreesByHand) {
    const auto f = vault({"/d/1.txt"}, "");
    set(f, "/d");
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
TEST_F(BucketOnlyTest, TheServiceDoesItAfterAPassAndStopsAtOnce) {
    const auto f = vault({"/d/1.txt"}, "");
    set(f, "/d");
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

TEST_F(BucketOnlyTest, OnlyWhoMayChangeTheVaultSetsIt) {
    const auto f = vault({"/d/a.txt"}, "");
    const auto viewer = member(f, "power_user");
    EXPECT_THROW((void)local_ops::bucketOnly(viewer, f.vault, "/d", {}), ops::Denied);
    EXPECT_THROW((void)local_ops::bucketOnly(member(f, ""), f.vault, "/d", {}), ops::Error);
    EXPECT_THROW((void)local_ops::bucketOnly(superUser, f.vault, "/none", {}), ops::NotFound);
    set(f, "/d");
    EXPECT_EQ(local_ops::show(viewer, f.vault, "/d/a.txt").setting, Setting::BucketOnly) << "who sees it sees why it goes";
    EXPECT_THROW((void)local_ops::clear(viewer, f.vault, "/d"), ops::Denied);
}

// Where files couldn't be only in the bucket, for a reason that doesn't end by itself, it is refused with that reason.
TEST_F(BucketOnlyTest, WhereItCannotBeItIsRefusedWithTheReason) {
    const auto why = [](const Fixture& f) {
        (void)f.engine();
        const auto said = WsLocal::status({{"vault_id", f.vault}}, ws()).at("status").at("bucket_only").at("unavailable");
        std::string text;
        try {
            (void)local_ops::bucketOnly(superUser, f.vault, "/", {});
        } catch (const ops::Refused& e) {
            EXPECT_EQ(e.code, "bucket_only_unavailable");
            text = e.what();
        }
        EXPECT_EQ(said.is_null() ? "" : said.get<std::string>(), text);
        return text;
    };
    const auto f = vault({"/a.txt"}, "");
    EXPECT_EQ(why(f), "");
    strategy(f, "mirror", "keep_remote");
    EXPECT_NE(why(f).find("keep_local"), std::string::npos) << why(f);
    for (const std::string how : {"sync", "cache"}) {
        strategy(f, how, "keep_remote");
        EXPECT_EQ(why(f), "") << how;
    }
    strategy(f, "mirror", "keep_local");

    sql("INSERT INTO vault_recovery_policy (vault_id, local_versioning) VALUES ($1, TRUE)", {f.vault});
    recovery::local::invalidatePolicy(f.vault);
    EXPECT_NE(why(f), "") << "local versioning";
    sql("DELETE FROM vault_recovery_policy WHERE vault_id = $1", {f.vault});
    recovery::local::invalidatePolicy(f.vault);

    const auto peer = db::query::peer::Peers::insert({.node_id = "node-" + tag(), .name = "p-" + tag(),
                                                      .spki_sha256 = std::string(40, 'b') + digits(tag())});
    (void)db::query::mirror::MirrorVaults::startCore(f.vault, peer.id);
    EXPECT_NE(why(f), "") << "a linked server is served from the copy here";
    (void)db::query::mirror::MirrorVaults::remove(f.vault);

    sql("UPDATE s3 SET storage_layout = 'path_v0' WHERE vault_id = $1", {f.vault});
    runtime::Deps::get().storageManager->swapEngine(f.vault);
    EXPECT_NE(why(f), "") << "readable names";

    const auto local = ops::vaults::create(superUser, {.name = "bo_local_" + tag(), .type = vault::model::VaultType::Local});
    EXPECT_THROW((void)local_ops::bucketOnly(superUser, local->id, "/", {}), ops::Refused);

    // Set before one of these began: nothing goes, and it says why.
    const auto later = vault({"/a.txt"}, "");
    set(later, "/");
    strategy(later, "mirror", "keep_remote");
    const auto run = space::moveOut(later.engine(), 10);
    ASSERT_TRUE(run);
    EXPECT_EQ(reasons(*run), "not_cache:1");
    EXPECT_TRUE(here(later, "/a.txt"));
}

// The console and Desktop: what they are told, and what one from before this keeps getting.
TEST_F(BucketOnlyTest, WhatTheConsoleIsTold) {
    using protocols::ws::handler::fs::Storage;
    const auto f = vault({"/scans/1.txt", "/photos/1.txt"});
    const auto entry = [&](const std::string& folder, const std::string& name) {
        const auto listed = Storage::listDir({{"vault_id", f.vault}, {"path", folder}}, ws());
        for (const auto& e : listed.at("files"))
            if (e.at("name") == name) return e;
        ADD_FAILURE() << name;
        return json{};
    };
    EXPECT_EQ(entry("/", "scans").at("local_setting"), "vault");
    EXPECT_FALSE(entry("/", "scans").contains("leaving"));
    EXPECT_FALSE(entry("/", "scans").contains("kept")) << "a Desktop that only knows keep and free offers neither here";

    auto payload = ask(f, "/scans");
    const auto asked = WsLocal::bucketOnlySet(payload, ws()).at("report");
    EXPECT_FALSE(asked.at("set").get<bool>());
    EXPECT_TRUE(asked.at("archived").get<bool>());
    EXPECT_FALSE(asked.at("archived_conditions").empty());
    EXPECT_EQ(asked.at("goes").at("files"), 1) << asked.dump();
    payload["apply"] = true;
    EXPECT_THROW((void)WsLocal::bucketOnlySet(payload, ws()), ops::NeedsConfirmation);
    payload["archived_ok"] = true;
    EXPECT_THROW((void)WsLocal::bucketOnlySet(payload, ws()), ops::NeedsConfirmation);
    payload["confirm"] = f.name;
    const auto done = WsLocal::bucketOnlySet(payload, ws()).at("report");
    EXPECT_TRUE(done.at("set").get<bool>());
    EXPECT_EQ(done.at("view").at("setting"), "bucket");
    EXPECT_TRUE(done.at("view").at("own").get<bool>());
    EXPECT_EQ(done.at("view").at("archived_ok").at("by"), superUser->name());

    EXPECT_EQ(entry("/", "scans").at("local_setting"), "bucket");
    EXPECT_TRUE(entry("/", "scans").at("local_setting_own").get<bool>());
    EXPECT_TRUE(entry("/", "scans").at("leaving").get<bool>()) << "set to go, still here";
    EXPECT_TRUE(entry("/scans", "1.txt").at("leaving").get<bool>());
    EXPECT_FALSE(entry("/scans", "1.txt").at("local_setting_own").get<bool>());
    EXPECT_NE(cli("fs ls " + f.id() + " /scans").second.find("leaving"), std::string::npos);
    ASSERT_EQ(move(f).freed.files, 1u);
    EXPECT_FALSE(entry("/", "scans").at("leaving").get<bool>()) << "gone";
    EXPECT_FALSE(entry("/scans", "1.txt").at("leaving").get<bool>());
    EXPECT_FALSE(entry("/scans", "1.txt").at("on_disk").get<bool>());
    EXPECT_EQ(entry("/photos", "1.txt").at("local_setting"), "vault");
    EXPECT_TRUE(entry("/photos", "1.txt").at("on_disk").get<bool>());

    (void)Mover::instance()->turn(f.vault);
    const auto status = WsLocal::status({{"vault_id", f.vault}}, ws()).at("status");
    EXPECT_EQ(status.at("cannot").at("reason"), "not_cache") << "as before, for whoever knows only that";
    EXPECT_EQ(status.at("vault_keeps"), "unless_set");
    EXPECT_EQ(status.at("bucket_only").at("files").at("files"), 1);
    EXPECT_EQ(status.at("bucket_only").at("leaving").at("files"), 0);
    EXPECT_FALSE(status.at("bucket_only").at("last_run").is_null());

    // Cleared: honest about what is only in the bucket by now.
    const auto cleared = cli("fs keep clear " + f.id() + " /scans");
    EXPECT_EQ(cleared.first, 0) << cleared.second;
    EXPECT_NE(cleared.second.find("a sync doesn't download them"), std::string::npos) << cleared.second;
    write(f, "/scans/2.txt", "later");
    (void)pass(f, "aws");
    EXPECT_FALSE(space::moveOut(f.engine(), 10)) << "nothing is set any more";
    EXPECT_TRUE(here(f, "/scans/2.txt"));
    EXPECT_FALSE(here(f, "/scans/1.txt"));
}

// "Keep on server" in a mirror: it brings back what was only in the bucket, and holds below a folder that is set to go.
TEST_F(BucketOnlyTest, KeepingBringsFilesBackAndHoldsBelowTheSetting) {
    const auto f = vault({"/d/a.txt", "/d/b.txt"}, "");
    set(f, "/d");
    ASSERT_EQ(move(f).freed.files, 2u);
    ASSERT_TRUE(keepJob(f, "/d/a.txt").is_object());
    EXPECT_EQ(ended(f).at("keep").at("fetched").at("files"), 1);
    EXPECT_TRUE(here(f, "/d/a.txt"));
    EXPECT_FALSE(here(f, "/d/b.txt"));
    EXPECT_EQ(move(f, std::time(nullptr) + 30 * 24 * 3600).here.files, 0u) << "it is kept";

    // Freeing by hand is about what is set to go, in a vault that keeps the rest.
    EXPECT_THROW((void)freeAt(f, "/d/a.txt"), ops::Invalid) << "kept";
    write(f, "/other.txt", "stays");
    (void)pass(f, "aws");
    EXPECT_THROW((void)freeAt(f, "/other.txt"), ops::Invalid);
    EXPECT_EQ(freeAt(f, "/").freed.files, 0u);
    EXPECT_TRUE(here(f, "/other.txt"));
}

// ---- what everything else does with such files ---------------------------------------------------------------------------

// The limit frees the least recently used, which these are not asked for: both work in the same vault.
TEST_F(BucketOnlyTest, ALimitWorksBesideIt) {
    const auto f = vault({"/d/set.txt", "/d/cold.txt"}, "deep_archive", "cache");
    write(f, "/plain.txt", "p");
    (void)pass(f, "aws");
    set(f, "/d/set.txt");
    Settings::setLimit(f.vault, 1);
    const auto run = space::enforceLimit(f.engine());
    ASSERT_TRUE(run);
    EXPECT_FALSE(here(f, "/d/set.txt")) << "it was agreed that this one may only be archived";
    EXPECT_TRUE(here(f, "/d/cold.txt")) << "nobody agreed to that here";
    EXPECT_TRUE(here(f, "/plain.txt"));
}

// A restore costs money and hours: the limit must not throw away what came of it either.
TEST_F(BucketOnlyTest, ALimitWaitsAsLongAfterSomebodyOpenedIt) {
    const auto f = vault({"/d/a.txt"}, "deep_archive", "cache");
    set(f, "/d");
    Settings::setLimit(f.vault, 1);
    const auto now = std::time(nullptr);
    constexpr std::time_t kDay = 24 * 60 * 60;
    Settings::noteFetched(row(f, "/d/a.txt")->id, now);
    for (const auto later : {std::time_t{0}, 2 * kDay}) {
        const auto run = space::enforceLimit(f.engine(), now + later);
        ASSERT_TRUE(run);
        EXPECT_TRUE(run->stays.contains(Why::OpenedLately)) << later;
        EXPECT_TRUE(here(f, "/d/a.txt")) << later;
    }
    ASSERT_TRUE(space::enforceLimit(f.engine(), now + 8 * kDay));
    EXPECT_FALSE(here(f, "/d/a.txt"));
}

TEST_F(BucketOnlyTest, AKeyRotationTakesItAlongOrWaitsForItsRestore) {
    const auto rotating = [](const Fixture& f) { return db::query::vault::Key::keyRotationInProgress(f.vault); };
    const auto plain = vault({"/d/a.txt", "/d/here.txt"}, "");
    set(plain, "/d/a.txt");
    ASSERT_EQ(move(plain).freed.files, 1u);
    ASSERT_EQ(cli("vault keys rotate " + plain.id() + " --yes").first, 0);
    set(plain, "/d");
    EXPECT_EQ(reasons(move(plain)), "key_rotation:1") << "nothing goes meanwhile";
    for (int i = 0; i < 5 && rotating(plain); ++i) (void)pass(plain, "aws");
    EXPECT_FALSE(rotating(plain));
    EXPECT_EQ(row(plain, "/d/a.txt")->encrypted_with_key_version, 2u);
    EXPECT_EQ(read(plain, "/d/a.txt"), content("/d/a.txt"));
    EXPECT_TRUE(Settings::lost(plain.vault).empty());

    const auto archived = vault({"/d/a.txt"});
    set(archived, "/d");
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
TEST_F(BucketOnlyTest, DetachingBringsEverythingBackAndEndsTheSetting) {
    const auto f = vault({"/d/a.txt", "/d/b.txt"}, "");
    set(f, "/d");
    set(f, "/d/b.txt", Setting::Keep);
    ASSERT_EQ(move(f).freed.files, 1u);
    (void)f.engine();
    const auto [code, text] = cli("vault remote detach " + f.id() + " --confirm " + f.name);
    ASSERT_EQ(code, 0) << text;
    EXPECT_EQ(space::moveOut(f.engine(), 10)->freed.files, 0u);
    const auto done = removal(f);
    ASSERT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
    for (const std::string path : {"/d/a.txt", "/d/b.txt"}) EXPECT_TRUE(here(f, path)) << path;
    EXPECT_FALSE(space::Pins(f.vault).anyBucketOnly());
    EXPECT_TRUE(space::Pins(f.vault).keeps("/d/b.txt")) << "the other settings stay";
}

// What is only archived can't come back at once: the vault keeps its bucket.
TEST_F(BucketOnlyTest, DetachingStopsAtWhatIsOnlyArchived) {
    const auto f = vault({"/d/a.txt"});
    set(f, "/d");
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
    EXPECT_TRUE(space::Pins(f.vault).anyBucketOnly());
}

// With two buckets every one of them has to have it; one is taken away only while the other holds what isn't here.
TEST_F(BucketOnlyTest, WithSeveralBucketsEveryOneHasToHaveIt) {
    const auto f = two({"/d/a.txt"});
    set(f, "/d");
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
    EXPECT_TRUE(space::Pins(f.vault).anyBucketOnly()) << "the vault still has a bucket";
    EXPECT_EQ(read(f, "/d/b.txt"), "b");
}

// A snapshot of a folder leaves there what is only in the bucket; one of the file itself was asked for that file.
TEST_F(BucketOnlyTest, ASnapshotOfAFolderDoesNotFetchIt) {
    const auto f = vault({"/d/gone.txt", "/d/here.txt"}, "");
    set(f, "/d/gone.txt");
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
    EXPECT_EQ(reasons(move(f, std::time(nullptr) + 30 * 24 * 3600)), "snapshot:1") << "the snapshot holds its bytes here";
}

// The vault comes back from its bucket alone. The setting is this server's and isn't in the bucket; no file is lost, sent
// or fetched because of that.
TEST_F(BucketOnlyTest, AVaultRecoveredFromTheBucketHasTheFilesAndNotTheSetting) {
    const auto f = vault({"/d/a.txt", "/b.txt"}, "");
    const auto exported = exportOf(f);
    set(f, "/d");
    ASSERT_EQ(move(f).freed.files, 1u);
    (void)pass(f, "aws");
    const auto keyId = f.remote("aws").api_key_id;
    lose(f.vault);
    const auto got = recover(f.bucketA, f.a, keyId, &exported);
    ASSERT_TRUE(got.vault_id);
    EXPECT_FALSE(space::Pins(*got.vault_id).anyBucketOnly());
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
