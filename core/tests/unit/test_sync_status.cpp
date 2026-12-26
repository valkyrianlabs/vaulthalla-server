// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Sync progress and parity as a person gets them (design/sync/progress.md): ops::sync_status and ws sync.progress.* and
// sync.parity.*, over real passes on in-memory buckets. Parity says "held" only for current content and never calls our
// own records the provider's word; a failure shows while the pass runs and until a later one settles it; whoever sees
// part of a vault gets numbers of that part and no other name; the push says something moved, at most once a second.

#include "../helpers/vault_buckets.hpp"

#include "auth/identity/Gate.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/session/Manager.hpp"
#include "db/query/fs/ChangeLog.hpp"
#include "ops/Roles.hpp"
#include "ops/SyncStatus.hpp"
#include "ops/Users.hpp"
#include "ops/VaultIdentity.hpp"
#include "protocols/ws/ChangeNotifier.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/SyncNotifier.hpp"
#include "protocols/ws/handler/SyncProgress.hpp"
#include "sync/Parity.hpp"
#include "sync/Progress.hpp"

namespace vh::test_sync_status {

using namespace vh::test_buckets;
using namespace std::chrono_literals;
using protocols::ws::SyncNotifier;
using Handler = protocols::ws::handler::SyncProgress;
using SessionPtr = std::shared_ptr<protocols::ws::Session>;
using sync::progress::Planned;
using Op = VersionedBucket::Op;
using Failure = VersionedBucket::Failure;
namespace st = ops::sync_status;

class SyncStatusTest : public VaultBucketsTest {
protected:
    void TearDown() override { md5Etags = false; }

    static json progressOf(const Fixture& f, const UserPtr& user = superUser) {
        return st::progress(user, f.vault, {}).at("vaults").at(0);
    }
    static json parityOf(const Fixture& f, const UserPtr& user = superUser) {
        for (const auto& remote : f.engine()->remotes()) sync::parity::expire(remote->ref());
        return st::parity(user, f.vault, {});
    }
    static json copyIn(const Fixture& f, const std::string& remote, const UserPtr& user = superUser) {
        const auto all = parityOf(f, user);
        for (const auto& r : all.at("remotes"))
            if (r.at("name") == remote) return r;
        ADD_FAILURE() << "no copy named " << remote;
        return {};
    }
    static json tallyOf(const uint64_t files, const uint64_t bytes) { return {{"files", files}, {"bytes", bytes}}; }
    static uint64_t missingFor(const json& copy, const std::string& reason) {
        for (const auto& m : copy.at("missing"))
            if (m.at("reason") == reason) return m.at("files");
        return 0;
    }

    // Sees everything in the vault except /private, and none of its settings.
    static UserPtr reader(const Fixture& f, const std::string& role = "reader") {
        const auto created = ops::users::create(superUser, {.name = "ss_" + tag(), .role = "unprivileged",
                                                            .password = std::string("Sync-Status-Pass-123")});
        const ops::roles::VaultSubject target{.vault_id = f.vault, .subject = {.type = "user", .id = created.user->id}};
        (void)ops::roles::assignVaultRole(superUser, {.target = target, .role = role});
        for (const std::string pattern : {"/private", "/private/**"}) {
            ops::roles::PermissionEdit edit;
            for (const auto* p : {"vault.fs.files.preview", "vault.fs.files.download", "vault.fs.directories.list"})
                edit.changes.emplace_back(p, false);
            (void)ops::roles::addVaultRoleOverrides(superUser, {.target = target, .permissions = edit, .pattern = pattern});
        }
        return vh::identities::manager().user(created.user->id);
    }
    static UserPtr outsider() {
        const auto created = ops::users::create(superUser, {.name = "ss_out_" + tag(), .role = "unprivileged",
                                                            .password = std::string("Sync-Status-Pass-123")});
        return vh::identities::manager().user(created.user->id);
    }
    static SessionPtr sessionAs(const UserPtr& user) {
        auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        session->user = user;
        return session;
    }
    static void folder(const Fixture& f, const std::string& path) {
        const auto engine = f.engine();
        (void)fs::Filesystem::mkdir({.path = engine->vaultPathToFusePath(path), .engine = engine, .user = superUser});
    }
    static Planned planned(const Fixture& f, const std::string& path) {
        const auto file = row(f, path);
        return {.file_id = file->id,
                .parent_id = file->parent_id ? std::make_optional(static_cast<uint32_t>(*file->parent_id)) : std::nullopt,
                .path = path, .generation = sync::parity::generationOf(*file), .bytes = file->size_bytes};
    }
    // A pass that has planned these files and is still running.
    static sync::progress::Pass running(const Fixture& f, std::vector<Planned> files) {
        const auto pass = sync::progress::registry()->begin(
            {.remote = f.engine()->remotes().front()->ref(), .run_uuid = "run-" + tag(), .trigger = "schedule"});
        pass.plan(std::move(files), 0, 4);
        return pass;
    }
};

TEST_F(SyncStatusTest, ACopyIsCompleteWhenItHoldsEveryFilesCurrentContent) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    write(f, "/b.txt", "1234567");

    auto copy = copyIn(f, "aws");
    EXPECT_EQ(copy.at("all"), tallyOf(2, 12));
    EXPECT_EQ(copy.at("held"), tallyOf(0, 0));
    EXPECT_EQ(missingFor(copy, "waiting"), 2u);
    EXPECT_TRUE(copy.at("last_success_at").is_null());

    (void)pass(f, "aws");
    copy = copyIn(f, "aws");
    EXPECT_EQ(copy.at("held"), tallyOf(2, 12));
    EXPECT_EQ(copy.at("missing"), json::array());
    EXPECT_FALSE(copy.at("last_success_at").is_null());

    write(f, "/a.txt", "changed!");
    copy = copyIn(f, "aws");
    EXPECT_EQ(copy.at("held"), tallyOf(1, 7)) << "the bucket has the file, but not what is in it now";
    EXPECT_EQ(missingFor(copy, "waiting"), 1u);
    const auto page = st::missing(superUser, f.vault, {}, {});
    ASSERT_EQ(page.at("total"), 1u);
    EXPECT_EQ(page.at("files").at(0).at("path"), "/a.txt");
}

TEST_F(SyncStatusTest, OurRecordsAreNeverCalledTheProvidersWord) {
    const auto unproved = fixture();
    write(unproved, "/a.txt", "12345");
    (void)pass(unproved, "aws");
    auto proof = copyIn(unproved, "aws").at("proof");
    EXPECT_EQ(proof.at("records"), tallyOf(1, 5)) << "the ETag proves nothing about the bytes";
    EXPECT_EQ(proof.at("checksum"), tallyOf(0, 0));
    EXPECT_EQ(proof.at("listed"), tallyOf(0, 0));

    md5Etags = true;
    const auto proved = fixture();
    write(proved, "/a.txt", "12345");
    (void)pass(proved, "aws");
    proof = copyIn(proved, "aws").at("proof");
    EXPECT_EQ(proof.at("checksum"), tallyOf(1, 5));
    EXPECT_EQ(proof.at("records"), tallyOf(0, 0));
}

TEST_F(SyncStatusTest, EachBucketHasItsOwnAnswer) {
    const auto f = withTwo({"/a.txt"});
    write(f, "/b.txt", "12345");
    (void)pass(f, "aws");
    EXPECT_EQ(copyIn(f, "aws").at("missing"), json::array());
    EXPECT_EQ(missingFor(copyIn(f, "b2"), "waiting"), 1u);
    try {
        (void)st::missing(superUser, f.vault, {}, {});
        ADD_FAILURE() << "chose a bucket";
    } catch (const ops::Invalid& e) {
        EXPECT_NE(std::string(e.what()).find("remote_id"), std::string::npos) << e.what();
    }
    EXPECT_EQ(st::missing(superUser, f.vault, {.remote_id = f.remote("b2").id}, {}).at("total"), 1u);
    EXPECT_EQ(st::missing(superUser, f.vault, {.remote_id = f.remote("aws").id}, {}).at("total"), 0u);
    EXPECT_THROW((void)st::missing(superUser, f.vault, {.remote_id = 999999}, {}), ops::NotFound);
}

TEST_F(SyncStatusTest, AFailureStaysUntilALaterRoundSettlesIt) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    f.a->failPuts = true;
    (void)pass(f, "aws", false);

    auto remote = progressOf(f).at("remotes").at(0);
    EXPECT_TRUE(remote.at("running").is_null());
    ASSERT_FALSE(remote.at("last").is_null());
    EXPECT_EQ(remote.at("last").at("failed"), tallyOf(1, 5));
    ASSERT_EQ(remote.at("last").at("failures").size(), 1u);
    EXPECT_EQ(remote.at("last").at("failures").at(0).at("path"), "/a.txt");
    EXPECT_FALSE(remote.at("last").at("failures").at(0).at("error").is_null());
    EXPECT_EQ(missingFor(copyIn(f, "aws"), "failed"), 1u);

    f.a->failPuts = false;
    (void)pass(f, "aws");
    remote = progressOf(f).at("remotes").at(0);
    EXPECT_TRUE(remote.at("last").is_null() || remote.at("last").at("failed").at("files") == 0) << remote.dump();
    EXPECT_EQ(copyIn(f, "aws").at("missing"), json::array());
}

TEST_F(SyncStatusTest, AFileOnItsWayIsNotMissedTwice) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    write(f, "/b.txt", "1234567");
    const auto pass = running(f, {planned(f, "/a.txt"), planned(f, "/b.txt")});
    pass.transfer(0).start();
    pass.transfer(0).sent(3);

    auto copy = copyIn(f, "aws");
    EXPECT_EQ(missingFor(copy, "sending"), 1u);
    EXPECT_EQ(missingFor(copy, "waiting"), 1u);
    const auto page = st::missing(superUser, f.vault, {}, {});
    EXPECT_EQ(page.at("files").at(0).at("reason"), "sending") << "what moves comes before what waits";
    EXPECT_EQ(page.at("files").at(0).at("bytes_done"), 3u);

    pass.transfer(0).done();
    copy = copyIn(f, "aws");
    EXPECT_EQ(copy.at("held"), tallyOf(1, 5)) << "sent, though the pass hasn't recorded it yet";
    EXPECT_EQ(copy.at("proof").at("records"), tallyOf(1, 5));

    write(f, "/a.txt", "changed!");
    EXPECT_EQ(copyIn(f, "aws").at("held"), tallyOf(0, 0)) << "what was sent isn't in the file any more";
    pass.finish("cancelled", "");
}

TEST_F(SyncStatusTest, WhoSeesPartOfAVaultGetsNumbersOfThatPartAndNoOtherName) {
    const auto f = fixture();
    folder(f, "/private");
    write(f, "/open.txt", "12345");
    write(f, "/private/diary.txt", "1234567");
    const auto user = reader(f);
    const auto pass = running(f, {planned(f, "/open.txt"), planned(f, "/private/diary.txt")});
    pass.transfer(0).start();
    pass.transfer(1).start();
    pass.transfer(1).failed("the connection was lost");

    const auto whole = progressOf(f);
    EXPECT_TRUE(whole.at("whole_vault"));
    EXPECT_EQ(whole.at("remotes").at(0).at("running").at("total"), tallyOf(2, 12));
    EXPECT_FALSE(whole.at("remotes").at(0).at("bucket").is_null());

    const auto part = progressOf(f, user);
    const auto shown = part.at("remotes").at(0).at("running");
    EXPECT_FALSE(part.at("whole_vault"));
    EXPECT_TRUE(part.at("remotes").at(0).at("bucket").is_null());
    EXPECT_EQ(shown.at("total"), tallyOf(1, 5));
    EXPECT_EQ(shown.at("failed"), tallyOf(0, 0));
    EXPECT_EQ(shown.at("active_hidden"), 0u) << "not even that there is one";
    const auto copy = copyIn(f, "aws", user);
    EXPECT_EQ(copy.at("all"), tallyOf(1, 5));
    const auto page = st::missing(user, f.vault, {}, {});
    EXPECT_EQ(page.at("total"), 1u);
    for (const auto& answer : {part, copy, page}) {
        EXPECT_EQ(answer.dump().find("private"), std::string::npos) << answer.dump();
        EXPECT_EQ(answer.dump().find("diary"), std::string::npos) << answer.dump();
    }
    pass.finish("cancelled", "");
}

TEST_F(SyncStatusTest, OnlyWhoMayFollowAVaultGetsAnAnswer) {
    const auto f = fixture();
    const auto stranger = outsider();
    for (const auto vaultId : {f.vault, 999999u}) {
        EXPECT_THROW((void)st::progress(stranger, vaultId, {}), ops::Denied) << vaultId;
        EXPECT_THROW((void)st::parity(stranger, vaultId, {}), ops::Denied) << vaultId;
        EXPECT_THROW((void)st::missing(stranger, vaultId, {}, {}), ops::Denied) << vaultId;
    }
    EXPECT_EQ(st::progress(stranger, std::nullopt, {}).at("vaults"), json::array());
    const auto local = ops::vaults::create(superUser, {.name = "ss_" + tag(), .type = vault::model::VaultType::Local});
    EXPECT_THROW((void)st::progress(superUser, local->id, {}), ops::Invalid) << "nothing of it syncs";
}

TEST_F(SyncStatusTest, AVaultBehindAnIdentityCheckNamesNoFileToAnUnverifiedSignIn) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    const auto pass = running(f, {planned(f, "/a.txt")});
    pass.transfer(0).start();
    (void)ops::vault_identity::set(superUser, {.vault_id = f.vault, .required = true, .allow_s3 = false, .allow_shares = false});

    const auto session = sessionAs(superUser);   // signed in, not verified
    const auto answer = Handler::get({{"vault_id", f.vault}}, session).at("vaults").at(0);
    EXPECT_TRUE(answer.at("names_hidden"));
    EXPECT_EQ(answer.at("remotes").at(0).at("running").at("total"), tallyOf(1, 5));
    EXPECT_EQ(answer.at("remotes").at(0).at("running").at("active_hidden"), 1u);
    EXPECT_EQ(answer.dump().find("a.txt"), std::string::npos) << answer.dump();
    const auto page = Handler::missing({{"vault_id", f.vault}}, session);
    EXPECT_TRUE(page.at("names_hidden"));
    EXPECT_EQ(page.at("files"), json::array());
    pass.finish("cancelled", "");
}

TEST_F(SyncStatusTest, TheHandlersRefuseWhatIsNoRequest) {
    const auto session = sessionAs(superUser);
    EXPECT_THROW((void)Handler::get({{"vault_id", "1"}}, session), ops::Invalid);
    EXPECT_THROW((void)Handler::get({{"vault_id", -1}}, session), ops::Invalid);
    EXPECT_THROW((void)Handler::parity(json::object(), session), ops::Invalid);
    const auto f = fixture();
    EXPECT_THROW((void)Handler::missing({{"vault_id", f.vault}, {"limit", 501}}, session), ops::Invalid);
    EXPECT_THROW((void)Handler::get({{"vault_id", f.vault}}, sessionAs(nullptr)), ops::Error);
    EXPECT_THROW((void)Handler::subscribe({{"vault_id", f.vault}}, sessionAs(nullptr)), ops::Error);
}

// ---- the push -------------------------------------------------------------------------------------------------------------

class SyncPushTest : public SyncStatusTest {
protected:
    std::shared_ptr<SyncNotifier> notifier = std::make_shared<SyncNotifier>();
    std::map<std::string, std::vector<json>> delivered;   // by session uuid
    bool full = false;
    SyncNotifier::Clock::time_point now = SyncNotifier::Clock::now();

    void SetUp() override {
        SyncStatusTest::SetUp();
        notifier->setDeliveryForTesting([this](const SessionPtr& session, const json& event) {
            if (full) return false;
            delivered[session->uuid].push_back(event);
            return true;
        });
    }
    std::vector<json> after(const std::chrono::milliseconds time, const SessionPtr& session) {
        now += time;
        notifier->tick(now);
        auto out = std::move(delivered[session->uuid]);
        delivered.erase(session->uuid);
        return out;
    }
};

TEST_F(SyncPushTest, AFollowerHearsWhenSomethingMovesAtMostOnceASecond) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    const auto session = sessionAs(superUser);
    EXPECT_EQ(notifier->subscribe(session, f.vault).at("vaults").at(0).at("vault_id"), f.vault);
    (void)after(1s, session);   // what stands when the subscription begins
    EXPECT_TRUE(after(10s, session).empty()) << "nothing moved";

    const auto pass = running(f, {planned(f, "/a.txt")});
    auto events = after(1s, session);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].at("command"), "sync.progress.changed");
    EXPECT_EQ(events[0].at("data").at("vault").at("remotes").at(0).at("running").at("waiting").at("files"), 1u);

    pass.transfer(0).start();
    EXPECT_TRUE(after(300ms, session).empty()) << "too soon after the last one";
    events = after(700ms, session);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].at("data").at("vault").at("remotes").at(0).at("running").at("active").size(), 1u);

    EXPECT_TRUE(after(2s, session).empty());
    EXPECT_EQ(after(3s, session).size(), 1u) << "a transfer that hangs is said to hang";
    pass.finish("success", "");
    events = after(1s, session);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_TRUE(events[0].at("data").at("vault").at("remotes").at(0).at("running").is_null());
    EXPECT_TRUE(after(20s, session).empty()) << "an idle vault is quiet";

    notifier->unsubscribe(session, f.vault);
    EXPECT_EQ(notifier->sessionCount(), 0u);
}

TEST_F(SyncPushTest, ASlowConsumerGetsTheLatestAndNothingPilesUp) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    const auto session = sessionAs(superUser);
    (void)notifier->subscribe(session, f.vault);
    (void)after(1s, session);
    const auto pass = running(f, {planned(f, "/a.txt")});
    pass.transfer(0).start();
    full = true;
    for (uint64_t i = 1; i <= 5; ++i) {
        pass.transfer(0).sent(i);
        EXPECT_TRUE(after(1s, session).empty());
    }
    full = false;
    const auto events = after(1s, session);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].at("data").at("vault").at("remotes").at(0).at("running").at("bytes_moved"), 5u);
    pass.finish("cancelled", "");
}

TEST_F(SyncPushTest, LosingAccessEndsTheSubscription) {
    const auto f = fixture();
    const auto user = reader(f);
    const auto session = sessionAs(user);
    (void)notifier->subscribe(session, f.vault);
    (void)after(1s, session);
    (void)ops::roles::unassignVaultRole(superUser, {.vault_id = f.vault, .subject = {.type = "user", .id = user->id}});
    const auto events = after(SyncNotifier::kRevalidateInterval + 1s, session);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].at("data"), (json{{"vault_id", f.vault}, {"subscribed", false}}));
    const auto pass = running(f, {});
    EXPECT_TRUE(after(5s, session).empty());
    pass.finish("cancelled", "");
}

TEST_F(SyncPushTest, FollowingEverythingTakesInVaultsThatComeLater) {
    const auto session = sessionAs(superUser);
    (void)notifier->subscribe(session, std::nullopt);
    (void)after(1s, session);
    const auto f = fixture();
    const auto events = after(SyncNotifier::kRevalidateInterval + 1s, session);
    EXPECT_TRUE(std::ranges::any_of(events, [&](const json& e) {
        return e.at("data").contains("vault") && e.at("data").at("vault").at("vault_id") == f.vault;
    }));
    session->close();
    (void)after(1s, session);
    EXPECT_EQ(notifier->sessionCount(), 0u) << "a closed session is forgotten";
}

TEST_F(SyncPushTest, ASignInThatEndedHearsNothingMoreThoughItsSocketIsOpen) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    const auto session = sessionAs(superUser);
    session->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>("not a real one");
    (void)notifier->subscribe(session, f.vault);
    const auto pass = running(f, {planned(f, "/a.txt")});
    EXPECT_EQ(after(1s, session).size(), 1u);
    auth::session::Manager().invalidate(session);   // sign-out, revocation and the idle sign-out end here
    EXPECT_FALSE(session->closing());
    pass.transfer(0).start();
    EXPECT_TRUE(after(1s, session).empty());
    EXPECT_EQ(notifier->sessionCount(), 0u);

    // Somebody else signs in on the same socket: what the first one followed isn't theirs.
    (void)notifier->subscribe(session, f.vault);
    session->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>("another");
    session->setAuthenticatedUser(outsider());
    EXPECT_TRUE(after(1s, session).empty());
    EXPECT_EQ(notifier->sessionCount(), 0u);
    pass.finish("cancelled", "");
}

TEST_F(SyncPushTest, AnIdentityCheckTurnedOnTakesTheNamesOutOfTheNextEvent) {
    const auto f = fixture();
    write(f, "/a.txt", "12345");
    const auto session = sessionAs(superUser);
    (void)notifier->subscribe(session, f.vault);
    const auto pass = running(f, {planned(f, "/a.txt")});
    pass.transfer(0).start();
    auto events = after(1s, session);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_NE(events[0].dump().find("a.txt"), std::string::npos);

    (void)ops::vault_identity::set(superUser, {.vault_id = f.vault, .required = true, .allow_s3 = false, .allow_shares = false});
    pass.transfer(0).sent(2);
    events = after(1s, session);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].dump().find("a.txt"), std::string::npos) << events[0].dump();
    EXPECT_TRUE(events[0].at("data").at("vault").at("names_hidden"));
    pass.finish("cancelled", "");
}

// The journal numbers a change of access once, for whoever comes first: the push's own poll, a client's fs.changes.list,
// the janitor. The push hears of it from each.
TEST_F(SyncPushTest, AChangeOfAccessIsHeardOfAtOnceWhoeverNumberedIt) {
    using db::query::fs::ChangeLog;
    const auto f = fixture();
    const auto& real = SyncNotifier::instance();   // the one ChangeNotifier sequences for
    real->reset();
    std::vector<json> heard;
    real->setDeliveryForTesting([&](const SessionPtr&, const json& event) { return heard.push_back(event), true; });
    const std::vector<std::function<void()>> numbering{
        [] { std::make_shared<protocols::ws::ChangeNotifier>()->tick(); }, [] { (void)ChangeLog::sequence(); }};
    for (const auto& number : numbering) {
        const auto user = reader(f);
        const auto session = sessionAs(user);
        (void)ChangeLog::sequence();   // what the fixture did
        (void)real->subscribe(session, f.vault);
        real->tick(now += 3s);
        heard.clear();
        (void)ops::roles::unassignVaultRole(superUser, {.vault_id = f.vault, .subject = {.type = "user", .id = user->id}});
        number();
        real->tick(now += 1s);
        ASSERT_EQ(heard.size(), 1u);
        EXPECT_EQ(heard[0].at("data"), (json{{"vault_id", f.vault}, {"subscribed", false}}));
        real->reset();
    }
    real->setDeliveryForTesting({});
}

}
