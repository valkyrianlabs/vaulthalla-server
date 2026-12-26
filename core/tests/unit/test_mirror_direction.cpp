// A mirror goes one way, from this server to its bucket (.claude/context/sync-direction.md): over vault_buckets.hpp's fakes,
// through `vh`, the console's payloads, notifications and the vault's own passes.
//  - every file is sent, and nothing here is ever replaced or removed for what is in the bucket;
//  - a change on one side is no conflict;
//  - mirrors from before 1.44 lose nothing until somebody has seen what would happen to their bucket.

#include "../helpers/vault_buckets.hpp"
#include "../helpers/web_session.hpp"

#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Policy.hpp"
#include "health/Catalog.hpp"
#include "ops/MirrorDirection.hpp"
#include "protocols/ws/handler/SyncProgress.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/upstream/Guard.hpp"
#include "sync/Parity.hpp"
#include "sync/events/Applier.hpp"
#include "sync/events/Ingest.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/S3Vault.hpp"

namespace vh::test_mirror_direction {

using namespace vh::test_buckets;
using Policy = sync::model::RemotePolicy;
using Hold = Policy::MirrorHold;
using WsSync = protocols::ws::handler::SyncProgress;
using EventKind = sync::events::Kind;

class MirrorDirectionTest : public VaultBucketsTest {
protected:
    void SetUp() override {
        VaultBucketsTest::SetUp();
        vault::model::setNewEncryptingLayoutForTesting(std::nullopt);
    }
    void TearDown() override {
        vault::model::setNewEncryptingLayoutForTesting(vault::model::StorageLayout::PathV0);
        VaultBucketsTest::TearDown();
    }

    static unsigned int key() {
        auto made = std::make_shared<vault::model::APIKey>(
            superUser->id, "md_key_" + tag(), vault::model::S3Provider::AWS, "AKIATESTACCESSKEY000",
            "secret-value-0000000000000000000000000", "us-east-1", "https://s3.example.com");
        return runtime::Deps::get().apiKeyManager->addAPIKey(made);
    }
    static Fixture bound(const uint32_t vault, const std::string& bucket) {
        Fixture f{.vault = vault, .name = db::query::vault::Vault::getVault(vault)->name,
                  .a = std::make_shared<VersionedBucket>(Versioning::Enabled, bucket), .b = nullptr, .bucketA = bucket,
                  .bucketB = bucket + "-b", .keyB = 0};
        buckets[bucket] = f.a;
        (void)f.engine();
        return f;
    }
    static std::pair<int, std::string> createdWithVh(const std::string& name, const std::string& bucket, const bool readable,
                                                     const std::string& more) {
        return cli("vault create " + name + " --s3 --api-key " + std::to_string(key()) + " --bucket " + bucket + more +
                   (readable ? " --no-encrypt --accept-overwrite-waiver" : ""));
    }
    static Fixture throughVh(const bool readable, const std::string& more = " --sync-strategy mirror") {
        const auto name = "md_cli_" + tag(), bucket = "md-" + tag();
        const auto [code, text] = createdWithVh(name, bucket, readable, more);
        EXPECT_EQ(code, 0) << text;
        return bound(db::query::vault::Vault::getVault(name, superUser->id)->id, bucket);
    }
    static Fixture throughTheConsole(const bool readable, const std::string& policy) {
        const auto bucket = "md-" + tag();
        json sync{{"strategy", "mirror"}};
        if (!policy.empty()) sync["conflict_policy"] = policy;
        const auto added = WsVaults::add({{"name", "md_ws_" + tag()}, {"type", "s3"}, {"api_key_id", key()},
                                          {"bucket", bucket}, {"encrypt_upstream", !readable}, {"accept_encryption_waiver", readable},
                                          {"sync", sync}}, test::parity::ws(superUser));
        return bound(added.at("vault").at("id").get<uint32_t>(), bucket);
    }

    static std::shared_ptr<Policy> stored(const Fixture& f) {
        return std::dynamic_pointer_cast<Policy>(db::query::sync::Policy::getSync(f.vault));
    }
    static std::shared_ptr<sync::model::Event> pass(const Fixture& f, const bool ok = true) {
        return VaultBucketsTest::pass(f, f.engine()->onlyRemote().row().name, ok);
    }
    // Two: the second finds both sides agreed.
    static void settle(const Fixture& f) {
        for (int i = 0; i < 2; ++i) (void)pass(f);
    }
    // As the vault was left by a server from before migration 210, and then the migration.
    static void upgradedFrom(const Fixture& f, const std::string& policy) {
        db::Transactions::exec("test_mirror_direction::upgrade", [&](pqxx::work& txn) {
            txn.exec("UPDATE rsync r SET strategy = 'mirror', conflict_policy = $2, mirror_hold = NULL FROM sync s "
                     "WHERE s.id = r.sync_id AND s.vault_id = $1", pqxx::params{f.vault, policy});
            std::ifstream in(std::filesystem::path(VH_PSQL_TEST_SCHEMAS_PATH) / "210_mirror_one_way.sql");
            std::string sql((std::istreambuf_iterator<char>(in)), {});
            const auto from = sql.find("UPDATE rsync"), to = sql.find(';', from);
            ASSERT_NE(from, std::string::npos);
            txn.exec(sql.substr(from, to - from));
        });
        f.engine()->sync = stored(f);
    }
    static std::string upstream(const Fixture& f, const std::string& objectKey) {
        const auto now = f.a->current(objectKey);
        return now && !now->delete_marker ? std::string(now->body.begin(), now->body.end()) : "(nothing)";
    }
    static bool inTheBucket(const Fixture& f, const std::string& objectKey) { return upstream(f, objectKey) != "(nothing)"; }
    static uint64_t puts(const Fixture& f) {
        uint64_t out = 0;
        for (const auto& r : f.a->requests()) out += r.op == VersionedBucket::Op::Put && !r.key.starts_with(".vaulthalla");
        return out;
    }
    static void quietly(const Fixture& f) { f.a->clearRequests(); }
    static void list(const Fixture& f) {
        (void)f.engine();
        const auto [code, text] = cli("vault sync reconcile " + f.id() + " --allow-list-scan");
        ASSERT_EQ(code, 0) << text;
    }
    static uint64_t conflicts(const Fixture& f) {
        return count("SELECT count(*) FROM sync_conflicts c JOIN files f ON f.fs_entry_id = c.file_id JOIN fs_entry e "
                     "ON e.id = f.fs_entry_id WHERE e.vault_id = $1", pqxx::params{f.vault});
    }
    static uint64_t trashed(const Fixture& f) {
        return count("SELECT count(*) FROM files_trashed WHERE vault_id = $1", pqxx::params{f.vault});
    }

    // Somebody else's tool, and the provider's notification of it with the pass that follows.
    static void theyPut(const Fixture& f, const std::string& objectKey, const std::string& text) {
        f.a->advance(60);
        (void)f.a->seed(objectKey, text);
    }
    static std::shared_ptr<sync::Cloud> notified(const Fixture& f, const EventKind kind, const std::string& objectKey) {
        static int64_t n = 0;
        ++n;
        const auto engine = f.engine();
        sync::events::UpstreamEvent e;
        const auto who = storage::upstream::identityFor(*engine->onlyRemote().apiKey(), f.bucketA);
        e.provider = who.provider;
        e.account_ref = who.account_ref.value_or("unresolved");
        e.bucket = f.bucketA;
        e.key = objectKey;
        e.kind = kind;
        e.event_name = kind == EventKind::Created ? "ObjectCreated:Put" : "ObjectRemoved:Delete";
        e.dedupe_key = "md-" + tag();
        e.sequencer = fmt::format("{:016X}", 0x70000000 + n);
        if (const auto now = f.a->current(objectKey); kind == EventKind::Created && now) {
            e.etag = now->etag.substr(1, now->etag.size() - 2);
            e.size = now->size();
        }
        e.event_time = std::time(nullptr) + n;
        e.event_time_ms = e.event_time * 1000;
        EXPECT_EQ(sync::events::ingest({e}, std::nullopt, f.vault, f.bucketA).inserted, 1u);

        std::shared_ptr<sync::Cloud> ran;
        const auto outcome = sync::events::Applier({
            .tryAcquirePass = [](uint32_t) { return true; }, .releasePass = [](uint32_t) {},
            .runScoped = [&](uint32_t, std::shared_ptr<sync::model::PassScope> scope) {
                ran = std::make_shared<sync::Cloud>(f.engine(), std::move(scope));
                (*ran)();
                return sync::Controller::ScopedResult::Started;
            }, .regularWaiting = [](uint32_t) { return false; }, .shouldStop = [] { return false; }}).applyVault(f.vault);
        EXPECT_EQ(outcome.failed, 0u);
        if (ran) {
            EXPECT_EQ(ran->event->status, sync::model::Event::Status::SUCCESS) << ran->event->error_message;
        }
        return ran;
    }
    static json review(const Fixture& f, const UserPtr& user = superUser) {
        (void)f.engine();
        return WsSync::mirrorReview({{"vault_id", f.vault}}, test::parity::ws(user));
    }
    static json confirm(const Fixture& f, const std::string& plan, const UserPtr& user = superUser) {
        (void)f.engine();
        return WsSync::mirrorConfirm({{"vault_id", f.vault}, {"plan", plan}}, test::parity::ws(user));
    }
};

// ---- every file is sent ---------------------------------------------------------------------------------------------------

TEST_F(MirrorDirectionTest, ANewMirrorSendsEveryFileHoweverItWasMade) {
    for (const bool console : {false, true})
        for (const bool readable : {false, true})
            for (const std::string policy : {"", "keep_local", "keep_newest", "ask"}) {   // older apps send one
                SCOPED_TRACE(std::string(console ? "console" : "vh") + (readable ? " readable " : " encrypted ") + policy);
                const auto f = console ? throughTheConsole(readable, policy)
                                       : throughVh(readable, " --sync-strategy mirror" +
                                                                 (policy.empty() ? "" : " --on-sync-conflict " + policy));
                EXPECT_EQ(stored(f)->conflict_policy, Policy::ConflictPolicy::KeepLocal);
                EXPECT_EQ(stored(f)->mirror_hold, Hold::None);
                write(f, "/new.txt", "just added");
                (void)pass(f);
                EXPECT_TRUE(inTheBucket(f, keyOf(f, "/new.txt")));
                EXPECT_EQ(read(f, "/new.txt"), "just added");
                const auto engine = f.engine();
                sync::parity::expire(engine->onlyRemote().ref());
                for (const auto& r : sync::parity::survey(*engine, engine->onlyRemote()).rows) EXPECT_TRUE(r.held);
            }
}

TEST_F(MirrorDirectionTest, ItHasNoConflictPolicyToChoose) {
    const auto [code, text] = createdWithVh("md_no_" + tag(), "md-" + tag(), false,
                                            " --sync-strategy mirror --on-sync-conflict keep_remote");
    EXPECT_NE(code, 0);
    EXPECT_NE(text.find("mirror has no conflict policy"), std::string::npos) << text;
    EXPECT_THROW((void)throughTheConsole(false, "keep_remote"), ops::Invalid);

    const auto f = throughVh(false);
    for (const std::string policy : {"keep_remote", "keep_newest", "ask"}) {
        (void)f.engine();
        const auto [no, why] = cli("vault sync set " + f.id() + " --on-sync-conflict " + policy);
        EXPECT_NE(no, 0) << policy;
        EXPECT_NE(why.find("mirror has no conflict policy"), std::string::npos) << why;
    }
    EXPECT_EQ(cli("vault sync set " + f.id() + " --on-sync-conflict keep_local --interval 10m").first, 0) << "nothing changes";
    const auto [_, info] = cli("vault sync info " + f.id());
    EXPECT_NE(info.find("Direction: this server to the bucket"), std::string::npos) << info;
    EXPECT_EQ(info.find("Conflict Policy"), std::string::npos) << info;

    // Another strategy takes both sides into account again.
    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy sync").first, 0);
    EXPECT_EQ(to_string(stored(f)->conflict_policy), config::Registry::get().vaults.s3.default_remote_conflict_policy);
}

// ---- what somebody else does in the bucket ----------------------------------------------------------------------------------

TEST_F(MirrorDirectionTest, NothingInTheBucketEverTouchesAFileHere) {
    for (const bool readable : {false, true})
        for (const bool events : {false, true}) {
            SCOPED_TRACE(std::string(readable ? "readable" : "encrypted") + (events ? ", notified" : ", listed"));
            const auto f = throughVh(readable);
            for (const std::string path : {"/kept.txt", "/over.txt", "/gone.txt"}) write(f, path, "ours: " + path);
            settle(f);
            const auto over = keyOf(f, "/over.txt"), gone = keyOf(f, "/gone.txt");
            const auto ours = upstream(f, over);

            theyPut(f, over, std::string(ours.size(), 'x'));   // as large as ours
            (void)f.a->seedDeleteMarker(gone);
            theyPut(f, "theirs.txt", "somebody else's");

            uint64_t putBack = 0, removed = 0;
            const auto add = [&](const std::shared_ptr<sync::model::Event>& e) {
                if (!e) return;
                putBack += e->bucket_put_back;
                removed += e->bucket_removed;
            };
            if (events) {
                for (const auto& [kind, object] : {std::pair{EventKind::Created, over}, std::pair{EventKind::Removed, gone},
                                                   std::pair{EventKind::Created, std::string("theirs.txt")}})
                    if (const auto ran = notified(f, kind, object)) add(ran->event);
            } else {
                list(f);
            }
            add(pass(f));

            for (const std::string path : {"/kept.txt", "/over.txt", "/gone.txt"}) EXPECT_EQ(read(f, path), "ours: " + path);
            EXPECT_FALSE(row(f, "/theirs.txt"));
            EXPECT_EQ(trashed(f), 0u);
            EXPECT_EQ(conflicts(f), 0u);
            EXPECT_NE(upstream(f, over), std::string(ours.size(), 'x'));
            EXPECT_TRUE(inTheBucket(f, gone));
            EXPECT_EQ(putBack, 2u);
            // An encrypting vault's bucket may hold anything beside its own objects: that is never deleted.
            EXPECT_EQ(inTheBucket(f, "theirs.txt"), !readable);
            EXPECT_EQ(removed, readable ? 1u : 0u);

            quietly(f);
            add(pass(f));
            EXPECT_EQ(puts(f), 0u) << "once";
            const auto seen = db::query::sync::Event::bucketChanges(f.engine()->onlyRemote().ref());
            EXPECT_EQ(seen.put_back, 2u);
            EXPECT_EQ(seen.removed, readable ? 1u : 0u);
            EXPECT_EQ(seen.held, 0u);
            EXPECT_TRUE(seen.last_at);
        }
}

TEST_F(MirrorDirectionTest, AChangeHereIsSentAndIsNoConflict) {
    for (const bool readable : {false, true}) {
        SCOPED_TRACE(readable ? "readable" : "encrypted");
        const auto f = throughVh(readable);
        write(f, "/a.txt", "first");
        settle(f);
        const auto before = upstream(f, keyOf(f, "/a.txt"));
        write(f, "/a.txt", "second");
        const auto e = pass(f);
        EXPECT_NE(upstream(f, keyOf(f, "/a.txt")), before);
        EXPECT_EQ(e->bucket_put_back, 0u);

        // Both at once: this server's.
        write(f, "/a.txt", "third");
        theyPut(f, keyOf(f, "/a.txt"), "theirs");
        list(f);
        EXPECT_EQ(pass(f)->bucket_put_back, 1u);
        EXPECT_NE(upstream(f, keyOf(f, "/a.txt")), "theirs");
        EXPECT_EQ(read(f, "/a.txt"), "third");
        EXPECT_EQ(conflicts(f), 0u);
    }
}

TEST_F(MirrorDirectionTest, OurOwnUploadComingBackAsANotificationSendsNothing) {
    const auto f = throughVh(false);
    write(f, "/a.txt", "ours");
    settle(f);
    quietly(f);
    if (const auto ran = notified(f, EventKind::Created, keyOf(f, "/a.txt"))) {
        EXPECT_EQ(ran->event->bucket_put_back, 0u);
    }
    EXPECT_EQ(puts(f), 0u);
}

// A vault that was a cache has files that are only in the bucket. Without their object there is nothing to send, and what is
// there now isn't theirs.
TEST_F(MirrorDirectionTest, AFileThatIsntOnDiskIsNeverReplacedByWhatIsInTheBucket) {
    const auto f = throughVh(false, " --sync-strategy cache");
    write(f, "/freed.txt", "ours");
    write(f, "/other.txt", "other");
    settle(f);
    evict(f, "/freed.txt");
    const auto [code, text] = cli("vault sync set " + f.id() + " --sync-strategy mirror");
    ASSERT_EQ(code, 0) << text;
    const auto object = keyOf(f, "/freed.txt");
    theyPut(f, object, "theirs");
    list(f);
    write(f, "/other.txt", "other, again");
    (void)pass(f);
    EXPECT_TRUE(row(f, "/freed.txt"));
    EXPECT_EQ(upstream(f, object), "theirs") << "the bucket's older versions may still have it";
    EXPECT_EQ(conflicts(f), 0u);
    EXPECT_EQ(trashed(f), 0u);
    EXPECT_TRUE(inTheBucket(f, keyOf(f, "/other.txt"))) << "one lost file holds nothing else up";
}

// ---- mirrors from before 1.44 -----------------------------------------------------------------------------------------------

TEST_F(MirrorDirectionTest, KeepLocalStaysAsItIs) {
    for (const bool readable : {false, true}) {
        SCOPED_TRACE(readable ? "readable" : "encrypted");
        const auto f = throughVh(readable, " --sync-strategy sync --on-sync-conflict keep_local");
        write(f, "/a.txt", "ours");
        settle(f);
        upgradedFrom(f, "keep_local");
        EXPECT_EQ(stored(f)->mirror_hold, Hold::None);
        quietly(f);
        const auto e = pass(f);
        EXPECT_EQ(puts(f), 0u);
        EXPECT_EQ(e->num_ops_total, 0u);
        EXPECT_TRUE(review(f).at("hold").is_null());
        EXPECT_NE(cli("vault sync mirror " + f.id()).second.find("waits for nothing"), std::string::npos);
    }
}

TEST_F(MirrorDirectionTest, OneThatAskedSendsItsFilesAndLeavesTheRestUntilConfirmed) {
    for (const std::string was : {"ask", "keep_newest"}) {
        SCOPED_TRACE(was);
        const auto f = throughVh(true, " --sync-strategy sync --on-sync-conflict keep_local");
        for (const std::string path : {"/a.txt", "/b.txt"}) write(f, path, "ours: " + path);
        settle(f);
        upgradedFrom(f, was);
        ASSERT_EQ(stored(f)->mirror_hold, Hold::Bucket);
        write(f, "/new.txt", "never sent before");
        write(f, "/b.txt", "ours, changed");
        theyPut(f, "a.txt", "theirs");
        theyPut(f, "only-there.txt", "theirs alone");
        list(f);
        const auto e = pass(f);
        EXPECT_EQ(e->bucket_held, 2u);
        EXPECT_EQ(upstream(f, "new.txt"), "never sent before");
        EXPECT_EQ(upstream(f, "b.txt"), "ours, changed") << "the object there was this server's";
        EXPECT_EQ(upstream(f, "a.txt"), "theirs");
        EXPECT_EQ(upstream(f, "only-there.txt"), "theirs alone");
        EXPECT_EQ(read(f, "/a.txt"), "ours: /a.txt");
        EXPECT_FALSE(row(f, "/only-there.txt"));
        EXPECT_EQ(conflicts(f), 0u);
        EXPECT_EQ(stored(f)->mirror_hold, Hold::Bucket) << "it doesn't go away by itself";

        // Said where people look.
        const auto waiting = db::query::sync::Policy::mirrorsWaiting();
        ASSERT_TRUE(std::ranges::any_of(waiting, [&](const auto& w) { return w.vault_id == f.vault && w.hold == "bucket"; }));
        stats::model::DashboardCardSummary card;
        stats::model::addMirrorUnconfirmedFinding(card, waiting);
        ASSERT_EQ(card.warnings.size(), 1u);
        EXPECT_TRUE(health::findClass(card.warnings[0].code));
        EXPECT_NE(cli("status").second.find("vh vault sync mirror <vault>"), std::string::npos);

        const auto shown = review(f);
        EXPECT_EQ(shown.at("hold"), "bucket");
        EXPECT_EQ(shown.at("was"), was);
        EXPECT_EQ(shown.at("deletes").at("files"), 1);
        EXPECT_EQ(shown.at("deletes").at("first").at(0).at("path"), "/only-there.txt");
        EXPECT_EQ(shown.at("replaces").at("first").at(0).at("path"), "/a.txt");
        EXPECT_EQ(shown.at("sends").at("files"), 0);
        const auto [code, text] = cli("vault sync mirror " + f.id());
        EXPECT_EQ(code, 0) << text;
        EXPECT_NE(text.find("--confirm " + shown.at("plan").get<std::string>()), std::string::npos) << text;
        EXPECT_NE(text.find("/only-there.txt"), std::string::npos) << text;

        // Only what somebody saw.
        theyPut(f, "later.txt", "theirs too");
        list(f);
        try {
            (void)confirm(f, shown.at("plan"));
            ADD_FAILURE() << "the list had changed";
        } catch (const ops::Refused& refused) {
            EXPECT_EQ(refused.code, "mirror_plan_changed");
        }
        (void)pass(f);
        EXPECT_TRUE(inTheBucket(f, "later.txt"));

        const auto again = review(f);
        ASSERT_EQ(again.at("deletes").at("files"), 2);
        EXPECT_TRUE(confirm(f, again.at("plan")).at("hold").is_null());
        EXPECT_EQ(audited("vault.sync.mirror.confirm", f), 1u);
        EXPECT_EQ(stored(f)->conflict_policy, Policy::ConflictPolicy::KeepLocal);
        const auto done = pass(f);
        EXPECT_EQ(done->bucket_removed, 2u);
        EXPECT_EQ(done->bucket_put_back, 1u);
        EXPECT_FALSE(inTheBucket(f, "only-there.txt"));
        EXPECT_FALSE(inTheBucket(f, "later.txt"));
        EXPECT_EQ(upstream(f, "a.txt"), "ours: /a.txt");
    }
}

TEST_F(MirrorDirectionTest, OneWhoseBucketWasInChargeIsntTurnedRound) {
    for (const bool readable : {false, true}) {
        SCOPED_TRACE(readable ? "readable" : "encrypted");
        const auto f = throughVh(readable, " --sync-strategy sync --on-sync-conflict keep_local");
        for (const std::string path : {"/a.txt", "/b.txt", "/c.txt"}) write(f, path, "ours: " + path);
        settle(f);
        upgradedFrom(f, "keep_remote");
        ASSERT_EQ(stored(f)->mirror_hold, Hold::Both);
        const auto a = keyOf(f, "/a.txt"), b = keyOf(f, "/b.txt"), c = keyOf(f, "/c.txt");
        const auto before = upstream(f, c);
        theyPut(f, a, "theirs");
        (void)f.a->seedDeleteMarker(b);
        write(f, "/c.txt", "ours, changed");
        write(f, "/new.txt", "ours, new");
        if (readable) theyPut(f, "theirs.txt", "theirs, new");
        list(f);
        quietly(f);
        for (int i = 0; i < 2; ++i) (void)pass(f);
        EXPECT_EQ(puts(f), 0u);
        for (const std::string path : {"/a.txt", "/b.txt"}) EXPECT_EQ(read(f, path), "ours: " + path);
        EXPECT_EQ(read(f, "/c.txt"), "ours, changed");
        EXPECT_EQ(read(f, "/new.txt"), "ours, new");
        EXPECT_EQ(trashed(f), 0u);
        EXPECT_EQ(upstream(f, a), "theirs");
        EXPECT_EQ(upstream(f, c), before);
        if (readable) {
            EXPECT_EQ(read(f, "/theirs.txt"), "theirs, new") << "what it always did, and nothing is lost by it";
        }

        const auto shown = review(f);
        EXPECT_EQ(shown.at("was"), "keep_remote");
        EXPECT_EQ(shown.at("replaces").at("files"), 2);
        EXPECT_EQ(shown.at("sends").at("files"), 2);
        EXPECT_EQ(shown.at("deletes").at("files"), 0);
        (void)confirm(f, shown.at("plan"));
        (void)pass(f);
        EXPECT_NE(upstream(f, a), "theirs");
        for (const std::string path : {"/a.txt", "/b.txt", "/c.txt", "/new.txt"})
            EXPECT_TRUE(inTheBucket(f, keyOf(f, path))) << path;
    }
}

// Nothing in an encrypting vault's bucket is deleted but what its files leave, so there is mostly nothing to confirm.
TEST_F(MirrorDirectionTest, AnEncryptingOneWithNothingToConfirmStopsWaitingByItself) {
    const auto f = throughVh(false, " --sync-strategy sync --on-sync-conflict keep_local");
    write(f, "/a.txt", "ours");
    settle(f);
    upgradedFrom(f, "ask");
    write(f, "/new.txt", "never sent before");
    theyPut(f, keyOf(f, "/a.txt"), "theirs");
    list(f);
    EXPECT_EQ(pass(f)->bucket_held, 1u);
    EXPECT_TRUE(inTheBucket(f, keyOf(f, "/new.txt")));
    ASSERT_EQ(stored(f)->mirror_hold, Hold::Bucket) << "that one has something to say";
    (void)confirm(f, review(f).at("plan"));
    settle(f);

    upgradedFrom(f, "ask");
    ASSERT_EQ(stored(f)->mirror_hold, Hold::Bucket);
    EXPECT_EQ(pass(f)->bucket_held, 0u);
    EXPECT_EQ(stored(f)->mirror_hold, Hold::None);
    EXPECT_EQ(f.engine()->remote_policy()->mirror_hold, Hold::None);
}

// ---- becoming a mirror ------------------------------------------------------------------------------------------------------

TEST_F(MirrorDirectionTest, BecomingOneOverABucketWithSomethingElseInItWaits) {
    const auto f = throughVh(true, " --sync-strategy sync --on-sync-conflict keep_local");
    write(f, "/a.txt", "ours");
    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy mirror").first, 0);
    EXPECT_EQ(stored(f)->mirror_hold, Hold::Bucket) << "nobody has listed the bucket yet";
    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy sync").first, 0);
    settle(f);
    list(f);
    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy mirror").first, 0);
    EXPECT_EQ(stored(f)->mirror_hold, Hold::None) << "there is nothing to ask about";

    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy sync").first, 0);
    theyPut(f, "theirs.txt", "theirs");
    list(f);
    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy mirror").first, 0);
    EXPECT_EQ(stored(f)->mirror_hold, Hold::Bucket);
    (void)pass(f);
    EXPECT_TRUE(inTheBucket(f, "theirs.txt"));
    EXPECT_NE(cli("vault sync mirror " + f.id()).second.find("/theirs.txt"), std::string::npos);
    // Not at the same time as another change of the settings.
    ASSERT_EQ(cli("vault sync set " + f.id() + " --interval 20m").first, 0);
    EXPECT_EQ(stored(f)->mirror_hold, Hold::Bucket);
    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy sync").first, 0);
    EXPECT_EQ(stored(f)->mirror_hold, Hold::None);
    EXPECT_TRUE(row(f, "/a.txt"));
}

TEST_F(MirrorDirectionTest, ConfirmingTakesTheRightToChangeTheVault) {
    const auto f = throughVh(true, " --sync-strategy sync --on-sync-conflict keep_local");
    write(f, "/a.txt", "ours");
    settle(f);
    upgradedFrom(f, "ask");
    theyPut(f, "theirs.txt", "theirs");
    list(f);
    const auto plan = review(f).at("plan").get<std::string>();
    const auto someone = test::web::newUser("unprivileged");
    EXPECT_THROW((void)review(f, someone), ops::Denied);
    EXPECT_THROW((void)confirm(f, plan, someone), ops::Denied);
    EXPECT_NE(cli("vault sync mirror " + f.id(), someone).first, 0);
    EXPECT_EQ(stored(f)->mirror_hold, Hold::Bucket);
    EXPECT_THROW((void)confirm(f, "", superUser), ops::Refused);
    EXPECT_THROW((void)WsSync::mirrorConfirm({{"vault_id", f.vault}}, test::parity::ws(superUser)), ops::Invalid);

    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy cache").first, 0);
    EXPECT_THROW((void)review(f), ops::Invalid) << "only a mirror";
}

}
