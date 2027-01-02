// An encrypted bucket that isn't the one the vault knew any more (.claude/context/bucket-rule.md): the vault's objects are gone
// and its manifest root with them. Nothing goes up into it, nothing is removed here, and what only it had is named before anybody
// decides. Objects that are missing beside the root are damage and are put back.

#include "../helpers/local_space.hpp"

#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/Manifest.hpp"
#include "ops/BucketRule.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/SyncStatus.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "sync/model/Scope.hpp"

#include <vl/keykit/kev1.hpp>
#include <vl/keykit/seed.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>

namespace vh::test_encrypted_bucket {

using namespace vh::test_local_space;
using Rule = db::query::sync::BucketRule;
using Status = sync::model::Event::Status;
using Index = db::query::sync::RemoteObjectIndex;
const std::string kRoot(vl::vaultfmt::manifest::kRootKey), kHint(vl::vaultfmt::manifest::kLayoutKey);

class EncryptedBucketTest : public LocalSpaceTest {
protected:
    // How a provider publishes the root: with conditions, or by the order of its versions.
    static Fixture vault(const std::vector<std::string>& files, const bool versionLog = false) {
        const auto f = fixture();
        if (versionLog) {
            f.a->conditionalPuts = VersionedBucket::ConditionalPuts::Reject501;
            sql("UPDATE vault_remote SET manifest_publish = 'version_log', bucket_probe = '{}' WHERE vault_id = $1", {f.vault});
        }
        folders(f, files);
        for (const auto& path : files) write(f, path, "content of " + path);
        (void)pass(f, "aws");
        strategy(f, "cache");
        return f;
    }
    // Leaves nothing, or for each object a delete marker over its versions, as emptying a versioned bucket does.
    static void empty(VersionedBucket& bucket, const bool forGood = true, const std::string& prefix = "") {
        for (const auto& key : bucket.keys()) {
            if (!key.starts_with(prefix)) continue;
            if (!forGood) (void)bucket.seedDeleteMarker(key);
            else for (const auto& v : bucket.history(key)) (void)bucket.purgeVersion(key, v.version_id);
        }
    }
    static std::vector<std::string> shown(const VersionedBucket& bucket) {
        auto out = bucket.keys();
        std::erase_if(out, [&](const std::string& key) { return !bucket.current(key); });
        return out;
    }
    static vault::model::RemoteRef refOf(const Fixture& f, const std::string& remote = "aws") {
        return f.engine()->s3Vault()->refOf(f.remote(remote));
    }
    static void expectStopped(const Fixture& f, const std::string& what) {
        const auto before = shown(*f.a);
        const auto e = pass(f, "aws", false);
        EXPECT_EQ(e->status, Status::STALLED) << what;
        EXPECT_NE(e->stall_reason.find("isn't the bucket this vault knew"), std::string::npos) << what << ": " << e->stall_reason;
        EXPECT_TRUE(Rule::bucket(refOf(f)).stopped_at) << what;
        EXPECT_EQ(shown(*f.a), before) << what << ": something was written into it";
    }
    static std::vector<std::string> lost(const Fixture& f) {
        std::vector<std::string> out;
        for (const auto& l : Settings::lost(f.vault)) out.push_back(l.path.string());
        return out;
    }
    static std::string there(const Fixture& f, const std::string& path) {
        return f.a->current(keyOf(f, path)) ? "there" : "-";
    }
};

TEST_F(EncryptedBucketTest, AnEmptiedOneTakesNothingAwayAndStopsTheSync) {
    for (const bool versionLog : {false, true})
        for (const bool forGood : {true, false}) {
            SCOPED_TRACE(std::string(versionLog ? "version log, " : "conditions, ") + (forGood ? "purged" : "delete markers"));
            const auto f = vault({"/d/here.txt", "/d/cloud.txt", "/empty.txt"}, versionLog);
            ASSERT_EQ(freeOne(f, "/d/cloud.txt"), "");
            const auto epoch = *db::query::sync::Manifest::state(refOf(f)).epoch;
            empty(*f.a, forGood);
            write(f, "/new.txt", "new");
            f.a->clearRequests();

            expectStopped(f, "the first pass after it");
            EXPECT_TRUE(shown(*f.a).empty());
            EXPECT_EQ(lost(f), std::vector<std::string>{"/d/cloud.txt"}) << "it was in the bucket alone";
            EXPECT_EQ(read(f, "/d/here.txt"), "content of /d/here.txt");
            ASSERT_TRUE(row(f, "/d/cloud.txt"));
            f.a->clearRequests();
            expectStopped(f, "the next one");
            EXPECT_TRUE(f.a->requests().empty()) << "and it asks the bucket nothing";

            // Said before anybody decides, in the console's answer and on the command line.
            const auto s = ops::bucket_rule::toJson(ops::bucket_rule::get(superUser, f.vault));
            EXPECT_FALSE(s.at("readable").get<bool>());
            EXPECT_FALSE(s.at("stopped_at").is_null());
            EXPECT_EQ(s.at("lost").at("files"), 1);
            EXPECT_EQ(s.at("lost").at("first").at(0).at("path"), "/d/cloud.txt");
            EXPECT_EQ(s.at("to_send").at("files"), 3);
            const auto [code, text] = cli("vault sync bucket " + f.id());
            EXPECT_EQ(code, 0) << text;
            const auto says = text.find("LOST: 1 file(s)"), names = text.find("/d/cloud.txt"), offers = text.find("--upload-again");
            EXPECT_LT(says, names) << text;
            EXPECT_LT(names, offers) << text;

            EXPECT_EQ(cli("vault sync bucket " + f.id() + " --upload-again").first, 0);
            (void)pass(f, "aws");
            EXPECT_EQ(there(f, "/d/here.txt") + there(f, "/new.txt") + there(f, "/d/cloud.txt"), "therethere-");
            EXPECT_TRUE(f.a->current(kRoot));
            EXPECT_TRUE(f.a->current(kHint)) << "without it a recovery has to be told which vault this is";
            EXPECT_EQ(lost(f), std::vector<std::string>{"/d/cloud.txt"}) << "sending everything again doesn't bring it back";
            EXPECT_GT(*db::query::sync::Manifest::state(refOf(f)).epoch, epoch) << "another server would refuse a chain that begins anew";
            (void)pass(f, "aws");
            EXPECT_FALSE(Rule::bucket(refOf(f)).stopped_at);
            EXPECT_NE(cli("vault sync bucket " + f.id() + " --upload-again").first, 0) << "nothing is stopped any more";
        }
}

// Without its own pass's look nothing may make the bucket look like the vault's again: there'd be no telling afterwards. Where the
// provider checks conditions, a part of the index may arrive before the root is refused; without a root it belongs to nothing.
TEST_F(EncryptedBucketTest, NothingMarksItAsTheVaults) {
    for (const bool versionLog : {false, true})
        for (const bool forGood : {true, false}) {
            SCOPED_TRACE(std::string(versionLog ? "version log, " : "conditions, ") + (forGood ? "purged" : "delete markers"));
            const auto f = vault({"/a.txt"}, versionLog);
            empty(*f.a, forGood);
            write(f, "/b.txt", "b");
            const auto marks = [&] {
                auto out = shown(*f.a);
                if (!versionLog) std::erase_if(out, [](const auto& key) { return key.starts_with(".vaulthalla/seg/"); });
                return out;
            };
            const auto engine = f.engine();   // as after a restart: it remembers nothing of its last root
            const auto& remote = engine->onlyRemote();
            remote.publishRemoteIndexManifest();
            remote.publishRemoteIndexManifestWithRetry();
            remote.requestManifestPublish();
            remote.publishPendingRemoteIndexManifest();
            remote.applyRemoteIndexMutation({});
            EXPECT_EQ(marks(), std::vector<std::string>{});
            (void)cli("vault sync reconcile " + f.id() + " --allow-list-scan");
            EXPECT_EQ(marks(), std::vector<std::string>{});
            expectStopped(f, "though the index was read from the bucket before");
        }
}

// The same while the server goes on publishing, from what it remembers of its last root. A provider that checks conditions refuses
// the root itself; what was written before that names nothing.
TEST_F(EncryptedBucketTest, EmptiedBetweenTwoPublishesItGetsNoRootEither) {
    for (const bool versionLog : {false, true}) {
        SCOPED_TRACE(versionLog ? "version log" : "conditions");
        const auto f = vault({"/a.txt"}, versionLog);
        const auto engine = f.engine();
        const auto& remote = engine->onlyRemote();
        write(f, "/b.txt", "b");
        (*std::make_shared<sync::Cloud>(engine, remote))();
        remote.publishRemoteIndexManifest();
        empty(*f.a);
        for (int i = 0; i < 2; ++i) {
            try {
                remote.publishRemoteIndexManifest();
            } catch (const std::exception&) {
            }
            EXPECT_FALSE(f.a->current(kRoot));
        }
        (*std::make_shared<sync::Cloud>(engine, remote))();
        EXPECT_TRUE(Rule::bucket(refOf(f)).stopped_at);
        f.a->clearRequests();
        remote.publishRemoteIndexManifest();
        EXPECT_TRUE(f.a->requests().empty()) << "a stopped one isn't even asked";
        EXPECT_FALSE(f.a->current(kRoot));
        EXPECT_FALSE(f.a->current(engine->objectKeyOf(*row(f, "/a.txt"))));
    }
}

TEST_F(EncryptedBucketTest, OnlyWhatVaulthallaKeepsThereIsGone) {
    const auto f = vault({"/a.txt", "/cloud.txt"});
    vault::envelopes::setStoreFactoryForTesting([bucket = f.a](const vault::model::RemoteRef&) {
        return std::make_shared<storage::s3::ManifestStore>(bucket, vl::vaultfmt::manifest::WriteCapability::Conditional);
    });
    ASSERT_EQ(freeOne(f, "/cloud.txt"), "");
    (void)ops::recovery_recipients::add(superUser, {.vault_id = f.vault,
                                                    .public_key = crypto::util::b64_encode(
                                                        vl::keykit::RecoverySeed::generate().x25519PublicKey()),
                                                    .label = "Recovery kit"},
                                        ops::vault_keys::Channel::Cli);
    (void)pass(f, "aws");
    const auto envelopes = [&] {
        return std::ranges::count_if(f.a->keys(), [](const auto& k) { return k.starts_with(vl::keykit::kev1::kObjectPrefix); });
    };
    ASSERT_EQ(envelopes(), 1);
    const auto body = f.a->current(keyOf(f, "/a.txt"))->version_id;
    empty(*f.a, true, ".vaulthalla/");
    (void)pass(f, "aws");
    EXPECT_FALSE(Rule::bucket(refOf(f)).stopped_at);
    EXPECT_EQ(f.a->current(keyOf(f, "/a.txt"))->version_id, body) << "nothing is sent again";
    EXPECT_TRUE(f.a->current(kRoot));
    EXPECT_TRUE(f.a->current(kHint));
    EXPECT_EQ(envelopes(), 1) << "the recovery kit opens the bucket again";
    EXPECT_TRUE(lost(f).empty());
    EXPECT_EQ(read(f, "/cloud.txt"), "content of /cloud.txt");
}

TEST_F(EncryptedBucketTest, AnotherVaultsBucketIsLeftAlone) {
    const auto f = vault({"/a.txt"});
    empty(*f.a);
    (void)f.a->seed(kRoot, "another vault's root");
    EXPECT_EQ(pass(f, "aws", false)->status, Status::STALLED);
    EXPECT_TRUE(Rule::bucket(refOf(f)).stopped_at);
    EXPECT_EQ(cli("vault sync bucket " + f.id() + " --upload-again").first, 0);
    const auto e = pass(f, "aws", false);
    EXPECT_EQ(e->status, Status::STALLED);
    EXPECT_NE(e->stall_reason.find("another vault's bucket"), std::string::npos) << e->stall_reason;
    EXPECT_EQ(shown(*f.a), std::vector<std::string>{kRoot});
    EXPECT_EQ(f.a->history(kRoot).size(), 1u);
}

// The provider kept versions, or there was another copy of the bucket: what is back is taken as it is.
TEST_F(EncryptedBucketTest, WhatIsPutBackThereIsFoundAndNotSentAgain) {
    const auto f = vault({"/a.txt", "/cloud.txt"});
    ASSERT_EQ(freeOne(f, "/cloud.txt"), "");
    std::map<std::string, std::vector<uint8_t>> copy;
    for (const auto& key : f.a->keys()) copy[key] = f.a->current(key)->body;
    empty(*f.a);
    expectStopped(f, "emptied");
    for (const auto& [key, body] : copy) (void)f.a->seed(key, body);
    EXPECT_EQ(cli("vault sync bucket " + f.id() + " --upload-again").first, 0);
    f.a->clearRequests();
    (void)pass(f, "aws");
    for (const auto& r : f.a->requests()) EXPECT_FALSE(r.op == VersionedBucket::Op::Put && r.key.starts_with("o/")) << r.key;
    EXPECT_TRUE(lost(f).empty());
    EXPECT_EQ(read(f, "/cloud.txt"), "content of /cloud.txt");
}

TEST_F(EncryptedBucketTest, AnEventAboutItStopsTheSyncToo) {
    const auto f = vault({"/a.txt", "/b.txt", "/cloud.txt"});
    ASSERT_EQ(freeOne(f, "/cloud.txt"), "");
    const auto key = keyOf(f, "/a.txt");
    const auto event = [&] {
        Index::deleteEventKey(refOf(f), key, std::nullopt);
        auto scope = std::make_shared<sync::model::PassScope>();
        const std::u8string named(reinterpret_cast<const char8_t*>(("/" + key).c_str()));
        scope->keys.insert(named);
        scope->removed.insert(named);
        const auto task = std::make_shared<sync::Cloud>(f.engine(), scope);
        (*task)();
        return task->event;
    };
    // The object alone: damage.
    ASSERT_TRUE(f.a->purgeVersion(key, f.a->current(key)->version_id));
    EXPECT_EQ(event()->status, Status::SUCCESS);
    EXPECT_EQ(there(f, "/a.txt"), "there");
    empty(*f.a);
    EXPECT_EQ(event()->status, Status::STALLED);
    EXPECT_TRUE(shown(*f.a).empty());
    EXPECT_EQ(lost(f), std::vector<std::string>{"/cloud.txt"});
    expectStopped(f, "the regular pass");
}

TEST_F(EncryptedBucketTest, WhereAListCostsTooMuchNothingIsWrittenEither) {
    const auto f = vault({"/a.txt"});
    empty(*f.a);
    f.engine()->remote_policy()->s3_request_budget.max_list_requests = 0;
    const auto e = pass(f, "aws", false);
    EXPECT_EQ(e->status, Status::STALLED);
    EXPECT_NE(e->stall_reason.find("may use 0"), std::string::npos) << e->stall_reason;
    EXPECT_TRUE(shown(*f.a).empty());
    EXPECT_FALSE(Rule::bucket(refOf(f)).stopped_at) << "nobody knows yet";
}

// Many objects gone while the root is there: they are put back, and the Sync page says how many.
TEST_F(EncryptedBucketTest, ManyMissingObjectsArePutBackAndShown) {
    std::vector<std::string> files;
    for (int i = 0; i < 12; ++i) files.push_back("/" + std::to_string(i) + ".txt");
    const auto shown = [](const Fixture& f, const std::string& remote) {
        const auto parity = ops::sync_status::parity(superUser, f.vault, {});  // GCC 14: a loop doesn't keep it
        for (const auto& r : parity.at("remotes"))
            if (r.at("name") == remote) return r.at("bucket_changes").at("put_back").get<int>();
        return -1;
    };
    const auto lose = [&](const Fixture& f, const std::string& remote) {
        for (int i = 0; i < 10; ++i)
            ASSERT_TRUE(f.a->purgeVersion(keyOf(f, files[i]), f.a->current(keyOf(f, files[i]))->version_id));
        (void)f.engine();
        EXPECT_EQ(cli("vault sync reconcile " + f.id() + " --allow-list-scan" + remote).first, 0);
        (void)pass(f, "aws");
        for (const auto& path : files) EXPECT_EQ(there(f, path), "there") << path;
        EXPECT_FALSE(Rule::bucket(refOf(f)).stopped_at);
        EXPECT_EQ(shown(f, "aws"), 10);
    };
    lose(vault(files), "");
    lose(two(files), " --remote aws");
}

TEST_F(EncryptedBucketTest, WhatWasSentBeforeAKillIsNotSentAgain) {
    const auto f = vault({"/a.txt", "/b.txt"});
    const auto sent = [&] { return f.a->history(keyOf(f, "/b.txt")).size(); };
    ASSERT_EQ(sent(), 1u);
    sql("DELETE FROM remote_object_index WHERE vault_id = $1 AND object_key = $2", {std::to_string(f.vault), keyOf(f, "/b.txt")});
    sql("UPDATE remote_object_index SET indexed_at = indexed_at - INTERVAL '1 minute' WHERE vault_id = $1", {f.vault});
    const auto e = pass(f, "aws");
    EXPECT_EQ(sent(), 1u);
    EXPECT_EQ(e->bucket_put_back, 0u) << "nobody changed anything in the bucket";
    EXPECT_EQ(e->num_ops_total, 0u);
    const auto row = Index::getFile(refOf(f), keyOf(f, "/b.txt"));
    ASSERT_TRUE(row);
    EXPECT_FALSE(row->encryption_iv.empty()) << "the index says which content it is";
}

// Leaving the bucket has to work as well: its files are here, or named as lost, and the recovery kit still opens the vault.
TEST_F(EncryptedBucketTest, TheVaultCanLeaveIt) {
    const auto f = vault({"/a.txt", "/cloud.txt", "/there.txt"});
    vault::envelopes::setStoreFactoryForTesting([bucket = f.a](const vault::model::RemoteRef&) {
        return std::make_shared<storage::s3::ManifestStore>(bucket, vl::vaultfmt::manifest::WriteCapability::Conditional);
    });
    (void)ops::recovery_recipients::add(superUser, {.vault_id = f.vault,
                                                    .public_key = crypto::util::b64_encode(
                                                        vl::keykit::RecoverySeed::generate().x25519PublicKey()),
                                                    .label = "Recovery kit"},
                                        ops::vault_keys::Channel::Cli);
    (void)pass(f, "aws");
    ASSERT_EQ(freeOne(f, "/cloud.txt"), "");
    ASSERT_EQ(freeOne(f, "/there.txt"), "");
    const auto key = keyOf(f, "/there.txt");
    const auto body = f.a->current(key)->body;
    empty(*f.a);
    (void)f.a->seed(key, body);
    ASSERT_EQ(pass(f, "aws", false)->status, Status::STALLED);
    EXPECT_EQ(lost(f), std::vector<std::string>{"/cloud.txt"});

    const auto detach = "vault remote detach " + f.id() + " --confirm " + f.name;
    const auto [refused, why] = cli(detach);
    EXPECT_NE(refused, 0);
    EXPECT_NE(why.find("1 file(s) of vault"), std::string::npos) << why;
    ASSERT_TRUE(row(f, "/there.txt"));
    EXPECT_EQ(cli("fs rm " + f.id() + " /there.txt").first, 0);

    const auto [code, text] = cli(detach);
    ASSERT_EQ(code, 0) << text;
    f.a->clearRequests();
    const auto run = removal(f);
    EXPECT_EQ(run.state, vault::remote::detach::State::Done) << run.error.value_or("");
    EXPECT_TRUE(f.a->requests().empty());
    const auto now = db::query::vault::Vault::getVault(f.vault);
    EXPECT_EQ(now->type, vault::model::VaultType::Local);
    EXPECT_TRUE(row(f, "/a.txt"));
    EXPECT_FALSE(row(f, "/cloud.txt"));
    EXPECT_EQ(count("SELECT count(*) FROM vault_key_envelope WHERE vault_id = $1 AND envelope IS NOT NULL", {f.vault}), 1u);
    const auto status = cli("vault remote status " + f.id()).second;
    EXPECT_NE(status.find("1 file(s) that only the bucket had"), std::string::npos) << status;
    EXPECT_NE(status.find("/cloud.txt"), std::string::npos) << status;
}

// The other bucket has everything: only the emptied one stops, nothing is lost, and it can be filled again.
TEST_F(EncryptedBucketTest, OfSeveralOnlyTheEmptiedOneStops) {
    const auto f = two({"/a.txt", "/cloud.txt"});
    ASSERT_EQ(freeOne(f, "/cloud.txt"), "");
    empty(*f.a);
    expectStopped(f, "emptied");
    EXPECT_TRUE(lost(f).empty());
    write(f, "/new.txt", "new");
    (void)pass(f, "b2");
    EXPECT_TRUE(f.b->current(keyOf(f, "/new.txt")));
    const auto s = ops::bucket_rule::get(superUser, f.vault);
    EXPECT_EQ(s.bucket, f.bucketA);
    EXPECT_TRUE(s.state.stopped_at);
    EXPECT_THROW((void)ops::bucket_rule::resend(superUser, f.vault, f.bucketB), ops::Refused);
    (void)ops::bucket_rule::resend(superUser, f.vault, f.bucketA);
    (void)pass(f, "aws");
    EXPECT_EQ(there(f, "/a.txt") + there(f, "/cloud.txt") + there(f, "/new.txt"), "theretherethere");
    EXPECT_FALSE(Rule::bucket(refOf(f)).stopped_at);

    // Or it is taken away. What only it had, as the other one lost it before, doesn't hold that up.
    const auto key = keyOf(f, "/cloud.txt");
    ASSERT_TRUE(f.b->purgeVersion(key, f.b->current(key)->version_id));
    (void)f.engine();
    EXPECT_EQ(cli("vault sync reconcile " + f.id() + " --allow-list-scan --remote b2").first, 0);
    empty(*f.a);
    (void)pass(f, "aws", false);
    EXPECT_EQ(lost(f), std::vector<std::string>{"/cloud.txt"});
    const auto taken = take(f, "aws");
    EXPECT_EQ(taken.state, vault::remote::detach::State::Done) << taken.error.value_or("");
    EXPECT_EQ(rows(f), 1u);
}

}
