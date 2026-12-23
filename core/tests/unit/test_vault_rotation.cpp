// Rotating the encryption key of a vault with several buckets (design/storage/several-buckets.md, "Key rotation"): the
// report before it, which bucket takes a file's new generation, when the old key may go, and what each bucket alone
// still gives back.

#include "../helpers/vault_buckets.hpp"

#include "db/query/vault/Key.hpp"
#include "recovery/Store.hpp"
#include "storage/ScopedS3RequestBudget.hpp"
#include "sync/rotation/Runtime.hpp"
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/RemoteFill.hpp"

#include <set>

namespace vh::test_vault_rotation {

using namespace vh::test_buckets;
namespace rotation = sync::rotation;
using KeyQ = db::query::vault::Key;
using Index = db::query::sync::RemoteObjectIndex;

class VaultRotationTest : public VaultBucketsRecoveryTest {
protected:
    static std::pair<int, std::string> rotate(const Fixture& f, const std::string& more = " --yes") {
        return cli("vault keys rotate " + f.id() + more);
    }
    static bool rotating(const Fixture& f) { return KeyQ::keyRotationInProgress(f.vault); }
    static vault::model::RemoteRef ref(const Fixture& f, const std::string& name) {
        return f.engine()->s3Vault()->refOf(f.remote(name));
    }
    // The key version the bucket's object of the file is sealed under, by its own header.
    static uint32_t sealedUnder(const Fixture& f, const std::shared_ptr<VersionedBucket>& bucket, const std::string& path) {
        const auto object = bucket->current(keyOf(f, path));
        if (!object) return 0;
        const auto file = row(f, path);
        const auto& em = *f.engine()->encryptionManager;
        return vl::vaultfmt::vhf1::openHeader(object->body, {vl::vaultfmt::vhf1::Kind::FileContent, em.vaultUid(),
                                                             *file->object_uid, std::nullopt},
                                              [&](const uint32_t v) { return em.historicalKeySnapshot(v); })
            .params().keyVersion;
    }
    static std::set<std::string> exportedVersions(const Fixture& f) {
        std::set<std::string> out;
        const auto exported = exportOf(f);
        out.insert(std::to_string(exported.at("key_info").at("key_version").get<uint32_t>()));
        for (const auto& k : exported.value("historical_keys", json::array())) out.insert(std::to_string(k.at("key_version").get<uint32_t>()));
        return out;
    }
    static std::size_t asked(const std::shared_ptr<VersionedBucket>& bucket, const VersionedBucket::Op op, const std::string& key) {
        return static_cast<std::size_t>(std::ranges::count_if(bucket->requests(), [&](const auto& r) {
            return r.op == op && r.key == key;
        }));
    }
    // The server stopped and started again: nothing is remembered but the database, the disk and the buckets.
    static void restart(const Fixture& f) {
        runtime::Deps::setSyncController(std::make_shared<sync::Controller>());
        runtime::Deps::get().storageManager->swapEngine(f.vault);
    }
    // Passes of this bucket alone, until one had the vault's maintenance, and so the rotation, in it: the second of two
    // in a row always does (sync::Controller::startPass).
    static void ahead(const Fixture& f, const std::string& remote) {
        (void)pass(f, remote);
        (void)pass(f, remote);
    }
    // Ordinary passes, one bucket after the other, until the rotation is over.
    static int finish(const Fixture& f, const std::vector<std::string>& remotes = {"aws", "b2"}) {
        int rounds = 0;
        for (; rounds < 5 && rotating(f); ++rounds)
            for (const auto& remote : remotes) (void)pass(f, remote);
        EXPECT_FALSE(rotating(f)) << rounds << " rounds";
        return rounds;
    }
    static std::filesystem::path staging(const Fixture& f) {
        return recovery::store::root().parent_path() / ".vh-relay" / (f.id() + "-rotate");
    }
    // What the bucket holds is what the vault holds: read through it alone.
    static void expectReadableFrom(const Fixture& f, const std::string& remote, const std::string& path, const std::string& text) {
        const auto engine = f.engine();
        const auto file = row(f, path);
        const auto copies = engine->currentCopies(*file);
        const auto from = std::ranges::find(copies, remote, [](const auto& c) { return c.remote->row().name; });
        ASSERT_NE(from, copies.end()) << remote << " lacks " << path;
        engine->readBack(*from->remote, *file, staging(f));   // whole, authenticated as the current generation
        std::filesystem::remove_all(staging(f));
        EXPECT_EQ(read(f, path), text);
    }
};

TEST_F(VaultRotationTest, ReportsFirstAndRetiresTheOldKeyOnceBothBucketsAreThrough) {
    const auto f = withTwo({"/disk.txt", "/away.txt"});
    evict(f, "/away.txt");
    forget(f);

    const auto [code, text] = rotate(f, "");
    EXPECT_EQ(code, 0) << text;
    EXPECT_NE(text.find("Nothing was changed. Add --yes to start."), std::string::npos) << text;
    EXPECT_NE(text.find("remote aws"), std::string::npos) << text;
    EXPECT_NE(text.find("remote b2"), std::string::npos) << text;
    EXPECT_NE(text.find("upload:      2 file(s)"), std::string::npos) << text;
    EXPECT_NE(text.find("download:    "), std::string::npos) << text;
    EXPECT_FALSE(rotating(f));
    EXPECT_TRUE(f.a->requests().empty());
    EXPECT_TRUE(f.b->requests().empty());

    const auto started = rotate(f);
    ASSERT_EQ(started.first, 0) << started.second;
    ASSERT_TRUE(rotating(f));
    EXPECT_NE(rotate(f, "").second.find("already pending"), std::string::npos);

    // Every row is on the new key after the first round, and one bucket has every new generation.
    ahead(f, "aws");
    for (const auto* path : {"/disk.txt", "/away.txt"}) {
        SCOPED_TRACE(path);
        EXPECT_EQ(row(f, path)->encrypted_with_key_version, 2u);
        EXPECT_EQ(sealedUnder(f, f.a, path), 2u);
        EXPECT_EQ(sealedUnder(f, f.b, path), 1u);
        EXPECT_EQ(read(f, path), std::string("content of ") + path);
    }
    // The other one still names what it holds: the old generations, under the old key.
    const auto behind = db::query::sync::Manifest::collect(ref(f, "b2"));
    uint32_t files = 0;
    for (const auto& e : behind.entries)
        if (e.kind == vl::vaultfmt::manifest::EntryKind::File) {
            EXPECT_EQ(e.key_version, 1u);
            ++files;
        }
    EXPECT_EQ(files, 2u);
    EXPECT_TRUE(rotating(f)) << "that bucket still needs the old key";
    EXPECT_EQ(exportedVersions(f), (std::set<std::string>{"1", "2"}));
    EXPECT_NE(cli(f.addLine(" --name third")).first, 0);
    const auto blockers = vault::remotes::addBlockers(f.vault);
    EXPECT_TRUE(std::ranges::any_of(blockers, [](const auto& b) { return b.code == "key_rotation_running"; }));

    (void)finish(f);
    for (const auto* path : {"/disk.txt", "/away.txt"}) {
        EXPECT_EQ(f.a->current(keyOf(f, path))->body, f.b->current(keyOf(f, path))->body) << path;
        EXPECT_EQ(sealedUnder(f, f.b, path), 2u) << path;
        expectReadableFrom(f, "b2", path, std::string("content of ") + path);
    }
    EXPECT_TRUE(vault::remotes::olderKeyUse(*f.engine(), 2).empty());
    EXPECT_FALSE(std::filesystem::exists(staging(f)));
}

TEST_F(VaultRotationTest, AfterARotationEachBucketAloneGivesTheVaultBack) {
    for (const bool first : {true, false}) {
        SCOPED_TRACE(first ? "AWS-like" : "B2-like");
        const auto f = withTwo({"/a.txt", "/b.txt"});
        ASSERT_EQ(rotate(f).first, 0);
        (void)finish(f);
        const auto keyA = f.remote("aws").api_key_id;
        const auto exported = exportOf(f);
        lose(f.vault);
        const auto r = recover(first ? f.bucketA : f.bucketB, first ? f.a : f.b, first ? keyA : f.keyB, &exported);
        ASSERT_TRUE(r.written) << r.report.dump(2);
        Fixture back = f;
        back.vault = *r.vault_id;
        for (const auto* path : {"/a.txt", "/b.txt"}) EXPECT_EQ(read(back, path), std::string("content of ") + path);
    }
}

// A paused bucket gets nothing, so it goes on needing the old key, for as long as it takes, and an export has it.
TEST_F(VaultRotationTest, APausedBucketKeepsTheOldKeyAndStillGivesTheVaultBack) {
    const auto f = withTwo({"/a.txt", "/b.txt"});
    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0);
    EXPECT_NE(rotate(f, "").second.find("until it has caught up or is removed"), std::string::npos);
    ASSERT_EQ(rotate(f).first, 0);
    forget(f);
    for (int i = 0; i < 3; ++i) (void)pass(f, "aws");
    EXPECT_TRUE(f.b->requests().empty());
    EXPECT_EQ(row(f, "/a.txt")->encrypted_with_key_version, 2u);
    EXPECT_TRUE(rotating(f));
    const auto use = vault::remotes::olderKeyUse(*f.engine(), 2);
    ASSERT_EQ(use.size(), 1u);
    EXPECT_EQ(use.front().remote->row().name, "b2");
    EXPECT_EQ(use.front().objects, 2u);
    EXPECT_TRUE(use.front().manifest);
    restart(f);
    (void)pass(f, "aws");
    EXPECT_TRUE(rotating(f));

    const auto exported = exportOf(f);
    lose(f.vault);
    const auto r = recover(f.bucketB, f.b, f.keyB, &exported);
    ASSERT_TRUE(r.written) << r.report.dump(2);
    Fixture back = f;
    back.vault = *r.vault_id;
    for (const auto* path : {"/a.txt", "/b.txt"}) EXPECT_EQ(read(back, path), std::string("content of ") + path);
}

TEST_F(VaultRotationTest, APausedBucketIsLetGoByResumingOrRemovingIt) {
    for (const bool remove : {false, true}) {
        SCOPED_TRACE(remove);
        const auto f = withTwo({"/a.txt", "/away.txt"});
        evict(f, "/away.txt");
        ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0);
        ASSERT_EQ(rotate(f).first, 0);
        ahead(f, "aws");
        ASSERT_TRUE(rotating(f));
        if (remove) {
            const auto done = take(f, "b2");
            ASSERT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
            (void)finish(f, {"aws"});
        } else {
            ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --resume").first, 0);
            (void)finish(f);
            EXPECT_EQ(sealedUnder(f, f.b, "/away.txt"), 2u);
        }
        EXPECT_EQ(read(f, "/away.txt"), "content of /away.txt");
    }
}

// The bucket that took the new generation is the only one that has it: it can't go before another one does.
TEST_F(VaultRotationTest, TheBucketThatIsAheadIsNotRemovedWhileItAloneHasAFilesNewGeneration) {
    const auto f = withTwo({"/away.txt"});
    evict(f, "/away.txt");
    ASSERT_EQ(rotate(f).first, 0);
    ahead(f, "aws");
    ASSERT_EQ(sealedUnder(f, f.a, "/away.txt"), 2u);
    ASSERT_EQ(sealedUnder(f, f.b, "/away.txt"), 1u);
    EXPECT_NE(refusal(f, "aws").find("/away.txt"), std::string::npos);
    (void)finish(f);
    EXPECT_EQ(take(f, "aws").state, vault::remote::detach::State::Done);
    EXPECT_EQ(read(f, "/away.txt"), "content of /away.txt");
}

TEST_F(VaultRotationTest, AFillingBucketIsFilledAndTheRotationEndsWithBothOnTheNewKey) {
    const auto f = fixture();
    write(f, "/a.txt", "alpha");
    write(f, "/away.txt", "beta");
    (void)pass(f, "aws");
    evict(f, "/away.txt");
    ASSERT_EQ(cli(f.addLine(" --name b2 --yes")).first, 0);
    ASSERT_EQ(rotate(f).first, 0);
    (void)finish(f);
    if (f.remote("b2").state == RemoteState::Filling) (void)fill(f);
    EXPECT_EQ(f.remote("b2").state, RemoteState::Active);
    for (const auto* path : {"/a.txt", "/away.txt"}) EXPECT_EQ(sealedUnder(f, f.b, path), 2u) << path;
    expectReadableFrom(f, "b2", "/away.txt", "beta");
}

// A crash after any step, on this server's disk or not, leaves the file open to a held key, and the next passes end it.
TEST_F(VaultRotationTest, AnInterruptionAtEveryStepIsPickedUp) {
    using rotation::Step;
    for (const bool away : {false, true})
        for (const auto step : {Step::SidecarWritten, Step::Published, Step::Committed, Step::Renamed}) {
            if (away && step == Step::Renamed) continue;   // nothing is renamed without a local copy
            SCOPED_TRACE(std::string(away ? "away" : "on disk") + ", step " + std::to_string(static_cast<int>(step)));
            const auto f = withTwo({"/a.txt"});
            if (away) evict(f, "/a.txt");
            ASSERT_EQ(rotate(f).first, 0);
            {
                auto deps = rotation::runtimeDeps(f.engine());
                deps.afterStep = [&](const Step at, const rotation::FileSP&) {
                    if (at == step) throw rotation::SimulatedCrash{at};
                };
                EXPECT_THROW((void)rotation::rotateFile(row(f, "/a.txt"), deps), rotation::SimulatedCrash);
            }
            restart(f);
            const auto engine = f.engine();
            if (!away) {
                EXPECT_EQ(rotation::recoverVault(engine, rotation::runtimeDeps(engine)).unresolved, 0u);
            }
            EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
            if (away) std::filesystem::remove(row(f, "/a.txt")->backing_path);
            forget(f);
            (void)finish(f);
            if (away && step == Step::Published) {
                const auto key = keyOf(f, "/a.txt");
                EXPECT_EQ(asked(f.a, VersionedBucket::Op::Put, key) + asked(f.b, VersionedBucket::Op::Put, key), 1u)
                    << "what was stored is taken up: only the other bucket still gets the object";
            }
            for (const auto* remote : {"aws", "b2"}) expectReadableFrom(f, remote, "/a.txt", "content of /a.txt");
        }
}

// The upload succeeded and the server stopped before it could note that: the only bucket that can be read holds a
// generation nothing names. Its own header says what it is.
TEST_F(VaultRotationTest, AnUploadThatWasNeverRecordedIsRecognised) {
    const auto f = withTwo({"/a.txt"});
    evict(f, "/a.txt");
    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0);
    const auto before = Index::getFile(ref(f, "aws"), keyOf(f, "/a.txt"));
    ASSERT_EQ(rotate(f).first, 0);
    auto deps = rotation::runtimeDeps(f.engine());
    deps.afterStep = [](const rotation::Step at, const rotation::FileSP&) {
        if (at == rotation::Step::Published) throw rotation::SimulatedCrash{at};
    };
    EXPECT_THROW((void)rotation::rotateFile(row(f, "/a.txt"), deps), rotation::SimulatedCrash);
    Index::upsertFile(ref(f, "aws"), before);
    ASSERT_EQ(sealedUnder(f, f.a, "/a.txt"), 2u);
    ASSERT_EQ(row(f, "/a.txt")->encrypted_with_key_version, 1u);

    restart(f);
    (void)pass(f, "aws");
    EXPECT_EQ(row(f, "/a.txt")->encrypted_with_key_version, 2u);
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
}

// Fetched and sealed again on the disk, beside each other, and nothing of it stays; also for a vault with one bucket.
TEST_F(VaultRotationTest, ALargeFileGoesThroughTheDisk) {
    for (const bool two : {false, true}) {
        SCOPED_TRACE(two);
        const auto f = two ? withTwo({}) : fixture();
        std::string big(6 * 1024 * 1024 + 17, '\0');
        for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>(i * 31 + (i >> 11));
        write(f, "/big.bin", big);
        (void)pass(f, "aws");
        if (two) (void)pass(f, "b2");
        evict(f, "/big.bin");
        ASSERT_EQ(rotate(f).first, 0);
        forget(f);
        uintmax_t staged = 0;
        auto deps = rotation::runtimeDeps(f.engine());
        deps.afterStep = [&](const rotation::Step at, const rotation::FileSP&) {
            if (at != rotation::Step::SidecarWritten) return;
            for (const auto& e : std::filesystem::directory_iterator(staging(f))) staged += e.file_size();
        };
        EXPECT_EQ(rotation::rotateFile(row(f, "/big.bin"), deps), rotation::Outcome::Rotated);
        EXPECT_EQ(staged, vault::content::newSealedSize(big.size())) << "the re-sealed file, and the fetched one is gone";
        EXPECT_TRUE(std::filesystem::is_empty(staging(f)));
        EXPECT_EQ(f.a->counters().get + f.b->counters().get, 1u);
        (void)finish(f, two ? std::vector<std::string>{"aws", "b2"} : std::vector<std::string>{"aws"});
        EXPECT_FALSE(std::filesystem::exists(staging(f)));
        const auto reader = f.engine()->openPlaintextReader(row(f, "/big.bin"), {.remote = storage::RemoteFetchPolicy::Hydrate});
        const auto bytes = storage::readAll(*reader, 1 << 24);
        EXPECT_EQ(std::string(bytes.begin(), bytes.end()), big);
    }
}

// AWS Deep Archive beside a readable B2 copy: the bucket that stays readable takes the new generation first, the archive is
// never read, and what replacing its copy can cost is said before.
TEST_F(VaultRotationTest, AnArchivedCopyIsReplacedFromTheReadableOne) {
    const auto f = withTwo({"/a.txt"}, "deep_archive");
    evict(f, "/a.txt");
    const auto text = rotate(f, "").second;
    EXPECT_NE(text.find("archived:    1 file(s)"), std::string::npos) << text;
    EXPECT_NE(text.find("in DEEP_ARCHIVE: objects replaced before 180 days"), std::string::npos) << text;
    ASSERT_EQ(rotate(f).first, 0);
    forget(f);

    // The only readable copy can't be read now: the file waits. Nothing is wrong, and the archive isn't asked.
    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0);
    ahead(f, "aws");
    EXPECT_EQ(row(f, "/a.txt")->encrypted_with_key_version, 1u);
    EXPECT_TRUE(rotating(f));
    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --resume").first, 0);

    ahead(f, "b2");
    EXPECT_EQ(sealedUnder(f, f.b, "/a.txt"), 2u) << "still open at once";
    EXPECT_EQ(sealedUnder(f, f.a, "/a.txt"), 1u);
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
    (void)finish(f);
    EXPECT_EQ(sealedUnder(f, f.a, "/a.txt"), 2u);
    EXPECT_EQ(f.a->current(keyOf(f, "/a.txt"))->storage_class, "DEEP_ARCHIVE");
    EXPECT_EQ(asked(f.a, VersionedBucket::Op::Get, keyOf(f, "/a.txt")), 0u);
}

TEST_F(VaultRotationTest, AFileArchivedEverywhereKeepsItsKeyUntilItIsRestored) {
    const auto f = fixture();
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --tier deep_archive").first, 0);
    write(f, "/cold.txt", "cold");
    (void)pass(f, "aws");
    evict(f, "/cold.txt");
    const auto text = rotate(f, "").second;
    EXPECT_NE(text.find("archived only: 1 file(s)"), std::string::npos) << text;
    EXPECT_FALSE(rotating(f)) << "a vault with one bucket reports first too, once anything is archived";
    ASSERT_EQ(rotate(f).first, 0);
    forget(f);
    (void)pass(f, "aws");
    (void)pass(f, "aws");
    EXPECT_TRUE(rotating(f));
    EXPECT_EQ(row(f, "/cold.txt")->encrypted_with_key_version, 1u);
    EXPECT_EQ(asked(f.a, VersionedBucket::Op::Get, keyOf(f, "/cold.txt")), 0u);
    EXPECT_TRUE(exportedVersions(f).contains("1"));
    ASSERT_EQ(cli("fs restore " + f.id() + " /cold.txt --yes").first, 0);
    f.a->finishRestore(keyOf(f, "/cold.txt"));
    (void)finish(f, {"aws"});
    EXPECT_EQ(sealedUnder(f, f.a, "/cold.txt"), 2u);
}

TEST_F(VaultRotationTest, OneBucketStartsAtOnceAndAnExportKeepsTheKeyItsManifestStillUses) {
    const auto f = fixture();
    write(f, "/a.txt", "alpha");
    (void)pass(f, "aws");
    const auto started = rotate(f, "");
    EXPECT_NE(started.second.find("Key rotation started"), std::string::npos) << started.second;
    ASSERT_TRUE(rotating(f));
    // The rotation alone, without the publish a sync pass ends with.
    const auto engine = f.engine();
    const auto deps = std::make_shared<const rotation::Deps>(rotation::runtimeDeps(engine));
    const auto result = rotation::runPass(rotation::passDeps(engine, deps, [&](const std::vector<rotation::FileSP>& files) {
        return rotation::rotateRange(files, 0, files.size(), *deps);
    }));
    EXPECT_EQ(result.status, rotation::PassStatus::Finished);
    EXPECT_EQ(db::query::sync::Manifest::keyVersions(ref(f, "aws")).root, 1u);
    EXPECT_EQ(exportedVersions(f), (std::set<std::string>{"1", "2"}));
    (void)pass(f, "aws");
    EXPECT_EQ(db::query::sync::Manifest::keyVersions(ref(f, "aws")).root, 2u);
}

// A listing says nothing about keys: what it shows of a bucket that is behind must not pass for the new generation.
TEST_F(VaultRotationTest, ABucketKnownFromAListingOnlyIsStillBehind) {
    const auto f = withTwo({"/a.txt"});
    ASSERT_EQ(rotate(f).first, 0);
    ahead(f, "aws");
    db::Transactions::exec("test_vault_rotation::listed", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET encryption_iv = NULL, encrypted_with_key_version = NULL, content_hash = NULL "
                 "WHERE remote_id = $1", pqxx::params{ref(f, "b2").id});
    });
    const auto use = vault::remotes::olderKeyUse(*f.engine(), 2);
    ASSERT_EQ(use.size(), 1u);
    EXPECT_EQ(use.front().objects, 1u);
    EXPECT_EQ(vault::remotes::fillStatus(*f.engine(), vault::remotes::resolve(*f.engine(), named("b2"))).pending_files, 1u);
    (void)finish(f);
    EXPECT_EQ(sealedUnder(f, f.b, "/a.txt"), 2u);
}

// A bucket that refuses uploads doesn't hold up the rotation of a file another one takes.
TEST_F(VaultRotationTest, TheNextBucketTakesWhatTheFirstRefuses) {
    const auto f = withTwo({"/a.txt"});
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --read-rank 0").first, 0);
    ASSERT_EQ(rotate(f).first, 0);
    f.a->failNext(VersionedBucket::Op::Put, VersionedBucket::Failure::Http503, 1);
    auto deps = rotation::runtimeDeps(f.engine());
    EXPECT_EQ(rotation::rotateFile(row(f, "/a.txt"), deps), rotation::Outcome::Rotated);
    EXPECT_EQ(sealedUnder(f, f.a, "/a.txt"), 1u);
    EXPECT_EQ(sealedUnder(f, f.b, "/a.txt"), 2u);
    f.a->clearFailures();
    (void)finish(f);
}

// A download that doesn't fit in what is left of the pass's budget waits for the next pass. One that fits in no pass goes
// alone with several buckets, whose operator saw how much it is; with one bucket it stays within the budget, as before.
TEST_F(VaultRotationTest, DownloadsKeepToTheBudgetAndALargerFileGoesAlone) {
    for (const bool two : {true, false}) {
        SCOPED_TRACE(two);
        const std::vector<std::string> paths{"/one.txt", "/two.txt", "/three.txt"};
        const auto f = two ? withTwo(paths) : fixture();
        if (!two) {
            for (const auto& path : paths) write(f, path, "content of " + path);
            (void)pass(f, "aws");
        }
        for (const auto& path : paths) evict(f, path);
        ASSERT_EQ(rotate(f).first, 0);
        const auto engine = f.engine();
        auto& budget = engine->remote_policy()->s3_request_budget;
        const auto saved = budget;
        budget.max_downloaded_bytes = 10;
        for (int round = 1; round <= 2; ++round) {
            std::vector<std::unique_ptr<storage::ScopedS3RequestBudget>> scopes;
            for (const auto& remote : engine->remotes())
                scopes.push_back(std::make_unique<storage::ScopedS3RequestBudget>(*remote, budget));
            const auto files = db::query::fs::File::getFilesOlderThanKeyVersion(f.vault, 2);
            const auto batch = rotation::rotateRange(files, 0, files.size(), rotation::runtimeDeps(engine));
            EXPECT_EQ(batch.rotated, two ? 1u : 0u);
            EXPECT_TRUE(batch.aborted);
            EXPECT_NE(batch.abortReason.find("budget"), std::string::npos) << batch.abortReason;
            EXPECT_TRUE(batch.failures.empty());
        }
        budget = saved;
    }
}

TEST_F(VaultRotationTest, AFileLargerThanTheBudgetDoesNotHoldUpTheOthers) {
    const auto f = fixture();
    write(f, "/a_large.bin", std::string(300 * 1024, 'x'));
    write(f, "/z_small.txt", "small");
    (void)pass(f, "aws");
    for (const auto* path : {"/a_large.bin", "/z_small.txt"}) evict(f, path);
    ASSERT_EQ(rotate(f).first, 0);
    auto& budget = f.engine()->remote_policy()->s3_request_budget;
    const auto saved = budget;
    budget.max_downloaded_bytes = 100 * 1024;
    (void)pass(f, "aws");
    EXPECT_EQ(row(f, "/z_small.txt")->encrypted_with_key_version, 2u);
    EXPECT_EQ(row(f, "/a_large.bin")->encrypted_with_key_version, 1u);
    EXPECT_TRUE(rotating(f));
    budget = saved;
    (void)finish(f, {"aws"});
    EXPECT_EQ(sealedUnder(f, f.a, "/a_large.bin"), 2u);
}

// The files row can be on the next key while the bucket still has the object before: what the bucket is recovered from
// must name the key that opens the object.
TEST_F(VaultRotationTest, AManifestNamesTheKeyOfTheObjectTheBucketHas) {
    const auto f = fixture();
    write(f, "/a.txt", "alpha");
    (void)pass(f, "aws");
    ASSERT_EQ(rotate(f).first, 0);
    write(f, "/a.txt", "edited, and not uploaded yet");
    ASSERT_EQ(row(f, "/a.txt")->encrypted_with_key_version, 2u);
    const auto content = db::query::sync::Manifest::collect(ref(f, "aws"));
    const auto entry = std::ranges::find(content.entries, vl::vaultfmt::manifest::EntryKind::File,
                                         &vl::vaultfmt::manifest::Entry::kind);
    ASSERT_NE(entry, content.entries.end());
    EXPECT_EQ(entry->key_version, 1u);
    EXPECT_EQ(entry->size, 5u);
}

TEST_F(VaultRotationTest, RotatingAllStartsTheVaultsNothingHasToBeConfirmedFor) {
    const auto two = withTwo();
    const auto one = fixture();
    const auto [code, text] = cli("vault keys rotate all");
    EXPECT_EQ(code, 0) << text;
    EXPECT_NE(text.find("Rotating the key of '" + two.name + "'"), std::string::npos) << text;
    EXPECT_FALSE(rotating(two));
    EXPECT_TRUE(rotating(one));
}

// Nothing to send: the manifest is written once more all the same, or the rotation would never end.
TEST_F(VaultRotationTest, AVaultWithoutFilesEndsItsRotationToo) {
    const auto f = withTwo({});
    ASSERT_EQ(rotate(f).first, 0);
    (void)finish(f);
    for (const auto* remote : {"aws", "b2"}) EXPECT_EQ(db::query::sync::Manifest::keyVersions(ref(f, remote)).root, 2u) << remote;
}

// Its rows are going, and its bucket stays: nothing would say later which old key that still needs.
TEST_F(VaultRotationTest, TheExportOfADeletedVaultHasEveryKeyItHad) {
    const auto f = fixture();
    write(f, "/a.txt", "alpha");
    (void)pass(f, "aws");
    ASSERT_EQ(rotate(f).first, 0);
    (void)finish(f, {"aws"});
    (void)ops::vaults::remove(superUser, {.id = f.vault, .accept_key_loss = true});
    EXPECT_EQ(exportedVersions(f), (std::set<std::string>{"1", "2"}));
}

}
