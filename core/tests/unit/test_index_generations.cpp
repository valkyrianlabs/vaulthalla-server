// A full listing names a bucket's objects, not what is in them. What this server knew of them has to survive it: the manifest
// published next is all a new server has when it opens the vault from its bucket (ops/VaultRecover.hpp).

#include "../helpers/vault_buckets.hpp"

#include "storage/s3/ETagProof.hpp"

namespace vh::test_index_generations {

using namespace vh::test_buckets;
using Index = db::query::sync::RemoteObjectIndex;

class IndexGenerationsTest : public VaultBucketsRecoveryTest {
protected:
    static Fixture synced(const std::vector<std::string>& files) {
        const auto f = fixture();
        for (const auto& path : files) write(f, path, "content of " + path);
        for (int i = 0; i < 2; ++i) (void)pass(f, "aws");   // the second finds both sides agreed
        return f;
    }
    static vault::model::RemoteRef refOf(const Fixture& f) { return f.engine()->s3Vault()->refOf(f.remote("aws")); }
    static void reconcile(const Fixture& f) {
        (void)f.engine();
        const auto [code, text] = cli("vault sync reconcile " + f.id() + " --allow-list-scan");
        ASSERT_EQ(code, 0) << text;
    }
    // As 1.43.0 left the index after a listing.
    static void forgetGenerations(const Fixture& f, const std::vector<std::string>& paths = {"/a.txt", "/b.txt"}) {
        db::Transactions::exec("test_index_generations::forget", [&](pqxx::work& txn) {
            for (const auto& path : paths) {
                const auto key = keyOf(f, path);
                txn.exec("UPDATE remote_object_index SET encryption_iv = NULL, encrypted_with_key_version = NULL, "
                         "content_hash = NULL, encrypted = NULL, size_bytes = $3, source = 'list_objects_v2' "
                         "WHERE remote_id = $1 AND object_key = $2",
                         pqxx::params{refOf(f).id, key, static_cast<int64_t>(f.a->current(key)->body.size())});
            }
        });
    }
    static uint64_t nameless(const Fixture& f) {
        return count("SELECT count(*) FROM remote_object_index WHERE remote_id = $1 AND encryption_iv IS NULL",
                     pqxx::params{refOf(f).id});
    }
    static uint64_t bodies(const Fixture& f, const VersionedBucket::Op op) {
        uint64_t out = 0;
        for (const auto& r : f.a->requests()) out += r.op == op && r.key.starts_with("o/");
        return out;
    }
    // And the bucket's manifest after it.
    static void publishWithoutGenerations(const Fixture& f, const std::vector<std::string>& paths) {
        const auto engine = f.engine();
        forgetGenerations(f, paths);
        engine->remotes().front()->markRemoteIndexRebuilt();
        engine->remotes().front()->publishRemoteIndexManifestWithRetry();
    }
    // The server is gone, and a new one opens the vault from its bucket.
    static Fixture onANewServer(const Fixture& f, json* report = nullptr, const std::function<void(json&)>& edit = {}) {
        auto exported = exportOf(f);
        if (edit) edit(exported);
        const auto keyId = f.remote("aws").api_key_id;
        lose(f.vault);
        forget(f);
        const auto got = recover(f.bucketA, f.a, keyId, &exported);
        EXPECT_TRUE(got.vault_id);
        if (report) *report = got.report;
        auto g = f;
        g.vault = got.vault_id.value_or(0);
        return g;
    }
};

TEST_F(IndexGenerationsTest, AVaultOpensFromItsBucketAfterAListing) {
    const auto f = synced({"/a.txt", "/b.txt"});
    ASSERT_EQ(nameless(f), 0u);
    reconcile(f);
    EXPECT_EQ(nameless(f), 0u);
    const auto g = onANewServer(f);
    for (const std::string path : {"/a.txt", "/b.txt"}) EXPECT_EQ(read(g, path), "content of " + path);
}

TEST_F(IndexGenerationsTest, AnIndexThatLostThemHasThemAgainAfterAPass) {
    const auto f = synced({"/a.txt", "/b.txt"});
    forgetGenerations(f);
    ASSERT_EQ(nameless(f), 2u);
    forget(f);
    (void)pass(f, "aws");
    EXPECT_EQ(nameless(f), 0u);
    EXPECT_EQ(bodies(f, VersionedBucket::Op::Put) + bodies(f, VersionedBucket::Op::Get), 0u) << "from what is known here";
    const auto g = onANewServer(f);
    for (const std::string path : {"/a.txt", "/b.txt"}) EXPECT_EQ(read(g, path), "content of " + path);
}

// Another object, or another content here: nobody knows what that object holds, and nothing is made up.
TEST_F(IndexGenerationsTest, OnlyAnObjectThatIsProvenUnchangedIsNamedAgain) {
    const auto f = synced({"/a.txt", "/b.txt", "/c.txt"});
    const auto keyA = keyOf(f, "/a.txt"), keyC = keyOf(f, "/c.txt");
    (void)f.a->seed(keyA, std::string(f.a->current(keyA)->body.size(), 'x'));
    reconcile(f);
    EXPECT_TRUE(Index::getFile(refOf(f), keyA)->encryption_iv.empty()) << "another object of the same size";
    EXPECT_FALSE(Index::getFile(refOf(f), keyC)->encryption_iv.empty());

    forgetGenerations(f);
    write(f, "/b.txt", "CONTENT OF /b.txt");   // as long as before
    forgetGenerations(f, {"/c.txt"});
    write(f, "/c.txt", "content of /c.txt");   // the same content, sealed anew: not what the object holds
    const auto task = std::make_shared<sync::Cloud>(f.engine());
    task->event = std::make_shared<sync::model::Event>();
    task->event->vault_id = f.vault;
    task->event->timestamp_begin = std::time(nullptr);
    db::query::sync::Event::create(task->event);
    task->initBins();
    EXPECT_TRUE(Index::getFile(refOf(f), keyA)->encryption_iv.empty());
    EXPECT_TRUE(Index::getFile(refOf(f), keyOf(f, "/b.txt"))->encryption_iv.empty());
    EXPECT_TRUE(Index::getFile(refOf(f), keyC)->encryption_iv.empty());
}

// The other two ways to a full listing: an event subscription's new baseline (a bucket that is taken over has one too), and an
// index that is empty.
TEST_F(IndexGenerationsTest, AListingByASyncKeepsThemToo) {
    const auto f = synced({"/a.txt", "/b.txt"});
    const struct Hooks {
        ~Hooks() { sync::Cloud::setEventHooks({}); }
    } hooks;
    bool listed = false;
    sync::Cloud::setEventHooks({.baselineNeeded = [](uint32_t) { return true; },
                                .baselineListed = [&](uint32_t, std::time_t) { listed = true; },
                                .indexFresh = {}});
    (void)pass(f, "aws");
    EXPECT_TRUE(listed);
    EXPECT_EQ(nameless(f), 0u);

    db::Transactions::exec("test_index_generations::empty", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM remote_object_index WHERE remote_id = $1", pqxx::params{refOf(f).id});
    });
    (void)pass(f, "aws");
    EXPECT_EQ(nameless(f), 0u);
    sync::Cloud::setEventHooks({});
    const auto g = onANewServer(f);
    for (const std::string path : {"/a.txt", "/b.txt"}) EXPECT_EQ(read(g, path), "content of " + path);
}

// An S3 Inventory has the ETags without quotes.
TEST_F(IndexGenerationsTest, AnImportedInventoryKeepsThem) {
    const auto f = synced({"/a.txt", "/b.txt"});
    (void)f.engine();
    const auto csv = std::filesystem::temp_directory_path() / ("vh_inventory_" + tag() + ".csv");
    {
        std::ofstream out(csv);
        for (const auto path : {"/a.txt", "/b.txt"}) {
            const auto key = keyOf(f, path);
            const auto object = f.a->current(key);
            out << f.bucketA << ',' << key << ',' << object->body.size() << ',' << storage::s3::etag::unquoted(object->etag)
                << ",2026-12-01T00:00:00.000Z\n";
        }
    }
    const auto [code, text] = cli("vault sync inventory " + f.id() + " --file " + csv.string() +
                                  " --schema bucket,key,size,etag,last_modified");
    std::filesystem::remove(csv);
    ASSERT_EQ(code, 0) << text;
    EXPECT_EQ(nameless(f), 0u);
}

// Whoever has lost the server has nothing but the bucket, and its manifest may be one that 1.43.0 published.
TEST_F(IndexGenerationsTest, AManifestThatNamesNoContentStillGivesAVaultThatOpens) {
    const std::vector<std::string> paths{"/a.txt", "/b.txt", "/c.txt", "/d.txt"};
    const auto f = synced(paths);
    const auto keyC = keyOf(f, "/c.txt");
    (void)f.a->seed(keyC, std::string(f.a->current(keyC)->body.size(), 'x'));   // nothing this vault ever sealed
    publishWithoutGenerations(f, paths);
    json report;
    const auto g = onANewServer(f, &report);
    EXPECT_EQ(nameless(g), 1u) << report.dump(2);
    EXPECT_NE(report.dump().find("which content 3 object(s) hold; their headers do"), std::string::npos) << report.dump(2);
    for (const std::string path : {"/a.txt", "/b.txt", "/d.txt"}) EXPECT_EQ(read(g, path), "content of " + path);
    EXPECT_ANY_THROW((void)read(g, "/c.txt"));
}

TEST_F(IndexGenerationsTest, AnArchivedOneOpensOnceItIsRestored) {
    const auto f = fixture();
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --tier deep_archive").first, 0);
    const std::vector<std::string> paths{"/a.txt", "/b.txt", "/c.txt"};
    for (const auto& path : paths) write(f, path, "content of " + path);
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    ASSERT_TRUE(f.a->current(keyOf(f, "/a.txt"))->archived());
    publishWithoutGenerations(f, paths);
    const auto g = onANewServer(f);
    EXPECT_EQ(nameless(g), 3u);
    EXPECT_THROW((void)read(g, "/a.txt"), storage::ContentArchived);
    EXPECT_EQ(nameless(g), 3u);

    for (const auto& path : paths) {
        const auto restore = "fs restore " + g.id() + " " + path + " --yes";
        const auto [code, text] = cli(restore);
        ASSERT_EQ(code, 0) << text;
        f.a->finishRestore(keyOf(g, path));
        EXPECT_EQ(cli(restore).first, 0);   // asked again, it notices
    }
    EXPECT_EQ(read(g, "/a.txt"), "content of /a.txt");
    EXPECT_EQ(nameless(g), 2u) << "and the index says so from then on";

    // Two readers at once: whoever comes second finds the row as it would have left it.
    using Files = db::query::fs::File;
    const auto engine = g.engine();
    engine->setHydrateCatalogCommitForTesting(
        [](const fs::model::File& updated, const std::string& iv, const unsigned int version) {
            return Files::compareAndSetEncryptionIVAndVersion(updated, iv, version) && !iv.empty();
        });
    EXPECT_EQ(read(g, "/b.txt"), "content of /b.txt");
    // A row that says something else has changed.
    engine->setHydrateCatalogCommitForTesting(
        [](const fs::model::File& updated, const std::string& iv, const unsigned int version) {
            auto other = updated;
            other.encryption_iv = "another";
            return Files::compareAndSetEncryptionIVAndVersion(other, iv, version) && !iv.empty();
        });
    EXPECT_THROW((void)read(g, "/c.txt"), storage::ContentUnavailable);
    engine->setHydrateCatalogCommitForTesting({});
}

// Nobody can say which files an archived bucket without a manifest holds. A vault without them would never get them.
TEST_F(IndexGenerationsTest, ArchivedObjectsWithoutAManifestAreNotRecoveredAsAnEmptyVault) {
    const auto f = fixture();
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --tier deep_archive").first, 0);
    write(f, "/a.txt", "content of /a.txt");
    (void)pass(f, "aws");
    const auto key = keyOf(f, "/a.txt");
    ASSERT_TRUE(f.a->current(key)->archived());
    const auto exported = exportOf(f);
    const auto keyId = f.remote("aws").api_key_id;
    lose(f.vault);
    forget(f);
    for (const auto& v : f.a->history(std::string(vl::vaultfmt::manifest::kRootKey)))
        (void)f.a->purgeVersion(std::string(vl::vaultfmt::manifest::kRootKey), v.version_id);
    const auto vaults = count("SELECT count(*) FROM vault", {});
    try {
        (void)recover(f.bucketA, f.a, keyId, &exported);
        ADD_FAILURE() << "recovered without its files";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "archived_objects") << e.what();
    }
    EXPECT_EQ(count("SELECT count(*) FROM vault", {}), vaults);

    (void)f.a->restoreObject(key, {});
    f.a->finishRestore(key);
    const auto got = recover(f.bucketA, f.a, keyId, &exported);
    ASSERT_TRUE(got.vault_id);
    EXPECT_EQ(db::query::fs::File::listFilesInDir(*got.vault_id, "/Recovered").size(), 1u);
}

// An archived object that was replaced after the last manifest: its key version is in the header that nobody can read yet, and
// the report says which keys may be the ones that are missing.
TEST_F(IndexGenerationsTest, AnArchivedOneMayNeedAKeyThatIsMissing) {
    const auto f = fixture();
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --tier deep_archive").first, 0);
    write(f, "/a.txt", "content of /a.txt");
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    evict(f, "/a.txt");   // only in the archive: the rotation can't seal it anew
    const auto [code, text] = cli("vault keys rotate " + f.id() + " --yes");
    ASSERT_EQ(code, 0) << text;
    write(f, "/b.txt", "content of /b.txt");
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    ASSERT_EQ(row(f, "/a.txt")->encrypted_with_key_version, 1u);
    ASSERT_EQ(row(f, "/b.txt")->encrypted_with_key_version, 2u);
    const auto key = keyOf(f, "/a.txt");
    (void)f.a->seed(key, std::vector<uint8_t>(200, 'x'), {}, "DEEP_ARCHIVE");
    ASSERT_TRUE(f.a->current(key)->archived());
    json report;
    (void)onANewServer(f, &report, [](json& exported) {
        ASSERT_EQ(exported.at("key_info").at("key_version"), 2);
        ASSERT_EQ(exported.erase("historical_keys"), 1u);
    });
    EXPECT_NE(report.dump().find("1 file(s) don't say which key version they need, and this recovery doesn't store key "
                                 "version(s) 1 "), std::string::npos) << report.dump(2);
}

}
