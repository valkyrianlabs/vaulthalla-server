// A full listing names a bucket's objects, not what is in them. What this server knew of them has to survive it: the manifest
// published next is all a new server has when it opens the vault from its bucket (ops/VaultRecover.hpp).

#include "../helpers/vault_buckets.hpp"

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
    static void forgetGenerations(const Fixture& f) {
        db::Transactions::exec("test_index_generations::forget", [&](pqxx::work& txn) {
            for (const auto path : {"/a.txt", "/b.txt"}) {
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
    // The server is gone, and a new one opens the vault from its bucket.
    static Fixture onANewServer(const Fixture& f) {
        const auto exported = exportOf(f);
        const auto keyId = f.remote("aws").api_key_id;
        lose(f.vault);
        const auto got = recover(f.bucketA, f.a, keyId, &exported);
        EXPECT_TRUE(got.vault_id);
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
    const auto task = std::make_shared<sync::Cloud>(f.engine());
    task->event = std::make_shared<sync::model::Event>();
    task->event->vault_id = f.vault;
    task->event->timestamp_begin = std::time(nullptr);
    db::query::sync::Event::create(task->event);
    task->initBins();
    EXPECT_TRUE(Index::getFile(refOf(f), keyA)->encryption_iv.empty());
    EXPECT_TRUE(Index::getFile(refOf(f), keyOf(f, "/b.txt"))->encryption_iv.empty());
}

}
