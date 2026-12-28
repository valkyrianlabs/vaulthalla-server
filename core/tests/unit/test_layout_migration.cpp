// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
//
// LayoutMigration* (#373, design/encryption/01-provider-blind-storage.md §6 and §8 as the issue's consolidated scope
// keeps them): real path_v0 vaults on the VersionedBucket fake (S3 versioning, Object Lock, injected faults) migrate
// to opaque_v1. Every retained version, delete marker, backlog generation and current content is re-sealed into
// o/<uid> and verified by decryption; nothing legacy is touched before the cutover or deleted before the waiting period
// and a confirmed cleanup; a failure leaves path_v0; Object Lock and refused deletes block, never force; status is
// never complete while a legacy version is listed; LayoutMigrationCost: the estimate matches what was sent.

#include "../helpers/bytes.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/recovery_local.hpp"
#include "../helpers/versioned_bucket.hpp"
#include "../helpers/remote_of.hpp"

#include "crypto/id/ObjectUid.hpp"
#include "crypto/util/encrypt.hpp"
#include "crypto/util/hash.hpp"
#include "db/query/fs/ContentFacts.hpp"
#include <vl/vaultfmt/vhf1/Format.hpp>
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/recovery/Generation.hpp"
#include "db/query/recovery/ObjectVersion.hpp"
#include "db/query/recovery/Policy.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/ObjectIdentity.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "db/query/vault/LayoutMigration.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/ops/file.hpp"
#include "fs/model/File.hpp"
#include "ops/Replace.hpp"
#include "ops/Trash.hpp"
#include "ops/VaultLayout.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "recovery/local/Versions.hpp"
#include "stats/model/SystemHealth.hpp"
#include <vl/vaultfmt/ObjectKeys.hpp>
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Capability.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "storage/upstream/Guard.hpp"
#include "sync/Controller.hpp"
#include <vl/vaultfmt/manifest/Document.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/LayoutMigration.hpp"
#include "vault/model/S3Vault.hpp"

#include <set>

namespace vh::test_layout_migration {

namespace keys = vl::vaultfmt::keys;
namespace content = vault::content;
namespace lm = vault::layout;
namespace sfs = std::filesystem;
using test_support::versioned::VersionedBucket;
using test_support::versioned::Versioning;
using Bytes = std::vector<uint8_t>;
using Q = db::query::vault::LayoutMigration;
using Strategy = sync::model::RemotePolicy::Strategy;

using vh::test::bin::bytes;
using vh::test::bin::str;

// A crash at a named step: not a std::exception, so run() lets it through like a dying process.
struct Crash {
    std::string at;
};

class LayoutMigrationTest : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_layout_migration")) return;
        recovery::local::invalidateAllPolicies();
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void TearDown() override { storage::upstream::guard::clearForTesting(); }

    using Vault = test_support::versioned::CloudVault;

    // An encrypting cloud vault on path_v0 (this binary's default for new encrypting vaults), its key exported (the
    // recovery material the migration requires), on a versioned bucket unless told otherwise.
    static Vault legacyVault(const Versioning mode = Versioning::Enabled, const Strategy strategy = Strategy::Mirror,
                             const bool localVersioning = false) {
        auto v = test_support::versioned::makeCloudVault(superUser, "lm", mode, false, strategy);
        const auto id = v.id();
        EXPECT_FALSE(v.engine->opaqueLayout()) << "a legacy (path_v0) vault";
        v.bucket->setNow(std::time(nullptr) - 3600);
        v.engine->remote_policy()->conflict_policy = sync::model::RemotePolicy::ConflictPolicy::Ask;
        db::Transactions::exec("LayoutMigrationTest::setup", [&](pqxx::work& txn) {
            txn.exec("UPDATE vault_keys SET exported_version = version, exported_at = now() WHERE vault_id = $1",
                     pqxx::params{id});
            if (mode == Versioning::Enabled)
                txn.exec(R"SQL(
                    INSERT INTO upstream_bucket (provider, account_ref, bucket, vault_id, versioning_status,
                                                 versioning_settles_at)
                    VALUES ('aws-s3', 'lm-test', $1, $2, 'enabled', now() - interval '1 minute')
                    ON CONFLICT (provider, account_ref, bucket) DO UPDATE SET versioning_status = 'enabled'
                )SQL", pqxx::params{v.bucketName, id});
        });
        if (localVersioning) {
            db::query::recovery::PolicyRow row;
            row.vault_id = id;
            row.local_versioning = {.enabled = true, .keep_last = std::nullopt, .max_age_days = std::nullopt,
                                    .quota_bytes = std::nullopt};
            db::query::recovery::Policy::upsert(row);
            recovery::local::invalidatePolicy(id);
        }
        return v;
    }

    static std::shared_ptr<fs::model::File> write(const Vault& v, const std::string& path, const std::string& text) {
        return fs::Filesystem::createFile({.path = path, .fuse_path = v.engine->vaultPathToFusePath(path),
                                           .buffer = bytes(text), .engine = v.engine, .user = superUser,
                                           .overwrite = true});
    }

    static std::shared_ptr<fs::model::File> row(const Vault& v, const std::string& path) {
        return db::query::fs::File::getFileByPath(v.id(), path);
    }

    // The file rewritten in the legacy (pre-#367) GCM format.
    static void makeLegacy(const Vault& v, const std::string& path) {
        test_support::recovery_local::makeLegacyGcm(v.engine, path, readLocal(v, path));
    }

    static std::string readLocal(const Vault& v, const std::string& path) {
        const auto reader = v.engine->openPlaintextReader(row(v, path));
        return str(storage::readAll(*reader, 64 << 20));
    }

    // One regular sync pass inline: trash purge, the bins, the plan, the transfers, the index and the manifest.
    static std::vector<sync::model::Action> pass(const Vault& v) {
        return test_support::versioned::runSyncPass(v.engine, {.purgeTrash = true, .remoteOnlyActions = true,
                                                               .requireOk = true, .expectOk = true})
            .plan;
    }

    static unsigned transfers(const std::vector<sync::model::Action>& plan) {
        unsigned n = 0;
        for (const auto& a : plan)
            if (a.type == sync::model::ActionType::Upload || a.type == sync::model::ActionType::Download ||
                a.type == sync::model::ActionType::DeleteRemote || a.type == sync::model::ActionType::DeleteLocal)
                ++n;
        return n;
    }

    // Drops the local copy: the row becomes index-only (the remote object's metadata), as a cache eviction leaves it.
    static void evict(const Vault& v, const std::string& path) {
        const auto indexed = db::query::sync::RemoteObjectIndex::getFile(remoteOf(v.id()), path);
        ASSERT_TRUE(indexed) << path;
        (void)v.engine->indexAndDeleteFile(v.engine->onlyRemote(), indexed);
        ASSERT_FALSE(sfs::exists(row(v, path)->backing_path));
    }

    static void remove(const Vault& v, const std::string& path) {
        fs::Filesystem::remove(v.engine->vaultPathToFusePath(path), superUser->id);
    }

    static sync::Controller& leases() {
        static sync::Controller controller;
        return controller;
    }

    static lm::RunDeps deps() {
        lm::RunDeps d;
        d.tryAcquirePass = [](const uint32_t id) { return leases().tryAcquirePass(id); };
        d.releasePass = [](const uint32_t id) { leases().releasePass(id); };
        d.pricePreflight = [](const storage::CloudEngine&, lm::Estimate& e, bool) { e.priced = false; };
        return d;
    }

    static void start(const Vault& v) {
        (void)ops::vault_layout::start(superUser, {.vault_id = v.id(), .accept_unpriced = true});
    }

    static lm::RunResult migrate(const Vault& v, const lm::RunDeps& d = deps()) {
        start(v);
        return lm::run(v.engine, d);
    }

    static lm::Row rowOf(const Vault& v) {
        const auto r = Q::get(v.id());
        EXPECT_TRUE(r);
        return *r;
    }

    // Plaintext of one o/<uid> object version, opened as opaque_v1 reads it: bound to the vault and this uid.
    static std::string opaquePlain(const Vault& v, const crypto::id::ObjectUid& uid, const Bytes& sealed) {
        const auto em = v.engine->encryptionManager;
        const auto opened = vl::vaultfmt::vhf1::openHeader(
            sealed, {.kind = vl::vaultfmt::vhf1::Kind::FileContent, .vaultUid = em->vaultUid(), .objectUid = uid,
                     .generation = std::nullopt},
            [&](const uint32_t version) { return em->historicalKeySnapshot(version); });
        const content::Binding b{.vaultUid = em->vaultUid(),
                                 .generation = content::generationOf(opened.params().salt),
                                 .keyVersion = opened.params().keyVersion, .objectUid = uid};
        return str(content::openBuffer(sealed, b, *em->historicalKeySnapshot(b.keyVersion)));
    }

    // The o/<uid> history, oldest first: plaintext of each version, "<deleted>" for a delete marker.
    static std::vector<std::string> opaqueHistory(const Vault& v, const crypto::id::ObjectUid& uid) {
        auto h = v.bucket->history(keys::contentKey(uid));
        std::ranges::reverse(h);
        std::vector<std::string> out;
        for (const auto& ver : h) out.push_back(ver.delete_marker ? "<deleted>" : opaquePlain(v, uid, ver.body));
        return out;
    }

    static std::vector<std::string> legacyKeys(const Vault& v) {
        std::vector<std::string> out;
        for (const auto& k : v.bucket->keys())
            if (keys::classify(k) == keys::KeyClass::Foreign) out.push_back(k);
        return out;
    }

    static void allowCleanupNow(const Vault& v) {
        db::Transactions::exec("LayoutMigrationTest::allowCleanupNow", [&](pqxx::work& txn) {
            txn.exec("UPDATE vault_layout_migration SET cleanup_after = now() - interval '1 minute' WHERE vault_id = $1",
                     pqxx::params{v.id()});
        });
    }

    static uint64_t legacyRows(const Vault& v) {
        return db::Transactions::exec("LayoutMigrationTest::legacyRows", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                            "WHERE e.vault_id = $1 AND f.content_format = 'gcm0'", pqxx::params{v.id()})
                .one_field_ref()
                .as<uint64_t>();
        });
    }
};

// The acceptance scenario: a versioned path_v0 bucket with legacy (gcm0) and VHF1 versions, a deleted file's history
// and delete marker, a legacy local copy, an index-only file, and a file the vault never uploaded. Every version and
// marker is carried into o/<uid> in order, every file reads back, the next sync pass has nothing to do, and nothing
// legacy was deleted.
TEST_F(LayoutMigrationTest, LayoutMigrationVersionedBucketCarriesEveryVersionAndMarker) {
    auto v = legacyVault();
    v.engine->mkdir("/docs", superUser);
    write(v, "/docs/a.txt", "alpha one");
    makeLegacy(v, "/docs/a.txt");
    write(v, "/b.txt", "bravo");
    makeLegacy(v, "/b.txt");
    write(v, "/gone.txt", "gone soon");
    (void)pass(v);
    write(v, "/docs/a.txt", "alpha two (vhf1)");
    (void)pass(v);
    write(v, "/docs/a.txt", "alpha three");
    makeLegacy(v, "/docs/a.txt");
    (void)pass(v);
    remove(v, "/gone.txt");
    test_support::versioned::trashTimeIsOver(v.id());
    (void)pass(v);   // trash purge: a delete marker on gone.txt
    evict(v, "/b.txt");
    write(v, "/new.txt", "never uploaded");   // the vault's sync waits during the migration anyway

    const auto legacyBefore = v.bucket->keys();
    const auto aUid = *row(v, "/docs/a.txt")->object_uid;
    const auto bUid = *row(v, "/b.txt")->object_uid;
    const auto newUid = *row(v, "/new.txt")->object_uid;
    v.bucket->md5Etags = true;
    v.bucket->clearRequests();

    const auto result = migrate(v);
    ASSERT_EQ(result.state, lm::State::CutOver) << result.error.value_or("");
    ASSERT_FALSE(result.error) << *result.error;
    EXPECT_TRUE(v.engine->opaqueLayout());
    EXPECT_TRUE(v.bucket->opaqueLayout()) << "the controller enforces the opaque_v1 rules from the cutover on";
    EXPECT_EQ(legacyRows(v), 0u) << "no legacy (gcm0) live row after the cutover";

    // History, oldest first, under each file's uid.
    EXPECT_EQ(opaqueHistory(v, aUid), (std::vector<std::string>{"alpha one", "alpha two (vhf1)", "alpha three"}))
        << "every retained version; the latest is the local copy's generation, uploaded from it (converted) once";
    EXPECT_EQ(opaqueHistory(v, bUid), (std::vector<std::string>{"bravo"})) << "the index-only file's object";
    EXPECT_EQ(opaqueHistory(v, newUid), (std::vector<std::string>{"never uploaded"}));
    // The deleted file's history: a fresh uid (no row names it any more) that keeps its path through the items.
    std::optional<crypto::id::ObjectUid> goneUid;
    for (const auto& it : Q::items(v.id()))
        if (it.legacy_key == std::optional<std::string>("gone.txt")) goneUid = it.object_uid;
    ASSERT_TRUE(goneUid);
    EXPECT_EQ(opaqueHistory(v, *goneUid), (std::vector<std::string>{"gone soon", "<deleted>"}));
    EXPECT_EQ(db::query::sync::ObjectIdentity::pathOfUid(v.id(), *goneUid), std::optional<sfs::path>("/gone.txt"));

    // Nothing legacy was written or deleted, and no request to o/ carried a name or metadata.
    for (const auto& k : legacyBefore) EXPECT_FALSE(v.bucket->history(k).empty()) << k;
    for (const auto& r : v.bucket->requests()) {
        if (r.op == VersionedBucket::Op::List) continue;
        if (keys::classify(r.key) == keys::KeyClass::Foreign) {
            EXPECT_TRUE(r.op == VersionedBucket::Op::Get || r.op == VersionedBucket::Op::Head)
                << "only reads of legacy keys: " << r.key;
        } else {
            EXPECT_TRUE(r.metadata.empty()) << r.key;
        }
    }

    // Every file reads, and opaque_v1 sync has nothing to transfer.
    EXPECT_EQ(readLocal(v, "/docs/a.txt"), "alpha three");
    EXPECT_EQ(readLocal(v, "/b.txt"), "bravo");
    EXPECT_EQ(readLocal(v, "/new.txt"), "never uploaded");
    const auto after = pass(v);
    EXPECT_EQ(transfers(after), 0u) << "the cutover recorded every object as both sides agree";

    const auto r = rowOf(v);
    EXPECT_TRUE(r.manifest_verified_at) << r.last_error.value_or("");
    ASSERT_TRUE(r.cleanup_after);
    EXPECT_GE(*r.cleanup_after - *r.cutover_at, 7 * 86400 - 5) << "default waiting period";
    EXPECT_NE(r.state, lm::State::Complete);
    const auto status = ops::vault_layout::status(superUser, v.id()).front();
    EXPECT_EQ(status.layout, "opaque_v1");
    EXPECT_GT(status.legacy_listed, 0u) << "legacy versions still carry names: never complete";
}

// LayoutMigrationCost: with MD5 ETags (no read-back beyond the sample), the requests and bytes the run sent are the
// estimate's, exactly.
// Files in the trash whose content only the bucket has: restorable after the cutover as before it, also when another file
// has the name by now. One nobody can read stops the migration.
TEST_F(LayoutMigrationTest, LayoutMigrationKeepsWhatWaitsInTheTrash) {
    const auto v = legacyVault();
    for (const auto* p : {"/a.txt", "/b.txt"}) write(v, p, std::string("first ") + p);
    (void)pass(v);
    for (const auto* p : {"/a.txt", "/b.txt"}) {
        evict(v, p);
        remove(v, p);
    }
    write(v, "/b.txt", "second");
    const auto done = migrate(v);
    ASSERT_EQ(done.state, lm::State::CutOver) << done.error.value_or("");
    const auto engine = runtime::Deps::get().storageManager->getEngine(v.id());
    const auto items = ops::trash::list(superUser, v.id()).items;
    ASSERT_EQ(items.size(), 2u);
    for (const auto& item : items) {
        EXPECT_EQ(item.content, "bucket") << item.path;
        const auto back = ops::trash::restore(superUser, v.id(), {item.id}).files.at(0);
        ASSERT_FALSE(back.error) << *back.error;
        const auto file = db::query::fs::File::getFileByPath(v.id(), *back.restored_to);
        ASSERT_TRUE(file);
        const auto reader = engine->openPlaintextReader(file, {.remote = storage::RemoteFetchPolicy::Hydrate});
        EXPECT_EQ(str(storage::readAll(*reader, 1 << 20)), "first " + item.path);
    }
    EXPECT_EQ(readLocal(v, "/b.txt"), "second");
}

// What a file held until it was replaced: its object moves on with the file, so the content comes here first.
TEST_F(LayoutMigrationTest, LayoutMigrationFetchesReplacedContentThatOnlyTheBucketHas) {
    auto v = legacyVault(Versioning::Unversioned);
    v.engine->setS3ProviderProfileForTesting(storage::s3::provider::resolve(vault::model::S3Provider::CloudflareR2));
    v.bucket->md5Etags = true;
    write(v, "/a.txt", "first");
    (void)pass(v);
    evict(v, "/a.txt");
    write(v, "/a.txt", "second");
    ASSERT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "bucket");
    const auto done = migrate(v);
    ASSERT_EQ(done.state, lm::State::CutOver) << done.error.value_or("");
    const auto item = ops::trash::list(superUser, v.id()).items.at(0);
    EXPECT_EQ(item.content, "here");
    const auto back = ops::trash::restore(superUser, v.id(), {item.id}).files.at(0);
    ASSERT_FALSE(back.error) << *back.error;
    EXPECT_EQ(readLocal(v, *back.restored_to), "first");
    EXPECT_EQ(readLocal(v, "/a.txt"), "second");
}

// What an upload's question says of the two contents (vault/Facts.hpp) is known after the migration as before it.
TEST_F(LayoutMigrationTest, LayoutMigrationKeepsWhatIsKnownOfTheContents) {
    const auto v = legacyVault();
    for (const auto* p : {"/here.txt", "/there.txt"})
        (void)fs::Filesystem::createFile({.path = p, .fuse_path = v.engine->vaultPathToFusePath(p), .buffer = {'x', 'y'},
                                          .engine = v.engine, .user = superUser, .overwrite = true, .source_modified_at = 1'000'000});
    (void)pass(v);
    evict(v, "/there.txt");
    const auto done = migrate(v);
    ASSERT_EQ(done.state, lm::State::CutOver) << done.error.value_or("");
    (void)db::query::fs::ContentFacts::sweep();
    crypto::hash::Blake2bStream hash;
    hash.update(std::vector<uint8_t>{'x', 'y'});
    const auto digest = hash.hexDigest();
    for (const auto* name : {"here.txt", "there.txt"}) {
        const auto a = ops::replace::check(superUser, v.id(), "/", {{.name = name, .size_bytes = 2, .modified_at = 500, .digest = digest}}).files.at(0);
        EXPECT_EQ(a.same, "now") << name;
        EXPECT_EQ(a.modified_at, 1'000'000) << name;
        EXPECT_TRUE(a.older) << name;
    }
}

TEST_F(LayoutMigrationTest, LayoutMigrationCostMatchesThePreflight) {
    auto v = legacyVault();
    write(v, "/x.bin", std::string(200'000, 'x'));
    makeLegacy(v, "/x.bin");
    write(v, "/y.txt", "why");
    (void)pass(v);
    write(v, "/x.bin", std::string(150'000, 'z'));
    (void)pass(v);
    evict(v, "/y.txt");
    v.bucket->md5Etags = true;

    std::optional<lm::Estimate> seen;
    auto d = deps();
    d.pricePreflight = [&](const storage::CloudEngine&, lm::Estimate& e, bool) { seen = e; };
    v.bucket->resetCounters();
    v.engine->onlyRemote().resetS3RequestMetrics();
    const auto result = migrate(v, d);
    ASSERT_EQ(result.state, lm::State::CutOver) << result.error.value_or("");
    ASSERT_TRUE(seen);
    const auto usage = rowOf(v).usage;
    ASSERT_TRUE(usage);
    EXPECT_EQ((*usage)["list_requests"].get<uint64_t>(), seen->list_requests);
    EXPECT_EQ((*usage)["head_requests"].get<uint64_t>(), seen->head_requests);
    EXPECT_EQ((*usage)["get_requests"].get<uint64_t>(), seen->get_requests);
    EXPECT_EQ((*usage)["put_requests"].get<uint64_t>(), seen->put_requests);
    EXPECT_EQ((*usage)["delete_requests"].get<uint64_t>(), seen->delete_requests);
    EXPECT_EQ((*usage)["uploaded_bytes"].get<uint64_t>(), seen->upload_bytes);
    EXPECT_EQ((*usage)["downloaded_bytes"].get<uint64_t>(), seen->download_bytes)
        << "small vault: the sample reads back every object";
    EXPECT_EQ(seen->versions, 2u) << "x.bin's first version (its second is the local copy's) and y.txt's (its only copy)";
    EXPECT_EQ(seen->current_files, 1u);
}

// A directory on an archive tier: its objects are written in it and, unreadable until a restore, proven by checksum
// only. Without MD5 ETags there is no such proof, and the migration says what to change.
TEST_F(LayoutMigrationTest, LayoutMigrationWritesEachDirectorysTierAndNeverReadsAnArchiveBack) {
    const auto archived = [] {
        auto v = legacyVault();
        v.engine->setS3ProviderProfileForTesting(storage::s3::provider::resolve(vault::model::S3Provider::AWS));
        v.engine->mkdir("/tapes", superUser);
        write(v, "/tapes/a.mkv", "tape");
        write(v, "/b.txt", "bravo");
        (void)pass(v);
        const auto tapes = db::query::fs::Directory::getDirectoryIdByPath(v.id(), "/tapes");
        EXPECT_TRUE(tapes && db::query::fs::DirectoryTier::set(remoteOf(v.id()), *tapes, "deep_archive"));
        return v;
    };
    auto v = archived();
    v.bucket->md5Etags = true;
    const auto result = migrate(v);
    ASSERT_EQ(result.state, lm::State::CutOver) << result.error.value_or("");
    const auto classOf = [&](const std::string& path) {
        return v.bucket->current(keys::contentKey(*row(v, path)->object_uid))->storage_class;
    };
    EXPECT_EQ(classOf("/tapes/a.mkv"), "DEEP_ARCHIVE");
    EXPECT_EQ(classOf("/b.txt"), std::nullopt);

    auto w = archived();
    w.bucket->md5Etags = false;
    const auto refused = migrate(w);
    EXPECT_NE(refused.state, lm::State::CutOver);
    ASSERT_TRUE(refused.error);
    EXPECT_NE(refused.error->find("deep_archive"), std::string::npos) << *refused.error;
    EXPECT_NE(refused.error->find("vh fs tier"), std::string::npos) << *refused.error;
}

// Non-MD5 ETags (SSE-KMS-like) are no proof: every PUT is read back and authenticated.
TEST_F(LayoutMigrationTest, LayoutMigrationNonMd5EtagsForceReadBack) {
    auto v = legacyVault();
    write(v, "/a.txt", "a");
    write(v, "/b.txt", "b");
    (void)pass(v);
    v.bucket->md5Etags = false;
    auto d = deps();
    d.sampleMinimum = 0;
    const auto result = migrate(v, d);
    ASSERT_EQ(result.state, lm::State::CutOver) << result.error.value_or("");
    unsigned objectGets = 0;
    for (const auto& r : v.bucket->requests())
        if (r.op == VersionedBucket::Op::Get && keys::classify(r.key) == keys::KeyClass::Content) ++objectGets;
    EXPECT_GE(objectGets, 2u) << "each re-sealed object read back";
}

// A legacy version that doesn't authenticate fails the migration: the vault stays path_v0, nothing is deleted, and a
// restart after the cause is gone resumes.
TEST_F(LayoutMigrationTest, LayoutMigrationVerificationFailureStaysPathV0) {
    auto v = legacyVault();
    write(v, "/t.txt", "tamper target");
    makeLegacy(v, "/t.txt");
    (void)pass(v);
    write(v, "/t.txt", "current");
    (void)pass(v);
    // The older (gcm0) version is corrupted in the provider.
    const auto history = v.bucket->history("t.txt");
    ASSERT_EQ(history.size(), 2u);
    v.bucket->tamper("t.txt", history.back().version_id, 3);
    const auto keysBefore = v.bucket->keys();

    const auto result = migrate(v);
    EXPECT_EQ(result.state, lm::State::Failed);
    EXPECT_NE(result.error.value_or("").find("authenticate"), std::string::npos) << result.error.value_or("");
    EXPECT_FALSE(v.engine->opaqueLayout());
    EXPECT_EQ(rowOf(v).state, lm::State::Failed);
    for (const auto& k : keysBefore) EXPECT_FALSE(v.bucket->history(k).empty()) << "nothing deleted: " << k;
    const auto vault = db::query::vault::Vault::getVault(v.id());
    EXPECT_EQ(std::dynamic_pointer_cast<vault::model::S3Vault>(vault)->storage_layout, vault::model::StorageLayout::PathV0);
    EXPECT_EQ(readLocal(v, "/t.txt"), "current") << "the vault keeps working on path_v0";
}

// A crash at any item resumes from the database: the second run finishes, every file reads, and verified items are
// not copied again.
TEST_F(LayoutMigrationTest, LayoutMigrationResumesAfterACrash) {
    auto v = legacyVault();
    for (int i = 0; i < 4; ++i) write(v, "/f" + std::to_string(i) + ".txt", "file " + std::to_string(i));
    (void)pass(v);
    for (int i = 0; i < 4; ++i) write(v, "/f" + std::to_string(i) + ".txt", "file " + std::to_string(i) + " v2");
    (void)pass(v);
    v.bucket->md5Etags = true;

    int items = 0;
    auto d = deps();
    d.afterStep = [&](const std::string_view step) {
        if (step.starts_with("item:") && ++items == 3) throw Crash{std::string(step)};
    };
    start(v);
    EXPECT_THROW((void)lm::run(v.engine, d), Crash);
    leases().releasePass(v.id());   // the crashed process held it
    EXPECT_FALSE(v.engine->opaqueLayout());
    v.bucket->clearRequests();

    const auto result = lm::run(v.engine, deps());
    ASSERT_EQ(result.state, lm::State::CutOver) << result.error.value_or("");
    for (int i = 0; i < 4; ++i) {
        EXPECT_EQ(readLocal(v, "/f" + std::to_string(i) + ".txt"), "file " + std::to_string(i) + " v2");
        const auto uid = *row(v, "/f" + std::to_string(i) + ".txt")->object_uid;
        const auto h = opaqueHistory(v, uid);
        ASSERT_FALSE(h.empty());
        EXPECT_EQ(h.front(), "file " + std::to_string(i));
        EXPECT_EQ(h.back(), "file " + std::to_string(i) + " v2");
    }
    unsigned objectPuts = 0;
    for (const auto& r : v.bucket->requests())
        if (r.op == VersionedBucket::Op::Put && keys::classify(r.key) == keys::KeyClass::Content) ++objectPuts;
    EXPECT_EQ(objectPuts, 8u - 3u) << "the three items verified before the crash are not copied again";
}

// Injected provider faults (a 503 on a PUT, a transport error on a GET) fail the run before the cutover; a restart
// resumes and finishes.
TEST_F(LayoutMigrationTest, LayoutMigrationFaultsFailThenResume) {
    auto v = legacyVault();
    write(v, "/a.txt", "a1");
    (void)pass(v);
    write(v, "/a.txt", "a2");
    (void)pass(v);
    v.bucket->failNext(VersionedBucket::Op::Put, VersionedBucket::Failure::Http503);
    auto result = migrate(v);
    EXPECT_EQ(result.state, lm::State::Failed);
    EXPECT_FALSE(v.engine->opaqueLayout());

    v.bucket->failNext(VersionedBucket::Op::Get, VersionedBucket::Failure::Transport);
    result = migrate(v);
    EXPECT_EQ(result.state, lm::State::Failed) << "attempt 2";

    result = migrate(v);
    ASSERT_EQ(result.state, lm::State::CutOver) << result.error.value_or("");
    EXPECT_EQ(rowOf(v).attempts, 2u);
    EXPECT_EQ(opaqueHistory(v, *row(v, "/a.txt")->object_uid), (std::vector<std::string>{"a1", "a2"}));
}

// An incomplete listing (a page fails) never becomes an inventory: nothing is copied, the vault stays path_v0.
TEST_F(LayoutMigrationTest, LayoutMigrationIncompleteListingRefuses) {
    auto v = legacyVault();
    write(v, "/a.txt", "a");
    (void)pass(v);
    v.bucket->failNext(VersionedBucket::Op::List, VersionedBucket::Failure::Http503);
    const auto puts = v.bucket->counters().put;
    const auto result = migrate(v);
    EXPECT_EQ(result.state, lm::State::Failed);
    EXPECT_EQ(v.bucket->counters().put, puts) << "nothing written on a partial picture";
    EXPECT_FALSE(v.engine->opaqueLayout());
}

// The bucket changed since the vault's last sync (another writer): the migration refuses before any write and says to
// sync first; a sync pass, then a restart, migrates.
TEST_F(LayoutMigrationTest, LayoutMigrationDivergedBucketRefusesUntilSynced) {
    auto v = legacyVault();
    write(v, "/d.txt", "ours");
    (void)pass(v);
    write(v, "/d.txt", "ours, later");
    (void)pass(v);
    // Another writer puts the first generation back as the current object; this vault hasn't synced since.
    const auto first = v.bucket->history("d.txt").back();
    (void)v.bucket->seed("d.txt", first.body, first.meta);

    const auto puts = v.bucket->counters().put;
    auto result = migrate(v);
    EXPECT_EQ(result.state, lm::State::Failed);
    EXPECT_NE(result.error.value_or("").find("sync"), std::string::npos) << result.error.value_or("");
    EXPECT_EQ(v.bucket->counters().put, puts);
}

// Cleanup: refused before the waiting period; the dry run lists exactly the inventoried legacy versions and markers;
// Object Lock retention and a legal hold block their versions (named, dated), a refused delete is reported, never
// done; status is cleanup_blocked until a complete listing shows nothing legacy, then complete. The o/ objects stay.
TEST_F(LayoutMigrationTest, LayoutMigrationCleanupRespectsWaitObjectLockAndRefusals) {
    auto v = legacyVault();
    write(v, "/a.txt", "a1");
    write(v, "/b.txt", "b1");
    write(v, "/c.txt", "c1");
    (void)pass(v);
    write(v, "/a.txt", "a2");
    (void)pass(v);
    v.bucket->md5Etags = true;
    ASSERT_EQ(migrate(v).state, lm::State::CutOver);

    EXPECT_THROW((void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = v.engine->vault->name}),
                 ops::Conflict)
        << "the waiting period has not ended";
    allowCleanupNow(v);

    const auto dry = ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = std::nullopt});
    EXPECT_TRUE(dry.dry_run);
    EXPECT_GE(dry.plan.deletable, 4u) << "a.txt x2, b.txt, c.txt and the old index manifest's versions";
    EXPECT_TRUE(dry.plan.kept.empty());
    EXPECT_THROW((void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = "not the name"}),
                 ops::Invalid);

    // Locks on two versions, and the key may not delete a third.
    const auto bVersion = v.bucket->history("b.txt").front().version_id;
    const auto cVersion = v.bucket->history("c.txt").front().version_id;
    v.bucket->lockVersion("b.txt", bVersion, "COMPLIANCE", std::time(nullptr) + 86400);
    v.bucket->setLegalHold("c.txt", cVersion, true);

    (void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = v.engine->vault->name});
    auto run = lm::runCleanup(*v.engine, {});
    EXPECT_EQ(run.state, lm::State::CleanupBlocked);
    EXPECT_EQ(run.deleted, dry.plan.deletable - 2);
    ASSERT_EQ(run.remaining.size(), 2u);
    std::map<std::string, lm::CleanupEntry> remaining;
    for (const auto& e : run.remaining) remaining[e.key] = e;
    EXPECT_EQ(remaining.at("b.txt").reason, "object_lock_retention");
    EXPECT_TRUE(remaining.at("b.txt").retain_until);
    EXPECT_EQ(remaining.at("c.txt").reason, "legal_hold");
    EXPECT_EQ(rowOf(v).state, lm::State::CleanupBlocked) << "never complete while a legacy version is listed";
    EXPECT_FALSE(v.bucket->history("b.txt").empty());
    EXPECT_TRUE(v.bucket->history("a.txt").empty()) << "deleted by version id, every one";

    // The hold is lifted; a refused delete (no permission) stays blocked and is reported, never done.
    v.bucket->setLegalHold("c.txt", cVersion, false);
    v.bucket->refuseDeletes = true;
    run = lm::runCleanup(*v.engine, {});
    EXPECT_EQ(run.state, lm::State::CleanupBlocked);
    EXPECT_EQ(run.deleted, 0u);
    bool refused = false;
    for (const auto& e : run.remaining) refused = refused || e.reason.starts_with("refused");
    EXPECT_TRUE(refused);
    EXPECT_FALSE(v.bucket->history("c.txt").empty());

    // Retention passes (its date is in the past now), deletes are allowed: complete.
    v.bucket->refuseDeletes = false;
    v.bucket->lockVersion("b.txt", bVersion, "COMPLIANCE", v.bucket->now() - 1);
    db::Transactions::exec("LayoutMigrationTest::retentionPassed", [&](pqxx::work& txn) {
        txn.exec("UPDATE vault_layout_migration_item SET retain_until = now() - interval '1 minute' "
                 "WHERE vault_id = $1 AND legacy_key = 'b.txt'", pqxx::params{v.id()});
    });
    run = lm::runCleanup(*v.engine, {});
    EXPECT_EQ(run.state, lm::State::Complete);
    EXPECT_TRUE(run.remaining.empty());
    EXPECT_TRUE(legacyKeys(v).empty());
    EXPECT_EQ(rowOf(v).state, lm::State::Complete);
    EXPECT_EQ(readLocal(v, "/a.txt"), "a2");
    EXPECT_EQ(opaqueHistory(v, *row(v, "/a.txt")->object_uid), (std::vector<std::string>{"a1", "a2"}));
}

// A protected bucket (protection lock) refuses the cleanup outright.
TEST_F(LayoutMigrationTest, LayoutMigrationProtectedBucketRefusesCleanup) {
    auto v = legacyVault();
    write(v, "/a.txt", "a");
    (void)pass(v);
    ASSERT_EQ(migrate(v).state, lm::State::CutOver);
    allowCleanupNow(v);
    storage::upstream::guard::setForTesting({storage::upstream::identityFor(*v.engine->onlyRemote().apiKey(),
                                                                            v.bucketName)});
    EXPECT_THROW((void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = v.engine->vault->name}),
                 ops::Error);
    storage::upstream::guard::clearForTesting();
    EXPECT_FALSE(v.bucket->history("a.txt").empty());
}

// Versions that can't be re-sealed now (an archive storage class) and objects that aren't Vaulthalla's (plaintext,
// no metadata) are kept, named in cleanup_blocked, never deleted.
TEST_F(LayoutMigrationTest, LayoutMigrationKeepsArchivedAndUnattributedVersions) {
    auto v = legacyVault();
    write(v, "/a.txt", "a");
    (void)pass(v);
    const auto current = *v.bucket->current("a.txt");
    (void)v.bucket->seed("old/archived.bin", current.body, current.meta, "DEEP_ARCHIVE");
    (void)v.bucket->seed("someone-elses.txt", std::string("plain text"));
    ASSERT_EQ(migrate(v).state, lm::State::CutOver) << rowOf(v).last_error.value_or("");
    allowCleanupNow(v);
    (void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = v.engine->vault->name});
    const auto run = lm::runCleanup(*v.engine, {});
    EXPECT_EQ(run.state, lm::State::CleanupBlocked);
    std::map<std::string, std::string> reasons;
    for (const auto& e : run.remaining) reasons[e.key] = e.reason;
    EXPECT_EQ(reasons["old/archived.bin"], lm::kArchived);
    EXPECT_EQ(reasons["someone-elses.txt"], lm::kUnattributed);
    EXPECT_FALSE(v.bucket->history("someone-elses.txt").empty());
    const auto status = ops::vault_layout::status(superUser, v.id()).front();
    EXPECT_EQ(status.blocked_total, 2u);
}

// An unversioned bucket (R2 has no versioning): current objects only, deleted by key after a HEAD shows the
// inventoried ETag.
TEST_F(LayoutMigrationTest, LayoutMigrationUnversionedBucket) {
    auto v = legacyVault(Versioning::Unversioned);
    v.engine->setS3ProviderProfileForTesting(storage::s3::provider::resolve(vault::model::S3Provider::CloudflareR2));
    write(v, "/u.txt", "u1");
    makeLegacy(v, "/u.txt");
    write(v, "/w.txt", "w1");
    (void)pass(v);
    evict(v, "/w.txt");
    v.bucket->md5Etags = true;
    ASSERT_EQ(migrate(v).state, lm::State::CutOver) << rowOf(v).last_error.value_or("");
    EXPECT_EQ(rowOf(v).versioned, std::optional<bool>(false));
    EXPECT_EQ(readLocal(v, "/u.txt"), "u1");
    EXPECT_EQ(readLocal(v, "/w.txt"), "w1");
    EXPECT_EQ(transfers(pass(v)), 0u);
    allowCleanupNow(v);
    (void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = v.engine->vault->name});
    const auto run = lm::runCleanup(*v.engine, {});
    EXPECT_EQ(run.state, lm::State::Complete);
    EXPECT_TRUE(legacyKeys(v).empty());
}

// A bucket without conditional writes that keeps versions (Backblaze B2; spec 06 §5): the migration is allowed onto it
// and its verifying state publishes the manifest as versions of the root.
TEST_F(LayoutMigrationTest, LayoutMigrationOntoABackblazeLikeBucketPublishesTheManifestAsVersions) {
    auto v = legacyVault();
    v.bucket->backblaze();
    v.bucket->md5Etags = true;
    db::query::vault::BucketCapability::record(remoteOf(v.id()), storage::s3::probeBucket(*v.bucket));
    write(v, "/a.txt", "a1");
    write(v, "/b.txt", "b1");
    (void)pass(v);   // the path_v0 index, written plainly
    write(v, "/a.txt", "a2");
    (void)pass(v);
    ASSERT_EQ(migrate(v).state, lm::State::CutOver) << rowOf(v).last_error.value_or("");
    EXPECT_EQ(db::query::vault::BucketCapability::get(remoteOf(v.id())).capability, vl::vaultfmt::manifest::WriteCapability::VersionLog);
    const auto state = db::query::sync::Manifest::state(remoteOf(v.id()));
    ASSERT_TRUE(state.epoch);
    ASSERT_TRUE(state.root_version_id) << "settled on a version of the root";
    const auto current = v.bucket->current(std::string(vl::vaultfmt::manifest::kRootKey));
    ASSERT_TRUE(current);
    EXPECT_EQ(current->version_id, *state.root_version_id);
    const auto root = vl::vaultfmt::manifest::openRoot(current->body, v.engine->encryptionManager->vaultUid(),
                                               [&](const uint32_t k) { return v.engine->encryptionManager->historicalKeySnapshot(k); });
    EXPECT_EQ(root.publish, std::string(vl::vaultfmt::manifest::kPublishVersionLog));
    EXPECT_EQ(readLocal(v, "/a.txt"), "a2");
    EXPECT_EQ(readLocal(v, "/b.txt"), "b1");
    EXPECT_EQ(transfers(pass(v)), 0u);
}

// The pending upstream backlog (local versioning): a generation never uploaded is replayed into o/<uid> between the
// history and the current content; one the bucket already holds is carried with its version and marked sent.
TEST_F(LayoutMigrationTest, LayoutMigrationReplaysTheBacklog) {
    auto v = legacyVault(Versioning::Enabled, Strategy::Mirror, /*localVersioning=*/true);
    write(v, "/k.txt", "k1");
    (void)pass(v);
    write(v, "/k.txt", "k2");   // k1 retained: pending, but already a version of the key
    write(v, "/k.txt", "k3");   // k2 retained: pending, never uploaded
    const auto pending = db::query::recovery::Generation::listPending(v.id(), 100);
    ASSERT_EQ(pending.size(), 2u);
    v.bucket->md5Etags = true;
    ASSERT_EQ(migrate(v).state, lm::State::CutOver) << rowOf(v).last_error.value_or("");
    EXPECT_EQ(opaqueHistory(v, *row(v, "/k.txt")->object_uid), (std::vector<std::string>{"k1", "k2", "k3"}));
    EXPECT_TRUE(db::query::recovery::Generation::listPending(v.id(), 100).empty()) << "both sent";
    for (const auto& g : pending) {
        const auto now = db::query::recovery::Generation::get(g.id);
        ASSERT_TRUE(now);
        EXPECT_TRUE(now->upstream_key && keys::classify(*now->upstream_key) == keys::KeyClass::Content);
    }
}

// #376 readiness: health says whether legacy content remains, and goes false once nothing legacy is left.
TEST_F(LayoutMigrationTest, LayoutMigrationHealthReportsLegacyContent) {
    auto v = legacyVault();
    write(v, "/a.txt", "a");
    (void)pass(v);
    auto legacy = Q::legacySummary();
    EXPECT_TRUE(legacy.remaining());
    EXPECT_TRUE(std::ranges::find(legacy.path_v0_vaults, v.id()) != legacy.path_v0_vaults.end());
    ASSERT_EQ(migrate(v).state, lm::State::CutOver);
    legacy = Q::legacySummary();
    EXPECT_TRUE(std::ranges::find(legacy.path_v0_vaults, v.id()) == legacy.path_v0_vaults.end());
    EXPECT_TRUE(std::ranges::find(legacy.migrations_unfinished, v.id()) != legacy.migrations_unfinished.end())
        << "cut over, legacy objects still listed";
    allowCleanupNow(v);
    (void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = v.engine->vault->name});
    ASSERT_EQ(lm::runCleanup(*v.engine, {}).state, lm::State::Complete);
    legacy = Q::legacySummary();
    EXPECT_TRUE(std::ranges::find(legacy.migrations_unfinished, v.id()) == legacy.migrations_unfinished.end());
}

// Who may: status needs the encryption-key View permission, start and cleanup the Rotate permission; a start is
// refused while one runs, and the encryption setting can't change under a running migration.
TEST_F(LayoutMigrationTest, LayoutMigrationOpsRefuse) {
    auto v = legacyVault();
    write(v, "/a.txt", "a");
    (void)pass(v);
    EXPECT_THROW((void)ops::vault_layout::status(nullptr, v.id()), ops::Denied);
    start(v);
    EXPECT_THROW(start(v), ops::Conflict) << "one migration at a time";
    EXPECT_THROW((void)ops::vault_layout::cleanup(superUser, {.vault_id = v.id(), .confirm = std::nullopt}), ops::Conflict)
        << "nothing to clean up before the cutover";
}

// The CLI: --status (text and JSON), the start, and --cleanup refused before the cutover.
TEST_F(LayoutMigrationTest, LayoutMigrationCli) {
    auto v = legacyVault();
    write(v, "/a.txt", "a");
    (void)pass(v);
    const auto router = std::make_shared<protocols::shell::Router>();
    protocols::shell::commands::vault::registerCommands(router);
    const auto id = std::to_string(v.id());

    auto r = router->executeLine("vault migrate-layout " + id + " --status --json", superUser, nullptr);
    ASSERT_EQ(r.exit_code, 0) << r.stderr_text << r.stdout_text;
    auto doc = nlohmann::json::parse(r.stdout_text);
    EXPECT_EQ(doc.at("layout"), "path_v0");
    EXPECT_TRUE(doc.at("migration").is_null());

    r = router->executeLine("vault migrate-layout " + id + " --cleanup", superUser, nullptr);
    EXPECT_NE(r.exit_code, 0) << "nothing to clean up before the cutover";

    r = router->executeLine("vault migrate-layout " + id + " --accept-unpriced", superUser, nullptr);
    ASSERT_EQ(r.exit_code, 0) << r.stderr_text << r.stdout_text;
    EXPECT_NE(r.stdout_text.find("started"), std::string::npos) << r.stdout_text;

    r = router->executeLine("vault migrate-layout " + id + " --status", superUser, nullptr);
    ASSERT_EQ(r.exit_code, 0) << r.stderr_text;
    EXPECT_NE(r.stdout_text.find("state:         copying"), std::string::npos) << r.stdout_text;
    ASSERT_EQ(lm::run(v.engine, deps()).state, lm::State::CutOver);
    r = router->executeLine("vault migrate-layout " + id + " --status --json", superUser, nullptr);
    ASSERT_EQ(r.exit_code, 0) << r.stderr_text;
    doc = nlohmann::json::parse(r.stdout_text);
    EXPECT_EQ(doc.at("layout"), "opaque_v1");
    EXPECT_EQ(doc.at("migration").at("state"), "cut_over");
}

}
