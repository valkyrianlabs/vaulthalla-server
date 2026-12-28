// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// A vault on an archive storage tier end to end, on the in-memory bucket: which objects take the class, what a read, a
// sync pass, a folder download and a rotation do with an archived file, and `vh fs restore`.

#include "../helpers/parity.hpp"
#include "../helpers/recovery_provider_harness.hpp"
#include "../helpers/remote_of.hpp"

#include "db/Transactions.hpp"
#include "fs/Filesystem.hpp"
#include "ops/Error.hpp"
#include "ops/FsRestore.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/fs.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

namespace vh::test_archive_tiers_db {

using namespace test_support::recovery_provider;
namespace versioned = test_support::versioned;
namespace sync_conflicts = test_support::sync_conflicts;
using storage::ContentArchived;

class ArchiveTiersTest : public ProviderHarness {
protected:
    static void setTier(const std::shared_ptr<storage::CloudEngine>& engine, const std::string& tier) {
        std::static_pointer_cast<vault::model::S3Vault>(engine->vault)->onlyRemote().storage_tier_id = tier;
        engine->setS3ProviderProfileForTesting(storage::s3::provider::resolve(vault::model::S3Provider::AWS));
    }

    static VFixture tieredVault(const std::string& tier, const Strategy strategy = Strategy::Cache) {
        auto f = versionedVault(strategy);
        setTier(f.engine, tier);
        return f;
    }

    // Uploaded, then only in the bucket.
    static void archive(const VFixture& f, const std::vector<std::string>& paths) {
        for (const auto& path : paths) put(f, path, "content of " + path);
        (void)runPass(f);
        for (const auto& path : paths) evict(f, path);
    }

    static std::optional<std::string> classOf(const std::shared_ptr<VersionedBucket>& bucket, const std::string& key) {
        const auto v = bucket->current(key);
        EXPECT_TRUE(v) << key;
        return v ? v->storage_class : std::nullopt;
    }

    static ops::fs::RestoreReport restore(const VFixture& f, const std::string& path, const bool send,
                                          const sync_conflicts::UserPtr& actor = superUser) {
        return ops::fs::restore(actor, {.vault_id = f.vault->id, .path = path, .days = 3, .bulk = true, .send = send});
    }

    static std::string readError(const VFixture& f, const std::string& path) {
        try {
            (void)readVia(f, path);
        } catch (const ContentArchived& e) {
            return e.what();
        }
        return "read";
    }
};

// path_v0: file content takes the tier; the index manifest, which the next pass must read, never does.
TEST_F(ArchiveTiersTest, OnlyFileContentTakesTheTierOnAPathVault) {
    for (const char* tier : {"glacier", "deep_archive"}) {
        const auto f = tieredVault(tier);
        const std::string wire = tier == std::string("glacier") ? "GLACIER" : "DEEP_ARCHIVE";
        put(f, "/tapes/one.mkv", "one");
        put(f, "/two.mkv", "two");
        (void)runPass(f);
        unsigned content = 0;
        for (const auto& key : f.bucket->keys()) {
            if (key.starts_with(".vaulthalla/")) EXPECT_EQ(classOf(f.bucket, key), std::nullopt) << key;
            else {
                EXPECT_EQ(classOf(f.bucket, key), wire) << key;
                ++content;
            }
        }
        EXPECT_EQ(content, 2u);
        EXPECT_TRUE(f.bucket->current(".vaulthalla/index-v1.json"));
        const auto row = db::query::sync::RemoteObjectIndex::getFile(remoteOf(f.vault->id), "tapes/one.mkv");
        ASSERT_TRUE(row);
        EXPECT_EQ(row->remote_storage_class, wire);
        // The next pass opens the vault from its manifest and finds nothing to do.
        EXPECT_EQ(transfers(runPass(f)), 0u);
    }
}

// The other two ways content is written: in parts, and as a provider-side copy of an earlier version.
TEST_F(ArchiveTiersTest, MultipartUploadsAndProviderCopiesTakeTheTier) {
    namespace rp = recovery::provider;
    const auto f = tieredVault("glacier_ir");
    put(f, "/big.mkv", std::string(storage::s3::Controller::MIN_PART_SIZE + 1024, 'v'));
    (void)runPass(f);
    const auto big = f.bucket->current("big.mkv");
    ASSERT_TRUE(big);
    EXPECT_TRUE(big->etag.find('-') != std::string::npos) << "uploaded in parts: " << big->etag;
    EXPECT_EQ(big->storage_class, "GLACIER_IR");

    // Two versions uploaded before the tier was chosen, the first one restored after.
    const auto g = versionedVault();
    for (const char* text : {"first", "second"}) {
        put(g, "/a.txt", text);
        (void)runPass(g);
    }
    EXPECT_EQ(classOf(g.bucket, "a.txt"), std::nullopt);
    setTier(g.engine, "glacier_ir");
    const auto item = rp::planFor(g.engine, history(g, "/a.txt").back());
    EXPECT_EQ(item.method, "provider_copy");
    const auto copies = g.bucket->counters().copy;
    EXPECT_EQ(rp::restore(g.engine, item, item.destination_source_id, restoreOptions()).outcome, "restored");
    EXPECT_EQ(g.bucket->counters().copy, copies + 1);
    EXPECT_EQ(classOf(g.bucket, "a.txt"), "GLACIER_IR");
}

// opaque_v1: layout.json, root, the segments and the key envelopes stay readable at once; o/<uid> takes the tier.
TEST_F(ArchiveTiersTest, OnlyFileContentTakesTheTierOnAnOpaqueVault) {
    const auto v = versioned::makeCloudVault(superUser, "arch", Versioning::Enabled, true);
    setTier(v.engine, "deep_archive");
    const auto write = [&](const std::string& path, const std::string& text) {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = v.engine->vaultPathToFusePath(path),
                                          .buffer = sync_conflicts::bytes(text), .engine = v.engine, .user = superUser,
                                          .overwrite = true});
        (void)versioned::runSyncPass(v.engine, {.purgeTrash = true, .remoteOnlyActions = true, .expectOk = true});
    };
    write("/one.mkv", "one");
    write("/two.mkv", "two");
    write("/one.mkv", "one again");
    unsigned content = 0, segments = 0;
    for (const auto& key : v.bucket->keys())
        for (const auto& version : v.bucket->history(key)) {
            if (version.delete_marker) continue;
            if (key.starts_with("o/")) {
                EXPECT_EQ(version.storage_class, "DEEP_ARCHIVE") << key;
                ++content;
            } else {
                EXPECT_EQ(version.storage_class, std::nullopt) << key;
            }
            if (key.starts_with(".vaulthalla/seg/")) ++segments;
        }
    EXPECT_GE(content, 2u);
    EXPECT_GE(segments, 1u);
    EXPECT_TRUE(v.bucket->current(".vaulthalla/layout.json"));
    EXPECT_TRUE(v.bucket->current(".vaulthalla/root"));
}

// A read of an archived file says so, downloads nothing and leaves nothing behind; so does the sync pass.
TEST_F(ArchiveTiersTest, AnArchivedFileIsRefusedUntilItsRestoreHasFinished) {
    auto f = tieredVault("deep_archive");
    archive(f, {"/tapes/one.mkv"});
    f.bucket->resetCounters();
    EXPECT_EQ(readError(f, "/tapes/one.mkv"),
              "archived in DEEP_ARCHIVE: request a restore first (vh fs restore): /tapes/one.mkv");
    EXPECT_FALSE(std::filesystem::exists(backingOf(f, "/tapes/one.mkv")));
    EXPECT_EQ(f.bucket->counters().get, 0u);

    // A strategy that wants every file here plans no download and doesn't fail.
    f.engine->remote_policy()->strategy = Strategy::Mirror;
    EXPECT_EQ(transfers(runPass(f)), 0u);
    EXPECT_EQ(f.bucket->counters().body_gets, 0u);

    const auto sent = restore(f, "/tapes/one.mkv", true);
    EXPECT_EQ(sent.requested, 1u);
    EXPECT_NE(readError(f, "/tapes/one.mkv").find("its restore has not finished yet"), std::string::npos);

    f.bucket->finishRestore("tapes/one.mkv");
    EXPECT_EQ(restore(f, "/tapes/one.mkv", false).restored.files, 1u);
    EXPECT_EQ(readVia(f, "/tapes/one.mkv"), "content of /tapes/one.mkv");
}

TEST_F(ArchiveTiersTest, RestoreReportsFirstAndRequestsOnlyWhenAsked) {
    const auto f = tieredVault("glacier");
    archive(f, {"/tapes/one.mkv", "/tapes/more/two.mkv", "/other.mkv"});
    put(f, "/tapes/here.txt", "local");

    const auto report = restore(f, "/tapes", false);
    EXPECT_TRUE(report.folder);
    EXPECT_EQ(report.seen, 3u);
    EXPECT_EQ(report.local, 1u);
    ASSERT_TRUE(report.archived.contains("GLACIER"));
    EXPECT_EQ(report.archived.at("GLACIER").files, 2u);
    EXPECT_GT(report.archived.at("GLACIER").bytes, 0u);
    EXPECT_TRUE(f.bucket->restores().empty()) << "a report requests nothing";

    const auto sent = restore(f, "/tapes", true);
    EXPECT_EQ(sent.requested, 2u);
    EXPECT_EQ(sent.left, 0u);
    const auto asked = f.bucket->restores();
    ASSERT_EQ(asked.size(), 2u);
    for (const auto& r : asked) {
        EXPECT_TRUE(r.key.starts_with("tapes/")) << r.key;
        EXPECT_EQ(r.options.days, 3u);
        EXPECT_TRUE(r.options.bulk);
    }

    // Asked again: under way, nothing is sent twice. Done: readable, with its expiry.
    const auto again = restore(f, "/tapes", true);
    EXPECT_EQ(again.requested, 0u);
    EXPECT_EQ(again.restoring.files, 2u);
    EXPECT_EQ(f.bucket->restores().size(), 2u);
    f.bucket->finishRestore("tapes/one.mkv");
    const auto one = restore(f, "/tapes/one.mkv", false);
    EXPECT_FALSE(one.folder);
    EXPECT_EQ(one.restored.files, 1u);
    EXPECT_EQ(one.restored_until, "Fri, 02 Jan 2027 00:00:00 GMT");
}

TEST_F(ArchiveTiersTest, RestoreRefusesWhatItCannotDoOrTheActorMayNot) {
    const auto f = tieredVault("glacier");
    archive(f, {"/tapes/one.mkv"});
    EXPECT_THROW((void)restore(f, "/missing", false), ops::NotFound);
    EXPECT_THROW((void)ops::fs::restore(superUser, {.vault_id = f.vault->id, .path = "/tapes", .days = 0}), ops::Invalid);
    EXPECT_THROW((void)ops::fs::restore(superUser, {.vault_id = f.vault->id, .path = "/tapes", .days = 366}),
                 ops::Invalid);
    // Without a role on the vault the file doesn't exist for them, or is denied; nothing is requested either way.
    const auto stranger = createUser("stranger", "unprivileged");
    EXPECT_THROW((void)restore(f, "/tapes/one.mkv", true, stranger), ops::Error);
    EXPECT_TRUE(f.bucket->restores().empty());

    const auto local = ops::vaults::create(superUser, {.name = "arch_local_" + sync_conflicts::tag(),
                                                       .type = vault::model::VaultType::Local});
    EXPECT_THROW((void)ops::fs::restore(superUser, {.vault_id = local->id, .path = "/"}), ops::Invalid);

    // The provider turns the first one down: it stops there and says why.
    const auto g = tieredVault("glacier");
    archive(g, {"/a", "/b"});
    g.bucket->failNext(VersionedBucket::Op::Put, VersionedBucket::Failure::Http503, 1);
    const auto partly = restore(g, "/", true);
    EXPECT_EQ(partly.failed, 1u);
    EXPECT_EQ(partly.requested, 1u);
    EXPECT_EQ(partly.failures.size(), 1u);
}

TEST_F(ArchiveTiersTest, TheCommandShowsTheCountBeforeItRequests) {
    const auto f = tieredVault("deep_archive");
    archive(f, {"/tapes/one.mkv", "/tapes/two.mkv"});
    const auto router = vh::test::parity::shellRouter();
    protocols::shell::commands::registerFsCommands(router);
    const auto vaultId = std::to_string(f.vault->id);

    const auto [code, text] = vh::test::parity::cli(*router, "fs restore " + vaultId + " /tapes --tier bulk", superUser);
    EXPECT_EQ(code, 0) << text;
    for (const char* said : {"archived in DEEP_ARCHIVE: 2 files", "up to 48 hours", "The cost is unknown",
                             "Nothing was requested. Add --yes"})
        EXPECT_NE(text.find(said), std::string::npos) << said << "\n" << text;
    EXPECT_TRUE(f.bucket->restores().empty());

    const auto [sentCode, sentText] =
        vh::test::parity::cli(*router, "fs restore " + vaultId + " /tapes --yes --days 10", superUser);
    EXPECT_EQ(sentCode, 0) << sentText;
    EXPECT_NE(sentText.find("requested now:                 2 files"), std::string::npos) << sentText;
    ASSERT_EQ(f.bucket->restores().size(), 2u);
    EXPECT_EQ(f.bucket->restores()[0].options.days, 10u);
    EXPECT_FALSE(f.bucket->restores()[0].options.bulk);

    for (const char* bad : {" /tapes --tier expedited", " /tapes --days soon", " /tapes --days 0", " /nowhere"})
        EXPECT_NE(vh::test::parity::cli(*router, "fs restore " + vaultId + bad, superUser).first, 0) << bad;
}

// Asked before a ZIP starts: the first member that would break it off.
TEST_F(ArchiveTiersTest, AFolderDownloadFindsTheArchivedMemberFirst) {
    const auto f = tieredVault("glacier");
    archive(f, {"/tapes/one.mkv"});
    put(f, "/tapes/here.txt", "local");
    const auto file = [&](const std::string& path) { return db::query::fs::File::getFileByPath(f.vault->id, path); };
    EXPECT_FALSE(f.engine->firstArchived({file("/tapes/here.txt")}));
    const auto blocked = f.engine->firstArchived({file("/tapes/here.txt"), file("/tapes/one.mkv")});
    ASSERT_TRUE(blocked);
    EXPECT_NE(std::string(blocked->what()).find("/tapes/one.mkv"), std::string::npos);
    (void)restore(f, "/tapes/one.mkv", true);
    EXPECT_TRUE(f.engine->firstArchived({file("/tapes/one.mkv")}));
    f.bucket->finishRestore("tapes/one.mkv");
    EXPECT_FALSE(f.engine->firstArchived({file("/tapes/one.mkv")}));
}

// A replacement of an archived file needs no restore: the new version is written, and archived again.
TEST_F(ArchiveTiersTest, AnArchivedFileCanBeReplaced) {
    const auto f = tieredVault("deep_archive");
    archive(f, {"/a.mkv"});
    put(f, "/a.mkv", "new take");
    EXPECT_EQ(transfers(runPass(f)), 1u);
    EXPECT_EQ(classOf(f.bucket, "a.mkv"), "DEEP_ARCHIVE");
    EXPECT_EQ(readVia(f, "/a.mkv"), "new take");
    evict(f, "/a.mkv");
    EXPECT_NE(readError(f, "/a.mkv").find("request a restore first"), std::string::npos);
}

// Glacier Instant Retrieval is read like Standard.
TEST_F(ArchiveTiersTest, GlacierInstantRetrievalIsReadAtOnce) {
    const auto f = tieredVault("glacier_ir");
    archive(f, {"/a.mkv"});
    EXPECT_EQ(classOf(f.bucket, "a.mkv"), "GLACIER_IR");
    EXPECT_EQ(readVia(f, "/a.mkv"), "content of /a.mkv");
    const auto report = restore(f, "/", true);
    EXPECT_EQ(report.requested, 0u);
}

}
