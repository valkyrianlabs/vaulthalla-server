// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Storage tiers by directory (migration 202, Remote::contentTierAt, ops::fs::tier, `vh fs tier`) on the in-memory
// bucket: which tier a path gets, that every way of writing content takes it, and what applying it rewrites.

#include "../helpers/parity.hpp"
#include "../helpers/recovery_provider_harness.hpp"
#include "../helpers/remote_of.hpp"

#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/Filesystem.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "ops/FsTier.hpp"
#include "ops/Roles.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/fs.hpp"
#include "seed/include/SqlDeployer.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

namespace vh::test_directory_tiers_db {

using namespace test_support::recovery_provider;
namespace versioned = test_support::versioned;
namespace sync_conflicts = test_support::sync_conflicts;
namespace tier = ops::fs::tier;
using Setting = db::query::fs::DirectoryTier;
using Index = db::query::sync::RemoteObjectIndex;

class DirectoryTiersTest : public ProviderHarness {
protected:
    // An AWS vault with this tier of its own ("": the provider's default).
    static VFixture awsVault(const std::string& vaultTier = "", const Versioning mode = Versioning::Enabled) {
        auto f = versionedVault(Strategy::Cache, true, mode);
        setVaultTier(f.engine, vaultTier);
        return f;
    }

    static VFixture opaqueVault() {
        const auto v = versioned::makeCloudVault(superUser, "dirtier", Versioning::Enabled, true);
        VFixture f{.vault = v.engine->vault, .engine = v.engine, .bucket = v.bucket};
        setVaultTier(f.engine, "");
        return f;
    }

    static void setVaultTier(const std::shared_ptr<storage::CloudEngine>& engine, const std::string& id) {
        std::static_pointer_cast<vault::model::S3Vault>(engine->vault)->onlyRemote().storage_tier_id =
            id.empty() ? std::nullopt : std::make_optional(id);
        engine->setS3ProviderProfileForTesting(storage::s3::provider::resolve(vault::model::S3Provider::AWS));
    }

    static void mkdirs(const VFixture& f, const std::vector<std::string>& paths) {
        for (const auto& p : paths) ops::fs::mkdir(superUser, f.vault->id, p);
    }

    static tier::View set(const VFixture& f, const std::string& path, const std::string& id) {
        return tier::set(superUser, f.vault->id, path, id);
    }

    static std::string tierAt(const VFixture& f, const std::string& path) {
        const auto t = f.engine->onlyRemote().contentTierFor(path);
        return t ? t->id : "default";
    }

    static std::string sourceOf(const VFixture& f, const std::string& path) {
        const auto t = f.engine->onlyRemote().contentTierAt(path);
        return t.directory ? t.directory->string() : "vault";
    }

    static std::string classOf(const VFixture& f, const std::string& path) {
        const auto file = db::query::fs::File::getFileByPath(f.vault->id, path);
        EXPECT_TRUE(file) << path;
        const auto key = file ? f.engine->objectKeyOf(*file) : std::string{};
        const auto v = f.bucket->current(key);
        EXPECT_TRUE(v) << path << " (" << key << ")";
        return v ? v->storage_class.value_or("-") : "missing";
    }

    // Files uploaded to a vault before any tier was set.
    static void upload(const VFixture& f, const std::vector<std::string>& paths) {
        for (const auto& p : paths) put(f, p, "content of " + p);
        (void)versioned::runSyncPass(f.engine, {.purgeTrash = true, .remoteOnlyActions = true, .expectOk = true});
    }

    static tier::ApplyReport apply(const VFixture& f, const std::string& path, const bool send) {
        return tier::apply(superUser, f.vault->id, path, send);
    }

    static int rename(const VFixture& f, const std::string& from, const std::string& to) {
        return fs::Filesystem::rename(f.engine->vaultPathToFusePath(from), f.engine->vaultPathToFusePath(to), superUser,
                                      f.engine);
    }
};

TEST_F(DirectoryTiersTest, TheNearestDirectoryWithATierDecides) {
    const auto f = awsVault("standard_ia");
    mkdirs(f, {"/tapes", "/tapes/live", "/tapes/live/2026", "/tapes2"});
    EXPECT_EQ(tierAt(f, "/tapes/a"), "standard_ia");
    EXPECT_EQ(sourceOf(f, "/tapes/a"), "vault");

    (void)set(f, "/tapes", "deep_archive");
    (void)set(f, "/tapes/live", "standard");
    EXPECT_EQ(tierAt(f, "/tapes/a"), "deep_archive");
    EXPECT_EQ(tierAt(f, "tapes/a"), "deep_archive") << "with or without the leading slash";
    EXPECT_EQ(tierAt(f, "/tapes"), "deep_archive") << "the directory itself";
    EXPECT_EQ(tierAt(f, "/tapes/not/made/yet"), "deep_archive");
    EXPECT_EQ(tierAt(f, "/tapes/live/2026/a"), "standard");
    EXPECT_EQ(sourceOf(f, "/tapes/live/2026/a"), "/tapes/live");
    EXPECT_EQ(tierAt(f, "/tapes2/a"), "standard_ia") << "a name that only starts the same";
    EXPECT_EQ(tierAt(f, "/a"), "standard_ia");

    // The top folder stands for the whole vault, below any deeper setting.
    (void)set(f, "/", "glacier_ir");
    EXPECT_EQ(tierAt(f, "/a"), "glacier_ir");
    EXPECT_EQ(sourceOf(f, "/tapes2/a"), "/");
    EXPECT_EQ(tierAt(f, "/tapes/a"), "deep_archive");

    (void)tier::clear(superUser, f.vault->id, "/tapes/live");
    EXPECT_EQ(tierAt(f, "/tapes/live/2026/a"), "deep_archive");

    // Another vault's settings are its own.
    const auto g = awsVault();
    EXPECT_EQ(tierAt(g, "/tapes/a"), "default");
}

TEST_F(DirectoryTiersTest, TheSettingFollowsItsDirectoryAndGoesWithIt) {
    const auto f = awsVault();
    mkdirs(f, {"/tapes", "/tapes/live", "/old", "/gone"});
    (void)set(f, "/tapes", "glacier");
    (void)set(f, "/tapes/live", "standard");
    EXPECT_EQ(tierAt(f, "/tapes/a"), "glacier");   // cached from here on

    ASSERT_EQ(rename(f, "/tapes", "/reels"), 0);
    EXPECT_EQ(tierAt(f, "/tapes/a"), "default");
    EXPECT_EQ(tierAt(f, "/reels/a"), "glacier");
    EXPECT_EQ(tierAt(f, "/reels/live/a"), "standard");

    // Out of a tiered directory, the subdirectory keeps its own and nothing else.
    ops::fs::move(superUser, f.vault->id, "/reels/live", "/old/live", false);
    EXPECT_EQ(tierAt(f, "/old/live/a"), "standard");
    EXPECT_EQ(tierAt(f, "/reels/live/a"), "glacier");

    // Deleted, it is gone: a new directory of the name starts without one.
    ops::fs::remove(superUser, f.vault->id, "/reels");
    EXPECT_EQ(tierAt(f, "/reels/a"), "default");
    mkdirs(f, {"/reels"});
    EXPECT_EQ(tierAt(f, "/reels/a"), "default");
    ops::fs::remove(superUser, f.vault->id, "/old");
    EXPECT_TRUE(Setting::list(remoteOf(f.vault->id)).empty());
}

// The answer is kept between writes: only an announced change is looked up again.
TEST_F(DirectoryTiersTest, TheSettingsAreReadOncePerChange) {
    const auto f = awsVault();
    mkdirs(f, {"/tapes"});
    (void)set(f, "/tapes", "glacier");
    EXPECT_EQ(tierAt(f, "/tapes/a"), "glacier");
    const auto epoch = Setting::epoch();
    db::Transactions::exec("test::behindItsBack", [&](pqxx::work& txn) {
        txn.exec("UPDATE directory_storage_tier SET tier_id = 'deep_archive'");
    });
    EXPECT_EQ(tierAt(f, "/tapes/a"), "glacier") << "no query for this upload";
    EXPECT_EQ(Setting::epoch(), epoch);
    Setting::changed();
    EXPECT_EQ(tierAt(f, "/tapes/a"), "deep_archive");
}

// path_v0, a tier on the top folder: single PUTs, uploads in parts and provider copies take it, the manifest doesn't.
TEST_F(DirectoryTiersTest, EveryContentWriteOnAPathVaultTakesItsDirectorysTier) {
    namespace rp = recovery::provider;
    const auto f = awsVault();
    upload(f, {"/a.txt"});
    put(f, "/a.txt", "second");
    (void)runPass(f);
    mkdirs(f, {"/tapes"});
    (void)set(f, "/", "standard_ia");
    (void)set(f, "/tapes", "deep_archive");

    put(f, "/tapes/one.mkv", "one");
    put(f, "/tapes/big.mkv", std::string(storage::s3::Controller::MIN_PART_SIZE + 1024, 'v'));
    put(f, "/two.mkv", "two");
    (void)runPass(f);
    EXPECT_EQ(classOf(f, "/tapes/one.mkv"), "DEEP_ARCHIVE");
    EXPECT_EQ(classOf(f, "/tapes/big.mkv"), "DEEP_ARCHIVE");
    EXPECT_NE(f.bucket->current("tapes/big.mkv")->etag.find('-'), std::string::npos) << "uploaded in parts";
    EXPECT_EQ(classOf(f, "/two.mkv"), "STANDARD_IA");
    EXPECT_EQ(classOf(f, "/a.txt"), "-") << "a file already stored is left alone";
    EXPECT_EQ(Index::getFile(remoteOf(f.vault->id), "tapes/one.mkv")->remote_storage_class, "DEEP_ARCHIVE");
    EXPECT_EQ(Index::getFile(remoteOf(f.vault->id), "two.mkv")->remote_storage_class, "STANDARD_IA");

    const auto item = rp::planFor(f.engine, history(f, "/a.txt").back());
    EXPECT_EQ(item.method, "provider_copy");
    EXPECT_EQ(rp::restore(f.engine, item, item.destination_source_id, restoreOptions()).outcome, "restored");
    EXPECT_EQ(classOf(f, "/a.txt"), "STANDARD_IA");

    // Objects named by path: a moved file is a new object, and takes the tier where it is now.
    ASSERT_EQ(rename(f, "/two.mkv", "/tapes/two.mkv"), 0);
    upload(f, {});
    EXPECT_EQ(classOf(f, "/tapes/two.mkv"), "DEEP_ARCHIVE");
    EXPECT_FALSE(tier::show(superUser, f.vault->id, "/tapes/two.mkv").differs);

    unsigned bookkeeping = 0;
    for (const auto& key : f.bucket->keys())
        if (key.starts_with(".vaulthalla/")) {
            ++bookkeeping;
            EXPECT_EQ(f.bucket->current(key)->storage_class, std::nullopt) << key;
        }
    EXPECT_GE(bookkeeping, 1u);
    EXPECT_EQ(transfers(runPass(f)), 0u);
}

// opaque_v1: the objects are named by the files' ids, but the directories are this server's own rows.
TEST_F(DirectoryTiersTest, AnOpaqueVaultHasDirectoryTiersToo) {
    const auto f = opaqueVault();
    mkdirs(f, {"/tapes", "/tapes/live"});
    (void)set(f, "/", "standard_ia");
    (void)set(f, "/tapes", "deep_archive");
    (void)set(f, "/tapes/live", "standard");
    upload(f, {"/one.mkv", "/tapes/two.mkv", "/tapes/live/three.mkv"});
    EXPECT_EQ(classOf(f, "/one.mkv"), "STANDARD_IA");
    EXPECT_EQ(classOf(f, "/tapes/two.mkv"), "DEEP_ARCHIVE");
    EXPECT_EQ(classOf(f, "/tapes/live/three.mkv"), "-") << "STANDARD, as the fake shows it";
    unsigned bookkeeping = 0;
    for (const auto& key : f.bucket->keys())
        if (!key.starts_with("o/"))
            for (const auto& v : f.bucket->history(key)) {
                ++bookkeeping;
                EXPECT_EQ(v.storage_class, std::nullopt) << key;
            }
    EXPECT_GE(bookkeeping, 3u);

    // Moving changes no object: the file keeps its class, and show says that differs.
    ops::fs::move(superUser, f.vault->id, "/tapes/live/three.mkv", "/tapes/three.mkv", false);
    upload(f, {});
    EXPECT_EQ(classOf(f, "/tapes/three.mkv"), "-");
    const auto view = tier::show(superUser, f.vault->id, "/tapes/three.mkv");
    ASSERT_TRUE(view.tier);
    EXPECT_EQ(view.tier->id, "deep_archive");
    EXPECT_EQ(view.from, "/tapes");
    EXPECT_EQ(view.object_class, "STANDARD");
    EXPECT_TRUE(view.differs);
    EXPECT_FALSE(tier::show(superUser, f.vault->id, "/tapes/two.mkv").differs);
}

TEST_F(DirectoryTiersTest, SettingATierIsCheckedLikeTheVaultsOwn) {
    const auto f = awsVault();
    upload(f, {"/tapes/one.mkv"});
    EXPECT_THROW((void)set(f, "/tapes", "platinum"), ops::Invalid);
    EXPECT_THROW((void)set(f, "/tapes", "infrequent_access"), ops::Invalid) << "R2's, not AWS's";
    EXPECT_THROW((void)set(f, "/tapes", "default"), ops::Invalid);
    EXPECT_THROW((void)set(f, "/tapes/one.mkv", "glacier"), ops::Invalid);
    EXPECT_THROW((void)set(f, "/missing", "glacier"), ops::NotFound);

    const auto local = ops::vaults::create(superUser, {.name = "dt_local_" + sync_conflicts::tag(),
                                                       .type = vault::model::VaultType::Local});
    EXPECT_THROW((void)tier::set(superUser, local->id, "/", "glacier"), ops::Invalid);
    EXPECT_THROW((void)tier::show(superUser, local->id, "/"), ops::Invalid);

    // No role on the vault: refused. A role that reads and writes its files: may look, not change.
    const auto stranger = createUser("dt_stranger", "unprivileged");
    EXPECT_THROW((void)tier::show(stranger, f.vault->id, "/tapes"), ops::Error);
    EXPECT_THROW((void)tier::set(stranger, f.vault->id, "/tapes", "glacier"), ops::Error);
    const auto member = createUser("dt_member", "unprivileged");
    (void)ops::roles::assignVaultRole(superUser, {.target = {.vault_id = f.vault->id,
                                                             .subject = {.type = "user", .id = member->id}},
                                                  .role = "power_user"});
    const auto now = vh::identities::manager().user(member->id);
    EXPECT_NO_THROW((void)tier::show(now, f.vault->id, "/tapes"));
    EXPECT_THROW((void)tier::set(now, f.vault->id, "/tapes", "glacier"), ops::Denied);
    EXPECT_THROW((void)tier::clear(now, f.vault->id, "/tapes"), ops::Denied);
    EXPECT_THROW((void)tier::apply(now, f.vault->id, "/tapes", false), ops::Denied);
    EXPECT_TRUE(Setting::list(remoteOf(f.vault->id)).empty());
}

// A tier the provider doesn't know (a setting of another provider's) writes nothing in some other tier instead.
TEST_F(DirectoryTiersTest, AStoredTierTheProviderDoesNotOfferStopsWritesBelowIt) {
    const auto f = awsVault();
    mkdirs(f, {"/tapes"});
    const auto view = set(f, "/tapes", "glacier");
    ASSERT_TRUE(view.tier);
    f.engine->setS3ProviderProfileForTesting(storage::s3::provider::resolve(vault::model::S3Provider::CloudflareR2));
    EXPECT_THROW((void)f.engine->onlyRemote().contentTierFor("/tapes/a"), std::runtime_error);
    EXPECT_EQ(tierAt(f, "/a"), "default");
    const auto shown = tier::show(superUser, f.vault->id, "/tapes");
    ASSERT_TRUE(shown.problem);
    EXPECT_NE(shown.problem->find("/tapes"), std::string::npos) << *shown.problem;

    // So the vault doesn't move to a key of such a provider while the setting is there.
    auto r2 = std::make_shared<vault::model::APIKey>(
        superUser->id, "dt_r2_" + sync_conflicts::tag(), vault::model::S3Provider::CloudflareR2, "R2TESTACCESSKEY00000",
        "secret-value-0000000000000000000000000", "auto", "https://acct.r2.cloudflarestorage.com");
    ops::vaults::Update change;
    change.id = f.vault->id;
    change.api_key_id = runtime::Deps::get().apiKeyManager->addAPIKey(r2);
    try {
        (void)ops::vaults::update(superUser, change);
        ADD_FAILURE() << "the vault moved to a provider without the directory's tier";
    } catch (const ops::Invalid& e) {
        EXPECT_NE(std::string(e.what()).find("/tapes"), std::string::npos) << e.what();
    }
}

TEST_F(DirectoryTiersTest, ApplyReportsFirstThenRewritesWhatDiffers) {
    for (const bool opaque : {false, true}) {
        SCOPED_TRACE(opaque ? "opaque_v1" : "path_v0");
        const auto f = opaque ? opaqueVault() : awsVault("standard_ia");
        const std::string first = opaque ? "-" : "STANDARD_IA";
        upload(f, {"/tapes/one.mkv", "/tapes/live/two.mkv", "/other.mkv"});
        (void)set(f, "/tapes", "deep_archive");
        (void)set(f, "/tapes/live", "glacier_ir");

        auto report = apply(f, "/tapes", false);
        EXPECT_EQ(report.files, 2u);
        EXPECT_EQ(report.toRewrite().files, 2u);
        EXPECT_GT(report.toRewrite().bytes, 0u);
        EXPECT_EQ(report.rewrite.at("DEEP_ARCHIVE").files, 1u);
        EXPECT_EQ(report.rewrite.at("GLACIER_IR").files, 1u);
        EXPECT_EQ(report.early.size(), opaque ? 0u : 1u);
        if (!opaque) {
            EXPECT_EQ(report.early.at("STANDARD_IA").days, 30u);
        }
        EXPECT_EQ(f.bucket->counters().copy, 0u) << "a report sends nothing";
        EXPECT_EQ(classOf(f, "/tapes/one.mkv"), first);

        report = apply(f, "/tapes", true);
        EXPECT_EQ(report.rewritten.files, 2u) << (report.failures.empty() ? "" : report.failures.front());
        EXPECT_EQ(report.failed, 0u);
        EXPECT_EQ(report.left, 0u);
        EXPECT_EQ(classOf(f, "/tapes/one.mkv"), "DEEP_ARCHIVE");
        EXPECT_EQ(classOf(f, "/tapes/live/two.mkv"), "GLACIER_IR");
        EXPECT_EQ(classOf(f, "/other.mkv"), first);
        EXPECT_FALSE(tier::show(superUser, f.vault->id, "/tapes/one.mkv").differs);

        // Recorded as the vault's own write: the next pass moves nothing, a second run has nothing to do.
        const auto copies = f.bucket->counters().copy;
        EXPECT_EQ(transfers(runPass(f)), 0u);
        const auto again = apply(f, "/tapes", true);
        EXPECT_EQ(again.matching, 2u);
        EXPECT_EQ(again.toRewrite().files, 0u);
        EXPECT_EQ(f.bucket->counters().copy, copies);

        // The rewritten object is still the file.
        if (opaque) continue;   // (evict is by path)
        evict(f, "/tapes/live/two.mkv");
        EXPECT_EQ(readVia(f, "/tapes/live/two.mkv"), "content of /tapes/live/two.mkv");
    }
}

// Back to the provider's default: that copy has to name STANDARD, or the provider refuses it as no change.
TEST_F(DirectoryTiersTest, ApplyBringsFilesBackToTheDefaultTier) {
    const auto f = awsVault("glacier_ir", Versioning::Unversioned);
    upload(f, {"/a.mkv"});
    EXPECT_EQ(classOf(f, "/a.mkv"), "GLACIER_IR");
    setVaultTier(f.engine, "");
    const auto report = apply(f, "/a.mkv", true);
    EXPECT_EQ(report.rewritten.files, 1u) << (report.failures.empty() ? "" : report.failures.front());
    EXPECT_FALSE(report.keeps_versions);
    EXPECT_EQ(classOf(f, "/a.mkv"), "-");
    EXPECT_FALSE(tier::show(superUser, f.vault->id, "/a.mkv").differs);
}

TEST_F(DirectoryTiersTest, ApplySkipsAndCountsArchivedFiles) {
    const auto f = awsVault("glacier");
    upload(f, {"/tapes/one.mkv", "/tapes/two.mkv"});
    (void)set(f, "/tapes", "standard_ia");
    EXPECT_EQ(apply(f, "/tapes", false).archived.files, 2u);
    const auto skipped = apply(f, "/tapes", true);
    EXPECT_EQ(skipped.archived.files, 2u);
    EXPECT_EQ(skipped.rewritten.files, 0u);
    EXPECT_EQ(f.bucket->counters().copy, 0u);

    // Restored, and noticed by vh fs restore, it can be copied.
    evict(f, "/tapes/one.mkv");
    (void)ops::fs::restore(superUser, {.vault_id = f.vault->id, .path = "/tapes/one.mkv", .days = 3, .send = true});
    f.bucket->finishRestore("tapes/one.mkv");
    (void)ops::fs::restore(superUser, {.vault_id = f.vault->id, .path = "/tapes/one.mkv", .days = 3});
    const auto report = apply(f, "/tapes", true);
    EXPECT_EQ(report.rewritten.files, 1u) << (report.failures.empty() ? "" : report.failures.front());
    EXPECT_EQ(report.archived.files, 1u);
    EXPECT_EQ(classOf(f, "/tapes/one.mkv"), "STANDARD_IA");
    EXPECT_EQ(classOf(f, "/tapes/two.mkv"), "GLACIER");
}

TEST_F(DirectoryTiersTest, ApplyStopsAtTheRequestBudgetAndGoesOnNextTime) {
    const auto f = awsVault();
    upload(f, {"/tapes/a", "/tapes/b", "/tapes/c"});
    (void)set(f, "/tapes", "glacier_ir");
    f.engine->remote_policy()->s3_request_budget.max_copy_requests = 1;
    auto report = apply(f, "/tapes", true);
    EXPECT_EQ(report.rewritten.files, 1u);
    EXPECT_TRUE(report.stopped);
    EXPECT_EQ(report.left, 2u);

    f.engine->remote_policy()->s3_request_budget.max_copy_requests.reset();
    f.bucket->failNext(VersionedBucket::Op::Copy, VersionedBucket::Failure::Http503, 1);
    report = apply(f, "/tapes", true);
    EXPECT_EQ(report.matching, 1u);
    EXPECT_EQ(report.failed, 1u);
    EXPECT_EQ(report.rewritten.files, 1u);
    EXPECT_EQ(apply(f, "/tapes", true).rewritten.files, 1u);
    for (const char* p : {"/tapes/a", "/tapes/b", "/tapes/c"}) EXPECT_EQ(classOf(f, p), "GLACIER_IR") << p;
}

// Another writer replaced the object since the last sync: it isn't this file's any more, so it is left alone.
TEST_F(DirectoryTiersTest, ApplyLeavesAnObjectAnotherWriterReplaced) {
    const auto f = awsVault();
    upload(f, {"/tapes/a"});
    (void)set(f, "/tapes", "glacier_ir");
    (void)f.bucket->seed("tapes/a", sync_conflicts::bytes("someone else's"));
    const auto report = apply(f, "/tapes", true);
    EXPECT_EQ(report.failed, 1u);
    EXPECT_EQ(f.bucket->counters().copy, 0u);
    EXPECT_EQ(classOf(f, "/tapes/a"), "-");
}

TEST_F(DirectoryTiersTest, TheCommandNamesTheSourceAndTheConditions) {
    const auto f = awsVault("standard_ia");
    upload(f, {"/tapes/one.mkv"});
    const auto router = vh::test::parity::shellRouter();
    protocols::shell::commands::registerFsCommands(router);
    const auto vaultId = std::to_string(f.vault->id);
    const auto run = [&](const std::string& line) { return vh::test::parity::cli(*router, "fs tier " + line, superUser); };
    const auto says = [](const std::string& text, const std::vector<std::string>& parts) {
        for (const auto& part : parts) EXPECT_NE(text.find(part), std::string::npos) << part << "\n" << text;
    };

    auto [code, text] = run("set " + vaultId + " /tapes deep_archive");
    EXPECT_EQ(code, 0) << text;
    says(text, {"storage tier:  deep_archive", "this directory", "Minimum storage duration: 180 days", "vh fs tier apply"});
    std::tie(code, text) = run("show " + vaultId + " /tapes/one.mkv");
    EXPECT_EQ(code, 0) << text;
    says(text, {"set on:        /tapes", "stored in:     STANDARD_IA", "keeps its storage class"});
    std::tie(code, text) = run("show " + vaultId + " /");
    says(text, {"set on:        the vault", "/tapes: deep_archive"});

    std::tie(code, text) = run("apply " + vaultId + " /tapes");
    EXPECT_EQ(code, 0) << text;
    says(text, {"to rewrite as DEEP_ARCHIVE: 1 file", "Early deletion: 1 file", "at least 30 days", "Add --yes"});
    EXPECT_EQ(f.bucket->counters().copy, 0u);
    std::tie(code, text) = run("apply " + vaultId + " /tapes --yes");
    EXPECT_EQ(code, 0) << text;
    says(text, {"rewritten now:                 1 file"});

    std::tie(code, text) = run("clear " + vaultId + " /tapes");
    says(text, {"storage tier:  standard_ia", "set on:        the vault"});
    for (const char* bad : {"set 0 /tapes glacier", "wipe 1 /"}) EXPECT_NE(run(bad).first, 0) << bad;
    EXPECT_NE(run("set " + vaultId + " /tapes platinum").first, 0);
    EXPECT_NE(run("set " + vaultId + " /tapes").first, 0);
}

// Migrations are applied by name, not by a highest number: one that ships after 202 with a lower number still runs.
TEST_F(DirectoryTiersTest, ALowerNumberedMigrationStillAppliesAfter202) {
    const auto dir = std::filesystem::temp_directory_path() / ("vh-late-" + sync_conflicts::tag());
    std::filesystem::create_directories(dir);
    std::ofstream(dir / "201_late.sql") << "CREATE TABLE late_201 (id INTEGER);\n";
    try {
        db::Transactions::exec("test::late", [&](pqxx::work& txn) {
            EXPECT_EQ(txn.exec("SELECT count(*) FROM schema_migrations WHERE filename = '202_directory_storage_tiers.sql'")
                          .one_field_ref().as<int>(), 1);
            const auto report = vh::db::seed::SqlDeployer::applyDir(txn, dir);
            EXPECT_EQ(report.applied, std::vector<std::string>{"201_late.sql"});
            throw std::logic_error("roll back");
        });
    } catch (const std::logic_error&) {}
    std::filesystem::remove_all(dir);
}

}
