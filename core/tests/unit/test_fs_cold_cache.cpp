// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// After a start the fs cache holds the directories; a nested file is cached when something first looks it up. A write
// to a file nothing had looked up yet took it for a new one: the bytes went to a new backing file while the row kept
// its old one and recorded the new generation, so the file no longer opened (generation_mismatch, 2026-12-06).

#include "../helpers/db_suite.hpp"

#include "db/query/fs/File.hpp"
#include "db/query/sync/Event.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "health/Catalog.hpp"
#include "ops/Vaults.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <iterator>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

namespace vh::test_fs_cold_cache {

class FsColdCacheDbTest : public vh::test::db::Suite {
protected:
    inline static unsigned int vaults = 0;

    std::shared_ptr<storage::Engine> engine;

    static void SetUpTestSuite() { (void)setUpDbSuite("test_fs_cold_cache"); }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        const auto vault = ops::vaults::create(
            superUser, {.name = "cold_" + std::to_string(++vaults), .type = vault::model::VaultType::Local});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        ASSERT_TRUE(engine);
        engine->mkdir("/a", superUser);
        engine->mkdir("/a/b", superUser);
    }

    // The fs cache as a daemon start leaves it.
    static void restartCache() { runtime::Deps::get().fsCache = std::make_shared<fs::cache::Registry>(); }

    std::shared_ptr<fs::model::File> write(const std::string& content, const bool overwrite = true) const {
        return fs::Filesystem::createFile({.path = kPath,
                                           .fuse_path = engine->vaultPathToFusePath(kPath),
                                           .buffer = std::vector<uint8_t>(content.begin(), content.end()),
                                           .engine = engine,
                                           .user = superUser,
                                           .overwrite = overwrite});
    }

    std::shared_ptr<fs::model::File> row() const { return db::query::fs::File::getFileByPath(engine->vault->id, kPath); }

    std::string read() const {
        const auto file = row();
        const auto bytes = storage::readAll(*engine->openPlaintextReader(file), file->size_bytes);
        return {bytes.begin(), bytes.end()};
    }

    std::ptrdiff_t backingFiles() const {
        const std::filesystem::directory_iterator dir(row()->backing_path.parent_path());
        return std::distance(begin(dir), end(dir));
    }

    static constexpr auto kPath = "/a/b/latest.json";
};

TEST_F(FsColdCacheDbTest, AnOverwriteRightAfterAStartReplacesTheFile) {
    write("first");
    const auto before = row();
    restartCache();

    write("second, longer");

    const auto after = row();
    EXPECT_EQ(after->id, before->id);
    EXPECT_EQ(after->base32_alias, before->base32_alias);
    EXPECT_EQ(after->object_uid, before->object_uid);
    EXPECT_EQ(after->inode, before->inode);
    EXPECT_EQ(read(), "second, longer");
    EXPECT_EQ(backingFiles(), 1);
}

TEST_F(FsColdCacheDbTest, ACreateRightAfterAStartIsRefusedAndTheFileStays) {
    write("first");
    restartCache();

    try {
        write("second", false);
        FAIL() << "a create must not touch an existing file";
    } catch (const std::filesystem::filesystem_error& e) {
        EXPECT_EQ(e.code(), std::make_error_code(std::errc::file_exists));
    }
    EXPECT_EQ(read(), "first");
    EXPECT_EQ(backingFiles(), 1);
}

TEST_F(FsColdCacheDbTest, ACopyRightAfterAStartDoesNotLandOnAFile) {
    write("first");
    const std::string other = "other";
    fs::Filesystem::createFile({.path = "/a/other.json",
                                .fuse_path = engine->vaultPathToFusePath("/a/other.json"),
                                .buffer = std::vector<uint8_t>(other.begin(), other.end()),
                                .engine = engine,
                                .user = superUser});
    restartCache();

    EXPECT_EQ(fs::Filesystem::copy({.from = engine->vaultPathToFusePath("/a/other.json"),
                                    .to = engine->vaultPathToFusePath(kPath),
                                    .userId = superUser->id,
                                    .engine = engine}),
              -EEXIST);
    EXPECT_EQ(read(), "first");
    EXPECT_EQ(backingFiles(), 1);
}

// What the bug left behind: the row describes the second content, its backing file still holds the first. The next
// write repairs the file (the release note's advice).
TEST_F(FsColdCacheDbTest, WritingADamagedFileAgainRepairsIt) {
    write("first");
    const auto backing = row()->backing_path;
    const auto kept = root / "kept";
    std::filesystem::copy_file(backing, kept, std::filesystem::copy_options::overwrite_existing);
    write("other");
    std::filesystem::copy_file(kept, backing, std::filesystem::copy_options::overwrite_existing);
    restartCache();
    EXPECT_ANY_THROW((void)read());

    write("third");
    EXPECT_EQ(read(), "third");
    EXPECT_EQ(backingFiles(), 1);
}

// The database's own guard, whatever a caller believed about the path (two creates of one path at the same time).
TEST_F(FsColdCacheDbTest, ARowNeverTakesTheContentOfAnotherBackingFile) {
    write("first");
    const auto before = row();

    const auto intruder = std::make_shared<fs::model::File>(*before);
    intruder->id = 0;
    intruder->inode = runtime::Deps::get().fsCache->getOrAssignInode("/not-cached-anywhere");
    intruder->base32_alias = std::string(33, 'Z');
    intruder->object_uid.reset();
    intruder->encryption_iv = std::string(43, 'A') + "=";
    EXPECT_THROW((void)db::query::fs::File::upsertFile(intruder), db::query::fs::File::PathTaken);

    const auto after = row();
    EXPECT_EQ(after->id, before->id);
    EXPECT_EQ(after->inode, before->inode);
    EXPECT_EQ(after->encryption_iv, before->encryption_iv);
    EXPECT_EQ(read(), "first");
}

TEST_F(FsColdCacheDbTest, AVaultThatKeepsFailingToSyncIsAHealthFinding) {
    const auto vaultId = engine->vault->id;
    const auto pass = [&](const std::string& status) {
        db::Transactions::exec("FsColdCacheDbTest::pass", [&](pqxx::work& txn) {
            txn.exec("INSERT INTO sync_event (vault_id, status, timestamp_begin) VALUES ($1, $2, clock_timestamp())",
                     pqxx::params{vaultId, status});
        });
    };
    const auto failing = [&] { return std::ranges::contains(db::query::sync::Event::vaultsFailing(), vaultId, &db::query::sync::Event::Failing::vault_id); };

    pass("success");
    pass("error");
    pass("error");
    EXPECT_FALSE(failing());
    pass("error");
    EXPECT_TRUE(failing());
    pass("running");
    EXPECT_TRUE(failing()) << "a pass under way says nothing yet";
    pass("success");
    EXPECT_FALSE(failing());
}

TEST_F(FsColdCacheDbTest, TheSyncFindingNamesTheVaultsAndIsAnError) {
    stats::model::DashboardCardSummary card;
    card.severity = "healthy";
    stats::model::addSyncFailingFinding(card, {});
    EXPECT_EQ(card.severity, "healthy");
    EXPECT_TRUE(card.errors.empty());

    stats::model::addSyncFailingFinding(card, {{.vault_id = 9, .error = "AccessDenied"}, {.vault_id = 13}, {.vault_id = 14}});
    EXPECT_EQ(card.severity, "error");
    ASSERT_EQ(card.errors.size(), 1u);
    EXPECT_EQ(card.errors.front().code, "system.storage.sync_failing");
    EXPECT_TRUE(card.errors.front().message.starts_with("Vaults 9, 13 and 14 have failed")) << card.errors.front().message;
    ASSERT_EQ(card.errors.front().why.subjects.size(), 3u);
    EXPECT_EQ(card.errors.front().why.subjects.front().id, "9");
    EXPECT_EQ(card.errors.front().why.subjects.front().detail, "AccessDenied");
    EXPECT_FALSE(card.errors.front().why.subjects.back().detail) << "no error known, none made up";
    ASSERT_TRUE(health::findClass("system.storage.sync_failing"));
}

}
