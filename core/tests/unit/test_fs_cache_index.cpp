// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
//
// The fs cache's lookups by path, inode and id under every way its maps change. Caching one file used to walk every cached
// path four times to find what else it was filed under, so a server got slower with each file it held; the inverse maps
// that replaced the walks have to stay in step, whatever is renamed, replaced or evicted.

#include "../helpers/db_suite.hpp"

#include "fs/cache/Registry.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/File.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <random>
#include <string>

namespace vh::test_fs_cache_index {

using fs::cache::Registry;
using fs::model::File;

class FsCacheIndexDbTest : public vh::test::db::Suite {
protected:
    static constexpr unsigned int kFirstId = 50'000'000;   // no row of the database
    static constexpr int kVault = 40'000'000;

    static void SetUpTestSuite() { (void)setUpDbSuite("test_fs_cache_index"); }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    static std::shared_ptr<File> file(const unsigned int id, const vh::fs::Inode ino, const std::filesystem::path& fusePath,
                                      const std::filesystem::path& path = "/x") {
        auto f = std::make_shared<File>();
        f->id = id;
        f->inode = ino;
        f->vault_id = kVault;
        f->name = fusePath.filename();
        f->path = path;
        f->fuse_path = fusePath;
        f->backing_path = "/nowhere/" + std::to_string(id);
        f->size_bytes = id % 100;
        return f;
    }
};

// Random changes against a plain model of what has to be found afterwards.
TEST_F(FsCacheIndexDbTest, EveryLookupFindsWhatWasFiledLastWhateverHappenedBefore) {
    for (const unsigned seed : {1u, 2u, 3u, 4u}) {
        SCOPED_TRACE(seed);
        std::mt19937 rng(seed);
        const auto pick = [&](const unsigned below) { return static_cast<unsigned>(rng() % below); };
        const auto pathOf = [](const unsigned n) { return std::filesystem::path("/idx/f" + std::to_string(n)); };
        Registry cache;
        std::map<vh::fs::Inode, std::shared_ptr<File>> live;   // by inode
        const auto forget = [&](const auto& gone) { std::erase_if(live, [&](const auto& kv) { return gone(kv.second); }); };
        unsigned nextId = kFirstId;
        vh::fs::Inode nextInode = 900'000'000;

        for (unsigned step = 0; step < 3'000; ++step) {
            const auto any = [&] { return std::next(live.begin(), pick(static_cast<unsigned>(live.size())))->second; };
            switch (live.empty() ? 0 : pick(8)) {
            case 0:
            case 1: {   // a new file, perhaps where another one was
                const auto f = file(nextId++, nextInode++, pathOf(pick(200)));
                forget([&](const auto& e) { return e->fuse_path == f->fuse_path; });
                cache.cacheEntry(f, true);
                live[*f->inode] = f;
                break;
            }
            case 2: {   // renamed in place, as Filesystem::rename does
                const auto f = any();
                const auto to = pathOf(pick(200));
                forget([&](const auto& e) { return e != f && e->fuse_path == to; });
                f->fuse_path = to;
                cache.cacheEntry(f, true);
                break;
            }
            case 3: {   // read again from the database: another instance, perhaps with another inode
                const auto f = any();
                const auto fresh = std::make_shared<File>(*f);
                if (pick(2)) fresh->inode = nextInode++;
                live.erase(*f->inode);
                cache.cacheEntry(fresh, true);
                live[*fresh->inode] = fresh;
                break;
            }
            case 4: {   // the same path and inode, a new row
                const auto f = any();
                const auto fresh = std::make_shared<File>(*f);
                fresh->id = nextId++;
                cache.cacheEntry(fresh, true);
                live[*fresh->inode] = fresh;
                break;
            }
            case 5: {
                const auto f = any();
                cache.evictIno(*f->inode);
                live.erase(*f->inode);
                break;
            }
            case 6: {
                const auto f = any();
                cache.evictId(f->id);
                live.erase(*f->inode);
                break;
            }
            default: {   // a second path linked to its inode, and gone again with the next change
                const auto f = any();
                cache.linkPath("/idx/link" + std::to_string(step), *f->inode);
                if (pick(2)) {
                    cache.evictPath(f->fuse_path);
                    live.erase(*f->inode);
                }
            }
            }
            if (step % 50 == 0) {
                ASSERT_TRUE(cache.consistent()) << "step " << step;
            }
        }

        ASSERT_TRUE(cache.consistent());
        for (const auto& [ino, f] : live) {
            EXPECT_EQ(cache.getEntryFromInode(ino), f);
            EXPECT_EQ(cache.getEntry(f->fuse_path), f);
            EXPECT_EQ(cache.getEntryById(f->id), f);
            EXPECT_EQ(cache.resolveInode(f->fuse_path), ino);
        }
        cache.evictVault(kVault, "/idx");
        EXPECT_TRUE(cache.consistent());
        for (const auto& [ino, f] : live) EXPECT_FALSE(cache.getEntryFromInode(ino));
    }
}

// A path that isn't cached is looked up under the vault root above it, the nearest one, and only while that vault is there.
TEST_F(FsCacheIndexDbTest, AnUncachedPathIsAskedOfItsVault) {
    const auto& cache = runtime::Deps::get().fsCache;
    ASSERT_TRUE(cache);
    for (const auto& engine : runtime::Deps::get().storageManager->getEngines()) {
        const auto root = cache->getEntry(engine->vaultPathToFusePath("/"));
        ASSERT_TRUE(root);
        EXPECT_FALSE(cache->entryExists(engine->vaultPathToFusePath("/not-there")));
    }
    EXPECT_TRUE(cache->consistent());
}

// Not a measurement of this machine: 40 000 files took minutes when each one walked all the others.
TEST_F(FsCacheIndexDbTest, CachingAFileDoesNotGetSlowerWithTheFilesThatAreThere) {
    Registry cache;
    const auto start = std::chrono::steady_clock::now();
    for (unsigned n = 0; n < 40'000; ++n)
        cache.cacheEntry(file(kFirstId + n, 900'000'000 + n, "/many/d" + std::to_string(n % 100) + "/f" + std::to_string(n)), true);
    const auto took = std::chrono::steady_clock::now() - start;
    std::cout << "[ measured ] 40000 files cached in " << std::chrono::duration_cast<std::chrono::milliseconds>(took).count()
              << " ms\n";
    EXPECT_LT(took, std::chrono::seconds(30));
    EXPECT_TRUE(cache.consistent());
}

}
