#include "../helpers/db_suite.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "fuse/WorkingCopies.hpp"
#include "ops/Vaults.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/Content.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

// Read streams against a real vault: the daemon's own hooks (fuse::WorkingCopies::daemonHooks), real VHF1 files and
// the real content writers. A read-only open of a file nobody is writing reads its sealed bytes in place: nothing is
// decrypted to open it and nothing is written; a chunk that does not authenticate fails its read; a writer outside
// the mount is not held off, and the stream keeps the generation it opened.

namespace read_streams {

namespace stdfs = std::filesystem;
using Bytes = std::vector<uint8_t>;
using FilePtr = std::shared_ptr<vh::fs::model::File>;

constexpr std::size_t kChunk = 64 * 1024;
constexpr std::size_t kHeader = 120;            // VHF1: header, then chunks of 64 KiB + a 16-byte tag
constexpr std::size_t kSealedChunk = kChunk + 16;

std::string tag() {
    return std::to_string(::getpid()) + "_" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 1'000'000'000);
}

Bytes randomBytes(const std::size_t size, const unsigned seed) {
    std::mt19937 gen(seed);
    Bytes out(size);
    for (auto& b : out) b = static_cast<uint8_t>(gen());
    return out;
}

void flipByteAt(const stdfs::path& path, const off_t offset) {
    const int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    ASSERT_GE(fd, 0);
    uint8_t b{};
    ASSERT_EQ(::pread(fd, &b, 1, offset), 1);
    b ^= 0x10;
    ASSERT_EQ(::pwrite(fd, &b, 1, offset), 1);
    ::close(fd);
}

}

class FuseReadStreamsTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<vh::storage::Engine> vault;
    inline static std::unique_ptr<vh::test::TempDir> scratch;
    std::unique_ptr<vh::fuse::WorkingCopies> copies;
    std::string name;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_fuse_read_streams")) return;
        const auto v = vh::ops::vaults::create(superUser, {.name = "streams_" + read_streams::tag(),
                                                           .type = vh::vault::model::VaultType::Local});
        vault = vh::runtime::Deps::get().storageManager->getEngine(v->id);
        scratch = std::make_unique<vh::test::TempDir>("vh_read_streams");
    }

    static void TearDownTestSuite() {
        scratch.reset();
        vault.reset();
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        name = ::testing::UnitTest::GetInstance()->current_test_info()->name();
        // The daemon's hooks over a registry of this test's own: what the mount does, without a mount.
        copies = std::make_unique<vh::fuse::WorkingCopies>(scratch->path() / name, vh::fuse::WorkingCopies::daemonHooks());
    }

    // Stores `content` at /<test>/<file> the way an upload does; with `expected`, only over that generation.
    read_streams::FilePtr put(const std::string& file, const read_streams::Bytes& content, const bool overwrite = false,
                              const std::optional<std::string>& expected = std::nullopt) const {
        const std::filesystem::path path = "/" + name + "/" + file;
        if (vh::fs::Filesystem::mkdir({.path = vault->vaultPathToFusePath(path.parent_path()), .engine = vault,
                                       .user = superUser}) != 0)
            throw std::runtime_error("mkdir failed");
        return vh::fs::Filesystem::createFile({.path = path, .fuse_path = vault->vaultPathToFusePath(path),
                                               .buffer = content, .engine = vault, .user = superUser,
                                               .overwrite = overwrite, .expected_source_id = expected});
    }

    read_streams::Bytes readAt(const vh::fuse::WorkingCopies::Handle& h, const uint64_t offset, const std::size_t size) const {
        read_streams::Bytes out(size);
        const auto n = copies->read(h, reinterpret_cast<char*>(out.data()), out.size(), static_cast<off_t>(offset));
        out.resize(static_cast<std::size_t>(n));
        return out;
    }

    std::size_t scratchFiles() const {
        std::size_t n = 0;
        for (const auto& e : std::filesystem::recursive_directory_iterator(copies->root())) n += e.is_regular_file() ? 1 : 0;
        return n;
    }

    static read_streams::Bytes slice(const read_streams::Bytes& from, const std::size_t offset, const std::size_t size) {
        const auto end = std::min(from.size(), offset + size);
        return {from.begin() + static_cast<std::ptrdiff_t>(std::min(offset, from.size())),
                from.begin() + static_cast<std::ptrdiff_t>(end)};
    }
};

TEST_F(FuseReadStreamsTest, AReadOnlyOpenReadsAuthenticatedChunksInPlaceAndWritesNothing) {
    using namespace read_streams;
    const auto plain = randomBytes(5 * kChunk + 777, 1);
    const auto file = put("film.mkv", plain);
    ASSERT_TRUE(file && file->inode);
    ASSERT_TRUE(vh::vault::content::isVhf1(file->encryption_iv));

    auto h = copies->open(*file->inode, file, O_RDONLY);
    ASSERT_TRUE(h.stream) << "no working copy for a read-only open";
    EXPECT_EQ(scratchFiles(), 0u) << "nothing decrypted to disk, whatever the size";
    EXPECT_FALSE(copies->isOpen(*file->inode));
    EXPECT_TRUE(copies->isStreaming(*file->inode));

    EXPECT_EQ(readAt(h, 0, 100), slice(plain, 0, 100));
    EXPECT_EQ(readAt(h, 3 * kChunk - 5, 4096), slice(plain, 3 * kChunk - 5, 4096)) << "across a chunk boundary";
    EXPECT_EQ(readAt(h, plain.size() - 10, 4096), slice(plain, plain.size() - 10, 10)) << "short at the end only";
    EXPECT_TRUE(readAt(h, plain.size(), 4096).empty());
    EXPECT_EQ(readAt(h, 0, plain.size() + 1), plain) << "the whole file in one read";
    EXPECT_EQ(scratchFiles(), 0u);
    copies->release(h);
    EXPECT_FALSE(copies->isStreaming(*file->inode));
}

TEST_F(FuseReadStreamsTest, AnEmptyFileIsAStreamToo) {
    const auto file = put("empty.nfo", {});
    ASSERT_TRUE(file && file->inode);
    auto h = copies->open(*file->inode, file, O_RDONLY);
    EXPECT_TRUE(h.stream);
    EXPECT_TRUE(readAt(h, 0, 4096).empty());
    EXPECT_EQ(scratchFiles(), 0u);
    copies->release(h);
}

TEST_F(FuseReadStreamsTest, ADamagedChunkFailsItsReadAndNoByteOfItComesBack) {
    using namespace read_streams;
    const auto plain = randomBytes(5 * kChunk, 2);
    const auto file = put("damaged.mkv", plain);
    ASSERT_TRUE(file && file->inode);
    flipByteAt(file->backing_path, static_cast<off_t>(kHeader + 3 * kSealedChunk + 9));  // in chunk 3

    auto h = copies->open(*file->inode, file, O_RDONLY);
    ASSERT_TRUE(h.stream);
    EXPECT_EQ(readAt(h, 0, 2 * kChunk), slice(plain, 0, 2 * kChunk)) << "the chunks before it are authentic";

    Bytes out(2 * kChunk, 0xAA);
    EXPECT_THROW((void)copies->read(h, reinterpret_cast<char*>(out.data()), out.size(), static_cast<off_t>(2 * kChunk + 100)),
                 vh::storage::IntegrityError);
    // The read covered the authentic chunk 2 and the damaged chunk 3: it returns neither.
    EXPECT_NE(slice(out, 0, 4096), slice(plain, 2 * kChunk + 100, 4096));
    // Damage is not a reason to try the file another way: later reads and opens fail too, and nothing was decrypted.
    EXPECT_THROW((void)readAt(h, 0, 100), vh::storage::IntegrityError);
    copies->release(h);
    EXPECT_THROW((void)copies->open(*file->inode, file, O_RDONLY), vh::storage::IntegrityError);
    EXPECT_FALSE(copies->isStreaming(*file->inode));
    EXPECT_FALSE(copies->isOpen(*file->inode));
    EXPECT_EQ(scratchFiles(), 0u);
}

TEST_F(FuseReadStreamsTest, ACutOffFileFailsTheOpen) {
    using namespace read_streams;
    const auto file = put("cut.mkv", randomBytes(3 * kChunk, 3));
    ASSERT_TRUE(file && file->inode);
    std::filesystem::resize_file(file->backing_path, std::filesystem::file_size(file->backing_path) - kSealedChunk);
    EXPECT_THROW((void)copies->open(*file->inode, file, O_RDONLY), vh::storage::IntegrityError);
    EXPECT_FALSE(copies->isStreaming(*file->inode));
    EXPECT_EQ(scratchFiles(), 0u);
}

// What an upload with If-Match, a restore and a sync apply ask before they replace a file: "is it open through the
// mount?" (the daemon's registry, fuse::WorkingCopies::instance()). A stream writes nothing back, so they go ahead; it
// reads the version it opened to its end, and an open after the replacement reads the new one. A working copy still
// holds them off.
TEST_F(FuseReadStreamsTest, AConditionalOverwriteGoesAheadUnderAStreamWhichKeepsItsVersion) {
    using namespace read_streams;
    const auto first = randomBytes(2 * kChunk + 5, 4);
    const auto second = randomBytes(3 * kChunk + 9, 5);
    const auto file = put("replaced.mkv", first);
    ASSERT_TRUE(file && file->inode);
    const auto ino = *file->inode;
    auto& daemon = vh::fuse::WorkingCopies::instance();   // the registry createFile asks
    // It is one per process and keeps the directory it was first given: a suite that ran before this one may have
    // removed that with its own backing tree, and the working copy made below needs it.
    std::filesystem::create_directories(daemon.root());
    const auto read = [&](const vh::fuse::WorkingCopies::Handle& h, const std::size_t size) {
        Bytes out(size);
        const auto n = daemon.read(h, reinterpret_cast<char*>(out.data()), out.size(), 0);
        out.resize(static_cast<std::size_t>(n));
        return out;
    };

    auto stream = daemon.open(ino, file, O_RDONLY);
    ASSERT_TRUE(stream.stream);
    EXPECT_TRUE(daemon.isStreaming(ino));
    EXPECT_FALSE(daemon.isOpen(ino));
    EXPECT_EQ(read(stream, 1000), slice(first, 0, 1000));

    const auto replaced = put("replaced.mkv", second, true, vh::storage::generationOf(*file).sourceId());
    ASSERT_TRUE(replaced) << "a file that is only being read holds no writer off";
    EXPECT_EQ(read(stream, first.size() + 1), first) << "the version it opened, to its end";

    auto later = daemon.open(ino, replaced, O_RDONLY);
    EXPECT_EQ(read(later, second.size() + 1), second);
    daemon.release(later);

    // Open for writing, the same conditional overwrite is refused; the reader of the first version is untouched.
    auto writer = daemon.open(ino, replaced, O_RDWR, static_cast<int32_t>(superUser->id));
    EXPECT_TRUE(daemon.isOpen(ino));
    EXPECT_TRUE(daemon.isStreaming(ino)) << "a copy made from the second version does not take the first one's reader";
    EXPECT_THROW((void)put("replaced.mkv", first, true, vh::storage::generationOf(*replaced).sourceId()),
                 vh::fs::ContentConflict);
    EXPECT_EQ(read(stream, first.size() + 1), first);
    daemon.release(writer);
    daemon.release(stream);
    EXPECT_FALSE(daemon.isOpen(ino));
    EXPECT_FALSE(daemon.isStreaming(ino));
}

// A row that says "empty" over bytes that are there (an old build could leave one until the vault's first sync pass
// repairs it): the stream would show an empty file where the working copy shows what is on the disk.
TEST_F(FuseReadStreamsTest, ARowThatSaysEmptyOverStoredBytesIsNotStreamed) {
    using namespace read_streams;
    const auto file = put("legacy.bin", randomBytes(1000, 7));
    ASSERT_TRUE(file);
    const auto hooks = vh::fuse::WorkingCopies::daemonHooks();
    auto wrong = *file;
    wrong.size_bytes = 0;
    EXPECT_FALSE(hooks.stream(wrong)) << "a working copy, which reads the disk";
    const auto empty = put("empty.bin", {});
    ASSERT_TRUE(empty);
    EXPECT_TRUE(hooks.stream(*empty)) << "an empty file is still a stream";
}

TEST_F(FuseReadStreamsTest, AFormatThatCannotBeAuthenticatedInRangesIsNotStreamed) {
    using namespace read_streams;
    const auto file = put("old.bin", randomBytes(1000, 6));
    ASSERT_TRUE(file);
    const auto hooks = vh::fuse::WorkingCopies::daemonHooks();
    ASSERT_TRUE(hooks.stream);
    EXPECT_TRUE(hooks.stream(*file));

    auto gcm = *file;
    gcm.encryption_iv = "AAAAAAAAAAAAAAAA";  // 12 bytes: one AES-256-GCM message, as files before VHF1 are stored
    EXPECT_FALSE(hooks.stream(gcm)) << "a working copy, as before";
    auto plaintext = *file;
    plaintext.encryption_iv.clear();          // left in plaintext by an old build: the working copy's close seals it
    EXPECT_FALSE(hooks.stream(plaintext));
}
