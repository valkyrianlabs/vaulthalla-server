// #173: the FUSE mount is the decrypting view of vault bytes that are always ciphertext on disk. These tests drive
// fuse::WorkingCopies (one working copy per open inode, sealed back on flush/fsync/last release) with a reversible
// stand-in vault cipher, and crypto::util::decrypt_aes256_gcm_file with real AES-256-GCM. #328: the working copy
// itself is a crypto::ScratchFile (never plaintext on disk), and a copy that fails to seal stays recoverable for the
// life of the process.
// Read streams: a read-only open of a file nobody is writing reads its sealed bytes in place, with no working copy.

#include "../helpers/bytes.hpp"
#include "crypto/ScratchFile.hpp"
#include "crypto/SecretKey.hpp"
#include "crypto/util/encrypt.hpp"
#include "fs/PlaintextSource.hpp"
#include "fs/model/File.hpp"
#include "fuse/WorkingCopies.hpp"

#include "fs/ops/file.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fcntl.h>
#include <functional>
#include <future>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace vh::test_fuse_working_copies {

namespace stdfs = std::filesystem;

using vh::test::bin::slurpText;
using vh::test::bin::spit;

std::string readSource(const fs::PlaintextSource& source) {
    std::string out;
    fs::forEachChunk(source, [&](const std::span<const uint8_t> chunk) { out.append(chunk.begin(), chunk.end()); });
    return out;
}

void appendTo(crypto::ScratchFile& to, const std::string& bytes) {
    to.append({reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()});
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

// Stand-in cipher: every byte flipped, then a 16-byte trailer, like the real tag.
const std::string kTrailer = "0123456789ABCDEF";
std::string fakeSeal(const std::string& plain) {
    std::string out = plain;
    for (auto& c : out) c = static_cast<char>(c ^ 0x5A);
    return out + kTrailer;
}
std::string fakeOpen(const std::string& sealed) {
    std::string out = sealed.substr(0, sealed.size() - kTrailer.size());
    for (auto& c : out) c = static_cast<char>(c ^ 0x5A);
    return out;
}

// What a read stream reads through: the sealed bytes of the generation it was opened on, held open as
// storage::Vhf1FileReader holds its file, opened with the stand-in cipher. `damaged` makes every read fail the way an
// unauthentic chunk does.
class FakeReader final : public storage::PlaintextReader {
public:
    FakeReader(const stdfs::path& path, const std::atomic<bool>& damaged, storage::Generation generation)
        : damaged_(damaged), fd_(::open(path.c_str(), O_RDONLY | O_CLOEXEC)), generation_(std::move(generation)) {
        if (fd_ < 0) throw std::system_error(errno, std::generic_category(), "open the sealed bytes");
        struct stat st{};
        if (::fstat(fd_, &st) != 0 || static_cast<std::size_t>(st.st_size) < kTrailer.size()) {
            ::close(fd_);
            throw storage::IntegrityError("Stored size does not match its metadata");
        }
        size_ = static_cast<uint64_t>(st.st_size) - kTrailer.size();
    }
    ~FakeReader() override { ::close(fd_); }

    [[nodiscard]] uint64_t size() const override { return size_; }
    std::size_t read(const uint64_t offset, const std::span<uint8_t> out) override {
        if (damaged_) throw storage::IntegrityError("Content failed integrity verification");
        if (offset >= size_ || out.empty()) return 0;
        const auto n = static_cast<std::size_t>(std::min<uint64_t>(out.size(), size_ - offset));
        if (::pread(fd_, out.data(), n, static_cast<off_t>(offset)) != static_cast<ssize_t>(n))
            throw storage::IntegrityError("Content is shorter than its metadata");
        for (std::size_t i = 0; i < n; ++i) out[i] ^= 0x5A;
        return n;
    }
    [[nodiscard]] const storage::Generation& generation() const override { return generation_; }

private:
    uint64_t size_{};
    const std::atomic<bool>& damaged_;
    int fd_;
    storage::Generation generation_;
};

class WorkingCopiesTest : public ::testing::Test {
protected:
    stdfs::path dir;
    std::shared_ptr<fs::model::File> file;
    bool deleted = false;
    bool failSeal = false;
    int saves = 0;
    unsigned int seals = 0;
    std::unique_ptr<fuse::WorkingCopies> copies;
    int materializations = 0;
    bool noRoom = false;                 // the disk takes nothing more
    std::vector<std::string> recovered;  // what the recover hook stored
    bool failRecover = false;
    // Read streams. Off, the stream hook declines every file (as it does for a format that can't be read in place),
    // so the tests of the working copy run through that fallback.
    bool streamable = false;
    std::atomic<int> streams{0};           // readers the stream hook opened
    int staleOpens = 0;                    // that many opens find the entry and the bytes disagreeing first
    std::atomic<bool> damaged{false};
    std::function<void()> onMaterialize;   // runs inside the materialize hook (the copy is not ready yet)
    std::function<void(const fs::model::File&)> onStream;  // runs inside the stream hook, with the entry it was given
    std::function<std::shared_ptr<fs::model::File>()> onCurrent;  // what the current hook answers, when set
    std::atomic<int> currentCalls{0};
    std::mutex contentMutex;               // the file's content lock (the lock hook)
    std::atomic<int> locks{0};             // times it was taken

    void SetUp() override {
        dir = stdfs::temp_directory_path() / ("vh_wc_" + std::to_string(::getpid()) + "_" +
                                              ::testing::UnitTest::GetInstance()->current_test_info()->name());
        stdfs::remove_all(dir);
        stdfs::create_directories(dir / "backing");

        file = std::make_shared<fs::model::File>();
        file->id = 7;
        file->inode = 42;
        file->vault_id = 1;
        file->path = "/notes/todo.txt";
        file->backing_path = dir / "backing" / "ALIAS";

        copies = std::make_unique<fuse::WorkingCopies>(dir / "working", fuse::WorkingCopyHooks{
            .materialize = [this](const fs::model::File& f, crypto::ScratchFile& to) {
                ++materializations;
                if (onMaterialize) onMaterialize();
                if (!stdfs::exists(f.backing_path) || stdfs::file_size(f.backing_path) == 0) return;
                const auto bytes = slurpText(f.backing_path);
                appendTo(to, f.encryption_iv.empty() ? bytes : fakeOpen(bytes));
            },
            .seal = [this](const fs::PlaintextSource& from, const stdfs::path& to,
                           const std::shared_ptr<fs::model::File>& staged) {
                if (failSeal) throw std::runtime_error("seal failed");
                spit(to, fakeSeal(readSource(from)));
                staged->encryption_iv = "iv-" + std::to_string(++seals);
                staged->encrypted_with_key_version = 3;
            },
            .current = [this](uint64_t) -> std::shared_ptr<fs::model::File> {
                ++currentCalls;
                if (onCurrent) return onCurrent();
                return deleted ? nullptr : file;
            },
            .commit = {},
            .saved = [this](const std::shared_ptr<fs::model::File>&) { ++saves; },
            .lock = [this](uint32_t) {
                ++locks;
                return std::unique_lock(contentMutex);
            },
            .recover = [this](const fs::model::File& last, const fs::PlaintextSource& content, std::optional<int32_t>) {
                if (failRecover) throw std::runtime_error("vault unavailable");
                EXPECT_EQ(last.path, file->path) << "restored where the deleted file was";
                recovered.push_back(readSource(content));
            },
            .stream = [this](const fs::model::File& f) -> std::unique_ptr<storage::PlaintextReader> {
                if (onStream) onStream(f);
                if (!streamable) return nullptr;
                if (staleOpens > 0) {
                    --staleOpens;
                    throw storage::IntegrityError("the entry and the bytes disagree");
                }
                ++streams;
                return std::make_unique<FakeReader>(f.backing_path, damaged, storage::generationOf(f));
            },
            .emptying = [this](const fs::model::File& f, const uint64_t bytes) {
                EXPECT_EQ(f.path, file->path);
                EXPECT_GT(bytes, 0u) << "an empty file has nothing to lose";
                if (noRoom) throw std::system_error(ENOSPC, std::generic_category(), "no room");
            },
        });
    }

    void TearDown() override { stdfs::remove_all(dir); }

    // A file already at rest: sealed bytes on disk, IV recorded.
    void storeSealed(const std::string& plain) {
        spit(file->backing_path, fakeSeal(plain));
        file->encryption_iv = "iv-0";
        file->size_bytes = plain.size();
    }

    std::string readAll(const fuse::WorkingCopies::Handle& h) const {
        std::string out(4096, '\0');
        const auto n = copies->read(h, out.data(), out.size(), 0);
        out.resize(static_cast<size_t>(n));
        return out;
    }

    // New content under the same name, the way every writer outside the mount stores it: sealed beside the file,
    // renamed over it, then the entry updated.
    void replaceSealed(const std::string& plain, const std::string& iv) {
        const auto sidecar = file->backing_path.string() + ".new";
        spit(sidecar, fakeSeal(plain));
        stdfs::rename(sidecar, file->backing_path);
        file->encryption_iv = iv;
        file->size_bytes = plain.size();
    }

    std::string readAt(const fuse::WorkingCopies::Handle& h, const off_t offset, const size_t size) const {
        std::string out(size, '\0');
        const auto n = copies->read(h, out.data(), out.size(), offset);
        out.resize(static_cast<size_t>(n));
        return out;
    }

    // Every byte the working-copy directory holds on disk (what a crash would leave behind).
    std::string bytesOnDisk() const {
        std::string all;
        if (!stdfs::exists(dir / "working")) return all;
        for (const auto& e : stdfs::recursive_directory_iterator(dir / "working"))
            if (e.is_regular_file()) all += slurpText(e.path());
        return all;
    }

    size_t plainFilesUnder(const stdfs::path& root) const {
        size_t n = 0;
        if (!stdfs::exists(root)) return 0;
        for (const auto& e : stdfs::directory_iterator(root)) n += e.is_regular_file() ? 1 : 0;
        return n;
    }
};

TEST_F(WorkingCopiesTest, ReadsDecryptAndAReadOnlyCloseWritesNothing) {
    storeSealed("hello\n");
    const auto sealedBefore = slurpText(file->backing_path);

    auto h = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAll(h), "hello\n");

    struct stat st{};
    const auto copyPath = h.copy->file->path();
    ASSERT_EQ(::stat(copyPath.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0600u) << "daemon-only";
    EXPECT_TRUE(copyPath.string().starts_with((dir / "working").string())) << "never inside the mount";
    EXPECT_FALSE(contains(bytesOnDisk(), "hello")) << "the working copy is ciphertext on disk";

    copies->release(h);
    EXPECT_EQ(saves, 0);
    EXPECT_EQ(slurpText(file->backing_path), sealedBefore);
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u) << "the last release deletes the copy";
}

TEST_F(WorkingCopiesTest, WritesAreSealedBackWithANewIvAndThePlaintextSize) {
    storeSealed("hello\n");

    auto h = copies->open(42, file, O_RDWR);
    const std::string more = "hello, world\n";
    ASSERT_EQ(copies->write(h, more.data(), more.size(), 0, 5), static_cast<ssize_t>(more.size()));
    EXPECT_EQ(copies->openSize(42), more.size()) << "getattr sees the plaintext size while the file is open";
    copies->release(h);

    EXPECT_EQ(saves, 1);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), more) << "ciphertext on disk";
    EXPECT_EQ(file->encryption_iv, "iv-1");
    EXPECT_EQ(file->encrypted_with_key_version, 3u);
    EXPECT_EQ(file->size_bytes, more.size()) << "size_bytes is the plaintext size, not the ciphertext's";
    EXPECT_EQ(file->last_modified_by, 5);
    EXPECT_FALSE(copies->openSize(42));
    EXPECT_EQ(plainFilesUnder(file->backing_path.parent_path()), 1u) << "no sealing leftovers next to the file";
}

TEST_F(WorkingCopiesTest, HandlesOnOneInodeShareACopyAndFlushSealsOnlyWhatChanged) {
    storeSealed("abc");

    auto writer = copies->open(42, file, O_WRONLY);
    auto reader = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(writer.copy, reader.copy);

    ASSERT_EQ(copies->write(writer, "XY", 2, 1, std::nullopt), 2);
    EXPECT_EQ(readAll(reader), "aXY");

    copies->persist(writer);  // flush: close(2) returns with the change on disk
    EXPECT_EQ(saves, 1);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "aXY");
    copies->persist(writer);
    EXPECT_EQ(saves, 1) << "an unchanged copy is not sealed again";

    copies->release(writer);
    EXPECT_EQ(readAll(reader), "aXY") << "the copy lives until the last handle";
    copies->release(reader);
    EXPECT_EQ(saves, 1);
}

TEST_F(WorkingCopiesTest, OTruncEmptiesWritableOpensOnly) {
    storeSealed("keep me");

    auto ro = copies->open(42, file, O_RDONLY | O_TRUNC);
    EXPECT_EQ(readAll(ro), "keep me");
    copies->release(ro);
    EXPECT_EQ(saves, 0);

    auto wo = copies->open(42, file, O_WRONLY | O_TRUNC);
    ASSERT_EQ(copies->write(wo, "new", 3, 0, std::nullopt), 3);
    copies->release(wo);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "new") << "no stale tail from the longer old content";
}

TEST_F(WorkingCopiesTest, ATruncatingOpenNeverMaterializesTheOldContentButStillPersistsTheTruncation) {
    // For a remote-only cloud file materializing means downloading it; O_TRUNC discards it anyway.
    storeSealed("old content that would have been fetched");
    auto wo = copies->open(42, file, O_WRONLY | O_TRUNC);
    EXPECT_EQ(materializations, 0);
    copies->release(wo);
    EXPECT_EQ(saves, 1) << "an O_TRUNC open with no writes still empties the file";
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "");
}

// A save empties the file and then writes it. Where the disk takes nothing more it has to fail before the first of the two:
// the write alone being refused would leave an empty file, which the next sync sends to the bucket.
TEST_F(WorkingCopiesTest, ASaveThatHasNoRoomIsRefusedWhileTheFileIsWhole) {
    storeSealed("the only copy");
    noRoom = true;
    const auto refused = [&](const auto& work) {
        try {
            work();
        } catch (const std::system_error& e) {
            return e.code().value() == ENOSPC;
        }
        return false;
    };
    EXPECT_TRUE(refused([&] { (void)copies->open(42, file, O_WRONLY | O_TRUNC); }));
    EXPECT_FALSE(copies->openSize(42)) << "the refused open left nothing behind";

    auto h = copies->open(42, file, O_RDWR);   // open, ftruncate, write: the other way to save
    EXPECT_TRUE(refused([&] { copies->truncate(h, 0, std::nullopt); }));
    EXPECT_TRUE(refused([&] { (void)copies->open(42, file, O_RDWR | O_TRUNC); })) << "beside a handle that is open";
    EXPECT_EQ(readAll(h), "the only copy");
    copies->release(h);
    EXPECT_EQ(saves, 0);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "the only copy");

    noRoom = false;
    auto wo = copies->open(42, file, O_WRONLY | O_TRUNC);
    copies->truncate(wo, 0, std::nullopt);   // empty already
    ASSERT_EQ(copies->write(wo, "new", 3, 0, std::nullopt), 3);
    copies->release(wo);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "new");
}

// The disk fills up in the middle of a save, or the new content is much larger than the old. The program was told that a write
// failed: the half it wrote must not take the place of the whole file.
TEST_F(WorkingCopiesTest, ASaveThatFailsOnTheWayLeavesTheFileAsItWas) {
    storeSealed("the only copy");
    const auto errorOf = [](const auto& work) {
        try {
            work();
        } catch (const std::system_error& e) {
            return e.code().value();
        }
        return 0;
    };
    auto h = copies->open(42, file, O_WRONLY | O_TRUNC);
    ASSERT_EQ(copies->write(h, "half of", 7, 0, std::nullopt), 7);
    copies->writeRefused(h, 7, ENOSPC);
    EXPECT_EQ(errorOf([&] { copies->persist(h); }), ENOSPC) << "close(2) says it too";
    copies->release(h);
    EXPECT_EQ(saves, 0);
    EXPECT_EQ(copies->unsavedCount(), 0u) << "nothing that a later retry would write over the file";
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "the only copy");
    auto again = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAll(again), "the only copy");
    copies->release(again);
}

TEST_F(WorkingCopiesTest, ASaveThatWasRepeatedWithSuccessCounts) {
    // The refused part is written after all, in smaller pieces.
    storeSealed("the old content");
    auto h = copies->open(42, file, O_WRONLY | O_TRUNC);
    ASSERT_EQ(copies->write(h, "one ", 4, 0, std::nullopt), 4);
    copies->writeRefused(h, 4, ENOSPC);
    ASSERT_EQ(copies->write(h, "tw", 2, 4, std::nullopt), 2);
    ASSERT_EQ(copies->write(h, "o", 1, 6, std::nullopt), 1);
    copies->release(h);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "one two");

    // Emptied once more in the same handle, and by a second one.
    h = copies->open(42, file, O_WRONLY | O_TRUNC);
    copies->writeRefused(h, 0, ENOSPC);
    copies->truncate(h, 0, std::nullopt);
    ASSERT_EQ(copies->write(h, "three", 5, 0, std::nullopt), 5);
    copies->persist(h);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "three");
    copies->truncate(h, 0, std::nullopt);
    copies->writeRefused(h, 0, ENOSPC);
    auto second = copies->open(42, file, O_WRONLY | O_TRUNC);
    ASSERT_EQ(copies->write(second, "four", 4, 0, std::nullopt), 4);
    copies->release(h);
    copies->release(second);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "four");
}

TEST_F(WorkingCopiesTest, ARefusedWriteTakesNothingFromAChangeInPlaceOrANewFile) {
    // Not emptied before: what was accepted is stored.
    storeSealed("abcdef");
    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, "XY", 2, 0, std::nullopt), 2);
    copies->writeRefused(h, 6, ENOSPC);
    copies->release(h);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "XYcdef");

    // A file with nothing in it has nothing to lose: the part that was written stays, as on any disk.
    storeSealed("");
    h = copies->open(42, file, O_WRONLY | O_TRUNC);
    ASSERT_EQ(copies->write(h, "part", 4, 0, std::nullopt), 4);
    copies->writeRefused(h, 4, ENOSPC);
    copies->release(h);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "part");
}

TEST_F(WorkingCopiesTest, TheRowIsCommittedBeforeTheSealedBytesReplaceTheBackingFile) {
    storeSealed("old");
    const auto before = slurpText(file->backing_path);
    bool committed = false;
    copies = std::make_unique<fuse::WorkingCopies>(dir / "working", fuse::WorkingCopyHooks{
        .materialize = [](const fs::model::File& f, crypto::ScratchFile& to) { appendTo(to, fakeOpen(slurpText(f.backing_path))); },
        .seal = [](const fs::PlaintextSource& from, const stdfs::path& to, const std::shared_ptr<fs::model::File>& staged) {
            spit(to, fakeSeal(readSource(from)));
            staged->encryption_iv = "iv-new";
        },
        .current = [this](uint64_t) { return file; },
        .commit = [&](const fuse::WorkingCopyHooks::Commit& c) {
            committed = true;
            EXPECT_EQ(c.staged->encryption_iv, "iv-new");
            EXPECT_EQ(c.prior.encryption_iv, "iv-0") << "the generation being replaced, for local versioning";
            EXPECT_EQ(c.prior.backing_path, file->backing_path);
            EXPECT_TRUE(c.truncated) << "opened with O_TRUNC";
            EXPECT_EQ(slurpText(file->backing_path), before) << "the old bytes are still in place when the row is written";
            EXPECT_TRUE(stdfs::exists(fs::ops::contentSidecarPath(file->backing_path)));
        },
        .saved = [](const std::shared_ptr<fs::model::File>&) {},
        .lock = {},
        .recover = {},
        .stream = {},
    });
    auto h = copies->open(42, file, O_WRONLY | O_TRUNC);
    ASSERT_EQ(copies->write(h, "new", 3, 0, std::nullopt), 3);
    copies->release(h);
    EXPECT_TRUE(committed);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "new");
    EXPECT_FALSE(stdfs::exists(fs::ops::contentSidecarPath(file->backing_path)));
}

TEST_F(WorkingCopiesTest, AFailedRowCommitKeepsTheOldBytesAndNoSidecar) {
    storeSealed("old");
    const auto before = slurpText(file->backing_path);
    copies = std::make_unique<fuse::WorkingCopies>(dir / "working", fuse::WorkingCopyHooks{
        .materialize = [](const fs::model::File& f, crypto::ScratchFile& to) { appendTo(to, fakeOpen(slurpText(f.backing_path))); },
        .seal = [](const fs::PlaintextSource& from, const stdfs::path& to, const std::shared_ptr<fs::model::File>&) {
            spit(to, fakeSeal(readSource(from)));
        },
        .current = [this](uint64_t) { return file; },
        .commit = [](const fuse::WorkingCopyHooks::Commit&) { throw std::runtime_error("database unavailable"); },
        .saved = [](const std::shared_ptr<fs::model::File>&) {},
        .lock = {},
        .recover = {},
        .stream = {},
    });
    auto h = copies->open(42, file, O_WRONLY | O_TRUNC);
    ASSERT_EQ(copies->write(h, "new", 3, 0, std::nullopt), 3);
    EXPECT_THROW(copies->release(h), std::runtime_error);
    EXPECT_EQ(slurpText(file->backing_path), before);
    EXPECT_FALSE(stdfs::exists(fs::ops::contentSidecarPath(file->backing_path)));
}

TEST_F(WorkingCopiesTest, TruncateShrinksAndGrowsThePlaintext) {
    storeSealed("0123456789");

    auto h = copies->open(42, file, O_RDWR);
    copies->truncate(h, 4, std::nullopt);
    EXPECT_EQ(readAll(h), "0123");
    copies->truncate(h, 6, std::nullopt);
    EXPECT_EQ(copies->openSize(42), 6u);
    copies->release(h);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), std::string("0123\0\0", 6));
    EXPECT_EQ(file->size_bytes, 6u);
}

TEST_F(WorkingCopiesTest, EmptyingAFileStoresAnEmptyFileWithoutAnIv) {
    storeSealed("gone soon");

    auto h = copies->open(42, file, O_WRONLY | O_TRUNC);
    copies->release(h);

    EXPECT_EQ(saves, 1);
    EXPECT_EQ(stdfs::file_size(file->backing_path), 0u);
    EXPECT_TRUE(file->encryption_iv.empty());
    EXPECT_EQ(file->size_bytes, 0u);
}

TEST_F(WorkingCopiesTest, PlaintextLeftByOlderBuildsReadsCorrectlyAndIsSealedOnClose) {
    spit(file->backing_path, "written by 1.8.0\n");  // no IV: stored in plaintext
    file->encryption_iv.clear();
    file->size_bytes = 0;

    auto h = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAll(h), "written by 1.8.0\n");
    copies->release(h);

    EXPECT_EQ(saves, 1) << "the plaintext file is encrypted on its first close";
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "written by 1.8.0\n");
    EXPECT_FALSE(file->encryption_iv.empty());
    EXPECT_EQ(file->size_bytes, 17u);
}

TEST_F(WorkingCopiesTest, AFileDeletedWhileOpenIsNotWrittenBack) {
    storeSealed("abc");
    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, "z", 1, 0, std::nullopt), 1);
    deleted = true;
    const auto sealedBefore = slurpText(file->backing_path);

    EXPECT_NO_THROW(copies->release(h));
    EXPECT_EQ(saves, 0);
    EXPECT_EQ(slurpText(file->backing_path), sealedBefore);
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u);
}

TEST_F(WorkingCopiesTest, WritesNeverReachTheDiskAsPlaintext) {
    const std::string marker = "PLAINTEXT-MARKER-THAT-MUST-NOT-REACH-THE-DISK|";
    std::string big;
    while (big.size() < 300 * 1024) big += marker;

    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, big.data(), big.size(), 0, std::nullopt), static_cast<ssize_t>(big.size()));
    h.copy->file->flush();  // every block on disk, none left in memory
    const auto onDisk = bytesOnDisk();
    EXPECT_GT(onDisk.size(), big.size()) << "all of it is on disk (plus a nonce and tag per block)";
    EXPECT_FALSE(contains(onDisk, "PLAINTEXT-MARKER")) << "only ciphertext is ever written";
    EXPECT_EQ(readAll(h), big.substr(0, 4096));
    copies->release(h);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), big);
}

TEST_F(WorkingCopiesTest, AFailedSealKeepsTheChangesEncryptedAndRetriesUntilTheyAreWrittenBack) {
    storeSealed("original");
    const auto sealedBefore = slurpText(file->backing_path);

    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, "CHANGED!", 8, 0, 9), 8);
    failSeal = true;

    EXPECT_THROW(copies->release(h), std::runtime_error);
    EXPECT_EQ(slurpText(file->backing_path), sealedBefore) << "the old ciphertext stays intact";
    EXPECT_EQ(file->encryption_iv, "iv-0") << "metadata is only updated after the sealed file is in place";
    EXPECT_EQ(plainFilesUnder(file->backing_path.parent_path()), 1u);
    ASSERT_EQ(plainFilesUnder(dir / "working" / "unsaved"), 1u) << "kept in unsaved/";
    EXPECT_FALSE(contains(bytesOnDisk(), "CHANGED!")) << "and never as plaintext";
    EXPECT_FALSE(contains(bytesOnDisk(), "original"));
    EXPECT_TRUE(copies->isOpen(42)) << "an unsaved copy still holds the file against conditional writers";
    EXPECT_EQ(copies->unsavedCount(), 1u);
    EXPECT_EQ(copies->openSize(42), 8u);

    EXPECT_EQ(copies->retryUnsaved(), 1u) << "still failing: still kept";
    EXPECT_EQ(copies->unsavedCount(), 1u);

    failSeal = false;
    EXPECT_EQ(copies->retryUnsaved(), 0u);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "CHANGED!") << "the retry wrote the changes back";
    EXPECT_EQ(file->last_modified_by, 9) << "attributed to who made them";
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(copies->unsavedCount(), 0u);
    EXPECT_EQ(plainFilesUnder(dir / "working" / "unsaved"), 0u);
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u);
}

TEST_F(WorkingCopiesTest, ReopeningAnUnsavedFileShowsItsChangesAndTheNextCloseSavesThem) {
    storeSealed("original");
    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, "CHANGED!", 8, 0, std::nullopt), 8);
    failSeal = true;
    EXPECT_THROW(copies->release(h), std::runtime_error);

    failSeal = false;
    auto again = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAll(again), "CHANGED!") << "the same copy, not the stale backing file";
    EXPECT_EQ(materializations, 1) << "not decrypted again over the unsaved changes";
    copies->release(again);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "CHANGED!");
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u);
    EXPECT_EQ(plainFilesUnder(dir / "working" / "unsaved"), 0u);
}

TEST_F(WorkingCopiesTest, AnUnsavedFileDeletedMeanwhileIsRestoredAsANewFile) {
    storeSealed("original");
    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, "CHANGED!", 8, 0, std::nullopt), 8);
    failSeal = true;
    EXPECT_THROW(copies->release(h), std::runtime_error);

    deleted = true;
    failRecover = true;
    EXPECT_EQ(copies->retryUnsaved(), 1u) << "the vault can't take it yet: kept";
    EXPECT_TRUE(recovered.empty());

    failRecover = false;
    EXPECT_EQ(copies->retryUnsaved(), 0u);
    ASSERT_EQ(recovered.size(), 1u);
    EXPECT_EQ(recovered.front(), "CHANGED!");
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(plainFilesUnder(dir / "working" / "unsaved"), 0u);
}

TEST_F(WorkingCopiesTest, ShutdownTriesOnceMoreThenReportsAndDeletesWhatIsStillUnsaved) {
    storeSealed("original");
    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, "CHANGED!", 8, 0, std::nullopt), 8);
    failSeal = true;
    EXPECT_THROW(copies->release(h), std::runtime_error);

    EXPECT_EQ(copies->shutdown(), 1u) << "lost: its key ends with the process";
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(plainFilesUnder(dir / "working" / "unsaved"), 0u);

    // A failure that clears before shutdown loses nothing.
    auto again = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(again, "SAVED!!!", 8, 0, std::nullopt), 8);
    EXPECT_THROW(copies->release(again), std::runtime_error);
    failSeal = false;
    EXPECT_EQ(copies->shutdown(), 0u);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "SAVED!!!");
}

TEST_F(WorkingCopiesTest, TheRetryThreadStopsWithoutWaitingOutItsInterval) {
    storeSealed("original");
    auto h = copies->open(42, file, O_RDWR);
    ASSERT_EQ(copies->write(h, "CHANGED!", 8, 0, std::nullopt), 8);
    failSeal = true;
    EXPECT_THROW(copies->release(h), std::runtime_error);
    copies->startRetrying();
    copies->stopRetrying();  // never waits out the interval
    EXPECT_EQ(copies->unsavedCount(), 1u);
}

TEST_F(WorkingCopiesTest, ClearStaleDeletesWhatACrashLeftAndCountsTheLostUnsavedChanges) {
    // A previous run's copies, under that run's key (any other key than this process's).
    stdfs::create_directories(dir / "working" / "unsaved");
    {
        const auto otherRunKey = crypto::SecretKey::random();
        crypto::ScratchFile left(dir / "working" / "x.scratch", otherRunKey);
        crypto::ScratchFile kept(dir / "working" / "unsaved" / "y.scratch", otherRunKey);
        appendTo(left, "secret");
        appendTo(kept, "unsaved work");
        left.flush();
        kept.flush();
        // A crash: the files outlive the objects (and the key).
        stdfs::copy_file(left.path(), dir / "working" / "9-left.scratch");
        stdfs::copy_file(kept.path(), dir / "working" / "unsaved" / "9-kept.scratch");
    }
    // Versions before #328 kept plaintext next to it.
    const auto legacy = dir / std::string(fuse::WorkingCopies::kLegacyDirName);
    stdfs::create_directories(legacy / "unsaved");
    spit(legacy / "7-stale.plain", "stale plaintext");
    spit(legacy / "unsaved" / "7-kept.plain", "the operator needs this");

    const auto sweep = copies->clearStale();
    EXPECT_EQ(sweep.removed, 2u);
    EXPECT_EQ(sweep.unsavedLost, 1u);
    EXPECT_EQ(sweep.legacyPlaintextKept, 1u);
    EXPECT_FALSE(stdfs::exists(dir / "working" / "9-left.scratch"));
    EXPECT_FALSE(stdfs::exists(dir / "working" / "unsaved" / "9-kept.scratch"));
    EXPECT_FALSE(stdfs::exists(legacy / "7-stale.plain"));
    EXPECT_TRUE(stdfs::exists(legacy / "unsaved" / "7-kept.plain")) << "never deleted: it is the operator's data";

    stdfs::remove(legacy / "unsaved" / "7-kept.plain");
    EXPECT_EQ(copies->clearStale().legacyPlaintextKept, 0u);
    EXPECT_FALSE(stdfs::exists(legacy)) << "an empty legacy directory goes";
}

// --- streaming AES-256-GCM decryption -------------------------------------------------------------------------

// ---- read streams ------------------------------------------------------------------------------------------------

class ReadStreamsTest : public WorkingCopiesTest {
protected:
    void SetUp() override {
        WorkingCopiesTest::SetUp();
        streamable = true;
    }
};

TEST_F(ReadStreamsTest, AReadOnlyOpenReadsTheSealedBytesInPlaceWithNoWorkingCopy) {
    storeSealed("0123456789 the quick brown fox");
    const auto sealedBefore = slurpText(file->backing_path);

    auto h = copies->open(42, file, O_RDONLY);
    ASSERT_TRUE(h.stream);
    EXPECT_FALSE(h.copy);
    EXPECT_EQ(materializations, 0) << "nothing was decrypted to open it";
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u) << "and nothing was written";
    EXPECT_FALSE(copies->isOpen(42)) << "no working copy: writers outside the mount are not held off";
    EXPECT_TRUE(copies->isStreaming(42));
    EXPECT_EQ(copies->streamCount(), 1u);
    EXPECT_FALSE(copies->openSize(42)) << "the entry's size stands";

    EXPECT_EQ(readAll(h), "0123456789 the quick brown fox");
    EXPECT_EQ(readAt(h, 11, 9), "the quick") << "positioned";
    EXPECT_EQ(readAt(h, 27, 100), "fox") << "short only at the end";
    EXPECT_EQ(readAt(h, 30, 10), "");
    EXPECT_EQ(readAt(h, 4000, 10), "");
    EXPECT_THROW((void)copies->write(h, "x", 1, 0, std::nullopt), std::system_error);

    copies->persist(h);  // flush and fsync of a stream seal nothing
    copies->release(h);
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_EQ(copies->streamCount(), 0u);
    EXPECT_EQ(saves, 0);
    EXPECT_EQ(materializations, 0);
    EXPECT_EQ(slurpText(file->backing_path), sealedBefore);
}

TEST_F(ReadStreamsTest, EveryReadOnlyHandleIsItsOwnStream) {
    storeSealed("shared bytes");
    auto a = copies->open(42, file, O_RDONLY);
    auto b = copies->open(42, file, O_RDONLY | O_TRUNC);  // O_TRUNC without write access changes nothing
    ASSERT_TRUE(a.stream && b.stream);
    EXPECT_NE(a.stream, b.stream);
    EXPECT_EQ(copies->streamCount(), 2u);
    EXPECT_EQ(readAt(a, 0, 6), "shared");
    EXPECT_EQ(readAt(b, 7, 5), "bytes");
    copies->release(a);
    EXPECT_TRUE(copies->isStreaming(42));
    EXPECT_EQ(readAll(b), "shared bytes");
    copies->release(b);
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_EQ(materializations, 0);
}

TEST_F(ReadStreamsTest, AStreamReadsTheGenerationItOpenedToItsEndWhenTheFileIsReplacedOrDeleted) {
    storeSealed("the first generation");
    auto h = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAt(h, 0, 9), "the first");

    // An upload, a restore, a sync apply, a key rotation: new sealed bytes renamed over the name.
    replaceSealed("a second, longer generation", "iv-r");
    EXPECT_EQ(readAll(h), "the first generation");
    auto later = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAll(later), "a second, longer generation") << "an open after it reads the new one";
    copies->release(later);

    // Deleted, or its local copy freed: the name goes, the open bytes stay.
    stdfs::remove(file->backing_path);
    deleted = true;
    EXPECT_EQ(readAt(h, 4, 16), "first generation");
    copies->release(h);
    EXPECT_EQ(materializations, 0);
    EXPECT_EQ(saves, 0);
}

TEST_F(ReadStreamsTest, AWriterTakesEveryStreamOfTheFileAlong) {
    storeSealed("hello world");
    auto r1 = copies->open(42, file, O_RDONLY);
    auto r2 = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAll(r1), "hello world");

    auto w = copies->open(42, file, O_RDWR, 7);
    EXPECT_EQ(materializations, 1);
    EXPECT_TRUE(copies->isOpen(42));
    EXPECT_FALSE(copies->isStreaming(42)) << "they read the working copy now";
    EXPECT_EQ(copies->streamCount(), 0u);

    ASSERT_EQ(copies->write(w, "HELLO", 5, 0, 7), 5);
    ASSERT_EQ(copies->write(w, ", again", 7, 11, 7), 7);
    EXPECT_EQ(readAll(r1), "HELLO world, again") << "a reader sees what a writer of the same file wrote";
    EXPECT_EQ(readAt(r2, 12, 6), " again");
    EXPECT_EQ(copies->openSize(42), 18u);

    // The writer closes: sealed once. The readers keep the copy, as handles on one file always did.
    copies->persist(w);
    copies->release(w);
    EXPECT_EQ(saves, 1);
    EXPECT_TRUE(copies->isOpen(42));
    EXPECT_EQ(readAll(r2), "HELLO world, again");
    copies->release(r1);
    EXPECT_TRUE(copies->isOpen(42));
    copies->release(r2);
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(saves, 1) << "readers seal nothing";
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "HELLO world, again");

    auto again = copies->open(42, file, O_RDONLY);
    EXPECT_TRUE(again.stream) << "nobody writes it any more: a stream again";
    EXPECT_EQ(readAll(again), "HELLO world, again");
    copies->release(again);
    EXPECT_EQ(materializations, 1);
}

TEST_F(ReadStreamsTest, ATruncatingOpenEmptiesWhatTheStreamsRead) {
    storeSealed("to be discarded");
    auto r = copies->open(42, file, O_RDONLY);
    auto w = copies->open(42, file, O_WRONLY | O_TRUNC, 7);
    EXPECT_EQ(materializations, 0) << "the old content is never decrypted";
    EXPECT_EQ(readAll(r), "");
    ASSERT_EQ(copies->write(w, "new", 3, 0, 7), 3);
    EXPECT_EQ(readAll(r), "new");
    copies->release(w);
    copies->release(r);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "new");
}

TEST_F(ReadStreamsTest, AReadOnlyOpenOfAFileWithAWorkingCopyReadsTheCopy) {
    storeSealed("saved");
    auto w = copies->open(42, file, O_RDWR, 7);
    ASSERT_EQ(copies->write(w, "UNSAVED", 7, 0, 7), 7);

    auto r = copies->open(42, file, O_RDONLY);
    EXPECT_FALSE(r.stream);
    ASSERT_TRUE(r.copy);
    EXPECT_EQ(r.copy, w.copy);
    EXPECT_EQ(streams.load(), 0);
    EXPECT_EQ(readAll(r), "UNSAVED") << "what the writer has not saved yet";
    copies->release(r);
    copies->release(w);
    EXPECT_EQ(saves, 1);
}

TEST_F(ReadStreamsTest, AReadOnlyOpenOfAnUnsavedFileShowsItsChanges) {
    storeSealed("old content");
    auto w = copies->open(42, file, O_RDWR, 7);
    ASSERT_EQ(copies->write(w, "NEW", 3, 0, 7), 3);
    failSeal = true;
    EXPECT_THROW(copies->release(w), std::runtime_error);
    ASSERT_EQ(copies->unsavedCount(), 1u);

    auto r = copies->open(42, file, O_RDONLY);
    EXPECT_FALSE(r.stream) << "the sealed bytes are not the file's content while a save is owed";
    EXPECT_EQ(readAll(r), "NEW content");
    failSeal = false;
    copies->release(r);
    EXPECT_EQ(copies->unsavedCount(), 0u);
    EXPECT_EQ(fakeOpen(slurpText(file->backing_path)), "NEW content");
}

TEST_F(ReadStreamsTest, AFileThatCannotBeReadInPlaceGetsAWorkingCopy) {
    storeSealed("an older format");
    streamable = false;
    auto h = copies->open(42, file, O_RDONLY);
    EXPECT_FALSE(h.stream);
    ASSERT_TRUE(h.copy);
    EXPECT_EQ(materializations, 1);
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_EQ(readAll(h), "an older format");
    copies->release(h);
}

TEST_F(ReadStreamsTest, ADamagedChunkFailsTheReadAndReturnsNothing) {
    storeSealed("authentic until it is not");
    auto h = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAt(h, 0, 9), "authentic");
    damaged = true;
    std::string out(16, '#');
    EXPECT_THROW((void)copies->read(h, out.data(), out.size(), 0), storage::IntegrityError);
    copies->release(h);
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_EQ(materializations, 0) << "no fallback that would decrypt the file another way";
}

// A writer outside the mount records the row, renames the new bytes into place, then updates the entry. An open in
// between finds the entry behind the bytes: it fails the entry's check, and is answered with the version the entry
// names a moment later.
TEST_F(ReadStreamsTest, AnOpenThatFailsWhileTheFileIsReplacedOpensTheNewVersion) {
    storeSealed("the old version");
    const auto old = file;
    std::shared_ptr<fs::model::File> newer;
    onStream = [&](const fs::model::File& f) {
        if (f.encryption_iv != "iv-0") return;
        // The rename has happened; the entry follows after the open has failed.
        spit(old->backing_path, fakeSeal("the new version"));
        throw storage::IntegrityError("the entry and the bytes disagree");
    };
    int polls = 0;
    onCurrent = [&]() -> std::shared_ptr<fs::model::File> {
        if (++polls < 4) return old;  // the writer has not got to the entry yet
        if (!newer) {
            newer = std::make_shared<fs::model::File>(*old);
            newer->encryption_iv = "iv-new";
            newer->size_bytes = 15;
        }
        return newer;
    };

    auto h = copies->open(42, file, O_RDONLY);
    ASSERT_TRUE(h.stream);
    EXPECT_EQ(readAll(h), "the new version");
    EXPECT_GE(polls, 4) << "it waited for the entry";
    EXPECT_EQ(streams.load(), 1);
    EXPECT_EQ(materializations, 0);
    copies->release(h);
    EXPECT_FALSE(copies->isStreaming(42));
}

// The download of a freed file ends with "the file changed while it was being fetched" when a writer replaced it
// meanwhile: the open reads what the writer stored.
TEST_F(ReadStreamsTest, AnOpenWhoseDownloadWasOvertakenOpensTheNewVersion) {
    storeSealed("downloaded for nothing");
    bool overtaken = false;
    onStream = [&](const fs::model::File& f) {
        if (f.encryption_iv != "iv-0") return;
        overtaken = true;
        replaceSealed("stored meanwhile", "iv-up");
        throw storage::ContentUnavailable("File changed while it was being fetched; retry");
    };
    auto h = copies->open(42, file, O_RDONLY);
    ASSERT_TRUE(h.stream);
    EXPECT_TRUE(overtaken);
    EXPECT_EQ(readAll(h), "stored meanwhile");
    copies->release(h);
}

// Damage is not a replacement: the entry still names the version that failed, so the open fails, within
// kReplacedWait, and nothing stays registered or decrypted.
TEST_F(ReadStreamsTest, AnOpenOfADamagedFileFailsAndNeverWaitsForTheFilesContentLock) {
    storeSealed("damaged at rest");
    staleOpens = 1;
    // A writer holds the file's content lock for as long as it likes (an upload's overwrite holds it while it reads
    // its staged bytes back through the mount): a read-only open must not wait for it.
    std::unique_lock held(contentMutex);
    std::promise<bool> returned;  // whether the open failed as damage does
    auto done = returned.get_future();
    std::thread opener([&] {
        bool damage = false;
        try {
            auto h = copies->open(42, file, O_RDONLY);
            copies->release(h);
        } catch (const storage::IntegrityError&) {
            damage = true;
        } catch (const std::exception&) {
        }
        returned.set_value(damage);
    });
    const bool inTime = done.wait_for(std::chrono::seconds(10)) == std::future_status::ready;
    held.unlock();  // an open that did wait for the lock gets it now: this test fails then, it does not hang
    opener.join();
    EXPECT_TRUE(inTime) << "the open waited for the file's content lock";
    EXPECT_TRUE(done.get()) << "the damage is what the open reports";
    EXPECT_EQ(locks.load(), 0) << "a read-only open takes no content lock";
    EXPECT_GT(currentCalls.load(), 1) << "it gave a writer the time to update the entry";
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(streams.load(), 0);
    EXPECT_EQ(materializations, 0);
}

// What a replacement cannot explain is answered at once: an archived object, a refused download.
TEST_F(ReadStreamsTest, AnOpenOfAnArchivedFileFailsAtOnce) {
    storeSealed("in the archive");
    onStream = [](const fs::model::File&) { throw storage::ContentArchived("DEEP_ARCHIVE", false, "archived"); };
    EXPECT_THROW((void)copies->open(42, file, O_RDONLY), storage::ContentArchived);
    EXPECT_EQ(currentCalls.load(), 1) << "one look at the entry, no waiting";
    onStream = [](const fs::model::File&) { throw storage::FetchRefused("fetch_budget", "over the budget"); };
    EXPECT_THROW((void)copies->open(42, file, O_RDONLY), storage::FetchRefused);
    EXPECT_EQ(currentCalls.load(), 2);
    EXPECT_FALSE(copies->isStreaming(42));
}

// The file was replaced after a reader opened it, and then somebody opens it for writing through the mount: the copy
// is made from the new version. The reader of the old one is not moved onto it (it would get the rest of another
// file); every open from then on reads the copy.
TEST_F(ReadStreamsTest, AReaderOfAnOlderVersionStaysOnItWhenAWriterOpensTheNewOne) {
    storeSealed("version one, half of it already played");
    auto old = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAt(old, 0, 11), "version one");

    replaceSealed("VERSION TWO, uploaded while it played", "iv-2");
    auto current = copies->open(42, file, O_RDONLY);
    EXPECT_EQ(readAt(current, 0, 11), "VERSION TWO");
    EXPECT_EQ(copies->streamCount(), 2u);

    auto w = copies->open(42, file, O_RDWR, 7);
    EXPECT_EQ(materializations, 1);
    EXPECT_EQ(copies->streamCount(), 1u) << "the reader of the version the copy was made from joined it";
    EXPECT_TRUE(copies->isStreaming(42)) << "the reader of the older one did not";
    ASSERT_EQ(copies->write(w, "version 2.1", 11, 0, 7), 11);
    EXPECT_EQ(readAt(current, 0, 11), "version 2.1") << "sees what the writer wrote";
    EXPECT_EQ(readAll(old), "version one, half of it already played") << "one version, to its end";

    auto later = copies->open(42, file, O_RDONLY);
    EXPECT_FALSE(later.stream);
    EXPECT_EQ(readAt(later, 0, 11), "version 2.1");
    copies->release(later);
    copies->release(current);
    copies->release(w);
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(saves, 1);

    // A second writer does not take it either.
    auto w2 = copies->open(42, file, O_RDWR, 7);
    EXPECT_TRUE(copies->isStreaming(42));
    EXPECT_EQ(readAt(old, 13, 7), "half of");
    copies->release(w2);
    copies->release(old);
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u);
}

// A writer's copy becomes ready while a read-only open is still inside the stream hook (a slow disk, a download):
// the copy takes that open along, whatever the hook then answers, and its reference is given back exactly once.
TEST_F(ReadStreamsTest, AnOpenStillInProgressWhenAWriterArrivesEndsOnTheWritersCopy) {
    enum class Ends { WithAReader, WithNothing, WithAFailure };
    for (const auto ends : {Ends::WithAReader, Ends::WithNothing, Ends::WithAFailure}) {
        SCOPED_TRACE(static_cast<int>(ends));
        storeSealed("as stored");
        std::mutex m;
        std::condition_variable cv;
        bool inHook = false, proceed = false;
        onStream = [&](const fs::model::File&) {
            std::unique_lock lock(m);
            inHook = true;
            cv.notify_all();
            cv.wait(lock, [&] { return proceed; });
            if (ends == Ends::WithNothing) streamable = false;
            if (ends == Ends::WithAFailure) throw std::runtime_error("the disk did not answer");
        };

        fuse::WorkingCopies::Handle r;
        bool threw = false;
        std::thread reader([&] {
            try {
                r = copies->open(42, file, O_RDONLY);
            } catch (const std::runtime_error&) {
                threw = true;
            }
        });
        bool asked = false;
        {
            std::unique_lock lock(m);
            asked = cv.wait_for(lock, std::chrono::seconds(10), [&] { return inHook; });
        }
        if (!asked) {
            // The open went another way than the stream hook: it fails here instead of leaving this test waiting.
            ADD_FAILURE() << "a read-only open did not ask the stream hook";
            {
                const std::scoped_lock lock(m);
                proceed = true;
            }
            cv.notify_all();
            reader.join();
            onStream = nullptr;
            if (!threw) copies->release(r);
            return;
        }
        auto w = copies->open(42, file, O_RDWR, 7);  // an open for writing never asks the stream hook
        EXPECT_FALSE(copies->isStreaming(42)) << "the open in progress went with the copy";
        EXPECT_EQ(copies->write(w, "AS WRITTEN", 10, 0, 7), 10);
        {
            const std::scoped_lock lock(m);
            proceed = true;
        }
        cv.notify_all();
        reader.join();
        onStream = nullptr;
        streamable = true;

        EXPECT_EQ(threw, ends == Ends::WithAFailure);
        if (!threw) {
            EXPECT_EQ(readAll(r), "AS WRITTEN") << "it reads the writer's copy";
            copies->release(r);
            EXPECT_TRUE(copies->isOpen(42)) << "the writer still holds it";
        }
        copies->release(w);
        EXPECT_FALSE(copies->isOpen(42)) << "no reference was left behind";
        EXPECT_FALSE(copies->isStreaming(42));
        EXPECT_EQ(plainFilesUnder(dir / "working"), 0u);
    }
}

TEST_F(ReadStreamsTest, AnOpenOfMissingBytesFailsAndLeavesNothingRegistered) {
    storeSealed("gone");
    stdfs::remove(file->backing_path);
    EXPECT_THROW((void)copies->open(42, file, O_RDONLY), std::system_error);
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_EQ(copies->streamCount(), 0u);
}

// A writer's open decrypts the whole file before it returns. A reader that opens meanwhile is not made to wait for
// that: it streams, and joins the copy when it is ready.
TEST_F(ReadStreamsTest, AReaderOpeningWhileAWriterStillDecryptsStreamsAndJoinsWhenTheCopyIsReady) {
    storeSealed("slow to decrypt");
    std::mutex m;
    std::condition_variable cv;
    bool materializing = false, proceed = false;
    onMaterialize = [&] {
        std::unique_lock lock(m);
        materializing = true;
        cv.notify_all();
        cv.wait(lock, [&] { return proceed; });
    };

    fuse::WorkingCopies::Handle w;
    std::thread writer([&] { w = copies->open(42, file, O_RDWR, 7); });
    {
        std::unique_lock lock(m);
        cv.wait(lock, [&] { return materializing; });
    }
    EXPECT_TRUE(copies->isOpen(42)) << "the writer's copy is registered, not ready";
    // On a thread of its own: a reader that does wait for the writer fails this test instead of hanging it.
    fuse::WorkingCopies::Handle r;
    std::promise<void> returned;
    auto opened = returned.get_future();
    std::thread reader([&] {
        try {
            r = copies->open(42, file, O_RDONLY);
        } catch (const std::exception&) {
        }
        returned.set_value();
    });
    const bool streamed = opened.wait_for(std::chrono::seconds(10)) == std::future_status::ready;
    EXPECT_TRUE(streamed) << "the reader waited for the writer's open";
    if (streamed) {
        EXPECT_TRUE(r.stream);
        EXPECT_EQ(readAll(r), "slow to decrypt");
    }
    {
        std::scoped_lock lock(m);
        proceed = true;
    }
    cv.notify_all();
    writer.join();
    reader.join();

    EXPECT_FALSE(copies->isStreaming(42));
    ASSERT_EQ(copies->write(w, "FAST", 4, 0, 7), 4);
    EXPECT_EQ(readAll(r), "FAST to decrypt");
    copies->release(w);
    copies->release(r);
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_EQ(saves, 1);
}

// Readers and a writer of one file at once: every read returns one of the contents the file had, whole, and the
// registry ends empty.
TEST_F(ReadStreamsTest, ManyReadersAndAWriterAtOnce) {
    const std::string a(3000, 'a'), b(3000, 'b');
    storeSealed(a);
    std::atomic<bool> stop{false};
    std::atomic<int> reads{0}, wrong{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 6; ++t)
        readers.emplace_back([&] {
            while (!stop) {
                auto h = copies->open(42, file, O_RDONLY);
                for (int i = 0; i < 8; ++i) {
                    const auto got = readAt(h, 0, 3000);
                    if (got != a && got != b) ++wrong;
                    ++reads;
                }
                copies->release(h);
            }
        });
    for (int i = 0; i < 40; ++i) {
        const auto& next = i % 2 ? a : b;
        auto w = copies->open(42, file, O_RDWR, 7);
        EXPECT_EQ(copies->write(w, next.data(), next.size(), 0, 7), static_cast<ssize_t>(next.size()));
        copies->release(w);
    }
    stop = true;
    for (auto& t : readers) t.join();
    EXPECT_GT(reads.load(), 0);
    EXPECT_EQ(wrong.load(), 0);
    EXPECT_FALSE(copies->isOpen(42));
    EXPECT_FALSE(copies->isStreaming(42));
    EXPECT_EQ(plainFilesUnder(dir / "working"), 0u);
}

class GcmFileTest : public ::testing::Test {
protected:
    stdfs::path dir;
    std::vector<uint8_t> key = std::vector<uint8_t>(crypto::util::AES_KEY_SIZE);

    void SetUp() override {
        ASSERT_GE(sodium_init(), 0);
        randombytes_buf(key.data(), key.size());
        dir = stdfs::temp_directory_path() / ("vh_gcm_" + std::to_string(::getpid()) + "_" +
                                              ::testing::UnitTest::GetInstance()->current_test_info()->name());
        stdfs::remove_all(dir);
        stdfs::create_directories(dir);
    }
    void TearDown() override { stdfs::remove_all(dir); }

    static std::function<void(std::span<const uint8_t>)> sinkInto(std::vector<uint8_t>& out) {
        return [&out](const std::span<const uint8_t> chunk) { out.insert(out.end(), chunk.begin(), chunk.end()); };
    }

    // Writes plaintext sealed the way vault files are (body || tag, IV kept separately); returns the IV.
    std::vector<uint8_t> seal(const std::vector<uint8_t>& plain, const stdfs::path& to) const {
        std::vector<uint8_t> iv;
        const auto ct = crypto::util::encrypt_aes256_gcm(plain, key, iv);
        std::ofstream(to, std::ios::binary).write(reinterpret_cast<const char*>(ct.data()), static_cast<std::streamsize>(ct.size()));
        return iv;
    }
};

TEST_F(GcmFileTest, ATamperedFileFailsAndLeavesNoPlaintext) {
    const auto iv = seal({'s', 'e', 'c', 'r', 'e', 't'}, dir / "c");
    auto bytes = slurpText(dir / "c");
    bytes[2] = static_cast<char>(bytes[2] ^ 1);
    spit(dir / "c", bytes);

    std::vector<uint8_t> got;
    EXPECT_THROW(crypto::util::decrypt_aes256_gcm_file(dir / "c", sinkInto(got), key, iv), std::runtime_error);
    EXPECT_EQ(std::distance(stdfs::directory_iterator(dir), stdfs::directory_iterator()), 1) << "nothing written to disk";
}

TEST_F(GcmFileTest, TheWrongKeyOrATruncatedFileFails) {
    const auto iv = seal({'a', 'b', 'c'}, dir / "c");
    auto other = key;
    other[0] ^= 1;
    std::vector<uint8_t> got;
    EXPECT_THROW(crypto::util::decrypt_aes256_gcm_file(dir / "c", sinkInto(got), other, iv), std::runtime_error);

    spit(dir / "short", "tooshort");
    EXPECT_THROW(crypto::util::decrypt_aes256_gcm_file(dir / "short", sinkInto(got), key, iv), std::runtime_error);
}

}
