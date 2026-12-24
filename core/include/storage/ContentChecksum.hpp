#pragma once

#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

// The CRC-32 of a file generation's plaintext, gathered while somebody reads it. A ZIP names each member's CRC after
// its bytes, so a download that continues in the middle has to know the CRC of bytes it never sends
// (http/handler/Archive.hpp). It is kept in blocks: what one interrupted download read, the next one doesn't read again.
//
// Only authenticated bytes count. Whoever records a block vouches for it: a CRC says "these bytes are the file", and
// bytes that failed authentication, or were not checked yet, never get one.
namespace vh::storage {

class ContentChecksum {
public:
    static constexpr uint64_t kBlockBytes = 4ull << 20;

    explicit ContentChecksum(uint64_t size);

    [[nodiscard]] uint64_t size() const noexcept { return size_; }
    [[nodiscard]] uint64_t blocks() const noexcept { return blockCount_; }
    [[nodiscard]] uint64_t blockSize(uint64_t block) const noexcept;

    // The CRC of the whole content, once it is known.
    [[nodiscard]] std::optional<uint32_t> value() const;
    void setValue(uint32_t crc);

    [[nodiscard]] bool has(uint64_t block) const;
    void record(uint64_t block, uint32_t crc);
    // How many blocks are known (all of them once the value is).
    [[nodiscard]] uint64_t known() const;

    // Held by whoever reads the file only for its CRC, so that two downloads don't both do it.
    [[nodiscard]] std::timed_mutex& gathering() const noexcept { return gathering_; }

    // What the sealed cache keeps (see ContentChecksums). restore() is false for anything that isn't this content's.
    [[nodiscard]] std::vector<uint8_t> serialize() const;
    [[nodiscard]] bool restore(std::span<const uint8_t> bytes);

private:
    void completeLocked();

    const uint64_t size_;
    const uint64_t blockCount_;
    mutable std::mutex mutex_;
    mutable std::timed_mutex gathering_;
    std::optional<uint32_t> value_;
    std::vector<uint32_t> crcs_;   // per block; empty before the first record and once the value is known
    std::vector<bool> have_;
    uint64_t known_{};
};

// Feeds consecutive bytes, starting at a block's first byte, into a ContentChecksum. Blocks read before their bytes
// were authenticated are held back until publish().
class ChecksumRecorder {
public:
    ChecksumRecorder(std::shared_ptr<ContentChecksum> into, uint64_t start);

    void feed(std::span<const uint8_t> bytes, bool authenticated);
    // Everything fed so far has been authenticated.
    void publish();
    // Records into another checksum from here on (what was held back included).
    void redirect(std::shared_ptr<ContentChecksum> into) { into_ = std::move(into); }

private:
    std::shared_ptr<ContentChecksum> into_;
    uint64_t position_;
    uint32_t crc_;
    std::vector<std::pair<uint64_t, uint32_t>> held_;
};

// The checksums of the files that were downloaded in archives lately, by content generation. In memory, bounded; those
// of large files are also kept as sealed derived artifacts (preview/cache/Store.hpp), so that a restart of the daemon
// doesn't make the next continuation read hundreds of gigabytes again. Sealed, because a CRC of a file's plaintext says
// something about the file.
class ContentChecksums {
public:
    // Files from this size are written down.
    static constexpr uint64_t kPersistBytes = 64ull << 20;

    [[nodiscard]] static ContentChecksums& instance();

    [[nodiscard]] std::shared_ptr<ContentChecksum> of(const std::shared_ptr<Engine>& engine,
                                                      const ::vh::fs::model::File& file);
    // Writes down what is known so far. Never throws: losing it costs a read.
    void keep(const std::shared_ptr<Engine>& engine, const ::vh::fs::model::File& file, const ContentChecksum& checksum);

    void clearForTesting();

private:
    struct Slot {
        std::string key;
        std::shared_ptr<ContentChecksum> checksum;
    };
    std::mutex mutex_;
    std::list<Slot> recent_;  // most recently used first
    std::unordered_map<std::string, std::list<Slot>::iterator> byKey_;
};

}
