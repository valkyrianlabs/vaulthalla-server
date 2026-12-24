#include "storage/ContentChecksum.hpp"

#include "fs/model/File.hpp"
#include "log/Registry.hpp"
#include "preview/cache/Store.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"

#include <zlib.h>

#include <algorithm>
#include <stdexcept>

namespace vh::storage {

namespace {

constexpr std::size_t kMaxRemembered = 50'000;  // as many as one archive may have members (archive::kMaxEntries)
constexpr uint32_t kFormat = 0x31435a56;  // "VZC1"

[[nodiscard]] uint32_t emptyCrc() { return static_cast<uint32_t>(crc32_z(0L, nullptr, 0)); }

void put32(std::vector<uint8_t>& out, const uint32_t v) {
    for (int s = 0; s < 32; s += 8) out.push_back(static_cast<uint8_t>(v >> s));
}

void put64(std::vector<uint8_t>& out, const uint64_t v) {
    for (int s = 0; s < 64; s += 8) out.push_back(static_cast<uint8_t>(v >> s));
}

class Reading {
public:
    explicit Reading(const std::span<const uint8_t> bytes) : bytes_(bytes) {}
    [[nodiscard]] bool has(const uint64_t n) const { return bytes_.size() - at_ >= n; }
    uint64_t take(const int width) {
        uint64_t v = 0;
        for (int i = 0; i < width; ++i) v |= static_cast<uint64_t>(bytes_[at_ + static_cast<std::size_t>(i)]) << (8 * i);
        at_ += static_cast<std::size_t>(width);
        return v;
    }
    [[nodiscard]] bool done() const { return at_ == bytes_.size(); }

private:
    std::span<const uint8_t> bytes_;
    std::size_t at_{};
};

[[nodiscard]] preview::cache::ArtifactKey artifactKey(const Engine& engine, const ::vh::fs::model::File& file) {
    const auto generation = generationOf(file);
    return {.vault_id = engine.vault ? engine.vault->id : generation.vault_id, .file_id = generation.file_id,
            .kind = "zip-crc", .variant = "v1", .source_id = generation.sourceId()};
}

}

ContentChecksum::ContentChecksum(const uint64_t size)
    : size_(size), blockCount_((size + kBlockBytes - 1) / kBlockBytes) {
    if (size == 0) value_ = emptyCrc();
}

uint64_t ContentChecksum::blockSize(const uint64_t block) const noexcept {
    return std::min(kBlockBytes, size_ - block * kBlockBytes);
}

std::optional<uint32_t> ContentChecksum::value() const {
    std::scoped_lock lock(mutex_);
    return value_;
}

void ContentChecksum::setValue(const uint32_t crc) {
    std::scoped_lock lock(mutex_);
    value_ = crc;
    completeLocked();
}

void ContentChecksum::completeLocked() {
    crcs_.clear();
    crcs_.shrink_to_fit();
    have_.clear();
    have_.shrink_to_fit();
    known_ = blockCount_;
}

bool ContentChecksum::has(const uint64_t block) const {
    std::scoped_lock lock(mutex_);
    return value_ || (block < have_.size() && have_[block]);
}

uint64_t ContentChecksum::known() const {
    std::scoped_lock lock(mutex_);
    return known_;
}

void ContentChecksum::record(const uint64_t block, const uint32_t crc) {
    if (block >= blockCount_) throw std::out_of_range("Checksum block is past the end of the content");
    std::scoped_lock lock(mutex_);
    if (value_) return;
    if (have_.empty()) {
        have_.assign(blockCount_, false);
        crcs_.assign(blockCount_, 0);
    }
    if (have_[block]) return;
    have_[block] = true;
    crcs_[block] = crc;
    if (++known_ < blockCount_) return;

    auto whole = static_cast<uLong>(crcs_.front());
    for (uint64_t i = 1; i < blockCount_; ++i)
        whole = crc32_combine(whole, crcs_[i], static_cast<z_off_t>(blockSize(i)));
    value_ = static_cast<uint32_t>(whole);
    completeLocked();
}

std::vector<uint8_t> ContentChecksum::serialize() const {
    std::scoped_lock lock(mutex_);
    std::vector<uint8_t> out;
    put32(out, kFormat);
    put64(out, size_);
    put64(out, kBlockBytes);
    put32(out, value_ ? 1 : 0);
    if (value_) {
        put32(out, *value_);
        return out;
    }
    put64(out, known_);
    out.reserve(out.size() + known_ * 12);
    for (uint64_t i = 0; i < have_.size(); ++i)
        if (have_[i]) {
            put64(out, i);
            put32(out, crcs_[i]);
        }
    return out;
}

bool ContentChecksum::restore(const std::span<const uint8_t> bytes) {
    Reading in(bytes);
    if (!in.has(24) || in.take(4) != kFormat || in.take(8) != size_ || in.take(8) != kBlockBytes) return false;
    if (in.take(4) == 1) {
        if (!in.has(4)) return false;
        const auto crc = static_cast<uint32_t>(in.take(4));
        if (!in.done()) return false;
        setValue(crc);
        return true;
    }
    if (!in.has(8)) return false;
    const auto count = in.take(8);
    if (count > blockCount_ || !in.has(count * 12)) return false;
    for (uint64_t i = 0; i < count; ++i) {
        const auto block = in.take(8);
        const auto crc = static_cast<uint32_t>(in.take(4));
        if (block >= blockCount_) return false;
        record(block, crc);
    }
    return in.done();
}

ChecksumRecorder::ChecksumRecorder(std::shared_ptr<ContentChecksum> into, const uint64_t start)
    : into_(std::move(into)), position_(start), crc_(emptyCrc()) {
    if (start % ContentChecksum::kBlockBytes != 0) throw std::invalid_argument("A checksum starts at a block");
}

void ChecksumRecorder::feed(std::span<const uint8_t> bytes, const bool authenticated) {
    if (authenticated) publish();
    while (!bytes.empty()) {
        const auto block = position_ / ContentChecksum::kBlockBytes;
        const auto end = block * ContentChecksum::kBlockBytes + into_->blockSize(block);
        const auto n = static_cast<std::size_t>(std::min<uint64_t>(bytes.size(), end - position_));
        if (n == 0) return;  // past the content's end
        crc_ = static_cast<uint32_t>(crc32_z(crc_, bytes.data(), n));
        position_ += n;
        bytes = bytes.subspan(n);
        if (position_ < end) return;
        if (authenticated) into_->record(block, crc_);
        else held_.emplace_back(block, crc_);
        crc_ = emptyCrc();
    }
}

void ChecksumRecorder::publish() {
    for (const auto& [block, crc] : held_) into_->record(block, crc);
    held_.clear();
}

ContentChecksums& ContentChecksums::instance() {
    static ContentChecksums checksums;
    return checksums;
}

std::shared_ptr<ContentChecksum> ContentChecksums::of(const std::shared_ptr<Engine>& engine,
                                                      const ::vh::fs::model::File& file) {
    const auto key = generationOf(file).etag();  // names the file and its content
    std::shared_ptr<ContentChecksum> checksum;
    {
        std::scoped_lock lock(mutex_);
        if (const auto it = byKey_.find(key); it != byKey_.end()) {
            recent_.splice(recent_.begin(), recent_, it->second);
            return it->second->checksum;
        }
        checksum = std::make_shared<ContentChecksum>(file.size_bytes);
        recent_.push_front({key, checksum});
        byKey_[key] = recent_.begin();
        if (recent_.size() > kMaxRemembered) {
            byKey_.erase(recent_.back().key);
            recent_.pop_back();
        }
    }
    if (engine && file.size_bytes >= kPersistBytes) {
        try {
            const auto kept = preview::cache::Store::read(engine, artifactKey(*engine, file), 32ull << 20);
            if (kept.status == preview::cache::LookupStatus::Ready) (void)checksum->restore(kept.bytes);
        } catch (const std::exception& e) {
            log::Registry::storage()->debug("[ContentChecksums] Nothing kept for file {}: {}", file.id, e.what());
        }
    }
    return checksum;
}

void ContentChecksums::keep(const std::shared_ptr<Engine>& engine, const ::vh::fs::model::File& file,
                            const ContentChecksum& checksum) {
    if (!engine || file.size_bytes < kPersistBytes || checksum.known() == 0) return;
    try {
        (void)preview::cache::Store::put(engine, artifactKey(*engine, file), checksum.serialize(),
                                         preview::cache::Durability::Disposable);
    } catch (const std::exception& e) {
        log::Registry::storage()->debug("[ContentChecksums] Could not keep the checksum of file {}: {}", file.id, e.what());
    }
}

void ContentChecksums::clearForTesting() {
    std::scoped_lock lock(mutex_);
    recent_.clear();
    byKey_.clear();
}

}
