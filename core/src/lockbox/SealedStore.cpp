#include "lockbox/SealedStore.hpp"

#include <iterator>

namespace vh::lockbox {

SealedStore& SealedStore::instance() {
    static SealedStore store;
    return store;
}

void SealedStore::expireLocked(const std::time_t now) {
    // Erasing destroys the entry's SecretBytes, which zeroes its buffer before freeing it.
    std::erase_if(entries_, [now](const auto& kv) { return kv.second.until <= now; });
}

bool SealedStore::put(const std::string& id, const std::span<const uint8_t> envelope, const std::time_t until,
                      const std::time_t now) {
    std::lock_guard lock(mutex_);
    expireLocked(now);
    if (entries_.contains(id)) return false;
    entries_.emplace(id, Entry{.envelope = vl::keykit::SecretBytes(envelope), .until = until});
    return true;
}

bool SealedStore::read(const std::string& id, const std::time_t now, const Reader& read) {
    std::lock_guard lock(mutex_);
    expireLocked(now);
    const auto it = entries_.find(id);
    if (it == entries_.end()) return false;
    read(it->second.envelope.bytes());
    return true;
}

bool SealedStore::contains(const std::string& id, const std::time_t now) {
    std::lock_guard lock(mutex_);
    expireLocked(now);
    return entries_.contains(id);
}

bool SealedStore::wipe(const std::string& id) {
    std::lock_guard lock(mutex_);
    return entries_.erase(id) > 0;
}

std::size_t SealedStore::size(const std::time_t now) {
    std::lock_guard lock(mutex_);
    expireLocked(now);
    return entries_.size();
}

std::size_t SealedStore::clear() {
    std::lock_guard lock(mutex_);
    const auto n = entries_.size();
    entries_.clear();
    return n;
}

}
