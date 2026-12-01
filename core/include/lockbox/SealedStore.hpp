#pragma once

#include "lockbox/Fwd.hpp"

#include <vl/keykit/secret.hpp>

#include <cstddef>
#include <ctime>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <unordered_map>

// Sealed envelopes, in memory only (design/core/lockbox.md "Lifecycle on the node", security property 5), keyed by
// lockbox id. Each one is held in locked memory that is zeroed when it goes (vl::keykit::SecretBytes): on wipe(), on
// expiry, on clear() and when the process ends. Nothing here ever reaches disk, so a restart loses every envelope;
// Manager::markSealedAsLostAtStartup turns their rows `lost`.
//
// Modelled on device::Pairing: one mutex, lazy expiry on every call (an entry past its `until` is wiped before the call
// looks), and the caller's clock (`now`, Unix seconds) so tests drive time.
namespace vh::lockbox {

class SealedStore {
public:
    using Reader = std::function<void(std::span<const uint8_t>)>;

    SealedStore() = default;
    SealedStore(const SealedStore&) = delete;
    SealedStore& operator=(const SealedStore&) = delete;

    // The daemon's store.
    [[nodiscard]] static SealedStore& instance();

    // Holds a copy of `envelope` for `id` until `until`. False (nothing changes) when one is already held for `id`:
    // a lockbox is sealed once.
    bool put(const std::string& id, std::span<const uint8_t> envelope, std::time_t until, std::time_t now);
    // Calls `read` with the envelope while holding the lock (no copy leaves the store); false when none is held.
    bool read(const std::string& id, std::time_t now, const Reader& read);
    [[nodiscard]] bool contains(const std::string& id, std::time_t now);
    // Zeroes and drops the envelope; false when none was held.
    bool wipe(const std::string& id);
    [[nodiscard]] std::size_t size(std::time_t now);
    // Zeroes and drops every envelope; returns how many.
    std::size_t clear();

private:
    struct Entry {
        vl::keykit::SecretBytes envelope;
        std::time_t until{};
    };

    void expireLocked(std::time_t now);

    std::mutex mutex_;
    std::unordered_map<std::string, Entry> entries_;
};

}
