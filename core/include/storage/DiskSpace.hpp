#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <system_error>

// What this server may still write to its disk. A part of it always stays free (disk.keep_free in config.yaml), so that
// the database, the logs and deleting files go on working: new files, downloads from a bucket and copies of linked servers'
// vaults stop there. It is the disk's, and has nothing to do with a vault's quota (Engine::MIN_FREE_SPACE is the quota's).
namespace vh::storage::disk {

struct Space {
    uintmax_t capacity{}, free{};
    uintmax_t kept{};                                  // disk.keep_free of this disk
    [[nodiscard]] uintmax_t writable() const { return free > kept ? free - kept : 0; }
};

// The disk `at` is on; without it, that of the vaults' files. nullopt: it doesn't say, which is no reason to refuse.
[[nodiscard]] std::optional<Space> space(const std::filesystem::path& at = {});
// {}: the real one. Returns the one before.
std::function<std::filesystem::space_info()> setSpaceForTesting(std::function<std::filesystem::space_info()> space);

// Whether this many bytes may be written.
[[nodiscard]] bool fits(uintmax_t bytes, const std::filesystem::path& at = {});
// fits() for a stream of small writes: asks the disk once a second.
[[nodiscard]] bool fitsNow(uintmax_t bytes);

// Whether a request's body may still be staged, before anybody knows whose it is and the trash can be asked: it may use half
// of what stays free, for as long as the request takes.
[[nodiscard]] bool fitsStaged(uintmax_t bytes);

// "this server's disk has 3 GB free, and keeps 5 GB free (disk.keep_free)"
[[nodiscard]] std::string whyFull(const Space& space);

// A write that would take from what stays free. ENOSPC.
class Full final : public std::system_error {
public:
    explicit Full(const Space& space);
};
// Throws Full. Nothing to write always fits.
void require(uintmax_t bytes, const std::filesystem::path& at = {});

}
