#include "storage/DiskSpace.hpp"

#include "config/Registry.hpp"
#include "fs/ops/file.hpp"

#include <paths.h>

#include <chrono>
#include <fmt/format.h>
#include <mutex>
#include <utility>

namespace vh::storage::disk {

namespace disk_space_detail {

std::mutex& mutex() {
    static std::mutex m;
    return m;
}
std::function<std::filesystem::space_info()>& forTesting() {
    static std::function<std::filesystem::space_info()> f;
    return f;
}

// What fitsNow() last saw, less what it has let through since.
struct Seen {
    std::chrono::steady_clock::time_point at{};
    std::optional<uintmax_t> writable;
};
Seen& seen() {
    static Seen s;
    return s;
}

}

std::optional<Space> space(const std::filesystem::path& at) {
    using namespace disk_space_detail;
    std::function<std::filesystem::space_info()> test;
    {
        std::scoped_lock lock(mutex());
        test = forTesting();
    }
    std::filesystem::space_info info;
    if (test) info = test();
    else {
        std::error_code ec;
        info = std::filesystem::space(at.empty() ? paths::getBackingPath() : at, ec);
        if (ec) return std::nullopt;
    }
    if (info.capacity == 0 || info.capacity == static_cast<uintmax_t>(-1)) return std::nullopt;
    return Space{.capacity = info.capacity, .free = info.available,
                 .kept = config::Registry::get().disk.keptOf(info.capacity)};
}

std::function<std::filesystem::space_info()> setSpaceForTesting(std::function<std::filesystem::space_info()> space) {
    std::scoped_lock lock(disk_space_detail::mutex());
    disk_space_detail::seen() = {};
    return std::exchange(disk_space_detail::forTesting(), std::move(space));
}

bool fits(const uintmax_t bytes, const std::filesystem::path& at) {
    if (!bytes) return true;
    const auto s = disk::space(at);
    return !s || s->writable() >= bytes;
}

bool fitsNow(const uintmax_t bytes) {
    using namespace disk_space_detail;
    const auto now = std::chrono::steady_clock::now();
    {
        std::scoped_lock lock(mutex());
        auto& s = seen();
        if (s.at.time_since_epoch().count() && now - s.at < std::chrono::seconds(1) && (!s.writable || *s.writable >= bytes)) {
            if (s.writable) *s.writable -= bytes;
            return true;
        }
    }
    const auto s = space();
    const bool ok = !s || s->writable() >= bytes;
    std::scoped_lock lock(mutex());
    seen() = {.at = now, .writable = s ? std::make_optional(s->writable() - (ok ? bytes : 0)) : std::nullopt};
    return ok;
}

bool fitsStaged(const uintmax_t bytes) {
    const auto s = space();
    const auto left = s ? s->kept / 2 : 0;
    return !s || (s->free > left && s->free - left >= bytes);
}

std::string whyFull(const Space& space) {
    return fmt::format("this server's disk has {} free, and keeps {} free (disk.keep_free)",
                       vh::fs::ops::bytesToSize(space.free), vh::fs::ops::bytesToSize(space.kept));
}

Full::Full(const Space& space)
    : std::system_error(ENOSPC, std::generic_category(), "not enough disk space: " + whyFull(space)) {}

void require(const uintmax_t bytes, const std::filesystem::path& at) {
    if (!bytes) return;
    if (const auto s = disk::space(at); s && s->writable() < bytes) throw Full(*s);
}

}
