#include "trash/Room.hpp"

#include "config/Registry.hpp"
#include "db/query/fs/Trash.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/Manager.hpp"
#include "sync/model/Event.hpp"
#include "trash/Hold.hpp"
#include "trash/Purge.hpp"
#include "units/Size.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <paths.h>

#include <algorithm>
#include <chrono>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <span>
#include <string>
#include <unordered_set>
#include <vector>

namespace vh::trash {

namespace room_detail {

using Q = db::query::fs::Trash;

std::mutex& oneAtATime() {
    static std::mutex m;
    return m;
}

// The rows whose content is being read back. Under oneAtATime.
std::multiset<uint32_t>& reading() {
    static std::multiset<uint32_t> s;
    return s;
}

// What the trash of a vault (0: of all) takes, without asking the database for each file of a deleted folder: what it was a
// moment ago, and what came since. What went since makes it too high, which only asks too often. Under oneAtATime.
struct Meter {
    uintmax_t bytes{};
    std::chrono::steady_clock::time_point asked{};
};
constexpr auto kAskAgain = std::chrono::seconds(30);
std::map<uint32_t, Meter>& meters() {
    static std::map<uint32_t, Meter> m;
    return m;
}

struct Scope {
    std::optional<uint32_t> vault;      // none: all of them
    uintmax_t limit{};
};
std::vector<Scope> scopesOf(const storage::Engine& engine) {
    const auto limits = limitsOf(engine);
    std::vector<Scope> out;
    if (limits.vault) out.push_back({engine.vault->id, *limits.vault});
    if (limits.server) out.push_back({std::nullopt, *limits.server});
    return out;
}

// Space that a round gave back and the disk doesn't show yet: some file systems free it later. Until then it isn't freed again.
struct Coming {
    uintmax_t bytes{}, before{};
    std::chrono::steady_clock::time_point at{};
};
constexpr auto kComesWithin = std::chrono::seconds(60);
struct Comings {
    Coming low, write;       // by who asked, as they measure differently
};
Comings& comings() {
    static Comings c;
    return c;
}
uintmax_t stillComing(const Coming& c, const uintmax_t free) {
    if (!c.bytes || std::chrono::steady_clock::now() - c.at > kComesWithin) return 0;
    const auto came = free - std::min(free, c.before);
    return c.bytes - std::min(c.bytes, came);
}

struct Part {
    Q::Held held;
    bool elsewhere{};        // the same content is somewhere else, too: only the copy here goes
};
struct Reserve {
    std::vector<Part> parts;                    // in the order they go
    uintmax_t bytes{};
    // Kept for a decision (sync/Outside.hpp), in the order it goes: never for the trash's own limits, which don't count it, but
    // at once when somebody needs the room.
    std::vector<Part> undecided;
    uintmax_t undecided_bytes{};
    std::vector<Part> bySync;                   // what sync took away within kSyncWindow: only for a full disk

    // For whoever needs room on the disk or in the quota.
    [[nodiscard]] std::vector<Part> all() const {
        auto out = parts;
        out.insert(out.end(), undecided.begin(), undecided.end());
        return out;
    }
    [[nodiscard]] uintmax_t allBytes() const { return bytes + undecided_bytes; }
};

// What of the trash can go early: of one vault, or of all.
Reserve reserveOf(const storage::Engine& engine, const std::optional<uint32_t> vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    struct Of {
        std::shared_ptr<const storage::Engine> engine;   // none: a deleted vault that can be restored, or one that didn't start
        std::unordered_set<uint32_t> inBucket;
    };
    std::map<uint32_t, Of> vaults;
    Reserve out;
    for (auto& held : Q::heldHere(vaultId)) {
        if (held.shared || reading().contains(held.id)) continue;   // (shared: a snapshot or an earlier version keeps the same bytes)
        auto [it, added] = vaults.try_emplace(held.vault_id);
        if (added) {
            it->second.engine = held.vault_id == engine.vault->id ? engine.shared_from_this()
                                : manager                         ? manager->getEngine(held.vault_id)
                                                                  : nullptr;
            const auto cloud = std::dynamic_pointer_cast<const storage::CloudEngine>(it->second.engine);
            if (cloud && cloud->vault && held.role.empty()) it->second.inBucket = provenInBucket(*cloud, Q::waiting(held.vault_id));
        }
        const bool elsewhere = held.role == "mirror" || it->second.inBucket.contains(held.id);
        if (held.outside) {
            out.undecided_bytes += held.bytes;
            out.undecided.push_back({std::move(held), elsewhere});
            continue;
        }
        if (held.in_sync_window) {
            out.bySync.push_back({std::move(held), elsewhere});
            continue;
        }
        out.bytes += held.bytes;
        out.parts.push_back({std::move(held), elsewhere});
    }
    // Copies first. Then what somebody decided about: a large change in a bucket must not push out what people deleted.
    std::ranges::stable_sort(out.parts, {}, [](const Part& p) { return p.elsewhere ? 0 : p.held.decided ? 1 : 2; });
    // Versions in between go first, the longest waiting before; then the events, the oldest before.
    std::ranges::stable_sort(out.undecided, {}, [](const Part& p) {
        return std::pair(!p.held.in_between, p.held.in_between ? uint64_t{0} : *p.held.outside);
    });
    return out;
}

struct Freed {
    uint64_t copies{}, files{};
    uintmax_t bytes{};
    std::size_t parts{};
};

// The first of them, until `needed` bytes are free or none is left.
Freed freeFirst(const std::span<const Part> parts, const uintmax_t needed, const Q::Why why, const std::string_view reason) {
    struct Of {
        recovery::store::VaultRef vault;
        std::vector<uint32_t> content, files;
        uintmax_t bytes{};
    };
    std::map<uint32_t, Of> vaults;
    Freed out;
    for (const auto& p : parts) {
        if (out.bytes >= needed) break;
        auto& of = vaults[p.held.vault_id];
        of.vault = {.id = p.held.vault_id, .alias = p.held.alias};
        // Of a linked server's vault only the content here goes: its row is that server's to end.
        const bool copy = p.elsewhere || !p.held.role.empty();
        (copy ? of.content : of.files).push_back(p.held.id);
        ++(copy ? out.copies : out.files);
        if (!copy) of.bytes += p.held.bytes;
        out.bytes += p.held.bytes;
        ++out.parts;
    }
    for (const auto& [id, of] : vaults) {
        if (!of.content.empty()) freeContent(of.vault, of.content);
        if (of.files.empty()) continue;
        const auto ended = Q::empty(of.files, why);
        freeContent(of.vault, ended);
        log::Registry::audit()->info("[trash] vault {}: {} file(s), {}, left the trash early: {}", id, ended.size(),
                                     units::sizeText(of.bytes), reason);
    }
    if (out.parts)
        log::Registry::storage()->warn("[Trash] {}: {} file(s) left the trash early, and the copies here of {} that are "
                                       "somewhere else too were removed", reason, out.files, out.copies);
    return out;
}

// Frees until `freeNow()` reaches `needed`; nothing at all when everything together wouldn't do.
uintmax_t release(const storage::Engine& engine, const std::optional<uint32_t> vaultId, const uintmax_t needed,
                  const std::function<uintmax_t()>& freeNow) {
    std::scoped_lock lock(oneAtATime());
    auto free = freeNow();
    if (free >= needed) return free;
    const auto reserve = reserveOf(engine, vaultId);
    if (free + reserve.allBytes() < needed) return free;
    const auto parts = reserve.all();
    if (!vaultId) {
        auto& coming = comings().write;
        const auto pending = stillComing(coming, free);
        if (free + pending >= needed) return free;
        const auto freed = freeFirst(parts, needed - free - pending, Q::Why::Disk, "the disk was full").bytes;
        coming = {.bytes = pending + freed, .before = free, .at = std::chrono::steady_clock::now()};
        return freeNow();
    }
    // A quota counts what is there, and shows at once what went.
    for (std::span<const Part> rest(parts); free < needed && !rest.empty(); free = freeNow())
        rest = rest.subspan(freeFirst(rest, needed - free, Q::Why::Room, "the vault's quota was used up").parts);
    return free;
}

// What may be written to the disk of the engine's files.
uintmax_t diskFree(const storage::Engine& engine) {
    const auto space = storage::disk::space(engine.paths->backingRoot);
    return space ? space->writable() : std::numeric_limits<uintmax_t>::max();   // not known: no reason to delete anything
}

// What counts of the scope's trash, and what of it can go.
struct Weighed {
    uintmax_t total{};
    Reserve reserve;
    bool fits{true};
};
Weighed weigh(const storage::Engine& engine, const Scope& scope, const uintmax_t bytes) {
    Weighed w{.total = Q::countedBytes(scope.vault), .reserve = {}};
    if (w.total + bytes <= scope.limit) return w;
    w.reserve = reserveOf(engine, scope.vault);
    const auto stays = w.total - std::min<uintmax_t>(w.total, w.reserve.bytes);
    w.fits = stays + bytes <= scope.limit;
    return w;
}

}

std::optional<Disk> disk() {
    const auto s = storage::disk::space();
    if (!s) return std::nullopt;
    const auto low = config::Registry::trash().low_space.of(s->capacity);
    return Disk{.capacity = s->capacity, .free = s->free,
                .low_below = std::max(std::min<uintmax_t>(low, s->capacity / 2), s->kept), .kept_free = s->kept};
}

std::optional<DiskState> diskState() {
    const auto d = disk();
    if (!d) return std::nullopt;
    const auto emptied = room_detail::Q::emptiedForDisk(kTellFor);
    return DiskState{.disk = *d, .emptied_files = emptied.files, .emptied_bytes = emptied.bytes,
                     .waiting_bytes = room_detail::Q::hereBytes(std::nullopt)};
}

std::string describe(const DiskState& state) {
    if (!state.warns()) return {};
    const auto emptied = state.emptied_files
        ? fmt::format(" {} of trash was emptied early.", units::sizeText(state.emptied_bytes)) : std::string{};
    if (!state.disk.low())
        return fmt::format("This server was low on disk space within the last day.{} {} is free now.", emptied,
                           units::sizeText(state.disk.free));
    auto text = fmt::format("This server is low on disk space: {} free.{}", units::sizeText(state.disk.free), emptied);
    if (state.waiting_bytes == 0) text += " Nothing is left in the trash that could go.";
    if (state.disk.full())
        text += fmt::format(" New files, downloads from buckets and copies from linked servers wait until more than {} is free "
                            "(disk.keep_free).", units::sizeText(state.disk.kept_free));
    return text;
}

void setDiskForTesting(std::function<std::filesystem::space_info()> space) {
    std::scoped_lock lock(room_detail::oneAtATime());
    storage::disk::setSpaceForTesting(std::move(space));
    room_detail::meters().clear();
    room_detail::comings() = {};
}

std::optional<uintmax_t> Limits::least() const {
    if (server && vault) return std::min(*server, *vault);
    return server ? server : vault;
}

Limits limitsOf(const storage::Engine& engine) {
    Limits out;
    const auto share = config::Registry::trash().max_size;
    if (share.percent) {
        if (const auto d = disk()) out.server = share.of(d->capacity);
    } else if (!share.none()) out.server = share.bytes;
    if (engine.vault) out.vault = db::query::fs::Trash::setting(engine.vault->id).max_bytes;
    return out;
}

std::optional<uintmax_t> largestThatFits(const storage::Engine& engine) {
    std::optional<uintmax_t> out;
    for (const auto& scope : room_detail::scopesOf(engine)) {
        out = out ? std::min(*out, scope.limit) : scope.limit;
    }
    return out;
}

std::optional<uintmax_t> roomForDecided(const storage::Engine& engine) {
    std::optional<uintmax_t> out;
    for (const auto& scope : room_detail::scopesOf(engine)) {
        const auto ordinary = room_detail::Q::countedBytes(scope.vault, false);
        const auto room = scope.limit - std::min<uintmax_t>(scope.limit, ordinary);
        out = out ? std::min(*out, room) : room;
    }
    return out;
}

uintmax_t overLimit(const std::optional<uint32_t> vaultId, const uintmax_t limit) {
    const auto total = room_detail::Q::countedBytes(vaultId);
    return total - std::min<uintmax_t>(total, limit);
}

bool makeRoomInTrash(const storage::Engine& engine, const uintmax_t bytes, const std::function<bool()>& elsewhere) {
    using namespace room_detail;
    std::optional<bool> copy;
    const auto isCopy = [&] {
        if (!copy) copy = elsewhere && elsewhere();
        return *copy;
    };
    const auto copiesOf = [](const Weighed& w) {
        const auto end = std::ranges::find_if_not(w.reserve.parts, [](const Part& p) { return p.elsewhere; });
        return std::span<const Part>(w.reserve.parts.begin(), end);
    };
    const auto scopes = scopesOf(engine);
    std::scoped_lock lock(oneAtATime());
    const auto now = std::chrono::steady_clock::now();
    std::vector<std::pair<Scope, Weighed>> asked;
    for (const auto& scope : scopes) {
        const auto& m = meters()[scope.vault.value_or(0)];
        if (now - m.asked < kAskAgain && m.asked.time_since_epoch().count() && m.bytes + bytes <= scope.limit) continue;
        auto w = weigh(engine, scope, bytes);
        if (w.total + bytes > scope.limit && isCopy()) {
            uintmax_t copies = 0;
            for (const auto& p : copiesOf(w)) copies += p.held.bytes;
            if (w.total - std::min(w.total, copies) + bytes > scope.limit) return false;
        } else if (!w.fits) return false;
        asked.emplace_back(scope, std::move(w));
    }
    bool freed = false;
    for (auto& [scope, w] : asked) {
        if (freed) w = weigh(engine, scope, bytes);   // what went for the vault's own limit counts for the server's
        // A twentieth more than needed: in a full trash, not every file of a deleted folder has to ask.
        if (w.total + bytes > scope.limit) {
            w.total -= std::min<uintmax_t>(w.total, freeFirst(isCopy() ? copiesOf(w) : std::span<const Part>(w.reserve.parts),
                                                              w.total + bytes - scope.limit + scope.limit / 20, Q::Why::Size,
                                                              "the trash was full").bytes);
            freed = true;
        }
        meters()[scope.vault.value_or(0)] = {w.total, now};
    }
    for (const auto& scope : scopes) meters()[scope.vault.value_or(0)].bytes += bytes;
    return true;
}

void keepWithinLimits(const storage::Engine& engine) noexcept {
    using namespace room_detail;
    try {
        if (!engine.vault) return;
        const auto scopes = scopesOf(engine);
        std::scoped_lock lock(oneAtATime());
        for (const auto& scope : scopes)
            if (const auto total = Q::countedBytes(scope.vault); total > scope.limit) {
                (void)freeFirst(reserveOf(engine, scope.vault).parts, total - scope.limit, Q::Why::Size, "the trash was full");
                meters().erase(scope.vault.value_or(0));
            }

        // One round a pass: the next one sees whether it was enough.
        const auto d = disk();
        if (!d || !d->low()) return;
        auto& coming = comings().low;
        const auto pending = stillComing(coming, d->free);
        if (d->free + pending >= d->low_below) return;
        const auto reserve = reserveOf(engine, std::nullopt);
        auto freed = freeFirst(reserve.all(), d->low_below - d->free - pending, Q::Why::Disk, "the disk was low").bytes;
        // Nothing new can be written: what sync took away goes too, just enough that something can.
        if (const auto enough = d->kept_free + d->kept_free / 20 + 1, after = d->free + pending + freed; d->full() && after < enough)
            freed += freeFirst(reserve.bySync, enough - after, Q::Why::Disk, "the disk was full").bytes;
        coming = {.bytes = pending + freed, .before = d->free, .at = std::chrono::steady_clock::now()};
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[Trash] Vault {}: the trash's limits were not checked: {}",
                                       engine.vault ? engine.vault->id : 0u, e.what());
    }
}

Reading::Reading(const uint32_t trashId) : id_(trashId) {
    std::scoped_lock lock(room_detail::oneAtATime());
    room_detail::reading().insert(id_);
}

Reading::~Reading() {
    std::scoped_lock lock(room_detail::oneAtATime());
    (void)room_detail::reading().extract(id_);
}

std::string whyNoRoomForSync(const storage::Engine& engine) {
    if (!engine.vault) return {};
    const auto d = disk();
    if (!d || !d->low()) return {};
    if (d->full())
        return "waiting for disk space: " + storage::disk::whyFull({.capacity = d->capacity, .free = d->free, .kept = d->kept_free});
    std::scoped_lock lock(room_detail::oneAtATime());
    const auto reserve = room_detail::reserveOf(engine, std::nullopt);
    if (!reserve.parts.empty() || !reserve.undecided.empty() || reserve.bySync.empty()) return {};
    return fmt::format("waiting for disk space: this server has {} free, and all that is left in the trash is what changes in "
                       "buckets replaced or removed here within the last day. It goes on when that day is over, or when there is "
                       "more space", units::sizeText(d->free));
}

void requireRoomForSync(const storage::Engine& engine) {
    if (auto why = whyNoRoomForSync(engine); !why.empty()) throw sync::model::SyncStalled(why, {.code = diag::Code::DiskFull, .stage = diag::Stage::LocalWrite});
}

uintmax_t makeRoom(const storage::Engine& engine, const uintmax_t needed) {
    const auto free = engine.freeSpace();
    if (free >= needed || !engine.vault || !engine.paths) return free;
    if (roomFor(engine, needed) < needed) return free;
    // A quota is the vault's own, the disk is every vault's.
    if (engine.quotaLeft() < needed)
        room_detail::release(engine, engine.vault->id, needed, [&] { return engine.quotaLeft(); });
    if (engine.diskLeft() < needed) room_detail::release(engine, std::nullopt, needed, [&] { return engine.diskLeft(); });
    return engine.freeSpace();
}

uintmax_t roomFor(const storage::Engine& engine, const uintmax_t needed) {
    const auto free = engine.freeSpace();
    if (free >= needed || !engine.vault || !engine.paths) return free;
    std::scoped_lock lock(room_detail::oneAtATime());
    const auto with = [&](const uintmax_t left, const std::optional<uint32_t> vaultId) {
        return left >= needed ? left : left + room_detail::reserveOf(engine, vaultId).allBytes();
    };
    return std::min(with(engine.quotaLeft(), engine.vault->id), with(engine.diskLeft(), std::nullopt));
}

void makeRoomOnDisk(const storage::Engine& engine, const uintmax_t needed) noexcept {
    try {
        if (!engine.vault || !engine.paths || room_detail::diskFree(engine) >= needed) return;
        room_detail::release(engine, std::nullopt, needed, [&] { return room_detail::diskFree(engine); });
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[Trash] Vault {}: could not make room on the disk: {}", engine.vault->id, e.what());
    }
}

void makeRoomOnDisk(const uintmax_t needed) noexcept {
    try {
        const auto& manager = runtime::Deps::get().storageManager;
        if (!manager || storage::disk::fits(needed)) return;
        for (const auto& engine : manager->getEngines())
            if (engine && engine->vault && engine->paths) return makeRoomOnDisk(*engine, needed);   // the disk is every vault's
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[Trash] Could not make room on the disk: {}", e.what());
    }
}

}
