#pragma once

#include "storage/Fwd.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>

// How much of this server's disk the trash may take, and what leaves it early when it has to (design:
// .claude/context/trash.md).
//
// What goes first: copies of content that is somewhere else too (a bucket holds it, proven and readable, or the linked
// server in charge of the vault does), whose files still wait. Then whole files, the longest waiting first. Never what sync
// itself took away or replaced within the hour in a vault where both sides are in charge (kFloor): nobody was asked there.
namespace vh::trash {

struct Disk {
    uintmax_t capacity{}, free{};                   // free: what this server may still write
    uintmax_t low_below{};                          // trash.low_space of it, at least kept_free
    uintmax_t kept_free{};                          // disk.keep_free: below it nothing new is written (storage/DiskSpace.hpp)
    [[nodiscard]] bool low() const { return free < low_below; }
    [[nodiscard]] bool full() const { return free <= kept_free; }
};
// The disk that holds the vaults' files and the trash. nullopt: it doesn't say.
[[nodiscard]] std::optional<Disk> disk();
void setDiskForTesting(std::function<std::filesystem::space_info()> space);   // {}: the real one

// How the disk is doing, for the warning. `emptied`: what left the trash early for it within kTellFor.
struct DiskState {
    Disk disk;
    uint64_t emptied_files{}, emptied_bytes{};
    uint64_t waiting_bytes{};                       // what the trash still takes of the disk
    [[nodiscard]] bool warns() const { return disk.low() || emptied_files > 0; }
};
inline constexpr auto kTellFor = std::chrono::hours(24);
[[nodiscard]] std::optional<DiskState> diskState();
// "This server is low on disk space: 38 GB free. 12 GB of trash was emptied early." Empty: nothing to say.
[[nodiscard]] std::string describe(const DiskState& state);

// What the trash may take: that of all vaults together (trash.max_size), and this vault's own. nullopt: no limit.
struct Limits {
    std::optional<uintmax_t> server, vault;
    [[nodiscard]] std::optional<uintmax_t> least() const;
};
[[nodiscard]] Limits limitsOf(const storage::Engine& engine);

enum class Fits {
    Yes,
    TooLarge,    // larger than the trash may be, or a copy for which no other copy makes room: it isn't kept
    Later,       // sync's own, and the trash is full of what sync did within the hour
};
// Before a file of this many (sealed) bytes goes into the vault's trash: what has to go for it goes. One of sync's own that
// is larger than the whole limit fits once nothing else of sync's is in the way: it is kept for its hour. `elsewhere` (asked
// only in a full trash): the content is somewhere else too, so nothing but other such copies goes for it, or it isn't kept here.
[[nodiscard]] Fits makeRoomInTrash(const storage::Engine& engine, uintmax_t bytes, bool bySync,
                                   const std::function<bool()>& elsewhere = {});

// The largest file that would be kept now when a person deletes it; nullopt: any.
[[nodiscard]] std::optional<uintmax_t> largestThatFits(const storage::Engine& engine);
// What would go of the trash of a vault, or of all, with this limit.
[[nodiscard]] uintmax_t overLimit(std::optional<uint32_t> vaultId, uintmax_t limit);

// Every pass: the oldest go while the trash is over a limit, whatever its time says, and while the disk is low, whatever
// its time and size say.
void keepWithinLimits(const storage::Engine& engine) noexcept;

// Before sync downloads: throws sync::model::SyncStalled while the disk has nothing left for new files, or is low and all
// that is left in the trash is what sync itself did within the hour.
void requireRoomForSync(const storage::Engine& engine);

// Room on the engine's disk, or in its quota: frees what the trash keeps until `needed` bytes are free, but only when that
// is enough for them (nothing goes for nothing). Returns what is free then.
uintmax_t makeRoom(const storage::Engine& engine, uintmax_t needed);
// How much makeRoom could free, without doing it: for plans and reports.
[[nodiscard]] uintmax_t roomFor(const storage::Engine& engine, uintmax_t needed);
// The same for the disk alone, whatever the vault's quota: before bytes are written that no quota was asked for.
void makeRoomOnDisk(const storage::Engine& engine, uintmax_t needed) noexcept;
void makeRoomOnDisk(uintmax_t needed) noexcept;   // for whoever writes for no vault with an engine

}
