#pragma once

#include "ops/Actor.hpp"
#include "ops/RecoveryAccess.hpp"
#include "trash/Restore.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// The trash of a vault as people use it: `vh trash …`, trash.* over ws, the console and Desktop. What it holds and for how
// long is trash/Hold.hpp's; see .claude/context/trash.md.
//
// Who (a file in the trash is judged at the path it had, as recovery points are: ops/RecoveryAccess.hpp):
//   list       Lookup on the file. Others are left out without a word
//   restore    + Write at its old path, and Touch for each folder that has to be made again
//   empty      + Delete on the file; a data.destroy step-up, and the caller's confirmation
//   check      Lookup on what is asked about
//   keep       see it: what reads the vault's sync settings (sync.config.view). Set it: sync.config.edit; less time or room
//              than now takes a confirmation and the step-up too, as it can end the wait of files that are there
//   server     see it: admin.stats.view. Set it: super admins, with the same confirmation
// On a vault held here as another server's copy, only list and keep's reading work: that server is in charge of its trash.
// Audited trash.restore, trash.empty, trash.keep.set and trash.server.set.
namespace vh::ops::trash {

inline constexpr const char* EMPTY_CONFIRM = "trash_empty";     // NeedsConfirmation codes
inline constexpr const char* KEEP_CONFIRM = "trash_keep_less";
inline constexpr std::size_t kPage = 200;                       // the most items of one listing
inline constexpr std::size_t kMaxNamed = 1000;                  // the most ids of one call
// restore() begins no further file after this long, as content may have to come from a bucket; `left` says how many.
inline constexpr unsigned int kMaxRestoreSeconds = 20;

struct Keep {
    int64_t seconds{};                      // how long a file stays; 0: the vault has no trash
    std::optional<int64_t> setting{};       // the vault's own; none: it follows config.yaml's trash.keep, as it changes
    int64_t server_seconds{};
    int64_t least_seconds{};                // less can't be set here: an hour with a bucket
    int64_t bucket_seconds{};               // what somebody changed in the bucket itself: a day at least; 0: no bucket
    std::optional<uint64_t> max_bytes{};    // what the vault's trash may take of the disk, of its own setting
    std::optional<uint64_t> limit_bytes{};  // the lower of that and the server's limit for all vaults together; none: no limit
    std::string warning{};                  // what this time means for the vault's files, when it is less than a day
    std::optional<std::string> managed_by{};// another server is in charge of the vault, and of its trash
};
[[nodiscard]] Keep keep(const Actor& actor, uint32_t vaultId);
// nullopt: as the server's setting. Invalid outside [least_seconds, 8760 hours].
Keep setKeep(const Actor& actor, uint32_t vaultId, std::optional<int64_t> seconds, bool confirm = false);
// What setKeep would ask about, without changing anything. No text: it asks nothing.
struct Warning {
    std::string text;
    bool deletes{false};    // files in the trash go for good because of it
};
[[nodiscard]] Warning keepWarning(const Actor& actor, uint32_t vaultId, std::optional<int64_t> seconds);
// nullopt: only the server's limit.
Keep setMaxBytes(const Actor& actor, uint32_t vaultId, std::optional<uint64_t> bytes, bool confirm = false);

// Before a delete or a replacement: what can be undone of it, in one or two sentences a person is asked with.
struct Check {
    bool undo{true};                        // whether anything of it can be brought back
    uint64_t files{};                       // how many files these are
    uint64_t too_large{};                   // of them larger than the trash may be, which are gone at once
    bool low_space{false};                  // the disk is low: files may leave the trash early
    std::string text{};
    int64_t seconds{};                      // how long they wait
};
[[nodiscard]] Check check(const Actor& actor, uint32_t vaultId, const std::vector<std::string>& paths);

// The trash of the whole server, beside the disk it is on.
struct Server {
    std::string keep{}, max_size{}, low_space{};    // config.yaml trash.*
    int64_t keep_seconds{};
    std::optional<uint64_t> limit_bytes{};          // max_size of this disk; none: no limit
    struct DiskSpace {
        uint64_t size_bytes{}, used_bytes{}, free_bytes{};
        uint64_t low_below_bytes{};
        bool low{};
        uint64_t kept_free_bytes{};                 // disk.keep_free: below it nothing new is written
        bool full{};
        std::string warning{};                      // what the health finding system.storage.low_disk says; empty: nothing
    };
    std::optional<DiskSpace> disk{};                // none: it doesn't say
    uint64_t files{}, bytes{};
    uint64_t here_bytes{};                          // of the disk (used_bytes has them in it), also of deleted vaults that can
                                                    // be restored, which aren't in `vaults`
    uint64_t undecided_bytes{};                     // of here_bytes, what waits for a decision (Item::undecided): it can be freed
    uint64_t bucket_bytes{};                        // in all buckets, which bill them
    struct Vault {
        uint32_t id{};
        std::string name{};
        uint64_t files{}, bytes{}, here_bytes{}, bucket_bytes{};
        int64_t keep_seconds{};
        bool own{};                                 // a time of its own
        bool managed{};                             // held here as another server's copy, which decides
    };
    std::vector<Vault> vaults{};                    // those with something in it, the largest here first
};
[[nodiscard]] Server server(const Actor& actor);
struct ServerChange {
    std::optional<std::string> keep{}, max_size{}, low_space{};     // as config.yaml has them; none: as it is
    bool confirm{false};
};
// Saves it in config.yaml; it counts at once, also for what is in the trash.
Server setServer(const Actor& actor, const ServerChange& change);
// What setServer would ask about, as keepWarning.
[[nodiscard]] Warning serverWarning(const Actor& actor, const ServerChange& change);

struct Item {
    uint32_t id{};
    std::string path{}, name{};
    uint64_t size_bytes{};
    std::time_t trashed_at{};
    std::optional<std::string> trashed_by{};        // the account's name; none: sync, or an account that is gone
    std::string cause{};                            // deleted | replaced | sync
    std::optional<int64_t> seconds_left{};          // none: this server doesn't end it (another one's vault), or not yet
    bool undecided{false};                          // changed in the bucket without Vaulthalla: kept until somebody decides on the
                                                    // Sync page (ops/Outside.hpp)
    bool name_in_use{false};                        // it comes back beside the file that has its name now
    // Not a file, but what a file held until it was replaced: where that file is now, which can have it back.
    bool earlier_content{false};
    std::optional<std::string> file{};
    // Where its content is: here (free) | bucket | archived | managed (the server in charge of the vault has it).
    std::string content{};
    std::optional<std::string> bucket{};
    std::optional<std::string> cost{};              // of downloading it, list price, when it has to be
    std::vector<std::string> conditions{};          // archived: the wait and the cost of reading it
};

struct Listing {
    Keep keep{};
    uint64_t files{}, bytes{};                      // everything in the trash the caller may see (and that matches)
    uint64_t here_bytes{};                          // what the vault's trash takes of this disk, whoever may see it
    uint64_t undecided_bytes{};                     // of here_bytes, what waits for a decision: it can be freed
    uint64_t bucket_bytes{};                        // and of its buckets, which bill it
    std::vector<Item> items{};                      // the newest first
    std::optional<uint32_t> next{};                 // more: list again before this id
    std::string currency{};                         // of the costs
    std::optional<std::string> unpriced{};
};
struct Ask {
    std::optional<std::string> under{};             // only what was at or below this path
    std::optional<uint32_t> before{};
    std::size_t limit{kPage};
};
[[nodiscard]] Listing list(const Actor& actor, uint32_t vaultId, const Ask& ask = {});

struct RestoreReport {
    struct One {
        uint32_t id{};
        std::string path{};                         // where it was
        std::optional<std::string> restored_to{};
        bool in_place{false};
        std::optional<std::string> archived{};      // its content is back only after a restore in the bucket: the class
        std::optional<std::string> error{};
    };
    std::vector<One> files{};
    uint64_t restored{}, failed{};
    std::vector<uint32_t> left{};                   // not begun, for lack of time: ask again with these
};
// Throws NotFound when an id isn't in the trash or the caller may not see it. Whatever goes wrong with one file is in its
// line, and the others go on.
//
// `inPlace`: replaced content goes back into its file (Overwrite there), and what the file holds now goes to the trash. Else,
// and when that file is gone, it comes back as a file beside it.
RestoreReport restore(const Actor& actor, uint32_t vaultId, const std::vector<uint32_t>& ids, bool inPlace = false);

// One file of it, for whoever found it (ops::outside): into this file, or without one where it was. Throws what stops it.
vh::trash::Restored restoreOne(const Actor& actor, const std::shared_ptr<vh::storage::Engine>& engine, recovery::access::Gate& gate,
                               const vh::fs::model::file::Trashed& row, const std::shared_ptr<vh::fs::model::File>& into);

struct EmptyAsk {
    std::vector<uint32_t> ids{};                    // empty with `all`: everything the caller may delete
    bool all{false};
    bool confirm{false};                            // else NeedsConfirmation says what goes
};
struct EmptyReport {
    uint64_t files{}, bytes{};
    uint64_t kept{};                                // `all`: the caller sees these but may not delete them
    uint64_t undecided{};                           // `all`: these wait for a decision (Item::undecided), and stay
};
EmptyReport empty(const Actor& actor, uint32_t vaultId, const EmptyAsk& ask);

[[nodiscard]] nlohmann::json toJson(const Keep& keep);
[[nodiscard]] nlohmann::json toJson(const Check& check);
[[nodiscard]] nlohmann::json toJson(const Server& server);
[[nodiscard]] nlohmann::json toJson(const Listing& listing);
[[nodiscard]] nlohmann::json toJson(const RestoreReport& report);
[[nodiscard]] nlohmann::json toJson(const EmptyReport& report);

}
