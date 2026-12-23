#pragma once

#include "ops/Actor.hpp"
#include "storage/s3/provider/StorageTier.hpp"
#include "vault/Remotes.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

// Restoring archived files (S3 storage classes GLACIER and DEEP_ARCHIVE, and Intelligent-Tiering's archive tiers): the
// provider makes a readable copy within hours and bills for it. `vh fs restore` is the one caller. Without `send` it
// only reports: what is archived at the path, what was already requested and what is readable again, and what asking
// for the rest would request.
//
// Who: Lookup and Read on each file (a file the actor may not read is left out without a word: hidden equals missing);
// sending also needs the vault's sync Trigger permission, as it spends money on the vault's bucket. Audited fs.restore.
// Files held here are left out: nothing has to be fetched to read them. Works where reads of the bucket are allowed.
namespace vh::ops::fs {

// Objects one call requests, and HEADs it sends to ask how earlier restores are doing: run it again for the rest.
inline constexpr std::size_t kMaxRestoresPerCall = 1000;
inline constexpr unsigned int kMaxRestoreDays = 365;

struct RestoreAsk {
    uint32_t vault_id{};
    std::filesystem::path path{};   // a file, or a folder with everything in it
    unsigned int days{7};           // how long the readable copy stays (1..kMaxRestoreDays)
    bool bulk{false};               // retrieval tier Bulk (slower, cheaper) instead of Standard
    bool send{false};               // request it; otherwise only report
    // Of a vault with several: the bucket to restore in. By default the one that holds the archived copies, and nothing
    // for a file another bucket has a readable copy of.
    vault::remotes::Selector remote{};
};

struct RestoreGroup {
    uint64_t files{}, bytes{};   // bytes as the bucket holds them
};

struct RestoreReport {
    bool folder{false};
    uint64_t seen{};                               // files at the path the actor may read
    uint64_t local{};                              // held here: readable without the bucket
    uint64_t readable{};                           // in a class that is read at once
    uint64_t unchecked{};                          // Intelligent-Tiering files in a folder: name one to check it
    uint64_t unknown{};                            // the provider didn't answer about them
    RestoreGroup restoring{};                      // requested, not finished
    RestoreGroup restored{};                       // readable until their copy expires
    std::map<std::string, RestoreGroup> archived;  // by storage class: what asking requests
    std::optional<std::string> restored_until;     // one file: when its copy expires, as the provider wrote it
    // A vault with several buckets: the one this is about, and the files another one has a readable copy of, by its name.
    std::optional<std::string> remote;
    struct Elsewhere {
        RestoreGroup files{};
        bool reachable{};   // false: paused or without access, so its copies can't be read now
    };
    std::map<std::string, Elsewhere> readable_elsewhere;
    std::vector<storage::s3::provider::StorageTier> tiers;   // of the bucket's provider

    // Filled when `send`:
    uint64_t requested{};
    uint64_t failed{};
    std::vector<std::string> failures;             // the first few, one line each
    std::optional<std::string> stopped;            // why it stopped before the end
    uint64_t left{};                               // archived files not requested by this call

    [[nodiscard]] RestoreGroup toRequest() const;
};

// Throws ops::Error types: NotFound, Denied, Invalid (a vault without a bucket, days out of range), Conflict (the
// vault's bucket is out of reach), Refused "price_budget" (a price budget in enforce mode refuses the requests).
[[nodiscard]] RestoreReport restore(const Actor& actor, const RestoreAsk& ask);

}
