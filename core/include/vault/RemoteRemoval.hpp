#pragma once

#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"
#include "vault/Remotes.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// What taking one of a vault's several buckets away would leave behind (design/storage/several-buckets.md, "Removing a
// remote"). Carried out by vault/RemoteDetach.hpp.
namespace vh::vault::remotes {

struct RemovalPlan {
    struct Part {
        uint64_t files{}, bytes{};
        std::vector<std::string> paths{};   // the first few
    };
    uint64_t files{}, bytes{};    // the vault's files, sealed
    uint64_t held{};              // of those, the bucket has
    Part disk_only{};             // in no other bucket, but on this server's disk
    Part only_copy{};             // nowhere else
    uint64_t unreadable{};        // of only_copy: not to be fetched now, because it is archived there or access is closed
    Part only_archived{};         // not on disk, and only archived in the other buckets, while this one's copy is readable
    Part trash{};                 // files in the trash whose content is nowhere else, and that could still be restored
    uint64_t versions{};          // earlier versions that only this bucket's history holds
    std::optional<std::string> fetch_cost{};   // of downloading only_copy; the list price, none when it isn't known
    std::string currency{};
    std::optional<std::string> unpriced{};     // why there is none
    uint64_t free_space{};        // what the vault may still store here
    // The files of disk_only and only_copy: held here and checked before the bucket goes.
    std::vector<std::shared_ptr<fs::model::File>> needed{};
};
// From the database and the disk alone: no request to any bucket.
[[nodiscard]] RemovalPlan planRemoval(const storage::CloudEngine& engine, const storage::Remote& remote);

struct RemovalChoices {
    bool fetch_first{};   // bring only_copy to this server's disk first
    bool archived_ok{};   // go on although the other buckets have some files in archived form only
};
// What is in the way, the most serious first; empty: the bucket may go. Codes: only_copy, only_archived_copies, fetch_no_space.
[[nodiscard]] std::vector<Blocker> removalBlockers(const RemovalPlan& plan, const model::VaultRemote& remote,
                                                   RemovalChoices choices);

}
