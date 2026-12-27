#pragma once

#include "vault/model/RemoteRef.hpp"

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// remote_ahead (migration 212): the buckets that hold a newer state of their vault than this server remembers
// (storage/BucketAhead.hpp).
namespace vh::db::query::vault {

class RemoteAhead {
public:
    struct Row {
        uint32_t vault_id{}, remote_id{};
        std::string seen;                          // SHA-256 of the bucket's root
        std::optional<std::string> etag{};
        std::optional<uint64_t> epoch{};           // none: this server can't open the root
        std::optional<uint32_t> key_version{};     // the newer key it is sealed with, which this server doesn't hold
        std::optional<std::string> published_at{}; // ISO 8601, UTC, as the root says
        std::optional<uint64_t> known_epoch{};     // the last root this server remembers
        std::optional<std::string> known_at{};     // ISO 8601, UTC: when it recorded that one
        std::time_t found_at{};
        std::optional<std::time_t> moved_at{}, accepted_at{}, taken_at{};
        std::optional<std::string> accepted_by{};

        [[nodiscard]] bool waiting() const noexcept { return !taken_at; }   // for the decision, or for the pass that acts on it
        [[nodiscard]] bool accepted() const noexcept { return accepted_at.has_value(); }
        [[nodiscard]] bool moved() const noexcept { return moved_at.has_value(); }
    };

    struct Found {
        std::string seen;
        std::optional<std::string> etag{};
        std::optional<uint64_t> epoch{};           // one of these two
        std::optional<uint32_t> key_version{};
        std::string published_at;                  // as the root says; empty: unknown
    };
    struct Noted {
        Row row;
        bool first{false};                         // this bucket was not waiting before
        bool moved_now{false};                     // the first change seen since
    };
    // What a look at the bucket found. Another state than the waiting one: the bucket moved, and a decision is void. Another
    // state than one that was taken in already (a backup made while its conflicts were open brings that row back) is a new
    // finding. So is one that this server published itself (`own`, by its list beside the database), unless the bucket was
    // seen moving before: it writes nothing while it waits, so the backup was made while an earlier find waited.
    [[nodiscard]] static Noted note(RemoteRef remote, const Found& found, bool own = false);

    [[nodiscard]] static std::optional<Row> get(RemoteRef remote);
    // The waiting ones of live vaults, by vault and remote.
    [[nodiscard]] static std::vector<Row> waiting();

    // A person decided to take the state `seen` in. False: the bucket's state is another one by now, or nothing waits.
    [[nodiscard]] static bool accept(RemoteRef remote, const std::string& seen, const std::string& by);
    // The accepted state was taken in: nothing waits any more, and the row stays until remove().
    static void markTaken(RemoteRef remote);
    // The bucket holds a root this server knows. When it is the accepted one (it was taken in and recorded, and the server
    // stopped before markTaken), the row is marked as taken; else what waited is over, and it goes. False: nothing waited.
    static bool settle(RemoteRef remote);
    // False: there was no row.
    static bool remove(RemoteRef remote);
};

}
