#pragma once

#include "config/Config.hpp"
#include "diag/Failure.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/RemoteRef.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// The causes this release knows a remedy for (#727, stage 1). The table is compiled in: a rule changes with a release, never by a
// setting or from outside; a setting can only switch one off (fixes.rules.*). What carries a remedy out: diag/rules/Service.hpp.
namespace vh::diag::rules {

// Everything a remedy can be. A new one needs its line in traitsOf().
enum class Action : std::uint8_t {
    SyncNow,         // the bucket's ordinary next sync, now
    SignInAndSync,   // a new temporary AWS session first, which takes the old one's place only once AWS has issued it
    UseRegion,       // the API key's region and address
    RestartSync      // ends a running sync and starts the next one
};
struct Traits {
    bool keeps_settings{};    // changes nothing a person configured: schedule, pause, tiers, limits, credentials, mounts
    bool keeps_work{};        // interrupts nothing that runs
    bool costs_a_retry{};     // at most what the next ordinary sync would, within the same limits
};
[[nodiscard]] constexpr Traits traitsOf(const Action action) {
    switch (action) {
    case Action::SyncNow:
    case Action::SignInAndSync: return {.keeps_settings = true, .keeps_work = true, .costs_a_retry = true};
    case Action::UseRegion: return {.keeps_settings = false, .keeps_work = true, .costs_a_retry = true};
    case Action::RestartSync: return {.keeps_settings = true, .keeps_work = false, .costs_a_retry = true};
    }
    return {};
}
// Only such an action may ever run by itself. None of them deletes, moves or replaces anything: they start what the schedule starts.
[[nodiscard]] constexpr bool mayRunByItself(const Action action) {
    const auto t = traitsOf(action);
    return t.keeps_settings && t.keeps_work && t.costs_a_retry;
}

enum class Mode : std::uint8_t { Automatic, Offered };

// A bucket in use whose newest sync didn't succeed, or stands still: what the rules look at.
struct Trouble {
    enum class Kind : std::uint8_t { Failed, Stalled, StandsStill };

    vault::model::RemoteRef remote{};   // id 0: a vault without a bucket
    std::string vault_name{};
    std::string remote_name{};          // "" when the vault has only one
    Kind kind{Kind::Failed};
    std::uint64_t run_id{};             // the newest one
    unsigned runs{};                    // in a row that didn't succeed
    std::chrono::seconds quiet{};       // StandsStill: since it last moved anything
    std::optional<Failure> failure{};

    struct Key {                        // the bucket's API key
        std::uint32_t id{};
        vault::model::S3Provider provider{vault::model::S3Provider::Other};
        std::string region{}, endpoint{};
        bool roles_anywhere{};
        bool cloud_issued{};
        unsigned buckets{};             // in how many places vaults use the key
    };
    std::optional<Key> key{};
};

struct Rule {
    std::string_view id;
    std::string_view title;
    std::string_view cause;    // what is wrong, for people
    std::string_view remedy;   // what is done about it
    std::string_view check;    // how it is known whether that helped
    Mode mode{};
    Action action{};
    // "{}" is what the rule names (valueOf).
    std::string_view done;     // "Fixed by itself at 14:03: <done>."
    std::string_view tried;    // "Tried at 14:03 to <tried>."
    std::string_view offer;    // a sentence beside the button
    std::string_view button;
    bool config::FixesConfig::Rules::* on{};
    bool (*detects)(const Trouble&){};
};

// A run that moved nothing for this long stands still: no request of a sync is without an answer for more than minutes.
inline constexpr std::chrono::hours kStandsStillAfter{1};

[[nodiscard]] std::span<const Rule> table();
[[nodiscard]] const Rule* find(std::string_view id);   // nullptr: no such rule in this release

// The region a rule's texts and action name, else "".
[[nodiscard]] std::string valueOf(const Rule& rule, const Trouble& trouble);
[[nodiscard]] std::string filled(std::string_view text, std::string_view value);
// An AWS S3 address moved to another region; nullopt for one that isn't a region's own.
[[nodiscard]] std::optional<std::string> endpointIn(const std::string& endpoint, const std::string& region);

// The class of health finding a trouble is told under.
[[nodiscard]] std::string_view findingOf(Trouble::Kind kind);

}
