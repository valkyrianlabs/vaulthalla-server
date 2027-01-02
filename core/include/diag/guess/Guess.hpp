#pragma once

#include "diag/Failure.hpp"
#include "health/Catalog.hpp"
#include "health/Evidence.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The likely cause of a health finding: a table of hints compiled into the server, no model. Each hint is a condition on what was
// recorded anyway (typed failures, which buckets fail and which don't, what happened shortly before, how often it came back), fixed
// words, and the first place to look. Pure: who gathers the facts, and for whom, is ops::diagnose.
//
// The words never hold a name or a provider's answer: whoever reads them, an agent too, reads only what this file says. Everything from
// outside is the `value` of a fact.
namespace vh::diag::guess {

enum class Confidence : std::uint8_t { Possible, Likely };   // never more: "Most likely", not "because"

// A bucket in use, by its last finished syncs.
struct Bucket {
    std::uint64_t vaultId{}, remoteId{}, credentialId{};
    bool failing{};                               // its last finished sync failed or stalled
    std::uint64_t runs{};                         // that did so since the last good one
    std::optional<std::uint64_t> since{};         // the first of them began (epoch seconds)
    std::optional<std::uint64_t> lastAt{};
    std::optional<Failure> failure{};             // the last one's
};

struct Happened {
    enum class Kind : std::uint8_t { Started, NewVersion, Setting, Credential } kind{};
    std::uint64_t at{};
    std::string what{};                           // data: the versions, or the change as the events say it
    // What a change is about; neither: the whole server. It explains only what fails there, and only what began to fail after it.
    std::optional<std::uint64_t> vaultId{}, credentialId{};
};

struct Seen {
    Failure failure{};
    std::optional<std::uint64_t> at{};
    std::optional<std::uint64_t> vaultId{};
};

struct Facts {
    std::string finding{};                        // its class
    std::uint64_t now{};
    std::optional<std::uint64_t> openedAt{}, opened7d{};
    std::vector<health::Evidence> evidence{};
    std::vector<health::Subject> subjects{};      // the failures of the finding are theirs
    std::vector<Bucket> buckets{};                // all in use, of any vault
    std::vector<Happened> happened{};             // in any order
    std::vector<std::string> missing{};           // what this account may not see or couldn't be read: "config_changed", "buckets"
};

struct Fact {
    std::string id{};                             // stable: "buckets_failing"
    std::string label{};
    std::string value{};                          // data
    std::optional<std::uint64_t> at{};            // epoch seconds
    std::optional<std::uint64_t> vaultId{};       // whose it is, for the place to look; not told
};

struct Cause {
    std::string id{};                             // stable: "api_key_changed"
    std::string words{};
    Confidence confidence{};
    std::vector<Fact> evidence{};                 // never empty
    health::Remedy look{};                        // kind open or shell; only looking
};

struct Answer {
    std::vector<Cause> causes{};                  // at most kMostCauses, the most likely first
    std::optional<std::string> note{};            // without any: why there is none
    std::vector<std::string> missing{};
};
inline constexpr std::size_t kMostCauses = 3;
inline constexpr std::string_view kTooLittle = "Not enough to go on.";
inline constexpr std::string_view kSaysItself = "Nothing recorded says more than the finding itself.";

// How long before the first failure something still counts as "shortly before".
inline constexpr std::uint64_t kChangeWindow = 24 * 3600;      // a credential or a version
inline constexpr std::uint64_t kSettingWindow = 2 * 3600;
inline constexpr std::uint64_t kStartWindow = 600;

// When the trouble behind the finding began, as far as that was recorded.
[[nodiscard]] std::optional<std::uint64_t> firstFailure(const Facts& facts);
// The stretches of time in which something may have brought on one of its failures, without overlaps: of each vault, what came before
// its own first failure counts, which may be days after that of another.
struct Stretch {
    std::uint64_t since{}, until{};
    auto operator<=>(const Stretch&) const = default;
};
[[nodiscard]] std::vector<Stretch> stretches(const Facts& facts);
// Same facts, same answer, in the same order.
[[nodiscard]] Answer causesOf(const Facts& facts);

// Every hint there is, for the tests and the docs.
struct HintInfo {
    std::string_view id, words;
    health::Remedy look;
};
[[nodiscard]] std::vector<HintInfo> hints();

// "s3.access_denied while uploading, HTTP 403 AccessDenied"
[[nodiscard]] std::string inShort(const Failure& failure);

void to_json(nlohmann::json& j, const Fact& fact);
void to_json(nlohmann::json& j, const Cause& cause);
void to_json(nlohmann::json& j, const Answer& answer);

}
