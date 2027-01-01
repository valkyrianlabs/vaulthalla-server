#pragma once

#include "diag/Failure.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Why a finding was raised, as data (design/health/findings.md §2a): the numbers that decided it and what it is about. Each
// rule builds its evidence from the values it compared and words its message from the same, so the two can't disagree.
namespace vh::health {

// One comparison that came out against the server: `value` `comparison` `threshold` is true. What could not be measured has no
// value, and no comparison was made.
struct Evidence {
    std::string rule{};                                  // stable: "fuse.error_rate"
    std::string label{};                                 // what was measured, for people: "Failed filesystem operations"
    std::optional<std::string> metricKey{};              // the card's metric that shows this very value, when one does
    std::optional<double> value{};
    std::string unit = "count";                          // count | ratio | bytes | seconds | boolean (0 or 1)
    std::optional<std::string> comparison{};             // gt | gte | lt | lte | eq
    std::optional<double> threshold{};
    std::optional<std::uint64_t> windowSeconds{};        // measured over; unset: at that moment
    std::optional<std::uint64_t> observedAt{};           // epoch seconds; the card's checked_at unless set
};

// What a finding is about. Vaults by id and, where the server's stats name them anyway, by name; never a file's name.
struct Subject {
    std::string kind{};                                  // vault | pool | service | component | errno | operation | backlog | ...
    std::string id{};                                    // "12", "fuse", "EIO"; "" when it has none
    std::optional<std::string> name{};
    std::optional<std::string> reason{};                 // a stable word: "low_space"
    std::optional<std::string> detail{};                 // for people
    std::optional<std::uint64_t> at{};                   // when it happened (epoch seconds)
    std::optional<std::string> recordId{};               // the one row it is about, where `id` only says of which table
    std::optional<diag::Failure> failure{};              // why it failed or stalled, as data, where that was recorded
};

struct Why {
    std::vector<Evidence> evidence{};
    std::vector<Subject> subjects{};
};

// There are any: `n` > 0.
[[nodiscard]] Evidence anyOf(std::string rule, std::string label, std::uint64_t n, std::optional<std::string> metricKey = std::nullopt,
                             std::optional<std::uint64_t> windowSeconds = std::nullopt);
// Something that has to be true and isn't.
[[nodiscard]] Evidence notSo(std::string rule, std::string label);
// Nothing could be measured.
[[nodiscard]] Evidence unmeasured(std::string rule, std::string label);
[[nodiscard]] Subject vaultSubject(std::uint64_t id, std::optional<std::string> reason = std::nullopt,
                                   std::optional<std::string> detail = std::nullopt, const std::string& name = {});

// "1 file", "2 files": never "file(s)".
[[nodiscard]] std::string counted(std::uint64_t n, const std::string& one);

// Whether the comparison is true of the value; nullopt without one of the three.
[[nodiscard]] std::optional<bool> holds(const Evidence& evidence);
// "5.3%", "45", "38 GB", "2 hours", "no"; "unknown" without a value.
[[nodiscard]] std::string valueText(const std::optional<double>& value, const std::string& unit);
// "Failed filesystem operations: 5.3% in the last hour (reported above 2%)"
[[nodiscard]] std::string describe(const Evidence& evidence);

void to_json(nlohmann::json& j, const Evidence& evidence);
void to_json(nlohmann::json& j, const Subject& subject);
void from_json(const nlohmann::json& j, Evidence& evidence);
void from_json(const nlohmann::json& j, Subject& subject);

}
