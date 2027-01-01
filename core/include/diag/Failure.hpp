#pragma once

#include "diag/Catalog.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Something that failed, as it is stored with a sync run or an operation and told by every surface. A rule can match on stage,
// code and cause; `detail` is for people only.
namespace vh::diag {

struct Failure {
    Stage stage{Stage::Unknown};
    Code code{Code::Unknown};
    Cause cause{Cause::Unknown};
    bool retryable{};
    std::optional<Upstream> upstream{};
    // What the run's or operation's own text field says, which is where it is stored. It may quote a path.
    std::string detail{};
};

// `fallback`: the step the caller was at, for a reason that doesn't name one. The disk, the database and the vault's keys have
// steps of their own: an upload that can't read its file failed at reading it.
[[nodiscard]] Failure failure(const Reason& reason, Stage fallback, std::string detail);
[[nodiscard]] Failure failureOf(const std::exception& e, Stage fallback);   // detail: what()

// What failed in a sync run, each kind once with how often: the files are in the log, never here.
struct FailedOperations {
    std::string operation{};   // upload | download | index | delete | rename | copy, as the run's throughput has them
    std::uint64_t count{};
    Failure failure{};
};
inline constexpr std::size_t kFailedOperationKinds = 16;   // the most frequent ones are kept
// Counts one more of its kind (operation, stage, code and the provider's answer, whose request id is the first one's).
void addTo(std::vector<FailedOperations>& all, const std::string& operation, const Failure& failure);
// Most frequent first, and no more than kFailedOperationKinds.
void settle(std::vector<FailedOperations>& all);

// The jsonb columns (migration 229): without words and without `detail`, which the row has.
[[nodiscard]] std::string stored(const Failure& failure);
[[nodiscard]] std::string stored(const std::vector<FailedOperations>& all);
// nullopt and empty: nothing recorded (an older row), or nothing readable.
[[nodiscard]] std::optional<Failure> fromStored(const std::optional<std::string>& column, std::string detail);
[[nodiscard]] std::vector<FailedOperations> failedFromStored(const std::optional<std::string>& column);

// The wire's Failure: ids, the catalog's words, the provider's answer, `detail`.
void to_json(nlohmann::json& j, const Failure& failure);
void from_json(const nlohmann::json& j, Failure& failure);
void to_json(nlohmann::json& j, const FailedOperations& failed);
[[nodiscard]] nlohmann::json orNull(const std::optional<Failure>& failure);

// "The bucket refused access. Permission, while uploading a file (s3.access_denied, HTTP 403 AccessDenied). Trying again won't help."
[[nodiscard]] std::string inWords(const Failure& failure);

}
