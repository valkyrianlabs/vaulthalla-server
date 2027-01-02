#pragma once

#include "diag/rules/Rule.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// What a rule did, or offers, for one bucket, and how every surface says it.
namespace vh::diag::rules {

struct Fix {
    enum class State : std::uint8_t { Offered, Trying, Fixed, NotHelped };

    const Rule* rule{};
    std::uint64_t id{};                   // the row's (diag_fix); 0 for an offer
    vault::model::RemoteRef remote{};
    std::string vault_name{};
    std::string remote_name{};            // "" when the vault has only one
    std::string finding{};
    std::uint64_t run_id{};               // the sync it is about
    Code code{Code::Unknown};             // what that one failed of
    std::string value{};
    State state{State::Offered};
    bool automatic{};
    std::string by{};                     // who pressed it; "" when automatic
    std::time_t at{}, settled_at{};
    std::string note{};                   // why it could not be done
    std::optional<Failure> after{};       // what the next sync failed of
    std::uint32_t key_id{};               // an offer: the bucket's API key, which UseRegion changes
    bool can_apply{};                     // an offer: whoever asks may (ops::fixes::mayApply)
};

[[nodiscard]] std::string_view idOf(Fix::State state);   // offered | trying | fixed | not_helped

// "Fixed by itself at 14:03: the provider answered again, so the sync ran at once."
// "Tried at 14:03 to sync at once, as the provider answered again. It did not help."
// `when`: as the reader writes times; without one the sentence has none.
[[nodiscard]] std::string sentence(const Fix& fix, const std::string& when = {});

void to_json(nlohmann::json& j, const Fix& fix);   // the wire's HealthFix

}
