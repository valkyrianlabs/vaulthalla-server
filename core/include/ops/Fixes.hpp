#pragma once

#include "diag/rules/Fix.hpp"
#include "health/Findings.hpp"
#include "ops/Actor.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The remedies this release knows (diag/rules/Rule.hpp) and the ones it offers: the one layer behind ws diag.rules.list,
// diag.fix.apply, `vh diag rules` and `vh diag fix`.
namespace vh::ops::fixes {

// FixRule.
[[nodiscard]] nlohmann::json ruleJson(const ::vh::diag::rules::Rule& rule, const ::vh::config::FixesConfig& config, std::uint64_t applied,
                                      std::uint64_t helped, std::time_t lastAt);
// Every rule, whether it is on, and how often it was applied. Needs admin.stats.view.
[[nodiscard]] nlohmann::json rules(const Actor& actor);

// What its action needs: to start a sync of the vault, and for a changed region to edit the API key, too.
[[nodiscard]] bool mayApply(const Actor& actor, const ::vh::diag::rules::Fix& offer);
// Says on each offer of the findings whether the actor may apply it.
void markApplicable(const Actor& actor, vh::health::Snapshot& snapshot);

struct Target {
    std::string rule{};
    std::uint32_t vault_id{};
    std::optional<std::uint32_t> remote_id{};   // needed when it is offered for several of the vault's buckets
};
// Applies a remedy that is offered now, as the actor: Denied, NotFound (no such rule), Conflict (not offered now, or under way).
// Returns {"fix": HealthFix}. It is done when the next sync shows whether it helped.
nlohmann::json apply(const Actor& actor, const Target& target);

// What is offered for a class of finding or a recorded sync (its id), of the vaults the actor may start a sync of.
[[nodiscard]] std::vector<::vh::diag::rules::Fix> offeredFor(const Actor& actor, const std::string& findingOrRun);

}
