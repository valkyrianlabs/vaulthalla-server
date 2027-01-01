#pragma once

#include "protocols/shell/types.hpp"

#include <nlohmann/json_fwd.hpp>

#include <string>

namespace vh::protocols::shell::commands::diag_fixes {

CommandResult rules(const CommandCall& call);
CommandResult fix(const CommandCall& call);

// For `vh health` and `vh diag`: what was done about a finding and what is offered (its `fixes`), and what was fixed (`fixed_recently`).
// "" when there is none.
std::string lines(const nlohmann::json& fixes, const std::string& cls, const std::string& indent);
std::string recentText(const nlohmann::json& fixed);

}
