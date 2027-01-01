#pragma once

#include "protocols/shell/types.hpp"

namespace vh::protocols::shell::commands::diag_fixes {

CommandResult rules(const CommandCall& call);
CommandResult fix(const CommandCall& call);

}
