#pragma once

#include "rbac/permission/Override.hpp"

#include <string>
#include <vector>

namespace vh::protocols::shell {

// Permission overrides as the CLI lists them: one table row each, sized to the terminal ("No overrides" when empty).
[[nodiscard]] std::string overrideTable(const std::vector<rbac::permission::Override>& overrides);

}
