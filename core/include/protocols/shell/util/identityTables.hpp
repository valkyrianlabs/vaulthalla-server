#pragma once

#include "rbac/identities/Fwd.hpp"

#include <memory>
#include <string>
#include <vector>

namespace vh::protocols::shell {

// Accounts as the CLI lists them: one table row each, sized to the terminal ("No users found" when empty).
[[nodiscard]] std::string userTable(const std::vector<std::shared_ptr<rbac::identities::User>>& users);

// Groups as the CLI lists them, each with its member count from identities::Manager ("No groups found" when empty).
[[nodiscard]] std::string groupTable(const std::vector<std::shared_ptr<rbac::identities::Group>>& groups);

}
