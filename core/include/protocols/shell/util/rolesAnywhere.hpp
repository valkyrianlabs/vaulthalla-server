#pragma once

#include "aws/RolesAnywhere.hpp"
#include "protocols/shell/types.hpp"

#include <optional>

// The Roles Anywhere options that `vh api-key create|update` and `vh email provider ses set` share
// (aku::rolesAnywhereOptions in the usage registry).
namespace vh::protocols::shell {

// `current` with the call's options applied, or nullopt when the call has none of them. Throws ops::Invalid.
[[nodiscard]] std::optional<aws::RolesAnywhere> rolesAnywhereFromOptions(
    const CommandCall& call, const std::optional<aws::RolesAnywhere>& current = std::nullopt);

// Asks for the three ARNs. `setupCommand` is the vh aws setup line that produces them.
[[nodiscard]] aws::RolesAnywhere promptRolesAnywhere(IO& io, const std::string& setupCommand);

// What choosing an access key for AWS says.
inline constexpr auto kAccessKeyWarning =
    "Warning: an IAM user's access key never expires and is a known way to lose an AWS account. IAM Roles Anywhere is "
    "recommended instead.";

}
