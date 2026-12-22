#pragma once

#include "aws/RolesAnywhere.hpp"
#include "ops/AwsAuthority.hpp"
#include "protocols/shell/types.hpp"

#include <optional>

// The Roles Anywhere options that `vh api-key create|update` and `vh email provider ses set` share
// (aku::rolesAnywhereOptions in the usage registry).
namespace vh::protocols::shell {

// `current` with the call's options applied, or nullopt when the call has none of them. Throws ops::Invalid.
[[nodiscard]] std::optional<aws::RolesAnywhere> rolesAnywhereFromOptions(
    const CommandCall& call, const std::optional<aws::RolesAnywhere>& current = std::nullopt);

// What to do in AWS with a setup's link, up to copying the SetupCode. `bucketNamed`: the link fills in the bucket.
[[nodiscard]] std::string setupSteps(const ops::aws_authority::Setup& setup, bool bucketNamed);

// The whole setup in one go: asks for the region and bucket `request` lacks, prints the link (or the AWS commands where
// there is none) and waits for the code AWS shows. Throws ops errors.
[[nodiscard]] aws::RolesAnywhere setUpRolesAnywhere(const CommandCall& call, ops::aws_authority::SetupRequest request);

// What choosing an access key for AWS says.
inline constexpr auto kAccessKeyWarning =
    "Warning: an IAM user's access key never expires and is a known way to lose an AWS account. IAM Roles Anywhere is "
    "recommended instead.";

}
