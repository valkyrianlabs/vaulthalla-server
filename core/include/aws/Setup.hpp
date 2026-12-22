#pragma once

#include <optional>
#include <string>

// The AWS side of a managed IAM Roles Anywhere configuration, as AWS CLI commands an administrator pastes into a shell:
// the trust anchor holding this node's certificate, a role only this configuration's certificates may assume, and the
// profile. Vaulthalla never runs them and never asks for an administrator's credentials.
namespace vh::aws::setup {

struct Input {
    std::string certificate_pem;   // of this node's authority
    std::string subject;           // the common name the role's trust policy pins
    std::string region;
    std::optional<std::string> key_name;           // the API key; absent: SES email
    std::optional<unsigned int> key_id;            // an existing key, which the last command converts
    std::optional<std::string> bucket;             // limits the S3 permissions; absent: a placeholder to replace
    std::optional<std::string> trust_anchor_arn;   // already registered for this authority: reused
};

inline constexpr auto kBucketPlaceholder = "YOUR-BUCKET";

// Throws std::invalid_argument for a region or bucket that is not one.
[[nodiscard]] std::string commands(const Input& input);
// Replaces the certificates of a registered trust anchor with `bundle` (one or two PEM certificates).
[[nodiscard]] std::string updateTrustAnchorCommands(const std::string& trustAnchorArn, const std::string& bundle);

// The permissions policy of the role (JSON text).
[[nodiscard]] std::string s3Policy(const std::string& partition, const std::string& bucket);
[[nodiscard]] std::string sesPolicy();

}
