#pragma once

#include <optional>
#include <string>

// The AWS side of a managed IAM Roles Anywhere configuration: the trust anchor holding this node's certificate, a role
// only this configuration's certificates may assume, and the profile. An administrator creates them, either with a link
// that opens the AWS console on a filled-in CloudFormation stack or with AWS CLI commands. Vaulthalla never runs either
// and never asks for an administrator's credentials.
namespace vh::aws::setup {

struct Input {
    std::string certificate_pem;   // of this node's authority
    std::string subject;           // the common name the role's trust policy pins
    std::string region;
    std::optional<std::string> key_name;           // the API key; absent: SES email
    std::optional<unsigned int> key_id;            // an existing key, which the last command converts
    std::optional<std::string> bucket;             // limits the S3 permissions; absent: a placeholder to replace
    bool create_bucket{false};                     // the setup creates the bucket too
    std::optional<std::string> trust_anchor_arn;   // already registered for this authority: `commands` reuses it
};

inline constexpr auto kBucketPlaceholder = "YOUR-BUCKET";
inline constexpr auto kCodePlaceholder = "<SetupCode>";

// Throws std::invalid_argument for a region or bucket that is not one, or a bucket to create that has no name.
[[nodiscard]] std::string commands(const Input& input);

// The link that opens the AWS console on stackTemplate(), filled in for `input`. The stack's SetupCode output is what
// Vaulthalla needs back (withSetupCode). Empty outside the commercial partition, which can't read the published copy.
// Every stack has a trust anchor of its own, so deleting one never affects another key. Throws like commands().
[[nodiscard]] std::string consoleUrl(const Input& input);
// The vh command that finishes a setup made with the link, with kCodePlaceholder where the SetupCode goes.
[[nodiscard]] std::string finishCommand(const Input& input);

// The CloudFormation template behind the link (JSON text): the same role and policies as `commands`.
[[nodiscard]] std::string stackTemplate();

// CloudFormation only reads templates from S3, so stackTemplate() is published there, where everyone can read it. The
// version id names those exact bytes: a link never runs a template this build doesn't know. After a change to
// stackTemplate(), publish it again (.claude/context/aws-roles-anywhere.md) and update both values.
inline constexpr auto kTemplateUrl = "https://vaulthalla-setup.s3.us-east-1.amazonaws.com/aws/roles-anywhere.json"
                                     "?versionId=AvfjWkMe_SZp2qOHcc5pt1O4FHr4vc0N";
inline constexpr auto kTemplateSha256 = "de46e021a8bcc3adb3fd26559f71272a56860aa0dcf80f0e4f126ea68e70cc39";
// Replaces the certificates of a registered trust anchor with `bundle` (one or two PEM certificates).
[[nodiscard]] std::string updateTrustAnchorCommands(const std::string& trustAnchorArn, const std::string& bundle);

// The permissions policy of the role (JSON text).
[[nodiscard]] std::string s3Policy(const std::string& partition, const std::string& bucket);
[[nodiscard]] std::string sesPolicy();

}
