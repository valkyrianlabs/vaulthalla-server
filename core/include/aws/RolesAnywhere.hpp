#pragma once

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// AWS IAM Roles Anywhere: how a provider API key or SES email trades an X.509 certificate for temporary AWS credentials
// (.claude/context/aws-roles-anywhere.md). This header is the configuration only; aws/Sessions.hpp makes the trade.
namespace vh::aws {

// How something that signs AWS requests authenticates.
enum class AuthMode : std::uint8_t {
    AccessKey,       // a long-lived access key id and secret
    RolesAnywhere,   // temporary credentials from CreateSession
};
[[nodiscard]] std::string_view to_string(AuthMode mode) noexcept;   // "access_key" | "roles_anywhere"
// Throws std::invalid_argument for anything else.
[[nodiscard]] AuthMode authModeFromString(std::string_view text);

enum class CertificateSource : std::uint8_t {
    Managed,   // this node's own AWS certificate authority issues a fresh certificate for every session
    Files,     // PEM files the operator's own PKI tooling rotates, read again for every session
};
[[nodiscard]] std::string_view to_string(CertificateSource source) noexcept;   // "managed" | "files"
[[nodiscard]] CertificateSource certificateSourceFromString(std::string_view text);

struct RolesAnywhere {
    std::string trust_anchor_arn;
    std::string profile_arn;
    std::string role_arn;
    std::optional<std::uint32_t> duration_seconds{};   // 900 to 43200; absent: the profile's own
    CertificateSource source{CertificateSource::Managed};
    std::string certificate_path{}, private_key_path{};   // Files only, absolute
    std::string chain_path{};                             // Files only, optional
    // Managed only: the common name of the certificates issued for this configuration, which the AWS role's trust
    // policy pins (aws:PrincipalTag/x509Subject/CN). Set by the server (subjectFor), never by a caller: whoever could
    // choose it could use another key's role.
    std::string subject{};

    bool operator==(const RolesAnywhere&) const = default;

    // The region the trust anchor lives in, and so the endpoint sessions are created at.
    [[nodiscard]] std::string sessionRegion() const;
    // The AWS account of the role.
    [[nodiscard]] std::string accountId() const;
    // Everything that identifies the session (every field above); the session cache's key. No secrets.
    [[nodiscard]] std::string cacheKey() const;
};

inline constexpr std::uint32_t kMinSessionSeconds = 900;
inline constexpr std::uint32_t kMaxSessionSeconds = 43200;

// Why the configuration cannot work, in words for an operator; nullopt when it is well formed: the three ARNs, one
// account, region and partition between them, the duration's range, and the paths the certificate source needs.
[[nodiscard]] std::optional<std::string> problemWith(const RolesAnywhere& config);

// Whether `endpoint` is one of AWS's own S3 HTTPS endpoints (regional, dual-stack, FIPS, global or a VPC endpoint), the
// only places a session token is sent. The whole URL is matched: a user name, port, path or query could otherwise name
// another host, and customers' own servers live under amazonaws.com too.
[[nodiscard]] bool isS3Endpoint(const std::string& endpoint);

// `config` with the three ARNs found in `text`: the SetupCode a stack of aws/Setup.hpp shows, or any text that names each
// ARN once, such as the command the AWS CLI setup prints. Throws std::invalid_argument when one is missing or twice there.
[[nodiscard]] RolesAnywhere withSetupCode(RolesAnywhere config, const std::string& text);

// The common name for a key: "vaulthalla-" and 32 hex digits of SHA-256 over this node's id, the owner and the key's
// name. Known before the key exists (the AWS role has to name it first) and different for every owner, so one user
// cannot have a certificate issued that another user's role trusts.
[[nodiscard]] std::string subjectForKey(std::string_view nodeId, unsigned int ownerId, std::string_view keyName);
[[nodiscard]] std::string subjectForEmail(std::string_view nodeId);

// {"trust_anchor_arn", "profile_arn", "role_arn", "duration_seconds"|null, "certificate_source", "certificate_path"|null,
//  "private_key_path"|null, "chain_path"|null, "subject"|null}. from_json ignores "subject".
void to_json(nlohmann::json& j, const RolesAnywhere& c);
void from_json(const nlohmann::json& j, RolesAnywhere& c);

// `text` without the values AWS error bodies echo back from a signed request: the session token wherever it stands
// (S3's CanonicalRequest and Token-0 elements, the "Canonical String" of the JSON services). Every AWS error body that
// is logged or shown goes through this.
[[nodiscard]] std::string redactSignedEcho(std::string text);

}
