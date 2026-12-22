#pragma once

#include <vl/sigv4/types.hpp>
#include <vl/sigv4/x509.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// This node's certificate authority for AWS IAM Roles Anywhere: what AWS holds as the trust anchor. It signs nothing
// but the certificates this node trades for its own AWS sessions, and has nothing to do with the authority that paired
// devices and linked servers use.
//
// The certificate is in the database (aws_authorities, migration 201); its private key is sealed under the API key
// master, like a provider API key's secret. Losing it loses no data: a new authority has to be registered with AWS.
//
// Rotation: stage() makes the next authority while the active one keeps working. AWS trusts both once the trust anchor
// holds both certificates (AWS allows two), so no ARN changes. promote() makes the next one active and deletes the old.
namespace vh::aws::authority {

enum class State : std::uint8_t { Active, Next };
[[nodiscard]] std::string_view to_string(State state) noexcept;   // "active" | "next"

struct Info {
    State state{State::Active};
    std::string certificate_pem;
    std::string fingerprint;   // SHA-256 of the DER certificate, lower-case hex
    std::string common_name;
    vl::sigv4::TimePoint not_before, not_after;
};

[[nodiscard]] std::optional<Info> find(State state);
// The active authority, created now when this node has none.
[[nodiscard]] Info ensure(vl::sigv4::TimePoint now);
// A fresh certificate and key for `subject`, valid from 5 minutes before `now` to an hour after. Creates the active
// authority when there is none; throws std::runtime_error when there is no next one or the key can't be unsealed.
[[nodiscard]] vl::sigv4::x509::Identity issue(State from, const std::string& subject, vl::sigv4::TimePoint now);

// The next authority, created now unless one is already staged.
[[nodiscard]] Info stage(vl::sigv4::TimePoint now);
// The next authority becomes the active one and the old one is deleted. False when none is staged.
bool promote();
// Deletes the next authority. False when none is staged.
bool discard();
// Deletes both.
void remove();

}
