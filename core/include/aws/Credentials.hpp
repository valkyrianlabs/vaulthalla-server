#pragma once

#include "vault/Fwd.hpp"

#include <vl/sigv4/types.hpp>

#include <utility>

namespace vh::aws {

// What a request is signed with, wiped when it leaves scope: the caller signs one request and lets it go, so the next
// request picks up a renewed session.
class SigningCredentials {
public:
    explicit SigningCredentials(vl::sigv4::Credentials value) noexcept : value_(std::move(value)) {}
    ~SigningCredentials();
    SigningCredentials(SigningCredentials&&) noexcept = default;
    SigningCredentials(const SigningCredentials&) = delete;
    SigningCredentials& operator=(const SigningCredentials&) = delete;
    SigningCredentials& operator=(SigningCredentials&&) = delete;

    [[nodiscard]] const vl::sigv4::Credentials& get() const noexcept { return value_; }

private:
    vl::sigv4::Credentials value_;
};

// The one place an API key becomes signing credentials: its access key as stored, or the current session of its IAM
// Roles Anywhere configuration (aws/Sessions.hpp; throws SessionError when there is none, never falls back). Every
// signer calls it once per request.
[[nodiscard]] SigningCredentials credentialsFor(const vault::model::APIKey& key);

// Refuses (SessionError) now what credentialsFor would refuse later; nothing to do for an access key.
void requireCredentials(const vault::model::APIKey& key);

}
