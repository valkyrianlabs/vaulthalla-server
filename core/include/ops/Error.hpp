#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// Refusals raised by ops:: operations. They are what crosses the shared boundary: the CLI adapter turns them into
// a usage-error result (exit 2), the ws handler templates into an ERROR response. Anything that is not an
// ops::Error is a fault, not a refusal, and keeps propagating as before.
namespace vh::ops {

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// RBAC or a business invariant refused the actor.
struct Denied : Error {
    using Error::Error;
};

struct NotFound : Error {
    using Error::Error;
};

// The request itself is malformed (bad name, out-of-range value).
struct Invalid : Error {
    using Error::Error;
};

// The request collides with existing state (name or id already taken).
struct Conflict : Error {
    using Error::Error;
};

// A refusal with its own stable code where none of the kinds above says enough for the client to act on it (device
// pairing: "no_pairing_window", "rate_limited", "device_unknown"). The ws data.code is `code`; the CLI treats it like
// any other refusal.
struct Refused : Error {
    std::string code;
    Refused(std::string code_, const std::string& text) : Error(text), code(std::move(code_)) {}
};

// The vault is read-only here (code "read_only"): `reason` says why, in a stable code a client can act on (the server
// mirror's gate, mirror/access/Access.hpp: a copy of another server's vault). ws: ERROR {code: "read_only", reason};
// the HTTP lanes answer 503 with Retry-After and the reason; `vh fs put` exits with its read-only code.
struct ReadOnly : Refused {
    std::string reason;
    ReadOnly(std::string reason_, const std::string& text) : Refused("read_only", text), reason(std::move(reason_)) {}
};

// A step-up refusal (auth/stepup/StepUp.hpp, #359): the operation runs only after the person proves they are present.
// ws: ERROR {code: "step_up_required", family, target, methods, max_age_seconds}; the console runs auth.stepup.begin
// and .finish, then resends the request. The CLI never sees it (the host is exempt), except under an agent, where it is
// a refusal like any other.
struct StepUpRequired : Refused {
    std::string family;
    std::optional<std::string> target;
    std::vector<std::string> methods;
    long long max_age_seconds{};
    // Family identity (auth/identity/Gate.hpp): the protected vault that asked (ws data.vault_id).
    std::optional<uint32_t> vault_id{};
    StepUpRequired(std::string family_, std::optional<std::string> target_, std::vector<std::string> methods_,
                   const long long maxAgeSeconds, const std::string& text)
        : Refused("step_up_required", text), family(std::move(family_)), target(std::move(target_)),
          methods(std::move(methods_)), max_age_seconds(maxAgeSeconds) {}
};

// The account is in its recovery cooldown (#360; MFA design note section 7.4, D4): after a recovery-code sign-in or an
// MFA reset, operations of the families keys, device.trust, identity.admin, secrets and settings are refused until
// cooldown_until (Unix seconds). ws: ERROR {code: "recovery_cooldown", family, cooldown_until}. Nothing satisfies it
// early; the local CLI (the host) is exempt like it is from step-up.
struct RecoveryCooldown : Refused {
    std::string family;
    long long cooldown_until{};
    RecoveryCooldown(std::string family_, const long long until, const std::string& text)
        : Refused("recovery_cooldown", text), family(std::move(family_)), cooldown_until(until) {}
};

// Identity checks are paused for this sign-in (auth/identity/Gate.hpp): five wrong answers within 15 minutes. Nothing
// is signed out; the check can be tried again after retry_after_seconds. ws: ERROR {code: "identity_check_paused",
// retry_after_seconds}.
struct IdentityCheckPaused : Refused {
    long long retry_after_seconds{};
    IdentityCheckPaused(const long long retryAfter, const std::string& text)
        : Refused("identity_check_paused", text), retry_after_seconds(retryAfter) {}
};

// The operation needs a person's explicit acceptance first (e.g. an encryption waiver over existing bucket data).
// `code` is stable for clients; what() is the text to show. The caller asks, then repeats the request with the
// acceptance set. Operations never prompt themselves.
struct NeedsConfirmation : Error {
    std::string code;
    NeedsConfirmation(std::string code_, const std::string& text) : Error(text), code(std::move(code_)) {}
};

}
