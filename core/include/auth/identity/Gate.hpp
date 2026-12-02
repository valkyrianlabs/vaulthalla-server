#pragma once

#include "protocols/ws/Fwd.hpp"
#include "vault/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Identity checks (design/core/identity-gates.md; Cooper, 2026-12-02): optional gates, all off by default, that make a
// person prove again who they are before a protected vault's contents open, and keep agents out of protected vaults.
//
// Where. A vault is protected by its own flag (vault.require_identity_check, vault.identity.set) or by the node-wide
// switch auth.identity_check.all_vaults. Super admins are not exempt.
//
// The one decision. admit(vault) answers for the caller in context, and rbac::resolver::Vault::has<FilesystemAction>
// asks it after RBAC granted (so every surface that lists, reads or writes contents goes through it); the S3 gateway and
// share links ask it too, under a SurfaceScope. Who is asking:
//   - a person's session (a web console session, a paired device's, and the HTTP lanes of either): open while the
//     sign-in is identity verified on this node, else ops::StepUpRequired family "identity" with the vault id;
//   - an agent (Channel::Agent: /mcp, `vh mcp`, scoped devices): refused, ops::Refused kAgentCode, audited
//     auth.identity.refused; never a step-up it could not satisfy;
//   - the CLI over the host socket: refused (it has no interactive step-up), naming the console and the desktop app;
//   - the S3 gateway and share links: only when the vault allows them (identity_allow_s3, identity_allow_shares);
//   - a linked server's session (mirror wire): open, its own vault grant decides (the mirror is daemon-internal);
//   - nobody (FUSE, background work, an unknown lane): closed.
// Under rbac::resolver::vault::QuietFilesystemDenials (a listing's probe) a refusal is a quiet false.
//
// The verified state. One check (auth.stepup.begin/finish family identity on the web; the device's approval key or a
// console approval on a paired device) verifies the whole sign-in: every protected vault, its ws socket(s) and its
// HTTP lanes. A sign-in is the refresh token's jti for the web and the device row for a paired device. The state lives
// in memory for auth.identity_check.idle_seconds after the last use of a protected vault (sliding), and ends with
// auth.identity.lock, sign-out, revocation and idle sign-out (session::Manager::invalidate). A wrong answer never signs
// anything out: five within 15 minutes pause the check for that sign-in for 15 minutes (ops::IdentityCheckPaused).
// Every grant, failure, cancel, lock and agent refusal is audited (auth.identity.*).
namespace vh::auth::identity {

inline constexpr std::string_view kAgentCode{"identity_check_required_person"};
inline constexpr std::string_view kAgentText{"This vault needs a person's identity check; agents can't open it."};
inline constexpr std::string_view kHostCode{"identity_check_required_console"};
inline constexpr std::string_view kHostText{
    "This vault needs an identity check: open it in the web console or the Vaulthalla desktop app."};
inline constexpr std::string_view kS3Warning{
    "The S3 gateway bypasses the identity check and is not recommended for protected vaults."};
inline constexpr std::string_view kShareWarning{
    "Share links bypass the identity check and are not recommended for protected vaults."};

inline constexpr int kMaxFailures = 5;
inline constexpr std::chrono::minutes kFailureWindow{15};
inline constexpr std::chrono::minutes kPause{15};
inline constexpr std::chrono::seconds kMinIdle{60};
inline constexpr std::chrono::seconds kMaxIdle{86400};

// ---- where the gate applies -------------------------------------------------------------------------------------------

enum class By : uint8_t { Vault, Node };
[[nodiscard]] std::string_view to_string(By by) noexcept;
// Vault when the vault's own flag is set, else Node when auth.identity_check.all_vaults is on, else none.
[[nodiscard]] std::optional<By> requiredBy(const vault::model::Vault& vault);

// A vault with its flag on was loaded or set (cheap to call). Until one is and while all_vaults is off, mayApply() is
// false and the resolver never looks.
void noteProtectedVault() noexcept;
[[nodiscard]] bool mayApply() noexcept;

// auth.identity_check.idle_seconds, clamped to kMinIdle..kMaxIdle.
[[nodiscard]] std::chrono::seconds idle();

// ---- who is asking ------------------------------------------------------------------------------------------------------

// Surfaces that can't ask a person: set for the length of an S3 gateway request or a share link's use.
enum class Surface : uint8_t { S3, Share };
class SurfaceScope {
public:
    explicit SurfaceScope(Surface surface) noexcept;
    ~SurfaceScope();
    SurfaceScope(const SurfaceScope&) = delete;
    SurfaceScope& operator=(const SurfaceScope&) = delete;

private:
    Surface surface_;
    const Surface* previous_;
};

// The HTTP listeners (protocols/http/Session::serve, the web and device listeners alike) open one per request;
// access::authenticate and the upload coordinator attach the request's session once they resolved it.
class HttpLane {
public:
    HttpLane() noexcept;
    ~HttpLane();
    HttpLane(const HttpLane&) = delete;
    HttpLane& operator=(const HttpLane&) = delete;
    // No-op outside a lane.
    static void attach(std::shared_ptr<protocols::ws::Session> session);
    [[nodiscard]] static const HttpLane* current() noexcept;
    [[nodiscard]] const std::shared_ptr<protocols::ws::Session>& session() const noexcept { return session_; }

private:
    std::shared_ptr<protocols::ws::Session> session_;
    HttpLane* previous_;
};

// The change journal's push (protocols/ws/ChangeNotifier) runs on its own thread, with no request in context. Who may
// follow a vault is RBAC's answer, asked under a FollowScope (admit stays out of it: the notifier applies the gate
// itself); whether a push goes out is pushesTo's answer, asked for every push.
class FollowScope {
public:
    FollowScope() noexcept;
    ~FollowScope();
    FollowScope(const FollowScope&) = delete;
    FollowScope& operator=(const FollowScope&) = delete;

private:
    bool previous_;
};

// ---- the decision ---------------------------------------------------------------------------------------------------------

// True when the caller in context may reach `vault`'s contents now (see the namespace comment); false for a quiet
// refusal; throws ops::StepUpRequired, ops::IdentityCheckPaused or ops::Refused otherwise. A verified use slides the
// idle window. True under a FollowScope.
[[nodiscard]] bool admit(const vault::model::Vault& vault);

// Whether a change-journal push about `vault` may go to `session` now: always for a vault no gate protects; for a
// protected one, to a person's session only while its sign-in is identity verified (a push is not a use and doesn't
// slide the idle window), to a linked server's session as admit; never to anyone else (agents, share sessions).
[[nodiscard]] bool pushesTo(const std::shared_ptr<protocols::ws::Session>& session, const vault::model::Vault& vault);

// ---- the verified state -----------------------------------------------------------------------------------------------

// "web:<refresh jti>" or "device:<device row id>"; none for anything else (share, agent, unsigned).
[[nodiscard]] std::optional<std::string> signInKey(const std::shared_ptr<protocols::ws::Session>& session);

struct Status {
    bool verified{false};
    std::optional<std::chrono::seconds> expires_in{};
    std::optional<std::chrono::seconds> paused_for{};
};
[[nodiscard]] Status status(const std::shared_ptr<protocols::ws::Session>& session);

// What a person's session can answer an identity check with: on the web stepup::methods(user, identity); on a paired
// device device_approval (a live approval key) and console_approval; nothing for anyone else.
[[nodiscard]] std::vector<std::string> methods(const std::shared_ptr<protocols::ws::Session>& session);

// The sign-in is identity verified from now (audited auth.identity.grant). Clears its failures.
void grant(const std::shared_ptr<protocols::ws::Session>& session, std::string_view method,
           std::optional<uint32_t> vaultId = std::nullopt);
// auth.identity.lock: ends the verified state (audited auth.identity.lock); true when there was one.
bool lock(const std::shared_ptr<protocols::ws::Session>& session);
// auth.stepup.cancel {family: identity}: audited auth.identity.cancel.
void cancel(const std::shared_ptr<protocols::ws::Session>& session, std::optional<uint32_t> vaultId);

struct Failed {
    int attempts_remaining{};
    std::optional<std::chrono::seconds> paused_for{};  // set when this failure paused the check
};
// A wrong answer (audited auth.identity.fail); the kMaxFailures-th within kFailureWindow pauses the check for kPause.
Failed fail(const std::shared_ptr<protocols::ws::Session>& session, std::string_view method,
            std::optional<uint32_t> vaultId = std::nullopt);
// Throws ops::IdentityCheckPaused while the sign-in's check is paused.
void requireNotPaused(const std::shared_ptr<protocols::ws::Session>& session);

// Changes that weaken a gate (turning one off, allowing S3 or share links on a protected vault) need the caller's
// sign-in to be identity verified: a person's unverified session gets the identity step-up (vault id when given), an
// agent kAgentCode. The host CLI is the trust anchor, as for step-up, and passes; so does a request with no caller.
void requireVerifiedForChange(std::optional<uint32_t> vaultId);

// The vault JSON's identity_check: {required, by, allow_s3, allow_shares, verified, expires_in} for the caller in
// context (verified false and expires_in null for anyone but a person's session).
[[nodiscard]] nlohmann::json describe(const vault::model::Vault& vault);

// Warnings for a ws/CLI answer that configures or lists S3 gateway access or share links of `vault`: the matching
// sentence when the vault is protected (either layer); empty otherwise.
[[nodiscard]] std::vector<std::string> s3Warnings(const vault::model::Vault& vault);
[[nodiscard]] std::vector<std::string> shareWarnings(const vault::model::Vault& vault);
// The same by vault id (the live engine's vault; none when there is no engine).
[[nodiscard]] std::vector<std::string> s3Warnings(uint32_t vaultId);
[[nodiscard]] std::vector<std::string> shareWarnings(uint32_t vaultId);
// Adds `warnings` to an answer object when there are any (an answer without warnings is left exactly as it was).
void addWarnings(nlohmann::json& answer, const std::vector<std::string>& warnings);

// Sign-out, revocation, idle sign-out (session::Manager::invalidate): the sign-in's state goes.
void forget(const std::shared_ptr<protocols::ws::Session>& session);

void resetForTesting();
// Moves the gate's clock forward (idle expiry, the failure window, the pause).
void advanceClockForTesting(std::chrono::seconds by);

}
