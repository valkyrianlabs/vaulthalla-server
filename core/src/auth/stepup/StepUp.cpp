#include "auth/stepup/StepUp.hpp"

#include "audit/Trail.hpp"
#include "auth/approval/Approvals.hpp"
#include "auth/mfa/Factors.hpp"
#include "auth/mfa/Passkeys.hpp"
#include "auth/mfa/Policy.hpp"
#include "auth/mfa/Recovery.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/session/Assurance.hpp"
#include "config/Registry.hpp"
#include "db/query/device/Device.hpp"
#include "device/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <ctime>

namespace vh::auth::stepup {

namespace {

thread_local Scope* tlsStepUpScope = nullptr;

using StepUpSysClock = std::chrono::system_clock;

std::optional<std::string> stepUpBoundTarget(const Family family, const std::optional<std::string>& target) {
    return targetBound(family) ? target : std::nullopt;
}

// A sign-in at aal 2, within the step-up window, that wasn't a recovery code: it stands in for a family-wide grant
// (design 5.4: enrolling a second passkey right after signing in doesn't prompt twice). Never for a target-bound one.
bool stepUpFreshSignIn(const model::RefreshToken& row) {
    if (row.aal < 2) return false;
    if (std::ranges::find(row.amr, std::string(session::assurance::kRecoveryCode)) != row.amr.end()) return false;
    return StepUpSysClock::now() - row.authTime <= ttl();
}

nlohmann::json stepUpTargetJson(const std::optional<std::string>& target) {
    return target ? nlohmann::json(*target) : nlohmann::json(nullptr);
}

// The recovery cooldown, before any grant: audited as auth.stepup.required (denied, reason recovery_cooldown).
void stepUpCooldownGate(const uint32_t userId, const std::string& name, const Family family,
                        const std::optional<std::string>& target, const char* channel) {
    try {
        requireNoCooldown(userId, family);
    } catch (const ops::RecoveryCooldown& e) {
        audit::record({.action = "auth.stepup.required", .outcome = audit::Outcome::Denied, .actor_id = userId,
                       .actor = name,
                       .details = {{"family", std::string(to_string(family))}, {"target", stepUpTargetJson(target)},
                                   {"channel", channel}, {"reason", "recovery_cooldown"},
                                   {"cooldown_until", e.cooldown_until}}},
                      "[auth::stepup] " + name + " was refused a " + std::string(to_string(family)) +
                          " operation: the recovery cooldown runs",
                      spdlog::level::warn);
        throw;
    }
}

// What a paired device can answer a refusal with (#361): device_approval (its approval key: D6 families, while it has
// a live one) and console_approval (device.approval.request, any family).
std::vector<std::string> stepUpDeviceMethods(const std::shared_ptr<protocols::ws::Session>& session, const Family family) {
    std::vector<std::string> out;
    if (deviceApprovalMaySatisfy(family) && approval::hasLiveApprovalKey(session)) out.emplace_back(kDeviceApprovalMethod);
    out.emplace_back(kConsoleApprovalMethod);
    return out;
}

}

std::string_view to_string(const Family family) noexcept {
    switch (family) {
        case Family::Keys: return "keys";
        case Family::DeviceTrust: return "device.trust";
        case Family::AccountCredentials: return "account.credentials";
        case Family::IdentityAdmin: return "identity.admin";
        case Family::Secrets: return "secrets";
        case Family::Settings: return "settings";
        case Family::DataDestroy: return "data.destroy";
        case Family::ConnectorTrust: return "connector.trust";
        case Family::Identity: return "identity";
    }
    return "?";
}

std::optional<Family> parseFamily(const std::string_view name) noexcept {
    for (const auto f : kFamilies)
        if (to_string(f) == name) return f;
    return std::nullopt;
}

bool targetBound(const Family family) noexcept {
    return family == Family::Keys || family == Family::DeviceTrust || family == Family::DataDestroy ||
           family == Family::ConnectorTrust;
}

bool passwordMaySatisfy(const Family family) noexcept { return !targetBound(family); }

bool deviceApprovalMaySatisfy(const Family family) noexcept {
    return family == Family::Keys || family == Family::DeviceTrust || family == Family::Identity;
}

bool deviceSessionSatisfies(const Family family) noexcept { return family == Family::Secrets; }

namespace {

// Cooper, 2026-12-09: a paired Desktop offers and removes opaque copies without a console approval. Exactly these
// actions, each with its family; the target is the action, a colon and the decimal id the operation binds it to.
struct StepUpDeviceSessionAction {
    Family family;
    std::string_view prefix;
};
constexpr std::array<StepUpDeviceSessionAction, 3> kStepUpDeviceSessionActions{{
    {Family::Keys, "mirror.opaque.offer:"},
    {Family::DataDestroy, "mirror.opaque.end:"},
    {Family::DataDestroy, "mirror.opaque.remove:"},
}};

}

bool deviceSessionSatisfiesAction(const Family family, const std::optional<std::string>& target) noexcept {
    if (!target) return false;
    const std::string_view t = *target;
    return std::ranges::any_of(kStepUpDeviceSessionActions, [&](const StepUpDeviceSessionAction& a) {
        if (a.family != family || !t.starts_with(a.prefix)) return false;
        const auto id = t.substr(a.prefix.size());
        return !id.empty() && id.size() <= 10 &&
               std::ranges::all_of(id, [](const unsigned char c) { return std::isdigit(c) != 0; });
    });
}

bool cooldownFamily(const Family family) noexcept {
    return family == Family::Keys || family == Family::DeviceTrust || family == Family::IdentityAdmin ||
           family == Family::Secrets || family == Family::Settings || family == Family::ConnectorTrust;
}

void requireNoCooldown(const uint32_t userId, const Family family) {
    if (!cooldownFamily(family)) return;
    const auto until = mfa::recovery::cooldownUntil(userId);
    if (!until) return;
    const auto t = static_cast<std::time_t>(*until);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char when[32]{};
    std::strftime(when, sizeof(when), "%Y-%m-%d %H:%M UTC", &tm);
    throw ops::RecoveryCooldown(std::string(to_string(family)), *until,
                                std::string("This account recently signed in with a recovery code or had its MFA "
                                            "reset: this kind of change waits until the recovery cooldown ends (") +
                                    when + ")");
}

std::chrono::seconds ttl() {
    const auto configured = std::chrono::seconds(config::Registry::get().auth.mfa.step_up_ttl_seconds);
    return std::clamp(configured, kMinTtl, kMaxTtl);
}

std::string_view to_string(const Channel channel) noexcept {
    switch (channel) {
        case Channel::Web: return "web";
        case Channel::Device: return "device";
        case Channel::Host: return "host";
        case Channel::Agent: return "agent";
    }
    return "?";
}

// ---- Scope -----------------------------------------------------------------------------------------------------------

// Scoped devices: a device with limited access steps up like an agent: never (it can neither answer nor satisfy one).
Channel channelOf(const std::shared_ptr<protocols::ws::Session>& session) {
    // A linked server's session runs only the peer wire set, and never steps up (design/peers/link.md).
    if (session && session->isPeerSession()) return Channel::Agent;
    if (!session || !session->onDeviceListener()) return Channel::Web;
    if (const auto& peer = session->devicePeer(); peer && peer->scoped()) return Channel::Agent;
    return Channel::Device;
}

Scope::Scope(std::shared_ptr<protocols::ws::Session> session)
    : channel_(channelOf(session)),
      session_(std::move(session)),
      previous_(std::exchange(tlsStepUpScope, this)) {}

Scope::Scope(const Channel channel) : channel_(channel), previous_(std::exchange(tlsStepUpScope, this)) {}

Scope::~Scope() { tlsStepUpScope = previous_; }

Scope* Scope::current() noexcept { return tlsStepUpScope; }

bool Scope::satisfied(const Family family, const std::optional<std::string>& target) const {
    return std::ranges::find(satisfied_, std::pair{family, target}) != satisfied_.end();
}

void Scope::markSatisfied(const Family family, const std::optional<std::string>& target) {
    if (!satisfied(family, target)) satisfied_.emplace_back(family, target);
}

Covered::Covered() noexcept : scope_(Scope::current()) {
    if (scope_) scope_->enterCovered();
}

Covered::~Covered() {
    if (scope_) scope_->leaveCovered();
}

// ---- the check -------------------------------------------------------------------------------------------------------

namespace {

// The session in scope when it is a full-access, directly connected paired device's own (not scoped, not reached
// through the relay, not inside an outer operation's approval); null for any other caller.
std::shared_ptr<protocols::ws::Session> stepUpFullDirectDevice() {
    const auto* scope = Scope::current();
    if (!scope || scope->channel() != Channel::Device || scope->covered()) return nullptr;
    const auto& session = scope->session();
    const auto& peer = session ? session->devicePeer() : nullptr;
    if (!session || !session->user || !peer || peer->readOnly() || peer->scoped()) return nullptr;
    return session;
}

// Such a session confirming a device.trust operation on RBAC alone, the recovery cooldown still holding it back.
// Audited auth.stepup.grant, method device_session. false when the caller in scope is anything else.
bool stepUpDeviceSessionTrust(const std::string& target, const std::string& what) {
    const auto session = stepUpFullDirectDevice();
    if (!session) return false;
    const auto bound = stepUpBoundTarget(Family::DeviceTrust, target);
    requireNoCooldown(session->user->id, Family::DeviceTrust);
    audit::record({.action = "auth.stepup.grant", .actor_id = session->user->id, .actor = session->user->name(),
                   .details = {{"family", "device.trust"}, {"target", stepUpTargetJson(bound)},
                               {"channel", "device"}, {"method", "device_session"}}},
                  "[auth::stepup] a paired device's session confirmed " + what);
    Scope::current()->markSatisfied(Family::DeviceTrust, bound);
    return true;
}

}

void requireForServerLink(const std::string& target) {
    if (!stepUpDeviceSessionTrust(target, "linking a server")) require(Family::DeviceTrust, target);
}

bool requireForFirstApprovalKey(const std::string& target) {
    if (stepUpDeviceSessionTrust(target, "registering its first approval key")) return true;
    require(Family::DeviceTrust, target);
    return false;
}

namespace {

// One action of the settings family on a full-access, directly connected device's own session; anyone else steps up.
void stepUpDeviceSessionSettings(const std::string& target, const std::string& what) {
    const auto session = stepUpFullDirectDevice();
    if (!session) {
        require(Family::Settings);
        return;
    }
    const auto& user = *session->user;
    stepUpCooldownGate(user.id, user.name(), Family::Settings, std::nullopt, "device");
    // Not marked satisfied: settings is family-wide, so that would open every other setting to this request.
    audit::record({.action = "auth.stepup.grant", .actor_id = user.id, .actor = user.name(),
                   .details = {{"family", "settings"}, {"target", target}, {"channel", "device"},
                               {"method", "device_session"}}},
                  "[auth::stepup] a paired device's session confirmed a change to " + what);
}

}

void requireForEmailSettings() { stepUpDeviceSessionSettings("email.config.update", "the email settings"); }

void requireForSetupGuide() { stepUpDeviceSessionSettings("setup.guide.answer", "the setup guide's settings"); }

std::vector<std::string> methods(const rbac::identities::User& user, const Family family) {
    std::vector<std::string> out;
    // A cooldown family while the cooldown runs is refused anyway (requireNoCooldown); never offer a factor enrolled
    // during the recovery for one.
    const bool excludeRecovery = cooldownFamily(family) && mfa::recovery::cooldownUntil(user.id).has_value();
    if (mfa::passkeys::available() && !mfa::policy::allowedPasskeys(user, excludeRecovery).empty())
        out.emplace_back("webauthn");
    if (mfa::policy::hasAllowedTotp(user, excludeRecovery)) out.emplace_back("password_totp");
    // D3: an account that need not have MFA and has no usable factor re-enters its password, for the lower-risk
    // families only. Decided here, on the server, every time (begin and finish both ask).
    if (passwordMaySatisfy(family) && !mfa::hasUsableFactor(user.id) && !mfa::policy::requirement(user).required)
        out.emplace_back("password");
    return out;
}

void refuse(const Family family, const std::optional<std::string>& target, std::vector<std::string> methods,
            const std::string& text) {
    throw ops::StepUpRequired(std::string(to_string(family)), stepUpBoundTarget(family, target), std::move(methods),
                              ttl().count(), text);
}

void requireDeviceKeys(const std::string& target) {
    auto* scope = Scope::current();
    if (!scope || scope->channel() == Channel::Host) return;
    if (target.empty() || target.size() > kMaxTargetLength)
        throw std::logic_error("device keys step-up: invalid target");
    const auto& session = scope->session();
    const auto peer = session ? session->devicePeer() : nullptr;
    if (scope->channel() != Channel::Device || !peer || peer->readOnly() || peer->scoped() || !session->user)
        throw ops::Denied("this needs a directly paired device or the local vh CLI");

    const auto& user = *session->user;
    stepUpCooldownGate(user.id, user.name(), Family::Keys, target, "device");
    if (approval::hasLiveApprovalKey(session)) {
        if (session->stepUp().use(user.id, {}, Family::Keys, target, StepUpSysClock::now(), kDeviceApprovalMethod))
            return;
        refuse(Family::Keys, target, {std::string(kDeviceApprovalMethod)}, "Confirm this operation on the paired device");
    }
    refuse(Family::Keys, target, {}, "Set up this device's approval key, or use the local vh CLI");
}

void require(const Family family, const std::optional<std::string>& target) {
    // Nothing asks for the identity family here: protected vaults are decided by auth::identity::admit
    // (auth/identity/Gate.hpp), which keeps a session state rather than a Grant.
    auto* scope = Scope::current();
    if (!scope) return;  // no request: the daemon's own callers and tests (see the header)
    const auto bound = stepUpBoundTarget(family, target);
    if (targetBound(family) && (!bound || bound->empty()))
        throw std::logic_error("step-up: family " + std::string(to_string(family)) + " needs a target");
    if (scope->covered() || scope->satisfied(family, bound)) return;

    const auto familyName = std::string(to_string(family));
    switch (scope->channel()) {
        case Channel::Host:
            return;  // the CLI over the unix socket: peer credentials, the host account is the trust anchor (5.6)

        case Channel::Agent:
            audit::record({.action = "auth.stepup.required", .outcome = audit::Outcome::Denied,
                           .details = {{"family", familyName}, {"target", stepUpTargetJson(bound)},
                                       {"channel", "agent"}}},
                          "[auth::stepup] an agent call was refused a " + familyName + " operation: agents can't "
                          "step up", spdlog::level::warn);
            refuse(family, bound, {}, "This needs a person to confirm it in the web console or the vh CLI: agents "
                                      "can't step up");

        case Channel::Device: {
            const auto& session = scope->session();
            const auto userId = session && session->user ? std::optional<uint32_t>(session->user->id) : std::nullopt;
            // A full-access paired device is trusted for secrets by its mTLS identity (deviceSessionSatisfies): RBAC is
            // the only check, with no approval and no recovery cooldown (Cooper, 2026-11-23; docs/reference/
            // device-approvals.md), so this returns before stepUpCooldownGate. Scoped devices are Channel::Agent and
            // never get here; a device reached through the relay is read-only and takes the approval path below.
            const auto& peer = session ? session->devicePeer() : nullptr;
            const bool fullDirect = userId && peer && !peer->readOnly() && !peer->scoped();
            const auto confirmedBySession = [&] {
                audit::record({.action = "auth.stepup.grant", .actor_id = userId, .actor = session->user->name(),
                               .details = {{"family", familyName}, {"target", stepUpTargetJson(bound)},
                                           {"channel", "device"}, {"method", "device_session"}}},
                              "[auth::stepup] a paired device's session confirmed a " + familyName + " operation");
                scope->markSatisfied(family, bound);
            };
            if (fullDirect && deviceSessionSatisfies(family)) {
                confirmedBySession();
                return;
            }
            // #360: the recovery cooldown holds its families back before any grant, device or console approvals
            // included.
            if (userId) stepUpCooldownGate(*userId, session->user->name(), family, bound, "device");
            // Cooper, 2026-12-09: offering, ending with removal and removing an opaque copy, named action by action
            // (deviceSessionSatisfiesAction), are confirmed by the same full-access direct session; after the
            // cooldown, which still holds the offer (keys) back.
            if (fullDirect && deviceSessionSatisfiesAction(family, bound)) {
                confirmedBySession();
                return;
            }
            // #361: a grant on this device session, made by its approval key (keys and device.trust only, D6) or by
            // a person's passkey in the web console (any family, design 6.3). Never by the connection itself.
            if (userId)
                if (const auto grant = session->stepUp().use(*userId, {}, family, bound);
                    grant && (grant->method == kConsoleApprovalMethod ||
                              (grant->method == kDeviceApprovalMethod && deviceApprovalMaySatisfy(family)))) {
                    scope->markSatisfied(family, bound);
                    return;
                }
            audit::record({.action = "auth.stepup.required", .outcome = audit::Outcome::Denied, .actor_id = userId,
                           .actor = session && session->user ? session->user->name() : std::string{},
                           .details = {{"family", familyName}, {"target", stepUpTargetJson(bound)},
                                       {"channel", "device"}}},
                          "[auth::stepup] a paired device was asked for a person's approval of a " + familyName +
                              " operation",
                          spdlog::level::warn);
            refuse(family, bound, stepUpDeviceMethods(session, family),
                   "This needs a person's approval: approve it on this device or in the web console");
        }

        case Channel::Web: {
            const auto& session = scope->session();
            if (!session || !session->user || !session->tokens || !session->tokens->refreshToken)
                throw ops::Denied("not signed in");
            const auto& user = session->user;
            const auto& row = *session->tokens->refreshToken;
            stepUpCooldownGate(user->id, user->name(), family, bound, "web");
            if (const auto grant = session->stepUp().use(user->id, row.jti, family, bound)) {
                scope->markSatisfied(family, bound);
                log::Registry::auth()->debug("[auth::stepup] {} used a {} grant ({})", user->name(), familyName,
                                             grant->method);
                return;
            }
            if (!targetBound(family) && stepUpFreshSignIn(row)) {
                scope->markSatisfied(family, bound);
                return;
            }
            auto ways = methods(*user, family);
            audit::record({.action = "auth.stepup.required", .outcome = audit::Outcome::Info, .actor_id = user->id,
                           .actor = user->name(),
                           .details = {{"family", familyName}, {"target", stepUpTargetJson(bound)},
                                       {"methods", static_cast<int64_t>(ways.size())}}},
                          "[auth::stepup] " + user->name() + " was asked to step up for a " + familyName +
                              " operation");
            refuse(family, bound, std::move(ways),
                   "Confirm it's you to continue: this change needs a fresh passkey or password check");
        }
    }
    throw std::logic_error("step-up: unknown channel");
}

// ---- SessionState ----------------------------------------------------------------------------------------------------

void SessionState::addGrant(Grant grant) {
    std::lock_guard lock(mutex_);
    // One live grant per family and target: a new one replaces it.
    std::erase_if(grants_, [&](const Grant& g) { return g.family == grant.family && g.target == grant.target; });
    grants_.push_back(std::move(grant));
}

std::optional<Grant> SessionState::use(const uint32_t userId, const std::string& jti, const Family family,
                                       const std::optional<std::string>& target,
                                       const std::chrono::system_clock::time_point now, const std::string_view method) {
    std::lock_guard lock(mutex_);
    // Expired grants, and any made for another account or refresh token (a session can't change either, but a grant
    // never outlives the binding it was made under), are dropped.
    std::erase_if(grants_, [&](const Grant& g) {
        return now >= g.expires_at || g.user_id != userId || g.refresh_jti != jti;
    });
    const auto bound = targetBound(family) ? target : std::nullopt;
    const auto it = std::ranges::find_if(grants_, [&](const Grant& g) {
        return g.family == family && g.target == bound && (method.empty() || g.method == method);
    });
    if (it == grants_.end()) return std::nullopt;
    auto out = *it;
    if (targetBound(family)) grants_.erase(it);  // single use
    return out;
}

std::vector<Grant> SessionState::grants(const std::chrono::system_clock::time_point now) {
    std::lock_guard lock(mutex_);
    std::erase_if(grants_, [&](const Grant& g) { return now >= g.expires_at; });
    return grants_;
}

void SessionState::setCeremony(Ceremony ceremony) {
    std::lock_guard lock(mutex_);
    ceremony_ = std::move(ceremony);
}

std::optional<Ceremony> SessionState::takeCeremony(const std::string_view id) {
    std::lock_guard lock(mutex_);
    if (!ceremony_ || ceremony_->id != id) return std::nullopt;
    auto out = std::move(*ceremony_);
    ceremony_.reset();
    if (std::chrono::steady_clock::now() >= out.expires) return std::nullopt;
    return out;
}

std::optional<Ceremony> SessionState::dropCeremony(const Family family) {
    std::lock_guard lock(mutex_);
    if (!ceremony_ || ceremony_->family != family) return std::nullopt;
    auto out = std::move(*ceremony_);
    ceremony_.reset();
    return out;
}

int SessionState::recordFailure(const std::chrono::steady_clock::time_point now) {
    std::lock_guard lock(mutex_);
    while (!failures_.empty() && now - failures_.front() >= kFailureWindow) failures_.pop_front();
    failures_.push_back(now);
    return static_cast<int>(failures_.size());
}

int SessionState::failures(const std::chrono::steady_clock::time_point now) {
    std::lock_guard lock(mutex_);
    while (!failures_.empty() && now - failures_.front() >= kFailureWindow) failures_.pop_front();
    return static_cast<int>(failures_.size());
}

void SessionState::clear() {
    std::lock_guard lock(mutex_);
    grants_.clear();
    ceremony_.reset();
    failures_.clear();
}

}
