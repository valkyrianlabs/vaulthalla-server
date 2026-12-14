// Identity checks (auth/identity/Gate.hpp; design/core/identity-gates.md).

#include "auth/identity/Gate.hpp"

#include "audit/Trail.hpp"
#include "auth/approval/Approvals.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/stepup/StepUp.hpp"
#include "config/Registry.hpp"
#include "device/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"
#include "rbac/resolver/vault/policy/Filesystem.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <deque>
#include <mutex>
#include <unordered_map>

namespace vh::auth::identity {

namespace {

using GateClock = std::chrono::steady_clock;

std::atomic<bool> gateProtectedSeen{false};
std::atomic<int64_t> gateClockOffsetSeconds{0};

thread_local const Surface* tlsGateSurface = nullptr;
thread_local HttpLane* tlsGateHttpLane = nullptr;
thread_local bool tlsGateFollowing = false;

GateClock::time_point gateNow() {
    return GateClock::now() + std::chrono::seconds(gateClockOffsetSeconds.load(std::memory_order_relaxed));
}

struct GateVerified {
    uint32_t user_id{};
    GateClock::time_point last_use{};
};

struct GateFailures {
    std::deque<GateClock::time_point> at;
    std::optional<GateClock::time_point> paused_until;
};

struct GateStore {
    std::mutex mutex;
    std::unordered_map<std::string, GateVerified> verified;
    std::unordered_map<std::string, GateFailures> failures;

    // Expired verifications and settled failure records go (called under the lock, before a write).
    void pruneLocked(const GateClock::time_point now, const std::chrono::seconds idleFor) {
        std::erase_if(verified, [&](const auto& kv) { return now - kv.second.last_use >= idleFor; });
        std::erase_if(failures, [&](const auto& kv) {
            const auto& f = kv.second;
            return (!f.paused_until || now >= *f.paused_until) &&
                   (f.at.empty() || now - f.at.back() >= kFailureWindow);
        });
    }
};

GateStore& gateStore() {
    static GateStore s;
    return s;
}

enum class GateKind : uint8_t { None, Internal, S3, Share, Host, Agent, Person };

struct GateCaller {
    GateKind kind{GateKind::None};
    std::shared_ptr<protocols::ws::Session> session{};
};

GateCaller gateFromSession(const std::shared_ptr<protocols::ws::Session>& s) {
    if (!s) return {};
    // A linked server's session (the mirror's wire): its vault grant decides, the gate is not its.
    if (s->isPeerSession()) return {.kind = GateKind::Internal};
    if (s->isShareSession()) return {.kind = GateKind::Share};
    if (!s->user) return {};
    if (stepup::channelOf(s) == stepup::Channel::Agent) return {.kind = GateKind::Agent, .session = s};
    return {.kind = GateKind::Person, .session = s};
}

GateCaller gateCurrentCaller() {
    if (tlsGateSurface) return {.kind = *tlsGateSurface == Surface::S3 ? GateKind::S3 : GateKind::Share};
    const auto* scope = stepup::Scope::current();
    // An agent and the host CLI are what they are, whatever lane they run on (/mcp runs on the device listener).
    if (scope && scope->channel() == stepup::Channel::Host) return {.kind = GateKind::Host};
    if (scope && scope->channel() == stepup::Channel::Agent) {
        if (scope->session() && scope->session()->isPeerSession()) return {.kind = GateKind::Internal};
        return {.kind = GateKind::Agent, .session = scope->session()};
    }
    // An HTTP lane: the session access::authenticate resolved (none yet: nobody, closed).
    if (tlsGateHttpLane) return gateFromSession(tlsGateHttpLane->session());
    return scope ? gateFromSession(scope->session()) : GateCaller{};
}

std::string gateChannelName(const std::shared_ptr<protocols::ws::Session>& s) {
    return s ? std::string(stepup::to_string(stepup::channelOf(s))) : std::string("none");
}

nlohmann::json gateVaultJson(const std::optional<uint32_t> vaultId) {
    return vaultId ? nlohmann::json(*vaultId) : nlohmann::json(nullptr);
}

// Whether `key` (of `userId`) is verified now; slides the window when `touch`.
bool gateVerifiedLocked(GateStore& store, const std::string& key, const uint32_t userId, const GateClock::time_point now,
                        const bool touch) {
    const auto it = store.verified.find(key);
    if (it == store.verified.end()) return false;
    if (it->second.user_id != userId || now - it->second.last_use >= idle()) {
        store.verified.erase(it);
        return false;
    }
    if (touch) it->second.last_use = now;
    return true;
}

std::optional<std::chrono::seconds> gatePausedLocked(GateStore& store, const std::string& key,
                                                     const GateClock::time_point now) {
    const auto it = store.failures.find(key);
    if (it == store.failures.end() || !it->second.paused_until || now >= *it->second.paused_until) return std::nullopt;
    return std::chrono::ceil<std::chrono::seconds>(*it->second.paused_until - now);
}

[[noreturn]] void gateRequired(const std::shared_ptr<protocols::ws::Session>& session, const std::optional<uint32_t> vaultId) {
    ops::StepUpRequired e(std::string(stepup::to_string(stepup::Family::Identity)), std::nullopt, methods(session),
                          idle().count(),
                          "Confirm it's you to open this vault: it needs a fresh identity check");
    e.vault_id = vaultId;
    throw e;
}

void gateAuditAgent(const std::shared_ptr<protocols::ws::Session>& session, const std::optional<uint32_t> vaultId) {
    const auto& user = session ? session->user : nullptr;
    audit::record({.action = "auth.identity.refused", .outcome = audit::Outcome::Denied,
                   .actor_id = user ? std::optional<uint32_t>(user->id) : std::nullopt,
                   .actor = user ? user->name() : std::string{}, .vault_id = vaultId,
                   .details = {{"reason", "agent"}, {"vault_id", gateVaultJson(vaultId)}}},
                  "[auth::identity] an agent was refused a vault that needs a person's identity check",
                  spdlog::level::warn);
}

}

// ---- where the gate applies ---------------------------------------------------------------------------------------------

std::string_view to_string(const By by) noexcept { return by == By::Vault ? "vault" : "node"; }

std::optional<By> requiredBy(const vault::model::Vault& vault) {
    if (vault.require_identity_check) return By::Vault;
    if (config::Registry::get().auth.identity_check.all_vaults) return By::Node;
    return std::nullopt;
}

void noteProtectedVault() noexcept { gateProtectedSeen.store(true, std::memory_order_relaxed); }

bool mayApply() noexcept {
    return gateProtectedSeen.load(std::memory_order_relaxed) || config::Registry::get().auth.identity_check.all_vaults;
}

std::chrono::seconds idle() {
    return std::clamp(std::chrono::seconds(config::Registry::get().auth.identity_check.idle_seconds), kMinIdle, kMaxIdle);
}

// ---- who is asking ------------------------------------------------------------------------------------------------------

SurfaceScope::SurfaceScope(const Surface surface) noexcept
    : surface_(surface), previous_(std::exchange(tlsGateSurface, &surface_)) {}

SurfaceScope::~SurfaceScope() { tlsGateSurface = previous_; }

HttpLane::HttpLane() noexcept : previous_(std::exchange(tlsGateHttpLane, this)) {}

HttpLane::~HttpLane() { tlsGateHttpLane = previous_; }

void HttpLane::attach(std::shared_ptr<protocols::ws::Session> session) {
    if (tlsGateHttpLane) tlsGateHttpLane->session_ = std::move(session);
}

const HttpLane* HttpLane::current() noexcept { return tlsGateHttpLane; }

FollowScope::FollowScope() noexcept : previous_(std::exchange(tlsGateFollowing, true)) {}

FollowScope::~FollowScope() { tlsGateFollowing = previous_; }

// ---- the verified state -----------------------------------------------------------------------------------------------

std::optional<std::string> signInKey(const std::shared_ptr<protocols::ws::Session>& session) {
    if (!session || !session->user || session->isShareSession() || session->isPeerSession()) return std::nullopt;
    if (session->onDeviceListener()) {
        const auto& peer = session->devicePeer();
        if (!session->isDeviceSession() || !peer || !peer->deviceRowId || peer->scoped()) return std::nullopt;
        return "device:" + std::to_string(*peer->deviceRowId);
    }
    if (!session->tokens || !session->tokens->refreshToken || session->tokens->refreshToken->jti.empty())
        return std::nullopt;
    return "web:" + session->tokens->refreshToken->jti;
}

Status status(const std::shared_ptr<protocols::ws::Session>& session) {
    const auto key = signInKey(session);
    if (!key) return {};
    auto& store = gateStore();
    const auto now = gateNow();
    std::scoped_lock lock(store.mutex);
    Status out;
    if (gateVerifiedLocked(store, *key, session->user->id, now, false)) {
        out.verified = true;
        out.expires_in = std::chrono::ceil<std::chrono::seconds>(store.verified.at(*key).last_use + idle() - now);
    }
    out.paused_for = gatePausedLocked(store, *key, now);
    return out;
}

std::vector<std::string> methods(const std::shared_ptr<protocols::ws::Session>& session) {
    if (!signInKey(session)) return {};
    if (session->onDeviceListener()) {
        // A device reached through the relay is read-only: it can't run the approval commands.
        if (session->devicePeer()->readOnly()) return {};
        std::vector<std::string> out;
        if (approval::hasLiveApprovalKey(session)) out.emplace_back(stepup::kDeviceApprovalMethod);
        out.emplace_back(stepup::kConsoleApprovalMethod);
        return out;
    }
    return stepup::methods(*session->user, stepup::Family::Identity);
}

void grant(const std::shared_ptr<protocols::ws::Session>& session, const std::string_view method,
           const std::optional<uint32_t> vaultId) {
    const auto key = signInKey(session);
    if (!key) throw ops::Denied("Only a person's signed-in session can be identity checked");
    auto& store = gateStore();
    const auto now = gateNow();
    {
        std::scoped_lock lock(store.mutex);
        store.pruneLocked(now, idle());
        store.verified[*key] = GateVerified{.user_id = session->user->id, .last_use = now};
        store.failures.erase(*key);
    }
    audit::record({.action = "auth.identity.grant", .actor_id = session->user->id, .actor = session->user->name(),
                   .vault_id = vaultId,
                   .details = {{"method", std::string(method)}, {"channel", gateChannelName(session)},
                               {"vault_id", gateVaultJson(vaultId)}, {"idle_seconds", idle().count()}}},
                  "[auth::identity] " + session->user->name() + " passed an identity check (" + std::string(method) +
                      ")");
}

bool lock(const std::shared_ptr<protocols::ws::Session>& session) {
    const auto key = signInKey(session);
    if (!key) return false;
    bool had = false;
    {
        auto& store = gateStore();
        std::scoped_lock lock(store.mutex);
        had = store.verified.erase(*key) > 0;
    }
    audit::record({.action = "auth.identity.lock", .outcome = audit::Outcome::Info, .actor_id = session->user->id,
                   .actor = session->user->name(),
                   .details = {{"channel", gateChannelName(session)}, {"was_verified", had}}},
                  "[auth::identity] " + session->user->name() + " locked their protected vaults");
    return had;
}

void cancel(const std::shared_ptr<protocols::ws::Session>& session, const std::optional<uint32_t> vaultId) {
    const auto& user = session ? session->user : nullptr;
    audit::record({.action = "auth.identity.cancel", .outcome = audit::Outcome::Info,
                   .actor_id = user ? std::optional<uint32_t>(user->id) : std::nullopt,
                   .actor = user ? user->name() : std::string{}, .vault_id = vaultId,
                   .details = {{"channel", gateChannelName(session)}, {"vault_id", gateVaultJson(vaultId)}}},
                  "[auth::identity] " + (user ? user->name() : std::string("?")) + " dismissed an identity check");
}

Failed fail(const std::shared_ptr<protocols::ws::Session>& session, const std::string_view method,
            const std::optional<uint32_t> vaultId) {
    const auto key = signInKey(session);
    Failed out{.attempts_remaining = kMaxFailures, .paused_for = std::nullopt};
    int failures = 0;
    if (key) {
        auto& store = gateStore();
        const auto now = gateNow();
        std::scoped_lock lock(store.mutex);
        auto& f = store.failures[*key];
        while (!f.at.empty() && now - f.at.front() >= kFailureWindow) f.at.pop_front();
        f.at.push_back(now);
        failures = static_cast<int>(f.at.size());
        out.attempts_remaining = std::max(0, kMaxFailures - failures);
        if (out.attempts_remaining == 0) {
            f.at.clear();
            f.paused_until = now + kPause;
            out.paused_for = std::chrono::duration_cast<std::chrono::seconds>(kPause);
        }
    }
    const auto& user = session ? session->user : nullptr;
    audit::record({.action = "auth.identity.fail", .outcome = out.paused_for ? audit::Outcome::Denied
                                                                              : audit::Outcome::Failure,
                   .actor_id = user ? std::optional<uint32_t>(user->id) : std::nullopt,
                   .actor = user ? user->name() : std::string{}, .vault_id = vaultId,
                   .details = {{"method", std::string(method)}, {"channel", gateChannelName(session)},
                               {"vault_id", gateVaultJson(vaultId)}, {"failures", failures},
                               {"paused", out.paused_for.has_value()}}},
                  "[auth::identity] an identity check (" + std::string(method) + ") failed for " +
                      (user ? user->name() : std::string("?")) +
                      (out.paused_for ? ": identity checks are paused for this sign-in for 15 minutes" : ""),
                  spdlog::level::warn);
    return out;
}

void requireNotPaused(const std::shared_ptr<protocols::ws::Session>& session) {
    const auto key = signInKey(session);
    if (!key) return;
    std::optional<std::chrono::seconds> paused;
    {
        auto& store = gateStore();
        std::scoped_lock lock(store.mutex);
        paused = gatePausedLocked(store, *key, gateNow());
    }
    if (paused)
        throw ops::IdentityCheckPaused(paused->count(), "Too many failed identity checks: try again in " +
                                                            std::to_string((paused->count() + 59) / 60) +
                                                            " minutes. You are still signed in.");
}

void requireVerifiedForChange(const std::optional<uint32_t> vaultId) {
    const auto caller = gateCurrentCaller();
    switch (caller.kind) {
        case GateKind::Host:
        case GateKind::None:
        case GateKind::Internal:
            return;
        case GateKind::Agent:
            gateAuditAgent(caller.session, vaultId);
            throw ops::Refused(std::string(kAgentCode), std::string(kAgentText));
        case GateKind::S3:
        case GateKind::Share:
            throw ops::Denied("This change needs a person's signed-in session");
        case GateKind::Person: {
            if (status(caller.session).verified) return;
            requireNotPaused(caller.session);
            gateRequired(caller.session, vaultId);
        }
    }
}

// ---- the decision -------------------------------------------------------------------------------------------------------

bool admit(const vault::model::Vault& vault) {
    if (!requiredBy(vault)) return true;
    if (tlsGateFollowing) return true;  // the change notifier's RBAC question; pushesTo decides each push
    const auto caller = gateCurrentCaller();
    const bool quiet = rbac::resolver::vault::QuietFilesystemDenials::engaged();
    switch (caller.kind) {
        case GateKind::Internal: return true;
        case GateKind::None: return false;
        case GateKind::S3: return vault.identity_allow_s3;
        case GateKind::Share: return vault.identity_allow_shares;
        case GateKind::Host:
            if (quiet) return false;
            throw ops::Refused(std::string(kHostCode), std::string(kHostText));
        case GateKind::Agent:
            if (quiet) return false;
            gateAuditAgent(caller.session, vault.id);
            throw ops::Refused(std::string(kAgentCode), std::string(kAgentText));
        case GateKind::Person: {
            const auto key = signInKey(caller.session);
            if (key) {
                auto& store = gateStore();
                std::scoped_lock lock(store.mutex);
                if (gateVerifiedLocked(store, *key, caller.session->user->id, gateNow(), true)) return true;
            }
            if (quiet) return false;
            requireNotPaused(caller.session);
            gateRequired(caller.session, vault.id);
        }
    }
    return false;
}

bool pushesTo(const std::shared_ptr<protocols::ws::Session>& session, const vault::model::Vault& vault) {
    if (!requiredBy(vault)) return true;
    const auto caller = gateFromSession(session);
    if (caller.kind == GateKind::Internal) return true;
    if (caller.kind != GateKind::Person) return false;
    const auto key = signInKey(caller.session);
    if (!key) return false;
    auto& store = gateStore();
    std::scoped_lock lock(store.mutex);
    return gateVerifiedLocked(store, *key, caller.session->user->id, gateNow(), false);
}

// ---- answers ------------------------------------------------------------------------------------------------------------

nlohmann::json describe(const vault::model::Vault& vault) {
    const auto by = requiredBy(vault);
    nlohmann::json out{{"required", by.has_value()},
                       {"by", by ? nlohmann::json(std::string(to_string(*by))) : nlohmann::json(nullptr)},
                       {"allow_s3", vault.identity_allow_s3},
                       {"allow_shares", vault.identity_allow_shares},
                       {"verified", false},
                       {"expires_in", nullptr}};
    if (const auto caller = gateCurrentCaller(); caller.kind == GateKind::Person) {
        const auto st = status(caller.session);
        out["verified"] = st.verified;
        if (st.expires_in) out["expires_in"] = st.expires_in->count();
    }
    return out;
}

std::vector<std::string> s3Warnings(const vault::model::Vault& vault) {
    if (!requiredBy(vault)) return {};
    return {std::string(kS3Warning)};
}

std::vector<std::string> shareWarnings(const vault::model::Vault& vault) {
    if (!requiredBy(vault)) return {};
    return {std::string(kShareWarning)};
}

namespace {
std::shared_ptr<vault::model::Vault> gateLiveVault(const uint32_t vaultId) {
    const auto& storage = runtime::Deps::get().storageManager;
    const auto engine = storage ? storage->getEngine(vaultId) : nullptr;
    return engine ? engine->vault : nullptr;
}
}

std::vector<std::string> s3Warnings(const uint32_t vaultId) {
    const auto v = gateLiveVault(vaultId);
    return v ? s3Warnings(*v) : std::vector<std::string>{};
}

std::vector<std::string> shareWarnings(const uint32_t vaultId) {
    const auto v = gateLiveVault(vaultId);
    return v ? shareWarnings(*v) : std::vector<std::string>{};
}

void addWarnings(nlohmann::json& answer, const std::vector<std::string>& warnings) {
    if (warnings.empty() || !answer.is_object()) return;
    auto& out = answer["warnings"];
    if (!out.is_array()) out = nlohmann::json::array();
    for (const auto& w : warnings)
        if (std::ranges::find(out, nlohmann::json(w)) == out.end()) out.push_back(w);
}

void forget(const std::shared_ptr<protocols::ws::Session>& session) {
    const auto key = signInKey(session);
    if (!key) return;
    auto& store = gateStore();
    std::scoped_lock lock(store.mutex);
    store.verified.erase(*key);
}

void resetForTesting() {
    auto& store = gateStore();
    std::scoped_lock lock(store.mutex);
    store.verified.clear();
    store.failures.clear();
    gateClockOffsetSeconds.store(0);
}

void advanceClockForTesting(const std::chrono::seconds by) { gateClockOffsetSeconds.fetch_add(by.count()); }

}
