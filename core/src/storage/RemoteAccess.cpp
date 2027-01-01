#include "storage/RemoteAccess.hpp"

#include "audit/Trail.hpp"
#include "db/query/vault/RemoteAccess.hpp"
#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "sync/Controller.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <map>
#include <mutex>
#include <shared_mutex>

namespace vh::storage::remote_access {

namespace remote_access_detail {

// What a remote's state allows, and how a refusal names it.
struct Hold {
    uint32_t vault_id{};
    Mode mode{Mode::None};
    std::string_view why;
    HeldBack back{};
};

struct Held {
    std::shared_mutex mutex;
    std::map<uint32_t, State> states;   // by remote; only those whose row says something: no entry = full
    std::map<uint32_t, Hold> holds;     // by remote
    std::map<uint32_t, uint32_t> ahead; // remotes hold() keeps to reads, with their vault
};

constexpr std::string_view kAhead = "only read, as the bucket holds a newer state of the vault than this server remembers "
                                    "(vh vault remote catch-up)";

Held& held() {
    static Held h;
    return h;
}

void remember(const vault::model::RemoteRef remote, const State& s) {
    auto& h = held();
    std::unique_lock lock(h.mutex);
    h.states[remote.id] = s;
}

[[noreturn]] void refuse(const vault::model::RemoteRef remote, const Mode mode, const std::string_view operation) {
    auto& h = held();
    std::shared_lock lock(h.mutex);
    const auto hold = h.holds.find(remote.id);
    const auto why = hold != h.holds.end() ? hold->second.why
                   : h.ahead.contains(remote.id) && mode == Mode::ReadOnly ? kAhead : std::string_view{};
    throw Restricted(remote.vault_id, mode, operation, why);
}

}

std::string_view to_string(const Mode mode) {
    switch (mode) {
    case Mode::Full: return "full";
    case Mode::ReadOnly: return "read_only";
    case Mode::None: return "none";
    }
    return "none";
}

std::optional<Mode> modeFromString(const std::string_view text) {
    for (const auto m : {Mode::Full, Mode::ReadOnly, Mode::None})
        if (to_string(m) == text) return m;
    return std::nullopt;
}

Mode mode(const vault::model::RemoteRef remote) noexcept {
    auto& h = remote_access_detail::held();
    std::shared_lock lock(h.mutex);
    const auto it = h.states.find(remote.id);
    const auto set = it == h.states.end() ? Mode::Full : it->second.mode;
    const auto hold = h.holds.find(remote.id);
    // The strictest of what holds.
    return std::max({set, hold == h.holds.end() ? Mode::Full : hold->second.mode,
                     h.ahead.contains(remote.id) ? Mode::ReadOnly : Mode::Full});
}

State state(const vault::model::RemoteRef remote) {
    auto& h = remote_access_detail::held();
    std::shared_lock lock(h.mutex);
    const auto it = h.states.find(remote.id);
    if (it == h.states.end())
        return State{.vault_id = remote.vault_id, .mode = Mode::Full, .reason = {}, .set_by = {}, .set_at = {}};
    return it->second;
}

void follow(const vault::model::RemoteRef remote, const vault::model::RemoteState state) {
    using vault::model::RemoteState;
    if (remote.id == 0) return;   // not stored yet
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    if (state != RemoteState::Paused && state != RemoteState::Removing) {
        h.holds.erase(remote.id);
        return;
    }
    const bool paused = state == RemoteState::Paused;
    const auto cause = paused ? Cause::Paused : Cause::Removing;
    // An engine built meanwhile says the same again: it holds since the first time.
    const auto known = h.holds.find(remote.id);
    const auto since = known != h.holds.end() && known->second.back.cause == cause ? known->second.back.since : std::time(nullptr);
    h.holds[remote.id] = {.vault_id = remote.vault_id, .mode = paused ? Mode::None : Mode::ReadOnly,
                          .why = paused ? "paused" : "being removed", .back = {.cause = cause, .since = since}};
}

std::optional<HeldBack> heldBack(const vault::model::RemoteRef remote) noexcept {
    auto& h = remote_access_detail::held();
    std::shared_lock lock(h.mutex);
    const auto it = h.holds.find(remote.id);
    return it == h.holds.end() ? std::nullopt : std::make_optional(it->second.back);
}

void hold(const vault::model::RemoteRef remote) {
    if (remote.id == 0) return;   // not stored yet
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    h.ahead[remote.id] = remote.vault_id;
}

void release(const vault::model::RemoteRef remote) noexcept {
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    h.ahead.erase(remote.id);
}

void close(const vault::model::RemoteRef remote) noexcept {
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    h.states.erase(remote.id);
    h.ahead.erase(remote.id);
    h.holds[remote.id] = {.vault_id = remote.vault_id, .mode = Mode::None, .why = "removed",
                          .back = {.cause = Cause::Removed, .since = std::time(nullptr)}};
}

void refresh(const vault::model::RemoteRef remote) {
    try {
        if (const auto row = db::query::vault::RemoteAccess::get(remote)) {
            remote_access_detail::remember(remote, *row);
            return;
        }
        auto& h = remote_access_detail::held();
        std::unique_lock lock(h.mutex);
        h.states.erase(remote.id);
    } catch (const std::exception& e) {
        // What memory held stays: an unreadable database never turns a restricted vault into a writable one.
        log::Registry::storage()->warn("[RemoteAccess] Vault {}: access not read ({}); keeping {}", remote.vault_id,
                                       e.what(), to_string(mode(remote)));
    }
}

void forgetVault(const uint32_t vaultId) noexcept {
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    std::erase_if(h.states, [vaultId](const auto& entry) { return entry.second.vault_id == vaultId; });
    std::erase_if(h.holds, [vaultId](const auto& entry) { return entry.second.vault_id == vaultId; });
    std::erase_if(h.ahead, [vaultId](const auto& entry) { return entry.second == vaultId; });
}

void clear() noexcept {
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    h.states.clear();
    h.holds.clear();
    h.ahead.clear();
}

State set(const vault::model::RemoteRef remote, const Mode newMode, const std::optional<std::string>& reason,
          const std::string& setBy) {
    const auto vaultId = remote.vault_id;
    const auto was = state(remote);
    const auto before = was.mode;
    const auto stored = remote.id != 0 ? db::query::vault::RemoteAccess::set(remote, newMode, reason, setBy)
        : std::nullopt;
    if (!stored) throw std::invalid_argument("vault " + std::to_string(vaultId) + " is not a live S3 vault");
    remote_access_detail::remember(remote, *stored);
    if (newMode == before && reason == was.reason) return *stored;   // nothing was changed
    vh::audit::record({.action = "vault.remote.access", .outcome = vh::audit::Outcome::Success, .actor_id = std::nullopt,
                       .actor = setBy, .vault_id = vaultId, .entry_id = std::nullopt,
                       .details = {{"remote_id", static_cast<int64_t>(remote.id)},
                                   {"from", std::string(to_string(before))},
                                   {"to", std::string(to_string(newMode))},
                                   {"cause", reason.value_or("")}}},
                      fmt::format("[RemoteAccess] Vault {}: access of remote {} {} -> {} by {}{}", vaultId, remote.id,
                                  to_string(before), to_string(newMode), setBy, reason ? " (" + *reason + ")" : std::string{}));
    // Back to full: the pass a restricted vault skipped runs now and uploads what waited (a skipped pass, like any
    // stalled one, is not rescheduled by itself).
    if (newMode == Mode::Full && before != Mode::Full) {
        try {
            if (const auto& controller = runtime::Deps::get().syncController) (void)controller->runNow(vaultId);
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[RemoteAccess] Vault {}: the sync pass was not started: {}", vaultId, e.what());
        }
    }
    return *stored;
}

Restricted::Restricted(const uint32_t vaultId, const Mode mode, const std::string_view operation,
                       const std::string_view held)
    : std::runtime_error(fmt::format("{}: vault {}'s remote is {} ({} refused before any request)",
                                     mode == Mode::None ? "remote_unavailable" : "remote_read_only", vaultId,
                                     !held.empty() ? held : mode == Mode::None ? "unavailable" : "read-only", operation)),
      Reasoned(diag::Code::BucketRestricted),
      vaultId_(vaultId), mode_(mode) {}

std::string_view Restricted::code() const noexcept {
    return mode_ == Mode::None ? "remote_unavailable" : "remote_read_only";
}

void requireWrite(const vault::model::RemoteRef remote, const std::string_view operation) {
    if (const auto m = mode(remote); !allowsWrites(m)) remote_access_detail::refuse(remote, m, operation);
}

void requireRead(const vault::model::RemoteRef remote, const std::string_view operation) {
    if (const auto m = mode(remote); !allowsReads(m)) remote_access_detail::refuse(remote, m, operation);
}

}
