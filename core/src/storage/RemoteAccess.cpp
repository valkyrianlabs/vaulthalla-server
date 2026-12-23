#include "storage/RemoteAccess.hpp"

#include "audit/Trail.hpp"
#include "db/query/vault/RemoteAccess.hpp"
#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "sync/Controller.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <map>
#include <mutex>
#include <shared_mutex>

namespace vh::storage::remote_access {

namespace remote_access_detail {

struct Held {
    std::shared_mutex mutex;
    std::map<uint32_t, State> states;   // by remote; only those whose row says something: no entry = full
    std::map<uint32_t, uint32_t> paused;   // remote -> its vault
};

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
    throw Restricted(remote.vault_id, mode, operation, h.paused.contains(remote.id));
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
    if (h.paused.contains(remote.id)) return Mode::None;
    const auto it = h.states.find(remote.id);
    return it == h.states.end() ? Mode::Full : it->second.mode;
}

State state(const vault::model::RemoteRef remote) {
    auto& h = remote_access_detail::held();
    std::shared_lock lock(h.mutex);
    const auto it = h.states.find(remote.id);
    if (it == h.states.end())
        return State{.vault_id = remote.vault_id, .mode = Mode::Full, .reason = {}, .set_by = {}, .set_at = {}};
    return it->second;
}

void setPaused(const vault::model::RemoteRef remote, const bool paused) {
    if (remote.id == 0) return;   // not stored yet
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    if (paused) h.paused[remote.id] = remote.vault_id;
    else h.paused.erase(remote.id);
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
    std::erase_if(h.paused, [vaultId](const auto& entry) { return entry.second == vaultId; });
}

void clear() noexcept {
    auto& h = remote_access_detail::held();
    std::unique_lock lock(h.mutex);
    h.states.clear();
    h.paused.clear();
}

State set(const vault::model::RemoteRef remote, const Mode newMode, const std::optional<std::string>& reason,
          const std::string& setBy) {
    const auto vaultId = remote.vault_id;
    const auto before = state(remote).mode;
    const auto stored = remote.id != 0 ? db::query::vault::RemoteAccess::set(remote, newMode, reason, setBy)
        : std::nullopt;
    if (!stored) throw std::invalid_argument("vault " + std::to_string(vaultId) + " is not a live S3 vault");
    remote_access_detail::remember(remote, *stored);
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

Restricted::Restricted(const uint32_t vaultId, const Mode mode, const std::string_view operation, const bool paused)
    : std::runtime_error(fmt::format("{}: vault {}'s remote is {} ({} refused before any request)",
                                     mode == Mode::None ? "remote_unavailable" : "remote_read_only", vaultId,
                                     paused ? "paused" : mode == Mode::None ? "unavailable" : "read-only", operation)),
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
