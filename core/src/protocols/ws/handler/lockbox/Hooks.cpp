#include "protocols/ws/handler/lockbox/Hooks.hpp"

#include "auth/session/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "lockbox/Types.hpp"
#include "log/Registry.hpp"
#include "protocols/ws/Session.hpp"
#include "runtime/Deps.hpp"

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <string>

namespace vh::protocols::ws::handler::lockbox {
namespace lockbox_hooks_detail {

constexpr std::size_t kMaxTitleChars = 120;

std::mutex& deliveryMutex() {
    static std::mutex m;
    return m;
}

PushObserver::Delivery& delivery() {
    static PushObserver::Delivery d;
    return d;
}

// The owner's signed-in sessions: a console (Human) session or a paired device's own session, as that user. Never a
// share session, a lockbox page socket or an anonymous one.
bool isOwnersSignedInSession(const Session& s, const uint32_t owner) {
    if (s.closing() || !s.user || s.user->id != owner) return false;
    return s.mode() == SessionMode::Human || s.mode() == SessionMode::Device;
}

// A title is the creator's text: printable ASCII in the audit line (a control character could forge a line), bounded.
std::string displayTitle(const std::string& title) {
    std::string out;
    out.reserve(std::min(title.size(), kMaxTitleChars));
    for (const char c : title) {
        if (out.size() == kMaxTitleChars) break;
        out.push_back(c >= 0x20 && c < 0x7f && c != '"' ? c : '?');
    }
    return out;
}

}
namespace hooks_detail = lockbox_hooks_detail;

nlohmann::json PushObserver::eventFor(const vh::lockbox::Lockbox& lockbox) {
    return {{"command", "lockbox.changed"},
            {"data", {{"lockbox_id", lockbox.id}, {"state", vh::lockbox::to_string(lockbox.state)}}}};
}

void PushObserver::changed(const vh::lockbox::Lockbox& lockbox) {
    const auto& manager = runtime::Deps::get().sessionManager;
    if (!manager) return;
    const auto event = eventFor(lockbox);
    Delivery send;
    {
        std::scoped_lock lock(hooks_detail::deliveryMutex());
        send = hooks_detail::delivery();
    }
    for (const auto& s : manager->getSessionsByUserId(lockbox.owner_id)) {
        if (!s || !hooks_detail::isOwnersSignedInSession(*s, lockbox.owner_id)) continue;
        try {
            if (send) send(s, event);
            else if (s->hasWebsocket()) s->pushEvent(event);
        } catch (const std::exception& e) {
            log::Registry::ws()->debug("[lockbox] lockbox.changed push to a session failed: {}", e.what());
        }
    }
}

void PushObserver::setDeliveryForTesting(Delivery d) {
    std::scoped_lock lock(hooks_detail::deliveryMutex());
    hooks_detail::delivery() = std::move(d);
}

void PushObserver::resetDeliveryForTesting() { setDeliveryForTesting(nullptr); }

std::pair<vh::audit::Event, std::string> ChainAudit::entryFor(const vh::lockbox::AuditEvent& e) {
    vh::audit::Event event{.action = e.action,
                           .actor_id = e.actor_user_id,
                           .actor = e.actor_user_id ? std::string() : e.client_address ? "lockbox-submitter" : "system"};
    event.details["lockbox_id"] = e.lockbox_id;
    event.details["owner_id"] = e.owner_id;
    if (e.actor_device_id) event.details["device_id"] = *e.actor_device_id;
    if (e.client_address) event.details["client_address"] = *e.client_address;

    std::string message = "[lockbox] " + e.action + " " + e.lockbox_id + " \"" + hooks_detail::displayTitle(e.title) +
                          "\" (owner " + std::to_string(e.owner_id);
    if (e.actor_user_id) message += ", by user " + std::to_string(*e.actor_user_id);
    if (e.actor_device_id) message += " on device " + std::to_string(*e.actor_device_id);
    if (e.client_address) message += ", from " + *e.client_address;
    message += ")";
    return {std::move(event), std::move(message)};
}

void ChainAudit::record(const vh::lockbox::AuditEvent& e) {
    auto [event, message] = entryFor(e);
    vh::audit::record(event, message);
}

void Hooks::install() {
    vh::lockbox::Manager::installHooks(std::make_shared<PushObserver>(), std::make_shared<ChainAudit>());
    // Once per process, before any listener runs: the envelopes of rows still sealed died with the last process.
    static std::once_flag startup;
    std::call_once(startup, [] {
        try {
            if (const auto lost = vh::lockbox::Manager{}.markSealedAsLostAtStartup(); lost > 0)
                log::Registry::vaulthalla()->warn("[lockbox] {} sealed lockbox(es) lost their envelope with the last "
                                                  "process (now lost; their owners send new ones)", lost);
        } catch (const std::exception& e) {
            // Lazy settlement marks them lost on their next touch anyway.
            log::Registry::vaulthalla()->warn("[lockbox] Marking sealed lockboxes lost at startup failed: {}", e.what());
        }
    });
}

}
