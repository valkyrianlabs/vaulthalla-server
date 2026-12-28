#include "notifications/ShareDownloads.hpp"

#include "auth/identity/Gate.hpp"
#include "auth/session/Manager.hpp"
#include "config/Registry.hpp"
#include "db/query/share/Transfer.hpp"
#include "email/templates/OperatorTemplates.hpp"
#include "identities/Manager.hpp"
#include "log/Registry.hpp"
#include "notifications/OperatorNotification.hpp"
#include "notifications/OperatorNotificationBus.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/share/Transfers.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "share/Address.hpp"
#include "share/Transfers.hpp"
#include "storage/Manager.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <exception>
#include <unistd.h>

namespace vh::notifications::share_downloads {

namespace share_downloads_detail {

[[nodiscard]] std::string instance() {
    char host[256]{};
    return ::gethostname(host, sizeof(host) - 1) == 0 && host[0] != '\0' ? host : "vaulthalla";
}

void push(const share::Transfer& t, const uint32_t userId) {
    const auto& manager = runtime::Deps::get().sessionManager;
    const auto& storage = runtime::Deps::get().storageManager;
    const auto vault = storage ? storage->getVault(t.vault_id) : nullptr;
    if (!manager || !vault) return;
    const nlohmann::json event{{"command", "share.transfer.noticed"}, {"data", {{"notice", protocols::ws::handler::share::Transfers::noticeJson(t)}}}};
    for (const auto& s : manager->getSessionsByUserId(userId)) {
        if (!s || s->closing() || s->isShareSession() || !s->user || s->user->id != userId) continue;
        try {
            if (auth::identity::pushesTo(s, *vault)) s->pushEvent(event);
        } catch (const std::exception& e) {
            log::Registry::ws()->debug("[ShareDownloads] push to a session failed: {}", e.what());
        }
    }
}

void mail(const share::Transfer& t, const uint32_t userId) {
    const auto& cfg = config::Registry::get();
    if (!cfg.operator_emails.enabled || !cfg.email.enabled) return;
    const auto user = identities::manager().user(userId);
    const auto address = user ? user->email() : std::nullopt;
    if (!address || address->empty()) return;

    const bool complete = t.state == share::Transfer::State::Complete;
    const auto what = t.link_name.empty() ? t.name : t.link_name;
    const auto who = t.email.value_or("Somebody");
    const auto percent = t.size ? std::min<uint64_t>(100, static_cast<uint64_t>(100.0 * static_cast<double>(t.sent.size()) / static_cast<double>(t.size))) : 0;
    email::templates::AccountSecurityEmailContext ctx{
        .instance = share_downloads_detail::instance(),
        .title = complete ? "Downloaded: " + what : "A download stopped: " + what,
        .summary = complete ? who + " has downloaded all of it." : who + " got " + std::to_string(percent) + " % of it, and it hasn't gone on for half an hour.",
        .severity = complete ? "info" : "warning",
        .occurredAt = static_cast<std::uint64_t>(t.ended_at.value_or(t.moved_at)),
        .facts = {{"File", t.name}},
        .advice = complete ? std::nullopt
                           : std::make_optional<std::string>("As long as the link works, the download goes on where it stopped: they can press Resume "
                                                             "in their browser's list of downloads, or open the link again."),
        .baseUrl = share::address::console()};
    ctx.heading = t.package ? "Vaulthalla gifts" : "Vaulthalla share links";
    OperatorNotification n{.eventKey = complete ? "share.download.complete" : "share.download.interrupted",
                           .eventType = "sharing",
                           .severity = ctx.severity,
                           .recipientGroup = "account",
                           .explicitRecipients = {*address},
                           .fingerprint = "share-transfer:" + std::to_string(t.id) + ":" + share::to_string(t.state),
                           .rendered = email::templates::renderAccountSecurityEmail(ctx),
                           .tags = {{"event_type", "sharing"}, {"severity", ctx.severity}}};
    if (!OperatorNotificationBus::instance().enqueue(std::move(n)))
        log::Registry::runtime()->warn("[ShareDownloads] An email about download {} was dropped: the queue is full", t.id);
}

}

void tell(const share::Transfer& transfer) noexcept {
    try {
        const auto maker = db::query::share::Transfer::makerOf(transfer.share_id);
        if (!maker) return;
        share_downloads_detail::push(transfer, *maker);
        share_downloads_detail::mail(transfer, *maker);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[ShareDownloads] Nobody was told about download {}: {}", transfer.id, e.what());
    }
}

}
