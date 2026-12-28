#include "notifications/ShareDownloads.hpp"

#include "auth/identity/Gate.hpp"
#include "auth/session/Manager.hpp"
#include "config/Registry.hpp"
#include "db/query/share/Link.hpp"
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
#include "share/Link.hpp"
#include "share/Quota.hpp"
#include "share/Transfers.hpp"
#include "storage/Manager.hpp"
#include "units/Size.hpp"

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

void push(const nlohmann::json& event, const uint32_t vaultId, const uint32_t userId) {
    const auto& manager = runtime::Deps::get().sessionManager;
    const auto& storage = runtime::Deps::get().storageManager;
    const auto vault = storage ? storage->getVault(vaultId) : nullptr;
    if (!manager || !vault) return;
    for (const auto& s : manager->getSessionsByUserId(userId)) {
        if (!s || s->closing() || s->isShareSession() || !s->user || s->user->id != userId) continue;
        try {
            if (auth::identity::pushesTo(s, *vault)) s->pushEvent(event);
        } catch (const std::exception& e) {
            log::Registry::ws()->debug("[ShareDownloads] push to a session failed: {}", e.what());
        }
    }
}

[[nodiscard]] std::optional<std::string> addressOf(const uint32_t userId) {
    const auto& cfg = config::Registry::get();
    if (!cfg.operator_emails.enabled || !cfg.email.enabled) return std::nullopt;
    const auto user = identities::manager().user(userId);
    const auto address = user ? user->email() : std::nullopt;
    return address && !address->empty() ? address : std::nullopt;
}

void mail(const share::Transfer& t, const uint32_t userId) {
    const auto address = addressOf(userId);
    if (!address) return;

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
        share_downloads_detail::push({{"command", "share.transfer.noticed"}, {"data", {{"notice", protocols::ws::handler::share::Transfers::noticeJson(transfer)}}}},
                                     transfer.vault_id, *maker);
        share_downloads_detail::mail(transfer, *maker);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[ShareDownloads] Nobody was told about download {}: {}", transfer.id, e.what());
    }
}

void refused(const std::string& shareId, const std::string& server, const share::transfers::Refusal& refusal) {
    const bool worthTelling = db::query::share::Transfer::refused(shareId, refusal);
    const auto link = db::query::share::Link::get(shareId);
    const auto maker = db::query::share::Transfer::makerOf(shareId);
    if (!worthTelling || !link || !maker) return;
    const auto name = link->name.value_or(link->public_label.value_or(link->root_path));
    const bool package = link->target_type == share::TargetType::Package;
    share_downloads_detail::push({{"command", "share.download.refused"},
                                  {"data", {{"share_id", shareId}, {"share_name", name}, {"package", package}, {"vault_id", link->vault_id},
                                            {"server", server}, {"refused", share::transfers::toJson(refusal)}}}},
                                 link->vault_id, *maker);
    const auto address = share_downloads_detail::addressOf(*maker);
    if (!address) return;
    using units::sizeText;
    const auto left = sizeText(refusal.left) + " of " + sizeText(refusal.volume) + " " + std::string(share::quota::per(refusal.period));
    email::templates::AccountSecurityEmailContext ctx{
        .instance = share_downloads_detail::instance(),
        .title = std::string(refusal.upload ? "An upload was refused: " : "A download was refused: ") + name,
        .summary = "It needs " + sizeText(refusal.needs) + ", and " + server + ", which hands out this link, has " + left + " left for links.",
        .severity = "warning",
        .occurredAt = static_cast<std::uint64_t>(refusal.at),
        .facts = {{"Reference", refusal.reference}},
        .advice = std::string(refusal.room ? "The link still works, and there will be room again later. " : "With that limit it can never start. ") +
                  "Whoever runs " + server + " can raise the limit (sharing.max_share_bandwidth_volume), or you let the link open at another address.",
        .baseUrl = share::address::console()};
    ctx.heading = package ? "Vaulthalla gifts" : "Vaulthalla share links";
    if (!OperatorNotificationBus::instance().enqueue({.eventKey = "share.download.refused", .eventType = "sharing", .severity = ctx.severity,
                                                      .recipientGroup = "account", .explicitRecipients = {*address},
                                                      .fingerprint = "share-refused:" + shareId, .rendered = email::templates::renderAccountSecurityEmail(ctx),
                                                      .tags = {{"event_type", "sharing"}, {"severity", ctx.severity}}}))
        log::Registry::runtime()->warn("[ShareDownloads] An email about link {} was dropped: the queue is full", shareId);
}

}
