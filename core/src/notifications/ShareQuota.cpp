#include "notifications/ShareQuota.hpp"

#include "audit/Trail.hpp"
#include "auth/session/Manager.hpp"
#include "config/Registry.hpp"
#include "email/templates/OperatorTemplates.hpp"
#include "log/Registry.hpp"
#include "notifications/OperatorNotification.hpp"
#include "notifications/OperatorNotificationBus.hpp"
#include "peer/Peer.hpp"
#include "protocols/ws/Session.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "share/Address.hpp"
#include "units/Size.hpp"

#include <nlohmann/json.hpp>

#include <array>
#include <chrono>
#include <ctime>
#include <exception>
#include <map>
#include <mutex>
#include <optional>
#include <unistd.h>
#include <utility>

namespace vh::notifications::share_quota {

namespace share_quota_detail {

using Clock = std::chrono::steady_clock;
using units::sizeText;

struct Told {
    std::mutex mutex;
    std::map<std::string, Clock::time_point> links;       // when its refusal was last told, by link
    std::array<std::optional<Clock::time_point>, 2> level;  // 80 %, 100 %
};
[[nodiscard]] Told& told() {
    static auto& value = *new Told;
    return value;
}

[[nodiscard]] std::string instance() {
    char host[256]{};
    return ::gethostname(host, sizeof(host) - 1) == 0 && host[0] != '\0' ? host : "vaulthalla";
}

// To every super admin who is signed in, and by email.
void tell(const std::string& kind, nlohmann::json data, const std::string& title, const std::string& summary, const std::string& advice) {
    data["kind"] = kind;
    if (const auto& sessions = runtime::Deps::get().sessionManager) {
        const nlohmann::json event{{"command", "share.quota.noticed"}, {"data", std::move(data)}};
        for (const auto& [_, s] : sessions->getActive())
            if (s && !s->closing() && s->user && s->user->isSuperAdmin()) s->pushEvent(event);
    }
    const auto& cfg = config::Registry::get();
    if (!cfg.operator_emails.enabled || !cfg.email.enabled) return;
    email::templates::AccountSecurityEmailContext ctx{.instance = instance(), .title = title, .summary = summary, .severity = "warning",
                                                      .occurredAt = static_cast<std::uint64_t>(std::time(nullptr)), .facts = {}, .advice = advice,
                                                      .baseUrl = share::address::console()};
    ctx.heading = "Vaulthalla share links";
    if (!OperatorNotificationBus::instance().enqueue({.eventKey = "share.quota." + kind, .eventType = "sharing", .severity = ctx.severity,
                                                      .recipientGroup = "alerts", .explicitRecipients = {}, .fingerprint = "share-quota:" + kind,
                                                      .rendered = email::templates::renderAccountSecurityEmail(ctx),
                                                      .tags = {{"event_type", "sharing"}, {"severity", ctx.severity}}}))
        log::Registry::runtime()->warn("[ShareQuota] An email ('{}') was dropped: the queue is full", title);
}

constexpr auto kAdvice = "Let more through, or switch the quota off, under Settings, Sharing (sharing.max_share_bandwidth_volume). What goes through "
                         "is listed under Linked servers.";

}
namespace detail = share_quota_detail;

void refused(const peer::Record& home, const std::string& linkId, const share::quota::Shortage& why) noexcept {
    try {
        const auto what = std::string(why.upload ? "Upload" : "Download") + " of " + detail::sizeText(why.needs);
        const auto left = detail::sizeText(why.left) + " of " + detail::sizeText(why.volume) + " " + std::string(share::quota::per(why.period)) + " left";
        audit::record({.action = "proxy.quota.refused", .outcome = audit::Outcome::Denied,
                       .details = {{"peer", home.id}, {"node_id", home.node_id}, {"link", linkId}, {"upload", why.upload}, {"needs", why.needs},
                                   {"left", why.left}, {"volume", why.volume}, {"period", why.period}, {"reference", why.reference}}},
                      fmt::format("[Proxy Mirror] {} refused, link {} of linked server {} ('{}'): {}. Reference {}", what, linkId, home.node_id,
                                  home.name, left, why.reference));
        {
            auto& told = detail::told();
            std::scoped_lock lock(told.mutex);
            const auto now = detail::Clock::now();
            std::erase_if(told.links, [&](const auto& one) { return now - one.second > std::chrono::hours(1); });
            if (!told.links.emplace(linkId, now).second) return;
        }
        detail::tell("refused",
                     {{"peer", home.id}, {"server", home.name}, {"link_id", linkId}, {"upload", why.upload}, {"needs", why.needs}, {"left", why.left},
                      {"volume", why.volume}, {"period", why.period}, {"room", why.room ? nlohmann::json(static_cast<int64_t>(*why.room)) : nlohmann::json(nullptr)},
                      {"reference", why.reference}},
                     "The share quota has no room left for a link of " + home.name,
                     what + " refused, " + left + ". Reference: " + why.reference + ".", detail::kAdvice);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[ShareQuota] Nobody was told that something of link {} was refused: {}", linkId, e.what());
    }
}

void watch() noexcept {
    try {
        const auto now = share::quota::standing();
        if (!now) return;
        const auto taken = now->volume - now->left();
        const bool full = now->left() == 0;
        if (!full && taken < now->volume / 5 * 4) return;
        {
            auto& told = detail::told();
            std::scoped_lock lock(told.mutex);
            const auto at = detail::Clock::now();
            const auto recently = [&](const std::optional<detail::Clock::time_point>& when) {
                return when && at - *when < config::shareBandwidthHours(now->period);
            };
            if (recently(told.level[full ? 1 : 0]) || (!full && recently(told.level[1]))) return;
            told.level[full ? 1 : 0] = at;
        }
        const auto of = detail::sizeText(now->volume) + " " + std::string(share::quota::per(now->period));
        detail::tell(full ? "full" : "filling", {{"left", now->left()}, {"volume", now->volume}, {"period", now->period}},
                     full ? "The share quota is used up" : "The share quota is four fifths used up",
                     full ? "Links and gifts have taken " + of + ". Nothing more is handed out for linked servers until there is room again; this server's own links go on."
                          : detail::sizeText(now->left()) + " of " + of + " left for links and gifts.",
                     detail::kAdvice);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[ShareQuota] Could not look at the quota: {}", e.what());
    }
}

void forgetForTesting() {
    auto& told = detail::told();
    std::scoped_lock lock(told.mutex);
    told.links.clear();
    told.level = {};
}

}
