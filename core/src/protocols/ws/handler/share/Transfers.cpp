#include "protocols/ws/handler/share/Transfers.hpp"

#include "auth/identity/Gate.hpp"
#include "db/query/share/Link.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/RequestErrors.hpp"
#include "rbac/Actor.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "share/Link.hpp"
#include "share/Manager.hpp"
#include "share/Packages.hpp"
#include "share/Transfers.hpp"
#include "storage/Manager.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <ctime>

namespace vh::protocols::ws::handler::share {

namespace transfers_handler_detail {

[[nodiscard]] const std::shared_ptr<vh::rbac::identities::User>& userOf(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("Downloads are shown to whoever is signed in");
    return session->user;
}

[[nodiscard]] unsigned limitOf(const json& payload) {
    const auto it = payload.find("limit");
    return it == payload.end() || it->is_null() ? 100U : std::clamp(it->get<unsigned>(), 1U, 500U);
}

}
namespace transfers_detail = transfers_handler_detail;

json Transfers::list(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto& user = transfers_detail::userOf(session);
    const auto id = payload.at("share_id").get<std::string>();
    // Whoever may see the link: a package's own rules, or a share link's.
    const auto link = db::query::share::Link::get(id);
    if (!link) throw ops::NotFound("Share link not found");
    if (link->target_type == vh::share::TargetType::Package) (void)vh::share::packages::get(user, id);
    else (void)vh::share::Manager().getLinkForManagement(vh::rbac::Actor::human(user), id);
    auto out = json::array();
    for (const auto& t : vh::share::transfers::Tracker::instance()->ofLink(id, transfers_detail::limitOf(payload))) out.push_back(t.toJson());
    return {{"transfers", std::move(out)}, {"notify", link->notify}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Transfers::notices(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto& user = transfers_detail::userOf(session);
    const auto now = std::time(nullptr);   // before the question: what is told meanwhile comes next time
    const auto since = static_cast<std::time_t>(payload.at("since").get<int64_t>());
    const auto& storage = runtime::Deps::get().storageManager;
    auto out = json::array();
    for (const auto& t : vh::share::transfers::Tracker::instance()->noticesFor(user->id, since, transfers_detail::limitOf(payload))) {
        const auto vault = storage ? storage->getVault(t.vault_id) : nullptr;
        if (vault && auth::identity::pushesTo(session, *vault)) out.push_back(noticeJson(t));
    }
    return {{"notices", std::move(out)}, {"now", static_cast<int64_t>(now)}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Transfers::noticeJson(const vh::share::Transfer& t) {
    return {{"id", t.id},
            {"kind", vh::share::to_string(t.notice.value_or(t.state))},
            {"at", static_cast<int64_t>(t.noticed_at.value_or(t.moved_at))},
            {"share_id", t.share_id},
            {"share_name", t.link_name},
            {"package", t.package},
            {"vault_id", t.vault_id},
            {"transfer", t.toJson()}};
}

}
