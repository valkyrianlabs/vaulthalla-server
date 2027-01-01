#include "ops/ProxyMirror.hpp"

#include "audit/Trail.hpp"
#include "config/Registry.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/peer/ProxyLink.hpp"
#include "ops/Error.hpp"
#include "ops/Peers.hpp"
#include "peer/Links.hpp"
#include "peer/Peer.hpp"
#include "peer/ProxyLinks.hpp"
#include "protocols/proxy/Front.hpp"
#include "rbac/identities/User.hpp"
#include "share/Traffic.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <future>
#include <map>
#include <set>

namespace vh::ops::proxy_mirror {

namespace proxy_mirror_detail {

using Query = db::query::peer::ProxyLink;
using Traffic = std::map<share::traffic::Party, uint64_t>;
namespace front = protocols::proxy::front;

void requireAdmin(const Actor& actor) {
    if (!actor || !actor->isSuperAdmin()) throw Denied("Only a super admin sees and ends what is shared through this server");
}

[[nodiscard]] uint64_t bytesOf(const Traffic& all, const std::string& node, const std::optional<std::string>& link = std::nullopt) {
    uint64_t sum = 0;
    for (auto it = all.lower_bound({node, link.value_or("")}); it != all.end() && it->first.node == node; ++it)
        if (!link || it->first.link == *link) sum += it->second;
        else break;
    return sum;
}

[[nodiscard]] nlohmann::json timeJson(const std::optional<std::time_t>& time) {
    return time ? nlohmann::json(static_cast<int64_t>(*time)) : nlohmann::json(nullptr);
}
[[nodiscard]] nlohmann::json some(const std::string& text) { return text.empty() ? nlohmann::json(nullptr) : nlohmann::json(text); }

}
namespace mirror_detail = proxy_mirror_detail;

Overview list(const Actor& actor) {
    mirror_detail::requireAdmin(actor);
    const auto now = std::chrono::system_clock::now();
    const auto meter = share::traffic::Meter::instance();
    const auto& rule = vh::config::Registry::get().sharing;
    const auto period = meter->since(now - vh::config::shareBandwidthHours(rule.max_share_bandwidth_period));
    const auto month = meter->since(now - std::chrono::hours(24 * 30));
    const auto volumeOf = [&](const std::string& node, const std::optional<std::string>& link = std::nullopt) {
        return Volume{.period = mirror_detail::bytesOf(period, node, link), .month = mirror_detail::bytesOf(month, node, link)};
    };

    Overview out{.period = rule.max_share_bandwidth_period, .quota = share::quota::standing(), .own = volumeOf("")};
    std::set<std::string> here;
    for (const auto& row : db::query::peer::Peers::listLive())
        if (row.proxy.serving() && here.insert(row.node_id).second)
            out.servers.push_back({.peer_id = row.id, .node_id = row.node_id, .name = row.name, .serving = true});
    // Links that were ended stay in sight, also of a server that nothing is handed out for now: they are ended for later as well.
    for (const auto& link : mirror_detail::Query::stopped()) {
        if (!here.insert(link.node_id).second) continue;
        const auto row = db::query::peer::Peers::latestByNodeId(link.node_id);
        out.servers.push_back({.peer_id = row && !row->revoked() ? row->id : 0, .node_id = link.node_id, .name = row ? row->name : link.node_id});
    }

    using Given = std::optional<std::vector<vh::peer::proxy_lane::LinkInfo>>;
    std::map<std::string, std::future<Given>> asked;
    const auto links = vh::peer::linkService();
    for (auto& server : out.servers) {
        server.connected = server.peer_id != 0 && links && links->connected(server.peer_id);
        // One that hangs doesn't hold up the others.
        if (server.serving) asked.emplace(server.node_id, std::async(std::launch::async, [id = server.peer_id] { return mirror_detail::front::links(id); }));
    }

    for (auto& server : out.servers) {
        const auto running = server.peer_id ? mirror_detail::front::runningLinks(server.peer_id) : std::map<std::string, unsigned>{};
        server.volume = volumeOf(server.node_id);
        std::map<std::string, std::size_t> at;
        const auto add = [&](const vh::peer::proxy_lane::LinkInfo& info) -> Link& {
            const auto [it, fresh] = at.try_emplace(info.id, server.links.size());
            if (fresh) {
                const auto n = running.find(info.id);
                server.links.push_back({.info = info, .running = n == running.end() ? 0 : n->second, .volume = volumeOf(server.node_id, info.id)});
            }
            return server.links[it->second];
        };
        const auto future = asked.find(server.node_id);
        const auto given = future == asked.end() ? Given{} : future->second.get();
        server.answered = given.has_value();
        if (given) {
            for (const auto& info : *given) {
                (void)add(info);
                vh::peer::proxy_links::seen(server.node_id, info);  // so that it can be ended before anybody came with it
            }
        }
        for (const auto& known : mirror_detail::Query::of(server.node_id)) {
            // The server that has it says that it is over or somewhere else.
            if (given && !at.contains(known.link.id) && !known.stopped_at) continue;
            auto& link = add(known.link);
            link.used_at = known.used_at;
            link.stopped_at = known.stopped_at;
            link.stopped_by = known.stopped_by;
        }
        for (const auto& [_, n] : running) server.running += n;
    }
    return out;
}

nlohmann::json toJson(const Overview& overview) {
    const auto with = [](nlohmann::json j, const Volume& volume) {
        j["period_bytes"] = volume.period;
        j["month_bytes"] = volume.month;
        return j;
    };
    auto servers = nlohmann::json::array();
    for (const auto& server : overview.servers) {
        auto links = nlohmann::json::array();
        for (const auto& link : server.links)
            links.push_back(with({{"id", link.info.id}, {"kind", link.info.kind}, {"name", mirror_detail::some(link.info.name)},
                                  {"address", link.info.address}, {"expires_at", mirror_detail::timeJson(link.info.expires_at)},
                                  {"used_at", mirror_detail::timeJson(link.used_at)}, {"running", link.running},
                                  {"stopped_at", mirror_detail::timeJson(link.stopped_at)}, {"stopped_by", mirror_detail::some(link.stopped_by)}},
                                 link.volume));
        servers.push_back(with({{"peer", server.peer_id ? nlohmann::json(server.peer_id) : nlohmann::json(nullptr)}, {"node_id", server.node_id},
                                {"name", server.name}, {"connected", server.connected}, {"serving", server.serving}, {"answered", server.answered},
                                {"running", server.running}, {"links", std::move(links)}},
                               server.volume));
    }
    const auto& quota = overview.quota;
    return {{"period", overview.period},
            {"quota", quota ? nlohmann::json{{"volume", quota->volume}, {"used", quota->used}, {"reserved", quota->reserved}, {"left", quota->left()}}
                            : nlohmann::json(nullptr)},
            {"servers", std::move(servers)}, {"own", with(nlohmann::json::object(), overview.own)}};
}

void setStopped(const Actor& actor, const std::string& server, const std::string& linkId, const bool stopped) {
    mirror_detail::requireAdmin(actor);
    if (!vh::peer::proxy_lane::isLinkId(linkId)) throw Invalid("link_id is the id of a link, as in the list");
    auto row = db::query::peer::Peers::latestByNodeId(server);
    if (!row) row = peers::resolveRef(server);
    const bool was = vh::peer::proxy_links::stopped(row->node_id, linkId);
    if (!vh::peer::proxy_links::setStopped(row->node_id, linkId, stopped ? std::make_optional(actor->name()) : std::nullopt))
        throw NotFound("No such link of " + row->name + " has been here");
    if (!row->revoked()) {
        if (stopped) mirror_detail::front::cancelLink(row->id, linkId);
        if (const auto links = vh::peer::linkService()) links->offerProxy(row->id);
    }
    if (was == stopped) return;
    audit::record({.action = stopped ? "proxy.link.stop" : "proxy.link.allow", .actor_id = actor->id, .actor = actor->name(),
                   .details = {{"peer", row->id}, {"node_id", row->node_id}, {"link", linkId}}},
                  "[Proxy Mirror] " + actor->name() + (stopped ? " ended link " : " allowed link ") + linkId + " of linked server " +
                      std::to_string(row->id) + (stopped ? " here" : " again"));
}

}
