#include "share/Through.hpp"

#include "config/Registry.hpp"
#include "db/query/peer/Peer.hpp"
#include "ops/Error.hpp"
#include "peer/Keys.hpp"
#include "peer/Links.hpp"
#include "peer/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "share/Link.hpp"
#include "share/Packages.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>

namespace vh::share::through {

namespace through_detail {

void trouble(Server& server, const std::string_view problem, std::string message) {
    server.problem = problem;
    server.message = std::move(message);
}

[[nodiscard]] Reach reachFromLinks(const uint32_t peerId) {
    const auto links = vh::peer::linkService();
    if (!links) return Reach::Away;
    const auto health = links->health(peerId);
    if (!health.connected) return Reach::Away;
    return std::ranges::find(health.features, vh::peer::kFeatureProxyMirror) == health.features.end() ? Reach::Outdated : Reach::Ready;
}

ReachOf& reachHook() {
    static ReachOf hook = reachFromLinks;
    return hook;
}

[[nodiscard]] Server from(const vh::peer::Record& row) {
    Server out{.node_id = row.node_id, .peer_id = row.id, .name = row.name, .addresses = row.proxy.addresses,
               .stopped = row.proxy.stopped};
    const auto& proxy = row.proxy;
    if (row.revoked() || row.api_only) {
        trouble(out, kUnlinked, "This server isn't linked with " + row.name + " any more, so the link doesn't open there.");
        return out;
    }
    const auto reach = reachHook()(row.id);
    if (reach == Reach::Outdated)
        trouble(out, kUpdate, row.name + " has an older version of Vaulthalla, which can't hand out links of this server. Update it first.");
    else if (!proxy.allowed())
        trouble(out, kOff, proxy.peer_serves.value_or(false)
                               ? row.name + " offers to hand out this server's links. A super admin can allow it under Linked servers."
                               : row.name + " may not hand out this server's links. A super admin can allow it under Linked servers.");
    else if (!proxy.peer_serves)
        trouble(out, kAsked, "An admin of " + row.name + " hasn't answered yet. The question is under Linked servers there.");
    else if (!*proxy.peer_serves)
        trouble(out, kDeclined, row.name + " doesn't hand out this server's links. An admin of it can switch it on under Linked servers.");
    else if (proxy.addresses.empty())
        trouble(out, kNoAddress, row.name + " has no public address. An admin of it can add one under Settings, Sharing.");
    else if (reach == Reach::Away)
        trouble(out, kAway, row.name + " isn't connected to this server right now. Links through it open again as soon as it is.");
    return out;
}

[[nodiscard]] std::string hostOf(const std::string& address) { return address.substr(address.find("//") + 2); }

[[nodiscard]] bool endedAt(const Server& where, const std::string& linkId) { return std::ranges::find(where.stopped, linkId) != where.stopped.end(); }
[[nodiscard]] std::string endedText(const std::string& name) {
    return "An admin of " + name + " has ended this link there, so it doesn't open. Let it open at another server, or ask them.";
}

[[nodiscard]] std::string deniedText(const std::string& name) {
    return "Sharing files of this vault through " + name + " takes the permission \"Share through a linked server\". Ask an admin.";
}

}
namespace detail = through_detail;

void setReachForTesting(ReachOf reach) { detail::reachHook() = reach ? std::move(reach) : detail::reachFromLinks; }

Server thisServer() {
    return {.node_id = {}, .name = vh::peer::keys::serverName(), .addresses = config::Registry::get().sharing.public_urls};
}

Server server(const std::string& nodeId) {
    if (const auto row = db::query::peer::Peers::latestByNodeId(nodeId)) return detail::from(*row);
    Server out{.node_id = nodeId, .name = nodeId};
    detail::trouble(out, kUnlinked, "This server doesn't know the linked server the link was given to any more, so it doesn't open there.");
    return out;
}

std::vector<Option> options(const UserPtr& user, const std::optional<uint32_t> vaultId) {
    if (!user) throw ops::Denied("Links are made by people who are signed in");
    const bool admin = user->isSuperAdmin();
    std::vector<Option> out{Option{thisServer()}};
    if (admin && out.front().addresses.empty()) out.front().fix = "add_address";
    std::optional<bool> may;
    for (const auto& row : db::query::peer::Peers::listLive()) {
        if (row.api_only || (!row.proxy.allowed() && !admin)) continue;
        Option option{detail::from(row)};
        if (option.takesLinks() && vaultId) {
            if (!may) may = packages::maySendThrough(user, *vaultId);
            if (!*may) detail::trouble(option, kDenied, detail::deniedText(row.name));
        }
        if (admin && option.problem == kOff) option.fix = "allow";
        out.push_back(std::move(option));
    }
    return out;
}

nlohmann::json toJson(const Option& o) {
    const auto some = [](const std::string& text) { return text.empty() ? nlohmann::json(nullptr) : nlohmann::json(text); };
    return {{"node_id", o.node_id}, {"name", o.name}, {"peer", o.peer_id ? nlohmann::json(o.peer_id) : nlohmann::json(nullptr)},
            {"addresses", o.addresses}, {"problem", some(o.problem)}, {"message", some(o.message)}, {"fix", some(o.fix)}};
}

Place pick(const UserPtr& user, const uint32_t vaultId, const Place& wanted, const std::string& linkId) {
    if (wanted.server) packages::requireMaySendThrough(user, vaultId);
    const auto where = wanted.server ? server(*wanted.server) : thisServer();
    if (!where.takesLinks()) throw ops::Refused("proxy_unavailable", where.message);
    // Before anything is changed: moving a link ends the address it has now.
    if (wanted.server && detail::endedAt(where, linkId)) throw ops::Refused("proxy_unavailable", detail::endedText(where.name));
    if (!wanted.address)
        return {.server = wanted.server, .address = where.addresses.empty() ? std::nullopt : std::make_optional(where.addresses.front())};
    if (std::ranges::find(where.addresses, *wanted.address) == where.addresses.end())
        throw ops::Invalid(*wanted.address + " is not an address of " + where.name);
    return wanted;
}

std::optional<Place> placeFrom(const nlohmann::json& payload) {
    const auto it = payload.find("through");
    if (it == payload.end() || it->is_null()) return std::nullopt;
    if (!it->is_object()) throw ops::Invalid("through is {node_id, address}");
    const auto text = [&](const char* field) -> std::optional<std::string> {
        const auto value = it->find(field);
        if (value == it->end() || value->is_null()) return std::nullopt;
        if (!value->is_string()) throw ops::Invalid(std::string("through.") + field + " must be a string");
        return value->get<std::string>();
    };
    return Place{.server = text("node_id"), .address = text("address")};
}

Standing standing(const Place& place, const Link& link) {
    Servers known;
    return standing(place, link, known);
}

Standing standing(const Place& place, const Link& link, Servers& known) {
    const auto id = place.server.value_or("");
    auto found = known.find(id);
    if (found == known.end()) found = known.emplace(id, place.server ? server(*place.server) : thisServer()).first;
    const auto& where = found->second;
    Standing out{.place = place, .name = where.name,
                 .address = place.address ? place.address : where.addresses.empty() ? std::nullopt : std::make_optional(where.addresses.front()),
                 .problem = where.problem, .message = where.message};
    if (!out.problem.empty() && out.problem != kAway) return out;
    if (place.server && detail::endedAt(where, link.id)) {
        out.problem = kStopped;
        out.message = detail::endedText(where.name);
    } else if (place.server && !packages::mayStillGoThrough(link)) {
        out.problem = kDenied;
        out.message = "Its sender may not share files of this vault through " + where.name + " any more, so the link doesn't open there. "
                      "Move it to this server, or ask an admin.";
    } else if (place.address && std::ranges::find(where.addresses, *place.address) == where.addresses.end()) {
        out.problem = kAddressGone;
        out.message = detail::hostOf(*place.address) + " isn't a public address of " + where.name +
                      " any more, so the link may not open. Move it to another address.";
    }
    return out;
}

nlohmann::json toJson(const Standing& s) {
    const auto some = [](const std::string& text) { return text.empty() ? nlohmann::json(nullptr) : nlohmann::json(text); };
    return {{"node_id", s.place.server}, {"name", s.name}, {"address", s.address}, {"problem", some(s.problem)}, {"message", some(s.message)}};
}

}
