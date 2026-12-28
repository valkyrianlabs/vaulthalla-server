#pragma once

#include "peer/Peer.hpp"
#include "protocols/ws/Fwd.hpp"
#include "protocols/ws/Router.hpp"

#include <nlohmann/json_fwd.hpp>

#include <memory>
#include <string>

// Proxy Mirror (design/sharing/proxy-mirror.md): the switches of a linked server, the three messages between the two
// (peer.proxy.*), and a visitor's questions about a link or a package that lies on a linked server.
namespace vh::protocols::ws::handler {

struct PeerProxy {
    // `serve` and `allow` of a request: peer.proxy.set, and linking a server (`proxy`).
    [[nodiscard]] static vh::peer::ProxySwitches switchesFrom(const nlohmann::json& payload);
    // peer.proxy.set: the two switches of a linked server.
    static nlohmann::json set(const nlohmann::json& payload, const std::shared_ptr<Session>& session);

    // peer.proxy.list and peer.proxy.stop: what goes through this server for linked ones, for its admins. The first asks those for
    // the names, on a thread of its own.
    static void list(nlohmann::json&& msg, const std::shared_ptr<Session>& session);
    static nlohmann::json stop(const nlohmann::json& payload, const std::shared_ptr<Session>& session);

    // share.through.room: what the quota of a linked server leaves for a link given to it, for whoever is about to. Asks it.
    static void room(nlohmann::json&& msg, const std::shared_ptr<Session>& session);
    // peer.proxy.refused, peer.proxy.room: what the two servers say to each other about that quota (share/Quota.hpp).
    static nlohmann::json refused(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
    static nlohmann::json roomHere(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
    // peer.proxy.links
    static nlohmann::json links(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
    // peer.proxy.offer
    static nlohmann::json offer(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
    // peer.proxy.visit and peer.proxy.fetch: answered from a thread of their own. They read a database, send emails and
    // open files, which the link's websocket must not wait for.
    static void visit(nlohmann::json&& msg, const std::shared_ptr<Session>& session);
    static void fetch(nlohmann::json&& msg, const std::shared_ptr<Session>& session);

    // share.address.check: asks the address over the internet, which takes as long as it takes.
    static void checkAddress(nlohmann::json&& msg, const std::shared_ptr<Session>& session);
    // share.address.suggestions
    static nlohmann::json suggestAddresses(const std::shared_ptr<Session>& session);

    // package.public.<step> for a package that is at a linked server when the payload names one (`via`), else `here`.
    [[nodiscard]] static Router::Handler visitorCommand(const std::string& command, Router::RawPayloadHandler here);
    // The same for the share page's share.session.open and share.email.challenge.*: the session is the visitor's from then on.
    [[nodiscard]] static Router::Handler enterCommand(const std::string& command, Router::RawPayloadHandler here);
    // fs.list and fs.metadata: of a visitor who is in at a linked server, else `here`.
    [[nodiscard]] static Router::Handler listCommand(const std::string& command, Router::RawPayloadHandler here);
};

}
