#pragma once

#include "protocols/ws/Fwd.hpp"
#include "protocols/ws/Router.hpp"

#include <nlohmann/json_fwd.hpp>

#include <memory>
#include <string>

// Packages a linked server hands out (design/sharing/linked-delivery.md): the management command, the three messages
// between the servers (peer.package.*), and a visitor's questions about a package that lies on a linked server.
namespace vh::protocols::ws::handler {

struct PeerPackages {
    // peer.packages.set: the two switches of a linked server.
    static nlohmann::json set(const nlohmann::json& payload, const std::shared_ptr<Session>& session);

    // peer.package.offer
    static nlohmann::json offer(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
    // peer.package.visit and peer.package.fetch: answered from a thread of their own. They read a database, send emails and
    // open files, which the link's websocket must not wait for.
    static void visit(nlohmann::json&& msg, const std::shared_ptr<Session>& session);
    static void fetch(nlohmann::json&& msg, const std::shared_ptr<Session>& session);

    // share.address.check: asks the address over the internet, which takes as long as it takes.
    static void checkAddress(nlohmann::json&& msg, const std::shared_ptr<Session>& session);

    // package.public.<step> for a package that is at a linked server when the payload names one (`via`), else `here`.
    [[nodiscard]] static Router::Handler visitorCommand(const std::string& command, Router::RawPayloadHandler here);
};

}
