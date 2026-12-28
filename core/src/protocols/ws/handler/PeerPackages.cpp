#include "protocols/ws/handler/PeerPackages.hpp"

#include "ops/Error.hpp"
#include "ops/Peers.hpp"
#include "peer/Links.hpp"
#include "peer/PackageLane.hpp"
#include "peer/Peer.hpp"
#include "protocols/packages/Front.hpp"
#include "protocols/packages/Home.hpp"
#include "protocols/ws/Envelope.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/core/handler_templates.hpp"
#include "share/Address.hpp"

#include <nlohmann/json.hpp>

#include <atomic>
#include <utility>

namespace vh::protocols::ws::handler {

namespace peer_packages_detail {

using nlohmann::json;

// Threads answering at once: for linked servers, and for visitors who came here for a linked server's package. Each has its
// own limits further in; this one holds whatever they send.
constexpr int kThreads = 64;
struct Threads {
    std::string_view busy;  // the code of a refusal
    std::atomic<int> count{0};
};
Threads forServers{vh::peer::package_lane::kBusy}, forVisitors{"conflict"}, forAddresses{"conflict"};

// Runs `work` on a thread of the link service, which joins them when it stops, and answers `msg` with what it returns or
// refuses with. `work` gets the answer to send early, when it goes on after it.
using Answer = std::function<void(json)>;
void answerLater(Threads& threads, const std::string_view command, json&& msg, const std::shared_ptr<Session>& session,
                 std::function<void(const json& payload, const Answer& answer)> work) {
    // Only what the answer echoes of the request is kept beside the payload.
    auto request = json{{"requestId", envelope::requestId(msg)}};
    auto place = std::shared_ptr<Threads>(&threads, [](Threads* t) { --t->count; });
    const bool room = ++threads.count <= kThreads;
    auto job = [command = std::string(command), request, payload = envelope::payloadOf(msg), session, work = std::move(work), place] {
        bool answered = false;
        try {
            work(payload, [&](json data) {
                answered = true;
                model::Response::SUCCESS(std::string(command), json(request), std::move(data))(session);
            });
        } catch (...) {
            if (answered) throw;
            core::respondWithCurrentError(std::string(command), json(request), session);
        }
    };
    if (!room)
        return model::Response(std::string(command), std::move(request), model::Status::ERROR,
                               json{{"code", threads.busy}}, "Too many at once. Try again in a moment.")(session);
    const auto links = vh::peer::linkService();
    if (!links || !links->transfers().spawn(std::move(job)))
        model::Response(std::string(command), std::move(request), model::Status::ERROR, json{{"code", "package_server_away"}},
                        "This server isn't connected to others right now")(session);
}

// The principal is the connection's: it can't be named by what is sent.
[[nodiscard]] std::shared_ptr<const vh::peer::Principal> linkedServer(const std::shared_ptr<Session>& session) {
    const auto& principal = session->peerPrincipal();
    if (!principal) throw ops::Denied("not a linked server's session");
    return principal;
}

}
namespace pp = peer_packages_detail;

nlohmann::json PeerPackages::set(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    if (!payload.is_object() || !payload.contains("peer") || !payload.at("peer").is_string()) throw ops::Invalid("peer is required (a string)");
    ops::peers::PackageChanges changes;
    if (const auto it = payload.find("serve_url"); it != payload.end()) {
        if (!it->is_null() && !it->is_string()) throw ops::Invalid("serve_url is an address or null");
        changes.serve_url = it->is_null() ? std::optional<std::string>{} : std::make_optional(it->get<std::string>());
    }
    if (const auto it = payload.find("send"); it != payload.end() && !it->is_null()) {
        if (!it->is_boolean()) throw ops::Invalid("send is true or false");
        changes.send = it->get<bool>();
    }
    return {{"peer", ops::peers::setPackages(session->user, payload.at("peer").get<std::string>(), changes)}};
}

nlohmann::json PeerPackages::offer(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    ops::peers::packageOfferReceived(session, payload);
    return {{"noted", true}};
}

void PeerPackages::visit(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forServers, vh::peer::package_lane::kVisit, std::move(msg), session,
                    [front = pp::linkedServer(session)](const nlohmann::json& payload, const pp::Answer& answer) {
                        answer(protocols::packages::home::visit(*front, payload));
                    });
}

void PeerPackages::fetch(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forServers, vh::peer::package_lane::kFetch, std::move(msg), session,
                    [front = pp::linkedServer(session)](const nlohmann::json& payload, const pp::Answer& answer) {
                        protocols::packages::home::fetch(*front, payload, answer);
                    });
}

void PeerPackages::checkAddress(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forAddresses, "share.address.check", std::move(msg), session, [session](const nlohmann::json& payload, const pp::Answer& answer) {
        if (!session || !session->user) throw ops::Denied("Links are made by people who are signed in");
        const auto via = payload.is_object() ? payload.find("via") : payload.end();
        const bool own = !payload.is_object() || via == payload.end() || via->is_null();
        if (!own && !via->is_string()) throw ops::Invalid("via is a server's node id or null");
        const auto check = share::address::check(own ? std::nullopt : std::make_optional(via->get<std::string>()));
        answer({{"state", share::address::to_string(check.state)}, {"origin", check.origin}, {"message", check.message}});
    });
}

Router::Handler PeerPackages::visitorCommand(const std::string& command, Router::RawPayloadHandler here) {
    return [command, here = core::makePayloadHandler(command, std::move(here))](nlohmann::json&& msg,
                                                                               const std::shared_ptr<Session>& session) mutable {
        const auto& payload = envelope::payloadOf(msg);
        const auto via = payload.find("via");
        if (via == payload.end() || via->is_null()) return here(std::move(msg), session);
        if (!via->is_string())
            return model::Response(std::string(command), std::move(msg), model::Status::ERROR, {{"code", "invalid"}},
                                   "via must be a string")(session);
        const protocols::packages::front::Visitor visitor{.address = session->recordedClientAddress(), .user_agent = session->userAgent};
        pp::answerLater(pp::forVisitors, command, std::move(msg), session,
                        [server = via->get<std::string>(), step = command.substr(command.rfind('.') + 1), visitor](
                            const nlohmann::json& asked, const pp::Answer& answer) {
                            answer(protocols::packages::front::ask(server, step, asked, visitor));
                        });
    };
}

}
