#include "protocols/ws/handler/PeerProxy.hpp"

#include "ops/Error.hpp"
#include "ops/Peers.hpp"
#include "ops/ProxyMirror.hpp"
#include "peer/Links.hpp"
#include "peer/ProxyLane.hpp"
#include "peer/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/proxy/Front.hpp"
#include "protocols/proxy/Home.hpp"
#include "protocols/ws/Envelope.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/core/handler_templates.hpp"
#include "share/Address.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <utility>

namespace vh::protocols::ws::handler {

namespace peer_proxy_detail {

using nlohmann::json;

// Threads answering at once: for linked servers, and for visitors who came here for a linked server's package. Each has its
// own limits further in; this one holds whatever they send.
constexpr int kThreads = 64;
struct Threads {
    std::string_view busy;  // the code of a refusal
    std::atomic<int> count{0};
};
Threads forServers{vh::peer::proxy_lane::kBusy}, forVisitors{"conflict"}, forAddresses{"conflict"}, forAdmins{"conflict"};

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
        } catch (const protocols::proxy::front::SessionOver&) {
            // As a visitor of this server is told: the page opens the link again.
            session->clearShareSession();
            model::Response::UNAUTHORIZED(std::string(command), json(request))(session);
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
        model::Response(std::string(command), std::move(request), model::Status::ERROR, json{{"code", "proxy_away"}},
                        "This server isn't connected to others right now")(session);
}

// The principal is the connection's: it can't be named by what is sent.
[[nodiscard]] std::shared_ptr<const vh::peer::Principal> linkedServer(const std::shared_ptr<Session>& session) {
    const auto& principal = session->peerPrincipal();
    if (!principal) throw ops::Denied("not a linked server's session");
    return principal;
}

}
namespace pp = peer_proxy_detail;

vh::peer::ProxySwitches PeerProxy::switchesFrom(const nlohmann::json& payload) {
    const auto flag = [&](const char* field) -> std::optional<bool> {
        const auto it = payload.find(field);
        if (it == payload.end() || it->is_null()) return std::nullopt;
        if (!it->is_boolean()) throw ops::Invalid(std::string(field) + " is true or false");
        return it->get<bool>();
    };
    std::optional<uint64_t> speed;
    if (const auto it = payload.find("speed"); it != payload.end() && !it->is_null()) {
        if (!it->is_number_integer() || it->get<int64_t>() < 0) throw ops::Invalid("speed is a number of bytes a second, 0 for no limit");
        speed = it->get<uint64_t>();
    }
    return {.serve = flag("serve"), .allow = flag("allow"), .speed = speed};
}

nlohmann::json PeerProxy::set(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    if (!payload.is_object() || !payload.contains("peer") || !payload.at("peer").is_string()) throw ops::Invalid("peer is required (a string)");
    return {{"peer", ops::peers::setProxy(session->user, payload.at("peer").get<std::string>(), switchesFrom(payload))}};
}

nlohmann::json PeerProxy::offer(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    ops::peers::proxyOfferReceived(session, payload);
    return {{"noted", true}};
}

void PeerProxy::list(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forAdmins, "peer.proxy.list", std::move(msg), session, [session](const nlohmann::json&, const pp::Answer& answer) {
        answer(ops::proxy_mirror::toJson(ops::proxy_mirror::list(session->user)));
    });
}

nlohmann::json PeerProxy::stop(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    const auto text = [&](const char* field) {
        const auto it = payload.find(field);
        if (it == payload.end() || !it->is_string()) throw ops::Invalid(std::string(field) + " is required (a string)");
        return it->get<std::string>();
    };
    const auto stopped = payload.find("stopped");
    if (stopped == payload.end() || !stopped->is_boolean()) throw ops::Invalid("stopped is true or false");
    ops::proxy_mirror::setStopped(session->user, text("server"), text("link_id"), stopped->get<bool>());
    return {{"stopped", *stopped}};
}

nlohmann::json PeerProxy::refused(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    return protocols::proxy::home::refused(*pp::linkedServer(session), payload);
}
nlohmann::json PeerProxy::roomHere(const nlohmann::json&, const std::shared_ptr<Session>& session) {
    return protocols::proxy::front::room(*pp::linkedServer(session));
}

void PeerProxy::room(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forAddresses, "share.through.room", std::move(msg), session, [session](const nlohmann::json& payload, const pp::Answer& answer) {
        if (!session || !session->user) throw ops::Denied("Links are made by people who are signed in");
        const auto node = payload.is_object() && payload.contains("node_id") && payload.at("node_id").is_string() ? payload.at("node_id").get<std::string>() : "";
        if (node.empty()) throw ops::Invalid("node_id is required (a string)");
        answer(share::through::room(node));
    });
}

nlohmann::json PeerProxy::links(const nlohmann::json&, const std::shared_ptr<Session>& session) {
    return protocols::proxy::home::links(*pp::linkedServer(session));
}

void PeerProxy::visit(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forServers, vh::peer::proxy_lane::kVisit, std::move(msg), session,
                    [front = pp::linkedServer(session)](const nlohmann::json& payload, const pp::Answer& answer) {
                        answer(protocols::proxy::home::visit(*front, payload));
                    });
}

void PeerProxy::fetch(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forServers, vh::peer::proxy_lane::kFetch, std::move(msg), session,
                    [front = pp::linkedServer(session)](const nlohmann::json& payload, const pp::Answer& answer) {
                        protocols::proxy::home::fetch(*front, payload, answer);
                    });
}

void PeerProxy::checkAddress(nlohmann::json&& msg, const std::shared_ptr<Session>& session) {
    pp::answerLater(pp::forAddresses, "share.address.check", std::move(msg), session, [session](const nlohmann::json& payload, const pp::Answer& answer) {
        if (!session || !session->user) throw ops::Denied("Links are made by people who are signed in");
        auto place = payload.is_object() ? share::through::placeFrom({{"through", payload}}).value_or(share::through::Place{}) : share::through::Place{};
        if (place.address) {
            place.address = vh::peer::proxy_lane::publicAddress(*place.address);
            if (!place.address) throw ops::Invalid("Use an address like https://files.example.com, with nothing behind it");
            // An address nobody has added yet is only looked at for those who may add it.
            const auto known = place.server ? share::through::server(*place.server).addresses : share::through::thisServer().addresses;
            if (std::ranges::find(known, *place.address) == known.end() && (place.server || !session->user->isSuperAdmin()))
                throw ops::Invalid(*place.address + " is not an address of that server");
        }
        const auto check = share::address::check(place);
        answer({{"state", share::address::to_string(check.state)}, {"origin", check.origin}, {"message", check.message}});
    });
}

nlohmann::json PeerProxy::suggestAddresses(const std::shared_ptr<Session>& session) {
    if (!session || !session->user || !session->user->isSuperAdmin()) throw ops::Denied("Only a super admin adds public addresses");
    return {{"addresses", share::address::suggestions()}};
}

Router::Handler PeerProxy::enterCommand(const std::string& command, Router::RawPayloadHandler here) {
    return [command, here = core::makePayloadHandler(command, std::move(here))](nlohmann::json&& msg,
                                                                               const std::shared_ptr<Session>& session) mutable {
        const auto& payload = envelope::payloadOf(msg);
        const auto via = payload.find("via");
        if (via == payload.end() || via->is_null()) return here(std::move(msg), session);
        if (!via->is_string())
            return model::Response(std::string(command), std::move(msg), model::Status::ERROR, {{"code", "invalid"}},
                                   "via must be a string")(session);
        const std::string step = command == "share.session.open" ? "open" : command.ends_with(".start") ? "code" : "confirm";
        pp::answerLater(pp::forVisitors, command, std::move(msg), session,
                        [server = via->get<std::string>(), step, session](const nlohmann::json& asked, const pp::Answer& answer) {
                            answer(protocols::proxy::front::enter(server, step, asked, session));
                        });
    };
}

Router::Handler PeerProxy::listCommand(const std::string& command, Router::RawPayloadHandler here) {
    return [command, here = core::makePayloadHandler(command, std::move(here))](nlohmann::json&& msg,
                                                                               const std::shared_ptr<Session>& session) mutable {
        const auto through = session->through();
        if (!through || !session->isShareMode()) return here(std::move(msg), session);
        const protocols::proxy::front::Visitor visitor{.address = session->recordedClientAddress(), .user_agent = session->userAgent};
        pp::answerLater(pp::forVisitors, command, std::move(msg), session,
                        [through, command, visitor](const nlohmann::json& asked, const pp::Answer& answer) {
                            const auto path = asked.find("path");
                            if (path != asked.end() && (!path->is_string() || path->get_ref<const std::string&>().size() > 8192))
                                throw ops::Invalid("path is not valid");
                            answer(protocols::proxy::front::list(*through, command, path == asked.end() ? "/" : path->get<std::string>(), visitor));
                        });
    };
}

Router::Handler PeerProxy::visitorCommand(const std::string& command, Router::RawPayloadHandler here) {
    return [command, here = core::makePayloadHandler(command, std::move(here))](nlohmann::json&& msg,
                                                                               const std::shared_ptr<Session>& session) mutable {
        const auto& payload = envelope::payloadOf(msg);
        const auto via = payload.find("via");
        if (via == payload.end() || via->is_null()) return here(std::move(msg), session);
        if (!via->is_string())
            return model::Response(std::string(command), std::move(msg), model::Status::ERROR, {{"code", "invalid"}},
                                   "via must be a string")(session);
        const protocols::proxy::front::Visitor visitor{.address = session->recordedClientAddress(), .user_agent = session->userAgent};
        pp::answerLater(pp::forVisitors, command, std::move(msg), session,
                        [server = via->get<std::string>(), step = command.substr(command.rfind('.') + 1), visitor](
                            const nlohmann::json& asked, const pp::Answer& answer) {
                            answer(protocols::proxy::front::ask(server, step, asked, visitor));
                        });
    };
}

}
