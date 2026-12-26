#pragma once

#include "peer/Fwd.hpp"
#include "peer/ObjectClient.hpp"
#include "protocols/http/Router.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

// Packages of this server that a linked one hands out (design/sharing/linked-delivery.md). That server speaks for its
// visitors; every decision is made here, by the code that answers this server's own: the link's token, its state, the email
// code, whose rights the files are sent by, what is counted.
//
// Nothing is answered unless a super admin of this server switched sending through that one on (peer.packages.set, send),
// and then only for packages whose sender chose it. What can be asked for is a package's page and its download: there is no
// way to name a path, a vault or a user.
namespace vh::protocols::packages::home {

// Downloads this server sends through linked servers at once, over all of them.
inline constexpr unsigned kAtOnce = 16;

// peer.package.visit: {step, token, session_token?, email?, challenge_id?, code?, visitor}. The answer of package.public.<step>, with
// `download_token` in place of the download's address, which is the other server's to say. Blocks: an email may be sent.
[[nodiscard]] nlohmann::json visit(const peer::Principal& front, const nlohmann::json& payload);

// peer.package.fetch: {request, method, token, range, if_range, if_match, if_none_match, visitor}. Calls `answer` with {head}
// once it is known what the visitor gets, then sends the bytes that belong to it over a connection it opens to `front`, and
// returns when they are through. Blocks for as long as the download takes. Throws ops:: errors before `answer`.
void fetch(const peer::Principal& front, const nlohmann::json& payload, const std::function<void(nlohmann::json)>& answer);

// Ends every download sent through this linked server: the link was cut, or it is switched off.
void cancel(uint32_t peerId);
void cancelAll();
[[nodiscard]] unsigned running();

// Tests: what makes the answer to a visitor's request (http::handler::package), and what carries the bytes.
using Serve = std::function<http::model::preview::Response(http::request&& req, const std::string& front)>;
using Send = std::function<peer::object::FetchResult(const peer::Record& front, const peer::object::RawRequest& request,
                                                     const peer::object::FetchOptions& options)>;
void setServeForTesting(Serve serve);
void setSendForTesting(Send send);

}
