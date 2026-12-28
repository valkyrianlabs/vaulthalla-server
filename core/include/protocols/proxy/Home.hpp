#pragma once

#include "peer/Fwd.hpp"
#include "peer/ObjectClient.hpp"
#include "protocols/http/Router.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

// Links and packages of this server that a linked one hands out (design/sharing/proxy-mirror.md). That server speaks for its
// visitors; every decision is made here, by the code that answers this server's own: the link's token, its state, the email
// code, whose rights the files are sent by, what is counted.
//
// Nothing is answered unless a super admin of this server allowed that one to (peer.proxy.set, allow),
// and then only for links whose sender chose it. What can be asked for is a package's page and its download, and of a share link
// what its own page here could ask for (peer::proxy_lane::askOf): there is no way to name a vault or a user, or a path outside
// the link.
namespace vh::protocols::proxy::home {

// Downloads this server sends through linked servers at once, over all of them.
inline constexpr unsigned kAtOnce = 16;
// And lists, previews and the like, which take a moment each.
inline constexpr unsigned kLittleAtOnce = 48;

// peer.proxy.visit: {step, token, session_token?, email?, challenge_id?, code?, visitor}. The answer of package.public.<step>, with
// `download_token` in place of the download's address, which is the other server's to say. With kind "page": those of
// share.session.open and share.email.challenge.*. Blocks: an email may be sent.
[[nodiscard]] nlohmann::json visit(const peer::Principal& front, const nlohmann::json& payload);

// peer.proxy.fetch: {request, method, token, range, if_range, if_match, if_none_match, visitor}. Calls `answer` with {head}
// once it is known what the visitor gets, then sends the bytes that belong to it over a connection it opens to `front`, and
// returns when they are through. Blocks for as long as the download takes. Throws ops:: errors before `answer`. With kind "page"
// {request, method, path, params, body?, length?, session, range…, visitor}: what the share page asks for, by the visitor's share
// session. A few lines of JSON are the answer itself ({json: {status, body, retry_after?, etag?}}), and the bytes of an upload are
// fetched from `front` before it.
void fetch(const peer::Principal& front, const nlohmann::json& payload, const std::function<void(nlohmann::json)>& answer);

// peer.proxy.links: {links}, what this server has given that one to hand out, for its admins to see. With their names, which it
// shows and doesn't keep.
[[nodiscard]] nlohmann::json links(const peer::Principal& front);

// peer.proxy.refused {link_id, upload, needs, left, volume, period, room, reference}: that server has a quota for links, and no room for a
// download or an upload of this one. Kept with the link, and its maker is told.
[[nodiscard]] nlohmann::json refused(const peer::Principal& front, const nlohmann::json& payload);

// How fast everything together may be sent through this linked server; none: no limit. Counts for what runs already. Lists and
// previews don't wait for it.
void setSpeed(uint32_t peerId, std::optional<uint64_t> bytesPerSecond);

// Ends every download sent through this linked server: the link was cut, or it is switched off.
void cancel(uint32_t peerId);
void cancelAll();
[[nodiscard]] unsigned running();

// Tests: what makes the answer to a visitor's request (http::handler::package), and what carries the bytes.
using Serve = std::function<http::model::preview::Response(http::request&& req, const std::string& front)>;
using Send = std::function<peer::object::FetchResult(const peer::Record& front, const peer::object::RawRequest& request,
                                                     const peer::object::FetchOptions& options, const peer::object::HeaderSink& onHeader,
                                                     const peer::object::BodySink& onBody)>;
void setServeForTesting(Serve serve);
void setSendForTesting(Send send);

}
