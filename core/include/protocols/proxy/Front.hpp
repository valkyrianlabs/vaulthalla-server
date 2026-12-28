#pragma once

#include "peer/Fwd.hpp"
#include "peer/ProxyLane.hpp"
#include "protocols/http/Router.hpp"
#include "protocols/ws/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

// Handing out the links and packages of a linked server (design/sharing/proxy-mirror.md), on the server that has the public
// address. It asks `home` for everything, over the link, and passes on what it is told. It knows no package, checks no
// token and stores nothing: the bytes of a download go through one buffer in memory, from home's connection to the
// visitor's, at the visitor's pace.
//
// Only for a linked server a super admin of this one switched it on for (peer.proxy.set, serve), and only for its
// links: there is no way to ask home for anything else from here.
namespace vh::protocols::proxy::front {

// Downloads under way at once for one linked server, and of those for one visitor's address.
inline constexpr unsigned kPerServer = 16;
inline constexpr unsigned kPerVisitor = 6;
// And lists, thumbnails and previews. A browser asks for a page of them at once, so more than these wait their turn.
inline constexpr unsigned kLittlePerServer = 32;
inline constexpr unsigned kLittlePerVisitor = 8;
inline constexpr std::chrono::seconds kTurn{20};
// How long home's connection may take after its answer, and how long it may be silent once the link to home is down.
inline constexpr std::chrono::seconds kPatience{60};
// How long home may take for its answer, or be silent in the middle of a download, while the link is up: a file that is only
// in a bucket is fetched whole before the first byte of it.
inline constexpr std::chrono::minutes kSilence{10};
// How long one part of an upload may take. A visitor who stops sending is noticed long before.
inline constexpr std::chrono::hours kPart{6};
// What they are asked to wait before they try again.
inline constexpr std::chrono::seconds kRetryAfter{30};
// All of a download that is ever here.
inline constexpr std::size_t kBufferBytes = 256u * 1024u;

struct Visitor {
    std::string address{}, user_agent{};
};

enum class Trouble {
    Unavailable,  // no such link, or not one to be had here: never more
    Busy,         // too many downloads at once
    Away,         // home can't be reached, or didn't answer
};
struct Refused final : std::runtime_error {
    Trouble why;
    Refused(const Trouble trouble, const std::string& text) : std::runtime_error(text), why(trouble) {}
};

// A visitor wants a package of the linked server `server` (its node id). `token` is whatever the page or the link gave them.
struct Wanted {
    std::string token{};
    bool share_link{false};  // a share link that is just a download, not a package
    bool head{false};
    std::string range{}, if_range{}, if_match{}, if_none_match{};
    Visitor visitor{};
};
struct Answer {
    peer::proxy_lane::Head head{};
    // The bytes [first, first + length), in order and once. Reading throws when home stopped sending. Null when the answer
    // has none.
    std::shared_ptr<storage::PlaintextReader> body{};
};
// Blocks until home answered and, when bytes belong to it, its connection arrived. Throws Refused, and share::quota::Full when this
// server has a quota for links and no room for it: before home began anything.
[[nodiscard]] Answer fetch(const std::string& server, const Wanted& wanted);

// Reads a body in pieces: 0 at its end, throwing when the connection fails.
using Pull = std::function<std::size_t(std::span<char>)>;

// Something the share page asks for, with the visitor's session at home (peer::proxy_lane::askOf says what there is).
struct PageWanted {
    std::string method{}, path{};
    std::map<std::string, std::string> params{};
    std::string body{};  // JSON
    std::string range{}, if_range{}, if_match{}, if_none_match{};
    Visitor visitor{};
    // An upload's bytes: read on another thread, while this one waits, and not any more once the answer is there.
    uint64_t length{};
    std::string digest{};
    Pull upload{};
};
struct PageAnswer {
    // Either a few lines of JSON …
    unsigned status{};
    std::string json{}, retry_after{}, etag{};
    // … or bytes, as for a download.
    std::optional<Answer> bytes{};
};
[[nodiscard]] PageAnswer page(const ws::Through& through, const PageWanted& wanted);

// The share page's commands. `open` is share.session.open; the others are the two of share.email.challenge. They leave in `session`
// what home knows the visitor by (ws::Session::through). Block; throw ops:: errors with this server's own words.
[[nodiscard]] nlohmann::json enter(const std::string& server, std::string_view step, const nlohmann::json& payload,
                                   const std::shared_ptr<ws::Session>& session);
// fs.list and fs.metadata of a visitor who is in. Throws SessionOver when home doesn't know them any more.
struct SessionOver final : std::runtime_error { using std::runtime_error::runtime_error; };
[[nodiscard]] nlohmann::json list(const ws::Through& through, std::string_view command, const std::string& path, const Visitor& visitor);

// What the package's page asks: `step` is "open", "code" or "confirm" (package.public.*). The same answer home gives a
// visitor of its own, with the download's address here. Blocks; throws ops:: errors with this server's own words.
[[nodiscard]] nlohmann::json ask(const std::string& server, std::string_view step, const nlohmann::json& payload,
                                 const Visitor& visitor);

// PUT /peer/proxy/<request> from the linked server `caller`: the body a visitor of this server waits for. Reads `pull` at the
// visitor's pace and answers once they have it all, or as soon as they left. GET: what a visitor uploads, as they send it. A
// number nobody waits for, or another server's, gets 404 with the body unread.
[[nodiscard]] http::model::preview::Response receive(const http::request& req, const peer::Principal& caller,
                                                     std::optional<uint64_t> contentLength, const Pull& pull);
// "/peer/proxy/…" (any target that lane would have to answer, malformed ones included).
[[nodiscard]] bool isTarget(std::string_view target) noexcept;

// Ends every download of this linked server's packages: the link was cut, or it is switched off.
void cancel(uint32_t peerId);
void cancelAll();
// And everything under way of one of its links: an admin here has ended it (peer::proxy_links).
void cancelLink(uint32_t peerId, const std::string& linkId);
// How many downloads and uploads are under way, by link.
[[nodiscard]] std::map<std::string, unsigned> runningLinks(uint32_t peerId);
// The links this server was given by that one, with their names; nullopt when it can't be asked. Blocks.
[[nodiscard]] std::optional<std::vector<peer::proxy_lane::LinkInfo>> links(uint32_t peerId);
// peer.proxy.room: {quota: {volume, left, period} | null}, for a server whose links are handed out here.
[[nodiscard]] nlohmann::json room(const peer::Principal& home);
// Tests: downloads under way for a linked server.
[[nodiscard]] unsigned running(uint32_t peerId);

// Tests: what stands in for the link. Sends a command to a linked server and waits: nullopt when it can't be reached.
struct Reply {
    bool ok{false};
    nlohmann::json data{};
    std::string code{};
};
using Request = std::function<std::optional<Reply>(uint32_t peerId, const std::string& command, nlohmann::json payload,
                                                   std::chrono::milliseconds timeout)>;
void setRequestForTesting(Request request);
void resetLimitsForTesting();
void setPatienceForTesting(std::chrono::milliseconds patience);

}
