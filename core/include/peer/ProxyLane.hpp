#pragma once

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>

// Proxy Mirror: how links and packages of this server are handed out at an address of a linked one (design/sharing/proxy-mirror.md), and what
// the two say to each other. `home` has the files and decides everything; `front` has the public address. On the link:
//
//   peer.proxy.offer {serves, allows, addresses, stopped}   both ways: what an admin of the sender said about the two switches,
//                                 and, when it hands the other's links out, its public addresses and which of those links an admin
//                                 there has ended. On every new link, and when it changes.
//   peer.proxy.visit {step, token, …, visitor}   front -> home: what a page asks first: open, a code, the code back
//                                 (package.public.*; with kind "page" the share page's own three, share.session.*), for
//                                 somebody who came to front.
//   peer.proxy.fetch {request, method, token, …, visitor}   front -> home: a visitor wants a download, or (kind "page",
//                                 path, params, body) something the share page asks for. The answer is a Head, or {json} when
//                                 it is a few lines. When bytes belong to it, home sends them on a connection of their own,
//                                 which it dials: PUT /peer/proxy/<request> on front's device listener, the body and nothing
//                                 else. What a visitor uploads comes the same way round: home asks for it with GET.
//   peer.proxy.links {}           front -> home: which links front was given, with their names, for an admin of front who looks.
//   peer.proxy.refused {link_id, needs, left, …}   front -> home: front has a quota for links, and no room for a download of this one.
//   peer.proxy.room {}            home -> front: how much of that quota there is, for whoever is about to give front a link.
//
// Home's answers to a visit and a fetch say which link it was (LinkInfo): front has no other way to know, and refuses the ones an
// admin of its own has ended.
//
// Home dials because it may accept no connection at all. The request number is random, good for one body, and only from
// the server it was given to while its visitor waits.
namespace vh::peer::proxy_lane {

inline constexpr std::string_view kPrefix = "/peer/proxy/";
inline constexpr std::string_view kOffer = "peer.proxy.offer";
inline constexpr std::string_view kVisit = "peer.proxy.visit";
inline constexpr std::string_view kFetch = "peer.proxy.fetch";
inline constexpr std::string_view kLinks = "peer.proxy.links";
inline constexpr std::string_view kRefused = "peer.proxy.refused";
inline constexpr std::string_view kRoom = "peer.proxy.room";
// `kind` in front's questions. Without one: a package.
inline constexpr std::string_view kShareLink = "share_link";  // the bare address of a link that is just a download
inline constexpr std::string_view kPage = "page";             // the share page: a session of a link's visitor

// Home's one refusal to front whatever the reason: no such package, not one front may hand out, or switched off.
inline constexpr std::string_view kUnavailable = "package_unavailable";
// Too many at once, or too often.
inline constexpr std::string_view kBusy = "proxy_busy";

// 32 hexadecimal digits from the system's random source.
[[nodiscard]] std::string newRequest();
[[nodiscard]] std::string target(std::string_view request);
// The request number a target names, in its one spelling; nullopt otherwise.
[[nodiscard]] std::optional<std::string> parseTarget(std::string_view target);

// What front needs to answer its visitor. Front writes the answer's header itself from these, each checked for its form:
// home can't set a header, a cookie or a page of its own under front's name.
struct Head {
    unsigned status{};         // 200, 206, 304, 412, 416, or a refusal: 404, 409 (archived), 429, 503
    std::string filename{};    // 200 and 206, as is everything below
    std::string content_type{};
    std::string etag{};        // 304 too: quoted
    uint64_t size{};           // the whole download; 416 too
    uint64_t first{};          // where the body starts in it
    uint64_t length{};         // of the body

    bool shown{false};         // the page shows it (a picture, a video) instead of saving it
    uint32_t pages{};          // of the document a preview is from; 0: not said

    [[nodiscard]] bool delivers() const noexcept { return status == 200 || status == 206; }
};
[[nodiscard]] nlohmann::json toJson(const Head& head);
// nullopt for anything home would not say.
[[nodiscard]] std::optional<Head> headFrom(const nlohmann::json& j);

// What front knows of a link of home's: enough to show it to its admins and to end it.
struct LinkInfo {
    std::string id{};    // home's
    std::string kind{};  // download, upload, access, package
    std::optional<std::string> address{};
    std::optional<std::time_t> expires_at{};
    std::string name{};  // only in the answer to peer.proxy.links
};
[[nodiscard]] nlohmann::json toJson(const LinkInfo& link);
// nullopt for anything home would not say.
[[nodiscard]] std::optional<LinkInfo> linkFrom(const nlohmann::json& j);
inline constexpr unsigned kMaxLinks = 1000;    // of an answer to peer.proxy.links, and of the ended ones in an offer
[[nodiscard]] bool isLinkId(std::string_view text);

// What the share page may ask home for, and nothing else: `path` as its own server has it, without its query.
enum class Ask {
    Bytes,    // a file, or a folder as a ZIP
    Little,   // a list, thumbnails, a preview, what an upload has so far
    Part,     // the bytes of an upload, from the visitor to home
};
inline constexpr std::string_view kList = "/list";          // what fs.list answers, on front only a command
inline constexpr std::string_view kMetadata = "/metadata";  // and fs.metadata
[[nodiscard]] std::optional<Ask> askOf(std::string_view method, std::string_view path);
// The names of `params` that are passed on; never which vault or whose link, which the session says.
[[nodiscard]] bool passesOn(std::string_view param);
inline constexpr std::size_t kMaxAskBody = 256 * 1024;      // the JSON a page sends with it
// An answer up to this long is in the frame itself; a longer one comes like a file.
inline constexpr std::size_t kMaxInline = 256 * 1024;
inline constexpr std::size_t kMaxAnswer = 32 * 1024 * 1024;  // and this is as long as a list may be

// https://<host>[:<port>], lower case, nothing behind it. What an operator typed, with a trailing slash forgiven;
// nullopt when it isn't one.
[[nodiscard]] std::optional<std::string> publicAddress(std::string_view text);

}
