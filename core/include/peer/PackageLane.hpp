#pragma once

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// How a package of this server is handed out at the address of a linked one (design/sharing/linked-delivery.md), and what
// the two say to each other. `home` has the files and decides everything; `front` has the public address. On the link:
//
//   peer.package.offer {url}      front -> home: the address it hands home's packages out at, or null. On every new link,
//                                 and when it changes.
//   peer.package.visit {step, token, …, visitor}   front -> home: what the package's page asks (package.public.*), for
//                                 somebody who came to front.
//   peer.package.fetch {request, method, token, …, visitor}   front -> home: a visitor wants the download. The answer is a
//                                 Head. When bytes belong to it, home sends them on a connection of their own, which it
//                                 dials: PUT /peer/package/<request> on front's device listener, the body and nothing else.
//
// Home dials because it may accept no connection at all. The request number is random, good for one body, and only from
// the server it was given to while its visitor waits.
namespace vh::peer::package_lane {

inline constexpr std::string_view kPrefix = "/peer/package/";
inline constexpr std::string_view kOffer = "peer.package.offer";
inline constexpr std::string_view kVisit = "peer.package.visit";
inline constexpr std::string_view kFetch = "peer.package.fetch";
// `kind` in both questions of front, for a share link that is just a download (#670) instead of a package.
inline constexpr std::string_view kShareLink = "share_link";

// Home's one refusal to front whatever the reason: no such package, not one front may hand out, or switched off.
inline constexpr std::string_view kUnavailable = "package_unavailable";
// Too many at once, or too often.
inline constexpr std::string_view kBusy = "package_busy";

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

    [[nodiscard]] bool delivers() const noexcept { return status == 200 || status == 206; }
};
[[nodiscard]] nlohmann::json toJson(const Head& head);
// nullopt for anything home would not say.
[[nodiscard]] std::optional<Head> headFrom(const nlohmann::json& j);

// https://<host>[:<port>], lower case, nothing behind it. What an operator typed, with a trailing slash forgiven;
// nullopt when it isn't one.
[[nodiscard]] std::optional<std::string> publicAddress(std::string_view text);

}
