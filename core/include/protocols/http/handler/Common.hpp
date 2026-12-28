#pragma once

#include "protocols/http/Router.hpp"

#include <ctime>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vh::storage {
    class PlaintextReader;
}

namespace vh::protocols::http::handler {

// Maps the typed failures of the HTTP lanes (access::*, storage::ContentUnavailable/IntegrityError,
// render::*, std::length_error) onto status codes with a JSON body {"error", "code"}. Unknown exceptions become a
// generic 500: internal details are logged, never returned.
[[nodiscard]] model::preview::Response errorFor(const request& req, const std::exception& e);
[[nodiscard]] model::preview::Response jsonError(const request& req, status code, std::string_view errorCode,
                                                 std::string_view message);

// design/core/identity-gates.md: an identity check's refusal (ops::StepUpRequired family identity, ops::IdentityCheckPaused,
// the agent's and the host's ops::Refused) as the HTTP lanes answer it: 403 (429 with Retry-After while paused) with
// the ws refusal's data in the JSON body ({error, code, family, methods, vault_id, ...}). nullopt for anything else.
[[nodiscard]] std::optional<model::preview::Response> identityRefusal(const request& req, const std::exception& e);

[[nodiscard]] std::string httpDate(std::time_t t);
// RFC 9110 If-None-Match: "*" or a list; weak comparison.
[[nodiscard]] bool noneMatchHits(std::string_view header, const std::string& etag);

// One representation served with full HTTP semantics: conditional GET (304, 412), single Range (206/416), If-Range,
// HEAD, strong validators and streaming. `open` is called only when body bytes are actually needed (never for
// HEAD, 304 or 416), so a HEAD on a remote-only file never fetches it.
struct ServeSpec {
    uint64_t size{};
    std::string etag;
    std::time_t lastModified{};
    std::string contentType;
    std::string contentDisposition;          // empty: none
    std::string cacheControl{"private, no-transform"};
    std::vector<std::pair<std::string, std::string>> extraHeaders;
    bool capOpenEndedRanges{false};          // inline media: answer "bytes=N-" with at most 16 MiB
    std::function<std::shared_ptr<storage::PlaintextReader>()> open;
    // Instead of `open`, for a reader that wants to know which bytes it will be asked for.
    std::function<std::shared_ptr<storage::PlaintextReader>(uint64_t offset, uint64_t length)> openRange;
    // Called once for a GET that will send body bytes, with whether the response starts at byte 0. Return false to
    // refuse (403 max_downloads_reached).
    std::function<bool(uint64_t offset)> admit;
    std::function<void(const model::preview::StreamEnd& end)> onFinish;
    std::function<bool()> mayContinue;       // model::preview::StreamResponse::mayContinue
    // Bytes will go out, with these: gets the finished response, to follow them (onSent, onFinish).
    std::function<void(model::preview::StreamResponse&)> follow;
};

[[nodiscard]] model::preview::Response serve(const request& req, ServeSpec spec);

// "inline; filename=…" / "attachment; filename=…" with the RFC 6266/5987 encoding of Router::attachmentContentDisposition.
[[nodiscard]] std::string contentDisposition(bool inlineDisposition, const std::string& filename);

// Content-Type for original bytes: media types the browser should consume natively keep their MIME; everything
// else is served as application/octet-stream so a navigation never renders user-controlled HTML/XML/SVG as a
// document. Every original-bytes response also carries nosniff and a sandbox CSP.
[[nodiscard]] std::string safeContentType(const std::string& mime, bool inlineDisposition);
void addOriginalBytesHardening(ServeSpec& spec);

}
