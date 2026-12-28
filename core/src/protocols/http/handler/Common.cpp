#include "protocols/http/handler/Common.hpp"

#include "log/Registry.hpp"
#include "mirror/Contents.hpp"
#include "ops/Error.hpp"
#include "preview/render/Raster.hpp"
#include "preview/render/Service.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/Range.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/opaque/Gate.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>

namespace vh::protocols::http::handler {

namespace {
constexpr uint64_t kInlineRangeCap = 16ull * 1024 * 1024;

[[nodiscard]] std::string_view headerValue(const request& req, const field f) {
    const auto it = req.find(f);
    return it == req.end() ? std::string_view{} : std::string_view(it->value().data(), it->value().size());
}

[[nodiscard]] std::string trimmed(std::string_view v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
    return std::string(v);
}

[[nodiscard]] std::string weakless(std::string tag) {
    if (tag.starts_with("W/")) tag.erase(0, 2);
    return tag;
}

// Whether "*" or an entity tag of the list `header` satisfies `matches`.
template <class Match>
[[nodiscard]] bool anyTag(const std::string_view header, const Match& matches) {
    if (trimmed(header) == "*") return true;
    std::string_view rest = header;
    while (!rest.empty()) {
        const auto comma = rest.find(',');
        if (matches(trimmed(rest.substr(0, comma)))) return true;
        if (comma == std::string_view::npos) break;
        rest.remove_prefix(comma + 1);
    }
    return false;
}

// RFC 9110 If-Match: strong comparison, so a weak tag never matches.
[[nodiscard]] bool matchHits(const std::string_view header, const std::string& etag) {
    return anyTag(header, [&](const std::string& tag) { return tag == etag; });
}
}

model::preview::Response jsonError(const request& req, const status code, const std::string_view errorCode,
                                   const std::string_view message) {
    string_response res{code, req.version()};
    res.set(field::content_type, "application/json");
    res.set(field::cache_control, "no-store");
    res.body() = nlohmann::json{{"error", message}, {"code", errorCode}}.dump();
    res.prepare_payload();
    res.keep_alive(req.keep_alive());
    return res;
}

std::optional<model::preview::Response> identityRefusal(const request& req, const std::exception& e) {
    nlohmann::json body;
    auto code = status::forbidden;
    std::optional<std::string> retryAfter;
    if (const auto* up = dynamic_cast<const vh::ops::StepUpRequired*>(&e); up && up->family == "identity") {
        body = {{"code", up->code}, {"family", up->family}, {"target", nullptr}, {"methods", up->methods},
                {"max_age_seconds", up->max_age_seconds}};
        if (up->vault_id) body["vault_id"] = *up->vault_id;
    } else if (const auto* paused = dynamic_cast<const vh::ops::IdentityCheckPaused*>(&e)) {
        body = {{"code", paused->code}, {"retry_after_seconds", paused->retry_after_seconds}};
        code = status::too_many_requests;
        retryAfter = std::to_string(paused->retry_after_seconds);
    } else if (const auto* refused = dynamic_cast<const vh::ops::Refused*>(&e);
               refused && refused->code.starts_with("identity_check_")) {
        body = {{"code", refused->code}};
    } else {
        return std::nullopt;
    }
    body["error"] = e.what();
    string_response res{code, req.version()};
    res.set(field::content_type, "application/json");
    res.set(field::cache_control, "no-store");
    if (retryAfter) res.set(field::retry_after, *retryAfter);
    res.body() = body.dump();
    res.prepare_payload();
    res.keep_alive(req.keep_alive());
    return res;
}

model::preview::Response errorFor(const request& req, const std::exception& e) {
    if (auto refusal = identityRefusal(req, e)) return std::move(*refusal);
    if (dynamic_cast<const access::Unauthorized*>(&e)) return jsonError(req, status::unauthorized, "unauthorized", e.what());
    if (dynamic_cast<const access::Forbidden*>(&e)) return jsonError(req, status::forbidden, "denied", e.what());
    if (dynamic_cast<const access::NotFound*>(&e)) return jsonError(req, status::not_found, "not_found", "Not found");
    if (dynamic_cast<const access::BadRequest*>(&e)) return jsonError(req, status::bad_request, "invalid", e.what());
    // An opaque vault (vault/opaque/Gate.hpp): its contents are ciphertext this node has no usable keys for. No retry
    // helps.
    if (dynamic_cast<const vh::vault::opaque::Refused*>(&e))
        return jsonError(req, static_cast<status>(vh::vault::opaque::kHttpStatus), vh::vault::opaque::kCode, e.what());
    // A vault held as another server's copy (the server mirror's gate, mirror/access/Access.hpp): read-only here.
    // 503 so a client backs off and retries (the link may come back), with the reason a person can act on.
    if (const auto* ro = dynamic_cast<const vh::ops::ReadOnly*>(&e)) {
        string_response res{status::service_unavailable, req.version()};
        res.set(field::content_type, "application/json");
        res.set(field::cache_control, "no-store");
        res.set(field::retry_after, "30");
        res.body() = nlohmann::json{{"error", e.what()}, {"code", "read_only"}, {"reason", ro->reason}}.dump();
        res.prepare_payload();
        res.keep_alive(req.keep_alive());
        return res;
    }
    // An archived object stays unreadable until its restore has finished (hours): no Retry-After, and a status a client
    // doesn't retry by itself.
    // The answer names no path: a share's visitor doesn't know the vault's folders.
    if (const auto* archived = dynamic_cast<const storage::ContentArchived*>(&e))
        return jsonError(req, status::conflict, "content_archived",
                         "This file is archived in the cloud" +
                             (archived->storageClass().empty() ? std::string{} : " (" + archived->storageClass() + ")") +
                             (archived->restoring() ? ": its restore has not finished yet, try again later"
                                                    : ": it must be restored before it can be read"));
    // Nor does this one name it. No retry helps until somebody makes room or raises the limit.
    if (const auto* refused = dynamic_cast<const storage::FetchRefused*>(&e))
        return refused->code() == "fetch_no_space"
                   ? jsonError(req, status::insufficient_storage, refused->code(),
                               "This file is only in the vault's bucket, and this server's disk has no room to download it")
                   : jsonError(req, status::service_unavailable, refused->code(),
                               "This file is only in the vault's bucket, and a limit on cost or requests stopped the "
                               "download");
    if (dynamic_cast<const storage::ContentUnavailable*>(&e)) {
        // A mirror's file that has not arrived from its core (design/peers/mirror.md "Contents") says why.
        const auto mirrorCode = ::vh::mirror::contents::reasonCodeIn(e.what());
        // A detached vault's file whose contents never arrived: they never will here (no retry).
        if (mirrorCode && *mirrorCode == "mirror_contents_missing")
            return jsonError(req, status::gone, *mirrorCode, e.what());
        auto res = jsonError(req, status::service_unavailable, mirrorCode ? *mirrorCode : "content_unavailable",
                             e.what());
        std::get<string_response>(res).set(field::retry_after, "30");
        return res;
    }
    if (dynamic_cast<const storage::IntegrityError*>(&e)) {
        log::Registry::http()->error("[HttpHandler] Integrity failure serving {}: {}", std::string(req.target()), e.what());
        return jsonError(req, status::internal_server_error, "integrity_failed",
                         "The stored content failed its integrity check");
    }
    if (dynamic_cast<const preview::render::Busy*>(&e)) {
        auto res = jsonError(req, status::service_unavailable, "busy", "Preview rendering is busy; retry shortly");
        std::get<string_response>(res).set(field::retry_after, "2");
        return res;
    }
    if (dynamic_cast<const preview::render::ConverterUnavailable*>(&e)) {
        auto res = jsonError(req, status::service_unavailable, "converter_unavailable", e.what());
        std::get<string_response>(res).set(field::retry_after, "300");
        return res;
    }
    if (dynamic_cast<const preview::render::LimitExceeded*>(&e) || dynamic_cast<const std::length_error*>(&e))
        return jsonError(req, status::payload_too_large, "limit_exceeded", e.what());
    if (dynamic_cast<const preview::render::InvalidInput*>(&e))
        return jsonError(req, status::unprocessable_entity, "invalid_input", e.what());

    log::Registry::http()->error("[HttpHandler] {} {} failed: {}", std::string(req.method_string()),
                                 std::string(req.target()), e.what());
    return jsonError(req, status::internal_server_error, "internal", "Internal error");
}

std::string httpDate(const std::time_t t) {
    std::tm tm{};
    gmtime_r(&t, &tm);
    std::array<char, 64> buf{};
    const auto n = std::strftime(buf.data(), buf.size(), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    return {buf.data(), n};
}

bool noneMatchHits(const std::string_view header, const std::string& etag) {
    if (header.empty()) return false;
    return anyTag(header, [&](const std::string& tag) { return weakless(tag) == weakless(etag); });
}

std::string contentDisposition(const bool inlineDisposition, const std::string& filename) {
    auto value = Router::attachmentContentDisposition(filename);  // "attachment; filename=…; filename*=…"
    if (inlineDisposition) value.replace(0, std::string_view("attachment").size(), "inline");
    return value;
}

std::string safeContentType(const std::string& mime, const bool inlineDisposition) {
    if (mime.empty()) return "application/octet-stream";
    if (!inlineDisposition) return mime;
    if ((mime.starts_with("image/") && mime != "image/svg+xml") || mime.starts_with("video/") ||
        mime.starts_with("audio/"))
        return mime;
    if (mime == "image/svg+xml") return mime;  // rendered by <img>; the CSP below neuters it as a document
    return "application/octet-stream";
}

void addOriginalBytesHardening(ServeSpec& spec) {
    spec.extraHeaders.emplace_back("X-Content-Type-Options", "nosniff");
    spec.extraHeaders.emplace_back(
        "Content-Security-Policy",
        "sandbox; default-src 'none'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'unsafe-inline'");
    spec.extraHeaders.emplace_back("Cross-Origin-Resource-Policy", "same-origin");
}

model::preview::Response serve(const request& req, ServeSpec spec) {
    const bool head = req.method() == verb::head;

    model::preview::StreamResponse res;
    res.version(req.version());
    res.keep_alive(req.keep_alive());
    res.set(field::accept_ranges, "bytes");
    res.set(field::etag, spec.etag);
    if (spec.lastModified > 0) res.set(field::last_modified, httpDate(spec.lastModified));
    res.set(field::cache_control, spec.cacheControl);
    res.set("X-Accel-Buffering", "no");  // never let nginx spool decrypted bytes to its temp files
    for (const auto& [name, value] : spec.extraHeaders) res.set(name, value);
    res.onFinish = std::move(spec.onFinish);
    res.mayContinue = std::move(spec.mayContinue);

    // Firefox continues a download with Range and If-Match, where others send If-Range: without this it would get the
    // rest of a different file.
    if (const auto ifMatch = headerValue(req, field::if_match);
        !ifMatch.empty() && !matchHits(ifMatch, spec.etag))
        return jsonError(req, status::precondition_failed, "changed", "The content has changed since");

    if (noneMatchHits(headerValue(req, field::if_none_match), spec.etag)) {
        res.result(status::not_modified);
        res.headOnly = true;
        return res;
    }

    res.set(field::content_type, spec.contentType);
    if (!spec.contentDisposition.empty()) res.set(field::content_disposition, spec.contentDisposition);

    uint64_t offset = 0;
    uint64_t length = spec.size;
    bool partial = false;

    if (const auto rangeHeader = headerValue(req, field::range); !rangeHeader.empty()) {
        bool honour = true;
        if (const auto ifRange = trimmed(headerValue(req, field::if_range)); !ifRange.empty()) {
            // Strong ETag comparison only. An HTTP-date validator has one-second resolution, so two writes within a
            // second could splice ranges of different contents: such requests get the full representation.
            honour = ifRange.starts_with("\"") && ifRange == spec.etag;
        }
        const auto parsed = range::parse(rangeHeader);
        if (honour && parsed.spec) {
            const auto resolved = range::resolve(*parsed.spec, spec.size);
            if (!resolved) {
                res.result(status::range_not_satisfiable);
                res.set(field::content_range, range::unsatisfiedContentRange(spec.size));
                res.erase(field::content_disposition);
                res.length = 0;
                return res;
            }
            offset = resolved->first;
            length = resolved->length();
            if (spec.capOpenEndedRanges && !parsed.spec->last && parsed.spec->first)
                length = std::min(length, kInlineRangeCap);
            partial = true;
            res.set(field::content_range, range::contentRange({offset, offset + length - 1}, spec.size));
        }
        // Multi-range and malformed headers are ignored (RFC 9110): the full representation follows.
    }

    res.result(partial ? status::partial_content : status::ok);
    res.offset = offset;
    res.length = length;
    res.headOnly = head;

    if (!head) {
        if (spec.admit && !spec.admit(offset))
            return jsonError(req, status::forbidden, "max_downloads_reached", "This link's download limit was reached");
        if (length > 0) {
            res.reader = spec.openRange ? spec.openRange(offset, length) : spec.open ? spec.open() : nullptr;
            if (!res.reader) throw std::runtime_error("No content reader");
            if (spec.follow) spec.follow(res);
        }
    }
    return res;
}

}
