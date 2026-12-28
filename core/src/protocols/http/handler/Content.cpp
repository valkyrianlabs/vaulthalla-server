#include "protocols/http/handler/Handlers.hpp"

#include "config/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "peer/Keys.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/Range.hpp"
#include "protocols/http/handler/Archive.hpp"
#include "protocols/http/handler/Common.hpp"
#include "protocols/proxy/Front.hpp"
#include "protocols/ws/Session.hpp"
#include "share/Address.hpp"
#include "share/Link.hpp"
#include "share/Packages.hpp"
#include "share/Principal.hpp"
#include "share/Quota.hpp"
#include "share/Transfers.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/ContentChecksum.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace vh::protocols::http::handler {

namespace {

[[nodiscard]] bool wantsInline(const access::Params& params, const bool contentLane) {
    const auto it = params.find("disposition");
    if (it == params.end()) return contentLane;
    return it->second != "attachment";
}

using Presence = storage::CloudEngine::Presence;

// On a HEAD: whether the bytes come at once ("yes"), or only after this server downloaded the file from a bucket ("no",
// "arriving" while it does). The console asks before it opens or downloads a file, and says so.
template <class Response>
void sayPresence(Response& res, const Presence presence) {
    res.set("X-Vaulthalla-On-Server",
            presence == Presence::Here ? "yes" : presence == Presence::Arriving ? "arriving" : "no");
}

// The event a download of this target is recorded as, when a share is behind it.
[[nodiscard]] std::string_view downloadEvent(const access::Target& target) {
    return target.share ? target.share->downloadEvent : std::string_view{};
}

[[nodiscard]] share::Transfer::Reason reasonOf(const model::preview::StreamEnd::Why why) {
    using Why = model::preview::StreamEnd::Why;
    using Reason = share::Transfer::Reason;
    switch (why) {
        case Why::Sent: return Reason::None;
        case Why::Left: return Reason::Left;
        case Why::Stalled: return Reason::Stalled;
        case Why::Refused: return Reason::LinkClosed;
        case Why::Stopping: return Reason::ServerStopped;
        case Why::Failed: return Reason::Unreadable;
    }
    return Reason::Left;
}

// A share's download, as its record knows it (share/Transfers.hpp).
[[nodiscard]] share::transfers::Request transferOf(const access::Target& target, const ServeSpec& spec, std::string name) {
    return {.principal = target.share->principal, .client = target.share->client, .event = std::string(downloadEvent(target)),
            .entry_id = target.entry ? std::make_optional(target.entry->id) : std::nullopt, .path = target.vaultPath,
            .name = std::move(name), .etag = spec.etag, .size = spec.size};
}

// Whether a request from `offset` on goes on with a download on record; empty: it asks for the beginning, so it doesn't.
[[nodiscard]] std::function<bool()> goingOn(const share::transfers::Request& transfer, const uint64_t offset) {
    if (offset == 0) return {};
    return [&transfer, offset] { return share::transfers::Tracker::instance()->goesOn(transfer, offset); };
}

// Keeps count of what goes out. A record that can't be kept is no reason not to send it.
[[nodiscard]] std::function<void(model::preview::StreamResponse&)> counted(share::transfers::Request transfer) {
    return [transfer = std::move(transfer)](model::preview::StreamResponse& res) {
        std::shared_ptr<share::transfers::Tracker::Connection> connection;
        try {
            connection = share::transfers::Tracker::instance()->begin(transfer, res.offset, res.length);
        } catch (const std::exception& e) {
            log::Registry::http()->warn("[HttpAccess] A download of share {} is not on record: {}", transfer.principal->share_id, e.what());
        }
        if (!connection) return;
        res.onSent = [connection](const uint64_t sent) { connection->sent(sent); };
        res.onFinish = [connection](const model::preview::StreamEnd& end) { connection->ended(end.sent, reasonOf(end.why)); };
    };
}

// `members` of the target's vault as one ZIP. No file byte is read until the body is pulled. HEAD stops here, with the
// exact length (STORE + known plaintext sizes) and the same refusals as GET.
[[nodiscard]] model::preview::Response zip(const request& req, const access::Caller& caller, const access::Target& target,
                                           std::vector<archive::Member> members, std::string filename) {
    if (!filename.ends_with(".zip")) filename += ".zip";
    auto presence = Presence::Here;
    // An archived file would break the ZIP off in the middle: refuse before the first byte.
    if (const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(target.engine)) {
        std::vector<std::shared_ptr<fs::model::File>> files;
        for (const auto& member : members)
            if (member.file) files.push_back(member.file);
        if (const auto archived = cloud->firstArchived(files)) throw *archived;
        if (req.method() == verb::head &&
            std::ranges::any_of(files, [&](const auto& f) { return cloud->presence(f) != Presence::Here; }))
            presence = Presence::Absent;
    }

    ServeSpec spec;
    spec.size = archive::archiveSize(members);
    spec.etag = archive::archiveEtag(members);
    spec.contentType = "application/zip";
    spec.contentDisposition = contentDisposition(false, filename);
    spec.cacheControl = "no-store";
    spec.extraHeaders.emplace_back("X-Content-Type-Options", "nosniff");
    const auto transfer = target.share ? transferOf(target, spec, filename) : share::transfers::Request{};
    spec.admit = [&](const uint64_t offset) {
        if (target.share)
            return access::recordShareAccess(target, downloadEvent(target), true, std::nullopt, goingOn(transfer, offset));
        access::recordHumanAccess(caller, target, "download.archive");
        return true;
    };
    if (target.share) spec.follow = counted(transfer);
    spec.mayContinue = access::shareDownloadGuard(target);
    spec.openRange = [&](const uint64_t offset, const uint64_t length) {
        const auto open = [engine = target.engine](const archive::Member& member) {
            return std::shared_ptr<storage::PlaintextReader>(engine->openPlaintextReader(member.file));
        };
        auto& checksums = storage::ContentChecksums::instance();
        return archive::stream(std::move(members), open, {
            .end = offset + length,
            .checksum = [&checksums, engine = target.engine](const archive::Member& member) {
                return checksums.of(engine, *member.file);
            },
            .keep = [&checksums, engine = target.engine](const archive::Member& member,
                                                         const storage::ContentChecksum& checksum) {
                checksums.keep(engine, *member.file, checksum);
            }
        });
    };
    auto response = serve(req, std::move(spec));
    if (req.method() == verb::head && !target.share)
        std::visit([&](auto& res) { sayPresence(res, presence); }, response);
    return response;
}

[[nodiscard]] model::preview::Response directory(const request& req, const access::Caller& caller,
                                                 const access::Target& target) {
    // The walk authorizes every entry and fixes names and sizes.
    return zip(req, caller, target, archive::plan(caller, target),
               target.entry->name.empty() ? std::string{"download"} : target.entry->name);
}

[[nodiscard]] model::preview::Response serveFile(const request& req, const access::Caller& caller,
                                                 const access::Target& resolved, const bool inlineDisposition) {
    // One snapshot for the validators and the bytes: the reader authenticates exactly this generation, so an
    // overwrite landing mid-request fails the read instead of mislabelling new bytes with an old ETag.
    const auto file = std::make_shared<fs::model::File>(*resolved.file);
    const auto generation = storage::generationOf(*file);
    const auto mime = file->mime_type.value_or("application/octet-stream");

    ServeSpec spec;
    spec.size = file->size_bytes;
    spec.etag = generation.etag();
    spec.lastModified = file->updated_at;
    spec.contentType = safeContentType(mime, inlineDisposition);
    spec.contentDisposition = contentDisposition(inlineDisposition, file->name.empty() ? "download" : file->name);
    spec.cacheControl = inlineDisposition ? "private, max-age=0, must-revalidate, no-transform" : "no-store";
    spec.capOpenEndedRanges = inlineDisposition;
    addOriginalBytesHardening(spec);

    const auto engine = resolved.engine;
    // A HEAD opens no reader, and the console asks with one before it starts a download: same refusal as the GET.
    auto presence = Presence::Here;
    if (req.method() == verb::head)
        if (const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(engine)) {
            if (const auto archived = cloud->firstArchived({file})) throw *archived;
            presence = cloud->presence(file);
        }
    spec.open = [engine, file]() -> std::shared_ptr<storage::PlaintextReader> {
        return engine->openPlaintextReader(file);
    };
    if (!inlineDisposition) spec.mayContinue = access::shareDownloadGuard(resolved);
    const bool follows = resolved.share && !inlineDisposition;
    const auto transfer = follows ? transferOf(resolved, spec, file->name) : share::transfers::Request{};
    spec.admit = [&](const uint64_t offset) {
        if (resolved.share)
            return access::recordShareAccess(resolved, inlineDisposition ? "share.content.http" : downloadEvent(resolved),
                                             true, resolved.file->size_bytes,
                                             follows ? goingOn(transfer, offset) : std::function<bool()>{});
        access::recordHumanAccess(caller, resolved, inlineDisposition ? "content" : "download");
        return true;
    };
    if (follows) spec.follow = counted(transfer);
    auto response = serve(req, std::move(spec));
    if (req.method() == verb::head && !resolved.share)
        std::visit([&](auto& res) { sayPresence(res, presence); }, response);
    return response;
}

// What someone who was sent a link sees in their browser when there is nothing to download.
[[nodiscard]] model::preview::Response plainText(const request& req, const status code, const std::string_view message) {
    string_response res{code, req.version()};
    res.set(field::content_type, "text/plain; charset=utf-8");
    res.set(field::cache_control, "no-store");
    res.set("X-Content-Type-Options", "nosniff");
    res.body() = message;
    res.prepare_payload();
    res.keep_alive(req.keep_alive());
    return res;
}

constexpr std::string_view kLinkUnavailable =
    "This download link isn't available. It may have expired or been revoked; ask the person who sent it for a new one.\n";
constexpr std::string_view kLinkArchived =
    "This file is archived in cloud storage and can't be downloaded right now. Ask the person who sent it to restore it; "
    "the same link works once that has finished, which can take up to two days.\n";

}

model::preview::Response content(request&& req) {
    try {
        const auto target = std::string(req.target());
        const bool contentLane = target.starts_with("/download/content");
        const auto params = access::parseQuery(target);
        const auto caller = access::authenticate(req, params);
        const auto resolved = access::resolve(caller, params, access::Need::Download,
                                              contentLane ? access::Expect::File : access::Expect::Any);

        if (!resolved.file) {
            if (contentLane) return jsonError(req, status::bad_request, "invalid", "Target is a directory");
            return directory(req, caller, resolved);
        }

        return serveFile(req, caller, resolved, wantsInline(params, contentLane));
    } catch (const std::exception& e) {
        return errorFor(req, e);
    }
}

namespace {

// GET <path>?t=<token>, opened in a browser's address bar or by a plain link: `answer` gets the token, and every refusal
// is a line of text.
template <typename Answer>
[[nodiscard]] model::preview::Response tokenLink(request&& req, const std::string_view path, Answer&& answer) {
    const auto params = access::parseQuery(std::string(req.target()));
    // The token is the whole credential: nothing past here (error logs included) sees it in the request target.
    req.target(path);
    try {
        const auto token = params.find("t");
        if (token == params.end() || token->second.empty()) throw access::LinkUnavailable("no token");
        auto response = answer(token->second);
        std::visit([](auto& res) { res.set("X-Robots-Tag", "noindex, nofollow"); }, response);
        return response;
    } catch (const access::TooManyRequests& e) {
        return plainText(req, status::too_many_requests, std::string(e.what()) + "\n");
    } catch (const access::LinkUnavailable& e) {
        log::Registry::http()->debug("[{}] refused: {}", path, e.what());
        return plainText(req, status::not_found, kLinkUnavailable);
    } catch (const access::Forbidden& e) {
        log::Registry::http()->debug("[{}] refused: {}", path, e.what());
        return plainText(req, status::not_found, kLinkUnavailable);
    } catch (const access::NotFound&) {
        return plainText(req, status::not_found, kLinkUnavailable);
    } catch (const storage::ContentArchived& e) {
        log::Registry::http()->info("[{}] {}", path, e.what());
        return plainText(req, status::conflict, kLinkArchived);
    } catch (const std::exception& e) {
        return errorFor(req, e);
    }
}

}

namespace {

constexpr std::string_view kServerAway =
    "The files are on another server, and it can't be reached at the moment. The link still works: try again in a little while.\n";
constexpr std::string_view kServerBusy =
    "Too many downloads are running at the moment. The link still works: try again in a little while.\n";

[[nodiscard]] model::preview::Response tryLater(const request& req, const std::string_view message) {
    auto response = plainText(req, status::service_unavailable, message);
    std::get<string_response>(response).set(field::retry_after, std::to_string(proxy::front::kRetryAfter.count()));
    return response;
}

// How this server is called where the visitor is: the public address they came to, or its first one.
[[nodiscard]] std::string calledHere(const request& req) {
    const std::string host(req[field::host]);
    const auto& addresses = config::Registry::get().sharing.public_urls;
    const auto it = std::ranges::find(addresses, "https://" + host);
    if (it != addresses.end()) return host;
    return addresses.empty() ? peer::keys::serverName() : addresses.front().substr(std::string_view("https://").size());
}

// This server has a quota for links, and no room for this one (share/Quota.hpp). Every such answer says it in a header, which a page can
// read of a HEAD, too. A browser that was sent the bare address comes out on the link's page, which says it in full; a program gets
// the same in plain text.
void sayQuota(string_response& res, const share::quota::Shortage& why) {
    res.set("X-Vaulthalla-Quota", "needs=" + std::to_string(why.needs) + "; left=" + std::to_string(why.left) + "; volume=" + std::to_string(why.volume) +
                                      "; period=" + why.period + "; reference=" + why.reference + (why.upload ? "; upload=1" : "") +
                                      (why.room ? "; room=" + std::to_string(*why.room) : ""));
    res.set(field::cache_control, "no-store");
    if (why.room) res.set(field::retry_after, std::to_string(std::max<std::time_t>(60, *why.room - std::time(nullptr))));
}

// The link opens on its page, at this server or, for a linked one's, with that server's node id behind the token. Somebody who
// was sent the download's address, before its sender restricted it to people they name, comes out there.
[[nodiscard]] model::preview::Response toItsPage(const request& req, const std::string& token, const std::string& server = {}) {
    auto response = plainText(req, status::see_other, "This link opens on a page of its own.\n");
    std::get<string_response>(response).set(
        field::location, std::string(share::kPublicSharePath) + token + (server.empty() ? "" : "." + server));
    return response;
}

// A number that `share::address::check` sent out over the address it asks: that this server knows the answer is what it proves.
[[nodiscard]] model::preview::Response theAnswer(const request& req, const std::string& answer) {
    model::preview::StreamResponse res;
    res.version(req.version());
    res.keep_alive(false);
    res.result(status::ok);
    res.set(field::etag, answer);
    res.set(field::cache_control, "no-store");
    res.set(field::content_type, "text/plain");
    res.set(field::content_disposition, contentDisposition(false, "check"));
    res.headOnly = true;
    return res;
}

[[nodiscard]] bool isPlainNodeId(const std::string& text) {
    return !text.empty() && text.size() <= 64 && std::ranges::all_of(text, [](const char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-';
    });
}

// The header of a linked server's bytes is this one's: nothing over there decides more about it than the values checked in `head`.
[[nodiscard]] model::preview::StreamResponse streamFor(const request& req, const proxy::front::Answer& answer, const bool shown) {
    const auto& head = answer.head;
    model::preview::StreamResponse res;
    res.version(req.version());
    res.keep_alive(req.keep_alive());
    res.result(static_cast<status>(head.status));
    res.set(field::accept_ranges, "bytes");
    // What the page shows is kept by the browser and asked about again; a download isn't kept.
    res.set(field::cache_control, shown ? "private, max-age=0, must-revalidate, no-transform" : "no-store");
    res.set("X-Accel-Buffering", "no");
    res.set("X-Content-Type-Options", "nosniff");
    res.set("Content-Security-Policy", shown ? "sandbox; default-src 'none'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'unsafe-inline'"
                                             : "sandbox; default-src 'none'");
    if (shown) res.set("Cross-Origin-Resource-Policy", "same-origin");
    if (head.status == 416) {
        res.set(field::content_range, range::unsatisfiedContentRange(head.size));
        return res;
    }
    res.set(field::etag, head.etag);
    if (head.status == 304) {
        res.headOnly = true;
        return res;
    }
    if (head.status == 206) res.set(field::content_range, range::contentRange({head.first, head.first + head.length - 1}, head.size));
    res.offset = head.first;
    res.length = head.length;
    res.headOnly = req.method() == verb::head;
    res.reader = answer.body;
    return res;
}

// A package of a linked server, or a share link that is just a download. What it is and whether it may be had is that server's
// to say; the header is written here.
[[nodiscard]] model::preview::Response passedOn(const request& req, const std::string& server, const std::string& token,
                                                const bool shareLink) {
    const auto text = [&](const field name) { return std::string(req[name]); };
    proxy::front::Answer answer;
    try {
        answer = proxy::front::fetch(server, {.token = token, .share_link = shareLink, .head = req.method() == verb::head, .range = text(field::range),
                                                 .if_range = text(field::if_range), .if_match = text(field::if_match),
                                                 .if_none_match = text(field::if_none_match),
                                                 .visitor = {.address = access::visitorAddress(req), .user_agent = text(field::user_agent)}});
    } catch (const share::quota::Full& e) {
        const bool browser = shareLink && req.method() == verb::get && isPlainNodeId(server) && std::string_view(req[field::accept]).contains("text/html");
        auto res = browser ? toItsPage(req, token, server) : plainText(req, status::service_unavailable, share::quota::story(e.shortage, calledHere(req)));
        sayQuota(std::get<string_response>(res), e.shortage);
        return res;
    } catch (const proxy::front::Refused& e) {
        log::Registry::http()->debug("[a linked server's link] {}", e.what());
        if (e.why == proxy::front::Trouble::Unavailable) throw access::LinkUnavailable(e.what());
        return tryLater(req, e.why == proxy::front::Trouble::Busy ? kServerBusy : kServerAway);
    }
    const auto& head = answer.head;
    switch (head.status) {
        case 404: throw access::LinkUnavailable("the linked server has no such link");
        case 303:
            if (!shareLink || !isPlainNodeId(server)) throw access::LinkUnavailable("not a page of the linked server's");
            return toItsPage(req, token, server);
        case 409: return plainText(req, status::conflict, kLinkArchived);
        case 412: return jsonError(req, status::precondition_failed, "changed", "The content has changed since");
        case 429: throw access::TooManyRequests("This link is being opened too often; try again in a minute");
        case 503: return tryLater(req, kServerAway);
        default: break;
    }
    auto res = streamFor(req, answer, false);
    if (!head.delivers()) return res;
    // Always an attachment: nothing of a linked server's is ever a page of this one's.
    res.set(field::content_type, safeContentType(head.content_type, false));
    res.set(field::content_disposition, contentDisposition(false, head.filename));
    return res;
}

// What a linked server passes on ends when the link isn't that server's any more.
[[nodiscard]] model::preview::Response passing(model::preview::Response response, const std::string& id, const std::optional<std::string>& front) {
    if (auto* stream = front ? std::get_if<model::preview::StreamResponse>(&response) : nullptr)
        stream->mayContinue = [link = std::move(stream->mayContinue), server = share::packages::frontGuard(id, *front)] {
            return (!link || link()) && server();
        };
    return response;
}

// Never from one linked server through this one to a third.
[[nodiscard]] std::optional<std::string> linkedServer(const request& req, const std::optional<std::string>& front) {
    const auto params = access::parseQuery(std::string(req.target()));
    const auto via = params.find("via");
    if (via == params.end() || front) return std::nullopt;
    return via->second;
}
void refuseOnDeviceListener() {
    if (access::DevicePrincipalScope::current()) throw access::LinkUnavailable("links are not handed out on the device listener");
}

}

model::preview::Response throughPage(const request& req, const ws::Through& through, const uint64_t length, const proxy::front::Pull& upload) {
    const auto text = [&](const field name) { return std::string(req[name]); };
    const std::string target(req.target());
    proxy::front::PageWanted wanted{.method = std::string(req.method_string()), .path = target.substr(0, target.find('?')), .body = req.body(),
                                    .range = text(field::range), .if_range = text(field::if_range), .if_match = text(field::if_match),
                                    .if_none_match = text(field::if_none_match),
                                    .visitor = {.address = access::visitorAddress(req), .user_agent = text(field::user_agent)},
                                    .length = length, .digest = std::string(req["Content-Digest"]), .upload = upload};
    // Which link it is, the session says; what else the address holds is nobody's business over there.
    for (const auto& [name, value] : access::parseQuery(target))
        if (peer::proxy_lane::passesOn(name)) wanted.params.emplace(name, value);
    // As the lane itself would say it: uploads have a shape of their own for a refusal (upload/Resumable.cpp).
    const auto refuse = [&](const status st, const std::string_view code, const std::string_view message) {
        auto res = jsonError(req, st, code, message);
        if (wanted.path.starts_with("/upload/")) {
            auto& said = std::get<string_response>(res);
            said.body() = nlohmann::json{{"error", {{"code", code}, {"message", message}}}}.dump();
            said.prepare_payload();
        }
        return res;
    };
    if (wanted.body.size() > peer::proxy_lane::kMaxAskBody) return refuse(status::payload_too_large, "too_large", "The request is too long");

    const auto tryAgain = [&](const std::string_view code, const std::string_view message) {
        auto res = refuse(status::service_unavailable, code, message);
        std::get<string_response>(res).set(field::retry_after, std::to_string(proxy::front::kRetryAfter.count()));
        return res;
    };
    proxy::front::PageAnswer answer;
    try {
        answer = proxy::front::page(through, wanted);
    } catch (const share::quota::Full& e) {
        auto res = refuse(status::service_unavailable, "share_quota", share::quota::story(e.shortage, calledHere(req)));
        sayQuota(std::get<string_response>(res), e.shortage);
        return res;
    } catch (const proxy::front::Refused& e) {
        log::Registry::http()->debug("[a linked server's share page] {}", e.what());
        if (e.why == proxy::front::Trouble::Unavailable) return refuse(status::unauthorized, "unauthorized", "The link has to be opened again");
        if (e.why == proxy::front::Trouble::Busy) return tryAgain("busy", "Too much is running at the moment. Try again in a little while.");
        return tryAgain("proxy_away", "The files are on another server, and it can't be reached at the moment. Try again in a little while.");
    }
    if (!answer.bytes) {
        string_response res{static_cast<status>(answer.status), req.version()};
        res.set(field::content_type, "application/json");
        res.set(field::cache_control, "no-store");
        res.set("X-Content-Type-Options", "nosniff");
        if (!answer.retry_after.empty()) res.set(field::retry_after, answer.retry_after);
        if (!answer.etag.empty()) res.set(field::etag, answer.etag);
        res.body() = std::move(answer.json);
        res.prepare_payload();
        res.keep_alive(req.keep_alive());
        return res;
    }
    const auto& head = answer.bytes->head;
    switch (head.status) {
        case 404: return jsonError(req, status::not_found, "not_found", "Not found");
        case 409: return jsonError(req, status::conflict, "content_archived", "This file is archived in the cloud: it must be restored before it can be read");
        case 412: return jsonError(req, status::precondition_failed, "changed", "The content has changed since");
        case 429: return jsonError(req, status::too_many_requests, "busy", "Too many requests");
        case 303: case 503: return tryAgain("content_unavailable", "This can't be had at the moment. Try again in a little while.");
        default: break;
    }
    auto res = streamFor(req, *answer.bytes, head.shown);
    if (!head.delivers()) return res;
    // A type a browser would open as a page of this server's is never said, also where the page asked for something to show.
    const bool made = target.starts_with("/preview/derived") && head.content_type == "model/gltf-binary";
    const bool lines = head.content_type == "application/json" && !target.starts_with("/download");
    res.set(field::content_type, made || lines ? head.content_type : safeContentType(head.content_type, head.shown));
    if (target.starts_with("/download")) res.set(field::content_disposition, contentDisposition(head.shown, head.filename));
    if (head.pages) res.set("X-Vaulthalla-Page-Count", std::to_string(head.pages));
    return res;
}

model::preview::Response directLink(request&& req, const std::optional<std::string>& front) {
    const auto via = linkedServer(req, front);
    return tokenLink(std::move(req), "/download/link", [&](const std::string& token) -> model::preview::Response {
        if (via) {
            refuseOnDeviceListener();
            return passedOn(req, *via, token, true);
        }
        if (const auto answer = share::address::answerTo(token)) return theAnswer(req, *answer);
        access::Caller caller;
        try {
            caller = access::authenticateDirectLink(req, token, front);
        } catch (const access::OpensOnItsPage&) {
            return toItsPage(req, token);
        }
        const auto resolved = access::resolve(caller, {{"share", "1"}, {"path", "/"}}, access::Need::Download,
                                              access::Expect::Any);
        return passing(resolved.file ? serveFile(req, caller, resolved, false) : directory(req, caller, resolved),
                       resolved.share->principal->share_id, front);
    });
}

model::preview::Response package(request&& req, const std::optional<std::string>& front) {
    const auto via = linkedServer(req, front);
    return tokenLink(std::move(req), "/download/package", [&](const std::string& token) {
        if (via) {
            refuseOnDeviceListener();
            return passedOn(req, *via, token, false);
        }
        auto target = access::authenticatePackage(req, token);
        share::packages::Visit visit;
        try {
            share::packages::requireFront(target.share->principal->share_id, front);
            visit = share::packages::visit(target.share->principal->share_id);
        } catch (const ops::Refused& e) {
            throw access::LinkUnavailable(e.what());
        }
        auto filename = visit.contents.filename(*visit.package->link->name);
        if (const auto* only = visit.contents.single()) {
            // Under the name it was packed with.
            target.file = std::make_shared<fs::model::File>(*only->file);
            target.file->name = std::move(filename);
            target.entry = target.file;
            return passing(serveFile(req, {}, target, false), target.share->principal->share_id, front);
        }
        return passing(zip(req, {}, target, archive::plan(visit.contents), std::move(filename)), target.share->principal->share_id, front);
    });
}

}
