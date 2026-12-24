#include "protocols/http/handler/Handlers.hpp"

#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "log/Registry.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/handler/Archive.hpp"
#include "protocols/http/handler/Common.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/ContentChecksum.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"

#include <algorithm>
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

constexpr std::string_view kShareDownload = "share.download.http";

// On a HEAD: whether the bytes come at once ("yes"), or only after this server downloaded the file from a bucket ("no",
// "arriving" while it does). The console asks before it opens or downloads a file, and says so.
template <class Response>
void sayPresence(Response& res, const Presence presence) {
    res.set("X-Vaulthalla-On-Server",
            presence == Presence::Here ? "yes" : presence == Presence::Arriving ? "arriving" : "no");
}

[[nodiscard]] model::preview::Response directory(const request& req, const access::Caller& caller,
                                                 const access::Target& target) {
    const auto name = target.entry->name.empty() ? std::string{"download"} : target.entry->name;
    auto filename = name;
    if (!filename.ends_with(".zip")) filename += ".zip";

    // The walk authorizes every entry and fixes names and sizes; no file byte is read until the body is pulled.
    // HEAD stops here, with the exact length (STORE + known plaintext sizes) and the same refusals as GET.
    auto members = archive::plan(caller, target);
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
    spec.admit = [&](const bool startsAtZero) {
        if (target.share) return access::recordShareAccess(target, kShareDownload, true, std::nullopt, !startsAtZero);
        access::recordHumanAccess(caller, target, "download.archive");
        return true;
    };
    spec.mayContinue = access::shareDownloadGuard(target, kShareDownload);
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
    if (!inlineDisposition) spec.mayContinue = access::shareDownloadGuard(resolved, kShareDownload);
    spec.admit = [resolved, caller, inlineDisposition](const bool startsAtZero) {
        if (resolved.share)
            return access::recordShareAccess(resolved, inlineDisposition ? "share.content.http" : kShareDownload, true,
                                             resolved.file->size_bytes, !inlineDisposition && !startsAtZero);
        access::recordHumanAccess(caller, resolved, inlineDisposition ? "content" : "download");
        return true;
    };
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

model::preview::Response directLink(request&& req) {
    const auto params = access::parseQuery(std::string(req.target()));
    // The token is the whole credential: nothing past here (error logs included) sees it in the request target.
    req.target("/download/link");
    try {
        const auto token = params.find("t");
        if (token == params.end() || token->second.empty()) throw access::LinkUnavailable("no token");
        const auto caller = access::authenticateDirectLink(req, token->second);
        const auto resolved = access::resolve(caller, {{"share", "1"}, {"path", "/"}}, access::Need::Download,
                                              access::Expect::Any);
        auto response = resolved.file ? serveFile(req, caller, resolved, false) : directory(req, caller, resolved);
        std::visit([](auto& res) { res.set("X-Robots-Tag", "noindex, nofollow"); }, response);
        return response;
    } catch (const access::TooManyRequests& e) {
        return plainText(req, status::too_many_requests, std::string(e.what()) + "\n");
    } catch (const access::LinkUnavailable& e) {
        log::Registry::http()->debug("[DirectLink] refused: {}", e.what());
        return plainText(req, status::not_found, kLinkUnavailable);
    } catch (const access::Forbidden& e) {
        log::Registry::http()->debug("[DirectLink] refused: {}", e.what());
        return plainText(req, status::not_found, kLinkUnavailable);
    } catch (const access::NotFound&) {
        return plainText(req, status::not_found, kLinkUnavailable);
    } catch (const storage::ContentArchived& e) {
        log::Registry::http()->info("[DirectLink] {}", e.what());
        return plainText(req, status::conflict, kLinkArchived);
    } catch (const std::exception& e) {
        return errorFor(req, e);
    }
}

}
