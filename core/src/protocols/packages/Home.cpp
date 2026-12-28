#include "protocols/packages/Home.hpp"

#include "db/query/peer/Peer.hpp"
#include "db/query/share/Link.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "peer/PackageLane.hpp"
#include "peer/Peer.hpp"
#include "protocols/http/handler/Handlers.hpp"
#include "protocols/ws/handler/share/Packages.hpp"
#include "share/Link.hpp"
#include "share/Manager.hpp"
#include "share/RateLimiter.hpp"
#include "share/Token.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/curl/Http.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <list>
#include <mutex>
#include <optional>
#include <utility>

namespace vh::protocols::packages::home {

namespace home_detail {

namespace lane = vh::peer::package_lane;
namespace object = vh::peer::object;
using json = nlohmann::json;

// No step without progress may take longer. The other server gives up on a visitor who takes nothing before this one gives
// up on it, so that it is the one to say why.
constexpr std::chrono::seconds kNoProgress{150};

[[noreturn]] void refuseUnavailable() { throw ops::Refused(std::string(lane::kUnavailable), "This package isn't available there"); }

// The linked server as it is now, when it may hand out packages of this one.
[[nodiscard]] vh::peer::Record requireFront(const vh::peer::Principal& front) {
    auto row = db::query::peer::Peers::byId(front.peer_id);
    if (!row || row->revoked() || row->api_only || row->spki_sha256 != front.spki_hex || !row->packages.send) refuseUnavailable();
    return std::move(*row);
}

struct Visitor {
    std::string address{}, user_agent{};
};

[[nodiscard]] std::string text(const json& j, const char* field, const std::size_t max = 1024) {
    const auto it = j.find(field);
    if (it == j.end() || it->is_null()) return {};
    if (!it->is_string() || it->get_ref<const std::string&>().size() > max) throw ops::Invalid(std::string(field) + " is not valid");
    return it->get<std::string>();
}

// A header's value: nothing that could end the line it is written on.
[[nodiscard]] std::string value(const json& j, const char* field, const std::size_t max = 256) {
    auto out = text(j, field, max);
    if (std::ranges::any_of(out, [](const char c) { return c < 0x20 || c > 0x7e; }))
        throw ops::Invalid(std::string(field) + " is not valid");
    return out;
}

[[nodiscard]] Visitor visitorFrom(const json& payload) {
    const auto it = payload.find("visitor");
    if (it == payload.end() || !it->is_object()) throw ops::Invalid("visitor is required");
    return {.address = value(*it, "address", 64), .user_agent = value(*it, "user_agent", 512)};
}

// A share link that is just a download goes the same way as a package. Its key opens no package, and a package's no share.
[[nodiscard]] bool isShareLink(const json& payload) {
    const auto kind = text(payload, "kind", 16);
    if (!kind.empty() && kind != lane::kShareLink) throw ops::Invalid("kind is not valid");
    return !kind.empty();
}

// The other server limits its visitors, and names them. These limits hold whatever it says: per package for everybody who
// comes through it, and per address it names. A limiter forgets what it hasn't seen for longest when it is full, so each kind
// of count has its own, and only packages there are get counted: made-up links and addresses can't push out a real count.
void requireRate(const std::string& step, const std::string& token, const Visitor& visitor) {
    using vh::share::RateLimitPolicy;
    using namespace std::chrono_literals;
    static vh::share::RateLimiter packages, visitors;
    const auto one = step == "open" ? RateLimitPolicy{.max_attempts = 30, .window = 5min}
                     : step == "code" ? RateLimitPolicy{.max_attempts = 5, .window = 15min}
                                      : RateLimitPolicy{.max_attempts = 8, .window = 15min};
    const auto all = step == "open" ? RateLimitPolicy{.max_attempts = 600, .window = 5min}
                     : step == "code" ? RateLimitPolicy{.max_attempts = 60, .window = 15min}
                                      : RateLimitPolicy{.max_attempts = 120, .window = 15min};
    std::shared_ptr<vh::share::Link> link;
    try {
        link = db::query::share::Link::getByLookupId(vh::share::Token::parse(token).lookup_id);
    } catch (const std::invalid_argument&) {
    }
    if (!link) refuseUnavailable();
    const auto package = step + '|' + link->id;
    if (!packages.check(package, all).allowed || !visitors.check(package + '|' + visitor.address, one).allowed)
        throw ops::Refused(std::string(lane::kBusy), "Too many tries. Try again later.");
}

// ---- the answer a visitor of this server would get, as the other one needs it

[[nodiscard]] std::string field(const http::model::preview::Response& response, const http::field name) {
    return std::visit([&](const auto& res) {
        const auto it = res.find(name);
        return it == res.end() ? std::string{} : std::string(it->value());
    }, response);
}

// filename*=UTF-8''<percent-encoded>, as Router::attachmentContentDisposition writes it.
[[nodiscard]] std::string filenameOf(const std::string& disposition) {
    constexpr std::string_view marker = "filename*=UTF-8''";
    const auto at = disposition.find(marker);
    if (at == std::string::npos) return "download";
    std::string out;
    for (std::size_t i = at + marker.size(); i < disposition.size() && disposition[i] != ';'; ++i) {
        uint8_t byte = 0;
        if (disposition[i] == '%' && i + 2 < disposition.size() &&
            std::from_chars(disposition.data() + i + 1, disposition.data() + i + 3, byte, 16).ptr == disposition.data() + i + 3) {
            out += static_cast<char>(byte);
            i += 2;
        } else out += disposition[i];
    }
    return out;
}

// The size behind the slash of a Content-Range.
[[nodiscard]] std::optional<uint64_t> sizeOf(const std::string& range) {
    const auto slash = range.rfind('/');
    uint64_t size = 0;
    if (slash == std::string::npos ||
        std::from_chars(range.data() + slash + 1, range.data() + range.size(), size).ptr != range.data() + range.size())
        return std::nullopt;
    return size;
}

[[nodiscard]] lane::Head headOf(const http::model::preview::Response& response) {
    const auto status = std::visit([](const auto& res) { return static_cast<unsigned>(res.result_int()); }, response);
    lane::Head head{.status = status, .etag = field(response, http::field::etag)};
    if (const auto* stream = std::get_if<http::model::preview::StreamResponse>(&response); stream && head.delivers()) {
        const auto size = status == 206 ? sizeOf(field(response, http::field::content_range)) : std::make_optional(stream->length);
        if (!size) return {.status = 503};
        head.size = *size;
        head.first = stream->offset;
        head.length = stream->length;
        head.filename = filenameOf(field(response, http::field::content_disposition));
        head.content_type = field(response, http::field::content_type);
        return head;
    }
    switch (status) {
        case 416: head.size = sizeOf(field(response, http::field::content_range)).value_or(0); return head;
        case 303: case 304: case 412: case 409: case 429: return head;
        // Whatever stands in the way of who asks, there is no such package for them.
        case 400: case 401: case 403: case 404: case 410: return {.status = 404};
        default: return {.status = 503};
    }
}

// ---- downloads under way

struct Sending {
    uint32_t peerId{};
    std::atomic<bool> cancelled{false};
};

class Sendings {
public:
    [[nodiscard]] std::shared_ptr<Sending> start(const uint32_t peerId) {
        std::scoped_lock lock(mutex_);
        std::erase_if(all_, [](const auto& item) { return item.expired(); });
        if (all_.size() >= kAtOnce) return nullptr;
        auto sending = std::make_shared<Sending>();
        sending->peerId = peerId;
        all_.push_back(sending);
        return sending;
    }
    // Of one linked server, or of all.
    void cancel(const std::optional<uint32_t> peerId) {
        std::scoped_lock lock(mutex_);
        for (const auto& item : all_)
            if (const auto sending = item.lock(); sending && (!peerId || sending->peerId == *peerId)) sending->cancelled.store(true);
    }
    [[nodiscard]] unsigned running() {
        std::scoped_lock lock(mutex_);
        std::erase_if(all_, [](const auto& item) { return item.expired(); });
        return static_cast<unsigned>(all_.size());
    }

private:
    std::mutex mutex_;
    std::list<std::weak_ptr<Sending>> all_;
};

// Never destroyed: the link service's destructor cancels once more while the process exits.
[[nodiscard]] Sendings& sendings() {
    static auto& value = *new Sendings;
    return value;
}

[[nodiscard]] Serve& serveHook() {
    static Serve value;
    return value;
}
[[nodiscard]] Send& sendHook() {
    static Send value;
    return value;
}

[[nodiscard]] object::FetchResult send(const vh::peer::Record& front, const object::RawRequest& request, object::FetchOptions options) {
    if (const auto& stand_in = sendHook()) return stand_in(front, request, options);
    const auto links = vh::peer::linkService();
    if (!links) return {};
    options.tls = links->clientTls();
    options.cancelled = [asked = options.cancelled, &transfers = links->transfers()] { return transfers.stopping() || asked(); };
    object::KeptConnection connection;
    return object::exchange(front, request, options, {}, {}, connection);
}

}
namespace detail = home_detail;

nlohmann::json visit(const peer::Principal& front, const nlohmann::json& payload) {
    const auto row = detail::requireFront(front);
    const auto step = detail::text(payload, "step", 16);
    if (step != "open" && step != "code" && step != "confirm") throw ops::Invalid("step is open, code or confirm");
    const auto visitor = detail::visitorFrom(payload);
    detail::requireRate(step, detail::text(payload, "token", 256), visitor);

    const auto some = [](const std::string& text) { return text.empty() ? std::nullopt : std::make_optional(text); };
    auto answer = ws::handler::share::PackageVisitor::answer(
        "package.public." + step, payload,
        {.address = some(visitor.address), .userAgent = some(visitor.user_agent), .front = row.node_id,
         .shareLink = detail::isShareLink(payload)});
    if (const auto package = answer.find("package"); package != answer.end()) {
        const auto path = package->at("download_path").get<std::string>();
        answer["download_token"] = path.substr(path.find('=') + 1);
        package->erase("download_path");
    }
    return answer;
}

void fetch(const peer::Principal& front, const nlohmann::json& payload, const std::function<void(nlohmann::json)>& answer) {
    // On the list first, then looked at: whatever ends it from here on finds it there, a switch or a link that goes meanwhile too.
    const auto sending = detail::sendings().start(front.peer_id);
    const auto row = detail::requireFront(front);
    if (!sending) throw ops::Refused(std::string(detail::lane::kBusy), "Too many downloads at once");
    if (const auto links = vh::peer::linkService(); links && links->transfers().stopping()) sending->cancelled.store(true);
    // A file that is only in a bucket is fetched on this thread, and that ends with the download too.
    const storage::s3::curl::http::ScopedCancellation ending(&sending->cancelled);
    const auto request = detail::text(payload, "request", 64);
    if (!detail::lane::parseTarget(detail::lane::target(request))) throw ops::Invalid("request is not valid");
    const auto method = detail::text(payload, "method", 8);
    if (method != "GET" && method != "HEAD") throw ops::Invalid("method is GET or HEAD");
    const auto token = detail::value(payload, "token");
    if (!std::ranges::all_of(token, [](const char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-';
        }))
        detail::refuseUnavailable();
    const auto visitor = detail::visitorFrom(payload);

    const bool shareLink = detail::isShareLink(payload);
    http::request req{method == "HEAD" ? http::verb::head : http::verb::get,
                      std::string(shareLink ? vh::share::kDirectDownloadPath : vh::share::kPackageDownloadPath) + token, 11};
    req.set("X-Real-IP", visitor.address);
    req.set(http::field::user_agent, visitor.user_agent);
    for (const auto& [name, header] : {std::pair{"range", http::field::range}, {"if_range", http::field::if_range},
                                       {"if_match", http::field::if_match}, {"if_none_match", http::field::if_none_match}})
        if (const auto text = detail::value(payload, name); !text.empty()) req.set(header, text);

    const auto& serve = detail::serveHook();
    auto response = serve       ? serve(std::move(req), row.node_id)
                    : shareLink ? http::handler::directLink(std::move(req), row.node_id)
                                : http::handler::package(std::move(req), row.node_id);
    const auto head = detail::headOf(response);
    auto* stream = std::get_if<http::model::preview::StreamResponse>(&response);
    const bool bytes = stream && head.delivers() && !stream->headOnly && stream->reader && head.length > 0;

    using Why = http::model::preview::StreamEnd::Why;
    uint64_t sent = 0;
    auto why = bytes ? Why::Left : Why::Sent;
    answer({{"head", detail::lane::toJson(head)}});
    if (bytes) {
        // Why it ends early, where this server is the one that knows.
        std::optional<Why> here;
        const auto ended = [&] {
            const auto links = vh::peer::linkService();
            if (links && links->transfers().stopping()) here = Why::Stopping;
            else if (sending->cancelled.load() || (stream->mayContinue && !stream->mayContinue())) here = Why::Refused;
            return here.has_value();
        };
        stream->reader->interruptWith([sending] { return sending->cancelled.load(); });
        const peer::object::RawRequest put{
            .method = "PUT",
            .target = detail::lane::target(request),
            .headers = {{"Content-Type", "application/octet-stream"}},
            .bodyLength = head.length,
            .body = [&](const std::span<uint8_t> out) -> std::size_t {
                if (ended()) return 0;  // an early end: the other server lets the download fail
                // What was handed over before this is on its way.
                if (stream->onSent) stream->onSent(sent);
                std::size_t n = 0;
                try {
                    n = stream->reader->read(stream->offset + sent, out);
                } catch (...) {
                    if (!ended()) here = Why::Failed;
                    throw;
                }
                sent += n;
                return n;
            },
        };
        try {
            const auto result = detail::send(row, put, {.ioTimeout = detail::kNoProgress, .connectTimeout = std::chrono::seconds(10),
                                                        .cancelled = [sending] { return sending->cancelled.load(); }});
            if (result.status == peer::object::FetchStatus::Complete && result.http_status == 200 && sent == head.length) why = Why::Sent;
            else
                log::Registry::http()->debug("[Packages] A download through linked server {} ended after {} of {} bytes: {}", row.id,
                                             sent, head.length, result.error);
        } catch (const std::exception& e) {
            log::Registry::http()->warn("[Packages] Aborting a download through linked server {} after {} of {} bytes: {}", row.id,
                                        sent, head.length, e.what());
        }
        stream->reader->interruptWith({});
        if (why != Why::Sent && here) why = *here;
    }
    if (stream && stream->onFinish) stream->onFinish({.sent = sent, .why = why});
}

void cancel(const uint32_t peerId) { detail::sendings().cancel(peerId); }
void cancelAll() { detail::sendings().cancel(std::nullopt); }
unsigned running() { return detail::sendings().running(); }

void setServeForTesting(Serve serve) { detail::serveHook() = std::move(serve); }
void setSendForTesting(Send send) { detail::sendHook() = std::move(send); }

}
