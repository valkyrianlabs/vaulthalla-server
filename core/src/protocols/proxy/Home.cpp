#include "protocols/proxy/Home.hpp"

#include "db/query/peer/Peer.hpp"
#include "db/query/peer/ProxyLink.hpp"
#include "auth/session/Manager.hpp"
#include "db/query/share/Link.hpp"
#include "db/query/share/Session.hpp"
#include "log/Registry.hpp"
#include "notifications/ShareDownloads.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "peer/ProxyLane.hpp"
#include "peer/Peer.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/AccessHooks.hpp"
#include "protocols/http/handler/Handlers.hpp"
#include "protocols/http/upload/Resumable.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/core/Refusal.hpp"
#include "protocols/ws/handler/fs/Storage.hpp"
#include "protocols/ws/handler/share/Packages.hpp"
#include "protocols/ws/handler/share/Sessions.hpp"
#include "runtime/Deps.hpp"
#include "share/Link.hpp"
#include "share/Manager.hpp"
#include "share/Packages.hpp"
#include "share/Principal.hpp"
#include "share/RateLimiter.hpp"
#include "share/Session.hpp"
#include "share/Token.hpp"
#include "share/Transfers.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/curl/Http.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

namespace vh::protocols::proxy::home {

namespace home_detail {

namespace lane = vh::peer::proxy_lane;
namespace object = vh::peer::object;
using json = nlohmann::json;

// No step without progress may take longer. The other server gives up on a visitor who takes nothing before this one gives
// up on it, so that it is the one to say why.
constexpr std::chrono::seconds kNoProgress{150};

[[noreturn]] void refuseUnavailable() { throw ops::Refused(std::string(lane::kUnavailable), "This package isn't available there"); }

// The linked server as it is now, when it may hand out packages of this one.
[[nodiscard]] vh::peer::Record requireFront(const vh::peer::Principal& front) {
    auto row = db::query::peer::Peers::byId(front.peer_id);
    if (!row || row->revoked() || row->api_only || row->spki_sha256 != front.spki_hex || !row->proxy.allowed()) refuseUnavailable();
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

// A package, a share link's bare address, or its page. The key of one opens none of the others.
enum class Kind { Package, Link, Page };
[[nodiscard]] Kind kindOf(const json& payload) {
    const auto kind = text(payload, "kind", 16);
    if (kind == lane::kShareLink) return Kind::Link;
    if (kind == lane::kPage) return Kind::Page;
    if (!kind.empty()) throw ops::Invalid("kind is not valid");
    return Kind::Package;
}

// The other server limits its visitors, and names them. These limits hold whatever it says: per package for everybody who
// comes through it, and per address it names. A limiter forgets what it hasn't seen for longest when it is full, so each kind
// of count has its own, and only packages there are get counted: made-up links and addresses can't push out a real count.
std::shared_ptr<vh::share::Link> requireRate(const std::string& step, const std::string& token, const Visitor& visitor) {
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
    return link;
}

// What the other server is told about a link of this one that it hands out.
[[nodiscard]] json linkJson(const vh::share::Link& link) {
    const bool package = link.target_type == vh::share::TargetType::Package;
    return lane::toJson(lane::LinkInfo{.id = link.id, .kind = package ? "package" : vh::share::to_string(link.link_type),
                                       .address = link.address, .expires_at = link.expires_at});
}
// The link a download is asked for with: by its own token, or by the session that confirmed an address for it.
[[nodiscard]] json linkOf(const std::string& token) {
    std::shared_ptr<vh::share::Link> link;
    vh::share::ParsedToken parsed;
    try {
        parsed = vh::share::Token::parse(token);
    } catch (const std::invalid_argument&) {
        return nullptr;  // not a link: a number of share::address::check
    }
    if (parsed.kind == vh::share::TokenKind::PublicShare) link = db::query::share::Link::getByLookupId(parsed.lookup_id);
    else if (const auto session = db::query::share::Session::getByLookupId(parsed.lookup_id)) link = db::query::share::Link::get(session->share_id);
    return link ? linkJson(*link) : json(nullptr);
}

// ---- the answer a visitor of this server would get, as the other one needs it

// `name`: a boost::beast::http::field, or the name of a header that has none.
template <class Name>
[[nodiscard]] std::string field(const http::model::preview::Response& response, const Name& name) {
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

[[nodiscard]] unsigned statusOf(const http::model::preview::Response& response) {
    return std::visit([](const auto& res) { return static_cast<unsigned>(res.result_int()); }, response);
}

[[nodiscard]] lane::Head headOf(const http::model::preview::Response& response) {
    const auto status = statusOf(response);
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

// ---- how fast

// One for each linked server, shared by everything big that is sent through it: whoever wants to send more waits until what the
// others took before is through. A change of the limit counts from the next piece on.
class Pace {
public:
    using Clock = std::chrono::steady_clock;

    // As it is in the database, for the first one since this server started.
    void start(const uint64_t bytesPerSecond) {
        std::scoped_lock lock(mutex_);
        if (!std::exchange(known_, true)) rate_ = bytesPerSecond;
    }
    void limit(const uint64_t bytesPerSecond) {
        std::scoped_lock lock(mutex_);
        known_ = true;
        rate_ = bytesPerSecond;
        next_ = {};
        changed_.notify_all();
    }
    // How much to read at once, so that a low limit still moves something every second.
    [[nodiscard]] std::size_t piece(const std::size_t wanted) {
        std::scoped_lock lock(mutex_);
        return rate_ == 0 ? wanted : std::min(wanted, static_cast<std::size_t>(std::max<uint64_t>(rate_ / 4, 4096)));
    }
    // Waits for the turn of `bytes`, or until `stop` says so.
    void take(const std::size_t bytes, const std::function<bool()>& stop) {
        std::unique_lock lock(mutex_);
        if (rate_ == 0) return;
        const auto now = Clock::now();
        // What nobody used in the last moment isn't made up for.
        const auto start = std::max(next_, now - std::chrono::milliseconds(100));
        next_ = start + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(static_cast<double>(bytes) / static_cast<double>(rate_)));
        const auto mine = next_;
        while (rate_ != 0 && Clock::now() < mine && next_ >= mine && !stop())
            changed_.wait_until(lock, std::min(mine, Clock::now() + std::chrono::milliseconds(200)));
    }

private:
    std::mutex mutex_;
    std::condition_variable changed_;
    bool known_{false};
    uint64_t rate_{0};
    Clock::time_point next_{};
};

[[nodiscard]] std::shared_ptr<Pace> pace(const uint32_t peerId) {
    static std::mutex mutex;
    static auto& all = *new std::map<uint32_t, std::shared_ptr<Pace>>;
    std::scoped_lock lock(mutex);
    auto& one = all[peerId];
    if (!one) one = std::make_shared<Pace>();
    return one;
}

// ---- downloads under way

struct Sending {
    uint32_t peerId{};
    bool little{false};  // a list or a preview: not one of the downloads
    std::atomic<bool> cancelled{false};
};

class Sendings {
public:
    [[nodiscard]] std::shared_ptr<Sending> start(const uint32_t peerId, const bool little) {
        std::scoped_lock lock(mutex_);
        if (count(little) >= (little ? kLittleAtOnce : kAtOnce)) return nullptr;
        auto sending = std::make_shared<Sending>();
        sending->peerId = peerId;
        sending->little = little;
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
        return count(false);
    }

private:
    [[nodiscard]] unsigned count(const bool little) {
        std::erase_if(all_, [](const auto& item) { return item.expired(); });
        return static_cast<unsigned>(std::ranges::count_if(all_, [&](const auto& item) {
            const auto sending = item.lock();
            return sending && sending->little == little;
        }));
    }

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

// Connections to linked servers that are open and have nothing to do. A page asks for a hundred thumbnails, and dialling for
// each would take longer than sending it. The other end closes one it hasn't heard from for a while, and drops it when the two
// aren't linked any more, so one from here may be dead: `exchange` finds that out and dials again.
class Connections {
public:
    using Clock = std::chrono::steady_clock;

    [[nodiscard]] std::unique_ptr<object::KeptConnection> take(const uint32_t peerId) {
        std::scoped_lock lock(mutex_);
        prune();
        auto& idle = idle_[peerId];
        if (idle.empty()) return std::make_unique<object::KeptConnection>();
        auto connection = std::move(idle.back().connection);
        idle.pop_back();
        return connection;
    }
    void giveBack(const uint32_t peerId, std::unique_ptr<object::KeptConnection> connection) {
        if (!connection->open()) return;
        std::scoped_lock lock(mutex_);
        prune();
        if (auto& idle = idle_[peerId]; idle.size() < kIdle) idle.push_back({std::move(connection), Clock::now()});
    }
    void drop(const std::optional<uint32_t> peerId) {
        std::scoped_lock lock(mutex_);
        if (peerId) idle_.erase(*peerId);
        else idle_.clear();
    }

private:
    static constexpr std::size_t kIdle = 8;
    static constexpr std::chrono::seconds kUseful{45};
    struct Item {
        std::unique_ptr<object::KeptConnection> connection;
        Clock::time_point since;
    };
    void prune() {
        for (auto& [_, idle] : idle_) std::erase_if(idle, [now = Clock::now()](const Item& item) { return now - item.since > kUseful; });
    }

    std::mutex mutex_;
    std::map<uint32_t, std::vector<Item>> idle_;
};

[[nodiscard]] Connections& connections() {
    static auto& value = *new Connections;
    return value;
}

[[nodiscard]] object::FetchResult send(const vh::peer::Record& front, const object::RawRequest& request, object::FetchOptions options,
                                       const object::HeaderSink& onHeader = {}, const object::BodySink& onBody = {}) {
    if (const auto& stand_in = sendHook()) return stand_in(front, request, options, onHeader, onBody);
    const auto links = vh::peer::linkService();
    if (!links) return {};
    options.tls = links->clientTls();
    options.cancelled = [asked = options.cancelled, &transfers = links->transfers()] { return transfers.stopping() || asked(); };
    auto connection = connections().take(front.id);
    const auto result = object::exchange(front, request, options, onHeader, onBody, *connection);
    connections().giveBack(front.id, std::move(connection));
    return result;
}

// ---- the share page

// Something that is in memory already, as a body.
class InMemory final : public storage::PlaintextReader {
public:
    explicit InMemory(std::vector<uint8_t> bytes) : bytes_(std::move(bytes)) {}
    [[nodiscard]] uint64_t size() const override { return bytes_.size(); }
    [[nodiscard]] const storage::Generation& generation() const override { return generation_; }
    std::size_t read(const uint64_t offset, const std::span<uint8_t> out) override {
        if (offset >= bytes_.size()) return 0;
        const auto n = std::min<std::size_t>(out.size(), bytes_.size() - static_cast<std::size_t>(offset));
        std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset), n, out.begin());
        return n;
    }

private:
    std::vector<uint8_t> bytes_;
    storage::Generation generation_{};
};

// The visitor, as a session that nobody else has: what answers this server's own visitors answers it.
[[nodiscard]] std::shared_ptr<ws::Session> sessionOf(const Visitor& visitor) {
    auto session = std::make_shared<ws::Session>(std::make_shared<ws::Router>());
    session->ipAddress = visitor.address;
    session->userAgent = visitor.user_agent;
    return session;
}

[[nodiscard]] std::shared_ptr<vh::share::Manager> shareManager() {
    auto manager = http::access::hooks::shareManager()();
    if (!manager) throw std::runtime_error("Share services are unavailable");
    return manager;
}

// The three steps before a visitor is in. The answers are the page's own at this server (share.session.open,
// share.email.challenge.*), but whatever is wrong with the link is one refusal, as for a package.
[[nodiscard]] json visitPage(const vh::peer::Record& front, const std::string& step, const json& payload, const Visitor& visitor) {
    using ws::handler::share::Sessions;
    const auto token = text(payload, "token", 256);
    try {
        const auto link = shareManager()->resolvePublicLink(token, vh::share::LinkKind::Share);
        vh::share::packages::requireFront(*link, front.node_id);
    } catch (const ops::Refused&) {
        throw;
    } catch (const std::exception& e) {
        log::Registry::http()->debug("[Proxy Mirror] A link that linked server {} was asked for doesn't open: {}", front.id, e.what());
        refuseUnavailable();
    }

    const auto session = sessionOf(visitor);
    // Those handlers keep the session for the cookie of a visitor of this server. This one has none.
    const struct Forget {
        const std::shared_ptr<ws::Session>& session;
        ~Forget() {
            if (const auto& manager = runtime::Deps::get().sessionManager) manager->remove(session);
        }
    } forget{session};
    try {
        if (step == "open")
            return Sessions::open({{"public_token", token}, {"session_token", text(payload, "session_token", 256)}}, session);
        if (step == "code")
            return Sessions::startEmailChallenge({{"public_token", token}, {"session_token", text(payload, "session_token", 256)},
                                                  {"email", text(payload, "email", 320)}}, session);
        return Sessions::confirmEmailChallenge({{"session_id", text(payload, "session_id", 64)}, {"code", text(payload, "code", 32)},
                                                {"session_token", text(payload, "session_token", 256)},
                                                {"challenge_id", text(payload, "challenge_id", 64)}}, session);
    } catch (const ops::Refused&) {
        throw;
    } catch (const ops::Invalid&) {
        throw;
    } catch (const ops::Error& e) {
        log::Registry::http()->debug("[Proxy Mirror] {} refused: {}", step, e.what());
        if (step == "confirm") throw ops::Refused("package_code_refused", "That code isn't right, or it is too old");
        refuseUnavailable();
    }
}

// Whether the visitor's session is still good, and its link still the other server's to hand out.
[[nodiscard]] std::optional<std::string> enter(const std::shared_ptr<ws::Session>& session, const std::string& token, const std::string& front) {
    try {
        auto principal = shareManager()->resolvePrincipal(token, session->ipAddress, session->userAgent);
        if (!principal || principal->grant.target_type == vh::share::TargetType::Package) return std::nullopt;
        const auto id = principal->share_id;
        vh::share::packages::requireFront(id, front);
        session->setSharePrincipal(std::move(principal), token);
        return id;
    } catch (const std::exception& e) {
        log::Registry::http()->debug("[Proxy Mirror] A visitor's session is over: {}", e.what());
        return std::nullopt;
    }
}

[[nodiscard]] http::string_response little(const http::request& req, const http::status status, const json& body) {
    http::string_response res{status, req.version()};
    res.set(http::field::content_type, "application/json");
    res.body() = body.dump();
    return res;
}

// What fs.list or fs.metadata answers.
[[nodiscard]] http::model::preview::Response listing(const http::request& req, const std::string& path, const std::string& folder,
                                                     const std::shared_ptr<ws::Session>& session) {
    try {
        const json payload{{"path", folder.empty() ? "/" : folder}};
        return little(req, http::status::ok, path == lane::kList ? ws::handler::fs::Storage::list(payload, session)
                                                                 : ws::handler::fs::Storage::metadata(payload, session));
    } catch (...) {
        auto reply = ws::core::describeCurrentError();
        return little(req, http::status::bad_request, {{"error", reply.message}, {"code", reply.data.value("code", "")}});
    }
}

[[nodiscard]] std::string encoded(const std::string_view text) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    for (const char c : text) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.') out += c;
        else (((out += '%') += kHex[static_cast<unsigned char>(c) >> 4]) += kHex[static_cast<unsigned char>(c) & 0x0F]);
    }
    return out;
}

// The visitor's request, as this server's own share page would send it.
[[nodiscard]] http::request requestOf(const std::string& method, const std::string& path, const json& payload, const Visitor& visitor) {
    auto target = path + "?share=1";
    if (const auto params = payload.find("params"); params != payload.end()) {
        if (!params->is_object() || params->size() > 16) throw ops::Invalid("params is not valid");
        for (const auto& [name, param] : params->items()) {
            if (!lane::passesOn(name) || !param.is_string() || param.get_ref<const std::string&>().size() > 8192)
                throw ops::Invalid("params is not valid");
            target += '&' + name + '=' + encoded(param.get_ref<const std::string&>());
        }
    }
    http::request req{boost::beast::http::string_to_verb(method), target, 11};
    req.set("X-Real-IP", visitor.address);
    req.set(http::field::user_agent, visitor.user_agent);
    for (const auto& [name, header] : {std::pair{"range", http::field::range}, {"if_range", http::field::if_range},
                                       {"if_match", http::field::if_match}, {"if_none_match", http::field::if_none_match}})
        if (const auto text = value(payload, name); !text.empty()) req.set(header, text);
    if (const auto digest = value(payload, "digest"); !digest.empty()) req.set("Content-Digest", digest);
    if (auto body = text(payload, "body", lane::kMaxAskBody); !body.empty()) {
        req.set(http::field::content_type, "application/json");
        req.body() = std::move(body);
        req.prepare_payload();
    }
    return req;
}

// A preview or a long list lies in memory; from here on it is a body like any other.
[[nodiscard]] http::model::preview::Response streamed(http::model::preview::Response response) {
    std::vector<uint8_t> bytes;
    if (auto* picture = std::get_if<http::vector_response>(&response)) bytes = std::move(picture->body());
    else if (const auto* words = std::get_if<http::string_response>(&response); words && statusOf(response) == 200)
        bytes.assign(words->body().begin(), words->body().end());
    if (bytes.empty()) return response;
    http::model::preview::StreamResponse out;
    std::visit([&](const auto& res) {
        out.result(res.result());
        for (const auto name : {http::field::etag, http::field::content_type})
            if (const auto it = res.find(name); it != res.end()) out.set(name, it->value());
        if (const auto it = res.find("X-Vaulthalla-Page-Count"); it != res.end()) out.set("X-Vaulthalla-Page-Count", it->value());
    }, response);
    if (out[http::field::etag].empty()) out.set(http::field::etag, "\"list\"");
    out.length = bytes.size();
    out.reader = std::make_shared<InMemory>(std::move(bytes));
    return out;
}

// A few lines of JSON go back in the frame; nullopt for anything else.
[[nodiscard]] std::optional<json> inlineJson(const http::model::preview::Response& response) {
    const auto status = statusOf(response);
    const auto* words = std::get_if<http::string_response>(&response);
    if (!words || status == 304 || words->body().size() > lane::kMaxInline) return std::nullopt;
    json out{{"status", status}, {"body", words->body()}};
    if (const auto after = field(response, http::field::retry_after); !after.empty()) out["retry_after"] = after;
    if (const auto etag = field(response, http::field::etag); !etag.empty()) out["etag"] = etag;
    return out;
}

}
namespace detail = home_detail;

nlohmann::json visit(const peer::Principal& front, const nlohmann::json& payload) {
    const auto row = detail::requireFront(front);
    const auto kind = detail::kindOf(payload);
    const auto step = detail::text(payload, "step", 16);
    if (step != "open" && step != "code" && step != "confirm") throw ops::Invalid("step is open, code or confirm");
    const auto visitor = detail::visitorFrom(payload);
    const auto link = detail::requireRate(step, detail::text(payload, "token", 256), visitor);
    if (kind == detail::Kind::Page) {
        auto answer = detail::visitPage(row, step, payload, visitor);
        answer["link"] = detail::linkJson(*link);
        return answer;
    }
    if (kind != detail::Kind::Package) throw ops::Invalid("kind is not valid");

    const auto some = [](const std::string& text) { return text.empty() ? std::nullopt : std::make_optional(text); };
    auto answer = ws::handler::share::PackageVisitor::answer(
        "package.public." + step, payload,
        {.address = some(visitor.address), .userAgent = some(visitor.user_agent), .front = row.node_id});
    if (const auto package = answer.find("package"); package != answer.end()) {
        const auto path = package->at("download_path").get<std::string>();
        answer["download_token"] = path.substr(path.find('=') + 1);
        package->erase("download_path");
    }
    answer["link"] = detail::linkJson(*link);
    return answer;
}

namespace home_detail {

// Ends what is under way when the visitor's link isn't the other server's to hand out any more.
[[nodiscard]] std::function<bool()> cutShort(const std::shared_ptr<Sending>& sending) {
    return [sending] { return sending->cancelled.load(); };
}

// Sends the body of `response` to the visitor who waits for `request`, after `head` was given out.
void deliver(const vh::peer::Record& front, const std::string& request, const lane::Head& head,
             http::model::preview::StreamResponse& stream, const std::shared_ptr<Sending>& sending) {
    using Why = http::model::preview::StreamEnd::Why;
    uint64_t sent = 0;
    auto why = Why::Left;
    // Why it ends early, where this server is the one that knows.
    std::optional<Why> here;
    const auto ended = [&] {
        const auto links = vh::peer::linkService();
        if (links && links->transfers().stopping()) here = Why::Stopping;
        else if (sending->cancelled.load() || (stream.mayContinue && !stream.mayContinue())) here = Why::Refused;
        return here.has_value();
    };
    stream.reader->interruptWith(cutShort(sending));
    const auto speed = sending->little ? nullptr : pace(front.id);
    const object::RawRequest put{
        .method = "PUT",
        .target = lane::target(request),
        .headers = {{"Content-Type", "application/octet-stream"}},
        .bodyLength = head.length,
        .body = [&](const std::span<uint8_t> out) -> std::size_t {
            if (ended()) return 0;  // an early end: the other server lets the download fail
            // What was handed over before this is on its way.
            if (stream.onSent) stream.onSent(sent);
            std::size_t n = 0;
            try {
                n = stream.reader->read(stream.offset + sent, speed ? out.first(speed->piece(out.size())) : out);
            } catch (...) {
                if (!ended()) here = Why::Failed;
                throw;
            }
            if (speed) speed->take(n, [&] { return sending->cancelled.load(); });
            sent += n;
            return n;
        },
    };
    try {
        const auto result = send(front, put, {.ioTimeout = kNoProgress, .connectTimeout = std::chrono::seconds(10), .cancelled = cutShort(sending)});
        if (result.status == object::FetchStatus::Complete && result.http_status == 200 && sent == head.length) why = Why::Sent;
        else
            log::Registry::http()->debug("[Proxy Mirror] A download through linked server {} ended after {} of {} bytes: {}", front.id, sent,
                                         head.length, result.error);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Proxy Mirror] Aborting a download through linked server {} after {} of {} bytes: {}", front.id, sent,
                                    head.length, e.what());
    }
    stream.reader->interruptWith({});
    if (why != Why::Sent && here) why = *here;
    if (stream.onFinish) stream.onFinish({.sent = sent, .why = why});
}

// Says what the visitor gets, then sends the bytes that belong to it.
void answerWith(const vh::peer::Record& front, const std::string& request, http::model::preview::Response response, const lane::Head& head,
                const std::shared_ptr<Sending>& sending, const std::function<void(json)>& answer, json link = nullptr) {
    auto* stream = std::get_if<http::model::preview::StreamResponse>(&response);
    json said{{"head", lane::toJson(head)}};
    if (!link.is_null()) said["link"] = std::move(link);
    answer(std::move(said));
    if (stream && head.delivers() && !stream->headOnly && stream->reader && head.length > 0) return deliver(front, request, head, *stream, sending);
    if (stream && stream->onFinish) stream->onFinish({.sent = 0, .why = http::model::preview::StreamEnd::Why::Sent});
}

// What a visitor uploads: the upload's own rules first, then the bytes, which this server goes and gets.
[[nodiscard]] http::model::preview::Response receivePart(const vh::peer::Record& front, const std::string& request, const http::request& req,
                                                         const uint64_t length, const std::shared_ptr<Sending>& sending,
                                                         const std::function<bool()>& mayContinue) {
    namespace resumable = http::upload::resumable;
    auto begun = resumable::beginPart(req, length);
    if (begun.refusal) return std::move(*begun.refusal);
    const auto started = std::chrono::steady_clock::now();
    try {
        const auto result = length == 0 ? object::FetchResult{.status = object::FetchStatus::Complete, .http_status = 200}
                                        : send(front, {.method = "GET", .target = lane::target(request)},
                                               {.ioTimeout = kNoProgress, .connectTimeout = std::chrono::seconds(10), .cancelled = cutShort(sending)},
                                               [&](const object::RawHeader& header) { return header.status == 200 && header.contentLength == length; },
                                               [&](const std::span<const uint8_t> bytes) {
                                                   if (!mayContinue()) return false;
                                                   begun.part.write(bytes.data(), bytes.size());
                                                   return true;
                                               });
        // `finish` notices when it didn't get everything.
        if (result.status == object::FetchStatus::Complete && result.http_status == 200) return begun.part.finish(req, std::chrono::steady_clock::now() - started);
        log::Registry::http()->debug("[Proxy Mirror] An upload through linked server {} broke off: {}", front.id, result.error);
    } catch (const std::exception& e) {
        return resumable::errorResponse(req, e);
    }
    return little(req, http::status::service_unavailable, {{"error", {{"code", "interrupted"}, {"message", "The upload was interrupted"}}}});
}

// Something the share page asks for: `payload` names it as this server's own page would.
void fetchPage(const vh::peer::Record& front, const std::string& request, const json& payload, const Visitor& visitor,
               const std::shared_ptr<Sending>& sending, const std::function<void(json)>& answer) {
    const auto method = text(payload, "method", 8), path = text(payload, "path", 512);
    const auto ask = lane::askOf(method, path);
    if (!ask) throw ops::Invalid("There is no such thing on a share page");
    const auto req = requestOf(method, path, payload, visitor);

    const auto session = sessionOf(visitor);
    const auto link = enter(session, text(payload, "session", 256), front.node_id);
    // The page opens the link again, and hears then what became of it.
    if (!link) return answer({{"json", {{"status", 401u}, {"body", R"({"error":"The link has to be opened again","code":"unauthorized"})"}}}});
    const http::access::ShareVisitorScope scope(session);
    const auto mayContinue = vh::share::packages::frontGuard(*link, front.node_id);

    http::model::preview::Response response;
    if (path == lane::kList || path == lane::kMetadata) {
        const auto params = payload.value("params", json::object());
        response = listing(req, path, text(params, "path", 8192), session);
    } else if (*ask == lane::Ask::Part) {
        const auto length = payload.find("length");
        if (length == payload.end() || !length->is_number_unsigned()) throw ops::Invalid("length is required");
        response = receivePart(front, request, req, length->get<uint64_t>(), sending, mayContinue);
    } else {
        response = http::Router::route(http::request(req));
    }
    if (const auto words = inlineJson(response)) return answer({{"json", *words}});

    response = streamed(std::move(response));
    auto head = headOf(response);
    head.shown = !field(response, http::field::content_disposition).starts_with("attachment");
    if (const auto pages = field(response, "X-Vaulthalla-Page-Count"); !pages.empty())
        (void)std::from_chars(pages.data(), pages.data() + pages.size(), head.pages);
    if (auto* stream = std::get_if<http::model::preview::StreamResponse>(&response))
        stream->mayContinue = [own = std::move(stream->mayContinue), mayContinue] { return (!own || own()) && mayContinue(); };
    answerWith(front, request, std::move(response), head, sending, answer);
}

}

void fetch(const peer::Principal& front, const nlohmann::json& payload, const std::function<void(nlohmann::json)>& answer) {
    const auto kind = detail::kindOf(payload);
    const bool little = kind == detail::Kind::Page &&
                        detail::lane::askOf(detail::text(payload, "method", 8), detail::text(payload, "path", 512)) == detail::lane::Ask::Little;
    // On the list first, then looked at: whatever ends it from here on finds it there, a switch or a link that goes meanwhile too.
    const auto sending = detail::sendings().start(front.peer_id, little);
    const auto row = detail::requireFront(front);
    detail::pace(row.id)->start(row.proxy.speed.value_or(0));
    if (!sending) throw ops::Refused(std::string(detail::lane::kBusy), "Too many downloads at once");
    if (const auto links = vh::peer::linkService(); links && links->transfers().stopping()) sending->cancelled.store(true);
    // A file that is only in a bucket is fetched on this thread, and that ends with the download too.
    const storage::s3::curl::http::ScopedCancellation ending(&sending->cancelled);
    const auto request = detail::text(payload, "request", 64);
    if (!detail::lane::parseTarget(detail::lane::target(request))) throw ops::Invalid("request is not valid");
    const auto visitor = detail::visitorFrom(payload);
    if (kind == detail::Kind::Page) return detail::fetchPage(row, request, payload, visitor, sending, answer);

    const auto method = detail::text(payload, "method", 8);
    if (method != "GET" && method != "HEAD") throw ops::Invalid("method is GET or HEAD");
    const auto token = detail::value(payload, "token");
    if (!std::ranges::all_of(token, [](const char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-';
        }))
        detail::refuseUnavailable();

    const bool shareLink = kind == detail::Kind::Link;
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
    detail::answerWith(row, request, std::move(response), head, sending, answer, head.delivers() ? detail::linkOf(token) : nlohmann::json(nullptr));
}

nlohmann::json links(const peer::Principal& front) {
    const auto row = detail::requireFront(front);
    auto out = nlohmann::json::array();
    std::size_t size = 0;
    for (const auto& link : db::query::peer::ProxyLink::givenTo(row.node_id, detail::lane::kMaxLinks)) {
        auto item = detail::lane::toJson(link);
        // It goes into one frame. Whoever has given out more than fit has the oldest without their names.
        if ((size += item.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).size()) > detail::lane::kMaxInline) break;
        out.push_back(std::move(item));
    }
    return {{"links", std::move(out)}};
}

nlohmann::json refused(const peer::Principal& front, const nlohmann::json& payload) {
    const auto row = detail::requireFront(front);
    const auto id = payload.is_object() && payload.contains("link_id") && payload.at("link_id").is_string() ? payload.at("link_id").get<std::string>() : "";
    auto refusal = vh::share::transfers::refusalFrom(payload);
    if (!detail::lane::isLinkId(id) || !refusal) throw ops::Invalid("that says of no link what was refused");
    vh::share::packages::requireFront(id, row.node_id);
    refusal->node_id = row.node_id;
    notifications::share_downloads::refused(id, row.name, *refusal);
    return {{"noted", true}};
}

void setSpeed(const uint32_t peerId, const std::optional<uint64_t> bytesPerSecond) { detail::pace(peerId)->limit(bytesPerSecond.value_or(0)); }

void cancel(const uint32_t peerId) {
    detail::sendings().cancel(peerId);
    detail::connections().drop(peerId);
}
void cancelAll() {
    detail::sendings().cancel(std::nullopt);
    detail::connections().drop(std::nullopt);
}
unsigned running() { return detail::sendings().running(); }

void setServeForTesting(Serve serve) { detail::serveHook() = std::move(serve); }
void setSendForTesting(Send send) { detail::sendHook() = std::move(send); }

}
