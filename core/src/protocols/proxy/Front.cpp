#include "protocols/proxy/Front.hpp"

#include "db/query/peer/Peer.hpp"
#include "json/Bounded.hpp"
#include "log/Registry.hpp"
#include "notifications/ShareQuota.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "peer/Peer.hpp"
#include "peer/ProxyLinks.hpp"
#include "protocols/http/handler/Common.hpp"
#include "protocols/ws/Session.hpp"
#include "auth/session/Manager.hpp"
#include "runtime/Deps.hpp"
#include "share/Quota.hpp"
#include "share/RateLimiter.hpp"
#include "share/Traffic.hpp"
#include "share/Transfers.hpp"
#include "storage/PlaintextReader.hpp"

#include <boost/asio/ip/address.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

namespace vh::protocols::proxy::front {

namespace front_detail {

namespace lane = vh::peer::proxy_lane;
namespace proxy_links = vh::peer::proxy_links;
using json = nlohmann::json;
using Clock = std::chrono::steady_clock;
using Party = vh::share::traffic::Party;
namespace quota = vh::share::quota;
using Hold = std::shared_ptr<quota::Hold>;

constexpr auto kLook = std::chrono::milliseconds(200);  // how often a waiting reader looks whether it should stop
constexpr std::chrono::seconds kAsk{30};                // home may be sending an email meanwhile
constexpr vh::share::RateLimitPolicy kAsks{.max_attempts = 120, .window = std::chrono::minutes(1)};
// Looking at a folder of pictures takes a request for each of them.
constexpr vh::share::RateLimitPolicy kPageAsks{.max_attempts = 3000, .window = std::chrono::minutes(1)};
constexpr unsigned kPagesAtOnce = 32;                   // questions of pages under way, for one linked server
constexpr unsigned kPagesPerVisitor = 4;                // and of these, from one address

std::atomic<int64_t> patienceMs{std::chrono::duration_cast<std::chrono::milliseconds>(kPatience).count()};

[[nodiscard]] bool homeIsThere(const uint32_t peerId) {
    const auto links = vh::peer::linkService();
    return links && links->connected(peerId);
}

// One download that passes through: home's connection fills the buffer, the visitor's empties it, and neither touches it
// while it is the other's.
class Passage {
public:
    explicit Passage(const uint32_t peerId) : peerId_(peerId) {}

    [[nodiscard]] uint32_t peerId() const noexcept { return peerId_; }
    // Which link it is of, once that is known.
    void belongsTo(const std::string& link) {
        std::scoped_lock lock(mutex_);
        link_ = link;
    }
    // Empty: none under way.
    [[nodiscard]] std::string running() {
        std::scoped_lock lock(mutex_);
        return arrived_ && !left_ && !finished_ && !cancelled_ ? link_ : std::string{};
    }
    [[nodiscard]] std::string link() {
        std::scoped_lock lock(mutex_);
        return link_;
    }

    // ---- the visitor's thread

    // Whether home's connection came in time, with a body of the length its answer named.
    [[nodiscard]] bool waitForHome(const Clock::time_point until, const uint64_t length) {
        std::unique_lock lock(mutex_);
        return cv_.wait_until(lock, until, [&] { return arrived_ || cancelled_; }) && arrived_ && !cancelled_ &&
               length_ == length;
    }

    // The next bytes, or nothing when `stop` said so. Throws when there are no more to come.
    std::size_t take(const std::span<uint8_t> out, const std::function<bool()>& stop) {
        std::unique_lock lock(mutex_);
        const auto silent = Clock::now() + std::chrono::milliseconds(patienceMs.load());
        while (held_ == 0) {
            if (broken_ || cancelled_ || finished_) throw std::runtime_error("the linked server stopped sending");
            if (stop && stop()) throw std::runtime_error("the download was ended here");
            // Home may need its time, to fetch a file from a bucket for instance. One that lost its power says nothing either,
            // and there the link has noticed by now.
            if (Clock::now() > silent && !homeIsThere(peerId_)) throw std::runtime_error("the linked server went away");
            cv_.wait_for(lock, kLook);
        }
        if (cancelled_) throw std::runtime_error("the download was ended here");
        const auto n = std::min(out.size(), held_ - taken_);
        std::copy_n(buffer_.begin() + static_cast<std::ptrdiff_t>(taken_), n, out.begin());
        taken_ += n;
        if (taken_ == held_) {
            held_ = taken_ = 0;
            cv_.notify_all();
        }
        return n;
    }

    // The visitor has it all, or left.
    void leave() {
        std::scoped_lock lock(mutex_);
        left_ = true;
        cv_.notify_all();
    }

    // ---- home's connection

    // Whether it may send its `length` bytes.
    [[nodiscard]] bool arrive(const uint64_t length) {
        std::scoped_lock lock(mutex_);
        if (left_ || cancelled_) return false;
        arrived_ = true;
        length_ = length;
        buffer_.resize(static_cast<std::size_t>(std::min<uint64_t>(kBufferBytes, length_)));
        cv_.notify_all();
        return true;
    }

    // Passes the body on. Returns how many bytes the visitor took; fewer than announced when they left or it was ended.
    uint64_t pass(const Pull& pull) {
        uint64_t passed = 0;
        try {
            while (passed < length_) {
                if (!waitUntilEmpty()) return finish(passed);
                const auto want = static_cast<std::size_t>(std::min<uint64_t>(buffer_.size(), length_ - passed));
                const auto n = pull(std::span<char>(reinterpret_cast<char*>(buffer_.data()), want));
                if (n == 0 || n > want) throw std::runtime_error("the body ended early");
                passed += n;
                std::scoped_lock lock(mutex_);
                held_ = n;
                cv_.notify_all();
            }
            (void)waitUntilEmpty();
            return finish(passed);
        } catch (...) {
            std::unique_lock lock(mutex_);
            broken_ = true;
            cv_.notify_all();
            // What arrived before still goes to the visitor; then their download fails.
            cv_.wait(lock, [&] { return held_ == 0 || left_ || cancelled_; });
            wipe();
            throw;
        }
    }

    void cancel() {
        std::scoped_lock lock(mutex_);
        cancelled_ = true;
        cv_.notify_all();
    }

private:
    [[nodiscard]] bool waitUntilEmpty() {
        std::unique_lock lock(mutex_);
        cv_.wait(lock, [&] { return held_ == 0 || left_ || cancelled_; });
        return !left_ && !cancelled_;
    }

    uint64_t finish(const uint64_t passed) {
        std::scoped_lock lock(mutex_);
        const auto taken = passed - (held_ - taken_);
        finished_ = true;
        wipe();
        cv_.notify_all();
        return taken;
    }

    // Under the lock, with neither side in the buffer.
    void wipe() { std::ranges::fill(buffer_, uint8_t{0}); }

    const uint32_t peerId_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::string link_{};
    uint64_t length_{0};
    std::vector<uint8_t> buffer_;
    std::size_t held_{0}, taken_{0};
    bool arrived_{false}, broken_{false}, finished_{false}, left_{false}, cancelled_{false};
};

// What a visitor sends, on its way to home: home's connection reads it from the visitor's while the visitor's own thread waits
// for home's answer. Whoever is first closes it, and then nobody reads any more.
class Handover {
public:
    Handover(const uint32_t peerId, Party party, const uint64_t length, Pull pull, Hold hold)
        : peerId_(peerId), party_(std::move(party)), length_(length), hold_(std::move(hold)), pull_(std::move(pull)) {}

    [[nodiscard]] uint32_t peerId() const noexcept { return peerId_; }
    [[nodiscard]] const std::string& link() const noexcept { return party_.link; }
    [[nodiscard]] uint64_t length() const noexcept { return length_; }

    // Home's connection.
    std::size_t read(const std::span<uint8_t> out) {
        std::scoped_lock lock(mutex_);
        if (closed_ || cancelled_.load()) throw std::runtime_error("the upload was ended");
        const auto n = pull_(std::span<char>(reinterpret_cast<char*>(out.data()), out.size()));
        vh::share::traffic::add(party_, n);
        if (hold_) hold_->passed(n);
        return n;
    }
    // From any thread, without waiting: nothing more is read.
    void cancel() noexcept { cancelled_.store(true); }
    // The visitor's thread, before it goes on: what is being read just now is waited for.
    void close() {
        std::scoped_lock lock(mutex_);
        closed_ = true;
    }

private:
    const uint32_t peerId_;
    const Party party_;
    const uint64_t length_;
    const Hold hold_;
    std::atomic<bool> cancelled_{false};
    std::mutex mutex_;
    Pull pull_;
    bool closed_{false};
};

class Desk {
public:
    // Lists and previews are counted apart: a page may wait for them, but not behind a film.
    enum class Kind { Download, Little };

    // A place among the downloads under way; given back when it goes out of scope.
    class Place {
    public:
        Place(Desk& desk, const Kind kind, const uint32_t peerId, std::string address)
            : desk_(desk), kind_(kind), peerId_(peerId), address_(std::move(address)) {}
        ~Place() { desk_.leave(kind_, peerId_, address_); }
        Place(const Place&) = delete;
        Place& operator=(const Place&) = delete;

    private:
        Desk& desk_;
        Kind kind_;
        uint32_t peerId_;
        std::string address_;
    };

    // nullptr when there is none, also after `patience`.
    [[nodiscard]] std::unique_ptr<Place> take(const uint32_t peerId, const std::string& address, const Kind kind = Kind::Download,
                                              const std::chrono::milliseconds patience = {}) {
        std::unique_lock lock(mutex_);
        const bool little = kind == Kind::Little;
        const auto room = [&] {
            const auto& taken = servers_[peerId].places(kind);
            const auto mine = taken.visitors.find(address);
            return taken.all < (little ? kLittlePerServer : kPerServer) &&
                   (mine == taken.visitors.end() || mine->second < (little ? kLittlePerVisitor : kPerVisitor));
        };
        if (!room_.wait_for(lock, patience, room)) return nullptr;
        auto place = std::make_unique<Place>(*this, kind, peerId, address);
        auto& taken = servers_[peerId].places(kind);
        ++taken.all;
        ++taken.visitors[address];
        return place;
    }

    void expect(const std::string& request, std::shared_ptr<Passage> passage) {
        std::scoped_lock lock(mutex_);
        waiting_.emplace(request, passage);
        std::erase_if(running_, [](const auto& item) { return item.expired(); });
        running_.push_back(passage);
    }
    void forget(const std::string& request) {
        std::scoped_lock lock(mutex_);
        waiting_.erase(request);
        handovers_.erase(request);
    }
    void offer(const std::string& request, std::shared_ptr<Handover> handover) {
        std::scoped_lock lock(mutex_);
        std::erase_if(uploads_, [](const auto& item) { return item.expired(); });
        uploads_.push_back(handover);
        handovers_.emplace(request, std::move(handover));
    }
    [[nodiscard]] std::shared_ptr<Handover> claimUpload(const std::string& request, const uint32_t peerId) {
        std::scoped_lock lock(mutex_);
        const auto it = handovers_.find(request);
        if (it == handovers_.end() || it->second->peerId() != peerId) return nullptr;
        auto handover = std::move(it->second);
        handovers_.erase(it);
        return handover;
    }
    // The visitor `request` was given for: once, and only to the server it was given to.
    [[nodiscard]] std::shared_ptr<Passage> claim(const std::string& request, const uint32_t peerId) {
        std::scoped_lock lock(mutex_);
        const auto it = waiting_.find(request);
        if (it == waiting_.end() || it->second->peerId() != peerId) return nullptr;
        auto passage = it->second;
        waiting_.erase(it);
        return passage;
    }

    // Of one linked server, or of all; with a link, only what is of that one.
    void cancel(const std::optional<uint32_t> peerId, const std::optional<std::string>& link = std::nullopt) {
        const auto [passages, uploads] = under(peerId);
        for (const auto& passage : passages)
            if (!link || passage->link() == *link) passage->cancel();
        for (const auto& upload : uploads)
            if (!link || upload->link() == *link) upload->cancel();
    }
    // How many downloads and uploads of each link of a server are under way.
    [[nodiscard]] std::map<std::string, unsigned> links(const uint32_t peerId) {
        std::map<std::string, unsigned> out;
        const auto [passages, uploads] = under(peerId);
        for (const auto& passage : passages)
            if (const auto link = passage->running(); !link.empty()) ++out[link];
        for (const auto& upload : uploads) ++out[upload->link()];
        return out;
    }

    [[nodiscard]] unsigned downloads(const uint32_t peerId) const {
        std::scoped_lock lock(mutex_);
        const auto it = servers_.find(peerId);
        return it == servers_.end() ? 0 : it->second.downloads.all;
    }

    [[nodiscard]] bool startPage(const uint32_t peerId, const std::string& address) {
        std::scoped_lock lock(mutex_);
        auto& server = servers_[peerId];
        const auto mine = server.asking.find(address);
        if (server.pages >= kPagesAtOnce || (mine != server.asking.end() && mine->second >= kPagesPerVisitor)) return false;
        ++server.pages;
        ++server.asking[address];
        return true;
    }
    void endPage(const uint32_t peerId, const std::string& address) {
        std::scoped_lock lock(mutex_);
        auto& server = servers_[peerId];
        --server.pages;
        if (--server.asking[address] == 0) server.asking.erase(address);
    }

private:
    struct Taken {
        unsigned all{0};
        std::map<std::string, unsigned> visitors{};
    };
    struct Server {
        Taken downloads{}, little{};
        unsigned pages{0};
        std::map<std::string, unsigned> asking{};
        [[nodiscard]] Taken& places(const Kind kind) { return kind == Kind::Little ? little : downloads; }
    };

    [[nodiscard]] std::pair<std::vector<std::shared_ptr<Passage>>, std::vector<std::shared_ptr<Handover>>> under(const std::optional<uint32_t> peerId) {
        std::pair<std::vector<std::shared_ptr<Passage>>, std::vector<std::shared_ptr<Handover>>> out;
        const auto pick = [&](const auto& from, auto& to) {
            for (const auto& item : from)
                if (auto one = item.lock(); one && (!peerId || one->peerId() == *peerId)) to.push_back(std::move(one));
        };
        std::scoped_lock lock(mutex_);
        pick(running_, out.first);
        pick(uploads_, out.second);
        return out;
    }

    void leave(const Kind kind, const uint32_t peerId, const std::string& address) {
        std::scoped_lock lock(mutex_);
        auto& taken = servers_[peerId].places(kind);
        --taken.all;
        if (--taken.visitors[address] == 0) taken.visitors.erase(address);
        room_.notify_all();
    }

    mutable std::mutex mutex_;
    std::condition_variable room_;
    std::map<uint32_t, Server> servers_;
    std::map<std::string, std::shared_ptr<Passage>> waiting_;
    std::map<std::string, std::shared_ptr<Handover>> handovers_;
    std::vector<std::weak_ptr<Passage>> running_;
    std::vector<std::weak_ptr<Handover>> uploads_;
};

// Never destroyed: the link service's destructor cancels once more while the process exits.
[[nodiscard]] Desk& desk() {
    static auto& value = *new Desk;
    return value;
}

[[nodiscard]] vh::share::RateLimiter& asks() {
    static vh::share::RateLimiter value;
    return value;
}

[[nodiscard]] Request& request() {
    static Request value;
    return value;
}

[[nodiscard]] std::optional<Reply> send(const uint32_t peerId, const std::string_view command, json payload,
                                        const std::chrono::milliseconds timeout) {
    if (const auto& stand_in = request()) return stand_in(peerId, std::string(command), std::move(payload), timeout);
    const auto links = vh::peer::linkService();
    auto answer = links ? links->request(peerId, std::string(command), std::move(payload), timeout) : std::nullopt;
    if (!answer) return std::nullopt;
    return Reply{.ok = answer->ok, .data = std::move(answer->data), .code = std::move(answer->code)};
}

// The linked server, when its packages are handed out here.
[[nodiscard]] std::optional<vh::peer::Record> served(const std::string& server) {
    if (server.empty() || server.size() > 64) return std::nullopt;
    auto row = db::query::peer::Peers::liveByNodeId(server);
    if (!row || row->api_only || !row->proxy.serving()) return std::nullopt;
    return row;
}

// What a visitor's request says, as something that can go into a frame: printable ASCII, cut to `max`.
[[nodiscard]] std::string plain(const std::string_view text, const std::size_t max) {
    std::string out(text.substr(0, max));
    std::ranges::replace_if(out, [](const char c) { return c < 0x20 || c > 0x7e; }, '?');
    return out;
}

[[nodiscard]] json visitorJson(const Visitor& visitor) {
    return {{"address", plain(visitor.address, 64)}, {"user_agent", plain(visitor.user_agent, 512)}};
}

// Who a limit counts as one: an address, or the network of an IPv6 one, which a single connection has 2^64 of.
[[nodiscard]] std::string countedAs(const std::string& address) {
    boost::system::error_code ec;
    const auto ip = boost::asio::ip::make_address(address, ec);
    if (ec || !ip.is_v6() || ip.to_v6().is_v4_mapped()) return plain(address, 64);
    auto bytes = ip.to_v6().to_bytes();
    std::fill(bytes.begin() + 8, bytes.end(), static_cast<unsigned char>(0));
    return boost::asio::ip::address_v6(bytes).to_string() + "/64";
}

// What a page sends for each step, and how long it may be. Only this goes on to the other server: what else a visitor puts
// into a question isn't its business, and a frame that is too big would end the link.
struct Said {
    const char* field;
    std::size_t max;
    bool required;
    const char* here{nullptr};  // what the page calls it, when that is something else
};
using Steps = std::array<std::vector<Said>, 3>;  // open, code, confirm
const Steps& packageSteps() {
    static const Steps value{{{{"token", 256, true}, {"session_token", 256, false}},
                              {{"token", 256, true}, {"email", 320, true}},
                              {{"token", 256, true}, {"session_token", 256, true}, {"challenge_id", 64, true}, {"code", 32, true}}}};
    return value;
}
const Steps& shareSteps() {
    static const Steps value{{{{"token", 256, true, "public_token"}, {"session_token", 256, false}},
                              {{"token", 256, true, "public_token"}, {"session_token", 256, false}, {"email", 320, true}},
                              {{"token", 256, true, "public_token"}, {"session_id", 64, true}, {"session_token", 256, true},
                               {"challenge_id", 64, true}, {"code", 32, true}}}};
    return value;
}
[[nodiscard]] json question(const Steps& steps, const std::string_view step, const json& payload) {
    json out{{"step", step}};
    for (const auto& [field, max, required, here] : steps[step == "open" ? 0 : step == "code" ? 1 : 2]) {
        const auto it = payload.find(here ? here : field);
        if (it == payload.end() || it->is_null()) {
            if (required) throw ops::Invalid(std::string(field) + " is required");
            continue;
        }
        if (!it->is_string() || it->get_ref<const std::string&>().size() > max) throw ops::Invalid(std::string(field) + " is not valid");
        out[field] = *it;
    }
    return out;
}

// A visitor's reader. It holds their place, and going away is what tells home's connection that they left.
class PassageReader final : public storage::PlaintextReader {
public:
    PassageReader(std::shared_ptr<Passage> passage, Party party, const lane::Head& head, std::unique_ptr<Desk::Place> place, Hold hold)
        : passage_(std::move(passage)), party_(std::move(party)), next_(head.first), end_(head.first + head.length), place_(std::move(place)),
          hold_(std::move(hold)) {}
    ~PassageReader() override { passage_->leave(); }

    [[nodiscard]] uint64_t size() const override { return end_; }
    [[nodiscard]] const storage::Generation& generation() const override { return generation_; }
    std::size_t read(const uint64_t offset, const std::span<uint8_t> out) override {
        if (offset != next_) throw std::logic_error("a passing download can only be read in order");
        if (offset >= end_ || out.empty()) return 0;
        const auto n = passage_->take(out, stop_);
        vh::share::traffic::add(party_, n);
        if (hold_) hold_->passed(n);
        next_ += n;
        return n;
    }
    void interruptWith(std::function<bool()> stop) override { stop_ = std::move(stop); }

private:
    std::shared_ptr<Passage> passage_;
    const Party party_;
    uint64_t next_;
    uint64_t end_;
    std::unique_ptr<Desk::Place> place_;
    Hold hold_;
    storage::Generation generation_{};
    std::function<bool()> stop_{};
};

class HandoverReader final : public storage::PlaintextReader {
public:
    explicit HandoverReader(std::shared_ptr<Handover> handover) : handover_(std::move(handover)) {}
    [[nodiscard]] uint64_t size() const override { return handover_->length(); }
    [[nodiscard]] const storage::Generation& generation() const override { return generation_; }
    std::size_t read(const uint64_t offset, const std::span<uint8_t> out) override {
        if (offset != next_) throw std::logic_error("an upload can only be read in order");
        const auto n = handover_->read(out.first(static_cast<std::size_t>(std::min<uint64_t>(out.size(), size() - offset))));
        next_ += n;
        return n;
    }

private:
    std::shared_ptr<Handover> handover_;
    uint64_t next_{0};
    storage::Generation generation_{};
};

// A request that home was given. However asking ends, its number is worth nothing afterwards, and unless the visitor got
// their reader (which says it itself, later) a connection that came for them is told that nobody waits.
struct Expected {
    std::string request;
    std::shared_ptr<Passage> passage;
    ~Expected() {
        desk().forget(request);
        if (passage) passage->leave();
    }
};

[[noreturn]] void away() { throw Refused(Trouble::Away, "the linked server can't be reached"); }

[[nodiscard]] http::model::preview::Response refusal(const http::request& req, const http::status status, const std::string_view code,
                                                     const std::string_view text) {
    return http::handler::jsonError(req, status, code, text);
}

// ---- the page's questions

struct Known {
    std::string_view code, text;
};
// Home's refusals a visitor may see, in this server's words.
constexpr std::array kKnownRefusals{
    Known{lane::kUnavailable, "This link isn't available. It may be over; ask whoever sent it to you."},
    Known{"package_code_refused", "That code isn't right, or it is too old. Check it, or ask for a new one."},
    Known{"share_email_unavailable", "Codes can't be sent at the moment. Try again later, or ask whoever sent you the link."},
};

[[nodiscard]] std::string line(const json& j, const char* field, const std::size_t max) {
    const auto it = j.find(field);
    if (it == j.end() || !it->is_string()) throw std::runtime_error(std::string("no ") + field);
    auto out = it->get<std::string>();
    if (out.size() > max) throw std::runtime_error(std::string("too long: ") + field);
    return out;
}
[[nodiscard]] uint64_t count(const json& j, const char* field) {
    const auto it = j.find(field);
    if (it == j.end() || !it->is_number_unsigned()) throw std::runtime_error(std::string("no ") + field);
    return it->get<uint64_t>();
}

[[nodiscard]] std::string queryEscape(const std::string_view text) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    for (const char c : text) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.') out += c;
        else (((out += '%') += kHex[static_cast<unsigned char>(c) >> 4]) += kHex[static_cast<unsigned char>(c) & 0x0F]);
    }
    return out;
}

// The package as home describes it: exactly the members the page has a place for, and a download address that is this
// server's own. Throws on anything else.
[[nodiscard]] json packageFrom(const json& j, const std::string& server, const std::string& token) {
    auto items = json::array();
    const auto& given = j.at("items");
    if (!given.is_array()) throw std::runtime_error("no items");
    for (const auto& item : given) {
        const auto type = line(item, "type", 16);
        if (type != "file" && type != "directory") throw std::runtime_error("not an item");
        items.push_back({{"name", line(item, "name", 1024)}, {"type", type}, {"files", count(item, "files")},
                         {"size_bytes", count(item, "size_bytes")}});
    }
    const auto until = j.find("until");
    const bool ends = until != j.end() && until->is_string();
    return {{"name", line(j, "name", 1024)}, {"recipient", line(j, "recipient", 1024)}, {"sender", line(j, "sender", 1024)},
            {"message", line(j, "message", 16 * 1024)}, {"until", ends ? json(line(j, "until", 64)) : json(nullptr)},
            {"items", std::move(items)}, {"files", count(j, "files")}, {"size_bytes", count(j, "size_bytes")},
            {"filename", line(j, "filename", 1024)},
            {"download_path", "/download/package?via=" + queryEscape(server) + "&t=" + queryEscape(token)}};
}

// The share link as home describes it to a visitor: the members the page knows.
[[nodiscard]] json shareFrom(const json& j) {
    json out;
    for (const auto* name : {"id", "root_path", "target_type", "link_type", "access_mode", "allowed_ops", "effective_allowed_ops", "public_label", "expires_at"}) {
        const auto it = j.find(name);
        if (it == j.end()) continue;
        if (it->is_object() || (it->is_string() && it->get_ref<const std::string&>().size() > 4096) || (it->is_array() && it->size() > 32))
            throw std::runtime_error(std::string("not a ") + name);
        out[name] = *it;
    }
    if (!out.contains("id") || !out.contains("allowed_ops")) throw std::runtime_error("no share");
    out["metadata"] = json::object();
    return out;
}

[[nodiscard]] ops::Refused unreachable() {
    return ops::Refused("proxy_away", "The files are on another server, and it can't be reached at the moment. "
                                      "The link still works: try again in a little while.");
}

// Which link home's answer is about. Every link is refused that an admin here has ended, whatever home does about it.
[[nodiscard]] std::string admit(const vh::peer::Record& row, const json& answer) {
    const auto link = answer.is_object() && answer.contains("link") ? lane::linkFrom(answer.at("link")) : std::nullopt;
    if (!link) {
        log::Registry::http()->warn("[Proxy Mirror] Linked server {} didn't say which link it answered for", row.id);
        away();
    }
    vh::peer::proxy_links::seen(row.node_id, *link);
    if (vh::peer::proxy_links::stopped(row.node_id, link->id)) throw Refused(Trouble::Unavailable, "an admin here has ended this link");
    return link->id;
}
[[nodiscard]] std::string admitVisitor(const vh::peer::Record& row, const json& answer) {
    try {
        return admit(row, answer);
    } catch (const Refused& e) {
        if (e.why == Trouble::Unavailable) throw ops::Refused(std::string(lane::kUnavailable), std::string(kKnownRefusals[0].text));
        throw unreachable();
    }
}

// One question of a page, within the limits. Throws in this server's own words whatever stands in the way.
[[nodiscard]] json visit(const vh::peer::Record& row, json question, const Visitor& visitor) {
    question["visitor"] = visitorJson(visitor);
    const auto from = countedAs(visitor.address);
    if (!asks().check(from, kAsks).allowed) throw ops::Conflict("Too many tries. Wait a minute, then try again.");
    if (!desk().startPage(row.id, from)) throw ops::Conflict("Too many visitors at once. Try again in a moment.");
    const struct Page {
        uint32_t peerId;
        const std::string& from;
        ~Page() { desk().endPage(peerId, from); }
    } page{row.id, from};

    auto reply = send(row.id, lane::kVisit, std::move(question), kAsk);
    if (!reply) throw unreachable();
    if (!reply->ok) {
        for (const auto& [code, text] : kKnownRefusals)
            if (reply->code == code) throw ops::Refused(std::string(code), std::string(text));
        if (reply->code == "invalid") throw ops::Invalid("That can't be used here. Check what you typed.");
        if (reply->code == lane::kBusy) throw ops::Conflict("Too many tries. Wait a few minutes, then try again.");
        throw unreachable();
    }
    return std::move(reply->data);
}

[[noreturn]] void refusedBy(const Reply& reply) {
    if (reply.code == lane::kUnavailable) throw Refused(Trouble::Unavailable, "the linked server refused");
    if (reply.code == lane::kBusy) throw Refused(Trouble::Busy, "the linked server is busy");
    away();
}

// ---- the quota for links (share/Quota.hpp)

// Runs `ask`, which looks for room, and tells everybody concerned when there is none.
template <class Ask>
auto withinQuota(const vh::peer::Record& row, const std::string& link, Ask&& ask) {
    try {
        return ask();
    } catch (const quota::Full& e) {
        const auto& why = e.shortage;
        if (!why.fresh) throw;
        vh::notifications::share_quota::refused(row, link, why);
        auto said = vh::share::transfers::toJson(vh::share::transfers::Refusal{.upload = why.upload, .needs = why.needs, .left = why.left, .volume = why.volume,
                                                                               .period = why.period, .room = why.room, .reference = why.reference});
        said["link_id"] = link;
        const auto links = vh::peer::linkService();
        if (request()) (void)send(row.id, lane::kRefused, std::move(said), kAsk);  // a test's
        else if (links) (void)links->transfers().spawn([peerId = row.id, said = std::move(said)] { (void)send(peerId, lane::kRefused, said, kAsk); });
        throw;
    }
}

// What a download is, for whoever comes back for the rest of it.
[[nodiscard]] quota::Claim claimOf(const Party& party, const std::string& from, const lane::Head& head) {
    return {.party = party, .visitor = from, .what = "get|" + head.etag + "|" + head.filename};
}
[[nodiscard]] Hold holdFor(const vh::peer::Record& row, const Party& party, const std::string& from, const lane::Head& head) {
    return withinQuota(row, party.link, [&] { return quota::take(claimOf(party, from, head), head.length, head.first > 0); });
}
void checkRoom(const vh::peer::Record& row, const Party& party, const std::string& from, const lane::Head& head) {
    withinQuota(row, party.link, [&] { quota::check(claimOf(party, from, head), head.length, head.first > 0); });
}

[[nodiscard]] quota::Claim uploadClaim(const Party& party, const std::string& from, const std::string& id) {
    return {.party = party, .visitor = from, .what = "put|" + id};
}
// /upload/sessions/<id>…
[[nodiscard]] std::string uploadIn(const std::string_view path) {
    constexpr std::string_view base = "/upload/sessions/";
    return path.starts_with(base) ? std::string(path.substr(base.size(), path.find('/', base.size()) - base.size())) : std::string{};
}
// The size of everything somebody is about to upload, read as home reads it (upload/Resumable.cpp); 0 where it isn't said, which home
// refuses.
[[nodiscard]] uint64_t uploadSize(const std::string& body) {
    const auto j = bounded_json::tryParse(body);
    const auto files = j.is_object() ? j.find("files") : j.end();
    if (!j.is_object() || files == j.end() || !files->is_array()) return 0;
    uint64_t all = 0;
    for (const auto& file : *files) {
        if (!file.is_object()) continue;
        const auto size = file.find(file.contains("size") ? "size" : "size_bytes");
        if (size == file.end() || !size->is_number_unsigned()) continue;
        const auto n = size->get<uint64_t>();
        all = n > UINT64_MAX - all ? UINT64_MAX : all + n;
    }
    return all;
}

// The answer to something the share page asked for, when it is a few lines.
[[nodiscard]] PageAnswer linesFrom(const json& j) {
    constexpr std::array<uint64_t, 21> known{200, 201, 202, 204, 400, 401, 403, 404, 405, 409, 410, 411, 412, 413, 415, 416, 422, 429, 500, 503, 507};
    const auto status = count(j, "status");
    if (std::ranges::find(known, status) == known.end()) throw std::runtime_error("an unknown status");
    PageAnswer out{.status = static_cast<unsigned>(status), .json = line(j, "body", lane::kMaxInline)};
    const auto header = [&](const char* name, const std::size_t max) {
        const auto it = j.find(name);
        return it != j.end() && it->is_string() ? plain(it->get<std::string>(), max) : std::string{};
    };
    out.retry_after = header("retry_after", 16);
    out.etag = header("etag", 130);
    return out;
}

}
namespace detail = front_detail;

Answer fetch(const std::string& server, const Wanted& wanted) {
    const auto row = detail::served(server);
    if (!row) throw Refused(Trouble::Unavailable, "that server's packages aren't handed out here");
    const auto from = detail::countedAs(wanted.visitor.address);
    if (!detail::asks().check(from, detail::kAsks).allowed) throw Refused(Trouble::Busy, "too many requests from this address");
    auto place = detail::desk().take(row->id, from);
    if (!place) throw Refused(Trouble::Busy, "too many downloads at once");

    detail::json question{{"token", detail::plain(wanted.token, 256)}, {"range", detail::plain(wanted.range, 256)},
                          {"if_range", detail::plain(wanted.if_range, 256)},
                          {"if_match", detail::plain(wanted.if_match, 256)},
                          {"if_none_match", detail::plain(wanted.if_none_match, 256)},
                          {"visitor", detail::visitorJson(wanted.visitor)}};
    if (wanted.share_link) question["kind"] = detail::lane::kShareLink;
    // What the visitor gets, and which link that is; none: there is nothing to hand out.
    const auto ask = [&](const char* method, const std::string& request) -> std::pair<detail::lane::Head, std::string> {
        question["method"] = method;
        question["request"] = request;
        const auto reply = detail::send(row->id, detail::lane::kFetch, question, kSilence);  // cut short when the link goes down
        if (!reply) detail::away();
        if (!reply->ok) detail::refusedBy(*reply);
        const auto head = reply->data.is_object() && reply->data.contains("head")
                              ? detail::lane::headFrom(reply->data.at("head"))
                              : std::nullopt;
        if (!head) {
            log::Registry::http()->warn("[Proxy Mirror] Linked server {} gave an answer that isn't one", row->id);
            detail::away();
        }
        // The answer to a question about the address itself (share::address::check) is of no link, and has no bytes.
        if (!head->delivers() || (head->length == 0 && !reply->data.contains("link"))) return {*head, {}};
        return {*head, detail::admit(*row, reply->data)};
    };
    // Asked first how much it is, while there is a quota: home begins nothing, and counts nothing, that has no room here.
    detail::Hold hold;
    if (!wanted.head && detail::quota::standing())
        if (const auto [first, link] = ask("HEAD", detail::lane::newRequest()); !link.empty() && first.length > 0)
            hold = detail::holdFor(*row, {row->node_id, link}, from, first);

    // Waited for before home is asked: its connection may be here before its answer.
    detail::Expected expected{.request = detail::lane::newRequest(), .passage = std::make_shared<detail::Passage>(row->id)};
    if (!wanted.head) detail::desk().expect(expected.request, expected.passage);
    const auto [head, link] = ask(wanted.head ? "HEAD" : "GET", expected.request);
    Answer answer{.head = head};
    if (link.empty() || head.length == 0) return answer;
    const detail::Party party{row->node_id, link};
    if (wanted.head) {
        detail::checkRoom(*row, party, from, head);
        return answer;
    }
    if (!hold || hold->length() < head.length) {  // it has grown meanwhile
        hold.reset();
        hold = detail::holdFor(*row, party, from, head);
    }
    // Looked at once more behind that: whoever ends it from here on finds it.
    expected.passage->belongsTo(link);
    if (detail::proxy_links::stopped(row->node_id, link)) throw Refused(Trouble::Unavailable, "an admin here has ended this link");
    detail::proxy_links::used(row->node_id, link);

    const auto until = detail::Clock::now() + std::chrono::milliseconds(detail::patienceMs.load());
    if (!expected.passage->waitForHome(until, head.length)) detail::away();
    answer.body = std::make_shared<detail::PassageReader>(std::move(expected.passage), party, head, std::move(place), std::move(hold));
    return answer;
}

nlohmann::json ask(const std::string& server, const std::string_view step, const nlohmann::json& payload, const Visitor& visitor) {
    const auto row = detail::served(server);
    if (!row) throw ops::Refused(std::string(detail::lane::kUnavailable), std::string(detail::kKnownRefusals[0].text));
    const auto data = detail::visit(*row, detail::question(detail::packageSteps(), step, payload), visitor);
    (void)detail::admitVisitor(*row, data);
    try {
        if (step == "code")
            return {{"challenge_id", detail::line(data, "challenge_id", 64)}, {"session_token", detail::line(data, "session_token", 256)}};
        const auto status = detail::line(data, "status", 32);
        if (status == "email_required") return {{"status", status}};
        if (status != "ready") throw std::runtime_error("an unknown status");
        // A package anybody with the link may open is fetched with the link's token, one that needs a confirmed address with
        // the session that confirmed it. Home says which by the token it answers with: one of the two it was asked with.
        const auto used = detail::line(data, "download_token", 256);
        if (used != payload.value("token", "") && used != payload.value("session_token", "")) throw std::runtime_error("an unknown token");
        return {{"status", status}, {"package", detail::packageFrom(data.at("package"), server, used)}};
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Proxy Mirror] Linked server {} gave an answer that isn't one ({})", row->id, e.what());
        throw detail::unreachable();
    }
}

nlohmann::json enter(const std::string& server, const std::string_view step, const nlohmann::json& payload,
                     const std::shared_ptr<ws::Session>& session) {
    if (!session || session->user) throw ops::Denied("Share session commands require a public websocket session");
    const auto row = detail::served(server);
    if (!row) throw ops::Refused(std::string(detail::lane::kUnavailable), std::string(detail::kKnownRefusals[0].text));
    auto question = detail::question(detail::shareSteps(), step, payload);
    question["kind"] = detail::lane::kPage;
    const auto data = detail::visit(*row, std::move(question), {.address = session->recordedClientAddress(), .user_agent = session->userAgent});
    auto link = detail::admitVisitor(*row, data);
    try {
        const auto status = detail::line(data, "status", 32);
        const bool ready = status == "ready";
        if (!ready && status != (step == "code" ? "challenge_created" : "email_required")) throw std::runtime_error("an unknown status");
        nlohmann::json out{{"status", status}, {"session_id", detail::line(data, "session_id", 64)}};
        // Home gives out a session once, and the page names it from then on.
        auto token = data.contains("session_token") ? detail::line(data, "session_token", 256) : payload.value("session_token", "");
        if (step == "confirm") {
            const auto verified = data.find("verified");
            out["verified"] = verified != data.end() && verified->is_boolean() && verified->get<bool>();
        } else {
            out["share"] = detail::shareFrom(data.at("share"));
            out["session_token"] = token;
        }
        if (step == "code") out["challenge_id"] = detail::line(data, "challenge_id", 64);
        session->setThrough({.server = server, .token = std::move(token), .link = std::move(link)}, ready);
        if (const auto& manager = runtime::Deps::get().sessionManager) manager->cache(session);
        return out;
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Proxy Mirror] Linked server {} gave an answer that isn't one ({})", row->id, e.what());
        throw detail::unreachable();
    }
}

PageAnswer page(const ws::Through& through, const PageWanted& wanted) {
    namespace lane = detail::lane;
    const auto ask = lane::askOf(wanted.method, wanted.path);
    if (!ask) throw Refused(Trouble::Unavailable, "a share page has no such thing");
    const auto row = detail::served(through.server);
    if (!row) throw Refused(Trouble::Unavailable, "that server's links aren't handed out here");
    const detail::Party party{row->node_id, through.link};
    const auto stopped = [&] {
        if (detail::proxy_links::stopped(party.node, party.link)) throw Refused(Trouble::Unavailable, "an admin here has ended this link");
    };
    stopped();
    const auto from = detail::countedAs(wanted.visitor.address);
    if (!detail::asks().check("page|" + from, detail::kPageAsks).allowed) throw Refused(Trouble::Busy, "too many requests from this address");
    // The page sends several parts of an upload at once, and pictures by the dozen: those take turns.
    auto place = detail::desk().take(row->id, from, *ask == lane::Ask::Little ? detail::Desk::Kind::Little : detail::Desk::Kind::Download,
                                     *ask == lane::Ask::Bytes ? std::chrono::seconds(0) : kTurn);
    if (!place) throw Refused(Trouble::Busy, "too many at once");

    detail::json question{{"kind", lane::kPage}, {"session", through.token}, {"method", wanted.method},
                          {"path", wanted.path}, {"range", detail::plain(wanted.range, 256)}, {"if_range", detail::plain(wanted.if_range, 256)},
                          {"if_match", detail::plain(wanted.if_match, 256)}, {"if_none_match", detail::plain(wanted.if_none_match, 256)},
                          {"visitor", detail::visitorJson(wanted.visitor)}};
    if (!wanted.params.empty()) question["params"] = wanted.params;
    if (!wanted.body.empty()) question["body"] = wanted.body;

    // Room for it first, while there is a quota (share/Quota.hpp).
    detail::Hold hold;
    const auto upload = detail::uploadIn(wanted.path);
    const bool begins = *ask == lane::Ask::Little && wanted.method == "POST" && wanted.path == "/upload/sessions";
    if (*ask == lane::Ask::Bytes && lane::askOf("HEAD", wanted.path) && wanted.method == "GET" && detail::quota::standing()) {
        // Home is asked how much it is, and begins and counts nothing that has no room here.
        auto first = question;
        first["method"] = "HEAD";
        first["request"] = lane::newRequest();
        const auto reply = detail::send(row->id, lane::kFetch, std::move(first), kSilence);
        const auto head = reply && reply->ok && reply->data.contains("head") ? lane::headFrom(reply->data.at("head")) : std::nullopt;
        // Anything else is said by the answer to the question itself.
        if (head && head->delivers() && head->length > 0) hold = detail::holdFor(*row, party, from, *head);
    } else if (begins || *ask == lane::Ask::Part) {
        const auto size = begins ? detail::uploadSize(wanted.body) : wanted.length;
        hold = detail::withinQuota(*row, party.link, [&] {
            // One that hasn't begun has no name yet; whoever tries again is told the same.
            if (begins) detail::quota::check(detail::uploadClaim(party, from, ""), size, false, true);
            return detail::quota::take(detail::uploadClaim(party, from, begins ? lane::newRequest() : upload), size, !begins, true);
        });
    }

    detail::Expected expected{.request = lane::newRequest(), .passage = std::make_shared<detail::Passage>(row->id)};
    question["request"] = expected.request;
    std::shared_ptr<detail::Handover> handover;
    // The visitor's connection is theirs again, whatever happens.
    const struct Closed {
        const std::shared_ptr<detail::Handover>& handover;
        ~Closed() { if (handover) handover->close(); }
    } closed{handover};
    if (*ask == lane::Ask::Part) {
        question["length"] = wanted.length;
        if (!wanted.digest.empty()) question["digest"] = detail::plain(wanted.digest, 256);
        handover = std::make_shared<detail::Handover>(row->id, party, wanted.length, wanted.upload, std::move(hold));
        detail::desk().offer(expected.request, handover);
    } else if (wanted.method != "HEAD") {
        expected.passage->belongsTo(party.link);
        detail::desk().expect(expected.request, expected.passage);
    }
    // Looked at once more behind that: whoever ends it from here on finds it.
    stopped();
    if (*ask != lane::Ask::Little) detail::proxy_links::used(party.node, party.link);
    const auto reply = detail::send(row->id, lane::kFetch, std::move(question), handover ? kPart : std::chrono::duration_cast<std::chrono::milliseconds>(kSilence));
    if (!reply) detail::away();
    if (!reply->ok) detail::refusedBy(*reply);
    try {
        if (const auto lines = reply->data.find("json"); lines != reply->data.end()) {
            auto out = detail::linesFrom(*lines);
            share::traffic::add(party, out.json.size());
            // Its parts find what was put aside under the name home gives it.
            if (begins && hold && out.status == 201)
                if (const auto made = bounded_json::tryParse(out.json); made.is_object() && made.contains("upload_id") && made.at("upload_id").is_string())
                    hold->keepAs(detail::uploadClaim(party, from, made.at("upload_id").get<std::string>()).what);
            const bool over = (wanted.method == "DELETE" || wanted.path.ends_with("/finish")) && (out.status == 200 || out.status == 204);
            if (over && !upload.empty()) detail::quota::release(detail::uploadClaim(party, from, upload));
            return out;
        }
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Proxy Mirror] Linked server {} gave an answer that isn't one ({})", row->id, e.what());
        detail::away();
    }
    const auto head = reply->data.contains("head") ? lane::headFrom(reply->data.at("head")) : std::nullopt;
    if (!head) {
        log::Registry::http()->warn("[Proxy Mirror] Linked server {} gave an answer that isn't one", row->id);
        detail::away();
    }
    PageAnswer out{.status = head->status, .bytes = Answer{.head = *head}};
    if (!head->delivers() || head->length == 0) return out;
    if (wanted.method == "HEAD") {
        detail::checkRoom(*row, party, from, *head);
        return out;
    }
    if (*ask == lane::Ask::Bytes && (!hold || hold->length() < head->length)) {
        hold.reset();
        hold = detail::holdFor(*row, party, from, *head);
    }
    if (!expected.passage->waitForHome(detail::Clock::now() + std::chrono::milliseconds(detail::patienceMs.load()), head->length)) detail::away();
    out.bytes->body = std::make_shared<detail::PassageReader>(std::move(expected.passage), party, *head, std::move(place), std::move(hold));
    return out;
}

nlohmann::json list(const ws::Through& through, const std::string_view command, const std::string& path, const Visitor& visitor) {
    PageAnswer answer;
    try {
        answer = page(through, {.method = "GET", .path = std::string(command.ends_with("metadata") ? detail::lane::kMetadata : detail::lane::kList),
                                .params = {{"path", path}}, .visitor = visitor});
        // A long one came like a file.
        if (answer.bytes && answer.bytes->head.length <= detail::lane::kMaxAnswer && answer.bytes->body) {
            std::vector<uint8_t> text(static_cast<std::size_t>(answer.bytes->head.length));
            for (std::size_t have = 0; have < text.size();) have += answer.bytes->body->read(have, std::span(text).subspan(have));
            answer.json.assign(text.begin(), text.end());
        }
    } catch (const Refused& e) {
        if (e.why == Trouble::Unavailable) throw SessionOver(e.what());
        if (e.why == Trouble::Busy) throw ops::Conflict("Too much at once. Try again in a moment.");
        throw detail::unreachable();
    } catch (const std::runtime_error&) {
        throw detail::unreachable();
    }
    if (answer.status == 401) throw SessionOver("the linked server doesn't know this visitor any more");
    auto data = bounded_json::tryParse(answer.json);
    if (!data.is_object()) throw detail::unreachable();
    if (answer.status == 200) return data;
    const auto code = data.value("code", "");
    if (code == "not_found") throw ops::NotFound("There is nothing here any more. Reload the page.");
    if (code == "denied") throw ops::Denied("This link doesn't open that");
    throw detail::unreachable();
}

bool isTarget(const std::string_view target) noexcept { return target.starts_with(detail::lane::kPrefix); }

http::model::preview::Response receive(const http::request& req, const peer::Principal& caller,
                                       const std::optional<uint64_t> contentLength, const Pull& pull) {
    using http::status;
    const bool upload = req.method() == http::verb::get;
    if (req.method() != http::verb::put && !upload)
        return detail::refusal(req, status::method_not_allowed, "method_not_allowed", "GET or PUT only");
    const auto request = detail::lane::parseTarget(std::string_view(req.target().data(), req.target().size()));
    const auto row = db::query::peer::Peers::byId(caller.peer_id);
    const bool allowed = row && !row->revoked() && !row->api_only && row->proxy.serving() && row->spki_sha256 == caller.spki_hex;
    if (upload) {
        auto handover = request && allowed ? detail::desk().claimUpload(*request, caller.peer_id) : nullptr;
        if (!handover) return detail::refusal(req, status::not_found, "not_found", "Nobody is sending that");
        http::model::preview::StreamResponse res;
        res.version(req.version());
        res.result(status::ok);
        res.set(http::field::content_type, "application/octet-stream");
        res.set(http::field::cache_control, "no-store");
        res.length = handover->length();
        res.set(http::field::content_length, std::to_string(res.length));
        res.reader = std::make_shared<detail::HandoverReader>(std::move(handover));
        return res;
    }
    const auto passage = request && allowed && contentLength.value_or(0) > 0 ? detail::desk().claim(*request, caller.peer_id) : nullptr;
    if (!passage || !passage->arrive(*contentLength))
        return detail::refusal(req, status::not_found, "not_found", "Nobody is waiting for that");
    const auto taken = passage->pass(pull);
    log::Registry::http()->debug("[Proxy Mirror] Passed on {} of {} bytes from linked server {}", taken, *contentLength, caller.peer_id);
    http::string_response res{status::ok, req.version()};
    res.set(http::field::content_type, "application/json");
    res.set(http::field::cache_control, "no-store");
    res.body() = nlohmann::json{{"delivered", taken}}.dump();
    res.prepare_payload();
    return res;
}

void cancel(const uint32_t peerId) { detail::desk().cancel(peerId); }
void cancelAll() { detail::desk().cancel(std::nullopt); }
void cancelLink(const uint32_t peerId, const std::string& linkId) { detail::desk().cancel(peerId, linkId); }
unsigned running(const uint32_t peerId) { return detail::desk().downloads(peerId); }
std::map<std::string, unsigned> runningLinks(const uint32_t peerId) { return detail::desk().links(peerId); }

std::optional<std::vector<peer::proxy_lane::LinkInfo>> links(const uint32_t peerId) {
    const auto reply = detail::send(peerId, detail::lane::kLinks, nlohmann::json::object(), std::chrono::seconds(8));
    if (!reply || !reply->ok || !reply->data.is_object()) return std::nullopt;
    const auto given = reply->data.find("links");
    if (given == reply->data.end() || !given->is_array()) return std::nullopt;
    std::vector<peer::proxy_lane::LinkInfo> out;
    for (const auto& item : *given)
        if (auto link = detail::lane::linkFrom(item); link && out.size() < detail::lane::kMaxLinks) out.push_back(std::move(*link));
    return out;
}

nlohmann::json room(const peer::Principal& home) {
    const auto row = db::query::peer::Peers::byId(home.peer_id);
    if (!row || row->revoked() || row->api_only || !row->proxy.serving()) throw ops::Refused(std::string(detail::lane::kUnavailable), "nothing is handed out for that server here");
    const auto now = detail::quota::standing();
    return {{"quota", now ? detail::quota::roomJson(now->volume, now->left(), now->period) : nlohmann::json(nullptr)}};
}

void setRequestForTesting(Request request) { detail::request() = std::move(request); }
void resetLimitsForTesting() { detail::asks().reset(); }
void setPatienceForTesting(const std::chrono::milliseconds patience) { detail::patienceMs.store(patience.count()); }

}
