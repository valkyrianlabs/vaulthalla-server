#include "share/Address.hpp"

#include "config/Registry.hpp"
#include "log/Registry.hpp"
#include "peer/ProxyLane.hpp"
#include "protocols/device/Endpoints.hpp"
#include "share/Link.hpp"
#include "share/Packages.hpp"
#include "share/Token.hpp"
#include "storage/s3/curl/helpers.hpp"

#include <boost/asio/ip/address.hpp>
#include <curl/curl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>

namespace vh::share::address {

namespace address_detail {

using Clock = std::chrono::steady_clock;

constexpr std::chrono::seconds kAnswerWithin{30};  // how long a number is good for
constexpr std::chrono::seconds kHolds{30};         // and what came of it

struct Asked {
    std::string answer;
    Clock::time_point until;
};

struct Known {
    std::mutex mutex;
    std::map<std::string, Asked> asked;                              // by token
    std::map<std::string, std::pair<Check, Clock::time_point>> said;  // by origin
    Fetch fetch;
};

[[nodiscard]] Known& known() {
    static Known value;
    return value;
}

[[nodiscard]] bool isPrivate(const std::string& text) {
    boost::system::error_code ec;
    auto ip = boost::asio::ip::make_address(text, ec);
    if (ec) return false;
    if (ip.is_loopback()) return true;
    if (ip.is_v6()) {
        const auto v6 = ip.to_v6();
        if (!v6.is_v4_mapped()) return v6.is_link_local() || (v6.to_bytes()[0] & 0xfe) == 0xfc;
        ip = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, v6);
    }
    const auto b = ip.to_v4().to_bytes();
    return b[0] == 10 || (b[0] == 172 && (b[1] & 0xf0) == 16) || (b[0] == 192 && b[1] == 168) ||
           (b[0] == 169 && b[1] == 254) || (b[0] == 100 && (b[1] & 0xc0) == 64);
}

size_t keepEtag(const char* data, const size_t size, const size_t count, void* into) {
    constexpr std::string_view name = "etag:";
    std::string_view line(data, size * count);
    if (line.size() > name.size() && std::ranges::equal(line.substr(0, name.size()), name, {}, [](const char c) {
            return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        })) {
        line.remove_prefix(name.size());
        const auto from = line.find('"'), to = line.rfind('"');
        if (from != std::string_view::npos && to > from) *static_cast<std::string*>(into) = line.substr(from, to - from + 1);
    }
    return size * count;
}

// One HEAD, as a visitor's browser would make it: the certificate has to be good, and a redirect isn't followed.
[[nodiscard]] Fetched fetch(const std::string& url) {
    vh::storage::s3::curl::ensureCurlGlobalInit();
    const std::unique_ptr<CURL, decltype([](CURL* h) { curl_easy_cleanup(h); })> handle(curl_easy_init());
    if (!handle) throw std::runtime_error("curl_easy_init failed");
    auto* h = handle.get();
    Fetched out;
    curl_easy_setopt(h, CURLOPT_URL, url.c_str());
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(h, CURLOPT_PROXY, "");
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, 6L);
    curl_easy_setopt(h, CURLOPT_TIMEOUT, 12L);
    curl_easy_setopt(h, CURLOPT_USERAGENT, "Vaulthalla address check");
    curl_easy_setopt(h, CURLOPT_HEADERFUNCTION, keepEtag);
    curl_easy_setopt(h, CURLOPT_HEADERDATA, &out.etag);
    switch (const auto code = curl_easy_perform(h)) {
        case CURLE_OK: break;
        case CURLE_COULDNT_RESOLVE_HOST: out.trouble = Fetched::Trouble::Name; break;
        case CURLE_PEER_FAILED_VERIFICATION: case CURLE_SSL_CONNECT_ERROR: out.trouble = Fetched::Trouble::Certificate; break;
        default:
            log::Registry::http()->debug("[share::address] {}", curl_easy_strerror(code));
            out.trouble = Fetched::Trouble::Connection;
    }
    long status = 0;
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
    out.status = static_cast<unsigned>(status);
    if (const char* ip = nullptr; curl_easy_getinfo(h, CURLINFO_PRIMARY_IP, &ip) == CURLE_OK && ip) out.ip = ip;
    return out;
}

[[nodiscard]] std::string hostOf(const std::string& origin) { return origin.substr(origin.find("//") + 2); }

[[nodiscard]] Check described(const State state, const std::string& origin, const std::optional<std::string>& server,
                              const std::string& ip) {
    const auto host = hostOf(origin);
    const auto text = [&]() -> std::string {
        switch (state) {
            case State::Opens: return "Checked just now: links open at " + host + ".";
            case State::OpensInside:
                return "Links open at " + host + " from inside your network, where it leads to " + ip +
                       ". This server can't see from here whether they also open from outside. Try one with a phone that isn't on your Wi-Fi.";
            case State::NoAddress: return "This server has no public address yet.";
            case State::NoName: return "There is no server at " + host + ": the name isn't known. " + (server ? "Check the address on " + *server + "." : "Check the address under Settings, Sharing.");
            case State::NoAnswer:
                return server ? *server + " doesn't answer at " + host + " at the moment, so links don't open."
                              : "This server can't reach its own address " + host + ". Many home routers don't let it, so links may still open "
                                "from outside. Try one with a phone that isn't on your Wi-Fi.";
            case State::Certificate:
                return "The certificate of " + host + " isn't valid, so browsers warn people before a link opens.";
            case State::Elsewhere:
                return "Something else answers at " + host + ", so links don't open there. The address has to lead to this server, with the "
                       "paths /share, /gift, /ws/share, /download and /_next.";
            case State::Away:
                return server.value_or(host) + " answers, but it isn't connected to this server at the moment, so links don't open.";
        }
        throw std::logic_error("no such state");
    };
    return {.state = state, .origin = origin, .message = text()};
}

}
namespace detail = address_detail;

std::optional<std::string> nginxDomain(const std::string& site) {
    constexpr std::string_view made = "# Generated by 'vh setup nginx'.", domain = "\n# Web domain: ";
    if (!site.starts_with(made) || site.find("listen 443 ssl") == std::string::npos) return std::nullopt;
    const auto at = site.find(domain);
    if (at == std::string::npos) return std::nullopt;
    const auto from = at + domain.size();
    return site.substr(from, site.find('\n', from) - from);
}

std::vector<std::string> suggestions() {
    const auto& cfg = config::Registry::get();
    std::vector<std::string> found;
    if (std::ifstream file("/etc/nginx/sites-available/vaulthalla"); file)
        if (const auto domain = nginxDomain({std::istreambuf_iterator<char>(file), {}})) found.push_back("https://" + *domain);
    found.insert(found.end(), cfg.auth.webauthn.origins.begin(), cfg.auth.webauthn.origins.end());
    std::vector<std::string> out;
    for (const auto& text : found)
        if (const auto address = vh::peer::proxy_lane::publicAddress(text);
            address && std::ranges::find(out, *address) == out.end() && std::ranges::find(cfg.sharing.public_urls, *address) == cfg.sharing.public_urls.end())
            out.push_back(*address);
    return out;
}

std::optional<std::string> own() {
    const auto urls = config::Registry::get().sharing.public_urls;
    return urls.empty() ? std::nullopt : std::make_optional(urls.front());
}

std::optional<std::string> console() {
    const auto& config = config::Registry::get();
    if (const auto& url = config.email.base_url; url && url->starts_with("https://")) return peer::proxy_lane::publicAddress(*url);
    for (const auto& origin : config.auth.webauthn.origins)
        if (origin.starts_with("https://")) return origin;
    return own();
}

std::string to_string(const State state) {
    switch (state) {
        case State::Opens: return "opens";
        case State::OpensInside: return "opens_inside";
        case State::NoAddress: return "no_address";
        case State::NoName: return "no_name";
        case State::NoAnswer: return "no_answer";
        case State::Certificate: return "certificate";
        case State::Elsewhere: return "elsewhere";
        case State::Away: return "away";
    }
    throw std::logic_error("no such state");
}

Check check(const through::Place& place) {
    using detail::Clock;
    auto origin = place.address;
    std::optional<std::string> server;
    if (place.server) {
        const auto front = through::server(*place.server);
        if (!origin && !front.addresses.empty()) origin = front.addresses.front();
        server = front.name;
        if (!front.takesLinks() || !origin) return {.state = State::Away, .origin = origin, .message = front.message};
    } else if (!origin) {
        origin = own();
    }
    if (!origin) return {.state = State::NoAddress, .origin = {}, .message = "This server has no public address yet."};

    auto& known = detail::known();
    const auto token = Token::generate(TokenKind::PublicShare).raw;
    const auto answer = '"' + Token::generate(TokenKind::ShareSession).lookup_id + '"';
    Fetch fetch;
    {
        std::scoped_lock lock(known.mutex);
        const auto now = Clock::now();
        std::erase_if(known.said, [&](const auto& item) { return item.second.second <= now; });
        std::erase_if(known.asked, [&](const auto& item) { return item.second.until <= now; });
        if (const auto it = known.said.find(*origin); it != known.said.end()) return it->second.first;
        known.asked.emplace(token, detail::Asked{.answer = answer, .until = now + detail::kAnswerWithin});
        fetch = known.fetch;
    }
    const auto url = *origin + std::string(kDirectDownloadPath) + token + (server ? "&via=" + protocols::device::endpoints::nodeId() : "");
    const auto got = fetch ? fetch(url) : detail::fetch(url);
    const auto state = got.trouble == Fetched::Trouble::Name ? State::NoName
                       : got.trouble == Fetched::Trouble::Certificate ? State::Certificate
                       : got.trouble == Fetched::Trouble::Connection ? State::NoAnswer
                       : got.status == 200 && got.etag == answer ? (detail::isPrivate(got.ip) ? State::OpensInside : State::Opens)
                       : server && got.status == 503 ? State::Away
                       : State::Elsewhere;
    auto out = detail::described(state, *origin, server, got.ip);
    std::scoped_lock lock(known.mutex);
    known.asked.erase(token);
    known.said.insert_or_assign(*origin, std::pair{out, Clock::now() + detail::kHolds});
    return out;
}

std::optional<std::string> answerTo(const std::string& token) {
    auto& known = detail::known();
    std::scoped_lock lock(known.mutex);
    const auto it = known.asked.find(token);
    if (it == known.asked.end() || it->second.until <= detail::Clock::now()) return std::nullopt;
    auto answer = std::move(it->second.answer);
    known.asked.erase(it);
    return answer;
}

void setFetchForTesting(Fetch fetch) {
    auto& known = detail::known();
    std::scoped_lock lock(known.mutex);
    known.fetch = std::move(fetch);
    known.asked.clear();
    known.said.clear();
}

}
