#include "peer/PriceArtifact.hpp"

#include "device/Crypto.hpp"
#include "peer/Peer.hpp"

#include <algorithm>
#include <set>
#include <tuple>
#include <utility>

namespace vh::peer::prices {
namespace {

using nlohmann::json;
constexpr auto kMaxBytes = storage::s3::pricing::kPriceCatalogBundleMaxBytes;

bool bounded(const json& value, std::size_t minimum, std::size_t maximum) {
    return value.is_number_integer() && value >= minimum && value <= maximum;
}

bool hexId(const json& value) {
    if (!value.is_string()) return false;
    const auto& id = value.get_ref<const std::string&>();
    return id.size() == 64 && id.find_first_not_of("0123456789abcdef") == std::string::npos;
}

} // namespace

std::optional<Publisher> publisher(const json& ping, const discovery::Routes& routes) {
    const auto item = ping.find("price_publisher");
    if (item == ping.end() || !item->is_string()) return {};
    const auto& key = item->get_ref<const std::string&>();
    if (key.size() != 60 || !key.starts_with("MCowBQYDK2VwAyEA") || !key.ends_with('=')) return {};
    const auto der = device::crypto::fromBase64(key);
    if (!der || der->size() != 44 || device::crypto::toBase64(*der) != key) return {};
    auto pem = "-----BEGIN PUBLIC KEY-----\n" + key + "\n-----END PUBLIC KEY-----\n";
    const auto id = storage::s3::pricing::priceKeyId(pem);
    for (const auto& route : routes)
        if (route.hops == 1 && route.publisher == id) return Publisher{id, std::move(pem)};
    return {};
}

Referrals referrals(const json& ping, const discovery::Routes& routes, const std::string& peerSpki,
                    const std::string& ownSpki, discovery::Clock::time_point sent) {
    Referrals result;
    const auto list = ping.find("price_pairs");
    if (list == ping.end() || !list->is_array() || list->size() > discovery::kMaxOffers) return {};
    std::set<std::string> seen;
    for (const auto& item : *list) {
        if (!item.is_object() || item.size() != 6 || !item.contains("spki") || !hexId(item.at("spki")) ||
            !item.contains("hops") || !bounded(item.at("hops"), 1, config::DiscoveryConfig::kMaxHops) ||
            !item.contains("max_hops") || !bounded(item.at("max_hops"), item.at("hops").get<uint32_t>(), 16) ||
            !item.contains("valid_for_seconds") || !bounded(item.at("valid_for_seconds"), 1, 90) ||
            !item.contains("publisher_id") || !item.at("publisher_id").is_string() ||
            !item.contains("address") || !item.at("address").is_string()) continue;
        const auto& spki = item.at("spki").get_ref<const std::string&>();
        const auto hops = item.at("hops").get<uint32_t>();
        if (spki == ownSpki || (hops == 1) != (spki == peerSpki) || !seen.insert(spki).second) continue;
        const auto& addr = item.at("address").get_ref<const std::string&>();
        const auto& id = item.at("publisher_id").get_ref<const std::string&>();
        auto until = sent + std::chrono::seconds(item.at("valid_for_seconds").get<int64_t>());
        auto limit = item.at("max_hops").get<uint32_t>();
        if (!addr.empty() || !id.empty()) {
            if (!validIntroduction(addr) || !hexId(item.at("publisher_id"))) continue;
            const auto route = std::ranges::find_if(routes, [&](const auto& r) {
                return r.publisher == id && r.hops == hops;
            });
            if (route == routes.end()) continue;
            until = std::min(until, route->until);
            limit = std::min(limit, route->max_hops);
        }
        result.push_back({spki, addr, id, hops, limit, until});
    }
    return result;
}

json forward(const Referral& r, uint32_t limit, discovery::Clock::time_point now) {
    limit = std::min(limit, r.limit);
    const auto ttl = std::chrono::duration_cast<std::chrono::seconds>(r.until - now).count();
    if (r.hops >= limit || ttl <= 0) return nullptr;
    return {{"spki", r.spki}, {"address", r.address}, {"publisher_id", r.publisher},
            {"hops", r.hops + 1}, {"max_hops", limit}, {"valid_for_seconds", std::min<int64_t>(90, ttl)}};
}

std::optional<Scraper> scraper(const json& ping, const discovery::Routes& offers,
                                const discovery::Clock::time_point sent) {
    const auto hint = ping.find("price_scraper");
    if (hint == ping.end() || !hint->is_object() || hint->size() != 2 || !hint->contains("publisher_id") ||
        !hexId(hint->at("publisher_id")) || !hint->contains("started_at") ||
        !bounded(hint->at("started_at"), 1, INT64_MAX) || !ping.contains("time") ||
        !bounded(ping.at("time"), hint->at("started_at").get<int64_t>(), INT64_MAX)) return std::nullopt;
    for (const auto& route : offers)
        if (route.hops == 1 && route.publisher == hint->at("publisher_id").get_ref<const std::string&>())
            return Scraper{route.publisher, hint->at("started_at").get<int64_t>(),
                           std::min(route.until, sent + std::chrono::seconds(90))};
    return std::nullopt;
}

bool validIntroduction(const std::string& address) {
    if (address.empty() || address.size() > 261 || address.front() == '-' ||
        address.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-._:[]") != std::string::npos)
        return false;
    const auto endpoint = parseAddress(address, 0);
    return endpoint && toString(*endpoint) == address;
}

// An introduction terminates after exactly one intermediary. It never becomes a forwarding permission.
std::vector<Introduction> introductions(const json& ping, const discovery::Routes& offers,
                                         const discovery::Clock::time_point sent) {
    std::vector<Introduction> result;
    const auto items = ping.find("price_introductions");
    if (items == ping.end() || !items->is_array() || items->size() > discovery::kMaxOffers) return result;
    std::set<std::string> seen;
    for (const auto& item : *items) {
        if (!item.is_object() || item.size() != 3 || !item.contains("address") || !item.at("address").is_string() ||
            !item.contains("publisher_id") || !hexId(item.at("publisher_id")) || !item.contains("valid_for_seconds") ||
            !bounded(item.at("valid_for_seconds"), 1, 90)) continue;
        const auto& address = item.at("address").get_ref<const std::string&>();
        if (!validIntroduction(address)) continue;
        for (const auto& route : offers) {
            if (route.hops != 2 || item.at("publisher_id") != route.publisher || !seen.insert(route.publisher).second)
                continue;
            result.push_back({route.publisher, address,
                              std::min(route.until, sent + std::chrono::seconds(item.at("valid_for_seconds").get<int>()))});
        }
    }
    return result;
}

bool outranks(const Scraper& candidate, const std::string& localPublisher, const int64_t localStarted,
              const discovery::Clock::time_point now) {
    return now < candidate.until && !localPublisher.empty() && candidate.publisher != localPublisher &&
           std::tie(candidate.started, candidate.publisher) < std::tie(localStarted, localPublisher);
}

std::vector<Path> rank(std::vector<Path> paths, const Selection& selection,
                       const config::DiscoveryConfig& limits, const discovery::Clock::time_point now) {
    std::erase_if(paths, [&](const Path& path) {
        const auto& route = path.route;
        return !route.hops || route.hops > std::min({limits.accept_max_hops, limits.price_max_hops, route.max_hops}) || route.until <= now ||
               !selection.store.permitsPeerAcquisition(route.publisher);
    });
    std::ranges::sort(paths, [](const Path& a, const Path& b) {
        if (a.route.hops != b.route.hops) return a.route.hops < b.route.hops;
        if (a.route.until != b.route.until) return a.route.until > b.route.until;
        if (a.connected != b.connected) return a.connected > b.connected;
        if (a.rtt_ms != b.rtt_ms) return a.rtt_ms < b.rtt_ms;
        return std::tie(a.peer, a.route.publisher) < std::tie(b.peer, b.route.publisher);
    });
    std::set<std::pair<uint32_t, std::string>> seen;
    std::erase_if(paths, [&](const Path& path) { return !seen.emplace(path.peer, path.route.publisher).second; });
    return paths;
}

std::optional<Request> parse(const json& payload) {
    if (!payload.is_object() || payload.size() != 4 || !payload.contains("publisher_id") ||
        !payload.contains("hops") || !payload.contains("max_hops") || !payload.contains("offset") ||
        !hexId(payload.at("publisher_id")) ||
        !bounded(payload.at("max_hops"), 1, config::DiscoveryConfig::kMaxHops) ||
        !bounded(payload.at("hops"), 1, payload.at("max_hops").get<uint32_t>()) ||
        !bounded(payload.at("offset"), 0, kMaxBytes - 1)) return std::nullopt;
    const auto offset = payload.at("offset").get<std::size_t>();
    if (offset % kChunk) return std::nullopt;
    return Request{payload.at("publisher_id").get<std::string>(), payload.at("hops").get<uint32_t>(),
                   payload.at("max_hops").get<uint32_t>(), offset};
}

bool Request::permits(const discovery::Route& route, const config::DiscoveryConfig& limits,
                      const discovery::Clock::time_point now) const {
    return publisher == route.publisher && now < route.until && route.hops <= std::min(limits.accept_max_hops, limits.price_max_hops) &&
           hops + route.hops <= std::min({max_hops, limits.max_hops, route.max_hops});
}

json chunk(const Artifact& artifact, const std::size_t offset) {
    if (offset >= artifact.bytes.size() || offset % kChunk) return nullptr;
    const auto bytes = std::string_view(artifact.bytes).substr(offset, kChunk);
    return {{"offset", offset}, {"total", artifact.bytes.size()}, {"sha256", artifact.sha256},
            {"bytes_base64", device::crypto::toBase64({reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()})}};
}

std::shared_ptr<const Artifact> fetch(Store& store, const Request& request, const Ask& ask) {
    if (!store.permitsArtifact(request.publisher)) return {};
    std::string bytes, digest;
    std::size_t total = 0;
    do {
        const auto part = ask({{"publisher_id", request.publisher}, {"hops", request.hops},
                               {"max_hops", request.max_hops}, {"offset", bytes.size()}});
        if (!part.is_object() || part.size() != 4 || !part.contains("offset") || !part.contains("total") ||
            !part.contains("sha256") || !part.contains("bytes_base64") ||
            !bounded(part.at("offset"), bytes.size(), bytes.size()) || !bounded(part.at("total"), 1, kMaxBytes) ||
            !hexId(part.at("sha256")) || !part.at("bytes_base64").is_string()) return {};
        if (bytes.empty()) {
            total = part.at("total").get<std::size_t>();
            digest = part.at("sha256").get<std::string>();
        } else if (part.at("total") != total || part.at("sha256") != digest) return {};
        const auto expected = std::min(kChunk, total - bytes.size());
        const auto& encoded = part.at("bytes_base64").get_ref<const std::string&>();
        if (encoded.size() != 4 * ((expected + 2) / 3)) return {};
        const auto decoded = device::crypto::fromBase64(encoded);
        if (!decoded || decoded->size() != expected) return {};
        bytes.append(reinterpret_cast<const char*>(decoded->data()), expected);
    } while (bytes.size() < total);
    auto verified = store.verifyArtifact(request.publisher, std::move(bytes));
    return verified && verified->sha256 == digest ? verified : nullptr;
}

} // namespace vh::peer::prices
