#include "peer/PriceArtifact.hpp"

#include "device/Crypto.hpp"

#include <algorithm>
#include <set>
#include <tuple>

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

std::vector<Path> rank(std::vector<Path> paths, const Selection& selection,
                       const config::DiscoveryConfig& limits, const discovery::Clock::time_point now) {
    std::erase_if(paths, [&](const Path& path) {
        const auto& route = path.route;
        return !route.hops || route.hops > std::min(limits.accept_max_hops, route.max_hops) || route.until <= now ||
               route.publisher == selection.store.ownKeyId() || !selection.store.permitsArtifact(route.publisher);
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
    return publisher == route.publisher && now < route.until && route.hops <= limits.accept_max_hops &&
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
