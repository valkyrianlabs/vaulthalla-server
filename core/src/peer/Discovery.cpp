#include "peer/Discovery.hpp"

#include "storage/s3/pricing/PriceCatalogTrust.hpp"
#include "storage/s3/pricing/PriceSourcePolicy.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>

namespace vh::peer::discovery {
namespace {

namespace pricing = vh::storage::s3::pricing;

bool allowed(const config::ServicePolicy& policy, const std::string& publisher) {
    if (publisher.size() != 64 || publisher.find_first_not_of("0123456789abcdef") != std::string::npos) return false;
    // A peer cannot label a hosted publisher independent. Unknown ids are discovery hints only.
    static const auto hosted = pricing::pinnedPriceCatalogTrust();
    return pricing::catalogOriginAuthorized(policy.pricing, hosted.hasKey(publisher) ? pricing::CatalogOrigin::Hosted
                                                                                    : pricing::CatalogOrigin::Independent);
}

uint32_t positive(const nlohmann::json& item, const char* key, const uint32_t max) {
    const auto it = item.find(key);
    if (it == item.end() || !it->is_number_integer() || *it < 1 || *it > max) return 0;
    return it->get<uint32_t>();
}

bool better(const Route& a, const Route& b) {
    if (a.hops != b.hops) return a.hops < b.hops;
    if (a.until != b.until) return a.until > b.until;
    return a.publisher < b.publisher;
}

} // namespace

Routes received(const nlohmann::json& data, const config::ServicePolicy& policy, const Clock::time_point sent) {
    Routes routes;
    const auto items = data.find("services");
    if (items == data.end() || !items->is_array() || items->size() > kMaxOffers) return routes;
    for (const auto& item : *items) {
        if (!item.is_object() || item.size() != 5 || !item.contains("service") || item.at("service") != "prices")
            continue;
        const auto id = item.find("publisher_id");
        if (id == item.end() || !id->is_string()) continue;
        const auto& publisher = id->get_ref<const std::string&>();
        const auto limit = positive(item, "max_hops", config::DiscoveryConfig::kMaxHops);
        const auto hops = positive(item, "hops", std::min(limit, policy.discovery.accept_max_hops));
        const auto ttl = positive(item, "valid_for_seconds", kLifetime.count());
        if (!hops || !ttl || !allowed(policy, publisher)) continue;
        routes.push_back({publisher, hops, limit, sent + std::chrono::seconds(ttl)});
    }
    return routes;
}

Advertisement::Advertisement(const config::ServicePolicy& policy, const Clock::time_point now) : policy_(policy), now_(now) {}

void Advertisement::local(const std::string& publisher, const std::chrono::seconds remaining) {
    offer({publisher, 0, policy_.discovery.max_hops, now_ + std::min(remaining, kLifetime)});
}

void Advertisement::relay(const std::span<const Route> routes) {
    for (const auto& route : routes)
        if (route.hops <= policy_.discovery.accept_max_hops) offer(route);
}

void Advertisement::offer(Route route) {
    route.max_hops = std::min(route.max_hops, policy_.discovery.max_hops);
    if (route.hops >= route.max_hops || route.until < now_ + std::chrono::seconds(1) ||
        !allowed(policy_, route.publisher)) return;
    ++route.hops;
    const auto [it, inserted] = best_.try_emplace(route.publisher, route);
    if (!inserted && better(route, it->second)) it->second = route;
    // Prefer local and nearer sources even if a peer fills its whole allowance.
    if (best_.size() > kMaxOffers)
        best_.erase(std::ranges::max_element(best_, better, &decltype(best_)::value_type::second));
}

nlohmann::json Advertisement::services() const {
    auto out = nlohmann::json::array();
    for (const auto& [publisher, route] : best_)
        out.push_back({{"service", "prices"}, {"publisher_id", publisher}, {"hops", route.hops},
                       {"max_hops", route.max_hops},
                       {"valid_for_seconds", std::chrono::duration_cast<std::chrono::seconds>(route.until - now_).count()}});
    return out;
}

} // namespace vh::peer::discovery
