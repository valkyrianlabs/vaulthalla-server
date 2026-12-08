#include "storage/s3/pricing/PriceCatalog.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>

namespace vh::storage::s3::pricing {

std::optional<PriceTime> parsePriceCatalogTime(const std::string& value) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0, consumed = 0;
    if (value.size() != 20 ||
        std::sscanf(value.c_str(), "%4d-%2d-%2dT%2d:%2d:%2dZ%n", &y, &mo, &d, &h, &mi, &s, &consumed) != 6 ||
        consumed != 20)
        return std::nullopt;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return std::nullopt;
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    return std::chrono::system_clock::from_time_t(timegm(&tm));
}

std::string formatPriceCatalogTime(const PriceTime time) {
    const auto secs = std::chrono::system_clock::to_time_t(time);
    std::tm tm{};
    gmtime_r(&secs, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

std::string toString(const CatalogOrigin origin) {
    return origin == CatalogOrigin::Independent ? "independent" : "hosted";
}

void PriceCatalog::put(RatingProfile profile) {
    if (catalog_version.empty()) catalog_version = profile.catalog_version;
    profiles_[profile.profile_id] = std::move(profile);
}

std::optional<RatingProfile> PriceCatalog::lookup(const PriceProfileTarget& target) const {
    const auto it = profiles_.find(target.profileId());
    if (it == profiles_.end()) return std::nullopt;
    return it->second;
}

std::optional<PriceTime> PriceCatalog::pricesRetrievedAt() const {
    std::optional<PriceTime> oldest;
    for (const auto& [_, profile] : profiles_) {
        // A profile with no scrape behind it (an operator's manual profile) says nothing about freshness.
        const auto retrieved = parsePriceCatalogTime(profile.retrieved_at);
        if (retrieved && (!oldest || *retrieved < *oldest)) oldest = retrieved;
    }
    return oldest;
}

std::optional<PriceTime> PriceCatalog::expiresAt() const {
    std::optional<PriceTime> earliest;
    for (const auto& [_, profile] : profiles_) {
        const auto expires = parsePriceCatalogTime(profile.expires_at);
        if (!expires) return std::nullopt;
        if (!earliest || *expires < *earliest) earliest = expires;
    }
    return earliest;
}

} // namespace vh::storage::s3::pricing
