#pragma once

#include "storage/s3/pricing/PriceBotModels.hpp"

#include <cstddef>
#include <map>
#include <optional>
#include <set>
#include <string>

namespace vh::storage::s3::pricing {

inline constexpr const char* kCatalogSourceApi = "api";
inline constexpr const char* kCatalogSourceFallback = "fallback";
inline constexpr const char* kCatalogSourceDiskCache = "disk-cache";

// A verified price catalog: the signed manifest's identity and the signed profiles this node fetched (only those of
// its upstreams' providers, never the whole catalog). Every profile in it verified under the trusted key set.
class PriceCatalog final {
public:
    void put(RatingProfile profile);

    [[nodiscard]] std::optional<RatingProfile> lookup(const PriceProfileTarget& target) const;
    [[nodiscard]] bool has(const PriceProfileTarget& target) const { return profiles_.contains(target.profileId()); }
    [[nodiscard]] bool lists(const PriceProfileTarget& target) const { return listed.contains(target.profileId()); }
    [[nodiscard]] bool empty() const noexcept { return profiles_.empty() && listed.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return profiles_.size(); }

    std::string catalog_version;
    std::string generated_at;    // the manifest's publication time (ISO 8601 UTC)
    std::set<std::string> listed;  // every profile id the manifest lists
    std::string source{kCatalogSourceDiskCache};

private:
    std::map<std::string, RatingProfile> profiles_;
};

struct PriceCatalogRefreshResult {
    bool ok{false};
    std::string source;
    std::string error;
    std::size_t requests{0};  // HTTP requests made
    PriceCatalog catalog;
};

} // namespace vh::storage::s3::pricing
