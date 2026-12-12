#pragma once

#include "storage/s3/pricing/PriceBotModels.hpp"

#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace vh::storage::s3::pricing {

inline constexpr const char* kCatalogSourcePeer = "peer";
inline constexpr const char* kCatalogSourceApi = "api";
inline constexpr const char* kCatalogSourceFallback = "fallback";
inline constexpr const char* kCatalogSourceDiskCache = "disk-cache";
inline constexpr const char* kCatalogSourceManaged = "price-bot";  // this node's own managed price bot

using PriceTime = std::chrono::system_clock::time_point;
using PriceClock = std::function<PriceTime()>;

// "2026-12-12T12:30:00Z" (UTC, as the price bot writes it). nullopt for anything else.
[[nodiscard]] std::optional<PriceTime> parsePriceCatalogTime(const std::string& value);
// The same form, whole seconds.
[[nodiscard]] std::string formatPriceCatalogTime(PriceTime time);

// Who published a catalog, by the trust its manifest verified under (#547). Hosted: the pinned keys of Vaulthalla
// Cloud's price bot. Independent: a publisher of the operator's own (the configured key, and the node's own managed
// price bot under the node publisher key; peers' price bots in a later change). Never read from the catalog itself:
// decided by which key verified it.
enum class CatalogOrigin { Hosted, Independent };

[[nodiscard]] std::string toString(CatalogOrigin origin);  // "hosted" | "independent"

// A verified price catalog: the signed manifest's identity, every profile it lists (each verified under the same
// publisher's key and hashed against the manifest), and who published it.
class PriceCatalog final {
public:
    void put(RatingProfile profile);

    [[nodiscard]] std::optional<RatingProfile> lookup(const PriceProfileTarget& target) const;
    [[nodiscard]] bool has(const PriceProfileTarget& target) const { return profiles_.contains(target.profileId()); }
    [[nodiscard]] bool lists(const PriceProfileTarget& target) const { return listed.contains(target.profileId()); }
    [[nodiscard]] bool empty() const noexcept { return profiles_.empty() && listed.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return profiles_.size(); }

    [[nodiscard]] const std::map<std::string, RatingProfile>& profiles() const noexcept { return profiles_; }
    // How fresh its prices are: the oldest provenance.retrieved_at among the profiles that state one (an operator's
    // manual profile has none). Publication time is not price freshness. nullopt when no profile states one.
    [[nodiscard]] std::optional<PriceTime> pricesRetrievedAt() const;
    // The earliest expires_at among its profiles; nullopt when any states none (read as expired) or it has none.
    [[nodiscard]] std::optional<PriceTime> expiresAt() const;

    std::string catalog_version;
    std::string generated_at;    // the manifest's publication time (ISO 8601 UTC)
    std::set<std::string> listed;  // every profile id the manifest lists
    std::string source{kCatalogSourceDiskCache};
    std::string publisher_id;      // priceKeyId of the key that verified the manifest
    CatalogOrigin origin{CatalogOrigin::Hosted};

private:
    std::map<std::string, RatingProfile> profiles_;
};

struct PriceCatalogRefreshResult {
    bool ok{false};
    bool changed{false};      // ok and the cached catalog was replaced by a newer one (false: the same one again)
    std::string source;
    std::string error;
    std::size_t requests{0};  // HTTP requests made
    std::vector<std::string> urls;  // the URLs requested, in order
    PriceCatalog catalog;
};

} // namespace vh::storage::s3::pricing
