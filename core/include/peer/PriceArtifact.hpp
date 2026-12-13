#pragma once

#include "peer/Discovery.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"

#include <nlohmann/json.hpp>

#include <functional>
#include <optional>

namespace vh::peer::prices {

inline constexpr auto kCommand = "peer.prices.artifact";
inline constexpr std::size_t kChunk = 256 * 1024;
using Artifact = storage::s3::pricing::PriceArtifact;
using Store = storage::s3::pricing::PriceCatalogStore;

// A directly paired publisher. Recommendations carry no signing authority.
struct Publisher {
    std::string id;
    std::string pem;
    bool operator==(const Publisher&) const = default;
};
[[nodiscard]] std::optional<Publisher> publisher(const nlohmann::json& ping, const discovery::Routes& routes);

struct Referral {
    std::string spki;
    std::string address;    // empty for a consumer
    std::string publisher;  // likewise
    uint32_t hops;
    uint32_t limit;
    discovery::Clock::time_point until;
};
using Referrals = std::vector<Referral>;
[[nodiscard]] Referrals referrals(const nlohmann::json& ping, const discovery::Routes& routes,
                                   const std::string& peerSpki, const std::string& ownSpki,
                                   discovery::Clock::time_point sent);
[[nodiscard]] nlohmann::json forward(const Referral& referral, uint32_t limit, discovery::Clock::time_point now);

// A direct neighbor can volunteer only its own scraper. Older server start wins, then smaller signing id.
// No origin or authority is derived from this scheduling hint.
struct Scraper {
    std::string publisher;
    int64_t started;
    discovery::Clock::time_point until;
};

[[nodiscard]] std::optional<Scraper> scraper(const nlohmann::json& ping, const discovery::Routes& offers,
                                              discovery::Clock::time_point sent);
[[nodiscard]] bool outranks(const Scraper& candidate, const std::string& localPublisher, int64_t localStarted,
                             discovery::Clock::time_point now);

struct Introduction {
    std::string publisher;
    std::string address;
    discovery::Clock::time_point until;
};

[[nodiscard]] bool validIntroduction(const std::string& address);
[[nodiscard]] std::vector<Introduction> introductions(const nlohmann::json& ping, const discovery::Routes& offers,
                                                       discovery::Clock::time_point sent);

struct Selection {
    Store& store;
    std::span<const storage::s3::pricing::PriceProfileTarget> targets;
    std::function<bool()> cancelled;
};

// Only locally observed costs break distance ties. A peer cannot assert a healthy link or disclose a route.
struct Path {
    uint32_t peer;
    discovery::Route route;
    std::chrono::seconds connected;
    int64_t rtt_ms;
};

[[nodiscard]] std::vector<Path> rank(std::vector<Path> paths, const Selection& selection,
                                     const config::DiscoveryConfig& limits, discovery::Clock::time_point now);

// Both include the incoming link. The budget can only shrink as a request travels toward the source.
struct Request {
    std::string publisher;
    uint32_t hops;
    uint32_t max_hops;
    std::size_t offset;

    [[nodiscard]] bool permits(const discovery::Route& route, const config::DiscoveryConfig& limits,
                               discovery::Clock::time_point now) const;
};

[[nodiscard]] std::optional<Request> parse(const nlohmann::json& payload);
[[nodiscard]] nlohmann::json chunk(const Artifact& artifact, std::size_t offset);

// Ask a single next link, stopping at the first missing or inconsistent part. The digest binds chunks to
// one generation. Only the existing manifest, profile signatures and publisher policy authorize the bytes.
using Ask = std::function<nlohmann::json(nlohmann::json)>;
[[nodiscard]] std::shared_ptr<const Artifact> fetch(Store& store, const Request& request, const Ask& ask);

} // namespace vh::peer::prices
