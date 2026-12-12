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
