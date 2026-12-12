#pragma once

#include "config/Registry.hpp"

#include <nlohmann/json_fwd.hpp>

#include <chrono>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

// Service advertisements on already linked servers (#556). A route is a short-lived hint from a peer, never
// a trusted publisher, a grant or an introduction. Only the next link is known, implicitly from its connection.
namespace vh::peer::discovery {

using Clock = std::chrono::steady_clock;
inline constexpr std::chrono::seconds kLifetime{120};
inline constexpr std::size_t kMaxOffers = 32;

struct Route {
    std::string publisher;
    uint32_t hops;
    uint32_t max_hops;
    Clock::time_point until;
};

using Routes = std::vector<Route>;

// One complete ping response replaces the previous snapshot. Charge the whole round trip to its lifetime.
[[nodiscard]] Routes received(const nlohmann::json& data, const config::ServicePolicy& policy, Clock::time_point sent);

// A bounded set per recipient. Feed it only other links, never the recipient's own announcements.
class Advertisement {
public:
    Advertisement(const config::ServicePolicy& policy, Clock::time_point now);
    void local(const std::string& publisher, std::chrono::seconds remaining);
    void relay(std::span<const Route> routes);
    [[nodiscard]] nlohmann::json services() const;

private:
    void offer(Route route);
    config::ServicePolicy policy_;
    Clock::time_point now_;
    std::map<std::string, Route> best_;
};

} // namespace vh::peer::discovery
