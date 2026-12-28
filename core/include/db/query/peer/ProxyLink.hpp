#pragma once

#include "peer/ProxyLane.hpp"

#include <cstdint>
#include <ctime>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace vh::db::query::peer {

// Links and gifts of linked servers that this one hands out, and how much went through (migration 221). By the node id of the server
// that has the files, never by its `peer` row: what an admin ended here stays ended over unlinking and linking again.
struct ProxyLink {
    vh::peer::proxy_lane::LinkInfo link{};  // without a name
    std::string node_id{};
    std::optional<std::time_t> used_at{}, stopped_at{};
    std::string stopped_by{};

    // Somebody came with it, or its server named it. Keeps what is known about ending it.
    static void seen(const std::string& nodeId, const vh::peer::proxy_lane::LinkInfo& link);
    static void used(const std::string& nodeId, const std::string& linkId);
    // Ends it here (by the name of an admin), or allows it again (nullopt). False: there is no such link.
    [[nodiscard]] static bool setStopped(const std::string& nodeId, const std::string& linkId, const std::optional<std::string>& by);
    // Every link that is ended, the last one first.
    [[nodiscard]] static std::vector<ProxyLink> stopped();
    // Of one server: those that are ended, and those that haven't expired and were seen in the last 90 days.
    [[nodiscard]] static std::vector<ProxyLink> of(const std::string& nodeId);
    // What nobody has seen for a year and nobody ended.
    static void prune();

    // This server's own links that open at the linked one with this node id, with their names.
    [[nodiscard]] static std::vector<vh::peer::proxy_lane::LinkInfo> givenTo(const std::string& nodeId, unsigned limit);
};

// Bytes to and from visitors of links, by the hour.
struct ShareTraffic {
    struct Party {
        std::string node{}, link{};  // both empty: this server's own links
        auto operator<=>(const Party&) const = default;
    };
    struct Key {
        std::time_t hour{};
        Party party{};
        auto operator<=>(const Key&) const = default;
    };
    static constexpr unsigned kKeptDays = 40;

    static void add(const std::map<Key, uint64_t>& bytes);
    // An hour counts until the last minute of it is before `from`.
    [[nodiscard]] static std::map<Party, uint64_t> since(std::time_t from);
    // Everybody's together, by the hour, all there is.
    [[nodiscard]] static std::map<std::time_t, uint64_t> hours();
    static void prune();
};

}
