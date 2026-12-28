#pragma once

#include "ops/Actor.hpp"
#include "peer/Fwd.hpp"
#include "peer/ProxyLane.hpp"
#include "share/Quota.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// What goes through a Proxy Mirror at the server with the public address, and ending it there (design/sharing/proxy-mirror.md). For the
// super admins of that server. Nothing of it is in its vaults: these are links of other servers.
namespace vh::ops::proxy_mirror {

struct Volume {
    uint64_t period{}, month{};  // bytes to and from visitors: in the quota's period, and in 30 days
};
struct Link {
    vh::peer::proxy_lane::LinkInfo info{};  // its name only while the server that has it answers
    std::optional<std::time_t> used_at{}, stopped_at{};
    std::string stopped_by{};
    unsigned running{};
    Volume volume{};
};
struct Server {
    uint32_t peer_id{};  // 0: not linked any more
    std::string node_id{}, name{};
    bool connected{false}, serving{false};
    bool answered{false};  // `links` is what that server says it has given out; otherwise what this one remembers
    unsigned running{};
    Volume volume{};
    std::vector<Link> links{};
};
struct Overview {
    std::string period{"1d"};                          // sharing.max_share_bandwidth_period
    std::optional<share::quota::Standing> quota{};     // none: switched off
    std::vector<Server> servers{};
    Volume own{};  // this server's own links
};
// Asks each linked server that is connected for the names. Blocks for some seconds when one doesn't answer.
[[nodiscard]] Overview list(const Actor& actor);
[[nodiscard]] nlohmann::json toJson(const Overview& overview);

// Ends one link at this server, for good, or allows it again. What runs of it ends within seconds, and the server it belongs to is
// told. `server`: a linked server as for ops::peers::get, or the node id of one that was linked. ops::NotFound: no such link has been
// here. Audited proxy.link.stop and proxy.link.allow.
void setStopped(const Actor& actor, const std::string& server, const std::string& linkId, bool stopped);

}
