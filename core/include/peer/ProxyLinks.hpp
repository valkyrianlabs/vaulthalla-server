#pragma once

#include "peer/ProxyLane.hpp"

#include <string>
#include <vector>

// At the server with the public address: which links and gifts of linked servers came by, and which of them an admin here has ended
// (design/sharing/proxy-mirror.md). An ended one stays ended over a restart, and whatever the server says that it belongs to. That
// server is told and refuses it as well, but nothing here relies on it.
namespace vh::peer::proxy_links {

// Somebody came with this link: remembered for the admins' list. Never a reason to refuse it.
void seen(const std::string& nodeId, const proxy_lane::LinkInfo& link) noexcept;
// Something of it was sent or received.
void used(const std::string& nodeId, const std::string& linkId) noexcept;

[[nodiscard]] bool stopped(const std::string& nodeId, const std::string& linkId);
// The ones of that server, for its next offer: the last kMaxLinks that were ended.
[[nodiscard]] std::vector<std::string> stoppedOf(const std::string& nodeId);
// Ends it (by the name of an admin) or allows it again. False: nothing is known of such a link.
[[nodiscard]] bool setStopped(const std::string& nodeId, const std::string& linkId, const std::optional<std::string>& by);

void forgetForTesting();

}
