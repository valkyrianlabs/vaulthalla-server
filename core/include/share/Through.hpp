#pragma once

#include "rbac/identities/Fwd.hpp"
#include "share/Fwd.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// "Share through" (#671, design/sharing/proxy-mirror.md): where a link or a gift opens. At one of this server's public addresses,
// or at one of a linked server that hands out this one's links (a Proxy Mirror).
namespace vh::share::through {

using UserPtr = std::shared_ptr<rbac::identities::User>;

// What a link has been given.
struct Place {
    std::optional<std::string> server{};   // the linked server, by node id; none: this one
    std::optional<std::string> address{};  // which of its addresses; none: its first
    bool operator==(const Place&) const = default;
};

// Why a link can't open there, or can't be given to it. Stable codes. In the order they are looked at: the first one counts.
inline constexpr std::string_view kUnlinked = "unlinked";        // this server isn't linked with it any more
inline constexpr std::string_view kUpdate = "update";            // it is connected, and its Vaulthalla can't do this
inline constexpr std::string_view kOff = "off";                  // an admin of this server hasn't allowed it, or took it back
inline constexpr std::string_view kAsked = "asked";              // allowed here, and nobody has answered there yet
inline constexpr std::string_view kDeclined = "declined";        // switched off there
inline constexpr std::string_view kNoAddress = "no_address";     // it has no public address
inline constexpr std::string_view kStopped = "stopped";          // an admin of that server has ended this link there
inline constexpr std::string_view kDenied = "denied";            // the sender may not share this vault's files that way
inline constexpr std::string_view kAddressGone = "address_gone"; // the address isn't one of that server's any more
inline constexpr std::string_view kAway = "away";                // all is well, and it isn't connected right now

// A server and what it could hand out now.
struct Server {
    std::optional<std::string> node_id{};  // none: this one
    uint32_t peer_id{};
    std::string name{};
    std::vector<std::string> addresses{};  // the first one is its default. This server's own can be empty: only in its network
    std::string problem{}, message{};      // both empty: links can be given to it
    std::vector<std::string> stopped{};    // links of this server that an admin there has ended
    // A server that is away can still be given a link: it opens as soon as it is back.
    [[nodiscard]] bool takesLinks() const noexcept { return problem.empty() || problem == kAway; }
};
// How a linked server can be reached now, which the link service knows.
enum class Reach : uint8_t { Ready, Away, Outdated };
using ReachOf = std::function<Reach(uint32_t peerId)>;
void setReachForTesting(ReachOf reach);  // empty: the link service again

[[nodiscard]] Server thisServer();
// The linked server with this node id, whatever it does now; named by the bare id when this server doesn't know it.
[[nodiscard]] Server server(const std::string& nodeId);

// One entry of the "Share through" menu.
struct Option : Server {
    // What the asking person could do about the problem: "allow" (peer.proxy.set), "add_address" (Settings, Sharing). Empty: nothing.
    std::string fix{};
};
// This server first. Linked ones that aren't allowed yet are only for those who can allow them. With a vault, whether `user` may
// share its files that way counts too.
[[nodiscard]] std::vector<Option> options(const UserPtr& user, std::optional<uint32_t> vaultId);
[[nodiscard]] nlohmann::json toJson(const Option& option);

// What `user` picked for a link of this vault, checked, with its address filled in. Throws ops::Refused "proxy_denied" or
// "proxy_unavailable" with the reason, ops::Invalid for an address that isn't one of that server's. `linkId`: a link that exists, which an
// admin there may have ended.
[[nodiscard]] Place pick(const UserPtr& user, uint32_t vaultId, const Place& wanted, const std::string& linkId = {});

// `through` of a request that makes or changes a link: {node_id, address}, null or left out in each. None: it says nothing about it.
[[nodiscard]] std::optional<Place> placeFrom(const nlohmann::json& payload);

// How a link that exists stands with its place.
struct Standing {
    Place place{};
    std::string name{};                    // of the server
    std::optional<std::string> address{};  // where it opens; none: this server's, and it has none
    std::string problem{}, message{};      // for whoever sent it
    // Whether its address can be given out. One that is away or lost its address had it, and the link that is out says so too.
    [[nodiscard]] bool hasLink() const noexcept { return problem.empty() || problem == kAway || problem == kAddressGone; }
};
[[nodiscard]] Standing standing(const Place& place, const Link& link);
// The same for a whole list, which asks for each server once.
using Servers = std::map<std::string, Server>;
[[nodiscard]] Standing standing(const Place& place, const Link& link, Servers& known);
// {node_id, name, address, problem, message}
[[nodiscard]] nlohmann::json toJson(const Standing& standing);

// What the quota for links at this linked server leaves (share/Quota.hpp, over there): {quota: {volume, left, period} | null}. Asks it, and
// waits some seconds. Throws ops::Refused "proxy_away".
[[nodiscard]] nlohmann::json room(const std::string& nodeId);
using AskRoom = std::function<std::optional<nlohmann::json>(uint32_t peerId)>;
void setAskRoomForTesting(AskRoom ask);

}
