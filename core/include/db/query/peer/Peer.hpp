#pragma once

#include "peer/Peer.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The `peer` table (migration 157): linked servers. Trusted primitives: callers (ops::peers, the device listener's
// handshake, the link service) authorize.
namespace vh::db::query::peer {

using vh::peer::Record;

struct NewPeer {
    std::string node_id{};
    std::string name{};
    std::string spki_sha256{};
    std::vector<vh::peer::Key32> attest_public_keys{};
    vh::peer::Key32 wrap_public_key{};
    std::vector<vh::peer::Endpoint> endpoints{};
    std::optional<uint32_t> approved_by{};
    std::string compared_by{"person"};
    uint32_t peer_protocol{vh::peer::kPeerProtocol};
    std::string product_version{};
    bool api_only{false};
    vh::peer::ProxySwitches proxy{};
};

class Peers {
public:
    [[nodiscard]] static std::optional<Record> byId(uint32_t id);
    // The live row whose current or announced next key is `spkiHex` (the handshake's lookup); the current key wins.
    [[nodiscard]] static std::optional<Record> liveBySpki(const std::string& spkiHex);
    [[nodiscard]] static std::optional<Record> liveByNodeId(const std::string& nodeId);
    // Whether any row (live or revoked) has `spkiHex` as its key or announced next key: such a key is never a device.
    [[nodiscard]] static bool spkiKnown(const std::string& spkiHex);
    // Every row, revoked ones included, oldest first.
    [[nodiscard]] static std::vector<Record> listAll();
    [[nodiscard]] static std::vector<Record> listLive();
    [[nodiscard]] static std::size_t countLive();
    // Whether this server ever linked another (any row, live or unlinked: rows are never deleted). What keeps a server
    // that links nothing idle: the link service, the follower, the starter, background contents and detach copies do
    // nothing while it is false. True for the rest of the process once seen (insert says so at once); until then the
    // table is asked at most every kRecordedProbe, and a failed probe answers false.
    [[nodiscard]] static bool anyRecorded();
    // Tests: forget what anyRecorded() saw, so its next call asks the table.
    static void forgetRecordedForTesting();

    // ops::Conflict when a live row has this node id or key.
    [[nodiscard]] static Record upgrade(uint32_t id, const NewPeer& p);
    static void setIntroduction(uint32_t id, const std::optional<std::string>& address, uint32_t permissions, uint32_t radius);
    // This server's own two switches of the Proxy Mirror, left out: as it is; ops::Conflict when the row is no longer live.
    // The row as it is then.
    static Record setProxy(uint32_t id, const vh::peer::ProxySwitches& switches);
    // What the linked server said (peer.proxy.offer). A no from here is taken back when it asks anew, so that it can be
    // answered again. The row before and after; none when it isn't live.
    struct ProxyOffer {
        vh::peer::Record before, now;
    };
    static std::optional<ProxyOffer> setProxyOffer(uint32_t id, const std::optional<bool>& serves, const std::optional<bool>& allows,
                                                   const std::vector<std::string>& addresses, const std::vector<std::string>& stopped = {});
    // Whether the linked server with this node id said that an admin there has ended this link.
    [[nodiscard]] static bool proxyStopped(const std::string& nodeId, const std::string& linkId);
    // The newest row of a node, live or not: what a server that is unlinked by now was called.
    [[nodiscard]] static std::optional<Record> latestByNodeId(const std::string& nodeId);
    [[nodiscard]] static Record insert(const NewPeer& p);
    [[nodiscard]] static std::optional<Record> rename(uint32_t id, const std::string& name);
    // Sets revoked_at once (a revoked row keeps its first time). The row, or nullopt when there is none.
    [[nodiscard]] static std::optional<Record> revoke(uint32_t id);
    // Live rows whose id is not in `keep` are revoked; returns how many.
    static std::size_t revokeAllExcept(const std::vector<uint32_t>& keep);

    // What the peer advertised (peer.endpoints), or the endpoint that just worked moved to the front.
    static void setEndpoints(uint32_t id, const std::vector<vh::peer::Endpoint>& endpoints);
    // last_seen_at = now, and the protocol and version the peer said it speaks (peer.hello).
    static void recordHello(uint32_t id, uint32_t peerProtocol, const std::string& productVersion);
    static void touch(uint32_t id);
    // A signed announcement of the peer's next key: stored when `counter` is above the last one accepted and the row
    // is live. False otherwise.
    [[nodiscard]] static bool announceNext(uint32_t id, const std::string& nextSpki, uint64_t counter);
    // The announced key is in use: it becomes the pin. False when `spkiHex` is not the row's next key.
    [[nodiscard]] static bool promoteNext(uint32_t id, const std::string& spkiHex);
};

}
