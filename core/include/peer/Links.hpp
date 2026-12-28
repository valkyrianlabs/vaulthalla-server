#pragma once

#include "concurrency/AsyncService.hpp"
#include "device/Fwd.hpp"
#include "peer/Peer.hpp"
#include "peer/Transfers.hpp"
#include "protocols/ws/Fwd.hpp"

#include <boost/beast/http.hpp>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace boost::asio { class io_context; }
namespace boost::asio::ssl { class context; }

// The server link (design/peers/link.md, "The connection"): one persistent, mutually authenticated websocket per pair
// of linked servers, carrying requests and answers both ways. Either side dials (endpoints last good first); when both
// connect at once the connection dialled by the lower node id is kept. Each end sends peer.hello (protocol and
// version), then peer.endpoints (where it can be reached), and peer.ping every 30 s; three missed pings end the
// connection, and it is dialled again with capped, jittered backoff. The accepting end is the device listener (a
// linked server's key makes a Peer session there); the dialling end presents this server's identity certificate and
// pins the peer's key (protocols::device::makeClientContext, protocols::ws::client::dial).
//
// Pairing's dialling side (peer.link.start) runs here too, one thread per attempt: dial (pinned with expect_spki,
// else trust on first use), peer.pair.request / confirm, show the code, poll peer.pair.status, and on approval write
// the `peer` row.
//
// Bulk data (design/peers/mirror.md "Contents") goes over separate connections to the same listener with the same pins
// (peer::object, the sealed lane), within this service's per-peer transfer slots (Transfers).
//
// A server that has linked nothing (db::query::peer::Peers::anyRecorded) loads, dials and pings nothing. "PeerLinks"
// in runtime::Manager, started after the device listener.
namespace vh::peer {

using RequestType = boost::beast::http::request<boost::beast::http::string_body>;

inline constexpr std::chrono::seconds kPingInterval{30};
inline constexpr std::chrono::seconds kPingTimeout{10};
inline constexpr int kMaxMissedPings = 3;
inline constexpr std::chrono::seconds kBackoffFloor{1};
inline constexpr std::chrono::minutes kBackoffCap{2};
inline constexpr std::chrono::seconds kRequestTimeout{15};

// What this build can do beyond the peer protocol's major version, said in peer.hello (`features`) and kept per
// connection: a server asks for something its peer's hello did not name only to be refused, so each capability that
// came after protocol 1 is named here and checked before it is used (no fallback). Unknown names are ignored.
//   opaque_copy   holds a vault as an opaque copy, ciphertext only, for its key owner (peer.opaque.*, #554)
//   opaque_claim  takes claim verifiers and serves orphaned copies to a proven claimant (peer.opaque.verifier, .orphans,
//                 .claim, .claim.end; #554)
//   opaque_claim_kit
//                 takes claim envelopes with the verifier and hands them to a claimant before the proof, so a
//                 recovery kit alone can claim (peer.opaque.verifier's envelopes, .claim.envelopes, the orphan list's
//                 kit_claimable; #554, mirror/opaque/ClaimEnvelope.hpp)
//   opaque_keep_copy
//                 re-binds an orphan to the server that claimed it over the link (peer.opaque.rebind, .rebind.state;
//                 #554, mirror/opaque/Rebind.hpp)
//   opaque_retention
//                 takes the owner's retention ask for a copy whose link ends and reports what it will do with it
//                 (retain_days and the report members of peer.opaque.offer, .retention, .generations, .end; the
//                 orphan list's discard_at; #554, mirror/opaque/Retention.hpp)
//   mirror_retention
//                 takes the core's retention ask for a keyed mirror and reports what it will do with the copy once
//                 orphaned (retain_days and the report members of peer.mirror.offer, .grant, .cancel; #554,
//                 mirror/retention/Retention.hpp)
inline constexpr std::string_view kFeatureOpaqueCopy = "opaque_copy";
// It holds and checks claim verifiers and serves orphaned copies to a proven claimant (#554, mirror/opaque/Orphans.hpp).
inline constexpr std::string_view kFeatureOpaqueClaim = "opaque_claim";
// It holds claim envelopes and releases them to a claimant before the proof (#554, mirror/opaque/ClaimEnvelope.hpp).
inline constexpr std::string_view kFeatureOpaqueClaimKit = "opaque_claim_kit";
// It re-binds an orphan it holds to the server that claimed it, as that server's opaque copy (peer.opaque.rebind,
// .rebind.state; #554, mirror/opaque/Rebind.hpp).
inline constexpr std::string_view kFeatureOpaqueKeepCopy = "opaque_keep_copy";
// It takes the owner's retention ask for a copy and reports how long it keeps a copy whose link ended (#554,
// mirror/opaque/Retention.hpp).
inline constexpr std::string_view kFeatureOpaqueRetention = "opaque_retention";
// It takes the core's retention ask for a keyed mirror and reports how long it keeps the copy once orphaned (#554,
// mirror/retention/Retention.hpp).
inline constexpr std::string_view kFeatureMirrorRetention = "mirror_retention";
// Lists reachable signed catalogs in peer.ping replies. Discovery alone grants no access to the bytes.
inline constexpr std::string_view kFeatureDiscovery = "service_discovery";
// With discovery, serves independently verified bundles over peer.prices.artifact (#556).
inline constexpr std::string_view kFeaturePriceArtifact = "price_artifact";
inline constexpr std::string_view kFeatureIntroductions = "price_introductions";
inline constexpr std::string_view kFeaturePublishers = "price_publishers";
inline constexpr std::string_view kFeaturePriceStandby = "price_standby";
// Asks for the packages it may hand out and takes the bytes on the package lane; and answers when it is the one asked
// (peer.package.*, peer/PackageLane.hpp).
inline constexpr std::string_view kFeaturePackages = "packages";
// The same for share links that are just a download (kind share_link in peer.package.visit and .fetch, #670).
inline constexpr std::string_view kFeatureShareLinks = "share_links";
inline constexpr std::size_t kMaxPeerFeatures = 32;
[[nodiscard]] std::vector<std::string> ownFeatures();
// The `features` of a peer.hello: at most kMaxPeerFeatures names of 1-32 characters [a-z0-9_.]; anything else in the
// list is dropped, a missing or malformed list is none.
[[nodiscard]] std::vector<std::string> featuresFrom(const nlohmann::json& hello);

// A link's state as peer.list reports it. Nothing is claimed that wasn't seen: connected only after peer.hello
// answered, and only until the socket ends.
struct Health {
    std::vector<std::string> introductions{};
    nlohmann::json price_offers = nlohmann::json::array();
    bool connected{false};
    std::optional<std::time_t> since{};
    std::optional<std::string> dialed_by{};  // "this_server" | "peer"
    std::optional<std::string> address{};
    std::optional<int64_t> rtt_ms{};
    std::optional<uint32_t> peer_protocol{};
    std::optional<std::string> peer_version{};
    std::optional<bool> protocol_compatible{};
    std::vector<std::string> features{};      // what the peer's hello said it can do (kFeatureOpaqueCopy ...)
    std::optional<std::string> tls_group{};  // the key exchange the connection's TLS handshake negotiated
    std::optional<std::string> last_error{};
    std::optional<std::time_t> last_error_at{};
    std::optional<std::time_t> next_attempt_at{};
};
[[nodiscard]] nlohmann::json toJson(const Health& h);

// One peer.link.start, as peer.link.status reports it.
struct LinkAttempt {
    std::string id{};
    uint32_t owner_id{};
    // connecting | awaiting_approval | linked | denied | expired | failed | cancelled
    std::string state{"connecting"};
    std::optional<std::string> code{};      // once both nonces are known: what this side shows
    std::optional<Card> peer_card{};
    std::string peer_spki_sha256{};
    std::optional<uint32_t> peer_id{};      // linked: the row written here
    std::optional<std::string> expect_spki{};
    std::string trust{"full"};
    uint32_t upgrade_id{};
    // Who compares the code (person | desktop): from the channel of the peer.link.start call; the row gets it.
    std::string compared_by{"person"};
    std::string address{};                  // the endpoint that answered
    std::string error{};
    std::time_t created_at{}, updated_at{};
    [[nodiscard]] bool finished() const noexcept {
        return state != "connecting" && state != "awaiting_approval";
    }
};
[[nodiscard]] nlohmann::json toJson(const LinkAttempt& a);

class LinkService final : public concurrency::AsyncService {
public:
    LinkService();
    ~LinkService() override;

    // ---- the accepting end (protocols::device::Listener)

    // A linked server's key on the device listener's /ws: runs the Peer session, which holds the listener's
    // connection slot until it ends.
    void acceptInbound(std::shared_ptr<protocols::ws::TlsTransport> transport, const RequestType& request,
                       std::shared_ptr<const Principal> principal, std::unique_ptr<protocols::ws::ConnectionSlot> slot);

    // ---- the wire (the peer.* handlers, on a Peer session)

    // peer.hello: checks the other server is the row's, records what it speaks, keeps this connection (the tie-break)
    // and answers with this server's hello.
    [[nodiscard]] nlohmann::json helloReceived(const std::shared_ptr<protocols::ws::Session>& session,
                                               const nlohmann::json& payload);
    // Called by the catalog worker. Try live advertised routes serially, with no link lock held during I/O.
    [[nodiscard]] std::optional<bool> acquirePrices(const prices::Selection& selection);

    // Blocking work on a transfer worker only. Null when no authorized, reachable artifact is available.
    [[nodiscard]] nlohmann::json priceChunk(const std::shared_ptr<protocols::ws::Session>& session,
                                            const prices::Request& request);

    // Only an active peer that negotiated discovery gets services in its ping replies.
    [[nodiscard]] nlohmann::json servicesFor(const std::shared_ptr<protocols::ws::Session>& session,
                                              nlohmann::json& ping) const;
    // Only locally observed, unexpired introductions count. The request supplies no distance.
    [[nodiscard]] bool allowsPricePair(const std::string& spki, const std::string& address = {}) const;
    // Public key only, valid while its authenticated link and bounded offer are live.
    [[nodiscard]] std::string pricePublisher(const std::string& publisher) const;
    [[nodiscard]] std::vector<std::string> preferredScrapers(const std::string& localPublisher) const;
    // peer.endpoints: stores what the other server advertised and answers this server's advertisement.
    [[nodiscard]] nlohmann::json endpointsReceived(const std::shared_ptr<protocols::ws::Session>& session,
                                                   const nlohmann::json& payload);
    // This server's own peer.hello payload and advertisement.
    [[nodiscard]] static nlohmann::json ownHello();
    [[nodiscard]] static nlohmann::json ownEndpoints();

    // ---- management

    [[nodiscard]] Health health(uint32_t peerId) const;
    // Closes the peer's connections now. With `notifyUnlinked`, sends peer.unlinked on each first (best effort: a
    // revoked key is refused at the handshake whether or not the notice arrives). Returns how many closed.
    // `spare` (the session handling the command that asked) closes once its reply is out instead.
    std::size_t disconnect(uint32_t peerId, bool notifyUnlinked, const protocols::ws::Session* spare = nullptr);
    // Every link connection, either end (identity rotation, the switch turned off, shutdown).
    std::size_t disconnectAll();
    // A row changed (linked, endpoints): look again now instead of at the next tick.
    void wake();

    // One in-process observer of a link coming up: a peer.hello answered or received and its connection kept (either
    // end dialled). The opaque copies' publisher retries copies left behind by the link (mirror/opaque/PublishService).
    // Called on the io thread outside this service's lock: it must not block. Empty clears it.
    using LinkUpObserver = std::function<void(uint32_t peerId)>;
    static void setLinkUpObserver(LinkUpObserver observer);
    [[nodiscard]] static bool hasLinkUpObserver();

    // A request to a linked server over its kept connection (after peer.hello), waiting at most `timeout` for the
    // answer frame ({status, data, error}). For threads that may block: never this service's io threads, which deliver
    // the answer. nullopt when not connected, when the connection ended, or when no answer came in time.
    // (`request` below is the same with the frame taken apart; this one hands back the frame itself.)
    [[nodiscard]] std::optional<nlohmann::json> requestFrame(uint32_t peerId, const std::string& command,
                                                             nlohmann::json payload,
                                                             std::chrono::milliseconds timeout = kRequestTimeout);

    // peer.link.start: returns the attempt's id at once; the attempt runs on a thread of its own. `comparedBy`
    // (person | desktop) is who compares the code, from the starting call's channel; the row written here gets it.
    [[nodiscard]] std::string startLink(uint32_t ownerId, std::vector<Endpoint> endpoints,
                                        std::optional<std::string> expectSpki, std::string comparedBy,
                                        std::string trust = "full", uint32_t upgradeId = 0);
    [[nodiscard]] std::optional<LinkAttempt> attempt(const std::string& id) const;
    // Stops an attempt that has not finished; false when there is none to stop.
    bool cancelLink(const std::string& id);

    // `vh secret device-identity rotate`: announces `nextSpki` to every connected peer, signed by `current` (the key
    // in use), with `counter` (the identity version it will be). Returns the peer rows that stored it; every other
    // link is revoked in the rotation's switch transaction.
    [[nodiscard]] std::vector<uint32_t> announceRotation(const vh::device::ServerIdentity& current,
                                                         const vh::device::crypto::Hash& nextSpki, uint64_t counter);

    // The client TLS context every connection this server dials to a linked server uses (the link's websocket, the
    // sealed lane): this server's identity certificate, TLS 1.3, no trust store (each connection checks its pin). A
    // rotated identity gets a new context; open connections keep the one they started with.
    [[nodiscard]] std::shared_ptr<boost::asio::ssl::context> clientTls();

    // Bulk transfers to linked servers (the sealed lane's fetches): slots per peer, and the threads they run on,
    // stopped and joined when this service stops.
    [[nodiscard]] Transfers& transfers() noexcept { return transfers_; }

    // ---- requests on a link (the server mirror's data plane: mirror::follow)

    struct Answer {
        bool ok{false};
        nlohmann::json data{};   // the answer's data (an object)
        std::string code{};      // a refusal's data.code
        std::string error{};     // a refusal's text
    };
    // Whether the peer's link is up (peer.hello answered).
    [[nodiscard]] bool connected(uint32_t peerId) const;
    // Sends `command` on the peer's link and waits at most `timeout` for its answer: nullopt when there is no link (or
    // it ended, or nothing came in time). Blocks the caller: never call it on an io thread or a request handler.
    [[nodiscard]] std::optional<Answer> request(uint32_t peerId, const std::string& command, nlohmann::json payload,
                                                std::chrono::milliseconds timeout = kRequestTimeout);
    // Sends a notice on the peer's link and does not wait for (or read) its answer. False without a link.
    bool notify(uint32_t peerId, const std::string& command, nlohmann::json payload);

    // Tells a linked server at which address this one hands out its packages, or that it doesn't (peer.package.offer).
    // Nothing without a link, or to a server that doesn't know packages; each new link says it again.
    void offerPackages(uint32_t peerId);

    // Tests: dials started since construction (invariant 6: none without peer rows).
    [[nodiscard]] std::size_t dialsStarted() const noexcept { return dials_.load(std::memory_order_relaxed); }
    // Tests: one pass of the run loop (dial what needs dialling, ping, time out), without the thread.
    void tickForTesting();

    struct Connection;
    struct Rpc;

protected:
    void runLoop() override;
    void onStop() override;

private:
    struct PeerState {
        std::shared_ptr<Connection> active;
        bool dialing{false};
        unsigned attempt{0};
        std::chrono::steady_clock::time_point next_attempt{};
        std::optional<std::time_t> next_attempt_wall{};
        std::optional<std::string> last_error{};
        std::optional<std::time_t> last_error_at{};
        std::chrono::steady_clock::time_point last_audit{};
    };

    void ensureIo();
    void shutdown() noexcept;
    void tick();
    void pairPricePublisher();
    std::chrono::steady_clock::time_point nextPricePair_{};
    std::map<std::string, std::chrono::steady_clock::time_point> priceRetry_;
    // Test instances only (paths::testMode): a sealed-lane fetch the Tier B drill asks for through a file
    // (VH_TEST_FAULT_DIR/peer-object-fetch.json), run with the real client; never in a packaged daemon.
    void pollTestFetch();
    void dialPeer(const Record& row);
    void onDialed(uint32_t peerId, std::shared_ptr<protocols::ws::TlsTransport> transport, std::string address,
                  std::shared_ptr<const Principal> principal);
    void dialFailed(uint32_t peerId, const std::string& why);
    std::shared_ptr<Connection> track(std::shared_ptr<protocols::ws::Session> session,
                                      std::shared_ptr<const Principal> principal, std::shared_ptr<Rpc> rpc);
    // The tie-break: keeps `conn` for its peer (true) or closes it (false).
    bool adopt(const std::shared_ptr<Connection>& conn);
    void connectionClosed(const std::shared_ptr<Connection>& conn);
    void auditConnection(uint32_t peerId, const std::string& nodeId, bool up, const std::string& detail);
    void ping(const std::shared_ptr<Connection>& conn);
    void runAttempt(const std::string& id, std::vector<Endpoint> endpoints);
    void updateAttempt(const std::string& id, const std::function<void(LinkAttempt&)>& change);
    bool attemptCancelled(const std::string& id) const;

    mutable std::mutex mutex_;
    std::map<uint32_t, PeerState> peers_;
    std::vector<std::shared_ptr<Connection>> connections_;  // every live one, kept or still saying hello
    std::shared_ptr<boost::asio::io_context> ioc_;
    std::vector<std::thread> ioThreads_;
    std::shared_ptr<protocols::ws::Router> router_;
    std::shared_ptr<boost::asio::ssl::context> clientTls_;
    std::string clientTlsSpki_;
    std::vector<std::shared_ptr<boost::asio::ssl::context>> retiredClientTls_;  // borrowed by open connections
    std::chrono::steady_clock::time_point lastRowLoad_{};
    std::vector<Record> rows_;
    bool wakeRequested_{false};

    mutable std::mutex attemptsMutex_;
    std::condition_variable attemptsCv_;
    std::map<std::string, LinkAttempt> attempts_;
    std::map<std::string, bool> cancelled_;
    std::vector<std::future<void>> attemptThreads_;
    bool stopping_{false};

    std::atomic<std::size_t> dials_{0};

    const int64_t startedAt_{static_cast<int64_t>(std::time(nullptr))};
    struct PriceCache;
    std::map<std::string, std::shared_ptr<PriceCache>> priceCache_;
    Transfers transfers_;
};

// The process's service (runtime::Manager's), or null before it exists.
[[nodiscard]] std::shared_ptr<LinkService> linkService();

}
