#pragma once

#include "protocols/SessionLifetimes.hpp"
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include "compat/beast_websocket.hpp"

#include "WsProtocol.hpp"
#include "auth/Fwd.hpp"
#include "rbac/Actor.hpp"
#include "device/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "peer/Fwd.hpp"
#include "protocols/ws/Fwd.hpp"
#include "share/Fwd.hpp"

#include <atomic>
#include <functional>
#include <deque>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <fstream>

struct UploadContext {
    std::string path;
    uint64_t expectedSize = 0;
    uint64_t bytesReceived = 0;
    std::ofstream file;
};

using RequestType = boost::beast::http::request<boost::beast::http::string_body>;

namespace vh::auth::model { struct TokenPair; }

namespace vh::protocols::ws {

namespace handler::fs { class Upload; }

namespace beast     = boost::beast;
namespace websocket = beast::websocket;
namespace asio      = boost::asio;
using tcp           = asio::ip::tcp;
using json          = nlohmann::json;

// Device and DevicePairing exist only on the device listener (mutual TLS, docs/pairing.md): a Device session is a
// paired device acting as its user (no tokens; authorized at the TLS handshake), a DevicePairing one a connection
// whose key is not a live device and may only pair. Peer (design/peers/link.md) is either end of a link between two
// servers: the accepting end on the device listener (a linked server's key), the dialling end on the connection this
// server opened. It has no user and runs only the peer wire set (Router::classifyCommand). LockboxPublic is a socket
// opened on the /ws/lockbox handshake target (design/core/lockbox.md "Commands"): no cookie, no token, no user, and it
// runs lockbox.public.open and lockbox.public.submit only, for as long as it lives.
enum class SessionMode { Unauthenticated, Human, SharePending, Share, Device, DevicePairing, Peer, LockboxPublic };

// The peer link's view of one Peer session (peer::LinkService sets it before the first frame can arrive).
struct PeerHooks {
    // A frame answering a request this end sent ({command: "<x>.response", status, requestId}); true when it was one.
    // Anything else goes to the router.
    std::function<bool(const nlohmann::json& frame)> onResponse;
    // The websocket is up (the accepting end: once its handshake finished).
    std::function<void()> onOpen;
    // Run once, by the first close().
    std::function<void()> onClose;
};

// The share page was opened with a link of a linked server (design/sharing/proxy-mirror.md). That server has the visitor's
// share session, and `token` is what it is known by there; here is nothing but this.
struct Through {
    std::string server{};  // its node id
    std::string token{};
    std::string link{};    // which of its links
};

class Session : public std::enable_shared_from_this<Session> {
public:
    const std::string uuid{generateUUIDv4()};
    std::shared_ptr<rbac::identities::User> user{nullptr};
    std::shared_ptr<auth::model::TokenPair> tokens;
    // True once the websocket handshake finished. Until then the session is still being set up (tokens included).
    [[nodiscard]] bool handshakeComplete() const noexcept { return handshakeComplete_.load(std::memory_order_acquire); }
    // Tests only: a session past its websocket handshake without a socket (lifecycle sweep verdicts).
    void markHandshakeCompleteForTesting() noexcept { handshakeComplete_.store(true, std::memory_order_release); }

    std::string userAgent, ipAddress;
    // Who is on the other end for rate limiting: the forwarded client behind the local proxy, else the peer.
    // ipAddress stays the TCP peer (refresh tokens are bound to it).
    std::string clientAddress;
    // What to record as this client's address (audit rows, share sessions, lockbox submitters): the same address the
    // rate limiter trusts (clientAddress), else the TCP peer. Never the proxy's loopback when a forwarded one exists.
    [[nodiscard]] std::string recordedClientAddress() const { return clientAddress.empty() ? ipAddress : clientAddress; }
    const std::chrono::system_clock::time_point connectionOpenedAt = std::chrono::system_clock::now();

    explicit Session(const std::shared_ptr<Router>& router);
    ~Session();

    void accept(tcp::socket&& socket);
    // The device listener's /ws: TLS is up and the upgrade request read. `user` (the canonical object) makes a Device
    // session, null a pairing-only one.
    void acceptDevice(std::shared_ptr<TlsTransport> transport, const RequestType& req,
                      std::shared_ptr<const ::vh::device::Peer> peer,
                      std::shared_ptr<rbac::identities::User> deviceUser);
    // design/peers/link.md: the device listener's /ws for a linked server's key (TLS is up, the upgrade request read).
    void acceptPeer(std::shared_ptr<TlsTransport> transport, const RequestType& req,
                    std::shared_ptr<const ::vh::peer::Principal> principal, PeerHooks hooks);
    // The dialling end of a link: `transport` is a client websocket whose TLS and upgrade handshakes this server
    // completed (the server's key checked against the pin). Reads and writes start at once.
    void attachPeer(std::shared_ptr<TlsTransport> transport, std::shared_ptr<const ::vh::peer::Principal> principal,
                    PeerHooks hooks);
    // A Device session with no websocket: the principal of a device-listener HTTP connection (/preview, /download,
    // /upload, /mcp). It is registered with the session manager like any device session, so revocation,
    // revokeSessions and the sweeper close it; `onClose` then ends the HTTP connection.
    [[nodiscard]] static std::shared_ptr<Session> devicePrincipal(std::shared_ptr<const ::vh::device::Peer> peer,
                                                                  std::shared_ptr<rbac::identities::User> deviceUser,
                                                                  std::function<void()> onClose);
    // Tests: a Peer session with no websocket (the router's classification of a linked server's session).
    [[nodiscard]] static std::shared_ptr<Session> peerForTesting(std::shared_ptr<const ::vh::peer::Principal> principal);
    // Tests: a LockboxPublic session with no websocket, as the /ws/lockbox handshake leaves one (`clientAddress` is the
    // forwarded client, `ipAddress` the proxy).
    [[nodiscard]] static std::shared_ptr<Session> lockboxPublicForTesting(std::string clientAddress,
                                                                         std::string ipAddress = "127.0.0.1");
    // The /ws/lockbox handshake target, exactly (a query string allowed, nothing else under it).
    [[nodiscard]] static bool isLockboxHandshakeTarget(std::string_view target);
    void send(json message);
    // Tests: answers go to `sink` instead of the socket (a session without one, e.g. a device principal, then sees what
    // the router would have sent it).
    void setSendSinkForTesting(std::function<void(const json&)> sink) { sendSink_ = std::move(sink); }
    // An unsolicited frame (fs.changed): queued like an answer, but never carries the access token an answer may owe.
    void pushEvent(const json& event);
    // Frames queued and not yet written (answers and events); readable off the strand, for push backpressure.
    [[nodiscard]] std::size_t queuedFrames() const noexcept { return queuedFrames_.load(std::memory_order_acquire); }
    // Whether frames can reach a socket: false for a device-listener HTTP principal and the test sessions, which have
    // no websocket (pushEvent would have nowhere to go).
    [[nodiscard]] bool hasWebsocket() const noexcept { return static_cast<bool>(stream_); }
    void close();
    // Closes once the reply to the command being handled has gone out (a device unpairing itself gets its answer).
    void closeAfterReply();

    void setAuthenticatedUser(const std::shared_ptr<rbac::identities::User>& u);
    void setPendingShareSession(std::string sessionId, std::string sessionToken);
    void setSharePrincipal(std::shared_ptr<vh::share::Principal> principal, std::string sessionToken);
    // A share session that a linked server has: Share when `ready`, else waiting for a confirmed address (SharePending). It has
    // no principal and no token of this server's, so nothing here answers it but what asks that server.
    void setThrough(Through through, bool ready);
    [[nodiscard]] std::shared_ptr<const Through> through() const;
    void clearShareSession();
    void setHandshakeRequest(const RequestType& req);
    // The server's connection-cap slot; released when the session closes (close() or destruction).
    void holdConnectionSlot(std::unique_ptr<ConnectionSlot> slot);

    void sendAccessTokenOnNextResponse() { sendAccessToken_ = true; }

    // The socket's MFA state (auth/mfa/Pending.hpp): a pending-MFA sign-in, which is not a signed-in session (`user`
    // stays null until the factor succeeds), and an open passkey registration. Dies with the socket.
    [[nodiscard]] auth::mfa::SessionState& mfa() const noexcept { return *mfa_; }
    // The socket's step-up grants and open ceremony (auth/stepup/StepUp.hpp, #359): never visible to another session,
    // dropped when the session is invalidated or closes.
    [[nodiscard]] auth::stepup::SessionState& stepUp() const noexcept { return *stepUp_; }

    std::shared_ptr<handler::fs::Upload> getUploadHandler();
    [[nodiscard]] SessionMode mode() const noexcept { return mode_.load(std::memory_order_acquire); }
    [[nodiscard]] bool isSharePending() const noexcept { return mode() == SessionMode::SharePending; }
    [[nodiscard]] bool isShareMode() const noexcept { return mode() == SessionMode::Share; }
    [[nodiscard]] bool isShareSession() const noexcept { return isSharePending() || isShareMode(); }
    [[nodiscard]] bool isLockboxPublic() const noexcept { return mode() == SessionMode::LockboxPublic; }
    [[nodiscard]] bool isDeviceSession() const noexcept { return mode() == SessionMode::Device; }
    [[nodiscard]] bool isDevicePairing() const noexcept { return mode() == SessionMode::DevicePairing; }
    // Either of the device listener's modes.
    [[nodiscard]] bool onDeviceListener() const noexcept { return isDeviceSession() || isDevicePairing(); }
    // The connection's device identity (device listener only, else null).
    [[nodiscard]] const std::shared_ptr<const ::vh::device::Peer>& devicePeer() const noexcept { return devicePeer_; }
    // A link between two servers, either end (never also a device listener mode: onDeviceListener() is false).
    [[nodiscard]] bool isPeerSession() const noexcept { return mode() == SessionMode::Peer; }
    // The linked server on the other end (Peer sessions only, else null).
    [[nodiscard]] const std::shared_ptr<const ::vh::peer::Principal>& peerPrincipal() const noexcept {
        return peerPrincipal_;
    }
    // True from the first close() on: nothing more is run for this session.
    [[nodiscard]] bool closing() const noexcept { return closing_.load(std::memory_order_acquire); }
    // Which sign-in this is: another number once it ended (session::Manager::invalidate; the socket may stay open) or
    // somebody else signed in. For threads that push to the session, which can't read `user` and `tokens` safely.
    [[nodiscard]] uint32_t signInEpoch() const noexcept { return signInEpoch_.load(std::memory_order_acquire); }
    void endSignIn() noexcept { signInEpoch_.fetch_add(1, std::memory_order_acq_rel); }
    // The share identity is read and re-set from several threads at once (the socket's strand, HTTP connection
    // threads that resolved this session, resumable-upload commit workers), so these return copies taken under
    // shareMutex_, never references into strings another thread may be replacing.
    [[nodiscard]] std::shared_ptr<vh::share::Principal> sharePrincipal() const;
    [[nodiscard]] vh::rbac::Actor rbacActor() const;
    [[nodiscard]] std::string shareSessionId() const;
    [[nodiscard]] std::string shareSessionToken() const;

    // meta.hello (core/usage WsProtocol.hpp): the protocol version this session speaks, contract::kProtocolMin until the
    // client says hello. A handler that changes an answer's shape in a later protocol answers older sessions in the
    // shape they know.
    [[nodiscard]] int protocolVersion() const noexcept { return protocolVersion_.load(std::memory_order_acquire); }
    // What the client said it is in meta.hello (validated printable ASCII; empty when it didn't say), for the logs.
    struct ClientInfo {
        std::string name{}, version{};
    };
    [[nodiscard]] ClientInfo clientInfo() const;
    void setHello(int protocolVersion, ClientInfo client);

    static std::string generateUUIDv4();
    // Session objects alive in this process (see lifetime_).
    [[nodiscard]] static std::uint64_t liveCount();

private:
    // ---- lifecycle / io
    void startReadLoop();
    void doRead();
    void onRead(const beast::error_code& ec, std::size_t bytesRead);

    void enqueue(std::string payload);
    void clearWriteQueue();  // on strand
    void maybeStartWrite();
    void doWrite();
    void onWrite(const beast::error_code& ec, std::size_t bytesWritten);
    void closeOnStrand();

    // ---- handshake helpers
    void onHeadersRead(const std::shared_ptr<RequestType>& req, const beast::error_code& ec, std::size_t bytesRead);
    void onHandshakeAccepted(const beast::error_code& ec);
    void setUpPeer(std::shared_ptr<TlsTransport> transport, std::shared_ptr<const ::vh::peer::Principal> principal,
                   PeerHooks hooks, beast::role_type role);
    void hydrateFromRequest(const RequestType& req);
    void installHandshakeDecorator() const;

    // ---- misc helpers
    static void logFail(std::string_view where, const beast::error_code& ec);
    void sendParseError(std::string_view msg, const json& requestId = nullptr);
    void sendInternalError();
    [[nodiscard]] std::string getUserAgent() const;
    [[nodiscard]] std::string getIPAddress() const;

    // Counts live Session objects. A session's stream holds a socket bound to its listener's io_context, and the
    // session manager caches sessions past a listener restart, so a listener must not free its io_context while any
    // Session exists (ProtocolService, the device listener). Declared before stream_: released after the socket.
    static SessionLifetimes& lifetimes();
    SessionLifetimes::Token lifetime_{lifetimes()};

    // The websocket, over TCP (ws::Server) or TLS (the device listener); Session.cpp defines it.
    struct Stream;
    std::shared_ptr<Stream> stream_;
    asio::any_io_executor strand_;

    beast::flat_buffer buffer_{8192};
    beast::flat_buffer tmpBuffer_{4096}; // used during HTTP header read/handshake
    RequestType handshakeRequest_;

    std::shared_ptr<handler::fs::Upload> uploadHandler_{nullptr};

    std::shared_ptr<Router> router_;
    std::unique_ptr<auth::mfa::SessionState> mfa_;
    std::unique_ptr<auth::stepup::SessionState> stepUp_;
    std::atomic<SessionMode> mode_{SessionMode::Unauthenticated};
    mutable std::mutex shareMutex_;  // guards the four below (see sharePrincipal())
    std::shared_ptr<vh::share::Principal> sharePrincipal_{nullptr};
    std::string shareSessionId_;
    std::string shareSessionToken_;
    std::shared_ptr<const Through> through_;
    bool shareHandshake_{false};
    std::shared_ptr<const ::vh::device::Peer> devicePeer_;
    std::shared_ptr<const ::vh::peer::Principal> peerPrincipal_;
    std::function<bool(const nlohmann::json&)> peerResponse_;  // Peer sessions: answers to this end's requests
    std::function<void()> peerOpen_;
    std::function<void()> onClose_;  // run once by the first close() (device HTTP principals, Peer sessions)

    std::atomic_bool closing_{false};
    std::atomic<uint32_t> signInEpoch_{0};
    std::unique_ptr<ConnectionSlot> connectionSlot_;  // set before accept(); reset by the first close()

    bool writing_ = false;                 // only touched on strand
    std::deque<std::string> writeQueue_;   // only touched on strand
    std::atomic<std::size_t> queuedFrames_{0};  // posted to the strand or in writeQueue_
    bool closeAfterWrite_ = false;         // only touched on strand
    bool closeStarted_ = false;            // only touched on strand
    bool handshakeDone_ = false;           // only touched on strand
    std::atomic<bool> handshakeComplete_{false};  // the same fact, readable off the strand (the sweeper)
    bool externallyHttps_ = false;         // set during handshake hydration (cookie Secure flag)

    bool sendAccessToken_{false};
    std::function<void(const json&)> sendSink_;  // tests only

    std::atomic<int> protocolVersion_{contract::kProtocolMin};
    mutable std::mutex clientInfoMutex_;
    ClientInfo clientInfo_;
};

}
