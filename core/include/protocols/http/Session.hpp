#pragma once

#include "device/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "peer/Fwd.hpp"
#include "protocols/http/ByteStream.hpp"
#include "protocols/http/Router.hpp"
#include "protocols/SessionLifetimes.hpp"
#include "protocols/ws/Fwd.hpp"

#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/asio.hpp>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>

namespace vh::protocols::http {

namespace beast = boost::beast;
namespace http = beast::http;
using tcp = boost::asio::ip::tcp;

using HeaderParser = boost::beast::http::request_parser<boost::beast::http::buffer_body>;

// An HTTP connection on the device listener (/preview, /download, /upload, /transfer, /mcp): TLS is up, the first request's
// header is read, and who this is was settled by the client key. Requests run as the device's user (a Device
// principal, never a cookie); the share lanes are refused. A linked server's key gets the sealed lane (/peer/object)
// and the encrypted mirror's object lane (/peer/opaque) alone, as no user.
struct DeviceConnection {
    std::shared_ptr<ws::TlsTransport> transport;
    std::shared_ptr<const ::vh::device::Peer> peer;
    std::shared_ptr<rbac::identities::User> user;
    std::unique_ptr<ws::ConnectionSlot> slot;
    // POST /mcp (Streamable HTTP) for the principal; null answers 404.
    std::function<model::preview::Response(request&&, const std::shared_ptr<ws::Session>&)> mcp;
    // A linked server's connection (design/peers/mirror.md "Contents"; `user` is null): the sealed lane
    // (protocols::device::peer_object) and the object lane (protocols::device::peer_opaque), nothing else. Unlinking closes it (peer_object::closeConnections).
    std::shared_ptr<const ::vh::peer::Principal> linked{};
};

class Session : public std::enable_shared_from_this<Session> {
public:
    explicit Session(tcp::socket socket);

    Session(DeviceConnection connection, std::unique_ptr<HeaderParser> first, beast::flat_buffer buffer);
    ~Session();

    // A session for an accepted socket, registered so cancelAllActive() reaches it even before a pool thread runs it.
    [[nodiscard]] static std::shared_ptr<Session> open(tcp::socket socket);
    // The same for a device-listener connection; its principal joins the session manager.
    [[nodiscard]] static std::shared_ptr<Session> openDevice(DeviceConnection connection,
                                                             std::unique_ptr<HeaderParser> first,
                                                             beast::flat_buffer buffer);

    void run();
    void cancel() noexcept;

    static void cancelAllActive() noexcept;
    // Defaults: 20 s keep-alive idle, 60 s read/write inactivity.
    static void setTimeoutsForTesting(std::chrono::milliseconds idle, std::chrono::milliseconds io);
    // True once every session object (and so every socket) is gone; false if the timeout passed first.
    [[nodiscard]] static bool waitUntilNoneAlive(std::chrono::milliseconds timeout);
    // Device-listener sessions only (their sockets belong to the device listener's io_context).
    [[nodiscard]] static bool waitUntilNoDeviceSessionsAlive(std::chrono::milliseconds timeout);

private:
    struct Device;

    bool read_one();
    bool serve(HeaderParser& parser);
    [[nodiscard]] bool stopping() const noexcept;
    model::preview::Response route(request&& req);
    bool handle_buffered_request(boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser);
    bool handle_streaming_upload(boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser);
    bool handle_streaming_content(boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser);
    // The device listener's /transfer calibration lanes (protocols/device/Transfer.hpp).
    bool handle_transfer(HeaderParser& parser);
    // A linked server's sealed lane (protocols/device/PeerObject.hpp).
    bool handle_peer_object(HeaderParser& parser);
    bool handle_peer_object_put(HeaderParser& parser);
    // A linked server's encrypted-mirror object lane (protocols/device/PeerOpaque.hpp).
    bool handle_peer_opaque(HeaderParser& parser);
    bool handle_peer_opaque_put(HeaderParser& parser);
    // The body of a package a visitor of this server waits for, sent by the linked server that has it.
    bool handle_peer_package(HeaderParser& parser);
    // A lane request's body in pieces, straight from the socket: 0 at its end, throwing when the connection fails. The
    // first piece sends the 100 Continue the client waits for. `silence`: how long the client may send nothing, when that
    // isn't the listener's own read timeout.
    [[nodiscard]] std::function<std::size_t(std::span<char>)> pullBody(HeaderParser& parser, const request& req,
                                                                       std::optional<std::chrono::milliseconds> silence = {});
    bool handle_resumable_part(boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser);
    bool write_response(model::preview::Response&& response, bool headRequest = false);
    bool write_stream(model::preview::StreamResponse&& response);
    void do_close();

    static request make_request_from_parser(
        const boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser,
        std::string body = {}
    );

    SessionLifetimes::Token lifetime_;   // first: released after the socket is destroyed
    std::optional<SessionLifetimes::Token> deviceLifetime_;
    std::optional<tcp::socket> socket_;  // plain connections
    std::unique_ptr<Device> device_;     // device-listener connections (TLS transport, principal, slot)
    std::unique_ptr<ByteStream> stream_;
    beast::flat_buffer buffer_;
    std::atomic<bool> stopRequested_{false};
    std::atomic<int> nativeHandle_{-1};
    std::mutex socketMutex_;
};

}
