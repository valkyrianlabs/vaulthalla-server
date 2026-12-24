// The one JSON parser for text from outside the daemon (json/Bounded.hpp) and its nesting limit: what it counts, that
// everything else parses as nlohmann parses it, and that the websocket answers a frame past the limit like any other
// malformed frame and keeps the connection. DB-free.

#include "json/Bounded.hpp"
#include "log/Registry.hpp"
#include "protocols/mcp/HttpTransport.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/ShareRateLimit.hpp"
#include "protocols/ws/model/Response.hpp"

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include "compat/beast_websocket.hpp"
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace vh::test_bounded_json {

using json = nlohmann::json;
using bounded_json::kMaxDepth;

// `levels` containers inside each other: arrays, objects, or both in turn.
enum class Kind { Arrays, Objects, Mixed };

std::string nested(const std::size_t levels, const Kind kind = Kind::Mixed) {
    std::string open, close;
    for (std::size_t i = 0; i < levels; ++i) {
        const bool object = kind == Kind::Objects || (kind == Kind::Mixed && i % 2 == 0);
        open += object ? "{\"a\":" : "[";
        close.insert(close.begin(), object ? '}' : ']');
    }
    return open + "1" + close;
}

TEST(BoundedJson, AcceptsUpToTheLimitAndRefusesPastIt) {
    for (const auto kind : {Kind::Arrays, Kind::Objects, Kind::Mixed}) {
        for (const auto levels : {std::size_t{1}, kMaxDepth - 1, kMaxDepth}) {
            const auto text = nested(levels, kind);
            EXPECT_EQ(bounded_json::parse(text), json::parse(text)) << levels;
            EXPECT_EQ(bounded_json::tryParse(text), json::parse(text)) << levels;
        }
        for (const auto levels : {kMaxDepth + 1, kMaxDepth * 2, kMaxDepth * 10}) {
            const auto text = nested(levels, kind);
            EXPECT_THROW((void)bounded_json::parse(text), bounded_json::TooDeep) << levels;
            EXPECT_TRUE(bounded_json::tryParse(text).is_discarded()) << levels;
        }
    }
    EXPECT_EQ(bounded_json::parse("7"), json(7)) << "a bare value is no level at all";
}

TEST(BoundedJson, TooDeepIsHandledLikeMalformedText) {
    try {
        (void)bounded_json::parse(nested(kMaxDepth + 1));
        ADD_FAILURE() << "parsed";
    } catch (const json::exception& e) {
        EXPECT_NE(std::string(e.what()).find(std::to_string(kMaxDepth)), std::string::npos) << e.what();
    }
}

TEST(BoundedJson, CountsNestingNotSizeAndNotBracketsInStrings) {
    // Siblings are not levels, however many there are.
    std::string siblings = "[";
    for (int i = 0; i < 50'000; ++i) siblings += i ? ",{\"a\":[]}" : "{\"a\":[]}";
    siblings += "]";
    EXPECT_EQ(bounded_json::parse(siblings).size(), 50'000u);

    const std::string brackets(kMaxDepth * 4, '[');
    const auto strings = json{{"text", brackets}, {"quoted", "\"" + brackets}, {"slash", "\\"}, {brackets, "\\\"{{"}};
    EXPECT_EQ(bounded_json::parse(strings.dump()), strings);

    // A string that ends in an escaped backslash is over: what follows it counts.
    const auto after = R"({"a":"\\","b":)" + nested(kMaxDepth) + "}";
    EXPECT_THROW((void)bounded_json::parse(after), bounded_json::TooDeep);
    EXPECT_NO_THROW((void)bounded_json::parse(R"({"a":"\\","b":)" + nested(kMaxDepth - 1) + "}"));
}

TEST(BoundedJson, MalformedTextFailsAsBefore) {
    for (const std::string text : {"", "{", "]", "[}", "{\"a\"", "\"open", "\"open\\", "[1,]", "nul", "{} {}", "]]]][[",
                                   "\xff", "[\"\xc3\x28\"]"}) {
        EXPECT_THROW((void)bounded_json::parse(text), json::parse_error) << text;
        EXPECT_TRUE(bounded_json::tryParse(text).is_discarded()) << text;
    }
}

TEST(BoundedJson, ReadsBytesAndStreams) {
    const std::vector<uint8_t> bytes{'[', '1', ',', '2', ']'};
    EXPECT_EQ(bounded_json::parse(bounded_json::asText(bytes)), json::array({1, 2}));
    std::istringstream in(" {\"a\": 1}\n");
    EXPECT_EQ(bounded_json::parse(in), (json{{"a", 1}}));
    std::istringstream deep(nested(kMaxDepth + 1));
    EXPECT_THROW((void)bounded_json::parse(deep), bounded_json::TooDeep);
}

TEST(BoundedJson, TheCliSocketAndTheMcpEndpointUseIt) {
    const auto received = [](const std::string& body) {
        int fds[2] = {-1, -1};
        EXPECT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
        const uint32_t size = htonl(static_cast<uint32_t>(body.size()));
        EXPECT_EQ(::write(fds[1], &size, sizeof size), static_cast<ssize_t>(sizeof size));
        EXPECT_EQ(::write(fds[1], body.data(), body.size()), static_cast<ssize_t>(body.size()));
        std::optional<json> out;
        try {
            out = protocols::shell::SocketIO::recv_json(fds[0]);
        } catch (const json::exception&) {
        }
        ::close(fds[0]);
        ::close(fds[1]);
        return out;
    };
    EXPECT_EQ(received(nested(kMaxDepth)), json::parse(nested(kMaxDepth)));
    EXPECT_FALSE(received(nested(kMaxDepth + 1)));

    const auto posted = [](const std::string& id) {
        namespace bhttp = boost::beast::http;
        protocols::http::request req{bhttp::verb::post, "/mcp", 11};
        req.set(bhttp::field::content_type, "application/json");
        req.body() = R"({"jsonrpc":"2.0","method":"ping","id":)" + id + "}";
        req.prepare_payload();
        const auto res = protocols::mcp::handle(std::move(req), {});
        const auto* text = std::get_if<bhttp::response<bhttp::string_body>>(&res);
        return text ? std::pair{text->result(), json::parse(text->body(), nullptr, false)}
                    : std::pair{bhttp::status::unknown, json()};
    };
    EXPECT_EQ(posted("1").first, boost::beast::http::status::ok);
    const auto [status, answer] = posted(nested(kMaxDepth));
    EXPECT_EQ(status, boost::beast::http::status::bad_request);
    EXPECT_EQ(answer.at("error").at("code"), -32700) << answer.dump();
}

// A real websocket to one ws::Session. The lockbox page's socket needs no session, so none of this needs a database;
// frames are read and routed the same way on every websocket.
class WsFrames : public ::testing::Test {
protected:
    using Tcp = boost::asio::ip::tcp;
    using Ws = boost::beast::websocket::stream<Tcp::socket>;

    void SetUp() override {
        protocols::ws::ShareRateLimit::instance().reset();  // process-wide, and every client here is 127.0.0.1
        level_ = log::Registry::ws()->level();
        router_ = std::make_shared<protocols::ws::Router>();
        router_->registerHandler("lockbox.public.open", [](json&& msg, const protocols::ws::Router::SessionPtr& s) {
            auto payload = msg.at("payload");
            protocols::ws::model::Response::SUCCESS("lockbox.public.open", std::move(msg), std::move(payload))(s);
        });
        Tcp::acceptor acceptor(server_, {boost::asio::ip::make_address("127.0.0.1"), 0});
        Tcp::socket client(io_), peer(server_);
        client.connect(acceptor.local_endpoint());
        acceptor.accept(peer);
        session_ = std::make_shared<protocols::ws::Session>(router_);
        session_->accept(std::move(peer));
        thread_ = std::thread([this] { server_.run(); });
        ws_ = std::make_unique<Ws>(std::move(client));
        ASSERT_TRUE(finished([this](const auto& done) {
            ws_->async_handshake("127.0.0.1", "/ws/lockbox", done);
        }));
    }

    void TearDown() override {
        // The websocket's own closing handshake ends the session's last operation, and with it the thread's work.
        if (ws_ && ws_->is_open())
            (void)finished([this](const auto& done) {
                ws_->async_close(boost::beast::websocket::close_code::normal, done);
            });
        if (session_) session_->close();
        if (thread_.joinable()) thread_.join();
        session_.reset();
        log::Registry::ws()->set_level(level_);
        protocols::ws::ShareRateLimit::instance().reset();
    }

    // The answer to one text frame, or nullopt when none comes.
    std::optional<json> ask(const std::string& frame) {
        if (!finished([&](const auto& done) {
                ws_->async_write(boost::asio::buffer(frame), [done](const auto& ec, std::size_t) { done(ec); });
            }))
            return std::nullopt;
        boost::beast::flat_buffer answer;
        if (!finished([&](const auto& done) {
                ws_->async_read(answer, [done](const auto& ec, std::size_t) { done(ec); });
            }))
            return std::nullopt;
        return json::parse(boost::beast::buffers_to_string(answer.data()), nullptr, false);
    }

    static std::string open(const std::string& id, const std::string& payload) {
        return R"({"command":"lockbox.public.open","requestId":")" + id + R"(","payload":)" + payload + "}";
    }

private:
    using Done = std::function<void(const boost::beast::error_code&)>;

    // Runs one client operation, for at most ten seconds.
    bool finished(const std::function<void(const Done&)>& start) {
        std::optional<boost::beast::error_code> result;
        start([&result](const boost::beast::error_code& ec) { result = ec; });
        io_.restart();
        io_.run_for(std::chrono::seconds(10));
        return result && !*result;
    }

    boost::asio::io_context io_, server_;
    std::shared_ptr<protocols::ws::Router> router_;
    std::shared_ptr<protocols::ws::Session> session_;
    std::unique_ptr<Ws> ws_;
    std::thread thread_;
    spdlog::level::level_enum level_ = spdlog::level::off;
};

TEST_F(WsFrames, AFrameAtTheNestingLimitIsRoutedAndLogged) {
    // The frame itself is the first level.
    const auto payload = nested(kMaxDepth - 1);
    for (const auto level : {spdlog::level::warn, spdlog::level::debug}) {
        log::Registry::ws()->set_level(level);
        const auto answer = ask(open("r-1", payload));
        ASSERT_TRUE(answer);
        EXPECT_EQ(answer->value("status", ""), "OK") << answer->dump();
        EXPECT_EQ(answer->value("requestId", ""), "r-1");
        EXPECT_EQ(answer->at("data"), json::parse(payload));
    }
}

TEST_F(WsFrames, AFrameNestedTooDeeplyIsAnsweredAsMalformed) {
    for (const auto levels : {kMaxDepth, kMaxDepth * 2, kMaxDepth * 10}) {
        const auto answer = ask(open("deep", nested(levels)));
        ASSERT_TRUE(answer) << levels;
        EXPECT_EQ(answer->value("command", ""), "error") << levels;
        EXPECT_EQ(answer->value("status", ""), "parse_error") << levels;
        EXPECT_NE(answer->value("error", "").find("nested deeper than"), std::string::npos) << answer->dump();
    }
    // The connection goes on, as after any malformed frame.
    const auto next = ask(open("r-2", R"({"a":1})"));
    ASSERT_TRUE(next);
    EXPECT_EQ(next->value("status", ""), "OK");
    EXPECT_EQ(next->value("requestId", ""), "r-2");
}

}
