// TLS key exchange groups of the device listener and the server link (protocols/device/Tls.hpp): the hybrid group goes
// first only where the runtime OpenSSL offers it, the classical groups stay after it, and each end can name the group a
// handshake negotiated. Handshakes run in memory (a BIO pair), never over a socket.

#include "device/ServerIdentity.hpp"
#include "protocols/device/Listener.hpp"
#include "protocols/device/Tls.hpp"

#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <memory>
#include <string>
#include <vector>

namespace vh::test_device_tls {

namespace tls = vh::protocols::device::tls;

TEST(DeviceTlsGroups, NothingIsSetWhereTheRuntimeLacksTheHybridGroup) {
    std::vector<std::string> asked;
    std::vector<std::string> set;
    const auto chosen = tls::choose([&](const std::string_view g) { asked.emplace_back(g); return false; },
                                    [&](const std::string_view l) { set.emplace_back(l); return true; });
    EXPECT_FALSE(chosen.has_value());
    EXPECT_EQ(asked, std::vector<std::string>{"X25519MLKEM768"});
    EXPECT_TRUE(set.empty()) << "the context keeps the runtime's own groups";
}

TEST(DeviceTlsGroups, TheHybridGroupGoesFirstAndTheClassicalOnesStayAfterIt) {
    std::vector<std::string> set;
    auto chosen = tls::choose([](std::string_view) { return true; },
                              [&](const std::string_view l) { set.emplace_back(l); return true; });
    ASSERT_TRUE(chosen.has_value());
    EXPECT_EQ(set.size(), 1u) << "the first list taken ends the search";
    for (const auto list : tls::preferredGroupLists()) {
        const std::string text(list);
        const auto hybrid = text.find("X25519MLKEM768");
        ASSERT_NE(hybrid, std::string::npos) << text;
        for (const auto* classical : {"X25519:", "secp256r1", "secp384r1"}) {
            const auto at = text.find(classical);
            EXPECT_NE(at, std::string::npos) << classical << " in " << text;
            EXPECT_GT(at, hybrid) << classical << " after the hybrid group in " << text;
        }
    }

    // A parser without the tuple syntax: the plain list is the fallback; neither taken, nothing is.
    set.clear();
    chosen = tls::choose([](std::string_view) { return true; },
                         [&](const std::string_view l) { set.emplace_back(l); return set.size() == 2; });
    ASSERT_TRUE(chosen.has_value());
    EXPECT_EQ(*chosen, tls::preferredGroupLists()[1]);
    set.clear();
    EXPECT_FALSE(tls::choose([](std::string_view) { return true; },
                             [&](const std::string_view l) { set.emplace_back(l); return false; }).has_value());
    EXPECT_EQ(set.size(), tls::preferredGroupLists().size());
}

TEST(DeviceTlsGroups, TheRealRuntimeIsProbedWithoutLeavingErrors) {
    ERR_clear_error();
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_server_method()), &SSL_CTX_free);
    ASSERT_TRUE(ctx);
    EXPECT_EQ(tls::preferHybridGroups(ctx.get()), tls::hybridAvailable());
    EXPECT_EQ(ERR_peek_error(), 0u) << "a refused group list leaves nothing for asio to misread";
    EXPECT_FALSE(tls::preferHybridGroups(nullptr));
}

// One in-memory TLS 1.3 handshake between this server's listener context and another server's link client context.
struct Handshake {
    std::optional<std::string> server, client;
    bool done = false;
};

Handshake handshake(const std::string& clientGroups = {}) {
    const auto serverId = vh::device::ServerIdentity::generate();
    const auto clientId = vh::device::ServerIdentity::generate();
    const auto serverCtx = vh::protocols::device::makeServerContext(*serverId);
    const auto clientCtx = vh::protocols::device::makeClientContext(*clientId);
    const std::unique_ptr<SSL, decltype(&SSL_free)> s(SSL_new(serverCtx->native_handle()), &SSL_free);
    const std::unique_ptr<SSL, decltype(&SSL_free)> c(SSL_new(clientCtx->native_handle()), &SSL_free);
    // The pin check is the dialler's own callback (ws::client::dial); here any server key is accepted.
    SSL_set_verify(c.get(), SSL_VERIFY_PEER, [](int, X509_STORE_CTX*) { return 1; });
    if (!clientGroups.empty()) {
        EXPECT_EQ(SSL_set1_groups_list(c.get(), clientGroups.c_str()), 1);
    }
    BIO* sb = nullptr;
    BIO* cb = nullptr;
    EXPECT_EQ(BIO_new_bio_pair(&sb, 0, &cb, 0), 1);
    SSL_set_bio(s.get(), sb, sb);
    SSL_set_bio(c.get(), cb, cb);
    SSL_set_accept_state(s.get());
    SSL_set_connect_state(c.get());
    int rs = 0, rc = 0;
    for (int i = 0; i < 16 && !(rs == 1 && rc == 1); ++i) {  // a few flights; never waits on anything
        if (rc != 1) rc = SSL_do_handshake(c.get());
        if (rs != 1) rs = SSL_do_handshake(s.get());
    }
    ERR_clear_error();
    return {.server = tls::negotiatedGroup(s.get()), .client = tls::negotiatedGroup(c.get()), .done = rs == 1 && rc == 1};
}

TEST(DeviceTlsGroups, BothEndsNameTheNegotiatedGroup) {
    EXPECT_FALSE(tls::negotiatedGroup(nullptr).has_value());
    const auto h = handshake();
    ASSERT_TRUE(h.done);
    ASSERT_TRUE(h.server.has_value());
    EXPECT_EQ(h.server, h.client);
    // OpenSSL 3.5 and later: hybrid. OpenSSL 3.0: what it negotiated before, x25519.
    EXPECT_EQ(*h.server, tls::hybridAvailable() ? "X25519MLKEM768" : "x25519");
}

TEST(DeviceTlsGroups, APeerWithoutTheHybridGroupStillConnects) {
    const auto h = handshake("X25519:secp256r1");
    ASSERT_TRUE(h.done) << "a preference, never a requirement";
    EXPECT_EQ(h.server, std::optional<std::string>("x25519"));
    EXPECT_EQ(h.client, h.server);
}

TEST(DeviceTlsGroups, DeviceGroupsAreKeptPerDeviceInMemory) {
    tls::clearDeviceGroupsForTesting();
    EXPECT_FALSE(tls::deviceGroup(7).has_value());
    tls::noteDeviceGroup(7, "x25519");
    tls::noteDeviceGroup(7, "X25519MLKEM768");
    EXPECT_EQ(tls::deviceGroup(7), std::optional<std::string>("X25519MLKEM768")) << "the latest handshake";
    EXPECT_FALSE(tls::deviceGroup(8).has_value());
    tls::clearDeviceGroupsForTesting();
}

}
