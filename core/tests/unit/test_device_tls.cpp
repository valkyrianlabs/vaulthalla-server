// TLS key exchange groups of the device listener and the server link (protocols/device/Tls.hpp): exactly the hybrid
// group then X25519 where the runtime OpenSSL offers the hybrid, X25519 alone where it doesn't, a handshake offering
// only another group refused at either end, and each end can name the group a handshake negotiated. Handshakes run in
// memory (a BIO pair), never over a socket.

#include "device/ServerIdentity.hpp"
#include "protocols/device/Listener.hpp"
#include "protocols/device/Tls.hpp"

#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace vh::test_device_tls {

namespace tls = vh::protocols::device::tls;

std::vector<std::string> strings(const std::span<const std::string_view> lists) {
    return {lists.begin(), lists.end()};
}

TEST(DeviceTlsGroups, X25519AloneWhereTheRuntimeLacksTheHybridGroup) {
    std::vector<std::string> asked;
    std::vector<std::string> set;
    const auto chosen = tls::choose([&](const std::string_view g) { asked.emplace_back(g); return false; },
                                    [&](const std::string_view l) { set.emplace_back(l); return true; });
    EXPECT_EQ(asked, std::vector<std::string>{"X25519MLKEM768"});
    ASSERT_TRUE(chosen.has_value());
    EXPECT_EQ(*chosen, "X25519");
    EXPECT_EQ(set, std::vector<std::string>{"X25519"}) << "never the runtime's own defaults";
}

TEST(DeviceTlsGroups, TheHybridGroupThenX25519AndNothingElse) {
    EXPECT_EQ(strings(tls::groupLists(true)),
              (std::vector<std::string>{"*X25519MLKEM768 / *X25519", "X25519MLKEM768:X25519"}));
    EXPECT_EQ(strings(tls::groupLists(false)), std::vector<std::string>{"X25519"});
    for (const bool hybrid : {true, false})
        for (const auto list : tls::groupLists(hybrid))
            for (const auto* removed : {"secp", "X448", "ffdhe", "?"})
                EXPECT_EQ(std::string(list).find(removed), std::string::npos) << removed << " in " << list;

    std::vector<std::string> set;
    auto chosen = tls::choose([](std::string_view) { return true; },
                              [&](const std::string_view l) { set.emplace_back(l); return true; });
    ASSERT_TRUE(chosen.has_value());
    EXPECT_EQ(*chosen, "*X25519MLKEM768 / *X25519");
    EXPECT_EQ(set.size(), 1u) << "the first list taken ends the search";

    // A parser without the tuple syntax: the plain list is the fallback; neither taken, nothing is (and the callers
    // refuse to build the context).
    set.clear();
    chosen = tls::choose([](std::string_view) { return true; },
                         [&](const std::string_view l) { set.emplace_back(l); return set.size() == 2; });
    ASSERT_TRUE(chosen.has_value());
    EXPECT_EQ(*chosen, "X25519MLKEM768:X25519");
    set.clear();
    EXPECT_FALSE(tls::choose([](std::string_view) { return true; },
                             [&](const std::string_view l) { set.emplace_back(l); return false; }).has_value());
    EXPECT_EQ(set.size(), 2u);
}

TEST(DeviceTlsGroups, TheRealRuntimeTakesTheListWithoutLeavingErrors) {
    ERR_clear_error();
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_server_method()), &SSL_CTX_free);
    ASSERT_TRUE(ctx);
    const auto chosen = tls::restrictGroups(ctx.get());
    ASSERT_TRUE(chosen.has_value());
    EXPECT_EQ(*chosen, tls::groupLists(tls::hybridAvailable()).front());
    EXPECT_EQ(ERR_peek_error(), 0u) << "a refused group list leaves nothing for asio to misread";
    EXPECT_FALSE(tls::restrictGroups(nullptr).has_value());
}

// One in-memory TLS 1.3 handshake between this server's listener context and another server's link client context.
struct Handshake {
    std::optional<std::string> server, client;
    std::vector<int> offered;  // the groups the link client's ClientHello listed, as the listener saw them
    bool done = false;
};

Handshake handshake(const std::string& clientGroups = {}, const std::string& serverGroups = {}) {
    const auto serverId = vh::device::ServerIdentity::generate();
    const auto clientId = vh::device::ServerIdentity::generate();
    const auto serverCtx = vh::protocols::device::makeServerContext(*serverId);
    const auto clientCtx = vh::protocols::device::makeClientContext(*clientId);
    const std::unique_ptr<SSL, decltype(&SSL_free)> s(SSL_new(serverCtx->native_handle()), &SSL_free);
    const std::unique_ptr<SSL, decltype(&SSL_free)> c(SSL_new(clientCtx->native_handle()), &SSL_free);
    // The pin check is the dialler's own callback (ws::client::dial); here any server key is accepted.
    SSL_set_verify(c.get(), SSL_VERIFY_PEER, [](int, X509_STORE_CTX*) { return 1; });
    if (!clientGroups.empty()) {
        EXPECT_EQ(SSL_set1_groups_list(c.get(), clientGroups.c_str()), 1) << clientGroups;
    }
    if (!serverGroups.empty()) {
        EXPECT_EQ(SSL_set1_groups_list(s.get(), serverGroups.c_str()), 1) << serverGroups;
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
    const int listed = static_cast<int>(SSL_get1_groups(s.get(), nullptr));
    std::vector<int> offered(static_cast<std::size_t>(std::max(0, listed)));
    if (!offered.empty()) (void)SSL_get1_groups(s.get(), offered.data());
    return {.server = tls::negotiatedGroup(s.get()),
            .client = tls::negotiatedGroup(c.get()),
            .offered = std::move(offered),
            .done = rs == 1 && rc == 1};
}

TEST(DeviceTlsGroups, TheLinkClientOffersOnlyThoseGroupsAndBothEndsNameTheNegotiatedOne) {
    EXPECT_FALSE(tls::negotiatedGroup(nullptr).has_value());
    const auto h = handshake();
    ASSERT_TRUE(h.done);
    ASSERT_TRUE(h.server.has_value());
    EXPECT_EQ(h.server, h.client);
    // OpenSSL 3.5 and later: hybrid. OpenSSL 3.0: x25519.
    EXPECT_EQ(*h.server, tls::hybridAvailable() ? "X25519MLKEM768" : "x25519");
    // The link client offered exactly the hybrid group (which has no NID) then X25519, or X25519 alone.
    if (tls::hybridAvailable()) {
        ASSERT_EQ(h.offered.size(), 2u);
        EXPECT_NE(h.offered[0], NID_X25519);
        EXPECT_EQ(h.offered[1], NID_X25519);
    } else {
        EXPECT_EQ(h.offered, std::vector<int>{NID_X25519});
    }
}

TEST(DeviceTlsGroups, APeerWithoutTheHybridGroupConnectsWithX25519) {
    const auto h = handshake("X25519");
    ASSERT_TRUE(h.done) << "what Desktop, the portal's relay client and an OpenSSL 3.0 server offer";
    EXPECT_EQ(h.server, std::optional<std::string>("x25519"));
    EXPECT_EQ(h.client, h.server);
}

TEST(DeviceTlsGroups, AHandshakeOfferingOnlyAnotherGroupIsRefusedAtEitherEnd) {
    for (const std::string group : {"secp256r1", "secp384r1", "secp521r1", "X448", "ffdhe2048", "ffdhe3072"}) {
        EXPECT_FALSE(handshake(group).done) << "the listener accepted a client offering only " << group;
        EXPECT_FALSE(handshake({}, group).done) << "the link client accepted a server offering only " << group;
    }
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
