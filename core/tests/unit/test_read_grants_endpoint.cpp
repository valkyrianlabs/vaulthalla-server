// The gateway endpoint written into a vault read grant: plain http:// to a host that is not loopback earns a warning at
// issue time (recipients would reach the gateway without TLS); https:// and loopback hosts don't. Never a refusal.

#include "ops/ReadGrants.hpp"

#include <gtest/gtest.h>

namespace vh::test_read_grants_endpoint {

using ops::read_grants::plaintextGatewayWarning;

TEST(ReadGrantsEndpoint, PlainHttpToANonLoopbackHostIsWarnedAbout) {
    for (const auto* endpoint : {"http://s3.example.com", "http://0.0.0.0:9000", "http://10.0.0.5:9000/",
                                 "http://user@S3.Example.com:80/path", "http://[2001:db8::1]:9000",
                                 "http://127.example.com:9000"}) {
        const auto w = plaintextGatewayWarning(endpoint);
        ASSERT_TRUE(w.has_value()) << endpoint;
        EXPECT_NE(w->find("without TLS"), std::string::npos) << *w;
    }
    const auto w = plaintextGatewayWarning("http://user@S3.Example.com:80/path");
    EXPECT_NE(w->find("s3.example.com"), std::string::npos) << "names the host, never the userinfo: " << *w;
    EXPECT_EQ(w->find("user@"), std::string::npos) << *w;
}

TEST(ReadGrantsEndpoint, HttpsAndLoopbackHostsAreNot) {
    for (const auto* endpoint : {"https://s3.example.com", "https://10.0.0.5:9000", "http://127.0.0.1:9000",
                                 "http://127.10.20.30", "http://localhost:9000", "http://LOCALHOST",
                                 "http://s3.vault.localhost:9000/", "http://[::1]:9000"}) {
        EXPECT_FALSE(plaintextGatewayWarning(endpoint).has_value()) << endpoint;
    }
}

}
