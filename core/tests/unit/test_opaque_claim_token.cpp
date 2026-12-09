// The claim verifier of an opaque copy (#554; mirror/opaque/ClaimToken.hpp, design/encryption/03-metadata-recovery.md
// §5.9) and the wire members that carry claims (mirror/opaque/Wire.hpp). DB-free.
//
// The golden vector was computed independently of this code, with Python's hmac and hashlib (RFC 5869 HKDF by hand):
//   key = 00 01 .. 1f, vault uid = a0 a1 .. af, version 3, label "vh.opaque.claim.v1".

#include "mirror/opaque/ClaimToken.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"

#include <gtest/gtest.h>
#include <vl/keykit/uid.hpp>
#include <nlohmann/json.hpp>

#include <array>
#include <cctype>
#include <cstdint>
#include <numeric>
#include <string>

namespace vh::test_opaque_claim_token {

namespace claim = vh::mirror::opaque::claim;
namespace wire = vh::mirror::opaque::wire;
using json = nlohmann::json;

std::array<uint8_t, 32> vectorKey() {
    std::array<uint8_t, 32> k{};
    std::iota(k.begin(), k.end(), uint8_t{0});
    return k;
}

crypto::id::ObjectUid vectorUid() {
    crypto::id::ObjectUid u{};
    std::iota(u.begin(), u.end(), uint8_t{0xa0});
    return u;
}

TEST(OpaqueClaimToken, TheDerivationMatchesTheIndependentVector) {
    const auto token = claim::derive(vectorKey(), vectorUid(), 3);
    EXPECT_EQ(token.hex(), "0bd525db03b7ac1fffaf7ea5c38200a4356315d5f311b036d97d9a0e26270308");
    EXPECT_EQ(claim::verifierOf(token), "c07482039787bafc9df872089d68966261b45d92a8d457907fa8c268d0b8100c");
    EXPECT_EQ(claim::verifierFor(vectorKey(), vectorUid(), 3), claim::verifierOf(token));
    EXPECT_EQ(claim::derive(vectorKey(), vectorUid(), 4).hex(),
              "a16bd93267159428b3596a46dec314615da6b88b14f4214358290f7578475c38");
}

TEST(OpaqueClaimToken, EveryInputSeparatesTheToken) {
    const auto base = claim::derive(vectorKey(), vectorUid(), 3).hex();
    auto otherKey = vectorKey();
    otherKey[31] ^= 1;
    auto otherUid = vectorUid();
    otherUid[0] ^= 1;
    EXPECT_NE(claim::derive(otherKey, vectorUid(), 3).hex(), base);
    EXPECT_NE(claim::derive(vectorKey(), otherUid, 3).hex(), base);
    EXPECT_NE(claim::derive(vectorKey(), vectorUid(), 2).hex(), base);
    // The verifier is not the token.
    EXPECT_NE(claim::verifierFor(vectorKey(), vectorUid(), 3), base);
}

TEST(OpaqueClaimToken, BadInputsAreRefused) {
    const std::array<uint8_t, 16> shortKey{};
    EXPECT_THROW((void)claim::derive(shortKey, vectorUid(), 1), std::invalid_argument);
    EXPECT_THROW((void)claim::derive(vectorKey(), vectorUid(), 0), std::invalid_argument);
}

TEST(OpaqueClaimToken, AMatchIsTheTokensHashAndAnythingMalformedNeverMatches) {
    const auto token = claim::derive(vectorKey(), vectorUid(), 3);
    const auto verifier = claim::verifierOf(token);
    EXPECT_TRUE(claim::matches(token.hex(), verifier));
    EXPECT_FALSE(claim::matches(claim::derive(vectorKey(), vectorUid(), 4).hex(), verifier));
    EXPECT_FALSE(claim::matches(verifier, verifier)) << "presenting the verifier itself proves nothing";
    std::string upper = token.hex();
    for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    EXPECT_FALSE(claim::matches(upper, verifier));
    EXPECT_FALSE(claim::matches(token.hex().substr(0, 63), verifier));
    EXPECT_FALSE(claim::matches(token.hex(), verifier.substr(1)));
    EXPECT_FALSE(claim::matches("", ""));
}

TEST(OpaqueClaimToken, TheClaimMessagesCarryOnlyTheirMembers) {
    const std::string hex(64, 'a');
    const auto uid = vl::keykit::toBase32(vl::keykit::newUid());
    EXPECT_NO_THROW((void)wire::build(wire::kVerifier, {{"vault_uid", uid}, {"verifier", hex}}));
    EXPECT_THROW((void)wire::build(wire::kVerifier, {{"vault_uid", uid}, {"verifier", "x"}}),
                 std::logic_error);
    EXPECT_NO_THROW((void)wire::build(wire::kOrphans, json::object()));
    EXPECT_THROW((void)wire::parse(wire::kOrphans, {{"vault_uid", uid}}), ops::Invalid);
    EXPECT_NO_THROW((void)wire::build(wire::kClaim, {{"copy", 7}, {"tokens", {hex, std::string(64, 'b')}}}));
    json many = json::array();
    for (std::size_t i = 0; i <= wire::kMaxClaimTokens; ++i) many.push_back(hex);
    EXPECT_THROW((void)wire::parse(wire::kClaim, {{"copy", 7}, {"tokens", many}}), ops::Invalid);
    EXPECT_THROW((void)wire::parse(wire::kClaim, {{"copy", 7}, {"tokens", json::array()}}), ops::Invalid);
    EXPECT_THROW((void)wire::parse(wire::kClaim, {{"copy", 7}, {"tokens", {"not hex"}}}), ops::Invalid);
    EXPECT_THROW((void)wire::parse(wire::kClaim, {{"copy", 7}, {"tokens", {hex}}, {"key", hex}}), ops::Invalid)
        << "nothing but the copy and its tokens";
    EXPECT_NO_THROW((void)wire::build(wire::kClaimEnd, {{"claim", "0b9f0d4e-1f0a-4c55-9f0d-6c1a2b3c4d5e"}}));

    // What a holder shows of an orphan: exactly these seven facts.
    const json orphan{{"copy", 3},          {"display_name", "Finance"}, {"size_bytes", 10}, {"objects", 2},
                      {"generations", 1},   {"owner_node_id", "6f1c0d8e-2b7a-4c11-9d3e-0a1b2c3d4e5f"},
                      {"claimable", true}};
    EXPECT_NO_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {orphan}}}));
    auto extra = orphan;
    extra["vault_uid"] = uid;
    EXPECT_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {extra}}}), std::logic_error)
        << "an orphan's uid never crosses";
    auto spaced = orphan;
    spaced["owner_node_id"] = "a node";
    EXPECT_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {spaced}}}), std::logic_error);
}

}
