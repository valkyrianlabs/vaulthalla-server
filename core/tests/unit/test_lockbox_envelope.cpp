// Lockbox envelopes and tokens (design/core/lockbox.md "Envelope LBX1", "Link and token"): the node checks an
// envelope's structure only, against the shared vectors, and lockbox tokens are share tokens of their own kind.
#include "../helpers/lockbox_fakes.hpp"
#include "lockbox/Envelope.hpp"
#include "lockbox/Template.hpp"
#include "lockbox/Token.hpp"
#include "ops/Error.hpp"
#include "share/Token.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace lb = vh::lockbox;
namespace lbt = vh::test::lockboxes;

namespace {

std::string envelopeRefusal(const std::vector<uint8_t>& envelope, const std::string& id, const std::string& tmpl) {
    try {
        lb::validateEnvelope(envelope, id, lb::templateSha256(tmpl));
        return "";
    } catch (const vh::ops::Refused& e) {
        return e.code;
    }
}

const std::string kLockboxId = "0f8e2c7a-5d4b-4e1a-9c3f-2b6d8a1e7c40";

}

TEST(LockboxEnvelope, SharedVectorsAreWellFormed) {
    const auto& doc = lbt::vectors();
    ASSERT_EQ(doc.at("header_length").get<std::size_t>(), lb::kEnvelopeHeaderBytes);
    ASSERT_EQ(doc.at("tag_length").get<std::size_t>(), lb::kEnvelopeTagBytes);
    for (const auto& v : doc.at("vectors")) {
        const auto envelope = lbt::fromHex(v.at("envelope_hex").get<std::string>());
        EXPECT_EQ(envelope.size(), v.at("envelope_length").get<std::size_t>());
        EXPECT_EQ(envelopeRefusal(envelope, v.at("lockbox_id"), v.at("template")), "") << v.at("name");
    }
}

TEST(LockboxEnvelope, SharedNegativeVectorsTheNodeCanSeeAreRefused) {
    for (const auto& v : lbt::vectors().at("negative")) {
        const auto envelope = lbt::fromHex(v.at("envelope_hex").get<std::string>());
        const auto code = envelopeRefusal(envelope, v.at("lockbox_id"), v.at("template"));
        // decrypt_failed is only visible to the opener: the node never decrypts, so it accepts the structure.
        if (v.at("expect") == "decrypt_failed") EXPECT_EQ(code, "") << v.at("name");
        else EXPECT_EQ(code, "lockbox_envelope_invalid") << v.at("name");
    }
}

TEST(LockboxEnvelope, EveryBucketSizeAndNothingElse) {
    const auto tmpl = lbt::simpleTemplate();
    for (const auto n : lb::kEnvelopePaddedSizes) EXPECT_EQ(envelopeRefusal(lbt::envelopeFor(kLockboxId, tmpl, n), kLockboxId, tmpl), "");
    for (const std::size_t n : {0u, 1u, 1023u, 1025u, 2048u, 65537u})
        EXPECT_EQ(envelopeRefusal(lbt::envelopeFor(kLockboxId, tmpl, n), kLockboxId, tmpl), "lockbox_envelope_invalid")
            << n;
    EXPECT_EQ(envelopeRefusal({}, kLockboxId, tmpl), "lockbox_envelope_invalid");
}

TEST(LockboxEnvelope, EachHeaderFieldIsChecked) {
    const auto tmpl = lbt::simpleTemplate();
    const auto good = lbt::envelopeFor(kLockboxId, tmpl);
    ASSERT_EQ(envelopeRefusal(good, kLockboxId, tmpl), "");

    for (const std::size_t offset : {0u, 3u, 4u, 5u, 6u, 7u, 8u, 23u, 24u, 55u, 56u}) {
        auto bad = good;
        bad[offset] ^= 0x01;
        EXPECT_EQ(envelopeRefusal(bad, kLockboxId, tmpl), "lockbox_envelope_invalid") << "offset " << offset;
    }
    // The ephemeral key's coordinates and the ciphertext are the opener's to check.
    for (const std::size_t offset : std::vector<std::size_t>{57, 120, 121, good.size() - 1}) {
        auto other = good;
        other[offset] ^= 0x01;
        EXPECT_EQ(envelopeRefusal(other, kLockboxId, tmpl), "") << "offset " << offset;
    }
    EXPECT_EQ(envelopeRefusal(good, "0f8e2c7a-5d4b-4e1a-9c3f-2b6d8a1e7c41", tmpl), "lockbox_envelope_invalid");
    EXPECT_EQ(envelopeRefusal(good, kLockboxId, tmpl + " "), "lockbox_envelope_invalid");
    EXPECT_EQ(envelopeRefusal(good, "not-a-uuid", tmpl), "lockbox_envelope_invalid");
}

TEST(LockboxEnvelope, UuidBytesParseTheTextForm) {
    const auto bytes = lb::uuidBytes("0F8E2C7A-5d4b-4e1a-9c3f-2b6d8a1e7c40");
    ASSERT_TRUE(bytes);
    EXPECT_EQ((*bytes)[0], 0x0f);
    EXPECT_EQ((*bytes)[15], 0x40);
    EXPECT_FALSE(lb::uuidBytes("0f8e2c7a5d4b4e1a9c3f2b6d8a1e7c40"));
    EXPECT_FALSE(lb::uuidBytes("0f8e2c7a-5d4b-4e1a-9c3f-2b6d8a1e7c4g"));
    EXPECT_FALSE(lb::uuidBytes(""));
}

class LockboxTokenTest : public ::testing::Test {
protected:
    void SetUp() override { vh::share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x33)); }
    void TearDown() override { vh::share::Token::clearPepperForTesting(); }
};

TEST_F(LockboxTokenTest, IssuedTokensParseVerifyAndStayTheirOwnKind) {
    const auto t = lb::issueToken();
    EXPECT_TRUE(t.raw.starts_with("vhl_" + t.lookup_id + "_"));
    const auto parsed = lb::parseToken(t.raw);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->lookup_id, t.lookup_id);
    EXPECT_TRUE(lb::verifyToken(t.hash, parsed->secret));
    EXPECT_FALSE(lb::verifyToken(t.hash, parsed->secret + "x"));

    // The same secret under the share domains hashes differently: a lockbox token never verifies as a share token.
    EXPECT_NE(vh::share::Token::hashSecret(vh::share::TokenKind::PublicShare, parsed->secret), t.hash);
    EXPECT_EQ(vh::share::Token::hashForDomain("vh/lockbox-token/v1", parsed->secret), t.hash);

    const auto share = vh::share::Token::generate(vh::share::TokenKind::PublicShare);
    EXPECT_FALSE(lb::parseToken(share.raw));
    EXPECT_FALSE(lb::parseToken("vhl_nope"));
    EXPECT_FALSE(lb::parseToken(""));
    EXPECT_EQ(vh::share::Token::redact(t.raw), "vhl_" + t.lookup_id + "_<redacted>");
}

TEST_F(LockboxTokenTest, TheSharedLinkExampleHasTheTokenShape) {
    const auto link = lbt::vectors().at("link_example").get<std::string>();
    ASSERT_TRUE(link.starts_with("#"));
    const auto token = link.substr(1, link.find('.') - 1);
    const auto parsed = lb::parseToken(token);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->secret.size(), 52u);
    EXPECT_EQ(lb::issueToken().raw.size(), token.size());
}
