// The claim verifier of an opaque copy (#554; mirror/opaque/ClaimToken.hpp, design/encryption/03-metadata-recovery.md
// §5.9), its claim envelope (ClaimEnvelope.hpp, §5.10) and the wire members that carry claims (mirror/opaque/Wire.hpp).
// DB-free.
//
// The claim envelope's vector was computed independently of this code, with Python's `cryptography` (X25519, AESGCM),
// hmac and hashlib (RFC 5869 HKDF by hand): the token of the vector below (version 3), recipient secret 0x11 * 32,
// ephemeral secret 0x22 * 32, purpose 3, label "vh.kev1.claim" followed by the holder's fingerprint in the HKDF info.
//
// The golden vector was computed independently of this code, with Python's hmac and hashlib (RFC 5869 HKDF by hand):
//   key = 00 01 .. 1f, vault uid = a0 a1 .. af, version 3, label "vh.opaque.claim.v1", holder fingerprint = SHA-256
//   of the attestation public key 03a107bf..31b8 (vault/KeyAttestation.hpp's test vector key), as fingerprintOf makes
//   it (Offer.hpp). The same code reproduced the earlier, unbound vectors first.

#include "mirror/opaque/ClaimEnvelope.hpp"
#include "mirror/opaque/ClaimToken.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"

#include <gtest/gtest.h>
#include <vl/keykit/kev1.hpp>
#include <vl/keykit/seed.hpp>
#include <vl/keykit/uid.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <numeric>
#include <string>
#include <string_view>
#include <vector>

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

// SHA-256 of KeyAttestation.hpp's test vector public key: a holder's attestation key fingerprint.
constexpr std::string_view kHolderHex = "56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c";
claim::Fingerprint holderFp() { return *claim::fingerprintBytes(kHolderHex); }
// Another holder's (SHA-256 of 17 00 .. 00).
claim::Fingerprint otherHolderFp() {
    std::array<uint8_t, 32> pk{};
    pk[0] = 0x17;
    return *claim::fingerprintBytes(vh::mirror::opaque::fingerprintOf(pk));
}

TEST(OpaqueClaimToken, TheDerivationMatchesTheIndependentVector) {
    EXPECT_EQ(vh::mirror::opaque::fingerprintOf(std::vector<uint8_t>(
                  claim::envelopeFromHex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"))),
              kHolderHex);
    const auto token = claim::derive(vectorKey(), vectorUid(), 3, holderFp());
    EXPECT_EQ(token.hex(), "12fd29463c9d292403662f54638acf2a32da89d9364f879dbb21907d96fc7f0b");
    EXPECT_EQ(claim::verifierOf(token), "4502cc4dc516f76cee82bfa790f6760375e56df9aa258bef42324e32f8fed2e1");
    EXPECT_EQ(claim::verifierFor(vectorKey(), vectorUid(), 3, holderFp()), claim::verifierOf(token));
    EXPECT_EQ(claim::derive(vectorKey(), vectorUid(), 4, holderFp()).hex(),
              "03061a4f0959e4b2a09996cd31f36798f85fea99efe732d4025e48719fdcfc20");
    EXPECT_EQ(claim::derive(vectorKey(), vectorUid(), 3, otherHolderFp()).hex(),
              "a77057c5843c78fa3342d644e17f860f4256cb5bfe5858fe409a1294de1db207")
        << "another holder of the same vault and version gets another token";
}

TEST(OpaqueClaimToken, EveryInputSeparatesTheToken) {
    const auto base = claim::derive(vectorKey(), vectorUid(), 3, holderFp()).hex();
    auto otherKey = vectorKey();
    otherKey[31] ^= 1;
    auto otherUid = vectorUid();
    otherUid[0] ^= 1;
    EXPECT_NE(claim::derive(otherKey, vectorUid(), 3, holderFp()).hex(), base);
    EXPECT_NE(claim::derive(vectorKey(), otherUid, 3, holderFp()).hex(), base);
    EXPECT_NE(claim::derive(vectorKey(), vectorUid(), 2, holderFp()).hex(), base);
    EXPECT_NE(claim::derive(vectorKey(), vectorUid(), 3, otherHolderFp()).hex(), base);
    // The verifier is not the token.
    EXPECT_NE(claim::verifierFor(vectorKey(), vectorUid(), 3, holderFp()), base);
}

TEST(OpaqueClaimToken, BadInputsAreRefused) {
    const std::array<uint8_t, 16> shortKey{};
    EXPECT_THROW((void)claim::derive(shortKey, vectorUid(), 1, holderFp()), std::invalid_argument);
    EXPECT_THROW((void)claim::derive(vectorKey(), vectorUid(), 0, holderFp()), std::invalid_argument);
    EXPECT_FALSE(claim::fingerprintBytes(std::string(kHolderHex).substr(1)));
    EXPECT_FALSE(claim::fingerprintBytes(std::string(64, 'A')));
}

TEST(OpaqueClaimToken, AMatchIsTheTokensHashAndAnythingMalformedNeverMatches) {
    const auto token = claim::derive(vectorKey(), vectorUid(), 3, holderFp());
    const auto verifier = claim::verifierOf(token);
    EXPECT_TRUE(claim::matches(token.hex(), verifier));
    EXPECT_FALSE(claim::matches(claim::derive(vectorKey(), vectorUid(), 4, holderFp()).hex(), verifier));
    EXPECT_FALSE(claim::matches(claim::derive(vectorKey(), vectorUid(), 3, otherHolderFp()).hex(), verifier))
        << "another holder's token (a relay) does not match";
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
    EXPECT_NO_THROW(
        (void)wire::build(wire::kVerifier, {{"vault_uid", uid}, {"verifier", hex}, {"holder_key_fingerprint", hex}}));
    EXPECT_THROW(
        (void)wire::build(wire::kVerifier, {{"vault_uid", uid}, {"verifier", "x"}, {"holder_key_fingerprint", hex}}),
        std::logic_error);
    EXPECT_THROW((void)wire::parse(wire::kVerifier, {{"vault_uid", uid}, {"verifier", hex}}), ops::Invalid)
        << "a verifier always states the holder key it is bound to";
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
    auto bound = orphan;
    bound["holder_key_fingerprint"] = hex;
    EXPECT_NO_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {bound}}})) << "the key a claim's proof is bound to";
    bound["holder_key_fingerprint"] = "not a fingerprint";
    EXPECT_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {bound}}}), std::logic_error);
}

// ---- the claim envelope (ClaimEnvelope.hpp, spec 03 §5.10)

std::vector<uint8_t> fill(const uint8_t b) { return std::vector<uint8_t>(32, b); }

std::vector<uint8_t> unhex(const std::string& h) { return claim::envelopeFromHex(h); }

TEST(OpaqueClaimEnvelope, TheEnvelopeMatchesTheIndependentVector) {
    const auto token = claim::derive(vectorKey(), vectorUid(), 3, holderFp());
    const auto rsk = fill(0x11);
    const auto esk = fill(0x22);
    const auto rpk = vl::keykit::kev1::publicKeyOf(vl::keykit::kev1::Suite::X25519, rsk);
    EXPECT_EQ(claim::envelopeHex(rpk), "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13");
    const auto env = claim::wrapToken(token, vectorUid(), 3, holderFp(), rpk, esk);
    EXPECT_EQ(claim::envelopeHex(env),
              "8956484b0d0a1a0a000100010300000000000003a0a1a2a3a4a5a6a7a8a9aaabacadaeafd19bf3f082782c87b783fe7134698a"
              "eff6e66d9f86afaf7cf9e9b8bf40bab3ff00200faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20af"
              "77676bb1ad43fc1f5b460a668f2f52b220b4c7f72403017d8791bf349f309731080f82b2cc6798d3aa7c9cd44570af");
    EXPECT_EQ(env.size(), claim::kEnvelopeSize);
    const auto opened = claim::unwrapToken(env, holderFp(), rsk);
    EXPECT_EQ(opened.token.hex(), token.hex());
    EXPECT_EQ(opened.key_version, 3u);
    EXPECT_EQ(opened.vault_uid, vectorUid());
    const auto h = claim::inspectEnvelope(env);
    EXPECT_EQ(h.key_version, 3u);
    EXPECT_EQ(h.vault_uid, vectorUid());
}

// The envelope is bound to the holder it was made for: copied to another holder and opened with that holder's
// fingerprint (the one a claimant pinned for the server it talks to), it does not authenticate.
TEST(OpaqueClaimEnvelope, AnEnvelopeMadeForAnotherHolderDoesNotOpen) {
    namespace kev1 = vl::keykit::kev1;
    const auto rsk = fill(0x11);
    const auto rpk = kev1::publicKeyOf(kev1::Suite::X25519, rsk);
    const auto token = claim::derive(vectorKey(), vectorUid(), 3, otherHolderFp());
    const auto forOther = claim::wrapToken(token, vectorUid(), 3, otherHolderFp(), rpk);
    EXPECT_EQ(claim::unwrapToken(forOther, otherHolderFp(), rsk).token.hex(), token.hex());
    try {
        (void)claim::unwrapToken(forOther, holderFp(), rsk);
        ADD_FAILURE() << "another holder's envelope opened";
    } catch (const kev1::Error& e) {
        EXPECT_EQ(kev1::errorCodeName(e.code()), "wrap_auth_failed");
    }
}

// The claim envelope is the wrap the recovery envelopes use: with purpose 1 and KEV1's label the same code makes
// vl-keykit's vault key envelope byte for byte, and opens one vl-keykit made.
TEST(OpaqueClaimEnvelope, TheWrapIsKev1sByteForByte) {
    namespace kev1 = vl::keykit::kev1;
    const auto key = vectorKey();
    const auto rsk = fill(0x33);
    const auto esk = fill(0x44);
    const auto rpk = kev1::publicKeyOf(kev1::Suite::X25519, rsk);
    for (const uint32_t v : {1u, 7u}) {
        const auto theirs = kev1::wrap(key, kev1::Suite::X25519, v, vectorUid(), rpk, esk);
        const auto ours =
            claim::envelope_testing::seal(kev1::kPurposeVaultKey, "vh.kev1.wrap", key, v, vectorUid(), rpk, esk);
        EXPECT_EQ(claim::envelopeHex(ours), claim::envelopeHex(theirs)) << "version " << v;
        EXPECT_EQ(claim::envelope_testing::open(kev1::kPurposeVaultKey, "vh.kev1.wrap", theirs, rsk), key);
        const auto opened = kev1::unwrap(ours, rsk, kev1::Suite::X25519, vectorUid());
        EXPECT_TRUE(std::ranges::equal(opened.key.bytes(), key));
    }
}

// Neither is ever taken for the other: a vault key reader refuses a claim envelope as bad_purpose (a restore skips it),
// this reader refuses a vault key envelope the same way, and with the purpose byte changed either way the wrap does
// not authenticate (the purpose and the label are both inside it).
TEST(OpaqueClaimEnvelope, ItIsNeverTakenForAVaultKeyEnvelopeInEitherDirection) {
    namespace kev1 = vl::keykit::kev1;
    const auto rsk = fill(0x55);
    const auto rpk = kev1::publicKeyOf(kev1::Suite::X25519, rsk);
    const auto token = claim::derive(vectorKey(), vectorUid(), 2, holderFp());
    const auto claimEnv = claim::wrapToken(token, vectorUid(), 2, holderFp(), rpk);
    const auto keyEnv = kev1::wrap(vectorKey(), kev1::Suite::X25519, 2, vectorUid(), rpk);
    const auto codeOf = [](auto&& f) -> std::string {
        try {
            f();
        } catch (const kev1::Error& e) {
            return std::string(kev1::errorCodeName(e.code()));
        }
        return "ok";
    };
    EXPECT_EQ(codeOf([&] { (void)kev1::unwrap(claimEnv, rsk, kev1::Suite::X25519, vectorUid()); }), "bad_purpose");
    EXPECT_TRUE(kev1::skippedByRestore(kev1::ErrorCode::BadPurpose)) << "a restore listing it skips it";
    EXPECT_EQ(codeOf([&] { (void)kev1::inspect(claimEnv); }), "bad_purpose");
    EXPECT_EQ(codeOf([&] { (void)claim::unwrapToken(keyEnv, holderFp(), rsk); }), "bad_purpose")
        << "a vault key envelope's payload is never read as a token (it would send the key itself as one)";
    EXPECT_EQ(codeOf([&] { (void)claim::inspectEnvelope(keyEnv); }), "bad_purpose");
    auto asKey = claimEnv;
    asKey[12] = kev1::kPurposeVaultKey;
    EXPECT_EQ(codeOf([&] { (void)kev1::unwrap(asKey, rsk, kev1::Suite::X25519, vectorUid()); }), "wrap_auth_failed");
    auto asClaim = keyEnv;
    asClaim[12] = claim::kEnvelopePurpose;
    EXPECT_EQ(codeOf([&] { (void)claim::unwrapToken(asClaim, holderFp(), rsk); }), "wrap_auth_failed");
    // The label alone separates them too: the same purpose under the other label does not open.
    const auto fp = holderFp();
    const auto otherLabel = claim::envelope_testing::seal(claim::kEnvelopePurpose, "vh.kev1.wrap", token.bytes(), 2,
                                                          vectorUid(), rpk, fill(0x66), fp);
    EXPECT_EQ(codeOf([&] { (void)claim::unwrapToken(otherLabel, holderFp(), rsk); }), "wrap_auth_failed");
}

TEST(OpaqueClaimEnvelope, TheReaderRefusesWhatIsNotItsOwnInKev1sOrder) {
    namespace kev1 = vl::keykit::kev1;
    const auto rsk = fill(0x77);
    const auto rpk = kev1::publicKeyOf(kev1::Suite::X25519, rsk);
    const auto token = claim::derive(vectorKey(), vectorUid(), 5, holderFp());
    const auto env = claim::wrapToken(token, vectorUid(), 5, holderFp(), rpk);
    const auto codeOf = [&](std::vector<uint8_t> e, const std::vector<uint8_t>& sk) -> std::string {
        try {
            (void)claim::unwrapToken(e, holderFp(), sk);
        } catch (const kev1::Error& x) {
            return std::string(kev1::errorCodeName(x.code()));
        }
        return "ok";
    };
    const auto with = [&](const std::size_t at, const uint8_t b) {
        auto e = env;
        e[at] = b;
        return e;
    };
    EXPECT_EQ(codeOf(env, rsk), "ok");
    EXPECT_EQ(codeOf(with(0, 0), rsk), "bad_magic");
    EXPECT_EQ(codeOf(with(9, 2), rsk), "unsupported_version");
    EXPECT_EQ(codeOf(with(11, 2), rsk), "unsupported_suite") << "suite 2 (P-256) is a device grant's, never this";
    EXPECT_EQ(codeOf(with(12, 4), rsk), "bad_purpose");
    EXPECT_EQ(codeOf(with(13, 1), rsk), "unsupported_recipient_class");
    EXPECT_EQ(codeOf(with(14, 1), rsk), "reserved_nonzero");
    EXPECT_EQ(codeOf(env, fill(0x78)), "recipient_mismatch") << "another kit";
    auto shorter = env;
    shorter.pop_back();
    EXPECT_EQ(codeOf(shorter, rsk), "bad_length");
    EXPECT_EQ(codeOf(with(149, static_cast<uint8_t>(env[149] ^ 1)), rsk), "wrap_auth_failed");
    EXPECT_EQ(codeOf(with(25, static_cast<uint8_t>(env[25] ^ 1)), rsk), "wrap_auth_failed") << "the vault uid is bound";
    EXPECT_EQ(codeOf(with(19, 6), rsk), "wrap_auth_failed") << "the key version is bound";
    EXPECT_THROW((void)claim::inspectEnvelope(shorter), kev1::Error);
    EXPECT_THROW((void)claim::wrapToken(token, vectorUid(), 0, holderFp(), rpk), std::invalid_argument);
    EXPECT_THROW((void)claim::wrapToken(token, vectorUid(), 5, holderFp(), std::vector<uint8_t>(31, 1)),
                 std::invalid_argument);
    // A kit's seed is the recipient: its X25519 key opens what was wrapped to its public key.
    const auto seed = vl::keykit::RecoverySeed::generate();
    const auto forKit = claim::wrapToken(token, vectorUid(), 5, holderFp(), seed.x25519PublicKey());
    EXPECT_EQ(claim::unwrapToken(forKit, holderFp(), seed.x25519SecretKey().bytes()).token.hex(), token.hex());
    EXPECT_NE(claim::envelopeHex(forKit),
              claim::envelopeHex(claim::wrapToken(token, vectorUid(), 5, holderFp(), seed.x25519PublicKey())))
        << "a fresh ephemeral key each time";
}

TEST(OpaqueClaimEnvelope, TheRecipientsDigestIsOfTheSetAndTheWireCarriesOnlyEnvelopes) {
    EXPECT_EQ(claim::recipientsDigest({"bb", "aa"}), claim::recipientsDigest({"aa", "bb"}));
    EXPECT_NE(claim::recipientsDigest({"aa"}), claim::recipientsDigest({"aa", "bb"}));
    EXPECT_EQ(claim::recipientsDigest({}).size(), 64u);

    const auto uid = vl::keykit::toBase32(vectorUid());
    const std::string hex(64, 'a');
    const std::string envelope(wire::kClaimEnvelopeHexSize, 'c');
    const auto verifier = [&](const json& envelopes) {
        return json{{"vault_uid", uid}, {"verifier", hex}, {"holder_key_fingerprint", hex}, {"envelopes", envelopes}};
    };
    EXPECT_NO_THROW((void)wire::build(wire::kVerifier, verifier({envelope})));
    EXPECT_NO_THROW((void)wire::build(wire::kVerifier, verifier(json::array())));
    EXPECT_THROW((void)wire::parse(wire::kVerifier, verifier({"cc"})), ops::Invalid);
    EXPECT_THROW((void)wire::parse(wire::kVerifier, verifier({std::string(300, 'C')})), ops::Invalid);
    json many = json::array();
    for (std::size_t i = 0; i <= wire::kMaxClaimEnvelopes; ++i) many.push_back(envelope);
    EXPECT_THROW((void)wire::parse(wire::kVerifier, verifier(many)), ops::Invalid);
    EXPECT_NO_THROW((void)wire::build(wire::kClaimEnvelopes, {{"copy", 4}}));
    EXPECT_THROW((void)wire::parse(wire::kClaimEnvelopes, {{"copy", 4}, {"tokens", {hex}}}), ops::Invalid)
        << "asking for the envelopes presents nothing";
    EXPECT_NO_THROW((void)wire::reply(wire::kClaimEnvelopes, {{"envelopes", {envelope}}}));
    EXPECT_NO_THROW((void)wire::reply(wire::kClaimEnvelopes, {{"envelopes", json::array()}}));
    EXPECT_THROW((void)wire::reply(wire::kClaimEnvelopes, {{"envelopes", {envelope}}, {"verifier", hex}}),
                 std::logic_error)
        << "nothing but the envelopes is released before a proof";
    const json orphan{{"copy", 3},          {"display_name", "Finance"}, {"size_bytes", 10}, {"objects", 2},
                      {"generations", 1},   {"owner_node_id", "n1"},     {"claimable", true},
                      {"kit_claimable", true}};
    EXPECT_NO_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {orphan}}}));
    EXPECT_EQ(unhex(envelope.substr(0, 4)), (std::vector<uint8_t>{0xcc, 0xcc}));
    EXPECT_THROW((void)claim::envelopeFromHex("abc"), std::invalid_argument);
}

// Keeping the holder as the claimant's copy (Rebind.hpp): the second presentation carries the claim, a fresh link uid,
// the tokens, the claimant's key fingerprint and the retention it asks for; nothing else.
TEST(OpaqueRebindWire, TheReBindCarriesTheClaimTokensAndIdsOnly) {
    const std::string uuid = "0b9f0d4e-1f0a-4c55-9f0d-6c1a2b3c4d5e";
    const std::string hex(64, 'a');
    const json ok{{"claim", uuid}, {"link_uid", uuid}, {"tokens", {hex}}, {"key_fingerprint", hex}, {"retention", 5}};
    EXPECT_NO_THROW((void)wire::build(wire::kRebind, ok));
    auto extra = ok;
    extra["vault_uid"] = vl::keykit::toBase32(vectorUid());
    EXPECT_THROW((void)wire::parse(wire::kRebind, extra), ops::Invalid);
    auto noTokens = ok;
    noTokens.erase("tokens");
    EXPECT_THROW((void)wire::parse(wire::kRebind, noTokens), ops::Invalid);
    EXPECT_NO_THROW((void)wire::reply(wire::kRebind, {{"state", "linked"}, {"generation", 3}}));
    EXPECT_NO_THROW((void)wire::build(wire::kRebindState, {{"link_uid", uuid}}));
    EXPECT_NO_THROW((void)wire::reply(wire::kRebindState, {{"state", "unknown"}}));
    EXPECT_THROW((void)wire::reply(wire::kRebindState, {{"state", "linked"}, {"generation", 3}}), std::logic_error);
}

}
