#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "mirror/opaque/ClaimToken.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// The claim envelope of an opaque copy (#554; design/encryption/03-metadata-recovery.md §5.10). The key owner wraps
// the claim token (ClaimToken.hpp) of the vault's current key version to each of the vault's recovery recipients and
// leaves the envelopes with the copy, beside the verifier; a claimant holding only a recovery kit asks the holding
// server for them (the one thing it releases before a proof), opens the one addressed to its seed's X25519 key, and
// presents the token. The holder can't open them, and the token proves nothing it did not already hold the hash of.
//
// No new algorithm, suite or library: the envelope is KEV1 (§5.2) byte for byte, suite 1 (X25519 + HKDF-SHA-256 +
// AES-256-GCM, the recovery recipients' suite), with two differences that keep it from ever being taken for a vault key
// envelope, in either direction, both inside what the wrap authenticates:
//
//   purpose (byte 12)   kEnvelopePurpose (3, "opaque claim token", 32 bytes) instead of 1 ("a whole vault key
//                       version"); a vault key reader (vl::keykit::kev1::unwrap, every restore) refuses it as
//                       bad_purpose and a restore skips it, and this reader refuses purpose 1 the same way
//   label               K_wrap = HKDF-Expand(HKDF-Extract(salt = epk ‖ rpk, IKM = Z),
//                                            kEnvelopeLabel ‖ holder_fp ‖ prefix, 32),
//                       "vh.kev1.claim" where a vault key envelope has "vh.kev1.wrap" (as KAK1, vault labels and storage
//                       credentials each have their own label over the same construction): even a reader that ignored
//                       the purpose byte would fail the wrap's authentication
//   holder_fp           the 32 raw bytes of the holding server's attestation key fingerprint the token is bound to
//                       (ClaimToken.hpp), in the wrap's authenticated context and nowhere in the bytes: an envelope made
//                       for one holder fails the wrap's authentication when opened with another holder's fingerprint,
//                       so a holder can't pass another holder's envelope off as its own
//
// key_version is the version the token was derived from; vault_uid the vault's; recipient_id SHA-256 of the recipient's
// X25519 public key; the payload the 32-byte token. 150 bytes, KEV1's layout unchanged. The reader's checks are §5.2's,
// in its order and with its names (vl::keykit::kev1::ErrorCode): bad_magic, unsupported_version, unsupported_suite
// (anything but suite 1), bad_purpose (anything but kEnvelopePurpose), unsupported_recipient_class, reserved_nonzero,
// recipient_mismatch, bad_length, bad_ephemeral, wrap_auth_failed, bad_key_version. The vault is not checked here (the
// claimant does not know the copy's uid before its claim is granted): unwrapToken returns the authenticated uid.
namespace vh::mirror::opaque::claim {

inline constexpr uint8_t kEnvelopePurpose = 3;
inline constexpr std::string_view kEnvelopeLabel = "vh.kev1.claim";
inline constexpr std::size_t kEnvelopeSize = 150;   // 70 + 32 (X25519 epk) + 48
// The most envelopes one copy holds and one answer carries (one per recovery recipient of the vault).
inline constexpr std::size_t kMaxEnvelopes = 16;

// Wraps `token` (derived from key version `keyVersion` of vault `vaultUid` for the holder `holder`) to the X25519
// `recipientPublicKey`. The ephemeral key is fresh from the CSPRNG; `ephemeralSecretForTesting` fixes it.
// std::invalid_argument for key version 0 or a public key that is not a valid X25519 key;
// vl::keykit::kev1::Error(BadEphemeral) for a degenerate shared secret.
[[nodiscard]] std::vector<uint8_t> wrapToken(const Token& token, const crypto::id::ObjectUid& vaultUid,
                                             uint32_t keyVersion, const Fingerprint& holder,
                                             std::span<const uint8_t> recipientPublicKey,
                                             std::span<const uint8_t> ephemeralSecretForTesting = {});

// The authenticated prefix's fields, read without a key (the holder checks what it stores; nothing is authenticated).
// Applies the reader's structural checks through reserved_nonzero and the length; throws vl::keykit::kev1::Error.
struct EnvelopeHeader {
    uint32_t key_version{};
    crypto::id::ObjectUid vault_uid{};
    std::array<uint8_t, 32> recipient_id{};
};
[[nodiscard]] EnvelopeHeader inspectEnvelope(std::span<const uint8_t> envelope);

// The reader: the token, with the key version and vault uid the wrap authenticated, for the holder `holder` (an
// envelope made for another holder is wrap_auth_failed). Throws vl::keykit::kev1::Error with the first check that
// fails.
struct OpenedToken {
    uint32_t key_version{};
    crypto::id::ObjectUid vault_uid{};
    Token token{};
};
[[nodiscard]] OpenedToken unwrapToken(std::span<const uint8_t> envelope, const Fingerprint& holder,
                                      std::span<const uint8_t> recipientSecretKey);

// How an envelope crosses the link (wire kind ClaimEnvelopeList): lower-case hex. envelopeFromHex throws
// std::invalid_argument for anything that is not lower-case hex of an even length.
[[nodiscard]] std::string envelopeHex(std::span<const uint8_t> envelope);
[[nodiscard]] std::vector<uint8_t> envelopeFromHex(std::string_view hex);

// What the publisher records of the recipients it last wrapped to (opaque_link_publish.claim_recipients_sent): SHA-256,
// lower-case hex, over the recipient ids (hex) sorted and joined by '\n'. No secret: recipient ids are public-key hashes.
[[nodiscard]] std::string recipientsDigest(std::vector<std::string> recipientIdsHex);

// Tests only: the construction with any purpose, label and context (bytes between the label and the prefix in the
// HKDF info) over a 32-byte payload. With purpose 1, "vh.kev1.wrap" and no context it is KEV1's vault key envelope,
// byte for byte (OpaqueClaimEnvelope.TheWrapIsKev1sByteForByte checks it against
// vl-keykit), which is what makes the claim envelope "the wrap the recovery envelopes use".
namespace envelope_testing {
[[nodiscard]] std::vector<uint8_t> seal(uint8_t purpose, std::string_view label, std::span<const uint8_t> payload,
                                        uint32_t keyVersion, const crypto::id::ObjectUid& vaultUid,
                                        std::span<const uint8_t> recipientPublicKey,
                                        std::span<const uint8_t> ephemeralSecret,
                                        std::span<const uint8_t> context = {});
// The payload (32 bytes), or a kev1::Error.
[[nodiscard]] std::array<uint8_t, 32> open(uint8_t purpose, std::string_view label, std::span<const uint8_t> envelope,
                                           std::span<const uint8_t> recipientSecretKey,
                                           std::span<const uint8_t> context = {});
}

}
