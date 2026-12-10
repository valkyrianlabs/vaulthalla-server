#pragma once

#include "crypto/id/ObjectUid.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// The claim verifier of an opaque copy (#554; design/encryption/03-metadata-recovery.md §5.9). The key owner derives a
// claim token from the vault's current key version and gives the hosting server only the token's hash (the verifier);
// a claimant who holds that key version derives the same token and presents it, and the hosting server compares
// hashes. No new primitive or parameter: HKDF-SHA-256 (as KEV1, KAK1 and the recovery seed derive) and SHA-256 (as a
// key fingerprint and a KEV1 kid are made).
//
//   PRK      = HKDF-Extract(salt = "vh.opaque.claim.v1", IKM = K_v)          K_v: the vault key of version v (32 bytes)
//   token    = HKDF-Expand(PRK, "vh.opaque.claim.v1" ‖ vault_uid ‖ UInt32BE(v) ‖ holder_fp, 32)
//   verifier = SHA-256(token)                                                   stored by the hosting server, hex
//
// holder_fp is the 32 raw bytes of the holding server's attestation key fingerprint (SHA-256 of its Ed25519
// attestation public key, Offer.hpp fingerprintOf, as the linked servers pin it): each server holding a copy of the
// vault gets its own token and verifier, so a token presented to one holder proves nothing at another.
//
// The token is never logged, audited, stored or put in a report; it crosses the link once per claim, to the server
// that holds the verifier. The verifier is never logged, audited or shown either (it is a password-equivalent's hash).
namespace vh::mirror::opaque::claim {

inline constexpr std::string_view kLabel = "vh.opaque.claim.v1";
inline constexpr std::size_t kTokenBytes = 32;
inline constexpr std::size_t kFingerprintBytes = 32;
using Fingerprint = std::array<uint8_t, kFingerprintBytes>;

// A token, wiped when it goes out of scope.
class Token {
public:
    Token() = default;
    ~Token();
    Token(const Token& other) = default;
    Token& operator=(const Token& other) = default;
    [[nodiscard]] std::span<const uint8_t, kTokenBytes> bytes() const { return bytes_; }
    [[nodiscard]] std::span<uint8_t, kTokenBytes> mutableBytes() { return bytes_; }
    // Lower-case hex: how the token crosses the link (wire kind Hash).
    [[nodiscard]] std::string hex() const;

private:
    std::array<uint8_t, kTokenBytes> bytes_{};
};

// The raw bytes of a key fingerprint in its lower-case hex form (Offer.hpp fingerprintOf's output); nullopt for
// anything else.
[[nodiscard]] std::optional<Fingerprint> fingerprintBytes(std::string_view hex);

// The token of key version `keyVersion` (bytes `key`, 32) of the vault `vaultUid` for the holding server whose
// attestation key fingerprint is `holder`. std::invalid_argument for a key of another length or version 0.
[[nodiscard]] Token derive(std::span<const uint8_t> key, const crypto::id::ObjectUid& vaultUid, uint32_t keyVersion,
                           const Fingerprint& holder);
// SHA-256 of the token, lower-case hex: what the hosting server stores.
[[nodiscard]] std::string verifierOf(const Token& token);
[[nodiscard]] std::string verifierFor(std::span<const uint8_t> key, const crypto::id::ObjectUid& vaultUid,
                                      uint32_t keyVersion, const Fingerprint& holder);
// A presented token (64 lower-case hex digits) against a stored verifier, in constant time over the hashes; false for
// a malformed token or verifier.
[[nodiscard]] bool matches(std::string_view presentedHex, std::string_view verifierHex);

}
