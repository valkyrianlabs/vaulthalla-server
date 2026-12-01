#pragma once

#include "lockbox/Types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

// Envelope LBX1 (design/core/lockbox.md "Envelope LBX1"), all integers big-endian:
//
//   0    4  magic "LBX1"
//   4    1  version = 1
//   5    1  suite = 1 (ECDH P-256, HKDF-SHA-256, AES-256-GCM)
//   6    2  reserved = 0
//   8   16  lockbox id (UUID bytes, network order)
//   24  32  SHA-256 of the template's bytes, exactly as stored
//   56  65  ephemeral public key, uncompressed SEC1
//   121 n+16 AES-256-GCM ciphertext and tag, n one of 1024, 4096, 16384, 65536
//
// The node checks structure only and never decrypts: no key here could.
namespace vh::lockbox {

inline constexpr std::array<uint8_t, 4> kEnvelopeMagic{'L', 'B', 'X', '1'};
inline constexpr uint8_t kEnvelopeVersion = 1;
inline constexpr uint8_t kEnvelopeSuite = 1;
inline constexpr std::size_t kEnvelopeHeaderBytes = 121;
inline constexpr std::size_t kEnvelopeTagBytes = 16;
inline constexpr std::array<std::size_t, 4> kEnvelopePaddedSizes{1024, 4096, 16384, 65536};
inline constexpr std::size_t kMaxEnvelopeBytes = kEnvelopeHeaderBytes + 65536 + kEnvelopeTagBytes;

// The 16 bytes of a UUID in its 8-4-4-4-12 text form (either case); nullopt otherwise.
[[nodiscard]] std::optional<std::array<uint8_t, 16>> uuidBytes(std::string_view uuid);

// Throws ops::Refused("lockbox_envelope_invalid", <what is wrong>) unless `envelope` is a well-formed LBX1 envelope for
// `lockboxId` over the template whose hash is `templateSha256`.
void validateEnvelope(std::span<const uint8_t> envelope, std::string_view lockboxId, const Sha256& templateSha256);

}
