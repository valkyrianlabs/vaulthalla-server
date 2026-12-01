#include "lockbox/Envelope.hpp"

#include "device/Crypto.hpp"
#include "ops/Error.hpp"

#include <algorithm>
#include <string>

namespace vh::lockbox {
namespace envelope_detail {

[[noreturn]] void refuse(const std::string& why) {
    throw ops::Refused("lockbox_envelope_invalid", "Invalid lockbox envelope: " + why);
}

int hexValue(const char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}

std::optional<std::array<uint8_t, 16>> uuidBytes(const std::string_view uuid) {
    if (uuid.size() != 36) return std::nullopt;
    std::array<uint8_t, 16> out{};
    std::size_t o = 0;
    for (std::size_t i = 0; i < uuid.size();) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (uuid[i] != '-') return std::nullopt;
            ++i;
            continue;
        }
        const int hi = envelope_detail::hexValue(uuid[i]);
        const int lo = envelope_detail::hexValue(uuid[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[o++] = static_cast<uint8_t>((hi << 4) | lo);
        i += 2;
    }
    return out;
}

void validateEnvelope(const std::span<const uint8_t> envelope, const std::string_view lockboxId,
                      const Sha256& templateSha256) {
    namespace d = envelope_detail;
    if (envelope.size() <= kEnvelopeHeaderBytes + kEnvelopeTagBytes) d::refuse("too short");
    const auto n = envelope.size() - kEnvelopeHeaderBytes - kEnvelopeTagBytes;
    if (std::ranges::find(kEnvelopePaddedSizes, n) == kEnvelopePaddedSizes.end())
        d::refuse("the ciphertext is not one of the padded sizes");
    if (!std::equal(kEnvelopeMagic.begin(), kEnvelopeMagic.end(), envelope.begin())) d::refuse("not LBX1");
    if (envelope[4] != kEnvelopeVersion) d::refuse("unsupported version");
    if (envelope[5] != kEnvelopeSuite) d::refuse("unsupported suite");
    if (envelope[6] != 0 || envelope[7] != 0) d::refuse("reserved bytes are set");

    const auto id = uuidBytes(lockboxId);
    if (!id) d::refuse("the lockbox id is malformed");
    if (!device::crypto::constantTimeEqual(envelope.subspan(8, 16), *id)) d::refuse("sealed for another lockbox");
    if (!device::crypto::constantTimeEqual(envelope.subspan(24, 32), templateSha256))
        d::refuse("sealed over another template");
    // An uncompressed SEC1 point starts 0x04; whether it is on the curve is the opener's to check.
    if (envelope[56] != 0x04) d::refuse("the ephemeral key is not an uncompressed point");
}

}
