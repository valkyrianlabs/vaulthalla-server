#pragma once

#include <openssl/types.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// TLS 1.3 key exchange groups of the device listener, the relayed streams and the server link (both ends), and the
// group each connection negotiated.
//
// The hybrid group X25519MLKEM768 goes first where the OpenSSL this process runs with offers it, the classical groups
// after it, so a peer that offers it gets it and every other peer negotiates what it did before. A preference, never a
// requirement. Where the runtime doesn't offer it (OpenSSL 3.0), the context is left exactly as it was: no group list
// is set at all.
namespace vh::protocols::device::tls {

inline constexpr std::string_view kHybridGroup = "X25519MLKEM768";

// The group lists tried, in order, once the hybrid group is known to be there: OpenSSL 3.5's syntax first (key shares
// for the hybrid group and X25519, tuples of equal preference), then a plain list for a runtime that has the group from
// a provider but not that syntax. Both keep the classical groups after the hybrid one.
[[nodiscard]] std::span<const std::string_view> preferredGroupLists() noexcept;

// The decision, apart from OpenSSL: `offers(kHybridGroup)` says whether the runtime has the group (probed on a scratch
// context); when it doesn't, nothing is set and nullopt returned. Otherwise each preferred list is offered to `set`
// until one is taken; returns that list (nullopt when none was).
[[nodiscard]] std::optional<std::string_view> choose(const std::function<bool(std::string_view)>& offers,
                                                     const std::function<bool(std::string_view)>& set);

// Whether the linked OpenSSL offers the hybrid group (probed once per process on a scratch context).
[[nodiscard]] bool hybridAvailable();

// Puts the hybrid group first on `ctx` when hybridAvailable(); otherwise leaves `ctx` untouched. Returns whether the
// group list was set.
bool preferHybridGroups(SSL_CTX* ctx);

// The key exchange group a finished handshake negotiated ("X25519MLKEM768", "x25519", "secp256r1", ...); nullopt
// before the handshake or when OpenSSL can't name it.
[[nodiscard]] std::optional<std::string> negotiatedGroup(SSL* ssl);

// The group of each paired device's latest handshake since this process started (in memory only), for device.list.
void noteDeviceGroup(uint32_t deviceRowId, const std::string& group);
[[nodiscard]] std::optional<std::string> deviceGroup(uint32_t deviceRowId);
void clearDeviceGroupsForTesting();

}
