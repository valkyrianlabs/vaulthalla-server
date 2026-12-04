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
// Exactly the groups Vaulthalla's own clients offer: the hybrid group X25519MLKEM768, then X25519, where the OpenSSL
// this process runs with offers the hybrid; X25519 alone where it doesn't (OpenSSL 3.0). Desktop (Apple's TLS), the
// Cloud portal's relay client and another server all offer X25519, so every client still connects, and one that
// offers the hybrid gets it. A handshake that offers neither is refused. Never OpenSSL's or openssl.cnf's defaults.
namespace vh::protocols::device::tls {

inline constexpr std::string_view kHybridGroup = "X25519MLKEM768";
inline constexpr std::string_view kClassicalGroup = "X25519";

// The group lists tried, in order. With the hybrid group: OpenSSL 3.5's syntax first (a key share for each, separate
// tuples so the hybrid group is preferred even over a client's X25519 share), then the same two groups as a plain list
// for a runtime that has the group from a provider but not that syntax. Without it: X25519 alone.
[[nodiscard]] std::span<const std::string_view> groupLists(bool hybrid) noexcept;

// The decision, apart from OpenSSL: `offers(kHybridGroup)` says whether the runtime has the group (probed on a scratch
// context), then each list of groupLists() is offered to `set` until one is taken. Returns that list; nullopt when
// none was.
[[nodiscard]] std::optional<std::string_view> choose(const std::function<bool(std::string_view)>& offers,
                                                     const std::function<bool(std::string_view)>& set);

// Whether the linked OpenSSL offers the hybrid group (probed once per process on a scratch context).
[[nodiscard]] bool hybridAvailable();

// Sets the group list on `ctx` (choose() against the linked OpenSSL), leaving nothing on the OpenSSL error queue.
// Returns the list set; nullopt (and `ctx` keeps whatever it had) when none could be, which callers treat as fatal.
[[nodiscard]] std::optional<std::string_view> restrictGroups(SSL_CTX* ctx);

// The key exchange group a finished handshake negotiated ("X25519MLKEM768", "x25519", ...); nullopt before the
// handshake or when OpenSSL can't name it.
[[nodiscard]] std::optional<std::string> negotiatedGroup(SSL* ssl);

// The group of each paired device's latest handshake since this process started (in memory only), for device.list.
void noteDeviceGroup(uint32_t deviceRowId, const std::string& group);
[[nodiscard]] std::optional<std::string> deviceGroup(uint32_t deviceRowId);
void clearDeviceGroupsForTesting();

}
