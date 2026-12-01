#pragma once

#include "lockbox/Fwd.hpp"

#include <array>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Lockbox (design/core/lockbox.md): one-time sealed credential requests. The node stores a template, a token hash and
// the opener's public facts; the sealed envelope lives in memory only (lockbox::SealedStore) and is never opened here.
namespace vh::lockbox {

// open → sealed → collected; side exits revoked, expired, lost (design "Vocabulary").
enum class State : uint8_t { Open, Sealed, Collected, Revoked, Expired, Lost };

// Whoever holds the lockbox private key: a paired Desktop (device) or the web console (console).
enum class OpenerKind : uint8_t { Device, Console };

[[nodiscard]] std::string to_string(State state);
// Throws std::invalid_argument for an unknown spelling.
[[nodiscard]] State state_from_string(std::string_view value);
[[nodiscard]] std::string to_string(OpenerKind kind);
[[nodiscard]] OpenerKind opener_kind_from_string(std::string_view value);

// open or sealed: counts against max_active_per_user and may still change.
[[nodiscard]] constexpr bool isLive(const State s) noexcept { return s == State::Open || s == State::Sealed; }
// collected, revoked, expired, lost: only lockbox.delete changes it now.
[[nodiscard]] constexpr bool isTerminal(const State s) noexcept { return !isLive(s); }

using Sha256 = std::array<uint8_t, 32>;

// One row of `lockbox` (migration 175). Times are Unix seconds.
struct Lockbox {
    std::string id{};
    uint32_t owner_id{};
    std::string title{};
    std::string template_json{};           // exactly as authored; empty in list results (metadata only)
    Sha256 template_sha256{};              // over template_json's exact bytes
    std::string token_lookup_id{};
    std::vector<uint8_t> token_hash{};     // never handed out by Manager (always empty in its results)
    OpenerKind opener_kind{OpenerKind::Console};
    std::optional<uint32_t> opener_device_id{};  // device: the devices row of the creating session
    std::optional<std::string> opener_wrap{};    // console: the wrapped private key (opaque); owner only
    Sha256 opener_key_sha256{};            // SHA-256 of the 65-byte recipient public key
    State state{State::Open};
    std::time_t created_at{};
    std::time_t expires_at{};
    std::optional<std::time_t> sealed_at{};
    std::optional<std::time_t> sealed_until{};
    std::optional<std::time_t> closed_at{};
    std::optional<std::string> submitter_address{};
    std::optional<std::string> submitter_user_agent{};
};

// Lowercase hex of a digest (the wire form of template_sha256 and opener_key_sha256).
[[nodiscard]] std::string toHex(const Sha256& digest);
// Exactly 64 hex digits, either case; nullopt otherwise.
[[nodiscard]] std::optional<Sha256> sha256FromHex(std::string_view hex);

}
