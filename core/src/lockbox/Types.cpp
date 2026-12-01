#include "lockbox/Types.hpp"

#include "device/Crypto.hpp"

#include <stdexcept>

namespace vh::lockbox {

std::string to_string(const State state) {
    switch (state) {
        case State::Open: return "open";
        case State::Sealed: return "sealed";
        case State::Collected: return "collected";
        case State::Revoked: return "revoked";
        case State::Expired: return "expired";
        case State::Lost: return "lost";
    }
    throw std::invalid_argument("Invalid lockbox state");
}

State state_from_string(const std::string_view value) {
    if (value == "open") return State::Open;
    if (value == "sealed") return State::Sealed;
    if (value == "collected") return State::Collected;
    if (value == "revoked") return State::Revoked;
    if (value == "expired") return State::Expired;
    if (value == "lost") return State::Lost;
    throw std::invalid_argument("Unknown lockbox state: " + std::string(value));
}

std::string to_string(const OpenerKind kind) {
    switch (kind) {
        case OpenerKind::Device: return "device";
        case OpenerKind::Console: return "console";
    }
    throw std::invalid_argument("Invalid lockbox opener kind");
}

OpenerKind opener_kind_from_string(const std::string_view value) {
    if (value == "device") return OpenerKind::Device;
    if (value == "console") return OpenerKind::Console;
    throw std::invalid_argument("Unknown lockbox opener kind: " + std::string(value));
}

std::string toHex(const Sha256& digest) { return device::crypto::toHex(digest); }

std::optional<Sha256> sha256FromHex(const std::string_view hex) { return device::crypto::hashFromHex(hex); }

}
