#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>

#include <nlohmann/json_fwd.hpp>

namespace vh::device {

// One approved device key (a `devices` row, migration 112). The protocol's device id is spki_sha256: the lowercase
// hex SHA-256 of the device certificate's SubjectPublicKeyInfo. `id` is the row id, stable across key rotations.
struct Device {
    uint32_t id{};
    uint32_t user_id{};
    std::string user_name;  // the owner's account name (joined; empty when unknown)
    std::string name;
    std::string platform;
    std::string app_version;
    std::string spki_sha256;
    std::optional<std::string> previous_spki_sha256;
    std::optional<uint32_t> approved_by;
    std::time_t created_at{};
    std::optional<std::time_t> last_seen_at;
    std::optional<std::string> last_ip;
    std::optional<std::time_t> revoked_at;
    // How it was paired: "listener" (the device listener: Desktop) or "relay" (a web browser through Vaulthalla
    // Cloud, migration 144; held to the read-only capability set).
    std::string paired_via{"listener"};
    // Scoped devices (migration 152): "read" | "write" | "destructive", the most the device may do within its user's
    // rights. "destructive" is no limit beyond the account's own (every pairing before scopes).
    std::string scope{"destructive"};
    // The key exchange group of the device's latest connection since the server started (in memory, never stored;
    // protocols::device::tls), filled by ops::devices::list.
    std::optional<std::string> tls_group;

    [[nodiscard]] bool revoked() const noexcept { return revoked_at.has_value(); }
};

// {id, device_id, user_id, user_name, name, platform, app_version, previous_device_id, approved_by, created_at,
//  last_seen_at, last_ip, revoked_at, revoked, paired_via, scope, tls_group}: times are Unix seconds or null.
void to_json(nlohmann::json& j, const Device& d);

// Device names (pairing requests, renames): 1-64 characters (UTF-8 code points), no control characters, trimmed.
// Returns the trimmed name or nullopt.
[[nodiscard]] std::optional<std::string> normalizeDeviceName(const std::string& name);
// The same rules for any short text a device shows a person (a console approval's summary): 1..maxCodePoints.
[[nodiscard]] std::optional<std::string> normalizeDisplayText(const std::string& text, std::size_t maxCodePoints);

}
