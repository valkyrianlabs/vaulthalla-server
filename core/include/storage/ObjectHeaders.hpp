#pragma once

#include <algorithm>
#include <cctype>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

// The x-amz-meta-* headers Vaulthalla puts on the objects of a path-keyed vault, and reading them back from a HEAD.
namespace vh::storage::object_headers {

inline constexpr std::string_view META_VH_ENCRYPTED_FLAG = "vh-encrypted";
inline constexpr std::string_view META_VH_IV_FLAG = "vh-iv";
inline constexpr std::string_view META_VH_KEY_VERSION_FLAG = "vh-key-version";
inline constexpr std::string_view META_CONTENT_HASH_FLAG = "content-hash";
inline constexpr std::string_view META_VH_ENCRYPTED = "x-amz-meta-vh-encrypted";
inline constexpr std::string_view META_VH_IV = "x-amz-meta-vh-iv";
inline constexpr std::string_view META_VH_KEY_VERSION = "x-amz-meta-vh-key-version";
inline constexpr std::string_view META_CONTENT_HASH = "x-amz-meta-content-hash";

inline std::optional<std::string> header_value(
    const std::unordered_map<std::string, std::string>& headers,
    const std::string_view name) {
    auto target = std::string(name);
    std::ranges::transform(target, target.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });

    for (const auto& [key, value] : headers) {
        auto normalized = key;
        std::ranges::transform(normalized, normalized.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (normalized == target) return value;
    }

    return std::nullopt;
}

inline std::optional<bool> parse_encrypted_flag(std::string value) {
    std::ranges::transform(value, value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (value == "true" || value == "1") return true;
    if (value == "false" || value == "0") return false;
    return std::nullopt;
}

inline std::optional<std::pair<std::string, unsigned int>> encryption_payload_from_headers(
    const std::unordered_map<std::string, std::string>& headers) {
    std::string iv_b64;
    unsigned int key_version = 0;
    if (const auto iv = header_value(headers, META_VH_IV)) iv_b64 = *iv;
    if (const auto version = header_value(headers, META_VH_KEY_VERSION))
        key_version = std::stoul(*version);
    if (iv_b64.empty() || key_version == 0) return std::nullopt;
    return std::make_pair(iv_b64, key_version);
}

}
