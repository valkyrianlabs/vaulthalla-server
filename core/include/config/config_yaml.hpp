#pragma once

#include "config/Config.hpp"
#include "config/util.hpp"
#include "units/Size.hpp"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <yaml-cpp/yaml.h>

namespace vh::config {

// A size is `<key>: 10GB` in the file (units/Size.hpp), never a bare number: 10240 of what isn't said. The old names
// are `<key>_mb`, which counts in 1024 * 1024, and `<key>_bytes`. They are read for good, so that nobody's limit changes, and
// make way for the new one when the setting is changed (File.cpp).
inline void encodeSize(YAML::Node& node, const std::string& key, const uint64_t bytes) { node[key] = units::exactSize(bytes); }

inline uint64_t decodeSize(const YAML::Node& node, const std::string& key, const uint64_t fallback) {
    if (const auto size = node[key]) return sizeSetting(key, size.as<std::string>());
    if (const auto bytes = node[key + "_bytes"]) return bytes.as<uint64_t>();
    const auto mb = node[key + "_mb"];
    return mb ? mb.as<uint64_t>() * units::kMiB : fallback;
}

// A level that isn't given stays as it is.
inline void decodeLevel(const YAML::Node& node, const char* key, spdlog::level::level_enum& out) {
    if (const auto given = node[key]) out = spdlog::level::from_str(given.as<std::string>());
}

// Marks a setting whose value nobody is told when it changes: a secret, or a person's address. This is the schema's only word on
// it: an encoder below writes `node["key"] = untold(rhs.key)`, and the audit trail then says that the setting was set, changed or
// cleared, never to what (ops::config::changesInWords). Every other value is told.
inline constexpr const char* kUntoldTag = "!untold";
template <typename T>
YAML::Node untold(const T& value) {
    YAML::Node node(value);
    node.SetTag(kUntoldTag);
    return node;
}
inline bool isUntold(const YAML::Node& node) { return node.Tag() == kUntoldTag; }

// Every section the daemon may write, as config.yaml spells it (Registry::save compares two of these).
YAML::Node writableSections(const Config& config);
// The same with the marks of untold(), which never reach the file.
YAML::Node markedSections(const Config& config);
// loadConfig for a text that isn't in the file yet: throws like it.
Config configFromText(const std::string& text);

}

namespace YAML {

using namespace vh::config;

template<>
struct convert<WebsocketConfig> {
    static Node encode(const WebsocketConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["host"] = rhs.host;
        node["port"] = rhs.port;
        node["max_connections"] = rhs.max_connections;
        if (!rhs.allowed_origins.empty()) node["allowed_origins"] = rhs.allowed_origins;
        return node;
    }

    static bool decode(const Node& node, WebsocketConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.host = node["host"].as<std::string>("127.0.0.1");
        rhs.port = node["port"].as<uint16_t>(WebsocketConfig{}.port);
        rhs.max_connections = node["max_connections"].as<unsigned int>(1024);
        rhs.allowed_origins = node["allowed_origins"] ? node["allowed_origins"].as<std::vector<std::string>>()
                                                      : std::vector<std::string>{};
        return true;
    }
};

template<>
struct convert<HttpPreviewConfig> {
    static Node encode(const HttpPreviewConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["host"] = rhs.host;
        node["port"] = rhs.port;
        node["max_connections"] = rhs.max_connections;
        encodeSize(node, "max_preview_size", rhs.max_preview_size_bytes);
        return node;
    }

    static bool decode(const Node& node, HttpPreviewConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.host = node["host"].as<std::string>("127.0.0.1");
        rhs.port = node["port"].as<uint16_t>(HttpPreviewConfig{}.port);
        rhs.max_connections = node["max_connections"].as<unsigned int>(512);
        rhs.max_preview_size_bytes = decodeSize(node, "max_preview_size", MAX_PREVIEW_SIZE_BYTES);
        return true;
    }
};

template<>
struct convert<S3GatewayMultipartConfig> {
    static Node encode(const S3GatewayMultipartConfig& rhs) {
        Node node;
        encodeSize(node, "min_part_size", rhs.min_part_size_bytes);
        node["abort_after_days"] = rhs.abort_after_days;
        return node;
    }

    static bool decode(const Node& node, S3GatewayMultipartConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.min_part_size_bytes = std::max(kSmallestPart, decodeSize(node, "min_part_size", kSmallestPart));
        rhs.abort_after_days = std::max(static_cast<uint32_t>(1), node["abort_after_days"].as<uint32_t>(7));
        return true;
    }
};

template<>
struct convert<S3GatewaySyntheticLocalRequestCostConfig> {
    static Node encode(const S3GatewaySyntheticLocalRequestCostConfig& rhs) {
        Node node;
        node["list"] = rhs.list;
        node["head"] = rhs.head;
        node["get"] = rhs.get;
        node["put"] = rhs.put;
        node["delete"] = rhs.delete_;
        node["copy"] = rhs.copy;
        node["downloaded_gb"] = rhs.downloaded_gb;
        node["uploaded_gb"] = rhs.uploaded_gb;
        return node;
    }

    static bool decode(const Node& node, S3GatewaySyntheticLocalRequestCostConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.list = node["list"].as<std::string>(rhs.list);
        rhs.head = node["head"].as<std::string>(rhs.head);
        rhs.get = node["get"].as<std::string>(rhs.get);
        rhs.put = node["put"].as<std::string>(rhs.put);
        rhs.delete_ = node["delete"].as<std::string>(rhs.delete_);
        rhs.copy = node["copy"].as<std::string>(rhs.copy);
        rhs.downloaded_gb = node["downloaded_gb"].as<std::string>(rhs.downloaded_gb);
        rhs.uploaded_gb = node["uploaded_gb"].as<std::string>(rhs.uploaded_gb);
        return true;
    }
};

template<>
struct convert<DeviceAdvertiseEndpoint> {
    static Node encode(const DeviceAdvertiseEndpoint& rhs) {
        Node node;
        node["host"] = rhs.host;
        if (rhs.port != 0) node["port"] = rhs.port;
        node["kind"] = rhs.kind;
        return node;
    }

    static bool decode(const Node& node, DeviceAdvertiseEndpoint& rhs) {
        if (!node.IsMap()) return false;
        rhs.host = node["host"].as<std::string>("");
        rhs.port = node["port"].as<uint16_t>(0);
        rhs.kind = node["kind"].as<std::string>("wan");
        return true;
    }
};

template<>
struct convert<DeviceAdvertiseConfig> {
    static Node encode(const DeviceAdvertiseConfig& rhs) {
        Node node;
        node["interfaces"] = rhs.interfaces;
        node["include_ipv6"] = rhs.include_ipv6;
        node["exclude_interfaces"] = rhs.exclude_interfaces;
        node["hostnames"] = rhs.hostnames;
        node["public"] = Node(NodeType::Sequence);
        for (const auto& e : rhs.public_) node["public"].push_back(e);
        return node;
    }

    // Absent keys keep their defaults; a malformed entry refuses the config (normalize()).
    static bool decode(const Node& node, DeviceAdvertiseConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.interfaces = node["interfaces"].as<bool>(rhs.interfaces);
        rhs.include_ipv6 = node["include_ipv6"].as<bool>(rhs.include_ipv6);
        if (const auto n = node["exclude_interfaces"]) rhs.exclude_interfaces = n.as<std::vector<std::string>>();
        if (const auto n = node["hostnames"]) rhs.hostnames = n.as<std::vector<std::string>>();
        if (const auto n = node["public"]) {
            if (!n.IsSequence()) throw std::invalid_argument("device_server.advertise.public must be a list");
            rhs.public_.clear();
            for (const auto& item : n) {
                DeviceAdvertiseEndpoint e;
                if (!convert<DeviceAdvertiseEndpoint>::decode(item, e))
                    throw std::invalid_argument("device_server.advertise.public: each entry is {host, port, kind}");
                rhs.public_.push_back(std::move(e));
            }
        }
        normalize(rhs);
        return true;
    }
};

template<>
struct convert<DeviceServerConfig> {
    static Node encode(const DeviceServerConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["port"] = rhs.port;
        node["remote"] = rhs.remote;
        node["max_connections"] = rhs.max_connections;
        node["advertise"] = rhs.advertise;
        return node;
    }

    static bool decode(const Node& node, DeviceServerConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.port = node["port"].as<uint16_t>(kDefaultDeviceServerPort);
        rhs.remote = node["remote"].as<bool>(false);
        rhs.max_connections = node["max_connections"].as<unsigned int>(256);
        if (const auto n = node["advertise"]) {
            if (!n.IsMap()) throw std::invalid_argument("device_server.advertise must be a map");
            convert<DeviceAdvertiseConfig>::decode(n, rhs.advertise);
        }
        return true;
    }
};

template<>
struct convert<S3GatewayConfig> {
    static Node encode(const S3GatewayConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["host"] = rhs.host;
        node["port"] = rhs.port;
        node["max_connections"] = rhs.max_connections;
        encodeSize(node, "max_body_size", rhs.max_body_size_bytes);
        node["require_sigv4"] = rhs.require_sigv4;
        node["allow_path_style"] = rhs.allow_path_style;
        node["allow_virtual_hosted_style"] = rhs.allow_virtual_hosted_style;
        node["default_bucket_mode"] = rhs.default_bucket_mode;
        node["default_api_exclusive"] = rhs.default_api_exclusive;
        node["default_upstream_profile"] = rhs.default_upstream_profile;
        node["reapply_upstream_profile_changes"] = rhs.reapply_upstream_profile_changes;
        node["multipart"] = rhs.multipart;
        node["synthetic_local_request_cost_usd"] = rhs.synthetic_local_request_cost_usd;
        return node;
    }

    static bool decode(const Node& node, S3GatewayConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(false);
        rhs.host = node["host"].as<std::string>("127.0.0.1");
        rhs.port = node["port"].as<uint16_t>(39000);
        rhs.max_connections = node["max_connections"].as<unsigned int>(1024);
        rhs.max_body_size_bytes = decodeSize(node, "max_body_size", S3GatewayConfig{}.max_body_size_bytes);
        rhs.require_sigv4 = node["require_sigv4"].as<bool>(true);
        rhs.allow_path_style = node["allow_path_style"].as<bool>(true);
        rhs.allow_virtual_hosted_style = node["allow_virtual_hosted_style"].as<bool>(true);
        rhs.default_bucket_mode = node["default_bucket_mode"].as<std::string>("local");
        rhs.default_api_exclusive = node["default_api_exclusive"].as<bool>(true);
        rhs.default_upstream_profile = node["default_upstream_profile"].as<std::string>("");
        rhs.reapply_upstream_profile_changes = node["reapply_upstream_profile_changes"].as<bool>(true);
        // default_remote_* are read by loadConfig as deprecated aliases of vaults.s3.*.
        if (node["multipart"]) rhs.multipart = node["multipart"].as<S3GatewayMultipartConfig>();
        if (node["synthetic_local_request_cost_usd"])
            rhs.synthetic_local_request_cost_usd = node["synthetic_local_request_cost_usd"].as<S3GatewaySyntheticLocalRequestCostConfig>();
        return true;
    }
};

static std::string to_std_string(const spdlog::string_view_t sv) { return {sv.data(), sv.size()}; }

template<>
struct convert<SubsystemLogLevelsConfig> {
    static Node encode(const SubsystemLogLevelsConfig& rhs) {
        Node node;
        node["vaulthalla"]  = to_std_string(spdlog::level::to_string_view(rhs.vaulthalla));
        node["fuse"]        = to_std_string(spdlog::level::to_string_view(rhs.fuse));
        node["filesystem"]  = to_std_string(spdlog::level::to_string_view(rhs.filesystem));
        node["crypto"]      = to_std_string(spdlog::level::to_string_view(rhs.crypto));
        node["cloud"]       = to_std_string(spdlog::level::to_string_view(rhs.cloud));
        node["auth"]        = to_std_string(spdlog::level::to_string_view(rhs.auth));
        node["websocket"]   = to_std_string(spdlog::level::to_string_view(rhs.websocket));
        node["http"]        = to_std_string(spdlog::level::to_string_view(rhs.http));
        node["shell"]       = to_std_string(spdlog::level::to_string_view(rhs.shell));
        node["db"]          = to_std_string(spdlog::level::to_string_view(rhs.db));
        node["sync"]        = to_std_string(spdlog::level::to_string_view(rhs.sync));
        node["thumb"]       = to_std_string(spdlog::level::to_string_view(rhs.thumb));
        node["storage"]     = to_std_string(spdlog::level::to_string_view(rhs.storage));
        node["types"]       = to_std_string(spdlog::level::to_string_view(rhs.types));
        node["runtime"]     = to_std_string(spdlog::level::to_string_view(rhs.runtime));
        return node;
    }

    static bool decode(const Node& node, SubsystemLogLevelsConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs = {};
        vh::config::decodeLevel(node, "vaulthalla", rhs.vaulthalla);
        vh::config::decodeLevel(node, "fuse", rhs.fuse);
        vh::config::decodeLevel(node, "filesystem", rhs.filesystem);
        vh::config::decodeLevel(node, "crypto", rhs.crypto);
        vh::config::decodeLevel(node, "cloud", rhs.cloud);
        vh::config::decodeLevel(node, "auth", rhs.auth);
        vh::config::decodeLevel(node, "websocket", rhs.websocket);
        vh::config::decodeLevel(node, "http", rhs.http);
        vh::config::decodeLevel(node, "shell", rhs.shell);
        vh::config::decodeLevel(node, "db", rhs.db);
        vh::config::decodeLevel(node, "sync", rhs.sync);
        vh::config::decodeLevel(node, "thumb", rhs.thumb);
        vh::config::decodeLevel(node, "storage", rhs.storage);
        vh::config::decodeLevel(node, "types", rhs.types);
        vh::config::decodeLevel(node, "runtime", rhs.runtime);
        return true;
    }
};

template<>
struct convert<LogLevelsConfig> {
    static Node encode(const LogLevelsConfig& rhs) {
        Node node;
        node["console_log_level"] = to_std_string(spdlog::level::to_string_view(rhs.console_log_level));
        node["file_log_level"]    = to_std_string(spdlog::level::to_string_view(rhs.file_log_level));
        node["subsystem_levels"]  = rhs.subsystem_levels;
        return node;
    }

    static bool decode(const Node& node, LogLevelsConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs = {};
        vh::config::decodeLevel(node, "console_log_level", rhs.console_log_level);
        vh::config::decodeLevel(node, "file_log_level", rhs.file_log_level);
        if (const auto levels = node["subsystem_levels"]) rhs.subsystem_levels = levels.as<SubsystemLogLevelsConfig>();
        return true;
    }
};

// LoggingConfig
template<>
struct convert<LoggingConfig> {
    static Node encode(const LoggingConfig& rhs) {
        Node node;
        node["log_levels"] = rhs.levels;
        node["file_paths"] = logFilePathsToString(rhs.file_paths);
        return node;
    }

    static bool decode(const Node& node, LoggingConfig& rhs) {
        if (!node.IsMap()) return false;
        if (node["log_levels"]) rhs.levels = node["log_levels"].as<LogLevelsConfig>();
        if (node["file_paths"]) rhs.file_paths = logFilePathsFromString(node["file_paths"].as<std::string>());
        return true;
    }
};

template<>
struct convert<ThumbnailsConfig> {
    static Node encode(const ThumbnailsConfig& rhs) {
        Node node;
        node["formats"] = rhs.formats;
        node["sizes"] = rhs.sizes;
        node["expiry_days"] = rhs.expiry_days;
        return node;
    }

    static bool decode(const Node& node, ThumbnailsConfig& rhs) {
        if (!node.IsMap()) return false;
        if (const auto n = node["formats"]) rhs.formats = n.as<std::vector<std::string>>();
        if (const auto n = node["sizes"]) rhs.sizes = n.as<std::vector<unsigned int>>();
        rhs.expiry_days = node["expiry_days"].as<unsigned int>(30);
        return true;
    }
};

template<>
struct convert<CachingConfig> {
    static Node encode(const CachingConfig& rhs) {
        Node node;
        encodeSize(node, "max_size", rhs.max_size_bytes);
        node["thumbnails"] = rhs.thumbnails;
        return node;
    }

    static bool decode(const Node& node, CachingConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.max_size_bytes = decodeSize(node, "max_size", CachingConfig{}.max_size_bytes);
        if (node["thumbnails"]) rhs.thumbnails = node["thumbnails"].as<ThumbnailsConfig>();
        return true;
    }
};

template<>
struct convert<PreviewMediaConfig> {
    static Node encode(const PreviewMediaConfig& rhs) {
        Node node;
        node["integrity"] = previewIntegrityModeToString(rhs.integrity);
        node["remote"] = previewRemoteModeToString(rhs.remote);
        node["hwaccel"] = previewHwaccelToString(rhs.hwaccel);
        node["transcode"] = previewTranscodeModeToString(rhs.transcode);
        return node;
    }

    static bool decode(const Node& node, PreviewMediaConfig& rhs) {
        if (!node.IsMap()) return false;
        const PreviewMediaConfig defaults;
        rhs.integrity = node["integrity"]
            ? previewIntegrityModeFromString(node["integrity"].as<std::string>()) : defaults.integrity;
        rhs.remote = node["remote"] ? previewRemoteModeFromString(node["remote"].as<std::string>()) : defaults.remote;
        rhs.hwaccel = node["hwaccel"] ? previewHwaccelFromString(node["hwaccel"].as<std::string>()) : defaults.hwaccel;
        rhs.transcode = node["transcode"]
            ? previewTranscodeModeFromString(node["transcode"].as<std::string>()) : defaults.transcode;
        return true;
    }
};

template<>
struct convert<PreviewDeriveConfig> {
    static Node encode(const PreviewDeriveConfig& rhs) {
        Node node;
        node["helper_dir"] = rhs.helper_dir.string();
        node["max_concurrency"] = rhs.max_concurrency;
        node["max_queue"] = rhs.max_queue;
        encodeSize(node, "max_ram", rhs.max_ram_bytes);
        node["max_cpu_seconds"] = rhs.max_cpu_seconds;
        node["wall_timeout_seconds"] = rhs.wall_timeout_seconds;
        encodeSize(node, "max_output", rhs.max_output_bytes);
        node["failure_ttl_hours"] = rhs.failure_ttl_hours;
        return node;
    }

    static bool decode(const Node& node, PreviewDeriveConfig& rhs) {
        if (!node.IsMap()) return false;
        const PreviewDeriveConfig d;
        const auto clamped = [&node](const char* key, const uint32_t fallback, const uint32_t lo, const uint32_t hi) {
            return std::clamp(node[key].as<uint32_t>(fallback), lo, hi);
        };
        rhs.helper_dir = node["helper_dir"].as<std::string>(d.helper_dir.string());
        if (rhs.helper_dir.empty()) rhs.helper_dir = d.helper_dir;
        rhs.max_concurrency = clamped("max_concurrency", d.max_concurrency, 1u, 64u);
        rhs.max_queue = clamped("max_queue", d.max_queue, 1u, 100000u);
        rhs.max_ram_bytes = std::clamp(decodeSize(node, "max_ram", d.max_ram_bytes), 256 * vh::units::kMiB, 1024 * vh::units::kGiB);
        rhs.max_cpu_seconds = clamped("max_cpu_seconds", d.max_cpu_seconds, 1u, 86400u);
        rhs.wall_timeout_seconds = clamped("wall_timeout_seconds", d.wall_timeout_seconds, 1u, 86400u);
        rhs.max_output_bytes = std::clamp(decodeSize(node, "max_output", d.max_output_bytes), vh::units::kMiB, 1024 * vh::units::kGiB);
        rhs.failure_ttl_hours = clamped("failure_ttl_hours", d.failure_ttl_hours, 0u, 24u * 365u);
        return true;
    }
};

template<>
struct convert<PreviewTextConfig> {
    static Node encode(const PreviewTextConfig& rhs) {
        Node node;
        node["max_edit_bytes"] = rhs.max_edit_bytes;
        return node;
    }

    static bool decode(const Node& node, PreviewTextConfig& rhs) {
        if (!node.IsMap()) return false;
        const PreviewTextConfig d;
        rhs.max_edit_bytes = std::clamp<uint64_t>(node["max_edit_bytes"].as<uint64_t>(d.max_edit_bytes), 1024,
                                                  256ull * 1024 * 1024);
        return true;
    }
};

template<>
struct convert<PreviewConfig> {
    static Node encode(const PreviewConfig& rhs) {
        Node node;
        node["media"] = rhs.media;
        node["derive"] = rhs.derive;
        node["text"] = rhs.text;
        node["max_render_pixels"] = rhs.max_render_pixels;
        return node;
    }

    // Every subsection and key is optional: a missing one keeps its default.
    static bool decode(const Node& node, PreviewConfig& rhs) {
        if (!node.IsMap()) return false;
        const PreviewConfig d;
        if (const auto media = node["media"]) convert<PreviewMediaConfig>::decode(media, rhs.media);
        if (const auto derive = node["derive"]) convert<PreviewDeriveConfig>::decode(derive, rhs.derive);
        if (const auto text = node["text"]) convert<PreviewTextConfig>::decode(text, rhs.text);
        rhs.max_render_pixels = std::clamp<uint64_t>(node["max_render_pixels"].as<uint64_t>(d.max_render_pixels),
                                                     1'000'000, 1'000'000'000);
        return true;
    }
};

template<>
struct convert<DatabaseConfig> {
    static Node encode(const DatabaseConfig& rhs) {
        Node node;
        node["host"] = rhs.host;
        node["port"] = rhs.port;
        node["name"] = rhs.name;
        node["user"] = rhs.user;
        node["pool_size"] = rhs.pool_size;
        return node;
    }

    static bool decode(const Node& node, DatabaseConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.host = node["host"].as<std::string>("localhost");
        rhs.port = node["port"].as<uint16_t>(5432);
        rhs.name = node["name"].as<std::string>("vaulthalla");
        rhs.user = node["user"].as<std::string>("vaulthalla");
        rhs.pool_size = node["pool_size"].as<int>(DatabaseConfig{}.pool_size);
        return true;
    }
};

// AuthConfig

template<>
struct convert<AuthConfig> {
    static Node encode(const AuthConfig& rhs) {
        Node node;
        node["access_token_expiry_minutes"] = rhs.access_token_expiry_minutes;
        node["refresh_token_expiry_days"] = rhs.refresh_token_expiry_days;
        Node webauthn;
        webauthn["rp_id"] = rhs.webauthn.rp_id;
        webauthn["rp_name"] = rhs.webauthn.rp_name;
        webauthn["origins"] = rhs.webauthn.origins;
        node["webauthn"] = webauthn;
        Node mfa;
        mfa["policy"] = rhs.mfa.policy;
        mfa["admin_webauthn_only"] = rhs.mfa.admin_webauthn_only;
        mfa["admin_device_bound_only"] = rhs.mfa.admin_device_bound_only;
        mfa["recovery_cooldown_hours"] = rhs.mfa.recovery_cooldown_hours;
        mfa["step_up_ttl_seconds"] = rhs.mfa.step_up_ttl_seconds;
        node["mfa"] = mfa;
        Node identity;
        identity["idle_seconds"] = rhs.identity_check.idle_seconds;
        identity["all_vaults"] = rhs.identity_check.all_vaults;
        node["identity_check"] = identity;
        return node;
    }

    static bool decode(const Node& node, AuthConfig& rhs) {
        if (!node.IsMap()) return false;
        // access_token_expiry_minutes is the shipped key; this decoder used to read only token_expiry_minutes (#320), the
        // spelling a console save wrote, so both exist in installed config.yaml files. The shipped key wins.
        if (node["access_token_expiry_minutes"])
            rhs.access_token_expiry_minutes = node["access_token_expiry_minutes"].as<int>(60);
        else
            rhs.access_token_expiry_minutes = node["token_expiry_minutes"].as<int>(60);
        rhs.refresh_token_expiry_days = node["refresh_token_expiry_days"].as<int>(7);
        // auth.webauthn (#355): validated by loadConfig (validateWebAuthn), which refuses to start on a bad value.
        if (const auto w = node["webauthn"]) {
            if (!w.IsMap()) throw std::invalid_argument("auth.webauthn must be a map of rp_id, rp_name and origins");
            const WebAuthnConfig d;
            rhs.webauthn.rp_id = w["rp_id"] ? w["rp_id"].as<std::string>() : d.rp_id;
            rhs.webauthn.rp_name = w["rp_name"] ? w["rp_name"].as<std::string>() : d.rp_name;
            rhs.webauthn.origins = d.origins;
            if (const auto o = w["origins"]; o && !o.IsNull()) {
                if (!o.IsSequence()) throw std::invalid_argument("auth.webauthn.origins must be a list of origins");
                rhs.webauthn.origins = o.as<std::vector<std::string>>();
            }
        }
        // auth.mfa (#359, #360): validated by loadConfig (validateAuth). A key left out keeps its default, so an
        // upgraded config.yaml without auth.mfa.policy runs `admins` (D2).
        if (const auto m = node["mfa"]) {
            if (!m.IsMap()) throw std::invalid_argument("auth.mfa must be a map (policy, step_up_ttl_seconds, ...)");
            const MfaConfig d;
            rhs.mfa.policy = m["policy"] ? m["policy"].as<std::string>() : d.policy;
            rhs.mfa.admin_webauthn_only = m["admin_webauthn_only"] ? m["admin_webauthn_only"].as<bool>()
                                                                   : d.admin_webauthn_only;
            rhs.mfa.admin_device_bound_only = m["admin_device_bound_only"] ? m["admin_device_bound_only"].as<bool>()
                                                                           : d.admin_device_bound_only;
            rhs.mfa.recovery_cooldown_hours = m["recovery_cooldown_hours"]
                                                  ? m["recovery_cooldown_hours"].as<unsigned int>()
                                                  : d.recovery_cooldown_hours;
            rhs.mfa.step_up_ttl_seconds = m["step_up_ttl_seconds"] ? m["step_up_ttl_seconds"].as<unsigned int>()
                                                                   : d.step_up_ttl_seconds;
        }
        // auth.identity_check (design/core/identity-gates.md): validated by loadConfig (validateAuth). Absent: off.
        if (const auto i = node["identity_check"]) {
            if (!i.IsMap()) throw std::invalid_argument("auth.identity_check must be a map (idle_seconds, all_vaults)");
            const IdentityCheckConfig d;
            rhs.identity_check.idle_seconds = i["idle_seconds"] ? i["idle_seconds"].as<unsigned int>() : d.idle_seconds;
            rhs.identity_check.all_vaults = i["all_vaults"] ? i["all_vaults"].as<bool>() : d.all_vaults;
        }
        return true;
    }
};

// SyncConfig
template<>
struct convert<SyncConfig> {
    static Node encode(const SyncConfig& rhs) {
        Node node;
        node["event_audit_retention_days"] = rhs.event_audit_retention_days;
        node["event_audit_max_entries"] = rhs.event_audit_max_entries;
        node["worker_threads"] = rhs.worker_threads;
        node["max_concurrent_passes"] = rhs.max_concurrent_passes;
        node["replicas"]["experimental"] = rhs.replicas.experimental;
        return node;
    }

    static bool decode(const Node& node, SyncConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.event_audit_retention_days = std::max(static_cast<uint32_t>(7), node["event_audit_retention_days"].as<uint32_t>(30));
        rhs.event_audit_max_entries = std::max(static_cast<uint32_t>(1000), node["event_audit_max_entries"].as<uint32_t>(SyncConfig{}.event_audit_max_entries));
        rhs.worker_threads = node["worker_threads"].as<uint32_t>(SyncConfig{}.worker_threads);
        rhs.max_concurrent_passes = node["max_concurrent_passes"].as<uint32_t>(SyncConfig{}.max_concurrent_passes);
        if (const auto replicas = node["replicas"]; replicas && replicas.IsMap())
            rhs.replicas.experimental = replicas["experimental"].as<bool>(false);
        return true;
    }
};

template<>
struct convert<StorageRatesApiConfig> {
    static Node encode(const StorageRatesApiConfig& rhs) {
        Node node;
        node["base_url"] = rhs.base_url;
        node["timeout_ms"] = rhs.timeout_ms;
        node["signature_public_key_path"] = rhs.signature_public_key_path
            ? Node(rhs.signature_public_key_path->string())
            : Node(NodeType::Null);
        node["fallback_artifact_base_urls"] = rhs.fallback_artifact_base_urls;
        return node;
    }

    static bool decode(const Node& node, StorageRatesApiConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.base_url = node["base_url"].as<std::string>("https://storage-rates-api.vaulthalla.cloud");
        rhs.timeout_ms = std::max(static_cast<uint32_t>(100), node["timeout_ms"].as<uint32_t>(5000));
        if (node["signature_public_key_path"] && !node["signature_public_key_path"].IsNull())
            rhs.signature_public_key_path = node["signature_public_key_path"].as<std::filesystem::path>();
        else
            rhs.signature_public_key_path.reset();
        rhs.fallback_artifact_base_urls = node["fallback_artifact_base_urls"].as<std::vector<std::string>>(std::vector<std::string>{});
        return true;
    }
};

template<>
struct convert<DiscoveryConfig> {
    static Node encode(const DiscoveryConfig& rhs) {
        Node node;
        node["max_hops"] = rhs.max_hops;
        node["accept_max_hops"] = rhs.accept_max_hops;
        node["price_autodiscovery"] = rhs.price_autodiscovery;
        node["price_max_hops"] = rhs.price_max_hops;
        node["price_pair_max_hops"] = rhs.price_pair_max_hops;
        return node;
    }

    static bool decode(const Node& node, DiscoveryConfig& rhs) {
        if (!node.IsMap()) return false;
        const auto limit = [&](const char* key, uint32_t fallback) {
            if (!node[key]) return fallback;
            const auto n = node[key].as<int64_t>();
            if (n < 0 || n > DiscoveryConfig::kMaxHops)
                throw std::invalid_argument(std::string("discovery.") + key + " must be 0..16");
            return static_cast<uint32_t>(n);
        };
        rhs = {limit("max_hops", rhs.max_hops), limit("accept_max_hops", rhs.accept_max_hops),
               node["price_autodiscovery"] ? node["price_autodiscovery"].as<bool>() : rhs.price_autodiscovery,
               limit("price_max_hops", rhs.price_max_hops), limit("price_pair_max_hops", rhs.price_pair_max_hops)};
        return true;
    }
};

template<>
struct convert<PricingConfig> {
    static Node encode(const PricingConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["source_policy"] = rhs.source_policy == PricingSourcePolicy::Undecided
            ? Node(NodeType::Null)
            : Node(pricingSourcePolicyToString(rhs.source_policy));
        node["storage_rates_api"] = rhs.storage_rates_api;
        return node;
    }

    static bool decode(const Node& node, PricingConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        // Unset (absent or empty) is undecided: the state of every install until the operator chooses.
        rhs.source_policy = node["source_policy"] && !node["source_policy"].IsNull()
            ? pricingSourcePolicyFromString(node["source_policy"].as<std::string>())
            : PricingSourcePolicy::Undecided;
        if (node["storage_rates_api"]) rhs.storage_rates_api = node["storage_rates_api"].as<StorageRatesApiConfig>();
        return true;
    }
};

template<>
struct convert<DBSweeperConfig> {
    static Node encode(const DBSweeperConfig& rhs) {
        Node node;
        node["sweep_interval_minutes"] = rhs.sweep_interval_minutes;
        return node;
    }

    static bool decode(const Node& node, DBSweeperConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.sweep_interval_minutes = std::max(10, node["sweep_interval_minutes"].as<int>(60));
        return true;
    }
};

template<>
struct convert<ConnectionLifecycleManagerConfig> {
    static Node encode(const ConnectionLifecycleManagerConfig& rhs) {
        Node node;
        node["idle_timeout_minutes"] = rhs.idle_timeout_minutes;
        node["unauthenticated_timeout_seconds"] = rhs.unauthenticated_timeout_seconds;
        node["sweep_interval_seconds"] = rhs.sweep_interval_seconds;
        return node;
    }

    static bool decode(const Node& node, ConnectionLifecycleManagerConfig& rhs) {
        if (!node.IsMap()) return false;
        // 0 turns idle sign-out off (#319); otherwise at least a minute.
        const int idle = node["idle_timeout_minutes"].as<int>(30);
        rhs.idle_timeout_minutes = idle <= 0 ? 0 : static_cast<uint32_t>(idle);
        rhs.unauthenticated_timeout_seconds = std::max(30, node["unauthenticated_timeout_seconds"].as<int>(60));
        rhs.sweep_interval_seconds = std::max(15, node["sweep_interval_seconds"].as<int>(60));
        return true;
    }
};

template<>
struct convert<StatsSnapshotsConfig> {
    static Node encode(const StatsSnapshotsConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["runtime_interval_seconds"] = rhs.runtime_interval_seconds;
        node["gauge_observation_interval_seconds"] = rhs.gauge_observation_interval_seconds;
        node["vault_interval_seconds"] = rhs.vault_interval_seconds;
        node["retention_days"] = rhs.retention_days;
        node["rollup_5m_retention_days"] = rhs.rollup_5m_retention_days;
        node["rollup_1h_retention_days"] = rhs.rollup_1h_retention_days;
        return node;
    }

    static bool decode(const Node& node, StatsSnapshotsConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.runtime_interval_seconds = 60;
        rhs.gauge_observation_interval_seconds = std::clamp(
            node["gauge_observation_interval_seconds"].as<uint32_t>(3),
            static_cast<uint32_t>(1),
            static_cast<uint32_t>(60)
        );
        rhs.vault_interval_seconds = std::max(static_cast<uint32_t>(300), node["vault_interval_seconds"].as<uint32_t>(3600));
        rhs.retention_days = std::max(static_cast<uint32_t>(1), node["retention_days"].as<uint32_t>(30));
        rhs.rollup_5m_retention_days =
            std::max(static_cast<uint32_t>(1), node["rollup_5m_retention_days"].as<uint32_t>(30));
        rhs.rollup_1h_retention_days =
            std::max(rhs.rollup_5m_retention_days, node["rollup_1h_retention_days"].as<uint32_t>(365));
        return true;
    }
};

template<>
struct convert<ServicesConfig> {
    static Node encode(const ServicesConfig& rhs) {
        Node node;
        node["db_sweeper"] = rhs.db_sweeper;
        node["connection_lifecycle_manager"] = rhs.connection_lifecycle_manager;
        return node;
    }

    static bool decode(const Node& node, ServicesConfig& rhs) {
        if (!node.IsMap()) return false;
        if (node["db_sweeper"]) rhs.db_sweeper = node["db_sweeper"].as<DBSweeperConfig>();
        if (const auto connections = node["connection_lifecycle_manager"])
            rhs.connection_lifecycle_manager = connections.as<ConnectionLifecycleManagerConfig>();
        return true;
    }
};

template<>
struct convert<SharingConfig> {
    static Node encode(const SharingConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["enable_anonymous"] = rhs.enable_anonymous;
        node["enable_email_validated"] = rhs.enable_email_validated;
        node["public_urls"] = rhs.public_urls;
        node["enable_max_share_bandwidth"] = rhs.enable_max_share_bandwidth;
        node["max_share_bandwidth_period"] = rhs.max_share_bandwidth_period;
        encodeSize(node, "max_share_bandwidth_volume", rhs.max_share_bandwidth_volume_bytes);
        return node;
    }

    static bool decode(const Node& node, SharingConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.enable_anonymous = node["enable_anonymous"].as<bool>(true);
        // enable_public_links is the pre-#164 name of enable_email_validated; the new key wins when both are set.
        if (node["enable_email_validated"]) rhs.enable_email_validated = node["enable_email_validated"].as<bool>();
        else rhs.enable_email_validated = node["enable_public_links"].as<bool>(true);
        // One address may stand there without the dash of a list. loadConfig checks them.
        const auto urls = node["public_urls"];
        rhs.public_urls = !urls || urls.IsNull() ? std::vector<std::string>{}
                          : urls.IsScalar()      ? std::vector{urls.as<std::string>()}
                                                 : urls.as<std::vector<std::string>>();
        const SharingConfig defaults;
        rhs.enable_max_share_bandwidth = node["enable_max_share_bandwidth"].as<bool>(defaults.enable_max_share_bandwidth);
        rhs.max_share_bandwidth_period = node["max_share_bandwidth_period"].as<std::string>(defaults.max_share_bandwidth_period);
        rhs.max_share_bandwidth_volume_bytes = decodeSize(node, "max_share_bandwidth_volume", defaults.max_share_bandwidth_volume_bytes);
        return true;
    }
};

template<>
struct convert<DiskConfig> {
    static Node encode(const DiskConfig& rhs) {
        Node node;
        node["keep_free"] = rhs.keep_free ? diskShareToString(*rhs.keep_free) : std::string("auto");
        return node;
    }

    static bool decode(const Node& node, DiskConfig& rhs) {
        if (!node.IsMap()) return false;
        if (node["keep_free"]) {
            const auto text = node["keep_free"].as<std::string>();
            rhs.keep_free = text == "auto" ? std::nullopt : std::make_optional(parseDiskShare(text));
        }
        return true;
    }
};

template<>
struct convert<FixesConfig> {
    static Node encode(const FixesConfig& rhs) {
        Node node, rules;
        node["automatic"] = rhs.automatic;
        rules["outage_cleared"] = rhs.rules.outage_cleared;
        rules["sign_in_again"] = rhs.rules.sign_in_again;
        rules["plan_again"] = rhs.rules.plan_again;
        rules["use_region"] = rhs.rules.use_region;
        rules["restart_sync"] = rhs.rules.restart_sync;
        node["rules"] = rules;
        return node;
    }

    static bool decode(const Node& node, FixesConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.automatic = node["automatic"].as<bool>(rhs.automatic);
        if (const auto rules = node["rules"]; rules && rules.IsMap()) {
            rhs.rules.outage_cleared = rules["outage_cleared"].as<bool>(rhs.rules.outage_cleared);
            rhs.rules.sign_in_again = rules["sign_in_again"].as<bool>(rhs.rules.sign_in_again);
            rhs.rules.plan_again = rules["plan_again"].as<bool>(rhs.rules.plan_again);
            rhs.rules.use_region = rules["use_region"].as<bool>(rhs.rules.use_region);
            rhs.rules.restart_sync = rules["restart_sync"].as<bool>(rhs.rules.restart_sync);
        }
        return true;
    }
};

template<>
struct convert<TrashConfig> {
    static Node encode(const TrashConfig& rhs) {
        Node node;
        node["keep"] = keepTimeToString(rhs.keep);
        node["max_size"] = diskShareToString(rhs.max_size);
        node["low_space"] = diskShareToString(rhs.low_space);
        return node;
    }

    static bool decode(const Node& node, TrashConfig& rhs) {
        if (!node.IsMap()) return false;
        if (node["keep"]) rhs.keep = parseKeepTime(node["keep"].as<std::string>());
        if (node["max_size"]) rhs.max_size = parseDiskShare(node["max_size"].as<std::string>());
        if (node["low_space"]) rhs.low_space = parseDiskShare(node["low_space"].as<std::string>());
        return true;
    }
};

template<>
struct convert<LockboxConfig> {
    static Node encode(const LockboxConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["default_expiry_days"] = rhs.default_expiry_days;
        node["max_expiry_days"] = rhs.max_expiry_days;
        node["sealed_retention_days"] = rhs.sealed_retention_days;
        node["max_active_per_user"] = rhs.max_active_per_user;
        return node;
    }

    static bool decode(const Node& node, LockboxConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.default_expiry_days = node["default_expiry_days"].as<unsigned int>(7);
        rhs.max_expiry_days = node["max_expiry_days"].as<unsigned int>(30);
        rhs.sealed_retention_days = node["sealed_retention_days"].as<unsigned int>(7);
        rhs.max_active_per_user = node["max_active_per_user"].as<unsigned int>(100);
        return true;
    }
};

template<>
struct convert<VaultsS3Config> {
    static Node encode(const VaultsS3Config& rhs) {
        Node node;
        node["default_remote_sync_strategy"] = rhs.default_remote_sync_strategy;
        node["default_remote_conflict_policy"] = rhs.default_remote_conflict_policy;
        node["tpm_retention_window"] = durationToString(rhs.tpm_retention_window);
        return node;
    }

    static bool decode(const Node& node, VaultsS3Config& rhs) {
        if (!node.IsMap()) return false;
        rhs.default_remote_sync_strategy = node["default_remote_sync_strategy"].as<std::string>(rhs.default_remote_sync_strategy);
        rhs.default_remote_conflict_policy =
            node["default_remote_conflict_policy"].as<std::string>(rhs.default_remote_conflict_policy);
        if (node["tpm_retention_window"]) rhs.tpm_retention_window = parseDuration(node["tpm_retention_window"].as<std::string>());
        return true;
    }
};

template<>
struct convert<VaultsFormatConversionConfig> {
    static Node encode(const VaultsFormatConversionConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["max_mib_per_second"] = rhs.max_mib_per_second;
        node["max_cpu_percent"] = rhs.max_cpu_percent;
        node["pass_interval"] = durationToString(rhs.pass_interval);
        return node;
    }

    static bool decode(const Node& node, VaultsFormatConversionConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(rhs.enabled);
        rhs.max_mib_per_second = node["max_mib_per_second"].as<uint32_t>(rhs.max_mib_per_second);
        rhs.max_cpu_percent = node["max_cpu_percent"].as<uint32_t>(rhs.max_cpu_percent);
        if (rhs.max_cpu_percent < 1 || rhs.max_cpu_percent > 100)
            throw std::invalid_argument("vaults.format_conversion.max_cpu_percent must be 1..100");
        if (node["pass_interval"]) rhs.pass_interval = parseDuration(node["pass_interval"].as<std::string>());
        if (rhs.pass_interval < std::chrono::seconds(1))
            throw std::invalid_argument("vaults.format_conversion.pass_interval must be at least 1s");
        return true;
    }
};

template<>
struct convert<VaultsLayoutMigrationConfig> {
    static Node encode(const VaultsLayoutMigrationConfig& rhs) {
        Node node;
        node["cleanup_wait_days"] = rhs.cleanup_wait_days;
        return node;
    }

    static bool decode(const Node& node, VaultsLayoutMigrationConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.cleanup_wait_days = node["cleanup_wait_days"].as<uint32_t>(rhs.cleanup_wait_days);
        if (rhs.cleanup_wait_days < 1 || rhs.cleanup_wait_days > 365)
            throw std::invalid_argument("vaults.layout_migration.cleanup_wait_days must be 1..365");
        return true;
    }
};

template<>
struct convert<VaultsRemoteAttachConfig> {
    static Node encode(const VaultsRemoteAttachConfig& rhs) {
        Node node;
        node["max_passes"] = rhs.max_passes;
        return node;
    }

    static bool decode(const Node& node, VaultsRemoteAttachConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.max_passes = node["max_passes"].as<uint32_t>(rhs.max_passes);
        if (rhs.max_passes < 1 || rhs.max_passes > 20)
            throw std::invalid_argument("vaults.remote_attach.max_passes must be 1..20");
        return true;
    }
};

template<>
struct convert<VaultsReadGrantsConfig> {
    static Node encode(const VaultsReadGrantsConfig& rhs) {
        Node node;
        node["max_per_vault"] = rhs.max_per_vault;
        node["gateway_endpoint"] = rhs.gateway_endpoint;
        return node;
    }

    static bool decode(const Node& node, VaultsReadGrantsConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.max_per_vault = node["max_per_vault"].as<uint32_t>(rhs.max_per_vault);
        if (rhs.max_per_vault < 1 || rhs.max_per_vault > 32)
            throw std::invalid_argument("vaults.read_grants.max_per_vault must be 1..32");
        rhs.gateway_endpoint = node["gateway_endpoint"].as<std::string>(rhs.gateway_endpoint);
        if (!rhs.gateway_endpoint.empty() && !rhs.gateway_endpoint.starts_with("https://") &&
            !rhs.gateway_endpoint.starts_with("http://"))
            throw std::invalid_argument("vaults.read_grants.gateway_endpoint must be an http:// or https:// URL");
        return true;
    }
};

template<>
struct convert<VaultsOpaqueConfig> {
    static Node encode(const VaultsOpaqueConfig& rhs) {
        Node node;
        node["max_retained_generations"] = rhs.max_retained_generations;
        node["retained_generations"] = rhs.retained_generations;
        return node;
    }

    static bool decode(const Node& node, VaultsOpaqueConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.max_retained_generations = node["max_retained_generations"].as<uint32_t>(rhs.max_retained_generations);
        if (rhs.max_retained_generations < 1 || rhs.max_retained_generations > 1000)
            throw std::invalid_argument("vaults.opaque.max_retained_generations must be 1..1000");
        rhs.retained_generations = node["retained_generations"].as<uint32_t>(rhs.retained_generations);
        if (rhs.retained_generations < 1 || rhs.retained_generations > 1000)
            throw std::invalid_argument("vaults.opaque.retained_generations must be 1..1000");
        return true;
    }
};

template<>
struct convert<VaultsSmartVersioningConfig> {
    static Node encode(const VaultsSmartVersioningConfig& rhs) {
        Node node;
        node["limit_gb"] = rhs.limit_gb;
        return node;
    }

    static bool decode(const Node& node, VaultsSmartVersioningConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.limit_gb = node["limit_gb"].as<double>(rhs.limit_gb);
        requireSmartVersioningLimit(rhs.limit_gb);
        return true;
    }
};

template<>
struct convert<VaultsConfig> {
    static Node encode(const VaultsConfig& rhs) {
        Node node;
        node["retention_window"] = durationToString(rhs.retention_window);
        node["tpm_retention_window"] = durationToString(rhs.tpm_retention_window);
        node["s3"] = rhs.s3;
        node["format_conversion"] = rhs.format_conversion;
        node["layout_migration"] = rhs.layout_migration;
        node["remote_attach"] = rhs.remote_attach;
        node["read_grants"] = rhs.read_grants;
        node["opaque"] = rhs.opaque;
        node["smart_versioning"] = rhs.smart_versioning;
        return node;
    }

    static bool decode(const Node& node, VaultsConfig& rhs) {
        if (!node.IsMap()) return false;
        if (node["retention_window"]) rhs.retention_window = parseDuration(node["retention_window"].as<std::string>());
        if (node["tpm_retention_window"]) rhs.tpm_retention_window = parseDuration(node["tpm_retention_window"].as<std::string>());
        if (node["s3"]) YAML::convert<VaultsS3Config>::decode(node["s3"], rhs.s3);
        if (node["format_conversion"])
            YAML::convert<VaultsFormatConversionConfig>::decode(node["format_conversion"], rhs.format_conversion);
        if (node["layout_migration"])
            YAML::convert<VaultsLayoutMigrationConfig>::decode(node["layout_migration"], rhs.layout_migration);
        if (node["remote_attach"])
            YAML::convert<VaultsRemoteAttachConfig>::decode(node["remote_attach"], rhs.remote_attach);
        if (node["read_grants"]) YAML::convert<VaultsReadGrantsConfig>::decode(node["read_grants"], rhs.read_grants);
        if (node["opaque"]) YAML::convert<VaultsOpaqueConfig>::decode(node["opaque"], rhs.opaque);
        if (node["smart_versioning"])
            YAML::convert<VaultsSmartVersioningConfig>::decode(node["smart_versioning"], rhs.smart_versioning);
        return true;
    }
};

template<>
struct convert<ResendEmailConfig> {
    static Node encode(const ResendEmailConfig& rhs) {
        Node node;
        node["endpoint"] = rhs.endpoint;
        return node;
    }

    static bool decode(const Node& node, ResendEmailConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.endpoint = node["endpoint"].as<std::string>("https://api.resend.com/emails");
        return true;
    }
};

template<>
struct convert<SesEmailConfig> {
    static Node encode(const SesEmailConfig& rhs) {
        Node node;
        node["region"] = rhs.region;
        node["endpoint"] = rhs.endpoint ? Node(*rhs.endpoint) : Node(NodeType::Null);
        node["auth"] = std::string(vh::aws::to_string(rhs.auth));
        if (rhs.roles_anywhere) {
            const auto& ra = *rhs.roles_anywhere;
            Node r;
            r["trust_anchor_arn"] = ra.trust_anchor_arn;
            r["profile_arn"] = ra.profile_arn;
            r["role_arn"] = ra.role_arn;
            if (ra.duration_seconds) r["duration_seconds"] = *ra.duration_seconds;
            r["certificate_source"] = std::string(vh::aws::to_string(ra.source));
            if (!ra.certificate_path.empty()) r["certificate_path"] = ra.certificate_path;
            if (!ra.private_key_path.empty()) r["private_key_path"] = ra.private_key_path;
            if (!ra.chain_path.empty()) r["chain_path"] = ra.chain_path;
            node["roles_anywhere"] = r;
        }
        return node;
    }

    static bool decode(const Node& node, SesEmailConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.auth = vh::aws::authModeFromString(node["auth"].as<std::string>("access_key"));
        rhs.roles_anywhere.reset();
        if (const auto r = node["roles_anywhere"]; r && r.IsMap()) {
            vh::aws::RolesAnywhere ra;
            ra.trust_anchor_arn = r["trust_anchor_arn"].as<std::string>("");
            ra.profile_arn = r["profile_arn"].as<std::string>("");
            ra.role_arn = r["role_arn"].as<std::string>("");
            if (r["duration_seconds"] && !r["duration_seconds"].IsNull())
                ra.duration_seconds = r["duration_seconds"].as<uint32_t>();
            ra.source = vh::aws::certificateSourceFromString(r["certificate_source"].as<std::string>("managed"));
            ra.certificate_path = r["certificate_path"].as<std::string>("");
            ra.private_key_path = r["private_key_path"].as<std::string>("");
            ra.chain_path = r["chain_path"].as<std::string>("");
            rhs.roles_anywhere = std::move(ra);
        }
        rhs.region = node["region"].as<std::string>("us-east-1");
        if (node["endpoint"] && !node["endpoint"].IsNull())
            rhs.endpoint = node["endpoint"].as<std::string>();
        else
            rhs.endpoint.reset();
        return true;
    }
};

template<>
struct convert<EmailConfig> {
    static Node encode(const EmailConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["provider"] = emailProviderKindToString(rhs.provider);
        node["from"] = untold(rhs.from);
        node["reply_to"] = untold(rhs.reply_to ? Node(*rhs.reply_to) : Node(NodeType::Null));
        node["base_url"] = rhs.base_url ? Node(*rhs.base_url) : Node(NodeType::Null);
        node["resend"] = rhs.resend;
        node["ses"] = rhs.ses;
        return node;
    }

    static bool decode(const Node& node, EmailConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(false);
        rhs.provider = emailProviderKindFromString(node["provider"].as<std::string>("none"));
        rhs.from = node["from"].as<std::string>("Vaulthalla <ops@example.com>");

        if (node["reply_to"] && !node["reply_to"].IsNull())
            rhs.reply_to = node["reply_to"].as<std::string>();
        else
            rhs.reply_to.reset();

        if (node["base_url"] && !node["base_url"].IsNull())
            rhs.base_url = node["base_url"].as<std::string>();
        else
            rhs.base_url.reset();

        if (node["resend"]) rhs.resend = node["resend"].as<ResendEmailConfig>();
        if (node["ses"]) rhs.ses = node["ses"].as<SesEmailConfig>();
        return true;
    }
};

template<>
struct convert<OperatorEmailRecipientsConfig> {
    static Node encode(const OperatorEmailRecipientsConfig& rhs) {
        Node node;
        node["alerts"] = untold(rhs.alerts);
        node["weekly"] = untold(rhs.weekly);
        node["security"] = untold(rhs.security);
        return node;
    }

    static bool decode(const Node& node, OperatorEmailRecipientsConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.alerts = node["alerts"].as<std::vector<std::string>>(std::vector<std::string>{});
        rhs.weekly = node["weekly"].as<std::vector<std::string>>(std::vector<std::string>{});
        rhs.security = node["security"].as<std::vector<std::string>>(std::vector<std::string>{});
        return true;
    }
};

template<>
struct convert<OperatorEmailAlertingConfig> {
    static Node encode(const OperatorEmailAlertingConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["min_severity"] = rhs.min_severity;
        node["dedupe_window_minutes"] = rhs.dedupe_window_minutes;
        node["repeat_after_hours"] = rhs.repeat_after_hours;
        node["send_recovery"] = rhs.send_recovery;
        node["health_poll_seconds"] = rhs.health_poll_seconds;
        return node;
    }

    static bool decode(const Node& node, OperatorEmailAlertingConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.min_severity = node["min_severity"].as<std::string>("warning");
        rhs.dedupe_window_minutes = std::max(static_cast<uint32_t>(1), node["dedupe_window_minutes"].as<uint32_t>(60));
        rhs.repeat_after_hours = std::max(static_cast<uint32_t>(1), node["repeat_after_hours"].as<uint32_t>(24));
        rhs.send_recovery = node["send_recovery"].as<bool>(true);
        rhs.health_poll_seconds = std::max(static_cast<uint32_t>(15), node["health_poll_seconds"].as<uint32_t>(60));
        return true;
    }
};

template<>
struct convert<OperatorEmailDigestConfig> {
    static Node encode(const OperatorEmailDigestConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["weekday"] = rhs.weekday;
        node["hour_local"] = rhs.hour_local;
        node["timezone"] = rhs.timezone;
        return node;
    }

    static bool decode(const Node& node, OperatorEmailDigestConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.weekday = node["weekday"].as<std::string>("monday");
        rhs.hour_local = std::min(static_cast<uint32_t>(23), node["hour_local"].as<uint32_t>(8));
        rhs.timezone = node["timezone"].as<std::string>("UTC");
        return true;
    }
};

template<>
struct convert<OperatorEmailSecurityAlertsConfig> {
    static Node encode(const OperatorEmailSecurityAlertsConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["admin_role_changes"] = rhs.admin_role_changes;
        return node;
    }

    static bool decode(const Node& node, OperatorEmailSecurityAlertsConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        rhs.admin_role_changes = node["admin_role_changes"].as<bool>(true);
        return true;
    }
};

template<>
struct convert<OperatorEmailsConfig> {
    static Node encode(const OperatorEmailsConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        node["recipients"] = rhs.recipients;
        node["alerting"] = rhs.alerting;
        node["weekly_digest"] = rhs.weekly_digest;
        node["security_alerts"] = rhs.security_alerts;
        return node;
    }

    static bool decode(const Node& node, OperatorEmailsConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.enabled = node["enabled"].as<bool>(true);
        if (node["recipients"]) rhs.recipients = node["recipients"].as<OperatorEmailRecipientsConfig>();
        if (node["alerting"]) rhs.alerting = node["alerting"].as<OperatorEmailAlertingConfig>();
        if (node["weekly_digest"]) rhs.weekly_digest = node["weekly_digest"].as<OperatorEmailDigestConfig>();
        if (node["security_alerts"]) rhs.security_alerts = node["security_alerts"].as<OperatorEmailSecurityAlertsConfig>();
        return true;
    }
};

template<>
struct convert<AuditLogConfig> {
    static Node encode(const AuditLogConfig& rhs) {
        Node node;
        node["retention_days"] = rhs.retention_days.count();
        encodeSize(node, "rotate_size", rhs.rotate_size_bytes);
        node["rotate_interval"] = hoursToDayOrHourStr(rhs.rotate_interval);
        node["compression"] = compressionToString(rhs.compression);
        encodeSize(node, "max_total_size", rhs.max_total_size_bytes);
        node["strict_retention"] = rhs.strict_retention;
        return node;
    }

    static bool decode(const Node& node, AuditLogConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.retention_days = std::chrono::days(node["retention_days"].as<unsigned int>(30));
        const auto size = [&node](const char* key, const char* old, const uint64_t fallback) {
            return node[old] && !node[key] ? parseOldSize(node[old].as<std::string>()) : decodeSize(node, key, fallback);
        };
        rhs.rotate_size_bytes = size("rotate_size", "rotate_max_size", AuditLogConfig{}.rotate_size_bytes);
        rhs.rotate_interval = parseHoursFromDayOrHour(node["rotate_interval"].as<std::string>("24h"));
        rhs.compression = parseCompression(node["compression"].as<std::string>("zstd"));
        rhs.max_total_size_bytes = size("max_total_size", "max_retained_logs_size", AuditLogConfig{}.max_total_size_bytes);
        rhs.strict_retention = node["strict_retention"].as<bool>(false);
        return true;
    }
};

template<>
struct convert<EncryptionWaiverConfig> {
    static Node encode(const EncryptionWaiverConfig& rhs) {
        Node node;
        node["retention_days"] = rhs.retention_days.count();
        return node;
    }

    static bool decode(const Node& node, EncryptionWaiverConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.retention_days = std::chrono::days(node["retention_days"].as<unsigned int>(180));
        return true;
    }
};

template<>
struct convert<FilesTrashedConfig> {
    static Node encode(const FilesTrashedConfig& rhs) {
        Node node;
        node["retention_days"] = rhs.retention_days.count();
        return node;
    }

    static bool decode(const Node& node, FilesTrashedConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.retention_days = std::chrono::days(node["retention_days"].as<unsigned int>(60));
        return true;
    }
};

template<>
struct convert<AuditTrailConfig> {
    static Node encode(const AuditTrailConfig& rhs) {
        Node node;
        node["retention_days"] = rhs.retention_days.count();
        node["head_interval_minutes"] = rhs.head_interval_minutes;
        node["syslog"] = rhs.syslog;
        node["syslog_facility"] = rhs.syslog_facility;
        return node;
    }

    static bool decode(const Node& node, AuditTrailConfig& rhs) {
        if (!node.IsMap()) return false;
        const AuditTrailConfig defaults;
        rhs.retention_days = std::chrono::days(node["retention_days"].as<unsigned int>(
            static_cast<unsigned int>(defaults.retention_days.count())));
        rhs.head_interval_minutes = node["head_interval_minutes"].as<unsigned int>(defaults.head_interval_minutes);
        rhs.syslog = node["syslog"].as<bool>(defaults.syslog);
        rhs.syslog_facility = node["syslog_facility"].as<std::string>(defaults.syslog_facility);
        return true;
    }
};

template<>
struct convert<AuditConfig> {
    static Node encode(const AuditConfig& rhs) {
        Node node;
        node["audit_log"] = rhs.audit_log;
        node["trail"] = rhs.trail;
        node["encryption_waivers"] = rhs.encryption_waivers;
        node["files_trashed"] = rhs.files_trashed;
        return node;
    }

    static bool decode(const Node& node, AuditConfig& rhs) {
        if (!node.IsMap()) return false;
        if (node["audit_log"]) rhs.audit_log = node["audit_log"].as<AuditLogConfig>();
        if (node["trail"]) YAML::convert<AuditTrailConfig>::decode(node["trail"], rhs.trail);
        if (node["encryption_waivers"]) rhs.encryption_waivers = node["encryption_waivers"].as<EncryptionWaiverConfig>();
        if (node["files_trashed"]) rhs.files_trashed = node["files_trashed"].as<FilesTrashedConfig>();
        return true;
    }
};

template<>
struct convert<MountConfig> {
    static bool decode(const Node& node, MountConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.mode = node["mode"].as<std::string>("");
        return true;
    }
};

template<>
struct convert<TransferHttpConfig> {
    static Node encode(const TransferHttpConfig& rhs) {
        Node node;
        node["max_part_bytes"] = rhs.max_part_bytes;
        return node;
    }

    static bool decode(const Node& node, TransferHttpConfig& rhs) {
        if (!node.IsMap()) return false;
        rhs.max_part_bytes = node["max_part_bytes"].as<uint64_t>(TransferHttpConfig{}.max_part_bytes);
        return true;
    }
};

// Every key is optional (a missing one keeps its default); out-of-range values are refused by loadConfig
// (validateTransfer), never clamped.
template<>
struct convert<TransferConfig> {
    static Node encode(const TransferConfig& rhs) {
        Node node;
        node["part_default_bytes"] = rhs.part_default_bytes;
        node["part_min_bytes"] = rhs.part_min_bytes;
        node["max_part_bytes"] = rhs.max_part_bytes;
        node["max_parts_in_flight"] = rhs.max_parts_in_flight;
        node["max_file_bytes"] = rhs.max_file_bytes;
        node["max_session_files"] = rhs.max_session_files;
        node["commit_workers"] = rhs.commit_workers;
        node["session_idle_ttl_hours"] = rhs.session_idle_ttl_hours;
        node["session_max_age_hours"] = rhs.session_max_age_hours;
        node["http"] = rhs.http;
        return node;
    }

    static bool decode(const Node& node, TransferConfig& rhs) {
        if (!node.IsMap()) return false;
        const TransferConfig d;
        rhs.part_default_bytes = node["part_default_bytes"].as<uint64_t>(d.part_default_bytes);
        rhs.part_min_bytes = node["part_min_bytes"].as<uint64_t>(d.part_min_bytes);
        rhs.max_part_bytes = node["max_part_bytes"].as<uint64_t>(d.max_part_bytes);
        rhs.max_parts_in_flight = node["max_parts_in_flight"].as<uint32_t>(d.max_parts_in_flight);
        rhs.max_file_bytes = node["max_file_bytes"].as<uint64_t>(d.max_file_bytes);
        rhs.max_session_files = node["max_session_files"].as<uint32_t>(d.max_session_files);
        rhs.commit_workers = node["commit_workers"].as<uint32_t>(d.commit_workers);
        rhs.session_idle_ttl_hours = node["session_idle_ttl_hours"].as<uint32_t>(d.session_idle_ttl_hours);
        rhs.session_max_age_hours = node["session_max_age_hours"].as<uint32_t>(d.session_max_age_hours);
        rhs.http = d.http;
        if (const auto http = node["http"]) convert<TransferHttpConfig>::decode(http, rhs.http);
        return true;
    }
};

template<>
struct convert<DevConfig> {
    static Node encode(const DevConfig& rhs) {
        Node node;
        node["enabled"] = rhs.enabled;
        return node;
    }

    static bool decode(const Node& node, DevConfig& rhs) {
        if (!node.IsMap()) return false;
        // dev.init_r2_test_vault (removed with the dev R2 test vault) is ignored if an older config.yaml still has it.
        rhs.enabled = node["enabled"].as<bool>(false);
        return true;
    }
};

template<>
struct convert<std::filesystem::path> {
    static Node encode(const std::filesystem::path& rhs) {
        return Node(rhs.string());
    }

    static bool decode(const Node& node, std::filesystem::path& rhs) {
        if (!node.IsScalar()) return false;
        rhs = std::filesystem::path(node.as<std::string>());
        return true;
    }
};

} // namespace YAML
