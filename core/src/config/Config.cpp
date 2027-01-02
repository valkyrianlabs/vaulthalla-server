#include "config/Config.hpp"
#include "config/config_yaml.hpp"
#include "config/util.hpp"
#include "cloud/Client.hpp"
#include <vl/webauthn/RelyingParty.hpp>
#include "peer/ProxyLane.hpp"
#include "platform/Mount.hpp"
#include "units/Size.hpp"

#include <cstdlib>
#include <algorithm>
#include <array>
#include <cctype>
#include <yaml-cpp/yaml.h>
#include <sstream>
#include <paths.h>
#include <nlohmann/json.hpp>

namespace vh::config {

Config::Config() = default;
Config::~Config() = default;
Config::Config(const Config&) = default;
Config::Config(Config&&) noexcept = default;
Config& Config::operator=(const Config&) = default;
Config& Config::operator=(Config&&) noexcept = default;
    template<typename T>
    T getOrDefault(const YAML::Node &node, const std::string &key, const T &def) {
        return node[key] ? node[key].as<T>() : def;
    }

    namespace {
    // A size in the settings document: `<key>_bytes`. `<key>_mb` (units of 1024 * 1024, rounded down) and `<key>` as text are
    // for clients that know no other.
    uint64_t sizeOf(const nlohmann::json& j, const std::string& key, const uint64_t now) {
        if (const auto it = j.find(key + "_bytes"); it != j.end()) return it->get<uint64_t>();
        if (const auto it = j.find(key + "_mb"); it != j.end()) {
            const auto mb = it->get<uint64_t>();
            return mb == now / units::kMiB ? now : mb * units::kMiB;
        }
        if (const auto it = j.find(key); it != j.end()) return sizeSetting(key, it->get<std::string>());
        return now;
    }
    }

    std::string emailProviderKindToString(const EmailProviderKind kind) {
        switch (kind) {
            case EmailProviderKind::None: return "none";
            case EmailProviderKind::Resend: return "resend";
            case EmailProviderKind::Ses: return "ses";
        }
        return "none";
    }

    EmailProviderKind emailProviderKindFromString(std::string_view value) {
        std::string normalized(value);
        std::ranges::transform(normalized, normalized.begin(), [](const unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });

        if (normalized.empty() || normalized == "none") return EmailProviderKind::None;
        if (normalized == "resend") return EmailProviderKind::Resend;
        if (normalized == "ses") return EmailProviderKind::Ses;
        throw std::invalid_argument("unknown email provider: " + normalized);
    }

    namespace {
    constexpr std::array<std::string_view, 3> kRemoteSyncStrategies{"hybrid", "cache", "mirror"};
    constexpr std::array<std::string_view, 4> kRemoteConflictPolicies{"auto", "keep_local", "keep_remote", "ask"};

    void noteDeprecation(std::vector<std::string>* deprecations, std::string message) {
        if (deprecations) deprecations->push_back(std::move(message));
    }

    void requireRemoteDefaults(VaultsS3Config& s3) {
        if (s3.default_remote_sync_strategy == "sync") s3.default_remote_sync_strategy = "mirror";   // its old name
        if (!isRemoteSyncStrategy(s3.default_remote_sync_strategy))
            throw std::invalid_argument("vaults.s3.default_remote_sync_strategy: unknown value '" +
                                        s3.default_remote_sync_strategy + "' (hybrid, cache or mirror)");
        if (!isRemoteConflictPolicy(s3.default_remote_conflict_policy))
            throw std::invalid_argument("vaults.s3.default_remote_conflict_policy: unknown value '" +
                                        s3.default_remote_conflict_policy +
                                        "' (auto, keep_local, keep_remote or ask)");
    }

    // Keys renamed or moved by #164. config.yaml is never rewritten on upgrade, so the old spellings keep working:
    // their value applies unless the new key is also set (then the new key wins). Each one found is reported once.
    void applyLegacyKeys(const YAML::Node& root, Config& cfg, std::vector<std::string>* deprecations) {
        // The alias value itself is applied by convert<SharingConfig>::decode; only report it here.
        if (const auto sharing = root["sharing"]; sharing && sharing.IsMap() && sharing["enable_public_links"]) {
            noteDeprecation(deprecations, sharing["enable_email_validated"]
                ? "sharing.enable_public_links is deprecated and ignored because sharing.enable_email_validated is set; "
                  "remove it"
                : "sharing.enable_public_links is deprecated: rename it to sharing.enable_email_validated (its value "
                  "still applies)");
        }

        // #320: the alias value is applied by convert<AuthConfig>::decode; only report it here.
        if (const auto auth = root["auth"]; auth && auth.IsMap() && auth["token_expiry_minutes"]) {
            noteDeprecation(deprecations, auth["access_token_expiry_minutes"]
                ? "auth.token_expiry_minutes is deprecated and ignored because auth.access_token_expiry_minutes is set; "
                  "remove it"
                : "auth.token_expiry_minutes is deprecated: rename it to auth.access_token_expiry_minutes (its value "
                  "still applies)");
        }

        const auto gateway = root["s3_gateway"];
        if (!gateway || !gateway.IsMap()) return;
        const auto vaults = root["vaults"];
        const auto s3 = vaults && vaults.IsMap() ? vaults["s3"] : YAML::Node();
        const auto legacy = [&](const char* key, std::string& target, bool (*valid)(std::string_view)) {
            if (!gateway[key]) return;
            const std::string oldKey = std::string("s3_gateway.") + key;
            const std::string newKey = std::string("vaults.s3.") + key;
            if (s3 && s3.IsMap() && s3[key]) {
                noteDeprecation(deprecations, oldKey + " is deprecated and ignored because " + newKey + " is set; remove it");
                return;
            }
            const auto value = gateway[key].as<std::string>("");
            if (!valid(value)) {
                // Nothing read it before #164, so it may hold anything: report it, never refuse to start over it.
                noteDeprecation(deprecations, oldKey + " is deprecated and its value '" + value + "' is not valid; using " +
                                              newKey + ": " + target);
                return;
            }
            target = value;
            noteDeprecation(deprecations, oldKey + " is deprecated: move it to " + newKey + " (its value still applies)");
        };
        legacy("default_remote_sync_strategy", cfg.vaults.s3.default_remote_sync_strategy, &isRemoteSyncStrategy);
        legacy("default_remote_conflict_policy", cfg.vaults.s3.default_remote_conflict_policy, &isRemoteConflictPolicy);
    }
    }

    bool isRemoteSyncStrategy(const std::string_view value) {
        return value == "sync" ||   // mirror's old name
               std::ranges::find(kRemoteSyncStrategies, value) != kRemoteSyncStrategies.end();
    }

    bool isRemoteConflictPolicy(const std::string_view value) {
        return value == "keep_newest" ||   // auto's name before 1.44, in a config.yaml that was never rewritten
               std::ranges::find(kRemoteConflictPolicies, value) != kRemoteConflictPolicies.end();
    }

    // const: lookups of missing keys must never add nodes.
    static Config parseConfig(const YAML::Node& root, std::vector<std::string>* deprecations) {
        Config cfg;

        if (auto node = root["websocket_server"]) YAML::convert<WebsocketConfig>::decode(node, cfg.websocket);
        if (auto node = root["http_preview_server"]) YAML::convert<HttpPreviewConfig>::decode(node, cfg.http_preview);
        if (auto node = root["s3_gateway"]) YAML::convert<S3GatewayConfig>::decode(node, cfg.s3_gateway);
        if (auto node = root["device_server"]) YAML::convert<DeviceServerConfig>::decode(node, cfg.device_server);
        if (auto node = root["caching"]) YAML::convert<CachingConfig>::decode(node, cfg.caching);
        if (auto node = root["preview"]) YAML::convert<PreviewConfig>::decode(node, cfg.preview);
        if (auto node = root["database"]) YAML::convert<DatabaseConfig>::decode(node, cfg.database);
        if (auto node = root["auth"]) {
            YAML::convert<AuthConfig>::decode(node, cfg.auth);
            try {
                validateAuth(cfg.auth);
            } catch (const std::invalid_argument& e) {
                throw std::invalid_argument(std::string("config.yaml: ") + e.what());
            }
        }
        if (auto node = root["sync"]) YAML::convert<SyncConfig>::decode(node, cfg.sync);
        if (auto node = root["discovery"]) cfg.discovery = node.as<DiscoveryConfig>();
        if (auto node = root["pricing"]) YAML::convert<PricingConfig>::decode(node, cfg.pricing);
        if (auto node = root["services"]) YAML::convert<ServicesConfig>::decode(node, cfg.services);
        if (auto node = root["stats_snapshots"]) YAML::convert<StatsSnapshotsConfig>::decode(node, cfg.stats_snapshots);
        if (auto node = root["sharing"]) YAML::convert<SharingConfig>::decode(node, cfg.sharing);
        // A typo in it must not keep the server from starting: links have the address their maker uses then, as without one.
        std::erase_if(cfg.sharing.public_urls, [&](const std::string& url) {
            try {
                (void)publicUrls({url});
                return false;
            } catch (const std::invalid_argument& e) {
                noteDeprecation(deprecations, std::string(e.what()) + "; '" + url + "' is ignored");
                return true;
            }
        });
        if (cfg.sharing.public_urls.size() > kMaxPublicUrls) cfg.sharing.public_urls.resize(kMaxPublicUrls);
        cfg.sharing.public_urls = publicUrls(cfg.sharing.public_urls);
        try {
            validateSharing(cfg.sharing);
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(std::string("config.yaml: ") + e.what());
        }
        if (auto node = root["lockbox"]) {
            YAML::convert<LockboxConfig>::decode(node, cfg.lockbox);
            try {
                validateLockbox(cfg.lockbox);
            } catch (const std::invalid_argument& e) {
                throw std::invalid_argument(std::string("config.yaml: ") + e.what());
            }
        }
        if (auto node = root["disk"]) {
            try {
                YAML::convert<DiskConfig>::decode(node, cfg.disk);
                validateDisk(cfg.disk);
            } catch (const std::invalid_argument& e) {
                throw std::invalid_argument(std::string("config.yaml: ") + e.what());
            }
        }
        if (auto node = root["trash"]) {
            try {
                YAML::convert<TrashConfig>::decode(node, cfg.trash);
                validateTrash(cfg.trash);
            } catch (const std::invalid_argument& e) {
                throw std::invalid_argument(std::string("config.yaml: ") + e.what());
            }
        }
        if (auto node = root["fixes"]) YAML::convert<FixesConfig>::decode(node, cfg.fixes);
        if (auto node = root["vaults"]) YAML::convert<VaultsConfig>::decode(node, cfg.vaults);
        if (auto node = root["email"]) YAML::convert<EmailConfig>::decode(node, cfg.email);
        if (auto node = root["operator_emails"]) YAML::convert<OperatorEmailsConfig>::decode(node, cfg.operator_emails);
        if (auto node = root["auditing"]) {
            YAML::convert<AuditConfig>::decode(node, cfg.auditing);
            try {
                validateAuditTrail(cfg.auditing.trail);
            } catch (const std::invalid_argument& e) {
                throw std::invalid_argument(std::string("config.yaml: ") + e.what());
            }
        }
        if (auto node = root["dev"]) YAML::convert<DevConfig>::decode(node, cfg.dev);
        if (auto node = root["transfer"]) YAML::convert<TransferConfig>::decode(node, cfg.transfer);
        try {
            validateTransfer(cfg.transfer);
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(std::string("config.yaml: ") + e.what());
        }
        if (auto node = root["mount"]) {
            YAML::convert<MountConfig>::decode(node, cfg.mount);
            // A typo must not quietly become another mode. Whether this build can provide the mode is reported at
            // runtime (fuse::mountStatus()), never a reason to refuse to serve storage.
            if (const auto& m = cfg.mount.mode;
                !m.empty() && m != "disabled" && m != "service_private" && m != "multiuser")
                throw std::invalid_argument("mount.mode must be disabled|service_private|multiuser, got '" + m + "'");
            // A platform with no FUSE runtime never mounts (macOS, #262). A mode left in config.yaml by an earlier
            // build is not a reason to refuse to start either: it runs as disabled, and the warning says why.
            if (const auto m = cfg.mount.mode;
                !m.empty() && m != "disabled" && !platform::mount::fuseRuntimeAvailable()) {
                noteDeprecation(deprecations, "mount.mode '" + m + "' is not available: this platform never mounts "
                                              "vaults (Finder access is provided by Vaulthalla Desktop); running "
                                              "with mount.mode: disabled. Set it to disabled or remove it");
                cfg.mount.mode = "disabled";
            }
        }

        if (auto node = root["logging"]) YAML::convert<LoggingConfig>::decode(node, cfg.logging);
        // Read-only like `secrets`: config.yaml only (design/cloud/server-link.md).
        if (auto node = root["cloud"]; node && node.IsMap()) {
            if (node["endpoint"]) cfg.cloud.endpoint = node["endpoint"].as<std::string>();
            if (auto storage = node["storage"]; storage && storage.IsMap()) {
                if (storage["poll_minutes"]) cfg.cloud.storage_poll_minutes = storage["poll_minutes"].as<unsigned int>();
                if (storage["default_retention_days"])
                    cfg.cloud.storage_default_retention_days = storage["default_retention_days"].as<unsigned int>();
                if (storage["ended_grace_hours"])
                    cfg.cloud.storage_ended_grace_hours = storage["ended_grace_hours"].as<unsigned int>();
                if (cfg.cloud.storage_ended_grace_hours < 1 || cfg.cloud.storage_ended_grace_hours > 8760)
                    throw std::invalid_argument("config.yaml: cloud.storage.ended_grace_hours is 1 to 8760");
                if (cfg.cloud.storage_poll_minutes < 1 || cfg.cloud.storage_poll_minutes > 1440)
                    throw std::invalid_argument("config.yaml: cloud.storage.poll_minutes is 1 to 1440");
                if (cfg.cloud.storage_default_retention_days < 1 || cfg.cloud.storage_default_retention_days > 36500)
                    throw std::invalid_argument("config.yaml: cloud.storage.default_retention_days is 1 to 36500");
            }
            try {
                (void)vh::cloud::endpoint(cfg.cloud.endpoint);
            } catch (const std::invalid_argument& e) {
                throw std::invalid_argument(std::string("config.yaml: ") + e.what());
            }
        }
        // `peers:` (the linked-servers switch before they shipped on) is no longer read: an old config.yaml keeps it.
        // Read-only here like `mount`: config.yaml only, never written back or exposed through settings (#326).
        if (auto node = root["secrets"]; node && node.IsMap()) {
            cfg.secrets.require_hardware = node["require_hardware"].as<bool>(false);
            cfg.secrets.allow_development_file_backend = node["allow_development_file_backend"].as<bool>(false);
            cfg.secrets.tpm_pcr_policy = node["tpm_pcr_policy"].as<std::string>("none");
            if (cfg.secrets.tpm_pcr_policy != "none" && cfg.secrets.tpm_pcr_policy != "pcr7")
                throw std::invalid_argument("config.yaml: secrets.tpm_pcr_policy must be none|pcr7, got '" +
                                            cfg.secrets.tpm_pcr_policy + "'");
        }

        applyLegacyKeys(root, cfg, deprecations);
        requireRemoteDefaults(cfg.vaults.s3);
        return cfg;
    }

    Config loadConfig(const std::string &path, std::vector<std::string>* deprecations) {
        return parseConfig(YAML::LoadFile(path), deprecations);
    }

    Config configFromText(const std::string& text) { return parseConfig(YAML::Load(text), nullptr); }

    // `mount`, `cloud` and `secrets` are the operator's alone: config.yaml only, never written by the daemon.
    YAML::Node markedSections(const Config& c) {
        YAML::Node root(YAML::NodeType::Map);
        const auto put = [&root]<typename T>(const std::string& key, const T& section) {
            root[key] = YAML::convert<T>::encode(section);
        };

        put("websocket_server", c.websocket);
        put("http_preview_server", c.http_preview);
        put("s3_gateway", c.s3_gateway);
        put("device_server", c.device_server);
        put("database", c.database);
        put("auth", c.auth);
        put("sync", c.sync);
        put("discovery", c.discovery);
        put("pricing", c.pricing);
        put("services", c.services);
        put("stats_snapshots", c.stats_snapshots);
        put("sharing", c.sharing);
        put("lockbox", c.lockbox);
        put("disk", c.disk);
        put("trash", c.trash);
        put("fixes", c.fixes);
        put("vaults", c.vaults);
        put("email", c.email);
        put("operator_emails", c.operator_emails);
        put("caching", c.caching);
        put("preview", c.preview);
        put("auditing", c.auditing);
        put("logging", c.logging);
        put("dev", c.dev);
        put("transfer", c.transfer);
        return root;
    }

    YAML::Node writableSections(const Config& c) {
        const auto unmark = [](const auto& self, YAML::Node node) -> void {
            if (isUntold(node)) node.SetTag("");
            if (node.IsMap()) for (auto entry : node) self(self, entry.second);
            if (node.IsSequence()) for (auto item : node) self(self, item);
        };
        auto root = markedSections(c);
        unmark(unmark, root);
        return root;
    }

    void to_json(nlohmann::json &j, const Config &c) {
        j = {
            {"websocket_server", c.websocket},
            {"http_preview_server", c.http_preview},
            {"s3_gateway", c.s3_gateway},
            {"device_server", c.device_server},
            {"caching", c.caching},
            {"preview", c.preview},
            {"database", c.database},
            {"auth", c.auth},
            {"sync", c.sync},
            {"discovery", c.discovery},
            {"pricing", c.pricing},
            {"services", c.services},
            {"stats_snapshots", c.stats_snapshots},
            {"sharing", c.sharing},
            {"fixes", c.fixes},
            {"vaults", c.vaults},
            {"email", c.email},
            {"operator_emails", c.operator_emails},
            {"auditing", c.auditing},
            {"logging", c.logging},
            {"dev", c.dev},
            {"transfer", c.transfer}
        };
        // Not a setting of its own (it is ignored on the way in): clients of protocol 1 require the member, so it says
        // what holds for every upload.
        j["websocket_server"]["max_upload_size_bytes"] = c.transfer.maxFileBytes();
    }

    void from_json(const nlohmann::json &j, Config &c) {
        j.at("websocket_server").get_to(c.websocket);
        j.at("http_preview_server").get_to(c.http_preview);
        if (j.contains("s3_gateway")) j.at("s3_gateway").get_to(c.s3_gateway);
        if (j.contains("device_server")) j.at("device_server").get_to(c.device_server);
        j.at("caching").get_to(c.caching);
        if (j.contains("preview")) j.at("preview").get_to(c.preview);
        j.at("database").get_to(c.database);
        j.at("auth").get_to(c.auth);
        j.at("sync").get_to(c.sync);
        if (j.contains("discovery")) j.at("discovery").get_to(c.discovery);
        if (j.contains("pricing")) j.at("pricing").get_to(c.pricing);
        j.at("services").get_to(c.services);
        if (j.contains("stats_snapshots")) j.at("stats_snapshots").get_to(c.stats_snapshots);
        j.at("sharing").get_to(c.sharing);
        if (j.contains("fixes")) j.at("fixes").get_to(c.fixes);
        if (j.contains("vaults")) j.at("vaults").get_to(c.vaults);
        // Pre-#164 spelling from API clients: s3_gateway.default_remote_* when vaults.s3.* doesn't name the key.
        if (j.contains("s3_gateway") && j.at("s3_gateway").is_object()) {
            const auto& gateway = j.at("s3_gateway");
            const auto* s3 = j.contains("vaults") && j.at("vaults").is_object() && j.at("vaults").contains("s3")
                                 ? &j.at("vaults").at("s3") : nullptr;
            const auto legacy = [&](const char* key, std::string& target) {
                if (gateway.contains(key) && !(s3 && s3->is_object() && s3->contains(key)))
                    target = gateway.at(key).get<std::string>();
            };
            legacy("default_remote_sync_strategy", c.vaults.s3.default_remote_sync_strategy);
            legacy("default_remote_conflict_policy", c.vaults.s3.default_remote_conflict_policy);
            requireRemoteDefaults(c.vaults.s3);
        }
        if (j.contains("email")) j.at("email").get_to(c.email);
        if (j.contains("operator_emails")) j.at("operator_emails").get_to(c.operator_emails);
        j.at("auditing").get_to(c.auditing);
        if (j.contains("logging")) j.at("logging").get_to(c.logging);
        j.at("dev").get_to(c.dev);
        if (j.contains("transfer")) j.at("transfer").get_to(c.transfer);
    }

    void to_json(nlohmann::json &j, const WebsocketConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"host", c.host},
            {"port", c.port},
            {"max_connections", c.max_connections},
            {"allowed_origins", c.allowed_origins}
        };
    }

    void from_json(const nlohmann::json &j, WebsocketConfig &c) {
        c.enabled = j.value("enabled", true);
        c.host = j.value("host", "127.0.0.1");
        c.port = j.value("port", WebsocketConfig{}.port);
        c.max_connections = j.value("max_connections", 1024u);
        c.allowed_origins = j.value("allowed_origins", std::vector<std::string>{});
    }

    void to_json(nlohmann::json &j, const HttpPreviewConfig &c) {
        // Symmetric with from_json, so a settings.update round trip can't silently reset these.
        j = {
            {"enabled", c.enabled},
            {"host", c.host},
            {"port", c.port},
            {"max_connections", c.max_connections},
            {"max_preview_size_bytes", c.max_preview_size_bytes}
        };
    }

    void from_json(const nlohmann::json &j, HttpPreviewConfig &c) {
        c.enabled = j.value("enabled", true);
        c.host = j.value("host", "127.0.0.1");
        c.port = j.value("port", HttpPreviewConfig{}.port);
        c.max_connections = j.value("max_connections", 512);
        c.max_preview_size_bytes = j.value("max_preview_size_bytes", MAX_PREVIEW_SIZE_BYTES);
    }

    namespace {
    // A host as a client would dial it: a DNS name or an IP literal, no scheme, port, path or user part. IPv6
    // literals may come bracketed; they are stored bare.
    std::string advertisedHost(std::string host, const std::string& where) {
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
        const bool ok = !host.empty() && host.size() <= 253 && std::ranges::all_of(host, [](const unsigned char ch) {
            return std::isalnum(ch) != 0 || ch == '.' || ch == '-' || ch == '_' || ch == ':';
        });
        if (!ok) throw std::invalid_argument(where + ": '" + host + "' is not a host name or IP address");
        return host;
    }
    }

    void normalize(DeviceAdvertiseConfig &c) {
        for (const auto& glob : c.exclude_interfaces)
            if (glob.empty()) throw std::invalid_argument("device_server.advertise.exclude_interfaces: empty pattern");
        for (auto& name : c.hostnames) name = advertisedHost(name, "device_server.advertise.hostnames");
        for (auto& e : c.public_) {
            e.host = advertisedHost(e.host, "device_server.advertise.public");
            if (e.kind != "lan" && e.kind != "vpn" && e.kind != "wan" && e.kind != "passthrough")
                throw std::invalid_argument("device_server.advertise.public: kind must be lan, vpn, wan or "
                                            "passthrough, got '" + e.kind + "'");
        }
    }

    void to_json(nlohmann::json &j, const DeviceAdvertiseEndpoint &c) {
        j = {{"host", c.host}, {"port", c.port}, {"kind", c.kind}};
    }

    void from_json(const nlohmann::json &j, DeviceAdvertiseEndpoint &c) {
        c.host = j.value("host", std::string{});
        c.port = j.value("port", static_cast<uint16_t>(0));
        c.kind = j.value("kind", std::string("wan"));
    }

    void to_json(nlohmann::json &j, const DeviceAdvertiseConfig &c) {
        j = {
            {"interfaces", c.interfaces},
            {"include_ipv6", c.include_ipv6},
            {"exclude_interfaces", c.exclude_interfaces},
            {"hostnames", c.hostnames},
            {"public", c.public_}
        };
    }

    void from_json(const nlohmann::json &j, DeviceAdvertiseConfig &c) {
        const DeviceAdvertiseConfig defaults;
        c.interfaces = j.value("interfaces", defaults.interfaces);
        c.include_ipv6 = j.value("include_ipv6", defaults.include_ipv6);
        c.exclude_interfaces = j.value("exclude_interfaces", defaults.exclude_interfaces);
        c.hostnames = j.value("hostnames", defaults.hostnames);
        c.public_ = j.value("public", defaults.public_);
        normalize(c);
    }

    void to_json(nlohmann::json &j, const DeviceServerConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"port", c.port},
            {"remote", c.remote},
            {"max_connections", c.max_connections},
            {"advertise", c.advertise}
        };
    }

    void from_json(const nlohmann::json &j, DeviceServerConfig &c) {
        c.enabled = j.value("enabled", true);
        c.port = j.value("port", kDefaultDeviceServerPort);
        c.remote = j.value("remote", false);
        c.max_connections = j.value("max_connections", 256u);
        c.advertise = j.value("advertise", DeviceAdvertiseConfig{});
    }

    void to_json(nlohmann::json &j, const S3GatewayMultipartConfig &c) {
        j = {
            {"min_part_size_mb", c.min_part_size_bytes / units::kMiB},
            {"min_part_size_bytes", c.min_part_size_bytes},
            {"abort_after_days", c.abort_after_days}
        };
    }

    void from_json(const nlohmann::json &j, S3GatewayMultipartConfig &c) {
        c.min_part_size_bytes = std::max(kSmallestPart, sizeOf(j, "min_part_size", c.min_part_size_bytes));
        c.abort_after_days = std::max(1u, j.value("abort_after_days", 7u));
    }

    void to_json(nlohmann::json &j, const S3GatewaySyntheticLocalRequestCostConfig &c) {
        j = {
            {"list", c.list},
            {"head", c.head},
            {"get", c.get},
            {"put", c.put},
            {"delete", c.delete_},
            {"copy", c.copy},
            {"downloaded_gb", c.downloaded_gb},
            {"uploaded_gb", c.uploaded_gb}
        };
    }

    void from_json(const nlohmann::json &j, S3GatewaySyntheticLocalRequestCostConfig &c) {
        c.list = j.value("list", c.list);
        c.head = j.value("head", c.head);
        c.get = j.value("get", c.get);
        c.put = j.value("put", c.put);
        c.delete_ = j.value("delete", c.delete_);
        c.copy = j.value("copy", c.copy);
        c.downloaded_gb = j.value("downloaded_gb", c.downloaded_gb);
        c.uploaded_gb = j.value("uploaded_gb", c.uploaded_gb);
    }

    void to_json(nlohmann::json &j, const S3GatewayConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"host", c.host},
            {"port", c.port},
            {"max_connections", c.max_connections},
            {"max_body_size_bytes", c.max_body_size_bytes},
            {"require_sigv4", c.require_sigv4},
            {"allow_path_style", c.allow_path_style},
            {"allow_virtual_hosted_style", c.allow_virtual_hosted_style},
            {"default_bucket_mode", c.default_bucket_mode},
            {"default_api_exclusive", c.default_api_exclusive},
            {"default_upstream_profile", c.default_upstream_profile},
            {"reapply_upstream_profile_changes", c.reapply_upstream_profile_changes},
            {"multipart", c.multipart},
            {"synthetic_local_request_cost_usd", c.synthetic_local_request_cost_usd}
        };
    }

    void from_json(const nlohmann::json &j, S3GatewayConfig &c) {
        c.enabled = j.value("enabled", false);
        c.host = j.value("host", "127.0.0.1");
        c.port = j.value("port", static_cast<uint16_t>(39000));
        c.max_connections = j.value("max_connections", 1024u);
        c.max_body_size_bytes = sizeOf(j, "max_body_size", c.max_body_size_bytes);
        c.require_sigv4 = j.value("require_sigv4", true);
        c.allow_path_style = j.value("allow_path_style", true);
        c.allow_virtual_hosted_style = j.value("allow_virtual_hosted_style", true);
        c.default_bucket_mode = j.value("default_bucket_mode", "local");
        c.default_api_exclusive = j.value("default_api_exclusive", true);
        c.default_upstream_profile = j.value("default_upstream_profile", "");
        c.reapply_upstream_profile_changes = j.value("reapply_upstream_profile_changes", true);
        if (j.contains("multipart")) j.at("multipart").get_to(c.multipart);
        if (j.contains("synthetic_local_request_cost_usd"))
            j.at("synthetic_local_request_cost_usd").get_to(c.synthetic_local_request_cost_usd);
    }

    void to_json(nlohmann::json &j, const LoggingConfig &c) {
        j = {
            {"levels", c.levels},
            {"file_paths", logFilePathsToString(c.file_paths)}
        };
    }

    void from_json(const nlohmann::json &j, LoggingConfig &c) {
        j.at("levels").get_to(c.levels);
        if (j.contains("file_paths")) c.file_paths = logFilePathsFromString(j.at("file_paths").get<std::string>());
    }

    void to_json(nlohmann::json &j, const LogLevelsConfig &c) {
        j = {
            {"console_log_level", c.console_log_level},
            {"file_log_level", c.file_log_level},
            {"subsystem_levels", c.subsystem_levels}
        };
    }

    void from_json(const nlohmann::json &j, LogLevelsConfig &c) {
        const LogLevelsConfig d;
        c.console_log_level = j.value("console_log_level", d.console_log_level);
        c.file_log_level = j.value("file_log_level", d.file_log_level);
        j.at("subsystem_levels").get_to(c.subsystem_levels);
    }

    void to_json(nlohmann::json &j, const SubsystemLogLevelsConfig &c) {
        j = {
            {"vaulthalla", c.vaulthalla},
            {"filesystem", c.filesystem},
            {"crypto", c.crypto},
            {"cloud", c.cloud},
            {"auth", c.auth},
            {"websocket", c.websocket},
            {"http", c.http},
            {"shell", c.shell},
            {"db", c.db},
            {"sync", c.sync},
            {"thumb", c.thumb},
            {"storage", c.storage},
            {"types", c.types},
            {"runtime", c.runtime}
        };
    }

    void from_json(const nlohmann::json &j, SubsystemLogLevelsConfig &c) {
        const SubsystemLogLevelsConfig d;
        c.vaulthalla = j.value("vaulthalla", d.vaulthalla);
        c.filesystem = j.value("filesystem", d.filesystem);
        c.crypto = j.value("crypto", d.crypto);
        c.cloud = j.value("cloud", d.cloud);
        c.auth = j.value("auth", d.auth);
        c.websocket = j.value("websocket", d.websocket);
        c.http = j.value("http", d.http);
        c.shell = j.value("shell", d.shell);
        c.db = j.value("db", d.db);
        c.sync = j.value("sync", d.sync);
        c.thumb = j.value("thumb", d.thumb);
        c.storage = j.value("storage", d.storage);
        c.types = j.value("types", d.types);
        c.runtime = j.value("runtime", d.runtime);
    }

    void to_json(nlohmann::json &j, const ThumbnailsConfig &c) {
        j = {
            {"formats", c.formats},
            {"sizes", c.sizes},
            {"expiry_days", c.expiry_days}
        };
    }

    void from_json(const nlohmann::json &j, ThumbnailsConfig &c) {
        c.formats = j.value("formats", std::vector<std::string>{"jpg", "jpeg", "png", "webp", "pdf"});
        c.sizes = j.value("sizes", std::vector<unsigned int>{128, 256, 512});
        c.expiry_days = j.value("expiry_days", 30);
    }

    void to_json(nlohmann::json &j, const CachingConfig &c) {
        j = {
            {"thumbnails", c.thumbnails},
            {"max_size_mb", c.max_size_bytes / units::kMiB},
            {"max_size_bytes", c.max_size_bytes}
        };
    }

    void from_json(const nlohmann::json &j, CachingConfig &c) {
        j.at("thumbnails").get_to(c.thumbnails);
        c.max_size_bytes = sizeOf(j, "max_size", c.max_size_bytes);
    }

    namespace {
        std::string lowercasePreviewValue(const std::string_view value) {
            std::string normalized(value);
            std::ranges::transform(normalized, normalized.begin(), [](const unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            });
            return normalized;
        }
    }

    std::string previewIntegrityModeToString(const PreviewIntegrityMode mode) {
        return mode == PreviewIntegrityMode::Strict ? "strict" : "optimistic";
    }

    PreviewIntegrityMode previewIntegrityModeFromString(const std::string_view value) {
        const auto v = lowercasePreviewValue(value);
        if (v == "optimistic") return PreviewIntegrityMode::Optimistic;
        if (v == "strict") return PreviewIntegrityMode::Strict;
        throw std::invalid_argument("preview.media.integrity must be optimistic|strict, got '" + v + "'");
    }

    std::string logFilePathsToString(const LogFilePaths mode) {
        return mode == LogFilePaths::Full ? "full" : "ids";
    }

    LogFilePaths logFilePathsFromString(const std::string_view value) {
        const auto v = lowercasePreviewValue(value);
        if (v == "ids") return LogFilePaths::Ids;
        if (v == "full") return LogFilePaths::Full;
        throw std::invalid_argument("logging.file_paths must be ids|full, got '" + v + "'");
    }

    std::string previewRemoteModeToString(const PreviewRemoteMode mode) {
        switch (mode) {
            case PreviewRemoteMode::Hydrate: return "hydrate";
            case PreviewRemoteMode::Ranged: return "ranged";
            case PreviewRemoteMode::Off: return "off";
        }
        return "hydrate";
    }

    PreviewRemoteMode previewRemoteModeFromString(const std::string_view value) {
        const auto v = lowercasePreviewValue(value);
        if (v == "hydrate") return PreviewRemoteMode::Hydrate;
        if (v == "ranged") return PreviewRemoteMode::Ranged;
        if (v == "off") return PreviewRemoteMode::Off;
        throw std::invalid_argument("preview.media.remote must be hydrate|ranged|off, got '" + v + "'");
    }

    std::string previewHwaccelToString(const PreviewHwaccel hwaccel) {
        switch (hwaccel) {
            case PreviewHwaccel::Auto: return "auto";
            case PreviewHwaccel::Software: return "software";
            case PreviewHwaccel::Vaapi: return "vaapi";
            case PreviewHwaccel::Qsv: return "qsv";
            case PreviewHwaccel::Nvenc: return "nvenc";
        }
        return "auto";
    }

    PreviewHwaccel previewHwaccelFromString(const std::string_view value) {
        const auto v = lowercasePreviewValue(value);
        if (v == "auto") return PreviewHwaccel::Auto;
        if (v == "software") return PreviewHwaccel::Software;
        if (v == "vaapi") return PreviewHwaccel::Vaapi;
        if (v == "qsv") return PreviewHwaccel::Qsv;
        if (v == "nvenc") return PreviewHwaccel::Nvenc;
        throw std::invalid_argument("preview.media.hwaccel must be auto|software|vaapi|qsv|nvenc, got '" + v + "'");
    }

    std::string previewTranscodeModeToString(const PreviewTranscodeMode mode) {
        return mode == PreviewTranscodeMode::Off ? "off" : "on_demand";
    }

    PreviewTranscodeMode previewTranscodeModeFromString(const std::string_view value) {
        const auto v = lowercasePreviewValue(value);
        if (v == "off") return PreviewTranscodeMode::Off;
        if (v == "on_demand") return PreviewTranscodeMode::OnDemand;
        throw std::invalid_argument("preview.media.transcode must be off|on_demand, got '" + v + "'");
    }

    std::string pricingSourcePolicyToString(const PricingSourcePolicy policy) {
        switch (policy) {
            case PricingSourcePolicy::Sovereign: return "sovereign";
            case PricingSourcePolicy::SovereignWithCloudFallback: return "sovereign_with_cloud_fallback";
            case PricingSourcePolicy::Undecided: break;
        }
        return "";
    }

    PricingSourcePolicy pricingSourcePolicyFromString(const std::string_view value) {
        const auto v = lowercasePreviewValue(value);
        if (v.empty()) return PricingSourcePolicy::Undecided;
        if (v == "sovereign") return PricingSourcePolicy::Sovereign;
        if (v == "sovereign_with_cloud_fallback") return PricingSourcePolicy::SovereignWithCloudFallback;
        throw std::invalid_argument("pricing.source_policy must be sovereign|sovereign_with_cloud_fallback or unset, got '" +
                                    v + "'");
    }

    void to_json(nlohmann::json &j, const PreviewMediaConfig &c) {
        j = {
            {"integrity", previewIntegrityModeToString(c.integrity)},
            {"remote", previewRemoteModeToString(c.remote)},
            {"hwaccel", previewHwaccelToString(c.hwaccel)},
            {"transcode", previewTranscodeModeToString(c.transcode)}
        };
    }

    void from_json(const nlohmann::json &j, PreviewMediaConfig &c) {
        if (j.contains("integrity")) c.integrity = previewIntegrityModeFromString(j.at("integrity").get<std::string>());
        if (j.contains("remote")) c.remote = previewRemoteModeFromString(j.at("remote").get<std::string>());
        if (j.contains("hwaccel")) c.hwaccel = previewHwaccelFromString(j.at("hwaccel").get<std::string>());
        if (j.contains("transcode")) c.transcode = previewTranscodeModeFromString(j.at("transcode").get<std::string>());
    }

    void to_json(nlohmann::json &j, const PreviewDeriveConfig &c) {
        j = {
            {"helper_dir", c.helper_dir.string()},
            {"max_concurrency", c.max_concurrency},
            {"max_queue", c.max_queue},
            {"max_ram_mb", c.max_ram_bytes / units::kMiB},
            {"max_ram_bytes", c.max_ram_bytes},
            {"max_cpu_seconds", c.max_cpu_seconds},
            {"wall_timeout_seconds", c.wall_timeout_seconds},
            {"max_output_mb", c.max_output_bytes / units::kMiB},
            {"max_output_bytes", c.max_output_bytes},
            {"failure_ttl_hours", c.failure_ttl_hours}
        };
    }

    void from_json(const nlohmann::json &j, PreviewDeriveConfig &c) {
        c.helper_dir = j.value("helper_dir", c.helper_dir.string());
        c.max_concurrency = j.value("max_concurrency", c.max_concurrency);
        c.max_queue = j.value("max_queue", c.max_queue);
        c.max_ram_bytes = sizeOf(j, "max_ram", c.max_ram_bytes);
        c.max_cpu_seconds = j.value("max_cpu_seconds", c.max_cpu_seconds);
        c.wall_timeout_seconds = j.value("wall_timeout_seconds", c.wall_timeout_seconds);
        c.max_output_bytes = sizeOf(j, "max_output", c.max_output_bytes);
        c.failure_ttl_hours = j.value("failure_ttl_hours", c.failure_ttl_hours);
    }

    void to_json(nlohmann::json &j, const PreviewTextConfig &c) {
        j = {{"max_edit_bytes", c.max_edit_bytes}};
    }

    void from_json(const nlohmann::json &j, PreviewTextConfig &c) {
        c.max_edit_bytes = j.value("max_edit_bytes", c.max_edit_bytes);
    }

    void to_json(nlohmann::json &j, const PreviewConfig &c) {
        j = {
            {"media", c.media},
            {"derive", c.derive},
            {"text", c.text},
            {"max_render_pixels", c.max_render_pixels}
        };
    }

    void from_json(const nlohmann::json &j, PreviewConfig &c) {
        if (j.contains("media")) j.at("media").get_to(c.media);
        if (j.contains("derive")) j.at("derive").get_to(c.derive);
        if (j.contains("text")) j.at("text").get_to(c.text);
        c.max_render_pixels = j.value("max_render_pixels", c.max_render_pixels);
    }

    void to_json(nlohmann::json &j, const DatabaseConfig &c) {
        j = {
            {"host", c.host},
            {"port", c.port},
            {"name", c.name},
            {"user", c.user},
            {"pool_size", c.pool_size}
        };
    }

    void from_json(const nlohmann::json &j, DatabaseConfig &c) {
        c.host = j.value("host", "localhost");
        c.port = j.value("port", 5432);
        c.name = j.value("name", "vaulthalla");
        c.user = j.value("user", "vaulthalla");
        c.pool_size = j.value("pool_size", DatabaseConfig{}.pool_size);
    }

    void to_json(nlohmann::json &j, const AuthConfig &c) {
        j = {
            {"access_token_expiry_minutes", c.access_token_expiry_minutes},
            {"refresh_token_expiry_days", c.refresh_token_expiry_days},
            {"webauthn", c.webauthn},
            {"mfa", c.mfa},
            {"identity_check", {{"idle_seconds", c.identity_check.idle_seconds},
                                {"all_vaults", c.identity_check.all_vaults}}}
            // Do not serialize jwt_secret
        };
    }

    void validateIdentityCheck(const IdentityCheckConfig &c) {
        if (c.idle_seconds < 60 || c.idle_seconds > 86400)
            throw std::invalid_argument("auth.identity_check.idle_seconds must be between 60 and 86400");
    }

    void from_json(const nlohmann::json &j, AuthConfig &c) {
        c.access_token_expiry_minutes = j.value("access_token_expiry_minutes", 60);
        c.refresh_token_expiry_days = j.value("refresh_token_expiry_days", 7);
        c.webauthn = WebAuthnConfig{};
        if (j.contains("webauthn")) j.at("webauthn").get_to(c.webauthn);
        c.mfa = MfaConfig{};
        if (j.contains("mfa")) j.at("mfa").get_to(c.mfa);
        // A key left out keeps its default (older clients' settings updates leave the gates as they are).
        c.identity_check = IdentityCheckConfig{};
        if (const auto it = j.find("identity_check"); it != j.end() && !it->is_null()) {
            if (!it->is_object()) throw std::invalid_argument("auth.identity_check must be an object");
            if (const auto idle = it->find("idle_seconds"); idle != it->end() && !idle->is_null()) {
                if (!idle->is_number_integer())
                    throw std::invalid_argument("auth.identity_check.idle_seconds must be a whole number of seconds");
                const auto n = idle->get<long long>();
                if (n < 60 || n > 86400)
                    throw std::invalid_argument("auth.identity_check.idle_seconds must be between 60 and 86400");
                c.identity_check.idle_seconds = static_cast<unsigned int>(n);
            }
            if (const auto all = it->find("all_vaults"); all != it->end() && !all->is_null()) {
                if (!all->is_boolean()) throw std::invalid_argument("auth.identity_check.all_vaults must be true or false");
                c.identity_check.all_vaults = all->get<bool>();
            }
        }
        validateAuth(c);
    }

    void to_json(nlohmann::json &j, const MfaConfig &c) {
        j = {{"policy", c.policy},
             {"admin_webauthn_only", c.admin_webauthn_only},
             {"admin_device_bound_only", c.admin_device_bound_only},
             {"recovery_cooldown_hours", c.recovery_cooldown_hours},
             {"step_up_ttl_seconds", c.step_up_ttl_seconds}};
    }

    namespace {
    // A whole number in [min, max] at `key`, or `fallback` when the key is absent or null.
    long long mfaWhole(const nlohmann::json &j, const char *key, const long long fallback, const long long min,
                       const long long max, const char *unit) {
        const auto &v = j.contains(key) ? j.at(key) : nlohmann::json(nullptr);
        if (!v.is_null() && !v.is_number_integer())
            throw std::invalid_argument(std::string("auth.mfa.") + key + " must be a whole number of " + unit);
        const auto n = v.is_null() ? fallback : v.get<long long>();
        if (n < min || n > max)
            throw std::invalid_argument(std::string("auth.mfa.") + key + " must be between " + std::to_string(min) +
                                        " and " + std::to_string(max));
        return n;
    }

    bool mfaFlag(const nlohmann::json &j, const char *key, const bool fallback) {
        const auto &v = j.contains(key) ? j.at(key) : nlohmann::json(nullptr);
        if (v.is_null()) return fallback;
        if (!v.is_boolean()) throw std::invalid_argument(std::string("auth.mfa.") + key + " must be true or false");
        return v.get<bool>();
    }
    }

    // A key left out keeps its default; the result is validated as config.yaml is (settings.update answers invalid).
    void from_json(const nlohmann::json &j, MfaConfig &c) {
        const MfaConfig d;
        const auto &policy = j.contains("policy") ? j.at("policy") : nlohmann::json(nullptr);
        if (!policy.is_null() && !policy.is_string())
            throw std::invalid_argument("auth.mfa.policy must be optional, admins or all");
        c.policy = policy.is_null() ? d.policy : policy.get<std::string>();
        c.admin_webauthn_only = mfaFlag(j, "admin_webauthn_only", d.admin_webauthn_only);
        c.admin_device_bound_only = mfaFlag(j, "admin_device_bound_only", d.admin_device_bound_only);
        c.recovery_cooldown_hours = static_cast<unsigned int>(
            mfaWhole(j, "recovery_cooldown_hours", d.recovery_cooldown_hours, 1, 168, "hours"));
        c.step_up_ttl_seconds =
            static_cast<unsigned int>(mfaWhole(j, "step_up_ttl_seconds", d.step_up_ttl_seconds, 60, 900, "seconds"));
        validateMfa(c);
    }

    void validateMfa(const MfaConfig &c) {
        if (std::ranges::find(kMfaPolicies, std::string_view(c.policy)) == kMfaPolicies.end())
            throw std::invalid_argument("auth.mfa.policy must be optional, admins or all");
        if (c.recovery_cooldown_hours < 1 || c.recovery_cooldown_hours > 168)
            throw std::invalid_argument("auth.mfa.recovery_cooldown_hours must be between 1 and 168");
        if (c.step_up_ttl_seconds < 60 || c.step_up_ttl_seconds > 900)
            throw std::invalid_argument("auth.mfa.step_up_ttl_seconds must be between 60 and 900");
    }

    void validateAuth(const AuthConfig &c) {
        validateWebAuthn(c.webauthn);
        validateMfa(c.mfa);
        validateIdentityCheck(c.identity_check);
        if ((c.mfa.admin_webauthn_only || c.mfa.admin_device_bound_only) && c.webauthn.rp_id.empty())
            throw std::invalid_argument("auth.mfa.admin_webauthn_only and admin_device_bound_only need passkeys: set "
                                        "auth.webauthn.rp_id and origins first, or no admin could sign in");
    }

    void to_json(nlohmann::json &j, const WebAuthnConfig &c) {
        j = {
            {"rp_id", c.rp_id},
            {"rp_name", c.rp_name},
            {"origins", c.origins}
        };
    }

    // A key left out keeps its default; the result is validated as config.yaml is (settings.update answers invalid).
    void from_json(const nlohmann::json &j, WebAuthnConfig &c) {
        const WebAuthnConfig d;
        c.rp_id = j.value("rp_id", d.rp_id);
        c.rp_name = j.value("rp_name", d.rp_name);
        c.origins = j.value("origins", d.origins);
        validateWebAuthn(c);
    }

    void validateWebAuthn(const WebAuthnConfig &c) {
        vl::webauthn::validateRelyingParty(c.rp_id, c.origins, c.rp_name);
    }

    void to_json(nlohmann::json &j, const SyncConfig &c) {
        j = {
            {"event_audit_retention_days", c.event_audit_retention_days},
            {"event_audit_max_entries", c.event_audit_max_entries},
            {"worker_threads", c.worker_threads},
            {"max_concurrent_passes", c.max_concurrent_passes},
            {"replicas", {{"experimental", c.replicas.experimental}}}
        };
    }

    void from_json(const nlohmann::json &j, SyncConfig &c) {
        c.event_audit_retention_days = std::max(7, j.value("event_audit_retention_days", 30));
        c.event_audit_max_entries = std::max(1000, j.value("event_audit_max_entries", 5000));
        // Absent from older clients' settings updates: unchanged.
        c.worker_threads = j.value("worker_threads", c.worker_threads);
        c.max_concurrent_passes = j.value("max_concurrent_passes", c.max_concurrent_passes);
        if (const auto r = j.find("replicas"); r != j.end() && r->is_object())
            c.replicas.experimental = r->value("experimental", false);
    }

    void to_json(nlohmann::json &j, const StorageRatesApiConfig &c) {
        j = {
            {"base_url", c.base_url},
            {"timeout_ms", c.timeout_ms},
            {"signature_public_key_path", c.signature_public_key_path
                ? nlohmann::json(c.signature_public_key_path->string())
                : nlohmann::json(nullptr)},
            {"fallback_artifact_base_urls", c.fallback_artifact_base_urls},
            // ws protocol v1 freezes these members of the settings document (core/usage/protocol/v1.json). They are
            // no longer settings (#547): each reports the fixed behaviour, and from_json ignores them.
            // remote_refresh_enabled is filled in by to_json(PricingConfig), which knows the source policy.
            {"remote_refresh_enabled", false},
            {"cache_ttl_seconds", 86400u},
            {"refresh_interval_seconds", 86400u},
            {"fail_open", true},
            {"signature_warning_only", false},
            {"prefer_full_catalog", false},
            {"use_remote_estimator_for_debug", false}
        };
    }

    void from_json(const nlohmann::json &j, StorageRatesApiConfig &c) {
        c.base_url = j.value("base_url", std::string("https://storage-rates-api.vaulthalla.cloud"));
        c.timeout_ms = std::max(100u, j.value("timeout_ms", 5000u));
        if (j.contains("signature_public_key_path") && !j.at("signature_public_key_path").is_null())
            c.signature_public_key_path = std::filesystem::path(j.at("signature_public_key_path").get<std::string>());
        else
            c.signature_public_key_path.reset();
        c.fallback_artifact_base_urls = j.value("fallback_artifact_base_urls", std::vector<std::string>{});
    }

    void to_json(nlohmann::json& j, const DiscoveryConfig& c) {
        j = {{"max_hops", c.max_hops}, {"accept_max_hops", c.accept_max_hops},
             {"price_autodiscovery", c.price_autodiscovery}, {"price_max_hops", c.price_max_hops},
             {"price_pair_max_hops", c.price_pair_max_hops}};
    }

    void from_json(const nlohmann::json& j, DiscoveryConfig& c) {
        if (!j.is_object()) throw std::invalid_argument("discovery must be an object");
        const auto limit = [&](const char* key, uint32_t fallback) {
            if (!j.contains(key)) return fallback;
            const auto& n = j.at(key);
            if (!n.is_number_integer() || n < 0 || n > DiscoveryConfig::kMaxHops)
                throw std::invalid_argument(std::string("discovery.") + key + " must be 0..16");
            return n.get<uint32_t>();
        };
        c = {limit("max_hops", c.max_hops), limit("accept_max_hops", c.accept_max_hops),
             j.value("price_autodiscovery", c.price_autodiscovery), limit("price_max_hops", c.price_max_hops),
             limit("price_pair_max_hops", c.price_pair_max_hops)};
    }

    void to_json(nlohmann::json &j, const PricingConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"source_policy", c.source_policy == PricingSourcePolicy::Undecided
                ? nlohmann::json(nullptr)
                : nlohmann::json(pricingSourcePolicyToString(c.source_policy))},
            {"storage_rates_api", c.storage_rates_api}
        };
        // Whether the configured remote source may be contacted: the hosted catalog (no configured key) only under
        // Cloud Fallback, an independent publisher (a configured key) under either choice; never while undecided or
        // administratively disabled. The rule itself is storage/s3/pricing/PriceSourcePolicy.cpp's.
        const bool independent = c.storage_rates_api.signature_public_key_path.has_value();
        j["storage_rates_api"]["remote_refresh_enabled"] =
            c.enabled && (c.source_policy == PricingSourcePolicy::SovereignWithCloudFallback ||
                          (independent && c.source_policy == PricingSourcePolicy::Sovereign));
    }

    void from_json(const nlohmann::json &j, PricingConfig &c) {
        c.enabled = j.value("enabled", true);
        // Absent: unchanged (settings.update merges onto the current settings); null: undecided.
        if (const auto it = j.find("source_policy"); it != j.end())
            c.source_policy = it->is_null() ? PricingSourcePolicy::Undecided
                                            : pricingSourcePolicyFromString(it->get<std::string>());
        if (j.contains("storage_rates_api")) j.at("storage_rates_api").get_to(c.storage_rates_api);
    }

    void to_json(nlohmann::json &j, const DBSweeperConfig &c) {
        j = {
            {"sweep_interval_minutes", c.sweep_interval_minutes}
        };
    }

    void from_json(const nlohmann::json &j, DBSweeperConfig &c) {
        c.sweep_interval_minutes = std::max(5, j.value("sweep_interval_minutes", 60));
    }

    void to_json(nlohmann::json &j, const ConnectionLifecycleManagerConfig &c) {
        j = {
            {"idle_timeout_minutes", c.idle_timeout_minutes},
            {"unauthenticated_timeout_seconds", c.unauthenticated_timeout_seconds},
            {"sweep_interval_seconds", c.sweep_interval_seconds}
        };
    }

    void from_json(const nlohmann::json &j, ConnectionLifecycleManagerConfig &c) {
        // 0 turns idle sign-out off (#319).
        const int idle = j.value("idle_timeout_minutes", 30);
        c.idle_timeout_minutes = idle <= 0 ? 0 : static_cast<uint32_t>(idle);
        c.unauthenticated_timeout_seconds = std::max(30, j.value("unauthenticated_timeout_seconds", 60));
        c.sweep_interval_seconds = std::max(15, j.value("sweep_interval_seconds", 60));
    }

    void to_json(nlohmann::json &j, const FixesConfig &c) {
        j = {
            {"automatic", c.automatic},
            {"rules", {{"outage_cleared", c.rules.outage_cleared},
                       {"sign_in_again", c.rules.sign_in_again},
                       {"plan_again", c.rules.plan_again},
                       {"use_region", c.rules.use_region},
                       {"restart_sync", c.rules.restart_sync}}}
        };
    }

    void from_json(const nlohmann::json &j, FixesConfig &c) {   // what isn't named stays
        c.automatic = j.value("automatic", c.automatic);
        const auto rules = j.find("rules");
        if (rules == j.end() || !rules->is_object()) return;
        c.rules.outage_cleared = rules->value("outage_cleared", c.rules.outage_cleared);
        c.rules.sign_in_again = rules->value("sign_in_again", c.rules.sign_in_again);
        c.rules.plan_again = rules->value("plan_again", c.rules.plan_again);
        c.rules.use_region = rules->value("use_region", c.rules.use_region);
        c.rules.restart_sync = rules->value("restart_sync", c.rules.restart_sync);
    }

    void to_json(nlohmann::json &j, const StatsSnapshotsConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"runtime_interval_seconds", c.runtime_interval_seconds},
            {"gauge_observation_interval_seconds", c.gauge_observation_interval_seconds},
            {"vault_interval_seconds", c.vault_interval_seconds},
            {"retention_days", c.retention_days},
            {"rollup_5m_retention_days", c.rollup_5m_retention_days},
            {"rollup_1h_retention_days", c.rollup_1h_retention_days}
        };
    }

    void from_json(const nlohmann::json &j, StatsSnapshotsConfig &c) {
        c.enabled = j.value("enabled", true);
        c.runtime_interval_seconds = 60u;
        c.gauge_observation_interval_seconds = std::clamp(j.value("gauge_observation_interval_seconds", 3u), 1u, 60u);
        c.vault_interval_seconds = std::max(300u, j.value("vault_interval_seconds", 3600u));
        c.retention_days = std::max(1u, j.value("retention_days", 30u));
        c.rollup_5m_retention_days = std::max(1u, j.value("rollup_5m_retention_days", 30u));
        c.rollup_1h_retention_days = std::max(c.rollup_5m_retention_days, j.value("rollup_1h_retention_days", 365u));
    }

    void to_json(nlohmann::json &j, const ServicesConfig &c) {
        j = {
            {"db_sweeper", c.db_sweeper},
            {"connection_lifecycle_manager", c.connection_lifecycle_manager}
        };
    }

    void from_json(const nlohmann::json &j, ServicesConfig &c) {
        j.at("db_sweeper").get_to(c.db_sweeper);
        j.at("connection_lifecycle_manager").get_to(c.connection_lifecycle_manager);
    }

    void to_json(nlohmann::json &j, const SharingConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"enable_anonymous", c.enable_anonymous},
            {"enable_email_validated", c.enable_email_validated},
            {"public_urls", c.public_urls},
            {"enable_max_share_bandwidth", c.enable_max_share_bandwidth},
            {"max_share_bandwidth_period", c.max_share_bandwidth_period},
            {"max_share_bandwidth_volume_bytes", c.max_share_bandwidth_volume_bytes}
        };
    }

    std::string shareBandwidthPeriod(const std::string& text) {
        std::string period(text);
        std::ranges::transform(period, period.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (period == "1mo") period = "1m";
        if (period != "1d" && period != "1w" && period != "1m")
            throw std::invalid_argument("sharing.max_share_bandwidth_period: '" + text + "' is none of 1d (a day), 1w (a week) and 1m (a month)");
        return period;
    }
    std::chrono::hours shareBandwidthHours(const std::string& period) {
        return std::chrono::hours(24 * (period == "1w" ? 7 : period == "1m" ? 30 : 1));
    }

    void validateSharing(SharingConfig& c) {
        c.max_share_bandwidth_period = shareBandwidthPeriod(c.max_share_bandwidth_period);
        // Up to 2^53, which a JSON number holds.
        if (c.max_share_bandwidth_volume_bytes == 0 || c.max_share_bandwidth_volume_bytes > (1ULL << 53))
            throw std::invalid_argument("sharing.max_share_bandwidth_volume: give a size such as 50G or 3T. "
                                        "For no limit, switch it off: sharing.enable_max_share_bandwidth: false");
    }

    std::vector<std::string> publicUrls(const std::vector<std::string>& texts) {
        std::vector<std::string> out;
        for (const auto& text : texts) {
            if (text.find_first_not_of(" \t\r\n") == std::string::npos) continue;
            auto url = vh::peer::proxy_lane::publicAddress(text);
            if (!url) throw std::invalid_argument("sharing.public_urls: use addresses like https://files.example.com, with nothing behind them");
            if (std::ranges::find(out, *url) == out.end()) out.push_back(std::move(*url));
        }
        if (out.size() > kMaxPublicUrls)
            throw std::invalid_argument("sharing.public_urls: at most " + std::to_string(kMaxPublicUrls) + " addresses");
        return out;
    }

    void from_json(const nlohmann::json &j, SharingConfig &c) {
        c.enabled = j.value("enabled", true);
        c.enable_anonymous = j.value("enable_anonymous", true);
        // enable_public_links: the pre-#164 name; the new key wins when both are present.
        c.enable_email_validated = j.contains("enable_email_validated") ? j.at("enable_email_validated").get<bool>()
                                                                        : j.value("enable_public_links", true);
        // Absent: from a client that doesn't know it, so it stays as it is.
        if (const auto urls = j.find("public_urls"); urls != j.end() && !urls->is_null())
            c.public_urls = publicUrls(urls->get<std::vector<std::string>>());
        c.enable_max_share_bandwidth = j.value("enable_max_share_bandwidth", c.enable_max_share_bandwidth);
        c.max_share_bandwidth_period = j.value("max_share_bandwidth_period", c.max_share_bandwidth_period);
        c.max_share_bandwidth_volume_bytes = sizeOf(j, "max_share_bandwidth_volume", c.max_share_bandwidth_volume_bytes);
        validateSharing(c);
    }

    void to_json(nlohmann::json &j, const VaultsS3Config &c) {
        j = {
            {"default_remote_sync_strategy", c.default_remote_sync_strategy},
            {"default_remote_conflict_policy", c.default_remote_conflict_policy},
            {"tpm_retention_window", durationToString(c.tpm_retention_window)}
        };
    }

    void from_json(const nlohmann::json &j, VaultsS3Config &c) {
        const VaultsS3Config defaults;
        c.default_remote_sync_strategy = j.value("default_remote_sync_strategy", defaults.default_remote_sync_strategy);
        c.default_remote_conflict_policy = j.value("default_remote_conflict_policy", defaults.default_remote_conflict_policy);
        requireRemoteDefaults(c);
        if (j.contains("tpm_retention_window"))
            c.tpm_retention_window = parseDuration(j.at("tpm_retention_window").get<std::string>());
    }

    void requireSmartVersioningLimit(const double limitGb) {
        if (!(limitGb >= 0 && limitGb <= 1048576))   // NaN too
            throw std::invalid_argument("vaults.smart_versioning.limit_gb must be 0 (off) to 1048576");
    }

    void to_json(nlohmann::json &j, const VaultsConfig &c) {
        j = {
            {"retention_window", durationToString(c.retention_window)},
            {"tpm_retention_window", durationToString(c.tpm_retention_window)},
            {"s3", c.s3},
            {"smart_versioning", {{"limit_gb", c.smart_versioning.limit_gb}}}
        };
    }

    void from_json(const nlohmann::json &j, VaultsConfig &c) {
        if (j.contains("retention_window")) c.retention_window = parseDuration(j.at("retention_window").get<std::string>());
        if (j.contains("tpm_retention_window"))
            c.tpm_retention_window = parseDuration(j.at("tpm_retention_window").get<std::string>());
        if (j.contains("s3")) j.at("s3").get_to(c.s3);
        if (const auto it = j.find("smart_versioning"); it != j.end()) {
            c.smart_versioning.limit_gb = it->value("limit_gb", c.smart_versioning.limit_gb);
            requireSmartVersioningLimit(c.smart_versioning.limit_gb);
        }
    }

    void to_json(nlohmann::json &j, const ResendEmailConfig &c) {
        j = {
            {"endpoint", c.endpoint}
        };
    }

    void from_json(const nlohmann::json &j, ResendEmailConfig &c) {
        c.endpoint = j.value("endpoint", "https://api.resend.com/emails");
    }

    void to_json(nlohmann::json &j, const SesEmailConfig &c) {
        j = {
            {"region", c.region},
            {"endpoint", c.endpoint ? nlohmann::json(*c.endpoint) : nlohmann::json(nullptr)},
            {"auth", std::string(aws::to_string(c.auth))},
            {"roles_anywhere", nullptr}
        };
        if (c.roles_anywhere) {
            j["roles_anywhere"] = *c.roles_anywhere;
            j["roles_anywhere"].erase("subject");   // the server derives it (aws::emailRolesAnywhere)
        }
    }

    void from_json(const nlohmann::json &j, SesEmailConfig &c) {
        c.auth = aws::authModeFromString(j.value("auth", "access_key"));
        c.roles_anywhere.reset();
        if (j.contains("roles_anywhere") && !j.at("roles_anywhere").is_null())
            c.roles_anywhere = j.at("roles_anywhere").get<aws::RolesAnywhere>();
        c.region = j.value("region", "us-east-1");
        if (j.contains("endpoint") && !j.at("endpoint").is_null())
            c.endpoint = j.at("endpoint").get<std::string>();
        else
            c.endpoint.reset();
    }

    void to_json(nlohmann::json &j, const EmailConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"provider", emailProviderKindToString(c.provider)},
            {"from", c.from},
            {"reply_to", c.reply_to ? nlohmann::json(*c.reply_to) : nlohmann::json(nullptr)},
            {"base_url", c.base_url ? nlohmann::json(*c.base_url) : nlohmann::json(nullptr)},
            {"resend", c.resend},
            {"ses", c.ses}
        };
    }

    void from_json(const nlohmann::json &j, EmailConfig &c) {
        c.enabled = j.value("enabled", false);
        c.provider = emailProviderKindFromString(j.value("provider", "none"));
        c.from = j.value("from", "Vaulthalla <ops@example.com>");

        if (j.contains("reply_to") && !j.at("reply_to").is_null())
            c.reply_to = j.at("reply_to").get<std::string>();
        else
            c.reply_to.reset();

        if (j.contains("base_url") && !j.at("base_url").is_null())
            c.base_url = j.at("base_url").get<std::string>();
        else
            c.base_url.reset();

        if (j.contains("resend")) j.at("resend").get_to(c.resend);
        if (j.contains("ses")) j.at("ses").get_to(c.ses);
    }

    void to_json(nlohmann::json &j, const OperatorEmailRecipientsConfig &c) {
        j = {
            {"alerts", c.alerts},
            {"weekly", c.weekly},
            {"security", c.security}
        };
    }

    void from_json(const nlohmann::json &j, OperatorEmailRecipientsConfig &c) {
        c.alerts = j.value("alerts", std::vector<std::string>{});
        c.weekly = j.value("weekly", std::vector<std::string>{});
        c.security = j.value("security", std::vector<std::string>{});
    }

    void to_json(nlohmann::json &j, const OperatorEmailAlertingConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"min_severity", c.min_severity},
            {"dedupe_window_minutes", c.dedupe_window_minutes},
            {"repeat_after_hours", c.repeat_after_hours},
            {"send_recovery", c.send_recovery},
            {"health_poll_seconds", c.health_poll_seconds}
        };
    }

    void from_json(const nlohmann::json &j, OperatorEmailAlertingConfig &c) {
        c.enabled = j.value("enabled", true);
        c.min_severity = j.value("min_severity", "warning");
        c.dedupe_window_minutes = std::max(1u, j.value("dedupe_window_minutes", 60u));
        c.repeat_after_hours = std::max(1u, j.value("repeat_after_hours", 24u));
        c.send_recovery = j.value("send_recovery", true);
        c.health_poll_seconds = std::max(15u, j.value("health_poll_seconds", 60u));
    }

    void to_json(nlohmann::json &j, const OperatorEmailDigestConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"weekday", c.weekday},
            {"hour_local", c.hour_local},
            {"timezone", c.timezone}
        };
    }

    void from_json(const nlohmann::json &j, OperatorEmailDigestConfig &c) {
        c.enabled = j.value("enabled", true);
        c.weekday = j.value("weekday", "monday");
        c.hour_local = std::min(23u, j.value("hour_local", 8u));
        c.timezone = j.value("timezone", "UTC");
    }

    void to_json(nlohmann::json &j, const OperatorEmailSecurityAlertsConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"admin_role_changes", c.admin_role_changes}
        };
    }

    void from_json(const nlohmann::json &j, OperatorEmailSecurityAlertsConfig &c) {
        c.enabled = j.value("enabled", true);
        c.admin_role_changes = j.value("admin_role_changes", true);
    }

    void to_json(nlohmann::json &j, const OperatorEmailsConfig &c) {
        j = {
            {"enabled", c.enabled},
            {"recipients", c.recipients},
            {"alerting", c.alerting},
            {"weekly_digest", c.weekly_digest},
            {"security_alerts", c.security_alerts}
        };
    }

    void from_json(const nlohmann::json &j, OperatorEmailsConfig &c) {
        c.enabled = j.value("enabled", true);
        if (j.contains("recipients")) j.at("recipients").get_to(c.recipients);
        if (j.contains("alerting")) j.at("alerting").get_to(c.alerting);
        if (j.contains("weekly_digest")) j.at("weekly_digest").get_to(c.weekly_digest);
        if (j.contains("security_alerts")) j.at("security_alerts").get_to(c.security_alerts);
    }

    void to_json(nlohmann::json &j, const AuditLogConfig &c) {
        j = {
            {"retention_days", c.retention_days.count()},
            {"rotate_max_size", units::exactSize(c.rotate_size_bytes)},
            {"rotate_max_size_bytes", c.rotate_size_bytes},
            {"rotate_interval", hoursToDayOrHourStr(c.rotate_interval)},
            {"compression", compressionToString(c.compression)},
            {"max_retained_logs_size", units::exactSize(c.max_total_size_bytes)},
            {"max_retained_logs_size_bytes", c.max_total_size_bytes},
            {"strict_retention", c.strict_retention}
        };
    }

    void from_json(const nlohmann::json &j, AuditLogConfig &c) {
        c.retention_days = std::chrono::days(j.value("retention_days", 30));
        c.rotate_size_bytes = sizeOf(j, "rotate_max_size", c.rotate_size_bytes);
        c.rotate_interval = parseHoursFromDayOrHour(j.value("rotate_interval", "24h"));
        c.compression = parseCompression(j.value("compression", "zstd"));
        c.max_total_size_bytes = sizeOf(j, "max_retained_logs_size", c.max_total_size_bytes);
        c.strict_retention = j.value("strict_retention", false);
    }

    void to_json(nlohmann::json &j, const EncryptionWaiverConfig &c) {
        j = {
            {"retention_days", c.retention_days.count()}
        };
    }

    void from_json(const nlohmann::json &j, EncryptionWaiverConfig &c) {
        c.retention_days = std::chrono::days(j.value("retention_days", 180));
    }

    void to_json(nlohmann::json &j, const FilesTrashedConfig &c) {
        j = {
            {"retention_days", c.retention_days.count()}
        };
    }

    void from_json(const nlohmann::json &j, FilesTrashedConfig &c) {
        c.retention_days = std::chrono::days(j.value("retention_days", 60));
    }

    void to_json(nlohmann::json &j, const AuditTrailConfig &c) {
        j = {
            {"retention_days", c.retention_days.count()},
            {"head_interval_minutes", c.head_interval_minutes},
            {"syslog", c.syslog},
            {"syslog_facility", c.syslog_facility}
        };
    }

    void from_json(const nlohmann::json &j, AuditTrailConfig &c) {
        const AuditTrailConfig defaults;
        c.retention_days = std::chrono::days(j.value("retention_days", defaults.retention_days.count()));
        c.head_interval_minutes = j.value("head_interval_minutes", defaults.head_interval_minutes);
        c.syslog = j.value("syslog", defaults.syslog);
        c.syslog_facility = j.value("syslog_facility", defaults.syslog_facility);
        validateAuditTrail(c);
    }

    void validateAuditTrail(const AuditTrailConfig& c) {
        if (c.retention_days.count() < 30)
            throw std::invalid_argument("auditing.trail.retention_days must be at least 30");
        if (c.head_interval_minutes < 1 || c.head_interval_minutes > 1440)
            throw std::invalid_argument("auditing.trail.head_interval_minutes must be 1..1440");
        static constexpr std::array facilities{"auth", "authpriv", "local0", "local1", "local2", "local3",
                                               "local4", "local5", "local6", "local7"};
        if (std::ranges::find(facilities, c.syslog_facility) == facilities.end())
            throw std::invalid_argument("auditing.trail.syslog_facility must be auth, authpriv or local0..local7");
    }

    void to_json(nlohmann::json &j, const AuditConfig &c) {
        j = {
            {"audit_log", c.audit_log},
            {"trail", c.trail},
            {"encryption_waivers", c.encryption_waivers},
            {"files_trashed", c.files_trashed}
        };
    }

    void from_json(const nlohmann::json &j, AuditConfig &c) {
        j.at("audit_log").get_to(c.audit_log);
        if (j.contains("trail")) j.at("trail").get_to(c.trail);
        j.at("encryption_waivers").get_to(c.encryption_waivers);
        j.at("files_trashed").get_to(c.files_trashed);
    }

    void to_json(nlohmann::json &j, const DevConfig &c) {
        j = {
            {"enabled", c.enabled}
        };
    }

    void from_json(const nlohmann::json &j, DevConfig &c) {
        c.enabled = j.value("enabled", false);
    }

    void validateLockbox(const LockboxConfig &c) {
        const auto need = [](const bool ok, const char* rule) {
            if (!ok) throw std::invalid_argument(std::string("lockbox: ") + rule);
        };
        need(c.max_expiry_days >= 1 && c.max_expiry_days <= 365, "max_expiry_days must be 1 to 365");
        need(c.default_expiry_days >= 1 && c.default_expiry_days <= c.max_expiry_days,
             "default_expiry_days must be 1 to max_expiry_days");
        need(c.sealed_retention_days >= 1 && c.sealed_retention_days <= 90, "sealed_retention_days must be 1 to 90");
        need(c.max_active_per_user >= 1 && c.max_active_per_user <= 10000, "max_active_per_user must be 1 to 10000");
    }

    void validateDisk(const DiskConfig &c) {
        if (c.keep_free && (c.keep_free->none() || c.keep_free->percent > 50))
            throw std::invalid_argument("disk.keep_free must be auto, 1% to 50% of the disk, or a size");
    }

    uint64_t DiskConfig::keptOf(const uint64_t capacity) const {
        const auto kept = keep_free ? keep_free->of(capacity) : std::min<uint64_t>(5 * units::kGB, capacity / 20);
        return std::min(kept, capacity / 2);
    }

    void validateTrash(const TrashConfig &c) {
        if (c.keep.count() != 0 && (c.keep < std::chrono::minutes(1) || c.keep > std::chrono::hours(8760)))
            throw std::invalid_argument("trash.keep must be 1m to 365d, or off");
        if (c.low_space.none() || c.low_space.percent > 50)
            throw std::invalid_argument("trash.low_space must be 1% to 50% of the disk, or a size");
    }

    std::chrono::seconds parseKeepTime(const std::string &text) {
        if (text == "off" || text == "0") return std::chrono::seconds(0);
        if (text.empty() || !std::isalpha(static_cast<unsigned char>(text.back())))
            throw std::invalid_argument("trash.keep: '" + text + "' has no unit: give minutes, hours or days (90m, 2h, 7d), or off");
        return parseDuration(text);
    }

    std::string keepTimeToString(const std::chrono::seconds time) {
        if (time.count() == 0) return "off";
        // Hours up to two days, as people say it: "24h", "36h", "7d".
        if (time < std::chrono::hours(48) && time.count() % 3600 == 0) return std::to_string(time.count() / 3600) + "h";
        return durationToString(time);
    }

    void validateTransfer(const TransferConfig &c) {
        constexpr uint64_t kMaxPart = 4ull << 30;
        const auto need = [](const bool ok, const char* rule) {
            if (!ok) throw std::invalid_argument(std::string("transfer: ") + rule);
        };
        need(c.part_min_bytes >= 1, "part_min_bytes must be at least 1");
        need(c.part_min_bytes <= c.part_default_bytes, "part_min_bytes must not exceed part_default_bytes");
        need(c.part_default_bytes <= c.max_part_bytes, "part_default_bytes must not exceed max_part_bytes");
        need(c.max_part_bytes <= kMaxPart, "max_part_bytes must not exceed 4294967296 (4.29 GB)");
        need(c.http.max_part_bytes <= c.max_part_bytes, "http.max_part_bytes must not exceed max_part_bytes");
        need(c.part_min_bytes <= c.http.max_part_bytes, "part_min_bytes must not exceed http.max_part_bytes");
        need(c.max_parts_in_flight >= 1 && c.max_parts_in_flight <= 16, "max_parts_in_flight must be 1 to 16");
        need(c.commit_workers >= 1 && c.commit_workers <= 8, "commit_workers must be 1 to 8");
        need(c.max_session_files >= 1 && c.max_session_files <= 65536, "max_session_files must be 1 to 65536");
        need(c.session_idle_ttl_hours >= 1, "session_idle_ttl_hours must be at least 1");
        need(c.session_max_age_hours >= 1, "session_max_age_hours must be at least 1");
    }

    void to_json(nlohmann::json &j, const TransferHttpConfig &c) { j = {{"max_part_bytes", c.max_part_bytes}}; }

    void from_json(const nlohmann::json &j, TransferHttpConfig &c) {
        c.max_part_bytes = j.value("max_part_bytes", TransferHttpConfig{}.max_part_bytes);
    }

    void to_json(nlohmann::json &j, const TransferConfig &c) {
        j = {
            {"part_default_bytes", c.part_default_bytes},
            {"part_min_bytes", c.part_min_bytes},
            {"max_part_bytes", c.max_part_bytes},
            {"max_parts_in_flight", c.max_parts_in_flight},
            {"max_file_bytes", c.max_file_bytes},
            {"max_session_files", c.max_session_files},
            {"commit_workers", c.commit_workers},
            {"session_idle_ttl_hours", c.session_idle_ttl_hours},
            {"session_max_age_hours", c.session_max_age_hours},
            {"http", c.http}
        };
    }

    // A key left out keeps its default; the result is validated as config.yaml is (settings.update answers invalid).
    void from_json(const nlohmann::json &j, TransferConfig &c) {
        const TransferConfig d;
        c.part_default_bytes = j.value("part_default_bytes", d.part_default_bytes);
        c.part_min_bytes = j.value("part_min_bytes", d.part_min_bytes);
        c.max_part_bytes = j.value("max_part_bytes", d.max_part_bytes);
        c.max_parts_in_flight = j.value("max_parts_in_flight", d.max_parts_in_flight);
        c.max_file_bytes = j.value("max_file_bytes", d.max_file_bytes);
        c.max_session_files = j.value("max_session_files", d.max_session_files);
        c.commit_workers = j.value("commit_workers", d.commit_workers);
        c.session_idle_ttl_hours = j.value("session_idle_ttl_hours", d.session_idle_ttl_hours);
        c.session_max_age_hours = j.value("session_max_age_hours", d.session_max_age_hours);
        c.http = d.http;
        if (j.contains("http")) j.at("http").get_to(c.http);
        validateTransfer(c);
    }
} // namespace vh::config
