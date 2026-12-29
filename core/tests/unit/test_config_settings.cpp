// config.yaml / settings JSON for the keys #164 renamed, moved or wired up: sharing.*, vaults.s3.* and the two
// max_connections caps. Upgraded hosts keep their config.yaml (the package never rewrites it), so the old spellings
// must keep their values, the new ones must win when both are present, and the console's JSON must round-trip.

#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "protocols/ws/RefreshCookie.hpp"
#include "config/config_yaml.hpp"
#include "fuse/Service.hpp"
#include "ops/Config.hpp"
#include "ops/Error.hpp"
#include "platform/Mount.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <unistd.h>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace vh::test_config_settings {

namespace fs = std::filesystem;
using json = nlohmann::json;

class ConfigSettingsTest : public ::testing::Test {
protected:
    config::Config load(const std::string& yaml, std::vector<std::string>* deprecations = nullptr) {
        path_ = fs::temp_directory_path() / ("vh-config-settings-" + std::to_string(::getpid()) + ".yaml");
        std::ofstream(path_) << yaml;
        return config::loadConfig(path_.string(), deprecations);
    }
    void TearDown() override {
        if (!path_.empty()) fs::remove(path_);
    }
    fs::path path_;
};

bool mentions(const std::vector<std::string>& messages, const std::string& needle) {
    return std::ranges::any_of(messages, [&](const std::string& m) { return m.find(needle) != std::string::npos; });
}

TEST_F(ConfigSettingsTest, MissingSectionsKeepTheDefaults) {
    std::vector<std::string> deprecations;
    const auto cfg = load("dev:\n  enabled: false\n", &deprecations);
    EXPECT_TRUE(cfg.sharing.enabled);
    EXPECT_TRUE(cfg.sharing.enable_anonymous);
    EXPECT_TRUE(cfg.sharing.enable_email_validated);
    EXPECT_EQ(cfg.vaults.s3.default_remote_sync_strategy, "hybrid");
    EXPECT_EQ(cfg.vaults.s3.default_remote_conflict_policy, "auto");
    EXPECT_EQ(cfg.websocket.max_connections, 1024u);
    EXPECT_EQ(cfg.http_preview.max_connections, 512u);
    EXPECT_TRUE(deprecations.empty());
}

TEST_F(ConfigSettingsTest, NewKeysParse) {
    std::vector<std::string> deprecations;
    const auto cfg = load(R"(
sharing:
  enabled: true
  enable_anonymous: false
  enable_email_validated: true
vaults:
  s3:
    default_remote_sync_strategy: mirror
    default_remote_conflict_policy: keep_newest
websocket_server:
  max_connections: 64
)", &deprecations);
    EXPECT_FALSE(cfg.sharing.enable_anonymous);
    EXPECT_TRUE(cfg.sharing.enable_email_validated);
    EXPECT_EQ(cfg.vaults.s3.default_remote_sync_strategy, "mirror");
    EXPECT_EQ(cfg.vaults.s3.default_remote_conflict_policy, "keep_newest");
    EXPECT_EQ(cfg.websocket.max_connections, 64u);
    EXPECT_TRUE(deprecations.empty());
}

// An upgraded host's config.yaml: the old names still carry the operator's values, and each one is reported.
TEST_F(ConfigSettingsTest, LegacyKeysKeepTheirValuesAndAreReported) {
    std::vector<std::string> deprecations;
    const auto cfg = load(R"(
s3_gateway:
  enabled: false
  default_remote_sync_strategy: sync
  default_remote_conflict_policy: keep_remote
sharing:
  enabled: true
  enable_public_links: false
)", &deprecations);
    EXPECT_FALSE(cfg.sharing.enable_email_validated);
    EXPECT_TRUE(cfg.sharing.enable_anonymous);
    EXPECT_EQ(cfg.vaults.s3.default_remote_sync_strategy, "mirror") << "sync is its old name";
    EXPECT_EQ(cfg.vaults.s3.default_remote_conflict_policy, "keep_remote");
    ASSERT_EQ(deprecations.size(), 3u);
    EXPECT_TRUE(mentions(deprecations, "sharing.enable_public_links is deprecated: rename it to sharing.enable_email_validated"));
    EXPECT_TRUE(mentions(deprecations, "s3_gateway.default_remote_sync_strategy is deprecated: move it to vaults.s3"));
    EXPECT_TRUE(mentions(deprecations, "s3_gateway.default_remote_conflict_policy is deprecated: move it to vaults.s3"));
}

TEST_F(ConfigSettingsTest, NewKeysWinOverLegacyOnes) {
    std::vector<std::string> deprecations;
    const auto cfg = load(R"(
s3_gateway:
  default_remote_sync_strategy: sync
  default_remote_conflict_policy: keep_remote
vaults:
  s3:
    default_remote_sync_strategy: cache
    default_remote_conflict_policy: keep_local
sharing:
  enable_public_links: false
  enable_email_validated: true
)", &deprecations);
    EXPECT_TRUE(cfg.sharing.enable_email_validated);
    EXPECT_EQ(cfg.vaults.s3.default_remote_sync_strategy, "cache");
    EXPECT_EQ(cfg.vaults.s3.default_remote_conflict_policy, "keep_local");
    ASSERT_EQ(deprecations.size(), 3u);
    for (const auto& message : deprecations) EXPECT_NE(message.find("ignored"), std::string::npos) << message;
}

// A typo in the address of links is said in the log. The server starts, and links have the address their maker uses.
TEST_F(ConfigSettingsTest, AnAddressThatIsNoneIsIgnoredAndReported) {
    std::vector<std::string> deprecations;
    using Urls = std::vector<std::string>;
    EXPECT_EQ(load("sharing:\n  public_urls: https://files.example.com/\n", &deprecations).sharing.public_urls, Urls{"https://files.example.com"});
    EXPECT_EQ(load("sharing:\n  public_urls:\n", &deprecations).sharing.public_urls, Urls{});
    EXPECT_EQ(load("sharing:\n  public_urls: [https://a.example.com, https://B.example.com]\n", &deprecations).sharing.public_urls,
              (Urls{"https://a.example.com", "https://b.example.com"}));
    EXPECT_TRUE(deprecations.empty());
    EXPECT_EQ(load("sharing:\n  public_urls:\n    - files.example.com\n    - https://a.example.com\n", &deprecations).sharing.public_urls,
              Urls{"https://a.example.com"});
    ASSERT_EQ(deprecations.size(), 1u);
    EXPECT_TRUE(mentions(deprecations, "'files.example.com' is ignored"));
}

// Nothing read the old gateway keys before #164, so they may hold anything; that must not stop the daemon.
TEST_F(ConfigSettingsTest, InvalidLegacyValueIsReportedNotFatal) {
    std::vector<std::string> deprecations;
    config::Config cfg;
    ASSERT_NO_THROW(cfg = load("s3_gateway:\n  default_remote_conflict_policy: keep_both\n", &deprecations));
    EXPECT_EQ(cfg.vaults.s3.default_remote_conflict_policy, "auto");
    ASSERT_EQ(deprecations.size(), 1u);
    EXPECT_TRUE(mentions(deprecations, "'keep_both' is not valid"));
}

TEST_F(ConfigSettingsTest, InvalidNewValueRefusesToLoad) {
    EXPECT_THROW((void)load("vaults:\n  s3:\n    default_remote_sync_strategy: smart\n"), std::invalid_argument);
    EXPECT_EQ(load("vaults:\n  s3:\n    default_remote_sync_strategy: sync\n").vaults.s3.default_remote_sync_strategy, "mirror");
    EXPECT_THROW((void)load("vaults:\n  s3:\n    default_remote_conflict_policy: overwrite\n"), std::invalid_argument);
}

// mount.mode (#262). A typo refuses to start on every platform. A platform with no FUSE runtime (macOS) never mounts:
// a mode an earlier build accepted there is read as disabled with a warning, never a reason to refuse to start. Where
// FUSE exists (Linux) every known mode is kept as written, and fuse::mountStatus() reports what can't be mounted.
TEST_F(ConfigSettingsTest, MountModeTypoRefusesToLoad) {
    EXPECT_THROW((void)load("mount:\n  mode: multi-user\n"), std::invalid_argument);
}

TEST_F(ConfigSettingsTest, MountModeThisPlatformNeverMountsRunsDisabled) {
    for (const std::string mode : {"service_private", "multiuser"}) {
        SCOPED_TRACE(mode);
        std::vector<std::string> deprecations;
        config::Config cfg;
        ASSERT_NO_THROW(cfg = load("mount:\n  mode: " + mode + "\n", &deprecations));
        if (platform::mount::fuseRuntimeAvailable()) {
            EXPECT_EQ(cfg.mount.mode, mode);
            EXPECT_TRUE(deprecations.empty());
        } else {
            EXPECT_EQ(cfg.mount.mode, "disabled");
            ASSERT_EQ(deprecations.size(), 1u);
            EXPECT_TRUE(mentions(deprecations, "mount.mode '" + mode + "' is not available"));
            EXPECT_TRUE(mentions(deprecations, "Vaulthalla Desktop"));
        }
    }
    std::vector<std::string> deprecations;
    EXPECT_EQ(load("mount:\n  mode: disabled\n", &deprecations).mount.mode, "disabled");
    EXPECT_TRUE(deprecations.empty());
}

// The platform seam: macOS provides only disabled, Linux only multiuser (as it always has), neither service_private.
TEST(MountPlatform, ModesMatchTheFuseRuntime) {
    EXPECT_TRUE(platform::mount::supportsMode(platform::mount::defaultMode()));
    EXPECT_FALSE(platform::mount::supportsMode("service_private"));
    if (platform::mount::fuseRuntimeAvailable()) {
        EXPECT_EQ(platform::mount::defaultMode(), "multiuser");
    } else {
        EXPECT_EQ(platform::mount::defaultMode(), "disabled");
        EXPECT_FALSE(platform::mount::supportsMode("multiuser"));
    }
}

// Health and `vh status` where the server never mounts (macOS): disabled, saying where Finder access comes from,
// whatever config.yaml asked for. Linux mounts; its status is proven by make itest.
TEST_F(ConfigSettingsTest, MountStatusWhereTheServerNeverMounts) {
    if (platform::mount::fuseRuntimeAvailable()) GTEST_SKIP() << "this platform mounts; make itest proves its status";
    EXPECT_FALSE(fuse::kernelBridgeBuilt());
    EXPECT_EQ(fuse::makeService(), nullptr);
    struct Restore {
        config::Config saved;
        ~Restore() { config::Registry::set(saved); }
    } restore{config::Registry::get()};
    for (const std::string yaml : {"dev:\n  enabled: false\n", "mount:\n  mode: disabled\n",
                                   "mount:\n  mode: service_private\n", "mount:\n  mode: multiuser\n"}) {
        SCOPED_TRACE(yaml);
        config::Registry::set(load(yaml));
        const auto status = fuse::mountStatus();
        EXPECT_EQ(status.configuredMode, "disabled");
        EXPECT_EQ(status.state, "disabled");
        EXPECT_EQ(status.backend, "none");
        EXPECT_EQ(status.isolation, "not_applicable");
        EXPECT_NE(status.detail.find("Finder access is provided by Vaulthalla Desktop"), std::string::npos)
            << status.detail;
    }
}

// What a saved setting is written as (config::Registry::save): the new keys only.
TEST(ConfigSettingsSerialization, YamlRoundTripWritesOnlyTheNewKeys) {
    config::Config cfg;
    cfg.sharing.enable_anonymous = false;
    cfg.vaults.s3.default_remote_sync_strategy = "mirror";
    cfg.vaults.s3.default_remote_conflict_policy = "ask";

    const auto sharing = YAML::convert<config::SharingConfig>::encode(cfg.sharing);
    const auto vaults = YAML::convert<config::VaultsConfig>::encode(cfg.vaults);
    const auto gateway = YAML::convert<config::S3GatewayConfig>::encode(cfg.s3_gateway);
    EXPECT_FALSE(sharing["enable_public_links"]);
    EXPECT_FALSE(gateway["default_remote_sync_strategy"]);
    EXPECT_FALSE(gateway["default_remote_conflict_policy"]);

    config::SharingConfig sharingBack;
    config::VaultsConfig vaultsBack;
    ASSERT_TRUE(YAML::convert<config::SharingConfig>::decode(YAML::Load(YAML::Dump(sharing)), sharingBack));
    ASSERT_TRUE(YAML::convert<config::VaultsConfig>::decode(YAML::Load(YAML::Dump(vaults)), vaultsBack));
    EXPECT_EQ(json(sharingBack), json(cfg.sharing));
    EXPECT_EQ(json(vaultsBack), json(cfg.vaults));
}

// sharing.public_urls: https addresses and nothing behind them, however they are written. A client that doesn't know them leaves
// them.
TEST(ConfigSettingsSerialization, PublicAddressesAreAddressesOrNone) {
    using Urls = std::vector<std::string>;
    EXPECT_EQ(config::publicUrls({"https://Files.Example.com/", " ", "https://files.example.com", "https://files.example.com:8443"}),
              (Urls{"https://files.example.com", "https://files.example.com:8443"}));
    EXPECT_EQ(config::publicUrls({""}), Urls{});
    for (const auto* bad : {"files.example.com", "http://files.example.com", "https://files.example.com/vault", "https://a b"})
        EXPECT_THROW((void)config::publicUrls({bad}), std::invalid_argument) << bad;
    Urls many;
    for (int i = 0; i < 17; ++i) many.push_back("https://" + std::to_string(i) + ".example.com");
    EXPECT_THROW((void)config::publicUrls(many), std::invalid_argument);

    config::SharingConfig sharing;
    json{{"public_urls", {"https://Files.example.com/", "https://files.example.org"}}}.get_to(sharing);
    const Urls both{"https://files.example.com", "https://files.example.org"};
    EXPECT_EQ(sharing.public_urls, both);
    json{{"enabled", true}}.get_to(sharing);
    EXPECT_EQ(sharing.public_urls, both);
    config::SharingConfig back;
    ASSERT_TRUE(YAML::convert<config::SharingConfig>::decode(YAML::Load(YAML::Dump(YAML::convert<config::SharingConfig>::encode(sharing))), back));
    EXPECT_EQ(back.public_urls, both);
    json{{"public_urls", json::array()}}.get_to(sharing);
    ASSERT_TRUE(YAML::convert<config::SharingConfig>::decode(YAML::Load(YAML::Dump(YAML::convert<config::SharingConfig>::encode(sharing))), back));
    EXPECT_EQ(back.public_urls, Urls{});
}

// The quota for links: a day, a week or a month, and never "no limit" by a volume of 0.
TEST_F(ConfigSettingsTest, TheShareQuotaIsReadAsItIsWritten) {
    const auto none = load("sharing:\n  enabled: true\n").sharing;
    EXPECT_FALSE(none.enable_max_share_bandwidth);
    EXPECT_EQ(none.max_share_bandwidth_period, "1d");
    EXPECT_EQ(none.max_share_bandwidth_volume_bytes, 3'000'000'000'000u);
    const auto quota = load("sharing:\n  enable_max_share_bandwidth: true\n  max_share_bandwidth_period: 1mo\n  max_share_bandwidth_volume: 50G\n").sharing;
    EXPECT_TRUE(quota.enable_max_share_bandwidth);
    EXPECT_EQ(quota.max_share_bandwidth_period, "1m");
    EXPECT_EQ(quota.max_share_bandwidth_volume_bytes, 50'000'000'000u);
    EXPECT_EQ(load("sharing:\n  max_share_bandwidth_volume: 3TiB\n").sharing.max_share_bandwidth_volume_bytes, 3ULL << 40);
    for (const std::string bad : {"max_share_bandwidth_volume: 0", "max_share_bandwidth_volume: 50", "max_share_bandwidth_period: 1y", "max_share_bandwidth_period: 30m"})
        EXPECT_ANY_THROW((void)load("sharing:\n  " + bad + "\n")) << bad;

    config::SharingConfig sharing, back;
    json{{"enable_max_share_bandwidth", true}, {"max_share_bandwidth_period", "1w"}, {"max_share_bandwidth_volume_bytes", 7'500'000'000'000}}.get_to(sharing);
    ASSERT_TRUE(YAML::convert<config::SharingConfig>::decode(YAML::Load(YAML::Dump(YAML::convert<config::SharingConfig>::encode(sharing))), back));
    EXPECT_EQ(json(back), json(sharing));
    // A client that doesn't know it leaves it.
    json{{"enabled", true}}.get_to(sharing);
    EXPECT_TRUE(sharing.enable_max_share_bandwidth);
    EXPECT_EQ(sharing.max_share_bandwidth_period, "1w");
    EXPECT_THROW(json({{"max_share_bandwidth_volume_bytes", 0}}).get_to(sharing), std::invalid_argument);
    EXPECT_THROW(json({{"max_share_bandwidth_period", "2d"}}).get_to(sharing), std::invalid_argument);
}

// Sizes come back from a saved file as they were set, whole MiB or not (they were saved under a key nothing read).
TEST(ConfigSettingsSerialization, SizesSurviveASavedFile) {
    for (const uintmax_t size : {uintmax_t{512} << 20, uintmax_t{1'000'000}}) {
        config::HttpPreviewConfig preview, previewBack;
        preview.max_preview_size_bytes = size;
        const auto saved = YAML::Dump(YAML::convert<config::HttpPreviewConfig>::encode(preview));
        ASSERT_TRUE(YAML::convert<config::HttpPreviewConfig>::decode(YAML::Load(saved), previewBack));
        EXPECT_EQ(previewBack.max_preview_size_bytes, size) << saved;

        config::S3GatewayConfig gateway, gatewayBack;
        gateway.max_body_size_bytes = size;
        const auto savedGateway = YAML::Dump(YAML::convert<config::S3GatewayConfig>::encode(gateway));
        ASSERT_TRUE(YAML::convert<config::S3GatewayConfig>::decode(YAML::Load(savedGateway), gatewayBack));
        EXPECT_EQ(gatewayBack.max_body_size_bytes, size) << savedGateway;
    }
    config::HttpPreviewConfig preview;
    ASSERT_TRUE(YAML::convert<config::HttpPreviewConfig>::decode(YAML::Load("max_preview_size_bytes: 536870912"), preview));
    EXPECT_EQ(preview.max_preview_size_bytes, uintmax_t{512} << 20);
    ASSERT_TRUE(YAML::convert<config::HttpPreviewConfig>::decode(YAML::Load("enabled: true"), preview));
    EXPECT_EQ(preview.max_preview_size_bytes, config::MAX_PREVIEW_SIZE_BYTES);
}

// Protocol 1 has websocket_server.max_upload_size_bytes: it reports the one upload limit and sets nothing.
TEST(ConfigSettingsSerialization, TheOldUploadSizeReportsTheTransferLimit) {
    config::Config cfg;
    EXPECT_EQ(json(cfg)["websocket_server"]["max_upload_size_bytes"], config::TransferConfig::kLargestFileBytes);
    cfg.transfer.max_file_bytes = 5000;
    json doc = cfg;
    EXPECT_EQ(doc["websocket_server"]["max_upload_size_bytes"], 5000);
    doc["websocket_server"]["max_upload_size_bytes"] = 7;
    EXPECT_EQ(json(config::Config(doc))["websocket_server"]["max_upload_size_bytes"], 5000);
}

TEST(ConfigSettingsSerialization, JsonRoundTripAndLegacyAliases) {
    config::Config cfg;
    cfg.sharing.enable_email_validated = false;
    cfg.vaults.s3.default_remote_conflict_policy = "keep_newest";
    cfg.websocket.max_connections = 77;

    const json doc = cfg;
    EXPECT_TRUE(doc.at("vaults").at("s3").contains("default_remote_sync_strategy"));
    EXPECT_FALSE(doc.at("s3_gateway").contains("default_remote_sync_strategy"));
    EXPECT_FALSE(doc.at("sharing").contains("enable_public_links"));
    const config::Config back(doc);
    EXPECT_EQ(json(back), doc);

    // A pre-#164 API client: old spellings apply when the new ones are absent...
    json legacy = doc;
    legacy.erase("vaults");
    legacy["s3_gateway"]["default_remote_sync_strategy"] = "sync";
    legacy["sharing"].erase("enable_email_validated");
    legacy["sharing"]["enable_public_links"] = false;
    const config::Config fromLegacy(legacy);
    EXPECT_EQ(fromLegacy.vaults.s3.default_remote_sync_strategy, "mirror") << "sync is its old name";
    EXPECT_FALSE(fromLegacy.sharing.enable_email_validated);

    // ...and lose to them when both are sent.
    json both = doc;
    both["s3_gateway"]["default_remote_sync_strategy"] = "sync";
    both["sharing"]["enable_public_links"] = true;
    const config::Config fromBoth(both);
    EXPECT_EQ(fromBoth.vaults.s3.default_remote_sync_strategy, "hybrid");
    EXPECT_FALSE(fromBoth.sharing.enable_email_validated);
}

// settings.update and the CLI share ops::config's validation.
TEST(ConfigSettingsValidation, RefusesUnknownVaultDefaultsAndZeroCaps) {
    const json current = config::Registry::get();

    auto doc = current;
    doc["vaults"]["s3"]["default_remote_conflict_policy"] = "keep_both";
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);

    doc = current;
    doc["vaults"]["s3"]["default_remote_sync_strategy"] = "smart";
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);

    doc = current;
    doc["websocket_server"]["max_connections"] = 0;
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);

    doc = current;
    doc["http_preview_server"]["max_connections"] = 0;
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);

    doc = current;
    doc["vaults"]["s3"]["default_remote_conflict_policy"] = "ask";
    doc["sharing"]["enable_anonymous"] = false;
    EXPECT_NO_THROW(ops::config::validateSettings(doc));
}

// Rollup retention used to be a hard-coded 365 days for both tiers, so the 5-minute tier (read only for windows up to
// 7 days) grew to most of the database. Each tier now has its own key; old configs get the defaults.
TEST_F(ConfigSettingsTest, StatsRollupRetentionDefaultsAndClamps) {
    const auto old = load("stats_snapshots:\n  enabled: true\n  retention_days: 14\n");
    EXPECT_EQ(old.stats_snapshots.retention_days, 14u);
    EXPECT_EQ(old.stats_snapshots.rollup_5m_retention_days, 30u);
    EXPECT_EQ(old.stats_snapshots.rollup_1h_retention_days, 365u);

    const auto set = load("stats_snapshots:\n  rollup_5m_retention_days: 10\n  rollup_1h_retention_days: 90\n");
    EXPECT_EQ(set.stats_snapshots.retention_days, 30u);
    EXPECT_EQ(set.stats_snapshots.rollup_5m_retention_days, 10u);
    EXPECT_EQ(set.stats_snapshots.rollup_1h_retention_days, 90u);

    // At least a day each, and the coarser tier is never dropped before the finer one.
    const auto clamped = load("stats_snapshots:\n  rollup_5m_retention_days: 0\n  rollup_1h_retention_days: 0\n");
    EXPECT_EQ(clamped.stats_snapshots.rollup_5m_retention_days, 1u);
    EXPECT_EQ(clamped.stats_snapshots.rollup_1h_retention_days, 1u);
    const auto inverted = load("stats_snapshots:\n  rollup_5m_retention_days: 60\n  rollup_1h_retention_days: 7\n");
    EXPECT_EQ(inverted.stats_snapshots.rollup_5m_retention_days, 60u);
    EXPECT_EQ(inverted.stats_snapshots.rollup_1h_retention_days, 60u);
}

TEST(ConfigSettingsSerialization, StatsRollupRetentionRoundTripsThroughYamlAndJson) {
    config::StatsSnapshotsConfig cfg;
    cfg.retention_days = 21;
    cfg.rollup_5m_retention_days = 9;
    cfg.rollup_1h_retention_days = 120;

    config::StatsSnapshotsConfig fromYaml;
    ASSERT_TRUE(YAML::convert<config::StatsSnapshotsConfig>::decode(
        YAML::Load(YAML::Dump(YAML::convert<config::StatsSnapshotsConfig>::encode(cfg))), fromYaml));
    EXPECT_EQ(json(fromYaml), json(cfg));

    const json doc = cfg;
    EXPECT_EQ(doc.at("rollup_5m_retention_days"), 9);
    EXPECT_EQ(doc.at("rollup_1h_retention_days"), 120);
    EXPECT_EQ(json(doc.get<config::StatsSnapshotsConfig>()), doc);

    // An older console that doesn't know the keys keeps the defaults; the settings JSON clamps like YAML.
    json legacy = doc;
    legacy.erase("rollup_5m_retention_days");
    legacy.erase("rollup_1h_retention_days");
    const auto fromLegacy = legacy.get<config::StatsSnapshotsConfig>();
    EXPECT_EQ(fromLegacy.rollup_5m_retention_days, 30u);
    EXPECT_EQ(fromLegacy.rollup_1h_retention_days, 365u);
    json inverted = doc;
    inverted["rollup_5m_retention_days"] = 0;
    inverted["rollup_1h_retention_days"] = 0;
    const auto fromInverted = inverted.get<config::StatsSnapshotsConfig>();
    EXPECT_EQ(fromInverted.rollup_5m_retention_days, 1u);
    EXPECT_EQ(fromInverted.rollup_1h_retention_days, 1u);
}

// The shipped default config uses the new keys only (an install never starts with a deprecation warning).
TEST(ShippedConfig, UsesTheNewKeysWithTheirDefaults) {
    // This tree's deploy/config/config.yaml (VH_PATH_TO_CONFIG may point at another checkout's).
    const auto path = fs::path(VH_TEST_ASSETS_DIR).parent_path().parent_path() / "deploy" / "config" / "config.yaml";
    ASSERT_TRUE(fs::exists(path)) << path;
    std::vector<std::string> deprecations;
    const auto cfg = config::loadConfig(path.string(), &deprecations);
    EXPECT_TRUE(deprecations.empty()) << deprecations.front();
    EXPECT_TRUE(cfg.sharing.enabled);
    EXPECT_TRUE(cfg.sharing.enable_anonymous);
    EXPECT_TRUE(cfg.sharing.enable_email_validated);
    EXPECT_EQ(cfg.vaults.s3.default_remote_sync_strategy, "hybrid");
    EXPECT_EQ(cfg.vaults.s3.default_remote_conflict_policy, "auto");
    EXPECT_EQ(cfg.websocket.max_connections, 1024u);
    EXPECT_EQ(cfg.http_preview.max_connections, 512u);
    EXPECT_EQ(cfg.stats_snapshots.retention_days, 30u);
    EXPECT_EQ(cfg.stats_snapshots.rollup_5m_retention_days, 30u);
    EXPECT_EQ(cfg.stats_snapshots.rollup_1h_retention_days, 365u);
    EXPECT_EQ(json(cfg.transfer), json(config::TransferConfig{})) << "the shipped transfer section is the defaults";
    EXPECT_EQ(json(cfg.auth.webauthn), json(config::WebAuthnConfig{})) << "passkeys ship unconfigured";
    EXPECT_EQ(cfg.cloud.endpoint, config::CloudConfig{}.endpoint);
}

// cloud.endpoint (design/cloud/server-link.md): https, or http only to localhost; config.yaml only.
TEST_F(ConfigSettingsTest, CloudEndpointIsHttpsOrLocalhost) {
    EXPECT_EQ(load("dev:\n  enabled: false\n").cloud.endpoint, "https://api.vaulthalla.cloud");
    EXPECT_EQ(load("cloud:\n  endpoint: https://staging.vaulthalla.cloud/\n").cloud.endpoint,
              "https://staging.vaulthalla.cloud/");
    EXPECT_EQ(load("cloud:\n  endpoint: http://127.0.0.1:8085\n").cloud.endpoint, "http://127.0.0.1:8085");
    for (const auto* bad : {"http://api.vaulthalla.cloud", "ftp://x", "api.vaulthalla.cloud", "https://x/v1",
                            "https://user@x", "http://localhost.evil.test"})
        EXPECT_THROW((void)load(std::string("cloud:\n  endpoint: ") + bad + "\n"), std::invalid_argument) << bad;
}


// transfer.* (resumable uploads): every key optional, out-of-range values refused (never clamped), and the same keys
// round-trip through YAML and JSON.
TEST_F(ConfigSettingsTest, TransferDefaultsParseAndRefuseOutOfRange) {
    const auto defaults = load("dev:\n  enabled: false\n");
    EXPECT_EQ(defaults.transfer.part_default_bytes, 64ull << 20);
    EXPECT_EQ(defaults.transfer.part_min_bytes, 1ull << 20);
    EXPECT_EQ(defaults.transfer.max_part_bytes, 512ull << 20);
    EXPECT_EQ(defaults.transfer.http.max_part_bytes, 64ull << 20);
    EXPECT_EQ(defaults.transfer.max_parts_in_flight, 4u);
    EXPECT_EQ(defaults.transfer.commit_workers, 2u);
    EXPECT_EQ(defaults.transfer.session_idle_ttl_hours, 24u);
    EXPECT_EQ(defaults.transfer.session_max_age_hours, 168u);

    const auto set = load("transfer:\n  max_parts_in_flight: 8\n  http:\n    max_part_bytes: 95000000\n");
    EXPECT_EQ(set.transfer.max_parts_in_flight, 8u);
    EXPECT_EQ(set.transfer.http.max_part_bytes, 95000000u);
    EXPECT_EQ(set.transfer.max_part_bytes, 512ull << 20) << "a key left out keeps its default";

    for (const auto* bad : {"transfer:\n  max_parts_in_flight: 0\n", "transfer:\n  max_parts_in_flight: 17\n",
                            "transfer:\n  commit_workers: 9\n", "transfer:\n  max_part_bytes: 4294967297\n",
                            "transfer:\n  part_min_bytes: 0\n", "transfer:\n  part_default_bytes: 1024\n",
                            "transfer:\n  http:\n    max_part_bytes: 1073741824\n",
                            "transfer:\n  http:\n    max_part_bytes: 1024\n",
                            "transfer:\n  session_idle_ttl_hours: 0\n"})
        EXPECT_THROW((void)load(bad), std::invalid_argument) << bad;
}

TEST(ConfigSettingsSerialization, TransferRoundTripsAndSettingsUpdateRefusesOutOfRange) {
    config::Config cfg;
    cfg.transfer.max_parts_in_flight = 6;
    cfg.transfer.http.max_part_bytes = 32ull << 20;
    const auto node = YAML::convert<config::TransferConfig>::encode(cfg.transfer);
    config::TransferConfig back;
    ASSERT_TRUE(YAML::convert<config::TransferConfig>::decode(node, back));
    EXPECT_EQ(json(back), json(cfg.transfer));
    EXPECT_EQ(json(cfg).at("transfer").get<config::TransferConfig>().max_parts_in_flight, 6u);

    const json current = config::Registry::get();
    auto doc = current;
    doc["transfer"]["commit_workers"] = 0;
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);
    doc = current;
    doc["transfer"]["http"]["max_part_bytes"] = (1ull << 30);
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);
    doc = current;
    doc["transfer"]["max_parts_in_flight"] = 8;
    EXPECT_NO_THROW(ops::config::validateSettings(doc));
}


// #320: the loader read auth.token_expiry_minutes, but the shipped config.yaml (and the docs) say
// access_token_expiry_minutes, so an operator's access-token lifetime was silently ignored. Both spellings exist in
// installed files (a console save wrote the old one), so the old key stays as a reported alias and the shipped key wins.
TEST_F(ConfigSettingsTest, AccessTokenLifetimeHonoursTheShippedKey) {
    std::vector<std::string> deprecations;
    const auto shipped = load("auth:\n  access_token_expiry_minutes: 15\n  refresh_token_expiry_days: 2\n", &deprecations);
    EXPECT_EQ(shipped.auth.access_token_expiry_minutes, 15u);
    EXPECT_EQ(shipped.auth.refresh_token_expiry_days, 2u);
    EXPECT_TRUE(deprecations.empty());

    deprecations.clear();
    const auto legacy = load("auth:\n  token_expiry_minutes: 20\n", &deprecations);
    EXPECT_EQ(legacy.auth.access_token_expiry_minutes, 20u) << "the old spelling still applies";
    ASSERT_EQ(deprecations.size(), 1u);
    EXPECT_NE(deprecations.front().find("auth.token_expiry_minutes is deprecated"), std::string::npos);

    deprecations.clear();
    const auto both = load("auth:\n  token_expiry_minutes: 20\n  access_token_expiry_minutes: 5\n", &deprecations);
    EXPECT_EQ(both.auth.access_token_expiry_minutes, 5u) << "the shipped key wins";
    ASSERT_EQ(deprecations.size(), 1u);
    EXPECT_NE(deprecations.front().find("ignored"), std::string::npos);
}

TEST(ConfigSettingsSerialization, AuthWritesTheShippedKey) {
    config::AuthConfig auth;
    auth.access_token_expiry_minutes = 42;
    const auto node = YAML::convert<config::AuthConfig>::encode(auth);
    EXPECT_FALSE(node["token_expiry_minutes"]);
    ASSERT_TRUE(node["access_token_expiry_minutes"]);
    config::AuthConfig back;
    ASSERT_TRUE(YAML::convert<config::AuthConfig>::decode(YAML::Load(YAML::Dump(node)), back));
    EXPECT_EQ(back.access_token_expiry_minutes, 42u);
}

// #320: the refresh cookie's Max-Age was a fixed 604800 (7 days) whatever auth.refresh_token_expiry_days said.
TEST(RefreshCookie, MaxAgeFollowsTheConfiguredLifetime) {
    using protocols::ws::refreshCookie;
    EXPECT_NE(refreshCookie("refresh", "t", 1, false).find("; Max-Age=86400"), std::string::npos);
    EXPECT_NE(refreshCookie("refresh", "t", 30, false).find("; Max-Age=2592000"), std::string::npos);
    const auto cookie = refreshCookie("share_refresh", "abc", 7, true);
    EXPECT_EQ(cookie, "share_refresh=abc; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800; Secure");
    EXPECT_EQ(refreshCookie("refresh", "t", 7, false).find("Secure"), std::string::npos);
}


// #355: auth.webauthn is explicit configuration (never request headers), validated the same way from config.yaml and
// settings.update: a host-name rp_id (never an IP), exact origins under it, and nothing half-configured.
TEST_F(ConfigSettingsTest, WebAuthnRelyingPartyParsesAndRefusesBadValues) {
    const auto unset = load("auth:\n  access_token_expiry_minutes: 15\n");
    EXPECT_TRUE(unset.auth.webauthn.rp_id.empty()) << "passkeys stay unavailable until an rp_id is set";
    EXPECT_TRUE(unset.auth.webauthn.origins.empty());
    EXPECT_EQ(unset.auth.webauthn.rp_name, "Vaulthalla");

    const auto set = load("auth:\n  webauthn:\n    rp_id: vault.example.com\n    rp_name: Acme Vault\n"
                          "    origins: [https://vault.example.com, https://vault.example.com:8443]\n");
    EXPECT_EQ(set.auth.webauthn.rp_id, "vault.example.com");
    EXPECT_EQ(set.auth.webauthn.rp_name, "Acme Vault");
    EXPECT_EQ(set.auth.webauthn.origins, (std::vector<std::string>{"https://vault.example.com",
                                                                    "https://vault.example.com:8443"}));

    for (const auto* bad : {"auth:\n  webauthn:\n    rp_id: 192.168.1.10\n    origins: [https://192.168.1.10]\n",
                            "auth:\n  webauthn:\n    rp_id: vault.example.com\n",
                            "auth:\n  webauthn:\n    rp_id: vault.example.com\n    origins: [https://evil.example]\n",
                            "auth:\n  webauthn:\n    origins: [https://vault.example.com]\n",
                            "auth:\n  webauthn:\n    rp_id: vault.example.com\n    origins: https://vault.example.com\n",
                            "auth:\n  webauthn: on\n"})
        EXPECT_ANY_THROW(load(bad)) << bad;
}

TEST(ConfigSettingsSerialization, WebAuthnRoundTripsAndSettingsUpdateRefusesBadValues) {
    config::AuthConfig auth;
    auth.webauthn.rp_id = "vault.example.com";
    auth.webauthn.origins = {"https://vault.example.com"};
    config::AuthConfig back;
    ASSERT_TRUE(YAML::convert<config::AuthConfig>::decode(
        YAML::Load(YAML::Dump(YAML::convert<config::AuthConfig>::encode(auth))), back));
    EXPECT_EQ(json(back), json(auth));
    EXPECT_EQ(json(auth).at("webauthn").at("origins"), json::array({"https://vault.example.com"}));

    const json current = config::Registry::get();
    auto doc = current;
    doc["auth"]["webauthn"] = {{"rp_id", "10.0.0.5"}, {"origins", {"https://10.0.0.5"}}};
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);
    doc = current;
    doc["auth"]["webauthn"] = {{"rp_id", "vault.example.com"}, {"origins", {"https://vault.example.com/"}}};
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);
    doc = current;
    doc["auth"]["webauthn"] = {{"rp_id", "vault.example.com"}, {"origins", json::array()}};
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid);
    doc = current;
    doc["auth"]["webauthn"] = {{"rp_id", "vault.example.com"}, {"rp_name", "Vaulthalla"},
                               {"origins", {"https://vault.example.com", "http://localhost:3000"}}};
    EXPECT_THROW(ops::config::validateSettings(doc), ops::Invalid) << "localhost is not under vault.example.com";
    doc["auth"]["webauthn"]["origins"] = {"https://vault.example.com"};
    EXPECT_NO_THROW(ops::config::validateSettings(doc));
}

}
