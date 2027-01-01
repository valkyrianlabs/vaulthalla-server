#pragma once

#include "aws/RolesAnywhere.hpp"
#include "config/util.hpp"
#include "log/Rotator.hpp"
#include "preview/contract/Thumbnails.hpp"
#include "units/Size.hpp"

#include <array>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <spdlog/common.h> // spdlog::level::level_enum only
#include "compat/fmt_extern.hpp"
#include <nlohmann/json_fwd.hpp>
#include <chrono>

namespace vh::config {

// The values here are what the daemon uses for a key config.yaml doesn't have. They are the shipped file's
// (deploy/config/config.yaml): test_config_defaults.cpp fails when the two differ.
constexpr static uint64_t MAX_PREVIEW_SIZE_BYTES = 512 * units::kMiB;

struct WebsocketConfig {
    bool enabled = true;  // @fact config:websocket_server.enabled
    // loopback unless configured (#324): the proxy terminates TLS
    std::string host = "127.0.0.1";  // @fact config:websocket_server.host
    uint16_t port = 36969;  // @fact config:websocket_server.port
    unsigned int max_connections = 1024;  // @fact config:websocket_server.max_connections
    // Browser origins (scheme://host[:port]) allowed to open the websocket besides the one the request is addressed
    // to (#324): for a console served from another host. Same-origin and non-browser clients (no Origin) need nothing.
    std::vector<std::string> allowed_origins{};
};

struct HttpPreviewConfig {
    bool enabled = true;  // @fact config:http_preview_server.enabled
    // loopback unless configured (#324): the proxy terminates TLS
    std::string host = "127.0.0.1";  // @fact config:http_preview_server.host
    uint16_t port = 36970;  // @fact config:http_preview_server.port
    unsigned int max_connections = 512;  // @fact config:http_preview_server.max_connections
    uint64_t max_preview_size_bytes = MAX_PREVIEW_SIZE_BYTES;  // @fact config:http_preview_server.max_preview_size default=512MiB
};

// The device listener (Vaulthalla Desktop's mutual-TLS endpoint, docs/pairing.md). There is no host: it listens on
// loopback until remote connections are turned on (`vh device remote enable`, ws device.remote.enable), then on every
// interface. That switch is changed through those commands; `advertise` (what device.endpoints lists) is edited in
// config.yaml.
inline constexpr uint16_t kDefaultDeviceServerPort = 36972;

// device_server.advertise.public[]: a name or address that reaches the listener from outside (a port forward, a
// reverse tunnel, a TLS passthrough). Port 0 is the listener's own port.
struct DeviceAdvertiseEndpoint {
    std::string host;
    uint16_t port = 0;
    std::string kind = "wan";  // lan | vpn | wan | passthrough
};

// device_server.advertise: what ws device.endpoints lists (docs/reference/transfer-protocol.md §1.1, §5).
struct DeviceAdvertiseConfig {
    bool interfaces = true;    // advertise interface addresses; @fact config:device_server.advertise.interfaces
    bool include_ipv6 = true;  // @fact config:device_server.advertise.include_ipv6
    std::vector<std::string> exclude_interfaces = {"docker*", "br-*", "veth*", "virbr*", "podman*", "cni*",
                                                   "flannel*", "lxc*"};
    std::vector<std::string> hostnames;               // extra LAN names (kind lan, the listener's port)
    std::vector<DeviceAdvertiseEndpoint> public_;     // yaml/json key "public"
};

// Unbrackets IPv6 literals and checks every entry; throws std::invalid_argument naming the bad one (empty or
// malformed host, unknown kind, empty glob). Config load and settings.update both go through it.
void normalize(DeviceAdvertiseConfig& c);

struct DeviceServerConfig {
    bool enabled = true;  // @fact config:device_server.enabled
    uint16_t port = kDefaultDeviceServerPort;  // @fact config:device_server.port default=36972
    bool remote = false;  // @fact config:device_server.remote
    unsigned int max_connections = 256;  // @fact config:device_server.max_connections
    DeviceAdvertiseConfig advertise;
};

inline constexpr uint64_t kSmallestPart = 5 * units::kMiB;   // S3's own rule for every part but the last

struct S3GatewayMultipartConfig {
    uint64_t min_part_size_bytes = kSmallestPart;  // @fact config:s3_gateway.multipart.min_part_size default=5MiB
    uint32_t abort_after_days = 7;  // @fact config:s3_gateway.multipart.abort_after_days
};

struct S3GatewaySyntheticLocalRequestCostConfig {
    std::string list = "0.00000001";
    std::string head = "0.00000001";
    std::string get = "0.00000001";
    std::string put = "0.00000001";
    std::string delete_ = "0.00000001";
    std::string copy = "0.00000001";
    std::string downloaded_gb = "0.00000000";
    std::string uploaded_gb = "0.00000000";
};

struct S3GatewayConfig {
    bool enabled = false;  // @fact config:s3_gateway.enabled
    // loopback unless configured (#324): the proxy terminates TLS
    std::string host = "127.0.0.1";  // @fact config:s3_gateway.host
    uint16_t port = 39000;  // @fact config:s3_gateway.port
    unsigned int max_connections = 1024;
    uint64_t max_body_size_bytes = 5 * units::kGiB;
    bool require_sigv4 = true;  // @fact config:s3_gateway.require_sigv4
    bool allow_path_style = true;  // @fact config:s3_gateway.allow_path_style
    bool allow_virtual_hosted_style = true;  // @fact config:s3_gateway.allow_virtual_hosted_style
    std::string default_bucket_mode = "local";
    bool default_api_exclusive = true;
    // Upstream profiles (migration 154). default_upstream_profile: the profile a CreateBucket uses for credentials
    // that opted into the server default (empty: none). reapply_upstream_profile_changes: whether a change of a
    // profile's sync settings is re-applied to the buckets created from it, for credentials with no choice of their own.
    std::string default_upstream_profile{};  // @fact config:s3_gateway.default_upstream_profile default=null
    bool reapply_upstream_profile_changes = true;  // @fact config:s3_gateway.reapply_upstream_profile_changes
    // default_remote_sync_strategy / default_remote_conflict_policy moved to vaults.s3 (#164); config.yaml still
    // accepts them here as deprecated aliases (loadConfig).
    S3GatewayMultipartConfig multipart;
    S3GatewaySyntheticLocalRequestCostConfig synthetic_local_request_cost_usd;
};

struct ThumbnailsConfig {
    std::vector<std::string> formats = {"jpg", "jpeg", "png", "webp", "pdf"};
    // The default set is the preview contract's (preview/contract/Thumbnails.hpp).
    std::vector<unsigned int> sizes = std::vector<unsigned int>(  // @fact config:caching.thumbnails.sizes default="[128, 256, 512]"
        preview::contract::kDefaultThumbnailSizes.begin(), preview::contract::kDefaultThumbnailSizes.end());
    unsigned int expiry_days = 30;  // @fact config:caching.thumbnails.expiry_days
};

struct CachingConfig {
    uint64_t max_size_bytes = 10 * units::kGB;  // @fact config:caching.max_size default=10GB
    ThumbnailsConfig thumbnails;
};

// preview.* (all optional; a missing key keeps its default).
enum class PreviewIntegrityMode { Optimistic, Strict };
enum class PreviewRemoteMode { Hydrate, Ranged, Off };
enum class PreviewHwaccel { Auto, Software, Vaapi, Qsv, Nvenc };
enum class PreviewTranscodeMode { Off, OnDemand };

struct PreviewMediaConfig {
    PreviewIntegrityMode integrity = PreviewIntegrityMode::Optimistic;  // @fact config:preview.media.integrity default=optimistic
    PreviewRemoteMode remote = PreviewRemoteMode::Hydrate;  // @fact config:preview.media.remote default=hydrate
    PreviewHwaccel hwaccel = PreviewHwaccel::Auto;  // @fact config:preview.media.hwaccel default=auto
    PreviewTranscodeMode transcode = PreviewTranscodeMode::OnDemand;  // @fact config:preview.media.transcode default=on_demand
};

// Out-of-process converters (preview::derive). Helpers are separate executables in optional packages.
struct PreviewDeriveConfig {
    std::filesystem::path helper_dir = "/usr/lib/vaulthalla/helpers";  // @fact config:preview.derive.helper_dir
    uint32_t max_concurrency = 2;  // @fact config:preview.derive.max_concurrency
    uint32_t max_queue = 64;  // @fact config:preview.derive.max_queue
    uint64_t max_ram_bytes = 2 * units::kGiB;       // RLIMIT_AS per helper; @fact config:preview.derive.max_ram default=2GiB
    uint32_t max_cpu_seconds = 300;        // RLIMIT_CPU per helper; @fact config:preview.derive.max_cpu_seconds
    // SIGKILL of the helper's process group
    uint32_t wall_timeout_seconds = 600;  // @fact config:preview.derive.wall_timeout_seconds
    uint64_t max_output_bytes = 512 * units::kMiB;  // artifact size cap; @fact config:preview.derive.max_output default=512MiB
    // negative-cache lifetime (or until the source changes)
    uint32_t failure_ttl_hours = 24;  // @fact config:preview.derive.failure_ttl_hours
};

struct PreviewTextConfig {
    uint64_t max_edit_bytes = 2ull * 1024 * 1024;  // @fact config:preview.text.max_edit_bytes default=2097152
};

struct PreviewConfig {
    PreviewMediaConfig media;
    PreviewDeriveConfig derive;
    PreviewTextConfig text;
    // source pixels (progressive JPEGs: half)
    uint64_t max_render_pixels = 64'000'000;  // @fact config:preview.max_render_pixels default=64000000
};

// database.pool_size: the daemon's pooled PostgreSQL connections, read at startup and kept within
// DBPool::kMinPoolSize..kMaxPoolSize (a value outside is clamped with a warning; Transactions::initFromConfig).
struct DatabaseConfig {
    std::string host = "localhost";  // @fact config:database.host
    uint16_t port = 5432;  // @fact config:database.port
    std::string name = "vaulthalla";  // @fact config:database.name
    std::string user = "vaulthalla";  // @fact config:database.user
    int pool_size = 24;  // @fact config:database.pool_size
};

// auth.webauthn.* (#355, docs/dev/mfa-design.md section 4.1): the passkey relying party. Explicit configuration only:
// nothing is derived from Host, Origin or forwarded headers, so a misconfigured proxy can't widen it. An empty rp_id
// means passkeys are unavailable. Rules: vl-webauthn's vl/webauthn/RelyingParty.hpp; config.yaml and settings.update both refuse
// a value that breaks them.
struct WebAuthnConfig {
    std::string rp_id;  // @fact config:auth.webauthn.rp_id default=null
    std::string rp_name = "Vaulthalla";  // @fact config:auth.webauthn.rp_name
    std::vector<std::string> origins;  // @fact config:auth.webauthn.origins default="[]"
};

// Throws std::invalid_argument naming the first rule a WebAuthnConfig breaks.
void validateWebAuthn(const WebAuthnConfig& c);

// auth.mfa.* (docs/dev/mfa-design.md section 7.1; auth/mfa/Policy.hpp):
//   policy                   who must sign in with a second factor: optional, admins (the default, new and upgraded
//                            installs, D2) or all (#360)
//   admin_webauthn_only      accounts the admins policy names may use passkeys only (no authenticator app) (#360)
//   admin_device_bound_only  ... and only device-bound passkeys (not synced ones); implies admin_webauthn_only (#360)
//   recovery_cooldown_hours  after a recovery-code sign-in or an MFA reset, keys, device.trust, identity.admin,
//                            secrets and settings are refused for this long, 1..168 (#360, D4)
//   step_up_ttl_seconds      how long a step-up grant lasts (and how recent an aal 2 sign-in must be to stand in for
//                            one), 60..900 (#359)
// config.yaml and settings.update refuse other values. Changing any of these (or auth.webauthn) bumps the policy epoch:
// sessions are re-judged at next use, never grandfathered.
struct MfaConfig {
    std::string policy = "admins";  // @fact config:auth.mfa.policy
    bool admin_webauthn_only = false;  // @fact config:auth.mfa.admin_webauthn_only
    bool admin_device_bound_only = false;  // @fact config:auth.mfa.admin_device_bound_only
    unsigned int recovery_cooldown_hours = 24;  // @fact config:auth.mfa.recovery_cooldown_hours
    unsigned int step_up_ttl_seconds = 300;  // @fact config:auth.mfa.step_up_ttl_seconds
};

inline constexpr std::array<std::string_view, 3> kMfaPolicies{"optional", "admins", "all"};

// Throws std::invalid_argument naming the first rule a MfaConfig breaks.
void validateMfa(const MfaConfig& c);

// auth.identity_check.* (design/core/identity-gates.md; auth/identity/Gate.hpp):
//   idle_seconds  how long a session stays identity verified on this node without using a protected vault (sliding),
//                 60..86400
//   all_vaults    every vault's contents need an identity check, not only the vaults that ask for one
// config.yaml and settings.update refuse other values; turning all_vaults off needs a verified session.
struct IdentityCheckConfig {
    unsigned int idle_seconds = 600;  // @fact config:auth.identity_check.idle_seconds
    bool all_vaults = false;  // @fact config:auth.identity_check.all_vaults
};

void validateIdentityCheck(const IdentityCheckConfig& c);

struct AuthConfig {
    unsigned int access_token_expiry_minutes = 60;  // @fact config:auth.access_token_expiry_minutes
    unsigned int refresh_token_expiry_days = 7;  // @fact config:auth.refresh_token_expiry_days
    WebAuthnConfig webauthn;
    MfaConfig mfa;
    IdentityCheckConfig identity_check;
};

// validateWebAuthn and validateMfa, plus what they need of each other: holding admins to passkeys needs passkeys
// (auth.webauthn.rp_id), or no admin could sign in.
void validateAuth(const AuthConfig& c);

// sync.replicas: replicated vaults (design/cloud/mirrors.md). Experimental and off by default: without it
// `vh vault join`, `vh vault leave` and `vh vault replica remove` refuse.
struct ReplicasConfig {
    bool experimental = false;
};

// sync.worker_threads and sync.max_concurrent_passes size the sync pools at startup
// (concurrency::ThreadPoolManager::syncWorkersFor / syncPassesFor): 0 workers means one per CPU core.
struct SyncConfig {
    uint32_t event_audit_retention_days = 30;  // @fact config:sync.event_audit_retention_days
    uint32_t event_audit_max_entries = 5000;  // @fact config:sync.event_audit_max_entries
    uint32_t worker_threads = 0;  // @fact config:sync.worker_threads
    uint32_t max_concurrent_passes = 4;  // @fact config:sync.max_concurrent_passes
    ReplicasConfig replicas{};
};

// Where prices may come from (#547, revised direction 2026-12-08). Undecided is every install's state until the operator
// chooses: no acquisition of any kind. Sovereign ("Full Sovereignty"): only publishers inside the operator's trusted
// network (today a configured independent source; the node's own scraper and peers come next), never Vaulthalla Cloud.
// SovereignWithCloudFallback: the hosted signed catalog is an additional authorized source.
enum class PricingSourcePolicy { Undecided, Sovereign, SovereignWithCloudFallback };

// The remote price catalog source (#547): one signed bundle, GET {base_url}/v1/catalog.bundle.json (mirrors: the same
// path under each fallback base URL). Trusted only through keys compiled into the server (storage/s3/pricing/
// cloud-publisher.pem for the hosted catalog) or, for an independent publisher of the operator's own, the key at
// signature_public_key_path. Nothing unverified is ever used. Whether it is contacted at all is pricing.source_policy's.
struct StorageRatesApiConfig {
    std::string base_url = "https://storage-rates-api.vaulthalla.cloud";
    uint32_t timeout_ms = 5000;
    std::optional<std::filesystem::path> signature_public_key_path;
    std::vector<std::string> fallback_artifact_base_urls;

    bool operator==(const StorageRatesApiConfig&) const = default;
};

// Peer service discovery. Distances include the link to the receiving node. Zero disables that direction.
struct DiscoveryConfig {
    static constexpr uint32_t kMaxHops = 16;
    uint32_t max_hops = 3;  // @fact config:discovery.max_hops
    uint32_t accept_max_hops = 3;  // @fact config:discovery.accept_max_hops

    bool price_autodiscovery = false;  // @fact config:discovery.price_autodiscovery
    uint32_t price_max_hops = 3;  // @fact config:discovery.price_max_hops

    uint32_t price_pair_max_hops = 3;  // @fact config:discovery.price_pair_max_hops

    bool operator==(const DiscoveryConfig&) const = default;
};

struct PricingConfig {
    // false: the advanced administrative switch. No acquisition, no requests, cached catalogs kept but not used.
    bool enabled = true;  // @fact config:pricing.enabled
    PricingSourcePolicy source_policy = PricingSourcePolicy::Undecided;  // @fact config:pricing.source_policy default=null
    StorageRatesApiConfig storage_rates_api;

    bool operator==(const PricingConfig&) const = default;
};

struct DBSweeperConfig {
    uint32_t sweep_interval_minutes = 60;
};

struct ConnectionLifecycleManagerConfig {
    uint32_t idle_timeout_minutes = 30;  // @fact config:services.connection_lifecycle_manager.idle_timeout_minutes
    uint32_t unauthenticated_timeout_seconds = 60;
    uint32_t sweep_interval_seconds = 60;  // @fact config:services.connection_lifecycle_manager.sweep_interval_seconds
};

struct StatsSnapshotsConfig {
    bool enabled = true;  // @fact config:stats_snapshots.enabled
    uint32_t runtime_interval_seconds = 60;  // @fact config:stats_snapshots.runtime_interval_seconds
    uint32_t gauge_observation_interval_seconds = 3;
    uint32_t vault_interval_seconds = 3600;  // @fact config:stats_snapshots.vault_interval_seconds
    // stats_snapshot rows and the raw typed samples (stats_*_sample).
    uint32_t retention_days = 30;  // @fact config:stats_snapshots.retention_days
    // The typed-stats rollups (stats_metric_rollup), per tier. The dashboard reads 5-minute rollups for windows up to
    // 7 days and hourly ones for longer windows (up to 30 days). The hourly tier is kept at least as long as the
    // 5-minute one (the decoders enforce it), so history only ever gets coarser.
    uint32_t rollup_5m_retention_days = 30;  // @fact config:stats_snapshots.rollup_5m_retention_days
    uint32_t rollup_1h_retention_days = 365;  // @fact config:stats_snapshots.rollup_1h_retention_days
};

struct ServicesConfig {
    DBSweeperConfig db_sweeper;
    ConnectionLifecycleManagerConfig connection_lifecycle_manager;
};

// sharing.* (#164), enforced by share::policy at link creation and on every use of a link.
// enabled is the wide gate: off, no link can be created, opened or used. Each enable_* gates one kind of link:
// enable_anonymous: access_mode "public" (anyone with the link); enable_email_validated: access_mode
// "email_validated" (recipient proves an invited address). Access for signed-in vault users is RBAC policy, not a
// share switch. config.yaml still accepts enable_public_links as a deprecated alias of enable_email_validated.
struct SharingConfig {
    bool enabled = true;  // @fact config:sharing.enabled
    bool enable_anonymous = true;  // @fact config:sharing.enable_anonymous
    bool enable_email_validated = true;  // @fact config:sharing.enable_email_validated
    // Where other people reach this server, for the links it hands out (share/Address.hpp): "https://host[:port]", nothing
    // behind it. The first one is what a new link gets unless its maker picks another. None: links have the address their maker
    // uses. Anything else is refused as a change, and ignored in config.yaml with a line in the log.
    std::vector<std::string> public_urls{};  // @fact config:sharing.public_urls default="[]"
    // The most that links and gifts may take in a while (share/Quota.hpp). Everything counts; what is refused beyond it is only
    // what this server hands out for linked ones. Off: nothing is refused, and everything is still counted.
    bool enable_max_share_bandwidth = false;  // @fact config:sharing.enable_max_share_bandwidth
    std::string max_share_bandwidth_period = "1d";  // @fact config:sharing.max_share_bandwidth_period default="1d"
    uint64_t max_share_bandwidth_volume_bytes = 3 * units::kTB;  // @fact config:sharing.max_share_bandwidth_volume default="3T"
};
// "1d", "1w" or "1m" (a month, also written "1mo"). Throws std::invalid_argument for anything else.
[[nodiscard]] std::string shareBandwidthPeriod(const std::string& text);
// 24 hours, 7 days or 30 days.
[[nodiscard]] std::chrono::hours shareBandwidthHours(const std::string& period);
// Throws std::invalid_argument. No limit is the switch, not a volume of 0.
void validateSharing(SharingConfig& c);
inline constexpr std::size_t kMaxPublicUrls = 16;
// In the one spelling of each, without blanks and repeats. Throws std::invalid_argument for what is no such address.
[[nodiscard]] std::vector<std::string> publicUrls(const std::vector<std::string>& texts);

// lockbox.* (design/core/lockbox.md "Permissions and settings"), read by lockbox::ManagerOptions::fromConfig.
// enabled gates creating lockboxes and the public page (open, submit); existing ones can still be listed, collected,
// purged, revoked and deleted. Expiry is per lockbox (lockbox.create's expires_in_seconds, default default_expiry_days,
// at most max_expiry_days); a sealed envelope is held in memory at most sealed_retention_days. max_active_per_user
// caps a user's open and sealed lockboxes. Ranges: max_expiry_days 1-365, default_expiry_days 1-max_expiry_days,
// sealed_retention_days 1-90, max_active_per_user 1-10000.
struct LockboxConfig {
    bool enabled = true;  // @fact config:lockbox.enabled
    unsigned int default_expiry_days = 7;  // @fact config:lockbox.default_expiry_days
    unsigned int max_expiry_days = 30;  // @fact config:lockbox.max_expiry_days
    unsigned int sealed_retention_days = 7;  // @fact config:lockbox.sealed_retention_days
    unsigned int max_active_per_user = 100;  // @fact config:lockbox.max_active_per_user
};

// Throws std::invalid_argument naming the first range a LockboxConfig breaks.
void validateLockbox(const LockboxConfig& c);

// disk.* (storage/DiskSpace.hpp): the disk that holds the vaults' files.
struct DiskConfig {
    // What always stays free. None ("auto"): 5 GB, or 5% of a disk smaller than 100 GB.
    std::optional<DiskShare> keep_free;  // @fact config:disk.keep_free default=auto
    [[nodiscard]] uint64_t keptOf(uint64_t capacity) const;

    bool operator==(const DiskConfig&) const = default;
};

// Throws std::invalid_argument.
void validateDisk(const DiskConfig& c);

// fixes.* (diag/rules/Rule.hpp): what the server does about causes it knows. Read through Registry::fixes(): a change counts at once.
struct FixesConfig {
    // Off: nothing is done by itself, and what would have been is offered like the others.
    bool automatic = true;  // @fact config:fixes.automatic
    // One per rule, by its id. Off: the rule neither acts nor offers anything.
    struct Rules {
        bool outage_cleared = true;  // @fact config:fixes.rules.outage_cleared
        bool sign_in_again = true;  // @fact config:fixes.rules.sign_in_again
        bool plan_again = true;  // @fact config:fixes.rules.plan_again
        bool use_region = true;  // @fact config:fixes.rules.use_region
        bool restart_sync = true;  // @fact config:fixes.rules.restart_sync

        bool operator==(const Rules&) const = default;
    } rules{};

    bool operator==(const FixesConfig&) const = default;
};

// trash.* (trash/Hold.hpp, trash/Purge.hpp), of the whole server. Read through Registry::trash(): a change counts at once.
struct TrashConfig {
    // How long a deleted or replaced file stays, with its content, in a vault without a time of its own. 0: no trash.
    std::chrono::seconds keep = std::chrono::hours(24);  // @fact config:trash.keep default=24h
    // What the trash of all vaults together may take of this server's disk; the oldest files go first. None: no limit.
    DiskShare max_size{.percent = 5, .bytes = 0};  // @fact config:trash.max_size default="5%"
    // With less of the disk free than this the oldest files leave the trash, whatever the two above allow.
    DiskShare low_space{.percent = 10, .bytes = 0};  // @fact config:trash.low_space default="10%"

    bool operator==(const TrashConfig&) const = default;
};

// "2h", "90m", "7d" or "off". Throws std::invalid_argument, also for a number without a unit.
[[nodiscard]] std::chrono::seconds parseKeepTime(const std::string& text);
[[nodiscard]] std::string keepTimeToString(std::chrono::seconds time);

// Throws std::invalid_argument.
void validateTrash(const TrashConfig& c);

// vaults.s3.*: defaults for S3/R2 (remote) vaults, used when a vault is created without an explicit sync strategy
// or conflict policy. Lowercase spellings of sync::model::RemotePolicy (validated here, parsed by ops::vaults).
struct VaultsS3Config {
    // hybrid | cache | mirror (sync is read as mirror). Where it is hybrid, a vault without upstream encryption gets cache.
    std::string default_remote_sync_strategy = "hybrid";  // @fact config:vaults.s3.default_remote_sync_strategy
    // auto | keep_local | keep_remote | ask; keep_newest is read as auto
    std::string default_remote_conflict_policy = "auto";  // @fact config:vaults.s3.default_remote_conflict_policy
    // Key retention for S3-backed vaults (#162): their data may stay in the bucket, so the key is kept longer.
    std::chrono::seconds tpm_retention_window = std::chrono::days(180);  // @fact config:vaults.s3.tpm_retention_window default=180d
};

// vaults.format_conversion.*: the background conversion of legacy (gcm0) local content to VHF1 (#372,
// vault/FormatConversion.hpp). Read from config.yaml (kept when settings are saved), not exposed through the settings
// API. Limits apply between items; a single file is converted at full speed and the pause after it keeps the average.
struct VaultsFormatConversionConfig {
    bool enabled = true;  // @fact config:vaults.format_conversion.enabled
    // sealed bytes read; 0 = unlimited
    uint32_t max_mib_per_second = 32;  // @fact config:vaults.format_conversion.max_mib_per_second
    // of one core, 1..100
    uint32_t max_cpu_percent = 25;  // @fact config:vaults.format_conversion.max_cpu_percent
    // between passes over the vaults
    std::chrono::seconds pass_interval = std::chrono::minutes(10);  // @fact config:vaults.format_conversion.pass_interval default=10m
};

// vaults.layout_migration.*: the bucket layout migration path_v0 -> opaque_v1 (#373, vault/LayoutMigration.hpp). Read
// from config.yaml, not the settings API. A migration records the waiting period it started with.
struct VaultsLayoutMigrationConfig {
    // 1..365: legacy objects stay untouched this long after the cutover
    uint32_t cleanup_wait_days = 7;  // @fact config:vaults.layout_migration.cleanup_wait_days
};

// vaults.remote_attach.*: attaching a remote to a local vault (vault/RemoteAttach.hpp). Read from config.yaml, not the
// settings API.
struct VaultsRemoteAttachConfig {
    // 1..20: how often files that changed while they were uploaded are sent again before the cutover; what is left then
    // uploads with the vault's first sync pass.
    uint32_t max_passes = 3;  // @fact config:vaults.remote_attach.max_passes
};

// vaults.read_grants.*: vault read grants (ops/ReadGrants.hpp, `vh vault read-grant`). Read from config.yaml, not the
// settings API.
struct VaultsReadGrantsConfig {
    // 1..32: grants a vault may hold that are not revoked yet, so a loop can't mint provider keys without bound
    // (Backblaze B2 accounts have a key limit).
    uint32_t max_per_vault = 4;
    // The S3 gateway URL written into a grant, as clients reach it (the published HTTPS name, e.g.
    // https://s3.example.com). Empty: the direct listener, http://<s3_gateway.host>:<s3_gateway.port>.
    std::string gateway_endpoint{};
};

// vaults.opaque.*: opaque vaults, both roles a server can play (#554). Read from config.yaml, not the settings API.
//   - As a host (vault/opaque/Store.hpp): `max_retained_generations` caps the manifest generations it keeps of any opaque
//     vault it holds for a key owner elsewhere.
//   - As a key owner (mirror/opaque/Offer.hpp): `retained_generations` is the number it asks each opaque copy of its own
//     vaults to keep, unless an offer states its own (`vh mirror opaque offer --retention`).
// A host keeps the smaller of the owner's number and its own ceiling, and prunes older generations (never objects).
struct VaultsOpaqueConfig {
    // 1..1000: the most manifest generations this node keeps of an opaque vault it hosts.
    uint32_t max_retained_generations = 5;  // @fact config:vaults.opaque.max_retained_generations
    // 1..1000: the manifest generations this server, as a vault's key owner, asks each opaque copy to keep.
    uint32_t retained_generations = 5;  // @fact config:vaults.opaque.retained_generations
};

// vaults.smart_versioning.*: what this server keeps of files that were changed in their buckets without Vaulthalla, in vaults
// that decide by time (conflict setting auto) and keep no versions, until somebody decides which version stays
// (sync/Outside.hpp).
struct VaultsSmartVersioningConfig {
    // 0..1048576 GB, of all vaults together. Never reserved: what is kept goes when the room is needed. 0: nothing is kept for a
    // decision, and only the trash's own day for what sync replaced is left.
    double limit_gb = 25;  // @fact config:vaults.smart_versioning.limit_gb
};
void requireSmartVersioningLimit(double limitGb);   // throws std::invalid_argument

// vaults.* retention (#162). Durations are config duration strings ("30s", "5m", "12h", "90d", "2w"; util.hpp). A
// window applies to vaults deleted after it changes: each deletion records its own purge and key-retention deadlines.
struct VaultsConfig {
    // A deleted vault can be restored for this long; then its local data (and upstream data, when chosen) is purged.
    std::chrono::seconds retention_window = std::chrono::days(1);  // @fact config:vaults.retention_window default=1d
    // How long a deleted vault's sealed key is kept (always the full period, even for "delete now").
    std::chrono::seconds tpm_retention_window = std::chrono::days(90);  // @fact config:vaults.tpm_retention_window default=90d
    VaultsS3Config s3;
    VaultsFormatConversionConfig format_conversion;
    VaultsLayoutMigrationConfig layout_migration;
    VaultsRemoteAttachConfig remote_attach;
    VaultsReadGrantsConfig read_grants;
    VaultsOpaqueConfig opaque;
    VaultsSmartVersioningConfig smart_versioning;
};

enum class EmailProviderKind {
    None,
    Resend,
    Ses
};

struct ResendEmailConfig {
    std::string endpoint = "https://api.resend.com/emails";
};

struct SesEmailConfig {
    std::string region = "us-east-1";
    std::optional<std::string> endpoint;
    // How sends are signed: the two stored secrets, or temporary credentials from IAM Roles Anywhere.
    aws::AuthMode auth = aws::AuthMode::AccessKey;
    std::optional<aws::RolesAnywhere> roles_anywhere{};   // required when auth is RolesAnywhere
};

struct EmailConfig {
    bool enabled = false;  // @fact config:email.enabled
    EmailProviderKind provider = EmailProviderKind::None;  // @fact config:email.provider default=none
    std::string from = "Vaulthalla <ops@example.com>";  // @fact config:email.from
    std::optional<std::string> reply_to;
    std::optional<std::string> base_url;  // @fact config:email.base_url default=null
    ResendEmailConfig resend;
    SesEmailConfig ses;
};

struct OperatorEmailRecipientsConfig {
    std::vector<std::string> alerts;
    std::vector<std::string> weekly;
    std::vector<std::string> security;
};

struct OperatorEmailAlertingConfig {
    bool enabled = true;
    std::string min_severity = "warning";
    uint32_t dedupe_window_minutes = 60;
    uint32_t repeat_after_hours = 24;
    bool send_recovery = true;
    uint32_t health_poll_seconds = 60;
};

struct OperatorEmailDigestConfig {
    bool enabled = true;
    std::string weekday = "monday";
    uint32_t hour_local = 8;
    std::string timezone = "UTC";
};

struct OperatorEmailSecurityAlertsConfig {
    bool enabled = true;
    bool admin_role_changes = true;
};

struct OperatorEmailsConfig {
    bool enabled = true;  // @fact config:operator_emails.enabled
    OperatorEmailRecipientsConfig recipients;
    OperatorEmailAlertingConfig alerting;
    OperatorEmailDigestConfig weekly_digest;
    OperatorEmailSecurityAlertsConfig security_alerts;
};

struct AuditLogConfig {
    std::chrono::days retention_days = std::chrono::days(30);
    uint64_t rotate_size_bytes = 50 * units::kMB;
    std::chrono::hours rotate_interval = std::chrono::hours(24);
    log::Rotator::Compression compression = log::Rotator::Compression::Zstd;
    uint64_t max_total_size_bytes = 1 * units::kGB;
    bool strict_retention = false; // If true, retain logs for full retention days minimum, even if over the size limit
};

struct EncryptionWaiverConfig {
    std::chrono::days retention_days = std::chrono::days(180);
};

// The records of files that have left the trash. How long a file stays in it is trash.keep.
struct FilesTrashedConfig {
    std::chrono::days retention_days = std::chrono::days(60);  // @fact config:auditing.files_trashed.retention_days default=60
};

// The tamper-evident audit trail in the database (#323, audit/Trail.hpp): retention, how often the chain head is
// signed, and whether events are also sent to the local syslog (journald/rsyslog forward them to a SIEM).
struct AuditTrailConfig {
    // 6 years (HIPAA §164.316(b)(2)); minimum 30
    std::chrono::days retention_days = std::chrono::days(2190);  // @fact config:auditing.trail.retention_days default=2190
    // 1..1440
    unsigned int head_interval_minutes = 15;  // @fact config:auditing.trail.head_interval_minutes
    bool syslog = false;  // @fact config:auditing.trail.syslog
    // auth | authpriv | local0..local7
    std::string syslog_facility = "authpriv";  // @fact config:auditing.trail.syslog_facility
};

struct AuditConfig {
    AuditLogConfig audit_log;
    AuditTrailConfig trail;
    EncryptionWaiverConfig encryption_waivers;
    FilesTrashedConfig files_trashed;
};

// The host's FUSE mount (platform/Mount.hpp, fuse/Service.hpp). A property of the installation, not a console setting:
// read from config.yaml when present, never written back or exposed through settings.
struct MountConfig {
    std::string mode;  // disabled | service_private | multiuser; empty = this build's default (Linux: multiuser,
                       // macOS: disabled, the only mode it runs: anything else is read as disabled with a warning)
};

struct DevConfig {
    bool enabled = false;  // @fact config:dev.enabled
};

// transfer.* (docs/reference/transfer-protocol.md §5): resumable uploads (/upload/sessions). Out-of-range values are
// refused, never clamped: the daemon does not start (loadConfig) and settings.update answers `invalid`.
struct TransferHttpConfig {
    // web listener cap (behind Cloudflare Free/Pro keep <= 95 000 000)
    uint64_t max_part_bytes = 64ull << 20;  // @fact config:transfer.http.max_part_bytes default=67108864
};

struct TransferConfig {
    // The largest file a vault takes: what an object in a bucket can hold. The vault format (VHF1, chunks of 64 KiB that are sealed
    // one by one) has no such limit; until it, a file was one AES-GCM message, of 68.7 GB at most.
    static constexpr uint64_t kLargestFileBytes = 5'000'000'000'000;

    uint64_t part_default_bytes = 64ull << 20;  // @fact config:transfer.part_default_bytes default=67108864
    uint64_t part_min_bytes = 1ull << 20;  // @fact config:transfer.part_min_bytes default=1048576
    uint64_t max_part_bytes = 512ull << 20;  // device listener; @fact config:transfer.max_part_bytes default=536870912
    uint32_t max_parts_in_flight = 4;        // per session; @fact config:transfer.max_parts_in_flight
    // 0 = only kLargestFileBytes
    uint64_t max_file_bytes = 0;  // @fact config:transfer.max_file_bytes
    // The largest file anything may upload: the resumable lanes, `vh fs put`, the AI file tools.
    [[nodiscard]] uint64_t maxFileBytes() const {
        return max_file_bytes > 0 && max_file_bytes < kLargestFileBytes ? max_file_bytes : kLargestFileBytes;
    }
    uint32_t max_session_files = 4096;  // @fact config:transfer.max_session_files
    uint32_t commit_workers = 2;  // @fact config:transfer.commit_workers
    uint32_t session_idle_ttl_hours = 24;  // @fact config:transfer.session_idle_ttl_hours
    uint32_t session_max_age_hours = 168;  // @fact config:transfer.session_max_age_hours
    TransferHttpConfig http;
};

// Throws std::invalid_argument naming the first rule a TransferConfig breaks.
void validateTransfer(const TransferConfig& c);

struct SubsystemLogLevelsConfig {
    spdlog::level::level_enum vaulthalla   = spdlog::level::info;   // Top-level events like startup/shutdown
    spdlog::level::level_enum fuse         = spdlog::level::warn;   // Don’t log every op; only surface permission or IO failures
    spdlog::level::level_enum filesystem   = spdlog::level::warn;   // Only structural errors or corruption
    spdlog::level::level_enum crypto       = spdlog::level::warn;   // Rare; surface failure to encrypt/decrypt
    spdlog::level::level_enum cloud        = spdlog::level::warn;   // AWS/S3 errors, not routine syncs
    spdlog::level::level_enum auth         = spdlog::level::warn;   // Failed logins, token errors
    spdlog::level::level_enum websocket    = spdlog::level::warn;   // Auth failures, closed sockets, hijack attempts
    spdlog::level::level_enum http         = spdlog::level::warn;   // 5xx, invalid auth, etc.
    spdlog::level::level_enum shell        = spdlog::level::warn;   // CLI parsing edge cases or override violations
    spdlog::level::level_enum db           = spdlog::level::err;    // Only if DB is unreachable, failed tx, corruption
    spdlog::level::level_enum sync         = spdlog::level::warn;   // Conflict resolution issues, failed upload/download
    spdlog::level::level_enum thumb        = spdlog::level::warn;   // Failed renders only
    spdlog::level::level_enum storage      = spdlog::level::warn;   // Underlying I/O issues
    spdlog::level::level_enum types        = spdlog::level::err;    // Violations of invariants or schema errors
    spdlog::level::level_enum runtime      = spdlog::level::warn;   // Runtime service manager
};

struct LogLevelsConfig {
    spdlog::level::level_enum console_log_level = spdlog::level::info;
    spdlog::level::level_enum file_log_level = spdlog::level::warn;
    SubsystemLogLevelsConfig subsystem_levels;
};

// How log lines name files (#327, log/Redact.hpp): `ids` (entry ids and opaque per-run tags) or `full` (with paths).
enum class LogFilePaths { Ids, Full };

struct LoggingConfig {
    LogLevelsConfig levels;
    LogFilePaths file_paths = LogFilePaths::Ids;  // @fact config:logging.file_paths default=ids
};

// How sealed secrets may be protected (#326, crypto/secrets/KeyProvider.hpp). Read from config.yaml at startup; not a
// console setting.
// Vaulthalla Cloud (design/cloud/server-link.md; not open yet). Read from config.yaml only, like `secrets`: never written back or exposed
// through settings. Linking is never required; nothing contacts the endpoint until a super admin runs `vh cloud link`.
struct CloudConfig {
    std::string endpoint = "https://api.vaulthalla.cloud";  // https, or http only to localhost (development)
    // Managed storage (design/cloud/managed-remotes.md): how often the background service asks the account's storage
    // state while linked (minutes, 1-1440), and the noncurrent-version retention a newly managed vault starts with
    // (days, 1-36500; shown when storage is switched on and changed through the vault's recovery policy).
    unsigned int storage_poll_minutes = 15;
    unsigned int storage_default_retention_days = 30;
    // How long the service must report the plan `ended` without interruption before managed vaults are converted to
    // local without an admin's confirmation (hours, 1-8760).
    unsigned int storage_ended_grace_hours = 24;
};

struct SecretsConfig {
    // Refuse to seal or unseal unless a hardware TPM or the Secure Enclave protects the secrets (no swtpm, no files).
    bool require_hardware = false;  // @fact config:secrets.require_hardware
    // macOS without a usable Secure Enclave: allow the plain-file development backend instead of refusing to start.
    bool allow_development_file_backend = false;  // @fact config:secrets.allow_development_file_backend
    // "none" (default) or "pcr7" (#351): secrets sealed from now on are bound to TPM PCR 7, the secure-boot state, so
    // they unseal only while it holds the value they were sealed under. Linux TPM only: the Secure Enclave is
    // unaffected. Existing blobs are never rebound by this setting; `vh secret reseal` does that, explicitly.
    std::string tpm_pcr_policy = "none";  // @fact config:secrets.tpm_pcr_policy
};

struct Config {
    WebsocketConfig websocket;
    HttpPreviewConfig http_preview;
    S3GatewayConfig s3_gateway;
    DeviceServerConfig device_server;
    CachingConfig caching;
    PreviewConfig preview;
    DatabaseConfig database;
    AuthConfig auth;
    SyncConfig sync;
    DiscoveryConfig discovery;
    PricingConfig pricing;
    ServicesConfig services;
    StatsSnapshotsConfig stats_snapshots;
    SharingConfig sharing;
    LockboxConfig lockbox;
    DiskConfig disk;
    TrashConfig trash;
    FixesConfig fixes;
    VaultsConfig vaults;
    EmailConfig email;
    OperatorEmailsConfig operator_emails;
    AuditConfig auditing;
    DevConfig dev;
    MountConfig mount;
    TransferConfig transfer;
    CloudConfig cloud;

    LoggingConfig logging; // internal only

    // Out of line (Config.cpp): the implicit versions were emitted in every translation unit that copied or
    // destroyed a Config (~18 of them).
    Config();
    ~Config();
    Config(const Config&);
    Config(Config&&) noexcept;
    Config& operator=(const Config&);
    Config& operator=(Config&&) noexcept;

    SecretsConfig secrets;
};

// Deprecated keys found while loading (one message each, e.g. a renamed key). The daemon logs them once at startup,
// after the log registry is up; config is loaded before logging, so loadConfig itself never logs.
Config loadConfig(const std::string& path, std::vector<std::string>* deprecations = nullptr);
// Accepted spellings for vaults.s3.* (and the per-vault sync settings they default).
bool isRemoteSyncStrategy(std::string_view value);
bool isRemoteConflictPolicy(std::string_view value);
std::string emailProviderKindToString(EmailProviderKind kind);
EmailProviderKind emailProviderKindFromString(std::string_view value);
// Lowercase config spellings; the parsers throw std::invalid_argument on an unknown value.
std::string previewIntegrityModeToString(PreviewIntegrityMode mode);
PreviewIntegrityMode previewIntegrityModeFromString(std::string_view value);
std::string previewRemoteModeToString(PreviewRemoteMode mode);
PreviewRemoteMode previewRemoteModeFromString(std::string_view value);
std::string previewHwaccelToString(PreviewHwaccel hwaccel);
PreviewHwaccel previewHwaccelFromString(std::string_view value);
std::string logFilePathsToString(LogFilePaths mode);
LogFilePaths logFilePathsFromString(std::string_view value);
std::string previewTranscodeModeToString(PreviewTranscodeMode mode);
PreviewTranscodeMode previewTranscodeModeFromString(std::string_view value);
// "sovereign" | "sovereign_with_cloud_fallback"; Undecided is "" (null in YAML and JSON). The parser takes "" as
// Undecided and throws std::invalid_argument on anything else it doesn't know.
std::string pricingSourcePolicyToString(PricingSourcePolicy policy);
PricingSourcePolicy pricingSourcePolicyFromString(std::string_view value);
void to_json(nlohmann::json& j, const Config& c);
void to_json(nlohmann::json& j, const TransferConfig& c);
void from_json(const nlohmann::json& j, TransferConfig& c);
void to_json(nlohmann::json& j, const TransferHttpConfig& c);
void from_json(const nlohmann::json& j, TransferHttpConfig& c);
void from_json(const nlohmann::json& j, Config& c);
void to_json(nlohmann::json& j, const WebsocketConfig& c);
void from_json(const nlohmann::json& j, WebsocketConfig& c);
void to_json(nlohmann::json& j, const HttpPreviewConfig& c);
void from_json(const nlohmann::json& j, HttpPreviewConfig& c);
void to_json(nlohmann::json& j, const DeviceAdvertiseEndpoint& c);
void from_json(const nlohmann::json& j, DeviceAdvertiseEndpoint& c);
void to_json(nlohmann::json& j, const DeviceAdvertiseConfig& c);
void from_json(const nlohmann::json& j, DeviceAdvertiseConfig& c);
void to_json(nlohmann::json& j, const DeviceServerConfig& c);
void from_json(const nlohmann::json& j, DeviceServerConfig& c);
void to_json(nlohmann::json& j, const S3GatewayMultipartConfig& c);
void from_json(const nlohmann::json& j, S3GatewayMultipartConfig& c);
void to_json(nlohmann::json& j, const S3GatewaySyntheticLocalRequestCostConfig& c);
void from_json(const nlohmann::json& j, S3GatewaySyntheticLocalRequestCostConfig& c);
void to_json(nlohmann::json& j, const S3GatewayConfig& c);
void from_json(const nlohmann::json& j, S3GatewayConfig& c);
void to_json(nlohmann::json& j, const LogLevelsConfig& c);
void from_json(const nlohmann::json& j, LogLevelsConfig& c);
void to_json(nlohmann::json& j, const SubsystemLogLevelsConfig& c);
void from_json(const nlohmann::json& j, SubsystemLogLevelsConfig& c);
void to_json(nlohmann::json& j, const LoggingConfig& c);
void from_json(const nlohmann::json& j, LoggingConfig& c);
void to_json(nlohmann::json& j, const ThumbnailsConfig& c);
void from_json(const nlohmann::json& j, ThumbnailsConfig& c);
void to_json(nlohmann::json& j, const CachingConfig& c);
void from_json(const nlohmann::json& j, CachingConfig& c);
void to_json(nlohmann::json& j, const PreviewMediaConfig& c);
void from_json(const nlohmann::json& j, PreviewMediaConfig& c);
void to_json(nlohmann::json& j, const PreviewDeriveConfig& c);
void from_json(const nlohmann::json& j, PreviewDeriveConfig& c);
void to_json(nlohmann::json& j, const PreviewTextConfig& c);
void from_json(const nlohmann::json& j, PreviewTextConfig& c);
void to_json(nlohmann::json& j, const PreviewConfig& c);
void from_json(const nlohmann::json& j, PreviewConfig& c);
void to_json(nlohmann::json& j, const DatabaseConfig& c);
void from_json(const nlohmann::json& j, DatabaseConfig& c);
void to_json(nlohmann::json& j, const AuthConfig& c);
void from_json(const nlohmann::json& j, AuthConfig& c);
void to_json(nlohmann::json& j, const WebAuthnConfig& c);
void from_json(const nlohmann::json& j, WebAuthnConfig& c);
void to_json(nlohmann::json& j, const MfaConfig& c);
void from_json(const nlohmann::json& j, MfaConfig& c);
void to_json(nlohmann::json& j, const SyncConfig& c);
void from_json(const nlohmann::json& j, SyncConfig& c);
void to_json(nlohmann::json& j, const StorageRatesApiConfig& c);
void from_json(const nlohmann::json& j, StorageRatesApiConfig& c);
void to_json(nlohmann::json& j, const DiscoveryConfig& c);
void from_json(const nlohmann::json& j, DiscoveryConfig& c);
void to_json(nlohmann::json& j, const PricingConfig& c);
void from_json(const nlohmann::json& j, PricingConfig& c);
void to_json(nlohmann::json& j, const DBSweeperConfig& c);
void from_json(const nlohmann::json& j, DBSweeperConfig& c);
void to_json(nlohmann::json& j, const ConnectionLifecycleManagerConfig& c);
void from_json(const nlohmann::json& j, ConnectionLifecycleManagerConfig& c);
void to_json(nlohmann::json& j, const StatsSnapshotsConfig& c);
void from_json(const nlohmann::json& j, StatsSnapshotsConfig& c);
void to_json(nlohmann::json& j, const ServicesConfig& c);
void from_json(const nlohmann::json& j, ServicesConfig& c);
void to_json(nlohmann::json& j, const FixesConfig& c);
void from_json(const nlohmann::json& j, FixesConfig& c);
void to_json(nlohmann::json& j, const SharingConfig& c);
void from_json(const nlohmann::json& j, SharingConfig& c);
void to_json(nlohmann::json& j, const VaultsS3Config& c);
void from_json(const nlohmann::json& j, VaultsS3Config& c);
void to_json(nlohmann::json& j, const VaultsConfig& c);
void from_json(const nlohmann::json& j, VaultsConfig& c);
void to_json(nlohmann::json& j, const ResendEmailConfig& c);
void from_json(const nlohmann::json& j, ResendEmailConfig& c);
void to_json(nlohmann::json& j, const SesEmailConfig& c);
void from_json(const nlohmann::json& j, SesEmailConfig& c);
void to_json(nlohmann::json& j, const EmailConfig& c);
void from_json(const nlohmann::json& j, EmailConfig& c);
void to_json(nlohmann::json& j, const OperatorEmailRecipientsConfig& c);
void from_json(const nlohmann::json& j, OperatorEmailRecipientsConfig& c);
void to_json(nlohmann::json& j, const OperatorEmailAlertingConfig& c);
void from_json(const nlohmann::json& j, OperatorEmailAlertingConfig& c);
void to_json(nlohmann::json& j, const OperatorEmailDigestConfig& c);
void from_json(const nlohmann::json& j, OperatorEmailDigestConfig& c);
void to_json(nlohmann::json& j, const OperatorEmailSecurityAlertsConfig& c);
void from_json(const nlohmann::json& j, OperatorEmailSecurityAlertsConfig& c);
void to_json(nlohmann::json& j, const OperatorEmailsConfig& c);
void from_json(const nlohmann::json& j, OperatorEmailsConfig& c);
void to_json(nlohmann::json& j, const AuditLogConfig& c);
void from_json(const nlohmann::json& j, AuditLogConfig& c);
void to_json(nlohmann::json& j, const EncryptionWaiverConfig& c);
void from_json(const nlohmann::json& j, EncryptionWaiverConfig& c);
void to_json(nlohmann::json& j, const FilesTrashedConfig& c);
void from_json(const nlohmann::json& j, FilesTrashedConfig& c);
void to_json(nlohmann::json& j, const AuditTrailConfig& c);
void from_json(const nlohmann::json& j, AuditTrailConfig& c);
// Throws std::invalid_argument naming the bad auditing.trail setting.
void validateAuditTrail(const AuditTrailConfig& c);
void to_json(nlohmann::json& j, const AuditConfig& c);
void from_json(const nlohmann::json& j, AuditConfig& c);
void to_json(nlohmann::json& j, const DevConfig& c);
void from_json(const nlohmann::json& j, DevConfig& c);

} // namespace vh::config
