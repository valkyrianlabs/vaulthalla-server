#pragma once

#include "health/Evidence.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <ctime>
#include <map>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace vh::stats::model {

enum class SystemHealthStatus {
    Healthy,
    Degraded,
    Critical,
};

struct RuntimeServiceHealth {
    std::string entryName;
    std::string serviceName;
    bool running = false;
    bool interrupted = false;
};

struct RuntimeHealth {
    bool allRunning = false;
    std::size_t serviceCount = 0;
    std::vector<RuntimeServiceHealth> services;
};

struct ProtocolHealth {
    bool running = false;
    bool ioContextInitialized = false;
    bool websocketConfigured = false;
    bool websocketReady = false;
    bool httpPreviewConfigured = false;
    bool httpPreviewReady = false;
};

struct S3GatewayHealth {
    bool running = false;
    bool configured = false;
    bool ready = false;
    std::string host;
    std::uint16_t port = 0;
    std::uint64_t activeSessions = 0;
    std::uint64_t totalRequests = 0;
    std::uint64_t failedRequests = 0;
};

struct DependencyHealth {
    bool storageManager = false;
    bool apiKeyManager = false;
    bool authManager = false;
    bool sessionManager = false;
    bool secretsManager = false;
    bool syncController = false;
    bool fsCache = false;
    bool shellUsageManager = false;
    bool httpCacheStats = false;
    bool fuseSession = false;
    // What the filesystem mount can be in this build: "multiuser" (the kernel FUSE bridge, per-caller-uid
    // authorization) or "disabled" (built without it: vaults are served over HTTP/WS/CLI only). A disabled mount is
    // not a missing FUSE session. Mount modes are roadmap #200.
    std::string fuseMount = "multiuser";
    // What the mount actually is (fuse::MountStatus): disabled | mounted | not_mounted | unavailable | unsupported,
    // the FUSE backend, and the isolation guarantee (enforced | unproven | not_applicable).
    std::string mountState;
    std::string mountBackend;
    std::string mountIsolation;
    std::string mountDetail;
    // The secret sealing backend (platform/Sealer.hpp): "tpm2", or "file" (macOS development backend, no hardware
    // binding).
    std::string secretsBackend;
    // What actually protects them (#326): "hardware", "software" (swtpm), "development" (files) or "unknown".
    std::string secretsPosture{"unknown"};
    // The TPM PCR 7 policy (#351): the configured one ("none" | "pcr7"), how many sealed secrets carry a PCR 7
    // binding, and a warning (a bound host with no `vh secret export all` newer than 30 days, or blobs that do not
    // match the configured policy). Empty warning: none.
    std::string secretsPolicy{"none"};
    std::size_t secretsPcrBound = 0;
    std::string secretsWarning;
};

struct ShellHealth {
    std::optional<bool> adminUidBound;
};

// DB connection pool state (db::DBPool::stats()) plus a live probe. An unreachable database, or reconnect
// failures, are critical; dead idle connections mean a session loss that hasn't been repaired yet (degraded).
struct DatabaseHealth {
    std::size_t poolSize = 0;
    std::size_t idle = 0;
    std::size_t inUse = 0;
    std::size_t brokenIdle = 0;
    std::uint64_t reconnects = 0;
    std::uint64_t reconnectFailures = 0;
    std::uint32_t consecutiveReconnectFailures = 0;
    std::uint64_t acquireTimeouts = 0;
    // A live, bounded `SELECT 1` taken with the snapshot: the counters above only move when some request has
    // already failed, so on their own an idle daemon reads healthy while PostgreSQL is down.
    bool reachable = false;
    long long probeLatencyMs = 0;
    std::string probeError{};
};

// A live vault whose engine did not start (storage::Manager::unavailableVaults): its keys can't be loaded on this
// host (reason key_missing | key_unsealable | version_missing; restore with vh vault keys import) or engine_failed.
// Any of them makes the node at least degraded: that vault's data can't be read.
struct VaultUnavailableHealth {
    unsigned int vaultId = 0;
    std::string vaultName;
    std::string reason;
    std::string detail;
};

// A self-hosted vault that encrypts upstream but has no recovery material independent of this host (D2, design/encryption/
// 03-metadata-recovery.md §5.5; vault::envelopes::material): no recovery recipient with envelopes for every needed key
// version and no export of the current version. Degraded, never hidden: if the host's database or TPM is lost, the
// vault can't be decrypted.
struct VaultRecoveryMaterialHealth {
    unsigned int vaultId = 0;
    std::string vaultName;
    std::string detail;
};

// An opaque_v1 vault whose encrypted manifest can't be published on its bucket (design/encryption/
// 06-publish-without-preconditions.md §7): the bucket was probed as insufficient (neither conditional writes nor
// object versions), or as conditional and has refused a condition since. The vault's sync stalls.
struct VaultManifestUnpublishableHealth {
    unsigned int vaultId = 0;
    std::string vaultName;
    std::string reason;   // bucket_capability_insufficient | bucket_capability_changed
    std::string detail;
};

// A local vault whose remote attach (vault/RemoteAttach.hpp) failed before its cutover: the vault is still local and
// untouched, and what the attach uploaded sits in the reserved bucket until an operator resumes or aborts it.
struct RemoteAttachFailedHealth {
    unsigned int vaultId = 0;
    std::string vaultName;
    std::string detail;   // the attach's last error
};

// A bucket of an S3 vault whose remote access gate (storage/RemoteAccess.hpp) is not full: read_only (no writes reach
// it; local changes wait) or none (no request at all; files only it has are unavailable), which a paused remote is too.
// As the database records it.
struct VaultRemoteAccessHealth {
    unsigned int vaultId = 0;
    std::string vaultName;
    std::string remote{};     // its name, for a vault with several; "" otherwise
    bool paused = false;      // resumed with `vh vault remote set`, not by its access
    std::string reason;       // "" when none was given
    std::string setBy;
    std::time_t since = 0;
};

// The linked account's recovery key as this server pinned it (ops/CloudKeys.hpp): a stored row that fails its MAC
// (cloud_account_key_tampered: nothing is wrapped to the account key), a newer generation (a rotation or a
// replacement) waiting for a person's confirmation (cloud_account_key_change_pending), or a newer recovery policy that
// names new recipients waiting for one (cloud_recovery_policy_pending). Absent otherwise; any one degrades health.
struct CloudAccountKeyHealth {
    std::string issue;
    std::string detail;
};

// Managed storage (ops/CloudStorage.hpp): cloud_account_key_unconfirmed, cloud_recovery_behind, vault_cloud_moved,
// vault_cloud_failed (degraded) and cloud_account_key_no_offline_copy (info).
struct CloudStorageHealth {
    std::string code;
    std::string severity;
    std::optional<unsigned int> vault_id;
    std::string detail;
    std::string vault_name{};   // "" without a vault, or when its name isn't known
};

// Whether legacy-format content remains on this host (#373/#376): encrypting S3 vaults still on path_v0, cut-over
// layout migrations whose path-named objects are not all gone yet, and legacy (gcm0) live files, recovery blobs and
// unfinished resumable uploads. The gcm0 readers have no other callers once `remaining` is false; the next release's
// install-time floor refuses an upgrade while it is true. Informational: it never degrades health by itself.
struct LegacyContentHealth {
    bool remaining = false;
    std::vector<unsigned int> pathV0Vaults;
    std::vector<unsigned int> layoutMigrationsUnfinished;
    uint64_t legacyFiles = 0;
    uint64_t legacyBlobs = 0;
    uint64_t legacyUploadFiles = 0;
};

struct HealthSummary {
    std::size_t servicesReady = 0;
    std::size_t servicesTotal = 0;
    std::size_t depsReady = 0;
    std::size_t depsTotal = 0;
    std::size_t protocolsReady = 0;
    std::size_t protocolsTotal = 0;
    std::uint64_t checkedAt = 0;
};

struct SystemHealth {
    SystemHealthStatus overallStatus = SystemHealthStatus::Degraded;
    std::uint64_t uptimeSeconds = 0;   // since this server started (runtime/Uptime.hpp)
    RuntimeHealth runtime;
    ProtocolHealth protocols;
    S3GatewayHealth s3Gateway;
    DependencyHealth deps;
    ShellHealth shell;
    std::optional<DatabaseHealth> database; // nullopt until the pool exists (critical)
    std::vector<VaultUnavailableHealth> vaultsUnavailable;
    std::vector<VaultRecoveryMaterialHealth> vaultsRecoveryMaterialMissing;
    std::vector<VaultManifestUnpublishableHealth> vaultsManifestUnpublishable;
    std::optional<LegacyContentHealth> legacyContent;   // nullopt when the database could not be asked
    std::vector<RemoteAttachFailedHealth> remoteAttachFailed;       // degraded: an operator must resume or abort
    std::vector<unsigned int> remoteAttachesUnfinished;             // informational: attaches still running
    // An S3 vault whose remote detach (vault/RemoteDetach.hpp) failed before its cutover: still an S3 vault, syncing
    // as before; an operator resumes or aborts it (same shape as an attach's failure).
    std::vector<RemoteAttachFailedHealth> remoteDetachFailed;       // degraded
    std::vector<unsigned int> remoteDetachesUnfinished;             // informational: detaches still running
    std::vector<VaultRemoteAccessHealth> vaultsRemoteRestricted;    // degraded: access read_only
    std::vector<VaultRemoteAccessHealth> vaultsRemoteUnavailable;   // degraded: access none, or paused
    std::optional<CloudAccountKeyHealth> cloudAccountKey;           // degraded when set
    std::vector<CloudStorageHealth> cloudStorage;                   // degraded unless every one is info
    HealthSummary summary;
    // The finding classes whose check could not run now: whether they hold is unknown, not that they don't. Not in to_json.
    std::vector<std::string> unchecked;
    // What a finding calls a vault (db::query::vault::Vault::names); one that isn't in here has its name from above. Not in to_json.
    std::map<std::uint32_t, std::string> vaultNames;

    [[nodiscard]] bool healthy() const noexcept;
    [[nodiscard]] std::string overallStatusString() const;

    static SystemHealth snapshot();
};

std::string to_string(SystemHealthStatus status);

// One check of the system that failed, as the finding of its class ("system.health.<check>"). The one rule behind
// overallStatus and the system health card's findings: critical with an "error", degraded with only warnings.
struct SystemHealthConcern {
    std::string code;
    std::string severity;
    std::string message;
    health::Why why;
};
[[nodiscard]] std::vector<SystemHealthConcern> systemHealthConcerns(const SystemHealth& health);

void to_json(nlohmann::json& j, const RuntimeServiceHealth& health);
void to_json(nlohmann::json& j, const RuntimeHealth& health);
void to_json(nlohmann::json& j, const ProtocolHealth& health);
void to_json(nlohmann::json& j, const S3GatewayHealth& health);
void to_json(nlohmann::json& j, const DependencyHealth& health);
void to_json(nlohmann::json& j, const ShellHealth& health);
void to_json(nlohmann::json& j, const DatabaseHealth& health);
void to_json(nlohmann::json& j, const HealthSummary& health);
void to_json(nlohmann::json& j, const VaultUnavailableHealth& health);
void to_json(nlohmann::json& j, const VaultRecoveryMaterialHealth& health);
void to_json(nlohmann::json& j, const VaultManifestUnpublishableHealth& health);
void to_json(nlohmann::json& j, const LegacyContentHealth& health);
void to_json(nlohmann::json& j, const RemoteAttachFailedHealth& health);
void to_json(nlohmann::json& j, const VaultRemoteAccessHealth& health);
void to_json(nlohmann::json& j, const CloudAccountKeyHealth& health);
void to_json(nlohmann::json& j, const CloudStorageHealth& health);
void to_json(nlohmann::json& j, const SystemHealth& health);

}
