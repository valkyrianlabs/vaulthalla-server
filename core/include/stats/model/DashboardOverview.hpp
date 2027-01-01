#pragma once

#include "aws/Overview.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/OutsideChange.hpp"
#include "diag/rules/Rule.hpp"
#include "health/Evidence.hpp"
#include "stats/model/StorageBackendStats.hpp"
#include "storage/BucketAhead.hpp"
#include "storage/s3/pricing/PriceBotSupervisor.hpp"
#include "vault/Fwd.hpp"
#include "trash/Room.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace vh::stats::model {

// Trend series attached to an overview card: at most this many series (the console draws three), each trimmed to the
// most recent points. Keeps stats.dashboard.overview small enough to poll (#160).
inline constexpr std::size_t kDashboardOverviewMaxSeriesPerCard = 3;
inline constexpr std::size_t kDashboardOverviewMaxPointsPerSeries = 64;

struct DbStats;
struct FuseStatsSnapshot;
struct OperationStats;
struct RetentionStats;
struct ThreadPoolManagerSnapshot;

struct DashboardMetricSummary {
    std::string key;
    std::string label;
    std::string value;
    std::optional<std::string> unit;
    std::string tone = "unknown";
    std::optional<double> numericValue;
    std::optional<std::string> href;
};

struct DashboardGraphPoint {
    std::uint64_t createdAt = 0;
    double value = 0.0;
};

struct DashboardGraphSeries {
    std::string key;
    std::string label;
    std::string unit;
    std::string tone = "info";
    std::vector<DashboardGraphPoint> points;
};

struct DashboardIssueSummary {
    std::string code;
    std::string severity;
    std::string message;
    std::optional<std::string> href;
    std::optional<std::string> metricKey;
    // The numbers that raised it and what it is about. Not in to_json: health.findings.list answers them, and the overview is
    // polled (#160).
    health::Why why{};
};

struct DashboardAttentionItem {
    std::string code;
    std::string severity;
    std::string cardId;
    std::string title;
    std::string message;
    std::optional<std::string> href;
    std::optional<std::string> metricKey;
    // What an operator said about the finding (health::annotate): "active", "acknowledged" or "silenced". The
    // severity above is never changed by it.
    std::string state = "active";
    health::Why why{};  // as in DashboardIssueSummary
};

struct DashboardCardRequest {
    std::string id;
    std::string variant;
    std::string size;
};

struct DashboardOverviewRequest {
    std::string scope = "system";
    std::string mode = "dashboard_home";
    std::vector<DashboardCardRequest> cards;
};

struct DashboardCardSummary {
    std::string id;
    std::string sectionId;
    std::string title;
    std::string description;
    std::string href;
    std::string variant = "tiles";
    std::string size = "2x1";
    std::string severity = "unknown";
    bool available = true;
    std::optional<std::string> unavailableReason;
    std::string summary;
    std::vector<DashboardMetricSummary> metrics;
    std::vector<DashboardGraphSeries> series;
    std::vector<DashboardIssueSummary> warnings;
    std::vector<DashboardIssueSummary> errors;
    std::uint64_t checkedAt = 0;
    // Finding classes of this card whose check could not run: unknown, not cleared. Not in to_json.
    std::vector<std::string> unchecked;
};

struct DashboardSectionSummary {
    std::string id;
    std::string title;
    std::string description;
    std::string href;
    std::string severity = "unknown";
    std::uint32_t warningCount = 0;
    std::uint32_t errorCount = 0;
    std::string summary;
    std::vector<DashboardMetricSummary> metrics;
    std::vector<DashboardIssueSummary> warnings;
    std::vector<DashboardIssueSummary> errors;
    std::uint64_t checkedAt = 0;
};

struct DashboardOverview {
    std::string overallStatus = "unknown";
    std::uint32_t warningCount = 0;
    std::uint32_t errorCount = 0;
    // The counts without acknowledged and silenced findings: what still asks for a person (health::annotate). Until
    // annotated they equal the counts above, so nothing reads as dealt with by default.
    std::uint32_t unattendedWarningCount = 0;
    std::uint32_t unattendedErrorCount = 0;
    std::uint64_t checkedAt = 0;
    std::vector<DashboardSectionSummary> sections;
    std::vector<DashboardCardSummary> cards;
    std::vector<DashboardAttentionItem> attention;
    // Every card was built, so a finding that isn't in `attention` isn't there. Not in to_json.
    bool complete = false;

    static DashboardOverview snapshot(const DashboardOverviewRequest& request = {});
    // The default dashboard's overall_status / warning_count / error_count / checked_at from the same cards and the
    // same aggregation as snapshot(), without trend series or sections. Cards and attention are filled but callers
    // serialize only the four summary fields (stats.dashboard.severity).
    static DashboardOverview severity();

private:
    static DashboardOverview build(const DashboardOverviewRequest& request, bool full);
};

// A card that is neither healthy nor merely informative says why. One without a finding of its own gets the class
// "<card id>.unavailable", a warning: its check threw, or gave no result. health::Catalog has one per card.
inline constexpr const char* kCardUnavailableSuffix = ".unavailable";
void addUnexplainedFinding(DashboardCardSummary& card);

// What vaults are called, by id (db::query::vault::Vault::names: with the owner where two have the same name). A finding names a
// vault so in its message and its subjects; one that isn't in here is told by the name it came with, else by its number.
using VaultNames = std::map<std::uint32_t, std::string>;

// The database card: metrics toned by dbConcerns, which also raises system.db.critical and system.db.warning.
void fillDatabaseCard(DashboardCardSummary& card, const DbStats& stats);

// The operations card: its metrics, its severity and addOperationFindings.
void fillOperationsCard(DashboardCardSummary& card, const OperationStats& stats, const VaultNames& names = {});

// system.operations.stalled and .failed_recent, each on its own: one doesn't hide the other. Queued or running work is
// normal: the card counts it and nothing is raised.
void addOperationFindings(DashboardCardSummary& card, const OperationStats& stats, const VaultNames& names = {});

// system.threadpools.degraded, .saturated or .pressured, naming the pools and what waits in each.
void addThreadPoolFinding(DashboardCardSummary& card, const ThreadPoolManagerSnapshot& stats);
// system.fuse.error_rate_high or .error_rate_elevated (fuseErrorSeverity), naming the errnos of the last hour.
void addFuseErrorFinding(DashboardCardSummary& card, const FuseStatsSnapshot& stats);
// system.storage.error_vaults and .degraded_vaults, naming each vault and why.
void addVaultBackendFindings(DashboardCardSummary& card, const StorageBackendStats& stats, const VaultNames& names = {});
// system.retention.overdue, .warning or .unknown (retentionConcerns), naming each backlog or missing setting.
void addRetentionFinding(DashboardCardSummary& card, const RetentionStats& stats);

// Health class system.pricing.source_undecided (#547), on the price catalog card: one finding per node while no pricing
// source is chosen, pricing is not administratively disabled and the node has an S3 upstream
// (storage::s3::pricing::pricingSourceDecisionNeeded). Raises it, and the card's severity, when `decisionNeeded`.
inline constexpr const char* kPricingSourceUndecidedFinding = "system.pricing.source_undecided";
void addPricingSourceFinding(DashboardCardSummary& card, bool decisionNeeded);

// The storage card's opaque vault figures (#553): metrics "opaque" and "opaque_bytes" only while this server hosts at
// least one (none at zero or while unknown: a kind most servers never hold), and system.storage.no_vaults when it has
// no vault backends and no opaque vault (a server hosting only opaque vaults has vaults, just no backends).
void addOpaqueVaultFigures(DashboardCardSummary& card, const StorageBackendStats& stats);

// The rule for bucket vaults (.claude/context/bucket-rule.md): system.storage.bucket_stopped, an error: vaults whose bucket isn't
// the one they knew; system.storage.files_unsent, a warning: files that wait because of the rule, by vault; and
// system.storage.never_sent, a notice for a week: what upgraded mirrors send for the first time.
// system.storage.server_joined, a notice for a week: vaults that take another server's changes since (vh vault join).
void addBucketFindings(DashboardCardSummary& card, const std::vector<uint32_t>& stopped,
                       const std::vector<db::query::sync::BucketRule::Finding>& held,
                       const std::vector<db::query::sync::BucketRule::Finding>& neverSent, const std::vector<uint32_t>& joined,
                       const VaultNames& names = {});

// system.storage.local_limit_unmet: the vaults with more on this server's disk than their limit, and nothing left that may
// be freed (vault/LocalSpace.hpp).
// system.storage.outside_changes: what sync::outside::pressing found. Never a file's name.
void addOutsideChangesFinding(DashboardCardSummary& card, const std::vector<vh::db::query::sync::OutsideChange::Event>& events, const VaultNames& names = {});
// system.storage.low_disk: a warning, and an error once new files are refused.
void addLowDiskFinding(DashboardCardSummary& card, const std::optional<trash::DiskState>& state);
void addLocalLimitFinding(DashboardCardSummary& card, const std::vector<db::query::fs::LocalSpace::Unmet>& vaults, const VaultNames& names = {});
// Files that are neither on this server's disk nor in a bucket, as the last sync passes found.
void addFilesLostFinding(DashboardCardSummary& card, const std::vector<db::query::fs::LocalSpace::LostFile>& files, const VaultNames& names = {});
// Files stored in the cloud (hybrid vaults) that stay on the disk for a reason somebody has to see to.
void addCloudStaysFinding(DashboardCardSummary& card, const std::vector<vault::local_space::Stuck>& vaults, const VaultNames& names = {});
// system.storage.sync_failing: the vaults whose sync keeps failing (stats/model/SyncTroubles.hpp).
void addSyncFailingFinding(DashboardCardSummary& card, const std::vector<db::query::sync::Event::Failing>& vaults, const VaultNames& names = {});
// system.storage.sync_stalling, a warning: the vaults with a bucket whose every recent sync stalled, each with the reason of the last
// one (stats/model/SyncTroubles.hpp, which leaves out what another finding tells).
void addSyncStallingFinding(DashboardCardSummary& card, const std::vector<db::query::sync::Event::Stalling>& buckets, const VaultNames& names = {});

// system.storage.sync_stands_still, a warning: running syncs that moved nothing for an hour (diag/rules/Service.hpp).
void addSyncStandsStillFinding(DashboardCardSummary& card, const std::vector<diag::rules::Trouble>& buckets, const VaultNames& names = {});

// system.storage.bucket_ahead (storage/BucketAhead.hpp): the vaults whose bucket holds a newer state than this server
// remembers, so that nothing is written to it until a person decides.
void addBucketAheadFinding(DashboardCardSummary& card, const std::vector<storage::bucket_ahead::Row>& buckets, const VaultNames& names = {});

// system.storage.opaque_copy_behind (#554 slice E2): one finding per node listing the accepted opaque copies on this
// server's core side that need attention (db::query::mirror::OpaqueLinkPublish::behindSince): each failed one (a reason
// that needs a person) at once, as an error; each only behind or publishing (still retried) once that has lasted more
// than kOpaqueCopyBehindAfter, as a warning. Cleared once each is current again.
inline constexpr std::chrono::hours kOpaqueCopyBehindAfter{24};
void addOpaqueCopyBehindFinding(DashboardCardSummary& card, const std::vector<db::query::mirror::BehindLink>& links, const VaultNames& names = {});

// system.storage.opaque_copy_removed (#554 slice G1): one finding per node, an error at once, listing the opaque copies
// whose host's operator removed them (the core's rows ended host_removed: db::query::mirror::OpaqueLinks::removedByHost).
// Cleared when the row is gone (swept 30 days after it ended) or a new copy of that vault is linked with that server.
void addOpaqueCopyRemovedFinding(DashboardCardSummary& card, const std::vector<db::query::mirror::OpaqueLink>& links, const VaultNames& names = {});

// IAM Roles Anywhere, one finding per node and class:
//   system.storage.aws_credentials_failing   AWS (or a missing certificate) refuses a configuration's session: a warning
//                                            while the last session still works, an error once nothing does;
//   system.storage.aws_certificate_expiring  a certificate file with less than 14 days, or this node's authority with
//                                            less than 90: a warning, an error once expired;
//   system.storage.aws_access_keys           AWS access keys still in use, with the command that converts each. Advice:
//                                            it does not change the card's severity.
void addAwsFindings(DashboardCardSummary& card, const aws::Overview& aws);

// Health classes for this node's own price bot (#547 change 4), on the price catalog card, raised only while it is
// needed and where it can run (never on macOS):
//   system.pricing.price_bot_unavailable    the executable is missing, untrusted or incompatible (including a replaced
//                                           one that cannot run while the old one is kept), it refused its arguments,
//                                           or the node publisher key cannot be read;
//   system.pricing.price_bot_crashing       crash_finding: repeated crashes in a row;
//   system.pricing.price_bot_config_refused it exited 78 (configuration) and is not restarted until something changes.
void addManagedPriceBotFindings(DashboardCardSummary& card, const storage::s3::pricing::ManagedPriceBotStatus& bot);

// Metric tones the dashboard cards share (exposed for tests). A value that was not measured is "unknown", never
// "healthy": stats never fake health.
namespace dashboard_tone {

// A count that should be zero: unknown when unmeasured, healthy at zero, otherwise nonZeroTone.
std::string zeroIsHealthy(const std::optional<std::uint64_t>& value, const std::string& nonZeroTone = "warning");

// FUSE errno variety: only errnos with alertable occurrences can carry the card's severity. Expected errnos alone
// (lookup ENOENT, statfs EACCES) are info.
std::string fuseErrnoTypes(std::size_t errnoTypes, std::uint64_t alertableErrnoTypes, const std::string& cardSeverity);

}

// The stats.dashboard.severity payload: {overall_status, error_count, warning_count, checked_at}.
nlohmann::json dashboardSeverityJson(const DashboardOverview& overview);

DashboardOverviewRequest dashboardOverviewRequestFromJson(const nlohmann::json& payload);

void to_json(nlohmann::json& j, const DashboardMetricSummary& metric);
void to_json(nlohmann::json& j, const DashboardGraphPoint& point);
void to_json(nlohmann::json& j, const DashboardGraphSeries& series);
void to_json(nlohmann::json& j, const DashboardIssueSummary& issue);
void to_json(nlohmann::json& j, const DashboardAttentionItem& item);
void to_json(nlohmann::json& j, const DashboardCardSummary& card);
void to_json(nlohmann::json& j, const DashboardSectionSummary& section);
void to_json(nlohmann::json& j, const DashboardOverview& overview);

}
