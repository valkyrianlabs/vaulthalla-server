// Why a finding was raised (design/health/findings.md §2a), DB-free: what each rule says it compared is what it compared, and
// names what it is about; and the pure rule of the history (health::history::changes).

#include "aws/Overview.hpp"
#include "health/Evidence.hpp"
#include "health/History.hpp"
#include "runtime/Uptime.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/DbStats.hpp"
#include "stats/model/FuseStats.hpp"
#include "stats/model/OperationStats.hpp"
#include "stats/model/RetentionStats.hpp"
#include "stats/model/StorageBackendStats.hpp"
#include "stats/model/SystemHealth.hpp"
#include "stats/model/ThreadPoolStats.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cerrno>
#include <string>
#include <vector>

namespace vh::test_health_evidence {

namespace sm = vh::stats::model;
using health::Evidence;
namespace history = health::history;

constexpr std::uint64_t kNow = 1'800'000'000;

sm::DashboardCardSummary cardOf(const std::string& id) {
    sm::DashboardCardSummary card;
    card.id = id;
    card.checkedAt = kNow;
    return card;
}

// The one finding of `code`, checked: it has evidence, none of which contradicts it.
const sm::DashboardIssueSummary& finding(const sm::DashboardCardSummary& card, const std::string& code) {
    static const sm::DashboardIssueSummary none;
    for (const auto* list : {&card.errors, &card.warnings})
        for (const auto& issue : *list) {
            if (issue.code != code) continue;
            EXPECT_FALSE(issue.why.evidence.empty()) << code;
            for (const auto& e : issue.why.evidence) {
                EXPECT_NE(health::holds(e), std::optional(false)) << code << ": " << health::describe(e);
                EXPECT_EQ(e.observedAt, kNow) << code;
                EXPECT_FALSE(e.rule.empty() || e.label.empty()) << code;
                if (!e.metricKey || card.metrics.empty()) continue;
                const auto metric = std::ranges::find(card.metrics, *e.metricKey, &sm::DashboardMetricSummary::key);
                if (metric == card.metrics.end()) ADD_FAILURE() << code << " names no metric of the card: " << *e.metricKey;
                else EXPECT_EQ(metric->numericValue, e.value) << code << " " << *e.metricKey;
            }
            return issue;
        }
    ADD_FAILURE() << "no finding " << code;
    return none;
}

std::vector<std::string> subjectIds(const sm::DashboardIssueSummary& issue) {
    std::vector<std::string> out;
    for (const auto& s : issue.why.subjects) out.push_back(s.id);
    return out;
}

TEST(HealthEvidence, IsWordedFromItsNumbers) {
    const Evidence rate{.rule = "r", .label = "Failed operations", .value = 0.0534, .unit = "ratio", .comparison = "gt", .threshold = 0.02,
                        .windowSeconds = 3600};
    EXPECT_EQ(health::describe(rate), "Failed operations: 5.3% in the last hour (reported above 2%)");
    EXPECT_EQ(health::holds(rate), true);
    EXPECT_EQ(health::describe(health::anyOf("r", "Deadlocks", 2, std::nullopt, 86400)), "Deadlocks: 2 in the last 24 hours");
    EXPECT_EQ(health::describe(health::notSo("r", "Database reachable")), "Database reachable: no");
    EXPECT_EQ(health::describe(health::unmeasured("r", "Checked")), "Checked: unknown");
    EXPECT_FALSE(health::holds(health::unmeasured("r", "Checked")));
    EXPECT_EQ(health::describe({.rule = "r", .label = "Oldest", .value = 7200.0, .unit = "seconds", .comparison = "gte", .threshold = 3600.0}),
              "Oldest: 2 hours (reported from 1 hour on)");
    EXPECT_EQ(health::valueText(172800.0, "seconds"), "2 days");
    EXPECT_EQ(health::valueText(-5.0, "seconds"), "none");
    EXPECT_EQ(health::valueText(20.0, "count"), "20");
    EXPECT_EQ(health::valueText(8.25, "count"), "8.25");

    const nlohmann::json j = rate;
    EXPECT_TRUE(j.at("metric_key").is_null());
    EXPECT_TRUE(j.at("observed_at").is_null());
    EXPECT_EQ(nlohmann::json(j.get<Evidence>()), j);
    const nlohmann::json s = health::vaultSubject(9, "low_space");
    EXPECT_EQ(nlohmann::json(s.get<health::Subject>()), s);
}

TEST(HealthEvidence, ThreadPoolsAreNamedWithWhatWaits) {
    sm::ThreadPoolManagerSnapshot stats;
    stats.pools = {{.name = "fuse", .queueDepth = 90, .workerCount = 10, .pressureRatio = 9.0, .status = "saturated"},
                   {.name = "sync", .queueDepth = 1, .workerCount = 4, .pressureRatio = 0.25, .status = "healthy"},
                   {.name = "http", .queueDepth = 10, .workerCount = 4, .pressureRatio = 2.5, .status = "pressured"}};
    stats.overallStatus = "saturated";
    auto card = cardOf("system.threadpools");
    sm::addThreadPoolFinding(card, stats);
    const auto& saturated = finding(card, "system.threadpools.saturated");
    EXPECT_EQ(subjectIds(saturated), std::vector<std::string>{"fuse"});
    EXPECT_EQ(saturated.message, "Worker pools are saturated: fuse (90 waiting, 10 workers).");
    EXPECT_EQ(saturated.why.evidence.front().threshold, 8.0);

    stats.pools[0].status = "degraded";
    stats.overallStatus = "degraded";
    card = cardOf("system.threadpools");
    sm::addThreadPoolFinding(card, stats);
    EXPECT_EQ(subjectIds(finding(card, "system.threadpools.degraded")), std::vector<std::string>{"fuse"});

    stats.pools.erase(stats.pools.begin());
    stats.overallStatus = "pressured";
    card = cardOf("system.threadpools");
    sm::addThreadPoolFinding(card, stats);
    EXPECT_EQ(subjectIds(finding(card, "system.threadpools.pressured")), std::vector<std::string>{"http"});

    stats.overallStatus = "healthy";
    card = cardOf("system.threadpools");
    sm::addThreadPoolFinding(card, stats);
    EXPECT_TRUE(card.warnings.empty() && card.errors.empty());
}

// The errnos are those of the hour the rate is of, and expected answers are none of them.
TEST(HealthEvidence, FilesystemErrorsNameTheirErrnos) {
    sm::FuseStats fuse;
    for (int i = 0; i < 80; ++i) fuse.record_success(sm::FuseOperation::Read, 1);
    for (int i = 0; i < 15; ++i) fuse.record_error(sm::FuseOperation::Read, EIO, 1);
    for (int i = 0; i < 5; ++i) fuse.record_error(sm::FuseOperation::Write, ENOSPC, 1);
    for (int i = 0; i < 100; ++i) fuse.record_error(sm::FuseOperation::Lookup, ENOENT, 1);
    fuse.record_error(sm::FuseOperation::Read, 100000, 1);
    const auto stats = fuse.snapshot();
    ASSERT_GE(stats.alertableErrnos60m.size(), 3u);
    EXPECT_EQ(stats.alertableErrnos60m[0].name, "EIO");
    EXPECT_EQ(stats.alertableErrnos60m[0].count, 15u);
    EXPECT_EQ(stats.alertableErrnos60m[1].name, "ENOSPC");
    EXPECT_EQ(stats.alertableErrnos60m[2].errnoValue, -1) << "no such errno: still counted";

    auto card = cardOf("system.fuse");
    sm::addFuseErrorFinding(card, stats);
    const auto& high = finding(card, "system.fuse.error_rate_high");
    EXPECT_EQ(high.why.evidence.front().value, stats.alertableErrorRate60m);
    EXPECT_EQ(subjectIds(high), (std::vector<std::string>{"EIO", "ENOSPC", "ERRNO_UNKNOWN"}));
    EXPECT_NE(high.message.find("15 EIO"), std::string::npos) << high.message;

    card = cardOf("system.fuse");
    sm::addFuseErrorFinding(card, sm::FuseStatsSnapshot{});
    EXPECT_TRUE(card.warnings.empty() && card.errors.empty());
}

TEST(HealthEvidence, AVaultsStorageSaysWhy) {
    sm::StorageBackendStats stats;
    stats.vaults.resize(3);
    stats.vaults[0].vaultId = 3;
    stats.vaults[0].vaultName = "photos";
    stats.vaults[0].backendStatus = "degraded";
    stats.vaults[0].statusReason = "low_space";
    stats.vaults[0].statusEvidence = Evidence{.rule = "storage.disk_free", .label = "Free", .value = 5e6, .unit = "bytes",
                                              .comparison = "lt", .threshold = 1e7};
    stats.vaults[1].vaultId = 4;
    stats.vaults[1].backendStatus = "healthy";
    stats.vaults[2].vaultId = 5;
    stats.vaults[2].backendStatus = "error";
    stats.vaults[2].statusReason = "stats_failed";
    stats.vaults[2].lastProviderError = "Permission denied";
    stats.degradedVaultCount = stats.errorVaultCount = 1;
    auto card = cardOf("system.storage");
    sm::addVaultBackendFindings(card, stats);
    const auto& degraded = finding(card, "system.storage.degraded_vaults");
    ASSERT_EQ(degraded.why.subjects.size(), 1u);
    EXPECT_EQ(degraded.why.subjects.front().id, "3");
    EXPECT_EQ(degraded.why.subjects.front().name, "photos");
    EXPECT_EQ(degraded.why.subjects.front().reason, "low_space");
    EXPECT_EQ(degraded.why.evidence.front().rule, "storage.disk_free");
    EXPECT_EQ(finding(card, "system.storage.error_vaults").why.subjects.front().detail, "Permission denied");
}

TEST(HealthEvidence, CleanupNamesEachBacklogByOneRule) {
    sm::RetentionStats stats;
    stats.syncEventRetentionDays = 30;
    stats.syncEventMaxEntries = 10000;
    stats.auditLogRetentionDays = 30;
    stats.cacheExpiryDays = 30;
    stats.finalize();
    EXPECT_EQ(stats.cleanupStatus, "healthy");
    EXPECT_TRUE(sm::retentionConcerns(stats).empty());

    stats.auditLogEntriesPastRetentionCount = 40;
    stats.finalize();
    EXPECT_EQ(stats.cleanupStatus, "warning");
    auto card = cardOf("system.retention");
    sm::addRetentionFinding(card, stats);
    EXPECT_EQ(subjectIds(finding(card, "system.retention.warning")), std::vector<std::string>{"audit_events"});

    stats.trashedFilesPastRetentionCount = 101;
    stats.oldestAuditLogAgeSeconds = 61 * 86400;
    stats.finalize();
    EXPECT_EQ(stats.cleanupStatus, "overdue");
    card = cardOf("system.retention");
    sm::addRetentionFinding(card, stats);
    const auto& overdue = finding(card, "system.retention.overdue");
    EXPECT_EQ(subjectIds(overdue), (std::vector<std::string>{"trash", "audit_events", "audit_events"})) << "the overdue first";
    EXPECT_EQ(overdue.why.evidence.front().threshold, 100.0);

    stats.cacheExpiryDays = 0;
    stats.finalize();
    EXPECT_EQ(stats.cleanupStatus, "unknown");
    card = cardOf("system.retention");
    sm::addRetentionFinding(card, stats);
    EXPECT_EQ(subjectIds(finding(card, "system.retention.unknown")), std::vector<std::string>{"caching.thumbnails.expiry_days"});
}

TEST(HealthEvidence, OperationsSayWhatFailedWithoutThePath) {
    sm::OperationStats stats;
    stats.checkedAt = kNow;
    stats.failedOperations24h = 1;
    stats.stalledOperations = 1;
    stats.oldestInProgressOperationAgeSeconds = 1800;
    stats.recentFailures = {{.source = "operation", .id = "812", .operation = "copy", .status = "error", .target = "",
                             .path = "/private/taxes.pdf", .error = "No space left on device", .occurredAt = kNow - 60}};
    stats.recentOperationErrors = {{.source = "operation", .id = "813", .operation = "move", .status = "cancelled", .target = "", .path = "",
                                    .error = std::nullopt, .occurredAt = kNow - 30}};
    auto card = cardOf("system.operations");
    sm::fillOperationsCard(card, stats);
    const auto& failed = finding(card, "system.operations.failed_recent");
    ASSERT_EQ(failed.why.subjects.size(), 1u) << "not the cancelled one";
    EXPECT_EQ(failed.why.subjects.front().detail, "No space left on device");
    EXPECT_EQ(nlohmann::json(failed.why.subjects).dump().find("taxes"), std::string::npos);
    const nlohmann::json subject = failed.why.subjects.front();
    EXPECT_EQ(subject.at("id"), "operation") << "which table, as before";
    EXPECT_EQ(subject.at("record_id"), "812");
    EXPECT_EQ(subject.get<health::Subject>().recordId, "812") << "the history keeps it";
    EXPECT_EQ(finding(card, "system.operations.stalled").why.evidence.size(), 2u) << "how many, and the oldest";
}

// The reason of a failure, in words that name no file. What is stored quotes paths.
TEST(HealthEvidence, AFailedOperationSaysWhyWithoutAPath) {
    sm::OperationStats stats;
    stats.checkedAt = kNow;
    const auto failed = [](const std::string& id, const std::string& error) {
        return sm::RecentOperationError{.source = "operation", .id = id, .operation = "copy", .status = "error", .target = "file",
                                        .path = "/private/taxes.pdf", .error = error, .occurredAt = kNow - 60};
    };
    stats.recentFailures = {failed("1", "[Filesystem] Cannot copy to path, it already exists: /private/taxes.pdf"),
                            failed("2", "Permission denied: User cannot create /private/taxes.pdf in the vault"),
                            failed("3", "source does not exist: /private/taxes.pdf"),
                            failed("4", "filesystem error: cannot copy: No space left on device [/private/taxes.pdf]"),
                            failed("5", "strange things happened to /private/taxes.pdf"),
                            failed("6", "strange things happened to taxes.pdf"), failed("7", "strange things happened")};
    stats.failedOperations24h = stats.recentFailures.size();
    auto card = cardOf("system.operations");
    sm::addOperationFindings(card, stats);
    const auto& issue = finding(card, "system.operations.failed_recent");
    EXPECT_EQ(issue.message, "7 operations or uploads failed in the last 24 hours.");
    EXPECT_EQ(nlohmann::json(issue.why.subjects).dump().find("taxes"), std::string::npos);
    std::vector<std::string> said;
    for (const auto& s : issue.why.subjects) said.push_back(s.detail.value_or("-"));
    const std::string unnamed = "its error names a file; the operation queue shows it";
    EXPECT_EQ(said, (std::vector<std::string>{"the target exists already", "permission denied", "the source or the target folder is gone",
                                              "No space left on device", unnamed, unnamed, "strange things happened"}));

    // As the engine words them: the reason stands behind both paths, and a name that reads like a reason is none.
    stats.recentFailures = {failed("8", "Failed to rename: /a.pdf to /private/taxes.pdf: the destination already exists"),
                            failed("9", "Failed to copy /quota.pdf to /private/taxes.pdf: Input/output error"),
                            failed("10", "Failed to copy /a.pdf to /private/taxes.pdf: not enough space left in the vault's quota or on this server's disk"),
                            failed("11", "Failed to move /a to /private/taxes.pdf: a folder cannot be moved into itself"),
                            failed("12", "Failed to rename: /a.pdf to /private/taxes.pdf: Invalid argument")};
    card = cardOf("system.operations");
    sm::addOperationFindings(card, stats);
    said.clear();
    for (const auto& s : finding(card, "system.operations.failed_recent").why.subjects) said.push_back(s.detail.value_or("-"));
    EXPECT_EQ(said, (std::vector<std::string>{"the target exists already", "the disk or its filesystem reported an error",
                                              "the disk or the vault's quota is full", "a folder can't go into itself", "Invalid argument"}));

    stats.recentFailures.resize(1);
    stats.failedOperations24h = 1;
    card = cardOf("system.operations");
    sm::addOperationFindings(card, stats);
    EXPECT_EQ(finding(card, "system.operations.failed_recent").message, "1 operation or upload failed in the last 24 hours.");
}

sm::SystemHealth healthySystem() {
    sm::SystemHealth h;
    h.runtime.allRunning = true;
    h.runtime.services = {{.entryName = "SyncController", .serviceName = "Sync", .running = true}};
    h.database = sm::DatabaseHealth{.reachable = true};
    auto& d = h.deps;
    d.storageManager = d.apiKeyManager = d.authManager = d.sessionManager = d.secretsManager = d.syncController = d.fsCache =
        d.shellUsageManager = d.httpCacheStats = d.fuseSession = true;
    return h;
}

std::vector<std::string> concernCodes(const sm::SystemHealth& h) {
    std::vector<std::string> out;
    for (const auto& c : sm::systemHealthConcerns(h)) {
        out.push_back(c.code);
        EXPECT_FALSE(c.message.empty() || c.why.evidence.empty()) << c.code;
        EXPECT_TRUE(health::findClass(c.code)) << c.code;
        for (const auto& e : c.why.evidence) EXPECT_EQ(health::holds(e), true) << c.code << ": " << health::describe(e);
    }
    return out;
}

TEST(SystemHealthConcerns, EachFailedCheckIsItsOwnAndNamesWhat) {
    EXPECT_TRUE(concernCodes(healthySystem()).empty());

    auto h = healthySystem();
    h.runtime.allRunning = false;
    h.runtime.services.push_back({.entryName = "TrashJanitor", .serviceName = "Trash", .running = false});
    h.deps.httpCacheStats = false;
    h.deps.fuseSession = false;
    h.deps.secretsWarning = "No backup of the master secrets.";
    h.s3Gateway.configured = true;
    h.vaultsUnavailable = {{.vaultId = 7, .vaultName = "tapes", .reason = "key_missing", .detail = "no key"}};
    h.vaultsRemoteUnavailable.resize(1);
    h.vaultsRemoteUnavailable[0].vaultId = 8;
    h.vaultsRemoteUnavailable[0].paused = true;
    EXPECT_EQ(concernCodes(h),
              (std::vector<std::string>{"system.health.services", "system.health.components", "system.health.listeners",
                                        "system.health.fuse_missing", "system.health.vaults_unavailable",
                                        "system.health.remote_unavailable", "system.health.sealed_secrets"}));
    const auto concerns = sm::systemHealthConcerns(h);
    EXPECT_EQ(concerns[0].message, "A background service is not running: TrashJanitor.");
    EXPECT_EQ(concerns[4].why.subjects.front().reason, "key_missing");
    EXPECT_NE(concerns[4].message.find("vault 7 ('tapes')"), std::string::npos) << concerns[4].message;
    for (const auto& c : concerns) EXPECT_EQ(c.severity, "warning") << c.code;

    h = healthySystem();
    h.deps.fuseSession = false;
    h.deps.fuseMount = "disabled";
    EXPECT_TRUE(concernCodes(h).empty()) << "a build without the filesystem lacks nothing";

    h = healthySystem();
    h.database = sm::DatabaseHealth{.consecutiveReconnectFailures = 3, .reachable = false, .probeError = "connection refused"};
    ASSERT_EQ(concernCodes(h), std::vector<std::string>{"system.health.database"});
    EXPECT_EQ(sm::systemHealthConcerns(h).front().severity, "error");
    h.database.reset();
    h.runtime.services.clear();
    EXPECT_EQ(concernCodes(h), (std::vector<std::string>{"system.health.services", "system.health.database"}));
}

TEST(SystemHealthUptime, IsSecondsSinceTheStart) {
    using namespace std::chrono_literals;
    const auto start = std::chrono::steady_clock::time_point(1h);
    EXPECT_EQ(runtime::uptimeSeconds(start + 93784s + 999ms, start), 93784u);
    EXPECT_EQ(runtime::uptimeSeconds(start, start), 0u);
    EXPECT_EQ(runtime::uptimeSeconds(start - 1s, start), 0u);
    auto h = healthySystem();
    h.uptimeSeconds = 93784;
    EXPECT_EQ(nlohmann::json(h).at("uptime_seconds"), 93784);
}

TEST(HealthEvidence, StorageFindingsKeepTheirVaults) {
    auto card = cardOf("system.storage");
    sm::addSyncFailingFinding(card, {{.vault_id = 9, .error = "AccessDenied", .last_at = 1700000000}});
    const auto& failing = finding(card, "system.storage.sync_failing");
    EXPECT_EQ(failing.why.subjects.front().at, 1700000000u);

    aws::Overview aws;
    aws.now = vl::sigv4::TimePoint(std::chrono::seconds(kNow));
    aws.files = {{.label = "API key 'a'", .path = "/etc/a.pem", .expires = aws.now - std::chrono::hours(1)},
                 {.label = "API key 'b'", .path = "/etc/b.pem", .expires = aws.now + std::chrono::days(400)}};
    aws.access_keys = {{.label = "API key 'old'", .convert = "vh aws setup"}};
    card = cardOf("system.storage");
    sm::addAwsFindings(card, aws);
    const auto& expiring = finding(card, "system.storage.aws_certificate_expiring");
    EXPECT_EQ(subjectIds(expiring), std::vector<std::string>{"/etc/a.pem"});
    EXPECT_EQ(expiring.why.subjects.front().reason, "expired");
    EXPECT_EQ(subjectIds(finding(card, "system.storage.aws_access_keys")), std::vector<std::string>{"API key 'old'"});
}

// ---------------------------------------------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------------------------------------------

health::Active raised(const std::string& code, const std::string& severity, const double value = 1) {
    return {.code = code, .severity = severity, .message = code,
            .why = {.evidence = {{.rule = "r", .label = "R", .metricKey = "deadlocks", .value = value, .comparison = "gt", .threshold = 0.0}}}};
}

std::vector<std::string> kinds(const std::vector<history::Event>& events) {
    std::vector<std::string> out;
    for (const auto& e : events) out.push_back(e.kind + " " + e.cls);
    return out;
}

TEST(HealthHistory, OnlyChangesAreEvents) {
    auto open = history::changes({}, {raised("system.db.warning", "warning")}, {}, 100);
    ASSERT_EQ(kinds(open), std::vector<std::string>{"opened system.db.warning"});
    EXPECT_EQ(open.front().openedAt, 100u);
    EXPECT_TRUE(history::changes(open, {raised("system.db.warning", "warning", 9)}, {}, 200).empty()) << "a number is no change";

    open = history::changes(open, {raised("system.db.warning", "error", 9)}, {}, 300);
    ASSERT_EQ(kinds(open), std::vector<std::string>{"severity_changed system.db.warning"});
    EXPECT_EQ(open.front().previousSeverity, "warning");
    EXPECT_EQ(open.front().openedAt, 100u);
    EXPECT_EQ(open.front().evidence.front().value, 9.0);

    // Cleared: the value is what the card shows now, not what it was.
    history::Seen seen{.metrics = {{{"system.db", "deadlocks"}, 0.0}}};
    auto over = history::changes(open, {}, seen, 400);
    ASSERT_EQ(kinds(over), std::vector<std::string>{"cleared system.db.warning"});
    EXPECT_EQ(over.front().openedAt, 100u);
    EXPECT_EQ(over.front().severity, "error");
    EXPECT_EQ(over.front().evidence.front().value, 0.0);
    over = history::changes(open, {}, {}, 400);
    EXPECT_FALSE(over.front().evidence.front().value) << "no card shows it: unknown";
}

// A check that could not run says nothing about what it found before.
TEST(HealthHistory, WhatCouldNotBeCheckedIsNotOver) {
    const auto open = history::changes({}, {raised("system.db.warning", "warning"), raised("system.health.account_key", "warning")}, {}, 100);
    EXPECT_EQ(kinds(history::changes(open, {raised("system.db.unavailable", "warning")}, {.unchecked = {"system.health.account_key"}}, 200)),
              std::vector<std::string>{"opened system.db.unavailable"});
}

}
