#include "db/Janitor.hpp"
#include "connector/Grants.hpp"
#include "auth/mfa/Factors.hpp"
#include "config/Registry.hpp"
#include "db/query/fixes/Fix.hpp"
#include "db/query/fs/ChangeLog.hpp"
#include "db/query/fs/ContentFacts.hpp"
#include "db/query/mirror/Log.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/auth/RefreshToken.hpp"
#include "db/query/upstream/Inbox.hpp"
#include "db/query/upstream/WriteIntent.hpp"
#include "log/Registry.hpp"
#include "ops/BackupGrants.hpp"
#include "ops/Recovery.hpp"
#include "preview/cache/Maintenance.hpp"
#include "protocols/http/upload/Resumable.hpp"
#include "db/query/recovery/Plan.hpp"
#include "recovery/local/Snapshots.hpp"
#include "recovery/local/Versions.hpp"
#include "share/Manager.hpp"

#include <algorithm>
#include <ctime>
#include <utility>

using namespace vh::config;

namespace vh::db::janitor_impl {
// Derived preview artifacts are kept within caching.max_size on a shorter cadence than the DB sweep.
constexpr std::chrono::minutes kDerivedCacheInterval{15};
// Finished upstream events (done/skipped) are kept this long for status and diagnostics (#96).
constexpr std::chrono::hours kUpstreamInboxRetention{24 * 7};

// File recovery: local version retention and the upstream backlog of buckets without history run with the derived
// cache cadence; the recovery store's orphan sweep (crashed captures) runs at startup and then daily.
constexpr std::chrono::hours kRecoveryStoreSweepInterval{24};

// Finished and expired restore plans are kept this long (resume, diagnostics).
constexpr std::chrono::hours kRecoveryPlanRetention{24 * 30};

// The filesystem change journal (fs.changes.list, migration 115): a cursor older than this, or more than this many
// revisions behind, is expired and its client enumerates again.
constexpr std::chrono::hours kFsChangeRetention{24 * 7};
constexpr uint64_t kFsChangeMaxRevisions = 1'000'000;

// The replication log of a mirrored vault (design/peers/mirror.md, migration 160): 30 days or 5,000,000 rows per vault,
// whichever keeps less, and never a row the mirror has not acknowledged.
constexpr std::chrono::hours kReplicationLogRetention{24 * 30};
constexpr uint64_t kReplicationLogMaxRows = 5'000'000;

void maintainRecovery(const bool sweepStores) {
    // Snapshots left `creating` by a crash: at the first run after startup nothing of this process is in flight.
    static bool firstRun = true;
    const auto minAge = std::exchange(firstRun, false) ? std::chrono::seconds(0) : std::chrono::seconds(3600);
    if (sweepStores) {
        if (const auto n = vh::recovery::local::snapshots::cleanupInterrupted(minAge))
            log::Registry::vaulthalla()->warn("[DBSweeper] Recovery: {} interrupted snapshot(s) marked failed", n);
    }
    try {
        const auto now = std::time(nullptr);
        query::recovery::Plan::expire(now);
        query::recovery::Plan::purgeOlderThan(now - std::chrono::duration_cast<std::chrono::seconds>(kRecoveryPlanRetention).count());
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Recovery plan expiry failed: {}", e.what());
    }
    try {
        const auto r = vh::recovery::local::versions::maintain(std::time(nullptr), sweepStores);
        if (r.versions_removed || r.backlog_skipped || r.backlog_replayed || r.orphans_removed || r.unreferenced_removed)
            log::Registry::vaulthalla()->info(
                "[DBSweeper] Recovery: {} version(s) and {} blob(s) past retention, {} backlog version(s) skipped "
                "({} orphaned), {} orphaned backlog version(s) replayed, {} orphan blob(s) and {} unreferenced row(s) swept",
                r.versions_removed, r.blobs_removed, r.backlog_skipped, r.backlog_orphaned, r.backlog_replayed,
                r.orphans_removed, r.unreferenced_removed);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Recovery maintenance failed: {}", e.what());
    }
    try {
        query::fs::ContentFacts::sweep();   // of contents nothing holds any more
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Content facts were not swept: {}", e.what());
    }
    // Unfinished multipart upload cleanup (#537): existing buckets get the vault's setting without anyone saving it. A
    // bucket already confirmed costs no request; a failed one waits for its retry interval.
    try {
        const auto r = vh::ops::recovery::reconcileMultipartCleanup(std::time(nullptr));
        if (r.applied || r.failed)
            log::Registry::vaulthalla()->info("[DBSweeper] Unfinished upload cleanup: {} bucket(s) brought to their vault's "
                                              "setting, {} failed (retried later)", r.applied, r.failed);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Unfinished upload cleanup failed: {}", e.what());
    }
}

// Key-backup grants (#362): a device idle for 90 days, a user deactivated or without Export.
void reconcileBackupGrants() {
    try {
        if (const auto n = vh::ops::backup_grants::reconcile(); n > 0)
            log::Registry::vaulthalla()->info("[DBSweeper] Revoked {} key-backup grant(s)", n);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Key-backup grant check failed: {}", e.what());
    }
}

// Connector grants (design/core/mcp-remote-signin.md): past their lifetime, idle, never redeemed, or their user's rights
// gone.
void reconcileConnectorGrants() {
    try {
        if (const auto n = vh::connector::reconcile(); n > 0)
            log::Registry::vaulthalla()->info("[DBSweeper] Ended {} connector grant(s)", n);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Connector grant check failed: {}", e.what());
    }
}

// TOTP enrollments never confirmed within their 10 minutes (#356): the sealed seed of an unusable factor.
void purgeTotpEnrollments() {
    try {
        if (const auto n = vh::auth::mfa::purgeExpiredTotpEnrollments(); n > 0)
            log::Registry::vaulthalla()->info("[DBSweeper] Removed {} expired TOTP enrollment(s)", n);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] TOTP enrollment purge failed: {}", e.what());
    }
}

// Best effort: a failure here never blocks the other sweeps.
void pruneFsChanges() {
    try {
        // Number what no client has asked for yet, so retention sees it (pending rows are never pruned).
        (void)query::fs::ChangeLog::sequence();
        if (const auto r = query::fs::ChangeLog::prune(kFsChangeRetention, kFsChangeMaxRevisions); r.removed > 0)
            log::Registry::vaulthalla()->info("[DBSweeper] Pruned {} filesystem change(s) through revision {}",
                                              r.removed, r.pruned_through);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Filesystem change journal prune failed: {}", e.what());
    }
}

// Best effort: a failure here never blocks the other sweeps.
void pruneReplicationLog() {
    try {
        const auto r = vh::db::query::mirror::Log::prune(kReplicationLogRetention, kReplicationLogMaxRows);
        if (r.rows > 0 || r.orphans > 0)
            log::Registry::vaulthalla()->info("[DBSweeper] Pruned {} replication log row(s) and {} row(s) of vaults no "
                                              "longer mirrored", r.rows, r.orphans);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Replication log prune failed: {}", e.what());
    }
}

// Best effort: a failure here never blocks the other sweeps.
void sweepUpstreamEvents() {
    try {
        const auto events = query::upstream::Inbox::sweepFinished(kUpstreamInboxRetention);
        const auto intents = query::upstream::WriteIntent::sweepExpired();
        if (events > 0 || intents > 0)
            log::Registry::vaulthalla()->info("[DBSweeper] Removed {} finished upstream events and {} expired write intents",
                                              events, intents);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[DBSweeper] Upstream event sweep failed: {}", e.what());
    }
}
}

vh::db::Janitor::Janitor()
    : AsyncService("DBSweeper"),
      sweep_interval_(Registry::get().services.db_sweeper.sweep_interval_minutes) {}

void vh::db::Janitor::runLoop() {
    auto nextDbSweep = std::chrono::steady_clock::now();
    auto nextRecoveryStoreSweep = nextDbSweep;
    while (!shouldStop()) {
        if (std::chrono::steady_clock::now() >= nextDbSweep) {
            try {
                query::sync::Event::purgeOld();
                query::fixes::Fix::purge();
                query::auth::RefreshToken::purgeOldRevoked();
                const auto swept = vh::share::Manager{}.sweepStaleUploads();
                if (swept.failed > 0)
                    log::Registry::vaulthalla()->info("[DBSweeper] Marked {} stale share uploads failed", swept.failed);
                if (const auto expired = protocols::http::upload::resumable::Service::sweepExpired(); expired > 0)
                    log::Registry::vaulthalla()->info("[DBSweeper] Removed {} expired resumable upload session(s)", expired);
            } catch (const std::exception& e) {
                log::Registry::vaulthalla()->warn("[DBSweeper] Failed to run database cleanup: {}", e.what());
            }
            janitor_impl::sweepUpstreamEvents();
            janitor_impl::pruneFsChanges();
            janitor_impl::pruneReplicationLog();
            janitor_impl::purgeTotpEnrollments();
            janitor_impl::reconcileBackupGrants();
            janitor_impl::reconcileConnectorGrants();
            nextDbSweep = std::chrono::steady_clock::now() + sweep_interval_;
        }

        try {
            (void)preview::cache::evictPeriodic();
        } catch (const std::exception& e) {
            log::Registry::vaulthalla()->warn("[DBSweeper] Derived artifact eviction failed: {}", e.what());
        }

        const bool sweepStores = std::chrono::steady_clock::now() >= nextRecoveryStoreSweep;
        janitor_impl::maintainRecovery(sweepStores);
        if (sweepStores) nextRecoveryStoreSweep = std::chrono::steady_clock::now() + janitor_impl::kRecoveryStoreSweepInterval;

        lazySleep(std::min<std::chrono::minutes>(sweep_interval_, janitor_impl::kDerivedCacheInterval));
    }
}
