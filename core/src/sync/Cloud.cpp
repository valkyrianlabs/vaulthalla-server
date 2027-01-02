#include "sync/Cloud.hpp"
#include "units/Size.hpp"
#include "vault/LocalSpace.hpp"
#include "vault/LocalSpaceMover.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/S3Vault.hpp"
#include "db/query/sync/ManifestApply.hpp"
#include "storage/BucketAhead.hpp"
#include "storage/OpenUploads.hpp"
#include "storage/RemoteAccess.hpp"

#include "storage/CloudEngine.hpp"
#include "storage/ScopedS3RequestBudget.hpp"
#include "storage/s3/ETagProof.hpp"
#include "storage/s3/curl/Http.hpp"
#include "storage/s3/pricing/PriceBudget.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "sync/tasks/Download.hpp"
#include "sync/tasks/Relay.hpp"
#include "sync/tasks/Follow.hpp"
#include "sync/tasks/Upload.hpp"
#include "sync/tasks/Delete.hpp"
#include "trash/Purge.hpp"
#include "trash/Room.hpp"
#include "sync/Executor.hpp"
#include "concurrency/ThreadPoolManager.hpp"

#include "vault/model/Vault.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/Path.hpp"
#include "runtime/Deps.hpp"
#include "fs/cache/Registry.hpp"

#include "log/Registry.hpp"

#include "sync/model/Event.hpp"
#include "sync/model/Throughput.hpp"
#include "sync/model/Artifact.hpp"
#include "sync/model/ConflictArtifact.hpp"
#include "sync/model/Conflict.hpp"
#include "sync/model/Baseline.hpp"
#include "db/query/sync/Conflict.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/helpers.hpp"
#include "sync/Planner.hpp"
#include "sync/Parity.hpp"

#include "crypto/id/Generator.hpp"
#include "sync/Controller.hpp"
#include "sync/events/Subscriptions.hpp"
#include <vl/vaultfmt/ObjectKeys.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>
#include "db/query/sync/ObjectIdentity.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "db/encoding/u8.hpp"

#include "vault/Content.hpp"

#include <filesystem>
#include <mutex>
#include <system_error>

#include <optional>
#include <utility>

using namespace vh::sync;
using namespace vh::sync::model;
using namespace std::chrono;
using namespace vh::storage;
using namespace vh::fs::model;
using namespace vh::crypto;


// ##########################################
// ########### FSTask Overrides #############
// ##########################################

namespace {

std::mutex& pendingRemovalsMutex() {
    static std::mutex m;
    return m;
}

Cloud::PendingRemovalsProvider& pendingRemovalsProvider() {
    static Cloud::PendingRemovalsProvider provider;
    return provider;
}

Cloud::EventHooks& eventHooksSlot() {
    static Cloud::EventHooks hooks;
    return hooks;
}

Cloud::EventHooks eventHooks() {
    std::scoped_lock lock(pendingRemovalsMutex());
    return eventHooksSlot();
}

// The pass's lease (sync::Controller): the vault's exclusive one or its remote's. Released when the pass ends, however
// it ends.
struct PassLease {
    vh::vault::model::RemoteRef remote;
    bool held;
    bool exclusive;

    PassLease(const vh::vault::model::RemoteRef r, const bool isHeld, const bool isExclusive)
        : remote(r), held(isHeld), exclusive(isExclusive) {}
    PassLease(const PassLease&) = delete;
    PassLease& operator=(const PassLease&) = delete;

    void share() {
        const auto& controller = vh::runtime::Deps::get().syncController;
        if (!held || !exclusive || !controller) return;
        controller->sharePass(remote);
        exclusive = false;
    }
    ~PassLease() {
        const auto& controller = vh::runtime::Deps::get().syncController;
        if (!held || !controller) return;
        if (exclusive) controller->releasePass(remote.vault_id);
        else controller->releasePass(remote);
    }
};

}

void Cloud::setEventHooks(EventHooks hooks) {
    std::scoped_lock lock(pendingRemovalsMutex());
    eventHooksSlot() = std::move(hooks);
}

void Cloud::setPendingRemovalsProvider(PendingRemovalsProvider provider) {
    std::scoped_lock lock(pendingRemovalsMutex());
    pendingRemovalsProvider() = std::move(provider);
}

void Cloud::loadRemovedKeys() {
    PendingRemovalsProvider provider;
    {
        std::scoped_lock lock(pendingRemovalsMutex());
        provider = pendingRemovalsProvider();
    }
    removedKeys.clear();
    if (provider) removedKeys = provider(vaultId());
    if (scope) removedKeys.insert(scope->removed.begin(), scope->removed.end());
}

Cloud::~Cloud() {
    if (!scope || !passLeaseAdopted_ || ran_) return;
    try {
        if (const auto& controller = runtime::Deps::get().syncController) controller->releasePass(vaultId());
        if (scope->on_finish) scope->on_finish(false, "the scoped sync pass was dropped before it ran");
    } catch (...) {
        // A destructor never throws; the rows are retried by their backoff anyway.
    }
}

void Cloud::operator()() {
    // Replaced by a new engine or stopped while it waited on the pass pool. (A
    // scoped pass is never interrupted; one dropped unrun reports through ~Cloud.)
    if (!scope && isInterrupted()) return;

    // Paused, or being removed: no request, no lease and no event; it looks again after the vault's interval.
    if (const auto* bucket = passRemote(); !scope && bucket && !bucket->syncs()) {
        next_run = system_clock::now() + Policy::clampInterval(engine->sync ? engine->sync->interval
                                                                            : Policy::DEFAULT_SYNC_INTERVAL);
        requeue();
        return;
    }

    // One pass per remote at a time, and none beside the vault's exclusive lease (sync::Controller, "Pass leases"): a
    // regular pass waits while an event-scoped pass runs, and the reverse (#96). runScoped() takes the exclusive lease
    // before it submits a scoped pass; a regular pass takes its lease here. A regular pass that has to wait says so,
    // and the event applier yields to it.
    ran_ = true;
    const auto& controller = runtime::Deps::get().syncController;
    using PassStart = Controller::PassStart;
    const auto start = !scope && controller ? controller->startPass(remoteRef()) : PassStart::Maintenance;
    if (start == PassStart::Busy) {
        controller->markRegularWaiting(vaultId());
        next_run = system_clock::now() + seconds(2);
        requeue(true);
        return;
    }
    if (!scope && controller) controller->clearRegularWaiting(vaultId());
    PassLease lease{remoteRef(), controller != nullptr, start == PassStart::Maintenance};

    // However the pass ends (an exception anywhere, startTask and the event save included): not running any more,
    // the event saved, a regular task rescheduled (finishRun), then a scoped pass's completion reported. Declared
    // after the lease, so it runs while the lease is still held.
    struct Finish {
        Cloud& pass;
        explicit Finish(Cloud& p) : pass(p) {}
        Finish(const Finish&) = delete;
        Finish& operator=(const Finish&) = delete;
        ~Finish() {
            pass.finishRun();
            pass.showEnd();
            pass.reportScopedFinish();
        }
    } const finish(*this);

    const vh::storage::Remote* bucket = nullptr;
    live = {};
    try {
        startTask();
        live = progress::registry()->begin({.remote = remoteRef(), .run_uuid = event->run_uuid,
                                                .trigger = std::string(Event::toString(event->trigger)),
                                                .scoped = scope != nullptr, .failures_before = consecutiveFailures});
        bucket = &remote();
        // The access gate (storage/RemoteAccess.hpp): a restricted remote's pass is skipped before any request,
        // so it prevents failures instead of retrying them. Local writes and deletes stay pending and go up on the
        // first pass after access is full again.
        namespace rac = vh::storage::remote_access;
        if (const auto access = bucket->access(); access.mode != rac::Mode::Full)
            throw SyncStalled(fmt::format("skipped: remote {}{}",
                                          access.mode == rac::Mode::ReadOnly ? "read-only" : "unavailable",
                                          access.reason ? " (" + *access.reason + ")" : std::string{}), {.code = vh::diag::Code::BucketRestricted, .stage = vh::diag::Stage::Preparing});
        const ScopedS3RequestBudget s3Budget(*bucket, cloudEngine()->remote_policy()->s3_request_budget);

        // Before anything else, the trash included: a server restored from an older backup must not change a bucket that has
        // moved on (storage/BucketAhead.hpp). One that isn't the vault's any more is asked nothing.
        if (!Rule::bucket(bucket->ref()).stopped_at) bucket->requireKnownState(/*apply=*/!scope);

        clearUnfinishedUploads();
        loadRemovedKeys();

        // A scoped pass reconciles the named keys only: the vault-wide maintenance (at-rest repair, trash purge,
        // key rotation) stays with the regular pass that holds the exclusive lease, which it gives up for its remote's
        // afterwards. The bins are cleared below however the stages end.
        const Stage maintainingStages[] = {
            {"shared",   [this]{ processSharedOps(); }},
            {"initBins", [this, &lease]{ lease.share(); initBins(); }, vh::diag::Stage::Listing},
            {"sync",     [this]{ sync(); }, vh::diag::Stage::Planning},
        };
        const Stage regularStages[] = {
            {"initBins", [this]{ initBins(); }, vh::diag::Stage::Listing},
            {"sync",     [this]{ sync(); }, vh::diag::Stage::Planning},
        };
        const Stage scopedStages[] = {
            {"initBins", [this]{ initScopedBins(); }, vh::diag::Stage::Listing},
            {"sync",     [this]{ sync(); }, vh::diag::Stage::Planning},
        };

        if (scope) runStages(scopedStages);
        else if (start == PassStart::Maintenance) runStages(maintainingStages);
        else runStages(regularStages);

        // A new bucket that lacks nothing any more: checked as an attach checks, then active.
        if (!scope && bucket->state() == vh::vault::model::RemoteState::Filling && lastPlanned_ == 0 &&
            fillTally.total() == 0 && event->num_failed_ops == 0)
            (void)vh::vault::remotes::finishFilling(*cloudEngine(), *bucket);

        // Nothing left open: no conflict, and no change that waits for an open file (it may become one).
        if (!scope && mergingAhead && !passEnded() && event->num_failed_ops == 0 &&
            db::query::sync::ManifestApply::deferred(vaultId()).empty() &&
            db::query::sync::Conflict::listOpen(std::vector<uint32_t>{vaultId()}).empty())
            vh::storage::bucket_ahead::merged(bucket->ref());
        // Files that stay unsent, or aren't what the bucket has, because of a rule: no pass calls that a success.
        if (!scope && tally.held && event->status == Event::Status::RUNNING) {
            event->stall(tally.conflicts == tally.held
                             ? fmt::format("{} file(s) changed on both sides and wait for your decision", tally.held)
                             : fmt::format("{} file(s) differ from the bucket and stay as they are; {} of them wait for your decision",
                                           tally.held, tally.conflicts),
                         {.code = vh::diag::Code::FilesNeedDecision}, vh::diag::Stage::Planning);
        }

        const auto s3Metrics = s3Budget.metrics();
        event->applyS3RequestMetrics(s3Metrics);
        if (s3Metrics.budget_exceeded) {
            event->stall(s3Metrics.budget_exceeded_reason, {.code = vh::diag::Code::BudgetRequests}, vh::diag::Stage::Unknown);
        }
        log::Registry::sync()->info(
            "[CloudSync] S3 counters for vault {}: LIST={} HEAD={} GET={} PUT={} COPY={} DELETE={} downloaded_bytes={}",
            engine->vault->id,
            event->s3_list_requests,
            event->s3_head_requests,
            event->s3_get_requests,
            event->s3_put_requests,
            event->s3_copy_requests,
            event->s3_delete_requests,
            event->s3_downloaded_bytes);
    } catch (const vh::storage::s3::RequestBudgetExceeded& e) {
        if (bucket) event->applyS3RequestMetrics(bucket->s3RequestMetrics());
        event->stall(e.what(), e.reason(), vh::diag::Stage::Preparing);
    } catch (const SyncStalled& e) {
        if (bucket) event->applyS3RequestMetrics(bucket->s3RequestMetrics());
        event->stall(e.what(), e.reason(), vh::diag::Stage::Preparing);
        event->error_code.clear();
        event->error_message.clear();
    } catch (const SyncCancelled& e) {
        if (bucket) event->applyS3RequestMetrics(bucket->s3RequestMetrics());
        event->cancel(e.what());
    } catch (const std::exception& e) {
        if (bucket) event->applyS3RequestMetrics(bucket->s3RequestMetrics());
        log::Registry::sync()->error("[CloudSync] Sync pass for vault {} stopped by an exception: {}", vaultId(), e.what());
        handleError(fmt::format("[CloudSync] {}", e.what()), vh::diag::reasonOf(e), vh::diag::Stage::Preparing);
    } catch (...) {
        if (bucket) event->applyS3RequestMetrics(bucket->s3RequestMetrics());
        log::Registry::sync()->error("[CloudSync] Sync pass for vault {} stopped by an unknown exception", vaultId());
        handleError("[CloudSync] unknown error");
    }

    // Paused while it ran, by another engine of the vault too: what was left is refused (Remote::requireWrite) and waits, which
    // is no failure (settleStop).
    const bool paused = stopped().has_value();
    settleStop();

    // A full LIST rebuilt the index but the pass stopped before publishing it (failed operations, an error or a stall
    // after initBins): publish it now, as the post-LIST publish did. No-op otherwise.
    try {
        if (bucket && !paused) bucket->publishPendingRemoteIndexManifest();
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[CloudSync] Vault {}: the rebuilt remote index was not published: {}", vaultId(),
                                     e.what());
    } catch (...) {
        log::Registry::sync()->error("[CloudSync] Vault {}: the rebuilt remote index was not published", vaultId());
    }
    clearBins();

    // What the pass sent may leave this server's disk now, where that is set (vault/LocalSpaceMover.hpp).
    if (!scope && !paused) vh::vault::local_space::Mover::instance()->wake(vaultId());

    // The vault's limit for this server's disk (vault/LocalSpace.hpp), once for every round of its buckets' passes.
    if (scope || start != PassStart::Maintenance || paused || passEnded() || isInterrupted()) return;
    try {
        (void)vh::vault::local_space::enforceLimit(cloudEngine());
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[CloudSync] Vault {}: the local limit was not checked: {}", vaultId(), e.what());
    }
}

void Cloud::clearUnfinishedUploads() {
    if (Rule::bucket(remote().ref()).stopped_at) return;   // it isn't the vault's any more
    // Half of the pass's deletions at most, and one where there is only one: they must not be what its own work runs out with.
    auto limit = cloudEngine()->remote_policy()->s3_request_budget.max_delete_requests;
    if (limit) limit = *limit / 2 + *limit % 2;
    try {
        const auto cleared = open_uploads::clearLeftBehind(remote(), limit, [this] { return stopped().has_value() || isInterrupted(); });
        if (cleared.aborted)
            log::Registry::sync()->info("[CloudSync] Vault {}: {} unfinished upload(s) of a stopped run were cleared from the bucket",
                                        vaultId(), cleared.aborted);
        if (cleared.kept)
            log::Registry::sync()->warn("[CloudSync] Vault {}: {} unfinished upload(s) of a stopped run could not be cleared from the "
                                        "bucket, and the next run tries again: {}", vaultId(), cleared.kept, vh::diag::inWords(*cleared.why));
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[CloudSync] Vault {}: unfinished uploads were not looked for: {}", vaultId(), e.what());
    }
}

void Cloud::reportScopedFinish() noexcept {
    if (!scope || !scope->on_finish) return;
    try {
        const bool ok = event && event->status == Event::Status::SUCCESS && event->num_failed_ops == 0;
        std::string why;
        if (event && !ok) why = !event->stall_reason.empty() ? event->stall_reason : event->error_message;
        if (!ok && why.empty()) why = "scoped sync pass did not complete";
        scope->on_finish(ok, why);
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[CloudSync] Vault {}: scoped pass completion handler failed: {}", vaultId(), e.what());
    } catch (...) {
        log::Registry::sync()->error("[CloudSync] Vault {}: scoped pass completion handler failed", vaultId());
    }
}

// ##########################################
// ############# Sync Operations ############
// ##########################################

std::vector<Action> Cloud::planPass(S3CostEstimate* planningNotes) {
    const auto self = std::static_pointer_cast<Cloud>(shared_from_this());
    auto plan = [&] {
        try {
            return Planner::build(self, cloudEngine()->remote_policy(), planningNotes);
        } catch (const std::exception&) {
            // The plan's downloads don't fit. While it is the disk that is short, and not the quota, the pass waits, which is no failure.
            if (const auto d = vh::trash::disk(); event && event->error_code == "Insufficient Disk Space" && d && d->low() &&
                                                          cloudEngine()->diskLeft() < cloudEngine()->quotaLeft())
                throw SyncStalled("waiting for disk space: " + event->error_message, {.code = vh::diag::Code::DiskFull, .stage = vh::diag::Stage::Planning});
            throw;
        }
    }();
    if (planningNotes && planningNotes->archive_tier_downloads_skipped)
        log::Registry::sync()->info("[CloudSync] Vault {}: {} archived object(s) not downloaded: each needs a restore "
                                    "first (vh fs restore)", vaultId(), planningNotes->archive_tier_downloads_skipped);
    if (!opaque) {
        requireSameBucket(plan);   // before anything is recorded of what may be another one
        bucketEvent_ = eventOf(plan);
    }
    flushConflictState();
    if (!opaque && !scope) {
        notTaken.insert(notTaken.end(), oddNames.begin(), oddNames.end());
        Rule::setNotTaken(remote().ref(), notTaken, listed_);
    }
    // A pass over some keys knows of those only.
    db::query::fs::LocalSpace::recordLost(vaultId(), lostFiles, scope == nullptr);
    return plan;
}

void Cloud::sync() {
    const auto self = std::static_pointer_cast<Cloud>(shared_from_this());
    completedActions.clear();
    relayed_ = relayedBytes_ = 0;
    live.phase(progress::Phase::Comparing);
    S3CostEstimate planningNotes;
    const auto plan = planPass(&planningNotes);
    lastPlanned_ = plan.size();
    const auto cloud = cloudEngine();
    event->bucket_put_back = tally.put_back;
    event->bucket_followed = tally.followed;
    event->bucket_held = tally.held;
    tellUnsent();
    auto estimate = Planner::estimateS3Cost(plan, opaque, cloud.get());
    estimate.archive_tier_downloads_skipped = planningNotes.archive_tier_downloads_skipped;
    event->applyS3CostEstimate(estimate);
    const auto priceEstimate = vh::storage::s3::pricing::estimatePlannedS3Sync(remote(), estimate);
    const auto budgetPriceEstimate = vh::storage::s3::pricing::estimatePlannedS3Sync(
        remote(),
        estimate,
        {.mode = vh::storage::s3::pricing::PriceEstimateMode::BudgetConservative});
    if (priceEstimate.available) {
        event->applyS3PriceEstimate(priceEstimate);
        log::Registry::sync()->info(
            "[CloudSync] S3 price estimate for vault {}: {}",
            engine->vault->id,
            vh::storage::s3::pricing::formatPriceEstimateForLog(priceEstimate));
    } else if (priceEstimate.supported) {
        log::Registry::sync()->warn(
            "[CloudSync] S3 price estimate unavailable for vault {}: {}",
            engine->vault->id,
            vh::storage::s3::pricing::formatPriceEstimateForLog(priceEstimate));
    } else {
        log::Registry::sync()->debug(
            "[CloudSync] S3 price estimate skipped for vault {}: {}",
            engine->vault->id,
            priceEstimate.unavailable_reason);
    }
    if (budgetPriceEstimate.available) {
        event->applyS3BudgetPriceEstimate(budgetPriceEstimate);
        log::Registry::sync()->info(
            "[CloudSync] Budget-safe S3 price estimate for vault {}: {}",
            engine->vault->id,
            vh::storage::s3::pricing::formatPriceEstimateForLog(budgetPriceEstimate));
    } else if (budgetPriceEstimate.supported) {
        log::Registry::sync()->debug(
            "[CloudSync] Budget-safe S3 price estimate unavailable for vault {}: {}",
            engine->vault->id,
            vh::storage::s3::pricing::formatPriceEstimateForLog(budgetPriceEstimate));
    }

    const auto profile = remote().providerProfile();
    const auto costProfileId = profile ? profile->costProfileId() : std::optional<std::string>{};
    const auto providerKey = costProfileId
        ? *costProfileId
        : (profile ? profile->id() : std::string{"unknown"});
    const bool providerSupported = costProfileId &&
        vh::storage::s3::pricing::isSupportedPriceBudgetProvider(*costProfileId);

    const vh::storage::s3::pricing::PriceBudgetService budgetService;
    vh::storage::s3::pricing::PriceBudgetPreflightRequest budgetRequest{
        .vault_id = engine->vault->id,
        .run_uuid = event->run_uuid,
        .provider_key = providerKey,
        .provider_supported = providerSupported,
        .estimate = budgetPriceEstimate,
        .dry_run = false,
        .override_policy_ids = {},
        .gateway_credential_id = {},
        .request_uuid = {},
        .operation = {},
        .object_key = {},
        .gateway_scopes_only = false,
        .synthetic = false,
        .usage_source = {}
    };
    auto budgetDecision = budgetService.preflight(budgetRequest);
    if (!budgetDecision.allowed && budgetService.isLimitOverrideEligible(budgetDecision)) {
        const auto policyIds = budgetService.exceededEnforcePolicyIds(budgetDecision);
        if (const auto consumedOverride = budgetService.consumeApprovedOverride(engine->vault->id, policyIds, event->run_uuid)) {
            log::Registry::sync()->warn(
                "[CloudSync] S3 price budget override {} consumed for vault {} run {}",
                consumedOverride->id,
                engine->vault->id,
                event->run_uuid);
            budgetRequest.override_policy_ids = policyIds;
            budgetDecision = budgetService.preflight(budgetRequest);
        }
    }
    budgetService.recordPreflightNotifications(budgetRequest, budgetDecision);
    for (const auto& warning : budgetDecision.warnings) {
        log::Registry::sync()->warn(
            "[CloudSync] S3 price budget warning for vault {}: {}",
            engine->vault->id,
            warning);
    }
    if (!budgetDecision.allowed) {
        event->status = Event::Status::STALLED;
        event->stall_reason = budgetDecision.reason.empty()
            ? "S3 price budget would be exceeded"
            : budgetDecision.reason;
        log::Registry::sync()->warn(
            "[CloudSync] S3 price budget stalled vault {} before remote operations: {}",
            engine->vault->id,
            event->stall_reason);
        throw SyncStalled(event->stall_reason, {.code = vh::diag::Code::BudgetPrice, .stage = vh::diag::Stage::Planning});
    }

    log::Registry::sync()->info(
        "[CloudSync] Estimated S3 cost pressure for vault {}: LIST={} HEAD={} GET={} PUT={} COPY={} DELETE={} body_download_bytes={} upload_bytes={} index_only_objects={} archive_skipped={}",
        engine->vault->id,
        estimate.list_requests,
        estimate.head_requests,
        estimate.get_requests,
        estimate.put_requests,
        estimate.copy_requests,
        estimate.delete_requests,
        estimate.planned_body_download_bytes,
        estimate.planned_upload_bytes,
        estimate.remote_index_objects,
        estimate.archive_tier_downloads_skipped);
    bool remoteExecutionStarted = false;
    // The operations that succeeded are recorded (remote index, manifest) once, however execution ends: a normal
    // return, failed operations, the request budget running out after a phase, any exception. The next pass then
    // plans only what is left; a vault with more to upload than one pass's budget converges over several passes
    // instead of uploading the same first objects every time. A failed or refused operation never reaches the
    // index, and a manifest names an object only through it.
    bool recorded = false;
    const auto recordCompleted = [&](const bool everyOperationSucceeded) {
        if (recorded) return;
        recorded = true;
        if (everyOperationSucceeded) {
            remote().applyRemoteIndexMutation(unrecorded(plan));
            return;
        }
        const auto completed = unrecorded(completedActions);
        if (completed.empty()) return;
        log::Registry::sync()->info("[CloudSync] Vault {}: recording the {} remote change(s) that completed",
                                    engine->vault->id, completed.size());
        remote().applyRemoteIndexMutation(completed);
    };
    try {
        remoteExecutionStarted = true;
        showPlan(plan);
        beginRecording(plan, estimate);
        Executor::run(self, plan);
        live.phase(progress::Phase::Finishing);
        event->computeDashboardStats();
        recordCompleted(event->num_failed_ops == 0);
        budgetService.commit(
            budgetDecision.reservations,
            budgetPriceEstimate.available
                ? std::make_optional(budgetPriceEstimate.estimated_cost)
                : std::optional<std::string>{});
    } catch (...) {
        beat(seconds(0));   // first what it did, for the run's record: the requests below may take longer than a stopping server has
        // What completed before the stop is recorded; a failure to record (the budget may refuse the manifest PUT
        // too) is logged and never hides why the pass stopped. Index rows written before it stay.
        try {
            if (remoteExecutionStarted) recordCompleted(false);
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[CloudSync] Vault {}: recording the remote changes completed before the pass "
                                        "stopped did not finish (what reached the index stays; the next pass publishes "
                                        "it): {}", engine->vault->id, e.what());
        } catch (...) {
            log::Registry::sync()->warn("[CloudSync] Vault {}: recording the remote changes completed before the pass "
                                        "stopped did not finish", engine->vault->id);
        }
        // Once the executor starts, remote writes may already have happened; committing
        // the reservation is intentionally conservative for the shared budget ledger.
        if (remoteExecutionStarted) budgetService.commit(budgetDecision.reservations, std::nullopt);
        else budgetService.release(budgetDecision.reservations);
        throw;
    }
}

void Cloud::tellUnsent() {
    const auto policy = cloudEngine()->remote_policy();
    if (scope || !policy->tell_unsent) return;
    if (tally.unsent_files)
        log::Registry::sync()->warn("[CloudSync] Vault {}: {} file(s) ({}) were never sent to the bucket. They are being uploaded now",
                                    vaultId(), tally.unsent_files, units::sizeText(tally.unsent_bytes));
    Rule::tellUnsent(remote().ref(), tally.unsent_files, tally.unsent_bytes);
    policy->tell_unsent = false;
}

void Cloud::requireNotStopped() const {
    if (!Rule::bucket(remote().ref()).stopped_at) return;
    throw SyncStalled(fmt::format("bucket_stopped: {} isn't the bucket this vault knew: Vaulthalla's own index is gone from it, "
                                  "together with files that were there. Nothing was removed here, and nothing is sent. Upload "
                                  "everything again, or disconnect the bucket", remote().row().bucket), {.code = vh::diag::Code::BucketReplaced, .stage = vh::diag::Stage::Listing});
}

void Cloud::requireSameBucket(std::vector<Action>& plan) {
    namespace manifest = vh::sync::model::remote_manifest;
    const auto known = [&] { return db::query::sync::RemoteObjectIndex::getManifestETag(remote().ref(), manifest::INDEX_V1_KEY); };
    const auto follows = [](const Action& a) { return a.type == ActionType::DeleteLocal; };
    if (preview || !tally.gone) {
        if (!scope && remote().manifestGone()) {   // the files are all there: only the index went, and is written again
            db::query::sync::RemoteObjectIndex::upsertManifestETag(remote().ref(), manifest::INDEX_V1_KEY, std::nullopt);
            remote().markRemoteIndexRebuilt();
        }
        return;
    }
    // A regular pass asked when it began; one for an event asks now.
    const bool gone = scope ? !remote().headObjectKeyStrict(manifest::INDEX_V1_KEY) : remote().manifestGone();
    if (gone && known())
        stopSyncing(tally.gone, localFiles, [&](const File& f) {
            return s3Map.contains(vh::fs::model::makeAbsolute(f.path).u8string()) ||
                   (scope && db::query::sync::RemoteObjectIndex::getFile(remote().ref(), f.path));
        });
    if (scope ? !gone : remote().manifestSeen()) return;
    // Nothing of Vaulthalla's was ever seen there, or the bucket gave no answer: no proof that it is the same one.
    const auto held = std::erase_if(plan, follows);
    if (!held) return;
    tally.followed -= held;
    tally.held += held;
    if (!known()) remote().markRemoteIndexRebuilt();   // the next pass has something to go by
    log::Registry::sync()->warn("[CloudSync] Vault {}: {} file(s) are gone from the bucket; whether it is still the same bucket "
                                "couldn't be told, so they stay here until the next pass", vaultId(), held);
}

void Cloud::stopSyncing(const uint64_t gone, const std::vector<std::shared_ptr<File>>& files,
                        const std::function<bool(const File&)>& there) {
    using Lost = db::query::fs::LocalSpace::Lost;
    const auto cloud = cloudEngine();
    lostFiles.clear();
    for (const auto& f : files)
        if (f && f->size_bytes && !cloud->onDisk(f) && !there(*f) &&
            cloud->elsewhere(*f, &remote(), {}, /*ask=*/false).first == vh::storage::CloudEngine::Elsewhere::Nowhere)
            lostFiles.emplace(f->id, Lost::Missing);
    db::query::fs::LocalSpace::recordLost(vaultId(), lostFiles, scope == nullptr || opaque);
    if (Rule::stop(remote().ref()))
        log::Registry::sync()->error("[CloudSync] Vault {}: {} file(s) are gone from bucket {}, and so is Vaulthalla's own index: it "
                                     "isn't the bucket this vault knew. Syncing with it stops, and nothing is removed here. {} of them "
                                     "were in no other place", vaultId(), gone, remote().row().bucket, lostFiles.size());
    requireNotStopped();
    throw std::logic_error("a stopped bucket goes on");
}

vh::storage::Remote::OpaqueListing Cloud::lookAtEncryptedBucket(const bool startsOver) {
    namespace keys = vl::vaultfmt::keys;
    using Index = db::query::sync::RemoteObjectIndex;
    const auto& name = remote().row().bucket;
    const auto objects = Index::count(remote().ref());
    if (const auto& limit = cloudEngine()->remote_policy()->s3_request_budget.max_list_requests; limit && objects / 1000 + 1 > *limit)
        throw SyncStalled(fmt::format("bucket_unknown: Vaulthalla's own index is gone from {}. Listing the bucket would tell whether it "
                                      "is still the vault's, which takes about {} requests; a pass may use {}", name,
                                      objects / 1000 + 1, *limit), {.code = vh::diag::Code::BucketUnverified, .stage = vh::diag::Stage::Listing});
    auto listing = remote().listOpaqueBucket();
    std::unordered_set<std::u8string> there, indexed;
    for (const auto& o : listing.objects) there.insert(vh::fs::model::makeAbsolute(o->path).u8string());
    for (const auto& o : Index::listFiles(remote().ref())) indexed.insert(vh::fs::model::makeAbsolute(o->path).u8string());
    const auto agreed = db::query::sync::Conflict::baselines(remote().ref());
    const auto keyOf = [](const File& f) { return vh::fs::model::makeAbsolute(keys::contentKey(*f.object_uid)).u8string(); };

    auto files = db::query::fs::File::listFilesInDir(vaultId());
    std::erase_if(files, [](const std::shared_ptr<File>& f) { return !f || !f->object_uid; });
    uint64_t known = 0, gone = 0;
    for (const auto& f : files) {
        const auto base = agreed.find(f->id);
        const auto key = keyOf(*f);
        if (!indexed.contains(key) &&
            (base == agreed.end() || !base->second.remote_etag || model::localChangedSince(*f, base->second)))
            continue;   // never sent, as it is now
        ++known;
        if (!there.contains(key)) ++gone;
    }
    if (gone && !startsOver) {
        Index::replaceFromListObjects(remote().ref(), listing.objects);   // what is said of its files is true from now on
        stopSyncing(gone, files, [&](const File& f) { return there.contains(keyOf(f)); });
    }
    if (known == gone && remote().manifestIsAnothers())   // nothing else says that it is this vault's
        throw SyncStalled(fmt::format("bucket_unknown: {} has an index of Vaulthalla's that this vault's keys don't open. It seems to be "
                                      "another vault's bucket, and nothing is sent", name), {.code = vh::diag::Code::BucketUnverified, .stage = vh::diag::Stage::Listing});
    log::Registry::sync()->warn("[CloudSync] Vault {}: Vaulthalla's own index is gone from bucket {}, which has {} of the {} file(s) "
                                "it had: it is written again{}", vaultId(), name, known - gone, known,
                                startsOver ? ", and the files that are missing are sent" : "");
    remote().writeRootAgain();
    return listing;
}

bool Cloud::listingDue(const uint64_t objects, const bool keptFresh) const {
    if (opaque) return false;
    const auto policy = cloudEngine()->remote_policy();
    const auto every = policy->list_every.value_or(listedEvery(objects));
    const bool lost = remote().manifestGone();   // only a listing tells what else went with it
    if (!lost && (keptFresh || every.count() == 0)) return false;
    const auto last = Rule::bucket(remote().ref()).listed_at;
    if (!lost && last && std::time(nullptr) - *last < every.count()) return false;
    const auto& limit = policy->s3_request_budget.max_list_requests;
    const auto pages = objects / 1000 + 1;
    if (limit && pages > *limit) {
        log::Registry::sync()->warn("[CloudSync] Vault {}: the bucket is due to be listed, which takes about {} requests; a pass may "
                                    "use {}. Changes made in the bucket are only noticed by events", vaultId(), pages, *limit);
        return false;
    }
    return true;
}

void Cloud::initBins() {
    const auto cloud = cloudEngine();
    opaque = cloud->opaqueLayout();
    if (cloud->remotes().size() > 1 && !opaque)
        throw SyncStalled("several_remotes_unsupported: only a vault with opaque object names can have several remotes", {.code = vh::diag::Code::ConfigUnsupported, .stage = vh::diag::Stage::Preparing});
    // Files changed both here and in the bucket: also asked about while the state of a bucket that was ahead of this server
    // is merged (storage/BucketAhead.hpp).
    mergingAhead = opaque && vh::storage::bucket_ahead::merging(remote().ref());
    askTwoSided = mergingAhead || (opaque && remote().manifestNamesOtherWriters() && !remote().keepsVersions());
    opaqueTally = {};
    const auto policy = cloud->remote_policy();
    requireNotStopped();
    const auto hooks = eventHooks();
    const auto vaultId = engine->vault->id;
    // Adoption with events (#96): one full listing after the subscription exists, whatever the index holds.
    const bool baseline = hooks.baselineNeeded && hooks.baselineNeeded(vaultId);
    const bool manifestRefreshed = (!baseline || opaque) && remote().refreshRemoteIndexFromManifestIfChanged(/*passBegins=*/true);
    std::optional<vh::storage::Remote::OpaqueListing> looked;
    if (const bool again = opaque && remote().manifestStartsOver(); again || (opaque && remote().manifestGone()))
        looked = lookAtEncryptedBucket(again);   // before anything is written there
    // Recovery recipients (#370): envelopes an enrollment or a rotation couldn't write (the bucket was unreachable).
    try {
        (void)cloud->ensureRecoveryEnvelopes(remote());
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[CloudSync] Vault {}: recovery envelopes not written this pass: {}", vaultId, e.what());
    }
    const auto indexSummary = db::query::sync::RemoteObjectIndex::summary(remote().ref());
    // Uploads that were recorded while the bucket took no index (it was paused), before a restart.
    if (!opaque && indexSummary.manifest_object_count && *indexSummary.manifest_object_count != indexSummary.object_count)
        remote().markRemoteIndexRebuilt();
    const auto keptFresh = [&] {
        return hooks.indexFresh && policy->max_remote_index_age && hooks.indexFresh(vaultId, *policy->max_remote_index_age);
    };

    if (!opaque) Rule::forgetOld(remote().ref());
    if (!baseline && !looked && (manifestRefreshed || indexSummary.object_count > 0) && !listingDue(indexSummary.object_count, keptFresh())) {
        if (!manifestRefreshed && indexSummary.isStale(policy->max_remote_index_age) && !keptFresh()) {
            const auto age = indexSummary.indexed_at
                ? std::to_string(std::time(nullptr) - *indexSummary.indexed_at) + "s old"
                : std::string("missing indexed_at");
            throw SyncStalled(
                "remote index is stale and manifest refresh failed; index is " + age +
                ". Run vault sync reconcile, import S3 Inventory, or ingest S3 events before retrying.", {.code = vh::diag::Code::IndexStale, .stage = vh::diag::Stage::Listing});
        }
        s3Map = groupEntriesByPath(db::query::sync::RemoteObjectIndex::listFiles(remote().ref()));
    } else {
        const auto listStartedAt = std::time(nullptr);
        if (opaque) {
            const auto listing = looked ? *std::move(looked) : remote().listOpaqueBucket();
            s3Map = groupEntriesByPath(listing.objects);
            handleForeignObjects(listing.foreign);
        } else {
            std::vector<fs::model::OddObject> odd;
            s3Map = remote().getGroupedFilesFromS3({}, &odd);
            for (const auto& o : odd) oddNames.push_back({.key = "/" + o.key, .why = Rule::Why::Name, .bytes = o.bytes});
            listed_ = true;
        }
        const auto before = opaque ? decltype(s3Map){} : groupEntriesByPath(db::query::sync::RemoteObjectIndex::listFiles(remote().ref()));
        db::query::sync::RemoteObjectIndex::replaceFromListObjects(remote().ref(), uMap2Vector(s3Map));
        Rule::listed(remote().ref());
        // The rows say what the index knew of an object beyond what a listing tells.
        if (!opaque) s3Map = groupEntriesByPath(db::query::sync::RemoteObjectIndex::listFiles(remote().ref()));
        // Published once, by this pass's applyRemoteIndexMutation together with what the pass changes (#248: the
        // first pass of a vault used to publish here and again after its uploads); if the pass never gets there,
        // operator() publishes it on the way out. A list that says what the bucket's index says already isn't news.
        const auto same = [&](const auto& entry) {
            const auto was = before.find(entry.first);
            return was != before.end() && was->second->remote_etag == entry.second->remote_etag;
        };
        if (opaque || !manifestRefreshed || before.size() != s3Map.size() || !std::ranges::all_of(s3Map, same))
            remote().markRemoteIndexRebuilt();
        // Every full listing is the event subscription's new baseline (adoption, lost continuity, or an empty index).
        if (hooks.baselineListed) hooks.baselineListed(vaultId, listStartedAt);
    }
    s3Files = uMap2Vector(s3Map);
    loadLocalBins();
    learnUnindexed();
    regainGenerations();
    event->heartbeat();
}

void Cloud::learnUnindexed() {
    // Each answer costs a HEAD. What the budget has no room for is planned as before: sent again.
    const auto& limit = cloudEngine()->remote_policy()->s3_request_budget.max_head_requests;
    uint64_t asked = 0, found = 0;
    for (const auto& [key, L] : localMap) {
        const auto* base = L ? baselineFor(L->id) : nullptr;
        const auto name = db::encoding::to_utf8_string(key);
        if (!base || !base->after_index || s3Map.contains(key) || (base->object_key && *base->object_key != name)) continue;
        if (limit && asked >= *limit / 2) break;
        handleInterrupt();
        ++asked;
        if (!remote().relearnObject(name)) continue;   // it is gone indeed
        if (auto R = db::query::sync::RemoteObjectIndex::getFile(remote().ref(), name)) s3Map[key] = std::move(R);
        ++found;
    }
    if (!found) return;
    s3Files = uMap2Vector(s3Map);
    remote().markRemoteIndexRebuilt();
    log::Registry::sync()->info("[CloudSync] Vault {}: {} file(s) were uploaded before the server went away, and are in the bucket", vaultId(), found);
}

void Cloud::regainGenerations() {
    if (!opaque) return;
    using Index = db::query::sync::RemoteObjectIndex;
    std::vector<Index::Known> known;
    for (const auto& [key, R] : s3Map) {
        if (!R || !R->encryption_iv.empty() || !R->remote_etag) continue;
        const auto it = localMap.find(key);
        if (it == localMap.end()) continue;
        const auto& L = it->second;
        // The object both sides last agreed on (its ETag), as large as this content is sealed.
        const auto* base = baselineFor(L->id);
        if (!base || !base->content_hash || !L->content_hash || !vault::content::isVhf1(L->encryption_iv) ||
            !model::holdsGeneration(*L, *R, base) ||
            R->size_bytes != vault::content::sealedSizeOf(L->size_bytes, L->encryption_iv))
            continue;
        known.push_back({cloudEngine()->objectKeyOf(*L), R->remote_etag, L});
    }
    if (known.empty()) return;
    const auto completed = Index::completeGenerations(remote().ref(), known);
    if (!completed) return;
    for (const auto& k : known) {
        auto& R = *s3Map.at(vh::fs::model::makeAbsolute(k.object_key).u8string());
        R.size_bytes = k.file->size_bytes;
        R.content_hash = k.file->content_hash;
        R.encryption_iv = k.file->encryption_iv;
        R.encrypted_with_key_version = k.file->encrypted_with_key_version;
    }
    remote().markRemoteIndexRebuilt();
    log::Registry::sync()->info("[CloudSync] Vault {}: the index says again which content {} object(s) of remote {} hold; "
                                "an earlier listing had left that out", vaultId(), completed, remote().row().name);
}

void Cloud::initPreviewBins() {
    opaque = cloudEngine()->opaqueLayout();
    preview = true;
    s3Map = groupEntriesByPath(db::query::sync::RemoteObjectIndex::listFiles(remote().ref()));
    s3Files = uMap2Vector(s3Map);
    loadLocalBins();
}

void Cloud::loadLocalBins() {
    localFiles = db::query::fs::File::listFilesInDir(engine->vault->id);
    localMap = groupEntriesByPath(localFiles);
    if (opaque) keyByObjectUid();
    else hideTrashed();
    loadConflictState();
}

// Objects under their files' names: the one a file in the trash left there is nobody's to download, and no other side of a
// file that has its name now. It stays until the file's time is over (trash/Purge.hpp), or an upload takes its place.
void Cloud::hideTrashed() {
    const auto cloud = cloudEngine();
    hidden.clear();
    for (const auto& t : db::query::fs::File::listTrashedFiles(engine->vault->id)) {
        if (t->content_of) continue;   // the file goes on, and the object is its
        const auto it = s3Map.find(vh::fs::model::makeAbsolute(t->path).u8string());
        if (it == s3Map.end() || !it->second || !vh::trash::isObjectOf(*cloud, *t, *it->second)) continue;
        // The file that has the name now was synced with this very object: the same content, stored under the same ETag.
        if (const auto live = localMap.find(it->first); live != localMap.end() && live->second)
            if (const auto base = db::query::sync::Conflict::baseline(remote().ref(), live->second->id);
                base && base->remote_etag && it->second->remote_etag &&
                vh::storage::s3::etag::unquoted(*base->remote_etag) == vh::storage::s3::etag::unquoted(*it->second->remote_etag))
                continue;
        hidden.emplace(it->first, it->second->remote_etag.value_or(""));
        s3Map.erase(it);
    }
    if (!hidden.empty()) s3Files = uMap2Vector(s3Map);
}

void Cloud::initScopedBins() {
    opaque = cloudEngine()->opaqueLayout();
    opaqueTally = {};
    askTwoSided = mergingAhead = opaque && vh::storage::bucket_ahead::merging(remote().ref());
    requireNotStopped();
    if (opaque) {
        // opaque_v1: the scope names object keys; the file with that uid is the local side, and foreign keys are
        // reported or imported (an event subscription's foreign_objects).
        std::vector<std::string> foreign;
        for (const auto& key : scope->keys) {
            const auto text = vh::db::encoding::to_utf8_string(key);
            const auto uid = vl::vaultfmt::keys::uidOfContentKey(text);
            if (!uid) {
                auto bare = std::string_view(text);
                while (bare.starts_with('/')) bare.remove_prefix(1);
                if (vl::vaultfmt::keys::classify(bare) == vl::vaultfmt::keys::KeyClass::Foreign)
                    foreign.emplace_back(bare);
                continue;
            }
            if (auto indexed = db::query::sync::RemoteObjectIndex::getFile(remote().ref(), std::filesystem::path(key)))
                s3Map[key] = indexed;
            if (auto local = db::query::sync::ObjectIdentity::fileByUid(engine->vault->id, *uid))
                localFiles.push_back(local);
        }
        handleForeignObjects(foreign);
        localMap = groupEntriesByPath(localFiles);
        keyByObjectUid();
        s3Files = uMap2Vector(s3Map);
        loadConflictState();
        // An object that was there is gone: with the root it is more than damage.
        const auto gone = [&](const auto& entry) { return !s3Map.contains(entry.first) && baselineFor(entry.second->id); };
        if (std::ranges::any_of(localMap, gone) && remote().rootExpected() &&
            !remote().headObjectKeyStrict(std::string(vl::vaultfmt::manifest::kRootKey)))
            (void)lookAtEncryptedBucket(/*startsOver=*/false);
        log::Registry::sync()->debug("[CloudSync] Vault {}: scoped opaque pass over {} key(s) ({} remote, {} local, {} removed)",
                                     engine->vault->id, scope->keys.size(), s3Map.size(), localMap.size(),
                                     removedKeys.size());
        event->heartbeat();
        return;
    }
    // Only the keys the events named, straight from the index the events were applied to: no LIST, no manifest
    // refresh, no staleness gate (the scope is exactly what the provider just told us changed).
    for (const auto& key : scope->keys) {
        const std::filesystem::path path(key);
        if (auto indexed = db::query::sync::RemoteObjectIndex::getFile(remote().ref(), path)) s3Map[key] = indexed;
        if (auto local = db::query::fs::File::getFileByPath(engine->vault->id, path)) localMap[key] = local;
    }
    s3Files = uMap2Vector(s3Map);
    localFiles = uMap2Vector(localMap);
    hideTrashed();
    loadConflictState();
    log::Registry::sync()->debug("[CloudSync] Vault {}: scoped pass over {} key(s) ({} remote, {} local, {} removed)",
                                 engine->vault->id, scope->keys.size(), s3Map.size(), localMap.size(),
                                 removedKeys.size());
    event->heartbeat();
}

void Cloud::keyByObjectUid() {
    namespace keys = vl::vaultfmt::keys;
    std::unordered_map<std::u8string, std::shared_ptr<File>> locals;
    for (const auto& L : localFiles) {
        if (!L || !L->object_uid) {
            log::Registry::sync()->warn("[CloudSync] Vault {}: file {} has no object uid; it is not synced",
                                        engine->vault->id, L ? L->id : 0);
            continue;
        }
        locals[vh::fs::model::makeAbsolute(keys::contentKey(*L->object_uid)).u8string()] = L;
    }

    const auto trashed = db::query::sync::ObjectIdentity::trashedUids(engine->vault->id);
    std::unordered_map<std::u8string, std::shared_ptr<File>> remotes;
    for (const auto& [key, R] : s3Map) {
        if (!R) continue;
        const auto uid = keys::uidOfContentKey(vh::db::encoding::to_utf8_string(key));
        if (!uid) continue;   // not an o/<uid> row: nothing of this vault's
        const auto local = locals.find(key);
        if (local == locals.end()) {
            if (!trashed.contains(*uid)) ++opaqueTally.orphans;
            continue;
        }
        // Bound: the remote row is this file's object, at the file's path.
        auto bound = std::make_shared<File>(*R);
        bound->object_uid = uid;
        bound->remote_encrypted = true;
        bound->id = local->second->id;
        bound->path = local->second->path;
        bound->name = local->second->name;
        bound->vault_id = local->second->vault_id;
        remotes.emplace(key, std::move(bound));
    }
    if (opaqueTally.orphans)
        log::Registry::sync()->warn("[CloudSync] Vault {}: {} object(s) in o/ that no file names (orphans of an "
                                    "interrupted write, or a restore elsewhere); left alone, never downloaded",
                                    engine->vault->id, opaqueTally.orphans);
    localMap = std::move(locals);
    s3Map = std::move(remotes);
    localFiles = uMap2Vector(localMap);
    s3Files = uMap2Vector(s3Map);
}

void Cloud::handleForeignObjects(const std::vector<std::string>& keys) {
    if (keys.empty()) return;
    const auto vaultId = engine->vault->id;
    if (!vh::sync::events::subscriptions::importsForeignObjects(vaultId)) {
        opaqueTally.foreign_ignored += keys.size();
        log::Registry::sync()->warn("[CloudSync] Vault {}: {} foreign object(s) in the bucket (neither o/ nor "
                                    ".vaulthalla/); ignored and left untouched (foreign_objects = ignore)",
                                    vaultId, keys.size());
        return;
    }
    const auto cloud = cloudEngine();
    for (const auto& key : keys) {
        try {
            if (cloud->importForeignObject(remote(), key)) ++opaqueTally.foreign_imported;
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[CloudSync] Vault {}: a foreign object was not imported: {}", vaultId, e.what());
        }
    }
}

void Cloud::clearBins() {
    localFiles.clear();
    s3Files.clear();
    s3Map.clear();
    localMap.clear();
    remoteHashMap.clear();
    removedKeys.clear();
    baselines.clear();
    openConflicts.clear();
    conflictWrites = {};
    completedActions.clear();
    sentBefore.clear();
    leftBehind.clear();
    notTaken.clear();
    oddNames.clear();
    listed_ = false;
    arriving.clear();
    hidden.clear();
    sent_.reset();
    recorded_.clear();
}

// ##########################################
// ########### File Operations #############
// ##########################################

void Cloud::upload(const Action& action) {
    const auto& file = action.local;
    const auto& there = action.remote;
    const auto key = makeAbsolute(file->path).u8string();
    std::optional<std::string> previousETag;
    if (!there)
        if (const auto* baseline = baselineFor(file->id);
            baseline && !localChangedSince(*file, *baseline) &&
            (!baseline->object_key || *baseline->object_key == db::encoding::to_utf8_string(key)))
            previousETag = baseline->remote_etag;
    push(std::make_shared<tasks::Upload>(
        cloudEngine(), remote(), file, op(Throughput::Metric::UPLOAD), std::move(previousETag), shown(*file),
        [sent = sent_](const std::shared_ptr<File>& done) {
            if (!sent) return;
            std::scoped_lock lock(sent->mutex);
            sent->files.push_back(done);
        },
        over(*file, there),
        action.overrules ? std::optional(changeOf(action)) : std::nullopt));
}

std::optional<vh::storage::Over> Cloud::over(const File& file, const std::shared_ptr<File>& there) const {
    if (opaque) return std::nullopt;
    vh::storage::Over out;
    if (there) out.etag = there->remote_etag.value_or("");
    else if (const auto trashed = hidden.find(makeAbsolute(file.path).u8string()); trashed != hidden.end()) out.etag = trashed->second;
    return out;
}

bucket_change::Event Cloud::eventOf(const std::vector<Action>& plan) const {
    bucket_change::Event out{.id = event ? event->run_uuid : std::string{}};
    for (const auto& a : plan)
        if (a.local && (a.overrules || a.type == ActionType::Download || a.type == ActionType::IndexRemoteOnly ||
                        a.type == ActionType::DeleteLocal))
            ++out.changes;
    if (out.changes) out.vault_files = scope ? Rule::filesOf(vaultId()).files : localMap.size();   // a pass over some keys knows of those only
    return out;
}

bucket_change::Change Cloud::changeOf(const Action& action) const {
    using What = bucket_change::Change::What;
    return {.what = action.overrules ? What::Overruled : !action.remote ? What::Removed : action.local ? What::Replaced : What::Added,
            .remote = remote(),
            .key = db::encoding::to_utf8_string(action.key.rel),
            .previous = action.local,
            .object = action.remote,
            .changed_here = action.changed_here,
            .record_only = action.type == ActionType::IndexRemoteOnly || action.freeAfterDownload,
            .event = bucketEvent_};
}

void Cloud::follow(const Action& action) {
    const bool only = action.type == ActionType::IndexRemoteOnly || action.freeAfterDownload;
    const auto metric = action.type == ActionType::DeleteLocal ? Throughput::Metric::DELETE
                        : only                                 ? Throughput::Metric::INDEX
                                                               : Throughput::Metric::DOWNLOAD;
    const auto& moved = action.remote ? action.remote : action.local;
    push(std::make_shared<tasks::Follow>(
        cloudEngine(), changeOf(action), op(metric), shown(*moved)));
}

void Cloud::relay(const std::shared_ptr<File>& file) {
    const auto cloud = cloudEngine();
    const auto& budget = cloud->remote_policy()->s3_request_budget;
    const auto stored = file->size_bytes ? vh::vault::content::sealedSizeOf(file->size_bytes, file->encryption_iv) : 0;
    const bool tooMany = budget.max_get_requests && relayed_ + 1 > *budget.max_get_requests;
    const bool tooLarge = budget.max_downloaded_bytes && relayedBytes_ + stored > *budget.max_downloaded_bytes;
    // While a new bucket fills, a file larger than a pass may download goes alone: the fill could never end without it,
    // and its downloads were agreed to when the bucket was added.
    const bool alone = relayed_ == 0 && remote().state() == vh::vault::model::RemoteState::Filling;
    if (tooMany || (tooLarge && !alone))
        throw vh::storage::s3::RequestBudgetExceeded(fmt::format(
            "S3 request budget used up by files fetched from another remote: {} file(s) and {} bytes so far, the next one "
            "is {} bytes", relayed_, relayedBytes_, stored));

    const auto dir = vh::vault::remotes::stagingDir(remote().ref());
    if (relayed_ == 0) {   // what an interrupted pass left there
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    ++relayed_;
    relayedBytes_ += stored;
    auto shownFile = shown(*file);
    shownFile.onMove([this] { whileWaiting(); });   // it runs on this thread, for as long as the file takes
    const auto task = std::make_shared<tasks::Relay>(cloud, remote(), file, dir, op(Throughput::Metric::UPLOAD),
                                                     std::move(shownFile));
    futures.push_back(task->getFuture().value());
    const vh::storage::s3::curl::http::ScopedCancellation cancellation(stop_->requested());
    (*task)();
}

void Cloud::download(const std::shared_ptr<File>& file, const bool freeAfterDownload) {
    push(std::make_shared<tasks::Download>(
        cloudEngine(),
        remote(),
        file,
        event->getOrCreateThroughput(Throughput::Metric::DOWNLOAD).newOp(),
        freeAfterDownload,
        shown(*file)));
}

void Cloud::indexRemoteOnly(const std::shared_ptr<File>& file) {
    push(std::make_shared<tasks::Download>(
        cloudEngine(),
        remote(),
        file,
        event->getOrCreateThroughput(Throughput::Metric::INDEX).newOp(),
        true,
        shown(*file)));
}

void Cloud::remove(const std::shared_ptr<File>& file, const tasks::Delete::Type& type) {
    push(std::make_shared<tasks::Delete>(
        cloudEngine(), file, op(Throughput::Metric::DELETE), type, &remote()));
}

// ##########################################
// ############### Progress #################
// ##########################################

void Cloud::showPlan(const std::vector<Action>& plan) {
    std::vector<progress::Planned> files;
    std::uint64_t removals = 0;
    shownFiles_.clear();
    // In the order they run: every upload, then every download (Executor::run).
    for (const bool uploads : {true, false}) {
        for (const auto& a : plan) {
            const bool up = a.type == ActionType::Upload;
            const bool down = a.type == ActionType::Download || a.type == ActionType::IndexRemoteOnly;
            if (uploads ? !up : !down) continue;
            const auto& moved = up || !a.remote ? a.local : a.remote;
            if (!moved) continue;
            const auto& named = a.local ? a.local : moved;
            shownFiles_.emplace(moved.get(), files.size());
            files.push_back({.file_id = named->id,
                             .parent_id = named->parent_id ? std::make_optional(static_cast<std::uint32_t>(*named->parent_id))
                                                           : std::nullopt,
                             .path = vh::db::encoding::to_utf8_string(makeAbsolute(named->path).u8string()),
                             .generation = up ? parity::generationOf(*moved) : std::string{},
                             .bytes = moved->size_bytes,
                             .direction = up ? progress::Direction::Up : progress::Direction::Down,
                             .relayed = a.relay});
        }
    }
    for (const auto& a : plan) removals += a.type == ActionType::DeleteLocal || a.type == ActionType::DeleteRemote;
    const auto& pool = concurrency::ThreadPoolManager::instance().syncPool();
    event->files_planned = files.size();
    event->bytes_planned = 0;
    for (const auto& f : files) event->bytes_planned += f.bytes;
    live.plan(std::move(files), removals, pool ? pool->workerCount() : 1);
    if (event->files_planned) beat(seconds(0));   // a stop a moment later knows what there was to do
}

vh::sync::progress::Pass::Transfer Cloud::shown(const File& file) const {
    const auto it = shownFiles_.find(&file);
    return it == shownFiles_.end() ? progress::Pass::Transfer{} : live.transfer(it->second);
}

void Cloud::showEnd() const {
    if (!event) return;
    parity::expire(remoteRef());
    live.finish(std::string(Event::toString(event->status)),
                 !event->stall_reason.empty() ? event->stall_reason : event->error_message, event->failure);
}

namespace {
std::optional<milliseconds>& firstRecordingForTesting() {
    static std::optional<milliseconds> after;
    return after;
}
milliseconds& beatInterval() {
    static milliseconds after = Cloud::kBeat;
    return after;
}
}

void Cloud::setBeatForTesting(const std::optional<milliseconds> after) { beatInterval() = after.value_or(kBeat); }
void Cloud::setFirstRecordingForTesting(const std::optional<milliseconds> after) { firstRecordingForTesting() = after; }

void Cloud::beginRecording(const std::vector<Action>& plan, const S3CostEstimate& planned) {
    sent_ = std::make_shared<Sent>();
    recorded_.clear();
    recordEvery_ = firstRecordingForTesting().value_or(kFirstRecording);
    nextRecording_ = steady_clock::now() + recordEvery_;
    plannedPuts_ = 2;   // the manifest's
    const auto cloud = cloudEngine();
    for (const auto& a : plan)
        plannedPuts_ += a.type == ActionType::Upload && a.local && cloud->uploadPutRequests(a.local) == 1;
    plannedHeads_ = planned.head_requests;
}

std::vector<Action> Cloud::unrecorded(const std::vector<Action>& actions) const {
    if (recorded_.empty()) return actions;
    std::vector<Action> out;
    for (const auto& a : actions)
        if (a.type != ActionType::Upload || !recorded_.contains(a.local.get())) out.push_back(a);
    return out;
}

void Cloud::recordFinished() {
    if (!opaque || scope || !sent_ || steady_clock::now() < nextRecording_) return;
    // A few requests more than were planned. They must not be the ones the pass's own budget runs out with.
    constexpr uint64_t kPuts = 4, kHeads = 2;
    const auto fits = [](const std::optional<uint64_t>& limit, const uint64_t used) { return !limit || used <= *limit; };
    const auto& budget = cloudEngine()->remote_policy()->s3_request_budget;
    if (!fits(budget.max_put_requests, plannedPuts_ + kPuts) || !fits(budget.max_head_requests, plannedHeads_ + kHeads)) return;

    std::vector<Action> batch;
    {
        std::scoped_lock lock(sent_->mutex);
        for (const auto& f : sent_->files)
            if (!recorded_.contains(f.get())) batch.push_back({.type = ActionType::Upload, .key = {}, .local = f, .remote = nullptr});
    }
    try {
        const vh::vault::local_space::Pins pins(vaultId());
        if (std::ranges::any_of(batch, [&](const Action& a) { return pins.inCloud(a.local->path); })) {
            plannedPuts_ += kPuts;
            plannedHeads_ += kHeads;
            remote().applyRemoteIndexMutation(batch);
            for (const auto& a : batch) recorded_.insert(a.local.get());
            log::Registry::sync()->info("[CloudSync] Vault {}: {} finished upload(s) recorded while the others go on", vaultId(),
                                        batch.size());
            vh::vault::local_space::Mover::instance()->wake(vaultId());
            recordEvery_ = std::min<milliseconds>(recordEvery_ * 2, hours(1));
        }
    } catch (const std::exception& e) {   // the pass's end records them
        log::Registry::sync()->warn("[CloudSync] Vault {}: the finished uploads were not recorded yet: {}", vaultId(), e.what());
    }
    nextRecording_ = steady_clock::now() + recordEvery_;
}

void Cloud::whileWaiting() {
    recordFinished();
    const auto moved = live.lastMove();
    if (moved && progress::Clock::now() - *moved <= minutes(1)) beat(beatInterval());
}

void Cloud::betweenOperations() {
    recordFinished();
    beat(beatInterval());
}

void Cloud::beat(const milliseconds after) {
    // Tries, not successes, are spaced out: a relay calls this from inside its transfer, which a database that doesn't
    // answer must not hold up at every report.
    if (!event || (lastBeat_ && progress::Clock::now() - *lastBeat_ < after)) return;
    try {
        event->heartbeat(0);
    } catch (const std::exception& e) {
        log::Registry::sync()->debug("[CloudSync] Vault {}: heartbeat not recorded: {}", vaultId(), e.what());
    }
    lastBeat_ = progress::Clock::now();   // from its end: one that waited for the database would be due again at once
}

// ##########################################
// ############ Internal Helpers ############
// ##########################################

std::shared_ptr<CloudEngine> Cloud::cloudEngine() const {
    return std::static_pointer_cast<CloudEngine>(engine);
}

const vh::storage::Remote& Cloud::remote() const { return remote_ ? *remote_ : cloudEngine()->onlyRemote(); }

std::vector<EntryKey> Cloud::allKeysSorted() const {
    std::vector<EntryKey> keys;
    keys.reserve(localMap.size() + s3Map.size());

    for (const auto& [k, _] : localMap) keys.push_back({k});
    for (const auto& [k, _] : s3Map)    keys.push_back({k});

    std::ranges::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    return keys;
}

void Cloud::ensureDirectoriesFromRemote() {
    for (const auto& dir : cloudEngine()->extractDirectories(arriving)) {
        if (!db::query::fs::Directory::directoryExists(engine->vault->id, dir->path)) {
            dir->parent_id = db::query::fs::Directory::getDirectoryIdByPath(
                engine->vault->id, dir->path.parent_path());

            if (dir->fuse_path.empty())
                dir->fuse_path = engine->paths->absPath(dir->path, PathType::VAULT_ROOT);

            dir->base32_alias = id::Generator({ .namespace_token = dir->name }).generate();
            db::query::fs::Directory::upsertDirectory(dir);
        }

        auto persisted = db::query::fs::Directory::getDirectoryByPath(engine->vault->id, dir->path);
        if (!persisted) continue;
        const auto cache = runtime::Deps::get().fsCache;
        if (!persisted->inode) {
            const auto cachePath = persisted->fuse_path.empty()
                ? engine->paths->absPath(persisted->path, PathType::VAULT_ROOT)
                : persisted->fuse_path;
            persisted->inode = cache->assignInode(cachePath);
            db::query::fs::Directory::upsertDirectory(persisted);
            persisted = db::query::fs::Directory::getDirectoryByPath(engine->vault->id, dir->path);
            if (!persisted) continue;
        }
        std::filesystem::create_directories(persisted->backing_path);
        cache->cacheEntry(persisted);
    }
}

// ##########################################
// ########### Conflict Handling ############
// ##########################################

bool Cloud::hasPotentialConflict(const std::shared_ptr<File>& local,
                                   const std::shared_ptr<File>& upstream,
                                   bool upstream_decryption_failure) {
    if (upstream_decryption_failure) return true;
    if (local->size_bytes != upstream->size_bytes) return true;

    if (local->content_hash && upstream->content_hash &&
        *local->content_hash != *upstream->content_hash)
        return true;

    return false;
}

std::shared_ptr<Conflict> Cloud::maybeBuildConflict(
    const std::shared_ptr<File>& local,
    const std::shared_ptr<File>& upstream) const
{
    if (!hasPotentialConflict(local, upstream, false)) return nullptr;

    auto c = std::make_shared<Conflict>();
    c->failed_to_decrypt_upstream = false; // Planner-time default
    c->artifacts.local = Artifact(local, Artifact::Side::LOCAL);
    c->artifacts.upstream = Artifact(upstream, Artifact::Side::UPSTREAM);
    c->analyze();

    if (c->reasons.empty()) {
        log::Registry::sync()->debug(
            "[SyncTask] hasPotentialConflict() returned true, but no reasons were identified. Possible detection bug.");
        return nullptr;
    }

    c->created_at = system_clock::to_time_t(system_clock::now());
    c->file_id = local->id;
    c->event_id = event->id;

    return c;
}

std::shared_ptr<Conflict> Cloud::conflictBetween(const std::shared_ptr<File>& local, const std::shared_ptr<File>& upstream) const {
    auto c = std::make_shared<Conflict>();
    // By this server's clock, as the file here is.
    auto there = std::make_shared<File>(*upstream);
    if (there->updated_at) there->updated_at -= remote().clockAhead().count();
    c->artifacts.local = Artifact(local, Artifact::Side::LOCAL);
    c->artifacts.upstream = Artifact(there, Artifact::Side::UPSTREAM);
    c->analyze();
    if (c->reasons.empty()) c->reasons.emplace_back("both_changed", "Both sides changed since they were last the same.");
    c->created_at = system_clock::to_time_t(system_clock::now());
    c->file_id = local->id;
    c->event_id = event ? event->id : 0;
    return c;
}

bool Cloud::handleConflict(const std::shared_ptr<Conflict>& c) {
    const bool ok = askTwoSided ? false : engine->sync->resolve_conflict(c);
    if (event) event->conflicts.push_back(c);

    const auto open = openConflicts.find(c->file_id);
    if (ok) {
        c->resolved_at = system_clock::to_time_t(system_clock::now());
        // The policy decided (it is no longer `ask`, or keep_newest found timestamps): close the open row too.
        if (open != openConflicts.end()) closeOpenConflict(c->file_id, c->resolutionToString());
        return false;
    }

    // One open row per file: write it when it is new or a side changed since it was recorded.
    if (open != openConflicts.end()) {
        c->id = open->second.id;
        const auto& L = c->artifacts.local.file;
        const auto& R = c->artifacts.upstream.file;
        const bool same = L && R &&
            db::query::sync::sideMatches(open->second.local, L->content_hash, L->size_bytes, std::nullopt) &&
            db::query::sync::sideMatches(open->second.remote, R->content_hash, R->size_bytes, R->remote_etag);
        if (same) return true;
    }
    conflictWrites.open.push_back(c);
    return true; // unresolved: nothing is planned for the file
}

void Cloud::loadConflictState() {
    baselines = db::query::sync::Conflict::baselines(remote().ref());
    if (!opaque) {
        sentBefore = Rule::sent(remote().ref());
        leftBehind = Rule::left(remote().ref());
    }
    openConflicts = db::query::sync::Conflict::openForVault(engine->vault->id);
    conflictWrites = {};
}

void Cloud::flushConflictState() {
    if (conflictWrites.empty()) return;
    const std::optional<uint32_t> eventId = event && event->id ? std::make_optional(event->id) : std::nullopt;
    db::query::sync::Conflict::applyPass(remote().ref(), eventId, conflictWrites);
    if (!conflictWrites.open.empty() || !conflictWrites.close.empty())
        log::Registry::sync()->info(
            "[CloudSync] Vault {}: {} conflict(s) recorded or refreshed, {} closed",
            engine->vault->id, conflictWrites.open.size(), conflictWrites.close.size());
    for (const auto& b : conflictWrites.baselines) baselines[b.file_id] = b;
    for (const auto& [fileId, _] : conflictWrites.close) openConflicts.erase(fileId);
    conflictWrites = {};
}

const Baseline* Cloud::baselineFor(const uint32_t fileId) const {
    const auto it = baselines.find(fileId);
    return it == baselines.end() ? nullptr : &it->second;
}

bool Cloud::hasOpenConflict(const uint32_t fileId) const {
    return openConflicts.contains(fileId) &&
           std::ranges::none_of(conflictWrites.close, [&](const auto& c) { return c.first == fileId; });
}

void Cloud::noteInSync(const File& local, const File& remote) {
    if (!local.id) return;
    if (hasOpenConflict(local.id)) closeOpenConflict(local.id, "converged");
    auto agreed = Baseline::agreed(local, remote);
    if (!opaque) agreed.object_key = db::encoding::to_utf8_string(makeAbsolute(remote.path).u8string());
    if (const auto* current = baselineFor(local.id); current && current->sameAs(agreed)) return;
    conflictWrites.baselines.push_back(agreed);
}

void Cloud::closeOpenConflict(const uint32_t fileId, const std::string& resolution) {
    if (!hasOpenConflict(fileId)) return;
    conflictWrites.close.emplace_back(fileId, resolution);
}

// ##########################################
// ########### Static Helpers ###############
// ##########################################

uintmax_t Cloud::computeReqFreeSpaceForDownload(
    const std::vector<std::shared_ptr<File> >& files) {
    uintmax_t totalSize = 0;
    for (const auto& file : files) totalSize += file->size_bytes;
    return totalSize;
}

std::vector<std::shared_ptr<File>> Cloud::uMap2Vector(
    std::unordered_map<std::u8string, std::shared_ptr<File>>& map)
{
    std::vector<std::shared_ptr<File>> files;
    files.reserve(map.size());

    std::ranges::transform(
        map.begin(), map.end(),
        std::back_inserter(files),
        [](const auto& pair) { return pair.second; });

    return files;
}

std::unordered_map<std::u8string, std::shared_ptr<File>> Cloud::intersect(
    const std::unordered_map<std::u8string, std::shared_ptr<File> >& a,
    const std::unordered_map<std::u8string, std::shared_ptr<File> >& b)
{
    std::unordered_map<std::u8string, std::shared_ptr<File>> result;
    for (const auto& item : a)
        if (b.contains(item.first))
            result.insert(item);

    return result;
}
