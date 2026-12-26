#include "sync/Planner.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/helpers.hpp"
#include "sync/model/Conflict.hpp"
#include "sync/model/Baseline.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "fs/model/File.hpp"
#include "fs/Filesystem.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "recovery/local/Backlog.hpp"
#include "storage/CloudEngine.hpp"
#include "vault/Content.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/S3Vault.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/Remote.hpp"
#include "fs/model/Path.hpp"

#include <algorithm>
#include <iterator>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

using namespace vh::sync;
using namespace vh::sync::model;
using namespace vh::fs::model;

namespace {

// An archived object is never downloaded by itself: AWS charges for the restore, so a person asks for it (vh fs
// restore). True when the object can't be read now; it is counted and stays remote. Once a restore was requested the
// provider is asked whether it has finished (one HEAD), and a restored object is downloaded like any other.
bool skippedAsArchived(const std::shared_ptr<Cloud>& ctx, const std::shared_ptr<File>& remote,
                       S3CostEstimate* planningNotes) {
    namespace archive = vh::storage::s3::archive;
    const auto indexed = archive::fromIndex(remote->remote_storage_class, remote->remote_restore_status);
    if (indexed.state == archive::State::Readable) return false;
    std::string why;
    if (const auto engine = ctx->cloudEngine(); engine && indexed.state != archive::State::Archived) {
        try {
            const auto blocked = engine->selectedDownloadBlocked(ctx->remote(), remote);
            if (!blocked) return false;
            why = blocked->what();
        } catch (const vh::storage::s3::RequestBudgetExceeded& e) {
            why = e.what();
        }
    } else {
        why = archive::blocked(indexed, remote->path.string()).what();
    }
    if (planningNotes) ++planningNotes->archive_tier_downloads_skipped;
    vh::log::Registry::sync()->debug("[SyncPlanner] Not downloading '{}': {}", vh::log::path(remote->path), why);
    return true;
}

// opaque_v1: a file with content that isn't on this server's disk, by its setting, or because a bucket is all it ever was in.
// There is nothing here to send, and nothing to fetch either: whoever opens it does that. So under no strategy or conflict
// policy is anything planned for it, whatever became of its object. If the object is gone, or another one is in its place, the
// file is lost, which a pass says instead of acting on: an upload without bytes, taking the bucket's word for a deletion,
// or a download over the file's record would each hide it.
bool isOnlyInTheBucket(const std::shared_ptr<Cloud>& ctx, const EntryKey& key, const std::shared_ptr<File>& local,
                       const std::shared_ptr<File>& remote) {
    using Lost = vh::db::query::fs::LocalSpace::Lost;
    if (!ctx->opaque || local->size_bytes == 0) return false;
    const bool overwritten = remote && ctx->scope && ctx->scope->changed.contains(key.rel);
    if (remote && !overwritten && sameOpaqueGeneration(*local, *remote)) return false;   // in sync, wherever it is
    const auto engine = ctx->cloudEngine();
    if (engine->onDisk(local)) return false;
    const auto* base = ctx->baselineFor(local->id);
    if (remote) {
        // Whatever the row says of the generation, an event is about the object: only its ETag tells whether that is still it.
        auto object = *remote;
        if (overwritten) object.encryption_iv.clear();
        if (holdsGeneration(*local, object, base)) {
            if (!overwritten) ctx->noteInSync(*local, *remote);
            return true;
        }
    }
    // Written, renamed, moved or deleted since the pass read the catalogue: the next one looks at it.
    const auto now = vh::db::query::fs::File::getFileById(local->id);
    if (!now || now->encryption_iv != local->encryption_iv || now->backing_path != local->backing_path || engine->onDisk(now))
        return true;
    // A listing's row says no generation, and nothing was ever recorded to compare it with: the size is all there is.
    if (remote && !overwritten && remote->encryption_iv.empty() && !(base && base->remote_etag) &&
        (remote->size_bytes == local->size_bytes ||
         remote->size_bytes == vh::vault::content::sealedSizeOf(local->size_bytes, local->encryption_iv)))
        return true;
    // Another server that writes to the bucket may have replaced or deleted it. Its manifest says so, not an event.
    if (ctx->scope && ctx->remote().manifestNamesOtherWriters()) return true;
    ++ctx->fillTally.missing;
    ctx->lostFiles.emplace(local->id, remote ? Lost::Changed : Lost::Missing);
    vh::log::Registry::sync()->error("[SyncPlanner] Vault {}: {} is not on this server's disk, and {}", ctx->vaultId(),
                                     vh::log::file(local->id, local->path),
                                     remote ? "the bucket has another object in its place" : "its object is not in the bucket");
    return true;
}

// The pass of one of several buckets (design/storage/several-buckets.md §3): the catalogue here is the truth, and what the
// bucket lacks, or holds in another generation, is sent: from disk, else from another bucket. Nothing is ever downloaded
// into the vault or deleted here because of what one bucket holds, and there are no conflicts to decide.
std::vector<Action> planForOneOfSeveral(const std::shared_ptr<Cloud>& ctx, S3CostEstimate* planningNotes) {
    using Elsewhere = vh::storage::CloudEngine::Elsewhere;
    const auto& remote = ctx->remote();
    ctx->fillTally = {};
    ctx->lostFiles.clear();

    vh::vault::remotes::LackingQuery query;
    for (const auto& k : ctx->allKeysSorted())   // a row without a file: a trashed file's object, or an orphan
        if (const auto it = ctx->localMap.find(k.rel); it != ctx->localMap.end()) query.files.push_back(it->second);
    query.indexed = [&](const std::string& key) {
        const auto it = ctx->s3Map.find(vh::fs::model::makeAbsolute(key).u8string());
        return it == ctx->s3Map.end() ? nullptr : it->second;
    };
    query.baseline = [&](const uint32_t id) { return ctx->baselineFor(id); };
    query.held = [&](const File& local, const File& indexed) { ctx->noteInSync(local, indexed); };

    std::vector<Action> plan, relays;
    uint64_t damaged = 0;
    const auto engine = ctx->cloudEngine();
    for (auto& [L, R, onDisk, elsewhere, _] : vh::vault::remotes::lackingIn(*engine, &remote, query)) {
        // It had this content and no longer does.
        if (const auto* base = ctx->baselineFor(L->id); base && base->remote_etag && !localChangedSince(*L, *base)) ++damaged;

        const EntryKey k{vh::fs::model::makeAbsolute(engine->objectKeyOf(*L)).u8string()};
        if (onDisk) {
            plan.push_back({ActionType::Upload, k, L, R});
            continue;
        }
        switch (elsewhere) {
        case Elsewhere::Readable: relays.push_back({ActionType::Upload, k, L, R, false, true}); break;
        case Elsewhere::HeldBack: ++ctx->fillTally.source_unavailable; break;
        case Elsewhere::Archived: ++ctx->fillTally.waiting_for_restore; break;
        case Elsewhere::Nowhere:
            ++ctx->fillTally.missing;
            ctx->lostFiles.emplace(L->id, vh::db::query::fs::LocalSpace::Lost::Missing);
            break;
        }
    }
    // The small ones first, so a file larger than what a pass may download holds up nothing but itself.
    std::ranges::stable_sort(relays, {}, [](const Action& a) { return a.local->size_bytes; });
    plan.insert(plan.end(), std::make_move_iterator(relays.begin()), std::make_move_iterator(relays.end()));

    const auto& tally = ctx->fillTally;
    if (planningNotes) planningNotes->archive_tier_downloads_skipped += tally.waiting_for_restore;
    if (damaged)
        vh::log::Registry::sync()->warn("[SyncPlanner] Vault {}: remote {} lacks {} object(s) it held; they are sent again",
                                        ctx->vaultId(), remote.row().name, damaged);
    if (tally.source_unavailable)
        vh::log::Registry::sync()->warn("[SyncPlanner] Vault {}: {} file(s) for remote {} are not on disk, and the remote "
                                        "that has them can't be read now", ctx->vaultId(), tally.source_unavailable,
                                        remote.row().name);
    if (tally.missing)
        vh::log::Registry::sync()->error("[SyncPlanner] Vault {}: {} file(s) are neither on disk nor in any of the vault's "
                                         "buckets as this server knows them", ctx->vaultId(), tally.missing);
    return plan;
}

// One way (mirror): the bucket is to hold this server's files, each in its current content, and nothing else. What somebody else
// does in the bucket is undone, never taken over: nothing here is fetched, replaced or removed for it, with or without a
// notification of it, so there is nothing to decide and no conflict to record. A mirror that waits for somebody
// (RemotePolicy::MirrorHold) leaves alone what isn't its own.
void planOneWay(const std::shared_ptr<Cloud>& ctx, const RemotePolicy& policy, std::vector<Action>& plan, const EntryKey& k,
                const std::shared_ptr<File>& L, const std::shared_ptr<File>& R, S3CostEstimate* planningNotes) {
    using Hold = RemotePolicy::MirrorHold;
    // Not on disk (the vault was a cache before): there is nothing to send, and what the bucket has now isn't this file.
    const auto send = [&] {
        if (ctx->cloudEngine()->onDisk(L) || L->size_bytes == 0) {
            plan.push_back({ActionType::Upload, k, L, R});
            return true;
        }
        ++ctx->fillTally.missing;
        vh::log::Registry::sync()->error("[SyncPlanner] Vault {}: {} is not on this server's disk, and {}", ctx->vaultId(),
                                         vh::log::file(L->id, L->path),
                                         R ? "the bucket has another object in its place" : "its object is not in the bucket");
        return false;
    };
    const bool said = ctx->scope && ctx->scope->changed.contains(k.rel);   // somebody else wrote it, whatever the row shows

    if (!L) {
        if (policy.deleteRemoteLeftovers()) {
            // This server's own upload wrote the content's hash into the row; a listing or a notification can't.
            if (!R->content_hash || said) ++ctx->oneWay.removed;
            plan.push_back({ActionType::DeleteRemote, k, nullptr, R});
        } else if (policy.downloadRemoteOnly()) {
            if (!skippedAsArchived(ctx, R, planningNotes)) plan.push_back({ActionType::Download, k, nullptr, R});
        } else {
            ++ctx->oneWay.held;
        }
        return;
    }

    const auto* base = ctx->baselineFor(L->id);
    if (!R) {
        if (!policy.uploadLocalOnly()) {
            ++ctx->oneWay.held;
            return;
        }
        if (!send()) return;
        if (ctx->hasOpenConflict(L->id)) ctx->closeOpenConflict(L->id, "superseded");
        if (base && base->remote_etag && !localChangedSince(*L, *base)) ++ctx->oneWay.put_back;
        return;
    }

    // An interrupted backlog replay (recovery/local/Backlog): the object is an earlier content of this very file.
    const bool replaying = base && base->publishing() && !remoteChangedSince(*R, *base);
    bool theirs = false;
    if (!replaying) {
        const bool sameHash = L->content_hash && R->content_hash && *L->content_hash == *R->content_hash;
        const bool same = ctx->opaque ? sameOpaqueGeneration(*L, *R) || holdsGeneration(*L, *R, base)
                                      : *L == *R || sameHash || (base && classify(*L, *R, base) == Divergence::InSync);
        // After a notification only its ETag tells whether it is still the object both sides last agreed on.
        const bool sameObject = base && base->remote_etag && R->remote_etag && !remoteChangedSince(*R, *base);
        if (same && (!said || sameObject)) {
            if (ctx->hasOpenConflict(L->id)) ctx->closeOpenConflict(L->id, "superseded");
            ctx->noteInSync(*L, *R);
            return;
        }
        // Whether this server put the object there. Without anything to compare it with, it isn't known to have.
        theirs = said || !base || remoteChangedSince(*R, *base);
        if (policy.mirror_hold != Hold::None && (theirs || policy.mirror_hold == Hold::Both || ctx->hasOpenConflict(L->id))) {
            ++ctx->oneWay.held;
            return;
        }
    }
    if (!send()) return;
    if (ctx->hasOpenConflict(L->id)) ctx->closeOpenConflict(L->id, "kept_local");
    if (theirs && base) ++ctx->oneWay.put_back;
}

}

std::vector<Action> Planner::build(
    const std::shared_ptr<Cloud>& ctx,
    const std::shared_ptr<RemotePolicy>& policy,
    S3CostEstimate* planningNotes)
{
    if (const auto engine = ctx->cloudEngine(); engine && engine->remotes().size() > 1)
        return planForOneOfSeveral(ctx, planningNotes);

    std::vector<Action> plan;
    ctx->oneWay = {};
    ctx->fillTally = {};
    ctx->lostFiles.clear();

    // opaque_v1: the tree is the database's (and the manifest's); object keys name no folders.
    if (policy->wantsEnsureDirectories() && !ctx->opaque) {
        plan.push_back({ ActionType::EnsureDirectories, {.rel = u8""}, nullptr, nullptr });
    }

    const auto keys = ctx->allKeysSorted();
    plan.reserve(keys.size() + 8);

    for (const auto& k : keys) {
        std::shared_ptr<File> L;
        std::shared_ptr<File> R;

        if (auto it = ctx->localMap.find(k.rel); it != ctx->localMap.end()) L = it->second;
        if (auto it = ctx->s3Map.find(k.rel);    it != ctx->s3Map.end())    R = it->second;

        // Legacy HTTP lanes have a catalogued working file until the final rename. It is never a sync action.
        if ((L && vh::fs::isUploadStagingName(L->name)) || (R && vh::fs::isUploadStagingName(R->name))) continue;
        if (L && vh::vault::remotes::neverSealedYet(*L)) continue;
        if (L && isOnlyInTheBucket(ctx, k, L, R)) continue;

        if (policy->serverDecides()) {
            if (L || R) planOneWay(ctx, *policy, plan, k, L, R, planningNotes);
            continue;
        }

        if (L && !R) {
            // The remote side of an open conflict went away: there is nothing left to decide between.
            if (ctx->hasOpenConflict(L->id)) ctx->closeOpenConflict(L->id, "superseded");
            // The provider said the object was removed (#96). A listing can't tell a deletion from an absence, an
            // event can: a local copy nobody changed since both sides last agreed follows the deletion; one that
            // changed (or never synced) is kept and uploaded again, as before.
            if (ctx->removedKeys.contains(k.rel) && policy->propagatesRemoteRemoval()) {
                const auto* base = ctx->baselineFor(L->id);
                if (base && !localChangedSince(*L, *base)) {
                    plan.push_back({ ActionType::DeleteLocal, k, L, nullptr });
                    continue;
                }
                log::Registry::sync()->info(
                    "[SyncPlanner] '{}' was removed upstream but its local copy changed since the last sync (or was never "
                    "synced); keeping it", L->path.string());
            }
            plan.push_back({ ActionType::Upload, k, L, nullptr });
            continue;
        }

        if (!L && R) {
            const bool indexOnly = policy->strategy == RemotePolicy::Strategy::Cache;
            if (!indexOnly && skippedAsArchived(ctx, R, planningNotes)) continue;

            plan.push_back({ indexOnly ? ActionType::IndexRemoteOnly : ActionType::Download, k, nullptr, R, indexOnly });
            continue;
        }

        if (L && R) {
            // An event said the object was overwritten by someone else (#96). A local copy unchanged since both sides
            // last agreed takes the new object; a changed one goes through the conflict path below as a two-sided
            // change (the baseline alone can miss a same-size overwrite of an object Vaulthalla uploaded).
            if (ctx->scope && ctx->scope->changed.contains(k.rel) && !ctx->hasOpenConflict(L->id)) {
                const auto* base = ctx->baselineFor(L->id);
                if (base && !localChangedSince(*L, *base)) {
                    if (skippedAsArchived(ctx, R, planningNotes)) continue;
                    plan.push_back({ ActionType::Download, k, L, R });
                    continue;
                }
            }

            // A backlog replay was interrupted (recovery/local/Backlog): the remote object is one of this file's own
            // earlier generations that Vaulthalla put there, nobody changed it since, and the rest of the file's
            // history and its current content are still to come. Finish publishing it, under every conflict policy:
            // reading our own write as a remote change would be a spurious conflict, or overwrite the live file with
            // the stale generation.
            if (!ctx->hasOpenConflict(L->id))
                if (const auto* base = ctx->baselineFor(L->id); base && base->publishing() && !remoteChangedSince(*R, *base)) {
                    plan.push_back({ ActionType::Upload, k, L, R });
                    continue;
                }

            // opaque_v1: the object holds exactly the file's current generation (the row Vaulthalla's upload wrote):
            // in sync, whatever else changed. A rename or move changes the path and mtime, never the object.
            if (ctx->opaque && sameOpaqueGeneration(*L, *R)) {
                ctx->noteInSync(*L, *R);
                continue;
            }

            // Fast-path skip if equal content (let ctx decide via hashes, remoteHashMap, etc.)
            if (*L == *R) {
                ctx->noteInSync(*L, *R);
                continue;
            }

            if (!Cloud::hasPotentialConflict(L, R, false)) {
                // Same size, and no hash disagrees. When that is proof the object already holds this content (the
                // hashes match: the index row is this file's own upload, or the manifest's copy of it), or neither
                // side changed since they last agreed (a hashless row from a LIST, an inventory or an event, against
                // the baseline), there is nothing to transfer under any strategy or policy.
                const bool sameHash = L->content_hash && R->content_hash && *L->content_hash == *R->content_hash;
                const auto* base = ctx->hasOpenConflict(L->id) ? nullptr : ctx->baselineFor(L->id);
                // An event said the object was overwritten (#96): a same-size overwrite reads as unchanged against
                // a hashless row, so only matching hashes count then.
                const bool remoteSaidChanged = ctx->scope && ctx->scope->changed.contains(k.rel);
                const auto divergence = base && !remoteSaidChanged ? classify(*L, *R, base) : Divergence::Unknown;
                if (sameHash || divergence == Divergence::InSync) {
                    ctx->noteInSync(*L, *R);
                    continue;
                }
                // Never compared before (or an open conflict): agreed for conflict purposes, as before; the policy
                // decides below. A side that changed since the baseline (same size, nothing to compare the content
                // by) keeps its baseline, so a failed transfer is planned again, and is decided by the policy too.
                if (divergence == Divergence::Unknown) ctx->noteInSync(*L, *R);
            } else {
                // Compared with what both sides were at their last sync (#187). Neither side changed since: nothing
                // to transfer under any policy (#190). files.content_hash hashes the sealed bytes, so a file this
                // vault downloaded never hash-matches the object it came from, and keep_* would fetch it every pass.
                auto divergence = ctx->hasOpenConflict(L->id) ? Divergence::Unknown
                                                              : classify(*L, *R, ctx->baselineFor(L->id));
                // The remote side changed (an event said so): a local-only reading is really both sides.
                if (ctx->scope && ctx->scope->changed.contains(k.rel) && divergence == Divergence::LocalOnly)
                    divergence = Divergence::Both;
                if (divergence == Divergence::InSync) continue;

                // Under `ask`, only a change on both sides is a conflict. A change on one side syncs in that
                // direction; a file with an open conflict waits for its decision. keep_* settle any real difference.
                if ((policy->conflict_policy == RemotePolicy::ConflictPolicy::Ask || ctx->askTwoSided) &&
                    !ctx->hasOpenConflict(L->id)) {
                    switch (divergence) {
                    case Divergence::InSync:
                        continue;
                    case Divergence::LocalOnly:
                        plan.push_back({ ActionType::Upload, k, L, R });
                        continue;
                    case Divergence::RemoteOnly:
                        if (skippedAsArchived(ctx, R, planningNotes)) continue;
                        plan.push_back({ ActionType::Download, k, L, R });
                        continue;
                    case Divergence::Both:
                    case Divergence::Unknown:
                        break;
                    }
                }

                // Conflict check lives in ctx (since it needs hashes/mtimes/last_success_at/etc.)
                if (auto c = ctx->maybeBuildConflict(L, R)) {
                    if (ctx->handleConflict(c)) continue; // unresolved: recorded once, the file waits

                    // auto-resolved => planner needs to translate resolution into an action
                    switch (c->resolution) {
                    case Conflict::Resolution::KEPT_LOCAL:
                        plan.push_back({ ActionType::Upload, k, L, R });
                        break;
                    case Conflict::Resolution::KEPT_REMOTE:
                        if (skippedAsArchived(ctx, R, planningNotes)) break;
                        plan.push_back({ ActionType::Download, k, L, R });
                        break;
                    // TODO: finishing handling Resolution cases (e.g. KEPT_BOTH, etc.)
                    default:
                        break;
                    }
                    continue;
                }
            }

            // Non-conflict decision: by strategy/policy
            if (auto a = policy->decideForBoth(L, R)) {
                if (*a == ActionType::Download && skippedAsArchived(ctx, R, planningNotes)) continue;
                plan.push_back({ *a, k, L, R });
            }
        }
    }

    if (ctx->fillTally.missing)
        log::Registry::sync()->error("[SyncPlanner] Vault {}: {} file(s) are neither on this server's disk nor in the bucket "
                                     "any more; nothing is sent, fetched or deleted for them (vh fs keep show <vault> / lists them)",
                                     ctx->vaultId(), ctx->fillTally.missing);
    policy->preflightSpaceForPlan(ctx, plan);
    return plan;
}

S3CostEstimate Planner::estimateS3Cost(const std::vector<Action>& plan, const bool opaque,
                                      const storage::CloudEngine* engine) {
    S3CostEstimate estimate;
    bool mutatesRemoteIndex = false;

    for (const auto& action : plan) {
        switch (action.type) {
        case ActionType::Upload: {
            if (action.local) {
                const auto count = engine ? engine->uploadPutRequests(action.local)
                    : storage::CloudEngine::uploadPutRequests(action.local->size_bytes, opaque);
                estimate.put_requests += count;
                if (count > 1)   // initiate + parts + complete
                    estimate.multipart_retry_requests += storage::s3::Controller::multipartRetryAllowance(count - 2);
                estimate.planned_upload_bytes += action.local->size_bytes;
            } else {
                ++estimate.put_requests;
            }
            mutatesRemoteIndex = true;
            break;
        }
        case ActionType::Download:
            ++estimate.get_requests;
            if (!opaque) estimate.head_requests += 2;   // opaque_v1: the header is in the object (spec 01 §5)
            if (action.remote) estimate.planned_body_download_bytes += action.remote->size_bytes;
            else if (action.local) estimate.planned_body_download_bytes += action.local->size_bytes;
            break;
        case ActionType::IndexRemoteOnly:
            ++estimate.remote_index_objects;
            break;
        case ActionType::DeleteRemote:
            ++estimate.delete_requests;
            mutatesRemoteIndex = true;
            break;
        case ActionType::EnsureDirectories:
        case ActionType::DeleteLocal:
            break;
        }
    }

    if (mutatesRemoteIndex) {
        if (opaque) {
            estimate.put_requests += 2;   // manifest v2: one changed segment + the root (spec 03 §3.5)
            ++estimate.head_requests;
        } else {
            ++estimate.put_requests;
            estimate.head_requests += 2;
        }
    }

    // Local versioning's backlog: the uploads and remote deletes above replay their keys' pending versions first.
    for (const auto& action : plan) {
        const auto& file = action.local ? action.local : action.remote;
        if ((action.type != ActionType::Upload && action.type != ActionType::DeleteRemote) || !file || !file->vault_id)
            continue;
        vh::recovery::local::backlog::addPlannedReplays(static_cast<uint32_t>(*file->vault_id), plan, estimate, opaque);
        break;
    }

    return estimate;
}
