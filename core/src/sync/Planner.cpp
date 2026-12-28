#include "sync/Planner.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/helpers.hpp"
#include "sync/model/Conflict.hpp"
#include "sync/model/Baseline.hpp"
#include "db/Transactions.hpp"
#include "db/encoding/u8.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "fs/model/Directory.hpp"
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
#include "storage/s3/ETagProof.hpp"
#include "trash/Room.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/Remote.hpp"
#include "fs/model/Path.hpp"

#include <algorithm>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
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
        const auto* base = ctx->baselineFor(L->id);
        const bool had = base && base->remote_etag && !localChangedSince(*L, *base);
        if (had) ++damaged;
        if (had && (onDisk || elsewhere == Elsewhere::Readable)) ++ctx->tally.put_back;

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

// An encrypted bucket that only this server writes to: nobody can edit an object there by hand. It holds this server's files,
// each in its present content. What is missing or can't be the file's is damage: the copy here goes up again.
void planAsServer(const std::shared_ptr<Cloud>& ctx, std::vector<Action>& plan, const EntryKey& k,
                  const std::shared_ptr<File>& L, const std::shared_ptr<File>& R) {
    const auto* base = ctx->baselineFor(L->id);
    if (R && !(base && base->publishing() && !remoteChangedSince(*R, *base))) {
        const bool said = ctx->scope && ctx->scope->changed.contains(k.rel);   // somebody else wrote it, whatever the row shows
        const bool sameHash = L->content_hash && R->content_hash && *L->content_hash == *R->content_hash;
        const bool same = sameOpaqueGeneration(*L, *R) || holdsGeneration(*L, *R, base) || *L == *R || sameHash;
        // After a notification only its ETag tells whether it is still the object both sides last agreed on.
        const bool sameObject = base && base->remote_etag && R->remote_etag && !remoteChangedSince(*R, *base);
        if (same && (!said || sameObject)) {
            if (ctx->hasOpenConflict(L->id)) ctx->closeOpenConflict(L->id, "superseded");
            ctx->noteInSync(*L, *R);
            return;
        }
        if (base && (said || remoteChangedSince(*R, *base))) ++ctx->tally.put_back;
    } else if (!R && base && base->remote_etag && !localChangedSince(*L, *base)) {
        ++ctx->tally.put_back;
    }
    if (!R && !base) {
        ++ctx->tally.unsent_files;
        ctx->tally.unsent_bytes += L->size_bytes;
    }
    if (ctx->hasOpenConflict(L->id)) ctx->closeOpenConflict(L->id, R ? "kept_local" : "superseded");
    plan.push_back({ActionType::Upload, k, L, R});
}

// Objects that have their files' names, so that somebody can work in the bucket directly. One rule
// (.claude/context/bucket-rule.md): what changed on one side since both last agreed (the baseline), the other side follows;
// where both changed, the conflict setting decides.
class ReadablePlan {
public:
    ReadablePlan(const std::shared_ptr<Cloud>& ctx, const RemotePolicy& policy, S3CostEstimate* notes)
        : ctx_(ctx), engine_(ctx->cloudEngine()), policy_(policy), notes_(notes), setting_(policy.conflict_policy),
          cache_(policy.strategy == RemotePolicy::Strategy::Cache) {
        for (const auto& [key, L] : ctx->localMap)
            if (const auto* base = L ? ctx->baselineFor(L->id) : nullptr; base && base->object_key && *base->object_key != text(key))
                renamed_.emplace(*base->object_key, L->id);
    }

    void add(const EntryKey& k, const std::shared_ptr<File>& L, const std::shared_ptr<File>& R) {
        if (L && R) both(k, L, R);
        else if (L) onlyHere(k, L);
        else if (R) onlyThere(k, R);
    }

    std::vector<Action> finish() && {
        fit();
        return std::move(plan_);
    }

private:
    using Setting = RemotePolicy::ConflictPolicy;
    using Why = Cloud::Rule::Why;

    static std::string text(const std::u8string& key) { return vh::db::encoding::to_utf8_string(key); }
    static bool sameETag(const std::string& a, const std::string& b) {
        namespace etag = vh::storage::s3::etag;
        return !a.empty() && !b.empty() && etag::unquoted(a) == etag::unquoted(b);
    }

    [[nodiscard]] const Cloud::Rule::Sent* sentAs(const EntryKey& k, const std::string_view hash) const {
        const auto it = ctx_->sentBefore.find(text(k.rel));
        if (it == ctx_->sentBefore.end()) return nullptr;
        const auto found = std::ranges::find(it->second, hash, &Cloud::Rule::Sent::content_hash);
        return found == it->second.end() ? nullptr : &*found;
    }
    // The upload of this server's that the object is: one that was cut off, given up or not recorded any more.
    [[nodiscard]] const Cloud::Rule::Sent* ownUpload(const EntryKey& k, const File& R) const {
        const auto it = ctx_->sentBefore.find(text(k.rel));
        if (it == ctx_->sentBefore.end()) return nullptr;
        for (const auto& s : it->second) {
            if (s.content_hash == Cloud::Rule::kPublished || s.content_hash == Cloud::Rule::kRemoved) continue;
            if (R.remote_etag ? sameETag(s.etag, *R.remote_etag) : R.content_hash && *R.content_hash == s.content_hash) return &s;
        }
        if (ctx_->preview || !R.remote_etag) return nullptr;
        // Where an ETag is no checksum the object still says what was sent.
        const auto head = ctx_->remote().headObjectKeyStrict(text(k.rel));
        if (!head || !sameETag(head->etag, *R.remote_etag) || !head->content_hash) return nullptr;
        for (const auto& s : it->second)
            if (s.content_hash == *head->content_hash) return &s;
        return nullptr;
    }

    // An ETag names the object; a hash is only what its metadata says, which an editor may have carried over.
    [[nodiscard]] static bool objectChanged(const File& R, const Baseline& base) {
        if (R.remote_etag && base.remote_etag) return !sameETag(*R.remote_etag, *base.remote_etag);
        return remoteChangedSince(R, base);
    }
    [[nodiscard]] static bool sameSize(const File& L, const File& R) {
        return R.size_bytes == L.size_bytes || R.size_bytes == vh::vault::content::sealedSizeOf(L.size_bytes, L.encryption_iv);
    }
    // Whether the object is the content here, by its checksum; nullopt: that can't be told.
    [[nodiscard]] std::optional<bool> holds(const File& L, const File& R) const {
        if (ctx_->preview || !R.remote_etag || !engine_->onDisk(std::make_shared<File>(L))) return std::nullopt;
        try {
            return engine_->holdsObject(L, *R.remote_etag);
        } catch (const std::exception& e) {
            vh::log::Registry::sync()->debug("[SyncPlanner] {} was not compared: {}", vh::log::file(L.id, L.path), e.what());
            return std::nullopt;
        }
    }

    void inSync(const File& L, const File& R) { ctx_->noteInSync(L, R); }

    void send(const EntryKey& k, const std::shared_ptr<File>& L, const std::shared_ptr<File>& R, const char* closes,
              const bool overrules = false, const bool changedHere = false) {
        if (L->size_bytes && !engine_->onDisk(L)) {
            // Nothing here to send (a cache's record, or a freed file).
            if (R) take(k, L, R);
            else {
                ++ctx_->fillTally.missing;
                ctx_->lostFiles.emplace(L->id, vh::db::query::fs::LocalSpace::Lost::Missing);
            }
            return;
        }
        if (ctx_->hasOpenConflict(L->id)) ctx_->closeOpenConflict(L->id, closes);
        plan_.push_back({.type = ActionType::Upload, .key = k, .local = L, .remote = R, .overrules = overrules,
                         .changed_here = changedHere});
        if (const auto* base = ctx_->baselineFor(L->id); !base && !R) {
            ++ctx_->tally.unsent_files;
            ctx_->tally.unsent_bytes += L->size_bytes;
        } else if (base && base->object_key && *base->object_key != text(k.rel)) {
            // Renamed since: what is under the old name goes once the new one is there, unless somebody changed it.
            const EntryKey old{vh::fs::model::makeAbsolute(*base->object_key).u8string()};
            const auto was = ctx_->s3Map.find(old.rel);
            if (was != ctx_->s3Map.end() && was->second && !ctx_->localMap.contains(old.rel) && !objectChanged(*was->second, *base))
                plan_.push_back({.type = ActionType::DeleteRemote, .key = old, .local = nullptr, .remote = was->second,
                                 .after_upload_of = L->id});
        }
    }

    void leave(const EntryKey& k, const std::shared_ptr<File>& L, const File& R, const Why why) {
        ctx_->notTaken.push_back({.key = text(k.rel), .why = why, .bytes = R.size_bytes});
        if (L) ++ctx_->tally.held;
    }

    void take(const EntryKey& k, const std::shared_ptr<File>& L, const std::shared_ptr<File>& R, const bool changedHere = false) {
        // A cache keeps no content of a file nobody opened here.
        const bool recordOnly = cache_ && (!L || (L->size_bytes && !engine_->onDisk(L)));
        if (!recordOnly && skippedAsArchived(ctx_, R, notes_)) return leave(k, L, *R, Why::Archived);
        if (L && ctx_->hasOpenConflict(L->id)) ctx_->closeOpenConflict(L->id, "kept_remote");
        plan_.push_back({.type = recordOnly ? ActionType::IndexRemoteOnly : ActionType::Download, .key = k, .local = L, .remote = R,
                         .freeAfterDownload = recordOnly, .changed_here = changedHere});
        ++ctx_->tally.followed;
    }

    void onlyHere(const EntryKey& k, const std::shared_ptr<File>& L) {
        const auto* base = ctx_->baselineFor(L->id);
        // The remote side of an open conflict went away: there is nothing left to decide between.
        if (ctx_->hasOpenConflict(L->id)) ctx_->closeOpenConflict(L->id, "superseded");
        // Never there, or not under this name: that it isn't there says nothing.
        if (!base || !base->object_key || *base->object_key != text(k.rel)) return send(k, L, nullptr, "superseded");

        ++ctx_->tally.gone;
        const bool changed = localChangedSince(*L, *base);
        if (sentAs(k, Cloud::Rule::kRemoved) ? changed : changed ? setting_ != Setting::KeepRemote : setting_ == Setting::KeepLocal) {
            ++ctx_->tally.put_back;
            return send(k, L, nullptr, "superseded");
        }
        plan_.push_back({.type = ActionType::DeleteLocal, .key = k, .local = L, .remote = nullptr, .changed_here = changed});
        ++ctx_->tally.followed;
    }

    void onlyThere(const EntryKey& k, const std::shared_ptr<File>& R) {
        const auto key = text(k.rel);
        const auto former = renamed_.find(key);
        if (former != renamed_.end()) return;   // send() above, or a later pass when the new name isn't there yet
        const auto left = ctx_->leftBehind.find(key);
        const bool leftHere = left != ctx_->leftBehind.end() && (!R->remote_etag || left->second.empty() ||
                                                                 sameETag(left->second, *R->remote_etag));
        // This server put it there and has no file for it any more: it was renamed or deleted while that was under way.
        if (leftHere || ownUpload(k, *R)) {
            plan_.push_back({ActionType::DeleteRemote, k, nullptr, R});
            return;
        }
        if (key.ends_with('/') && R->size_bytes == 0) return;   // how some programs mark a folder
        if (!canBeAFile(k)) return leave(k, nullptr, *R, Why::Name);
        take(k, nullptr, R);
    }

    void both(const EntryKey& k, const std::shared_ptr<File>& L, const std::shared_ptr<File>& R) {
        const auto* base = ctx_->baselineFor(L->id);
        const bool sameHash = L->content_hash && R->content_hash && *L->content_hash == *R->content_hash;
        // An interrupted backlog replay (recovery/local/Backlog): the object is an earlier content of this very file.
        if (base && base->publishing() && !remoteChangedSince(*R, *base)) return send(k, L, R, "kept_local");
        // Renamed onto a name that has an object: what both sides agreed on is another one.
        if (base && base->object_key && *base->object_key != text(k.rel)) base = nullptr;

        const bool here = base && localChangedSince(*L, *base);
        // After a notification a row without a comparable ETag says nothing: the object did change.
        const bool said = ctx_->scope && ctx_->scope->changed.contains(k.rel) &&
                          !(base && base->remote_etag && R->remote_etag);
        const bool there = base && (said || objectChanged(*R, *base));
        if (base && !here && !there) return inSync(*L, *R);
        if (base && here && !there) return send(k, L, R, "superseded");
        // The row this server's own upload wrote, or an object that says it is this content.
        if (sameHash && !said && (!base || !R->remote_etag || !base->remote_etag)) return inSync(*L, *R);

        const auto same = sameSize(*L, *R) ? holds(*L, *R) : std::optional(false);
        if (same.value_or(false)) return inSync(*L, *R);
        if (const auto* own = ownUpload(k, *R))
            return own->content_hash == L->content_hash.value_or("") ? inSync(*L, *R) : send(k, L, R, "kept_local");
        // This server put it there itself, later than its restored database knows.
        const auto* published = sentAs(k, Cloud::Rule::kPublished);
        if (published && R->remote_etag && sameETag(published->etag, *R->remote_etag) && !here) return take(k, L, R);
        if (!base && !same) return inSync(*L, *R);   // never compared, as large, and nothing to tell them apart by: agreed

        if (base && !here) {
            if (setting_ != Setting::KeepLocal) return take(k, L, R);
            ++ctx_->tally.put_back;
            return send(k, L, R, "kept_local", true);
        }
        const auto conflict = ctx_->conflictBetween(L, R);
        if (ctx_->handleConflict(conflict)) {   // recorded once; the file waits for somebody's decision
            ++ctx_->tally.held;
            ++ctx_->tally.conflicts;
        } else if (conflict->resolution == Conflict::Resolution::KEPT_LOCAL) {
            if (base) ++ctx_->tally.put_back;
            send(k, L, R, "kept_local", true, true);
        } else {
            take(k, L, R, true);
        }
    }

    // Whether a file here can have the object's name. S3 names are any text, and a name may be both a file and a folder there.
    [[nodiscard]] bool canBeAFile(const EntryKey& k) const {
        const std::filesystem::path path(k.rel);
        const auto key = text(k.rel);
        if (key.ends_with('/') || key.find('\0') != std::string::npos || key.find("//") != std::string::npos ||
            !vh::db::encoding::isUtf8(key))
            return false;
        for (const auto& part : path.relative_path())
            if (part == "." || part == ".." || part.native().size() > 255) return false;
        for (auto up = path.parent_path(); up.has_relative_path(); up = up.parent_path())
            if (const auto at = up.u8string(); ctx_->localMap.contains(at) || ctx_->s3Map.contains(at)) return false;
        if (!folders_) {
            folders_.emplace();
            if (vh::db::Transactions::dbPool_)   // (no database: a unit test)
                if (const auto root = vh::db::query::fs::Directory::getDirectoryIdByPath(engine_->vault->id, "/"))
                    for (const auto& d : vh::db::query::fs::Directory::listDirectoriesInDir(*root, true)) folders_->insert(d->path.u8string());
        }
        return !folders_->contains(k.rel);
    }

    // What the disk, the vault's quota and the pass's request budget take now, the small ones first; the rest is listed.
    void fit() {
        std::vector<std::size_t> downloads;
        uint64_t total = 0;
        for (std::size_t i = 0; i < plan_.size(); ++i)
            if (plan_[i].type == ActionType::Download) {
                downloads.push_back(i);
                total += plan_[i].remote->size_bytes;
            }
        if (downloads.empty()) return;
        std::ranges::stable_sort(downloads, {}, [&](const std::size_t i) { return plan_[i].remote->size_bytes; });
        const auto& budget = policy_.s3_request_budget;
        const auto used = ctx_->remote().s3RequestMetrics();
        const auto rest = [](const std::optional<uint64_t>& limit, const uint64_t spent) {
            return !limit ? std::numeric_limits<uint64_t>::max() : *limit > spent ? *limit - spent : 0;
        };
        auto requests = std::min(rest(budget.max_get_requests, used.get_requests),
                                 rest(budget.max_head_requests, used.head_requests) / 2);
        auto bytes = rest(budget.max_downloaded_bytes, used.downloaded_bytes);
        uint64_t room = vh::trash::whyNoRoomForSync(*engine_).empty() ? vh::trash::roomFor(*engine_, total) : 0;
        std::unordered_set<std::size_t> left;
        for (const auto i : downloads) {
            const auto size = plan_[i].remote->size_bytes;
            const auto why = size > room ? std::optional(Why::NoSpace)
                             : size > bytes || !requests ? std::optional(Why::Budget) : std::nullopt;
            if (why) {
                leave(plan_[i].key, plan_[i].local, *plan_[i].remote, *why);
                --ctx_->tally.followed;
                left.insert(i);
                continue;
            }
            room -= size;
            bytes -= size;
            --requests;
        }
        if (left.empty()) return;
        std::vector<Action> kept;
        kept.reserve(plan_.size() - left.size());
        for (std::size_t i = 0; i < plan_.size(); ++i)
            if (!left.contains(i)) kept.push_back(std::move(plan_[i]));
        plan_ = std::move(kept);
    }

    const std::shared_ptr<Cloud>& ctx_;
    std::shared_ptr<vh::storage::CloudEngine> engine_;
    const RemotePolicy& policy_;
    S3CostEstimate* notes_;
    Setting setting_;
    bool cache_;
    std::unordered_map<std::string, uint32_t> renamed_;   // by the object's name before
    mutable std::optional<std::unordered_set<std::u8string>> folders_;
    std::vector<Action> plan_{{ActionType::EnsureDirectories, {.rel = u8""}, nullptr, nullptr}};
};

}

std::vector<Action> Planner::build(
    const std::shared_ptr<Cloud>& ctx,
    const std::shared_ptr<RemotePolicy>& policy,
    S3CostEstimate* planningNotes)
{
    if (const auto engine = ctx->cloudEngine(); engine && engine->remotes().size() > 1)
        return planForOneOfSeveral(ctx, planningNotes);

    std::vector<Action> plan;
    ctx->tally = {};
    ctx->notTaken.clear();
    ctx->fillTally = {};
    ctx->lostFiles.clear();

    std::optional<ReadablePlan> readable;
    if (!ctx->opaque) readable.emplace(ctx, *policy, planningNotes);
    // opaque_v1: this server decides, unless another one publishes to the bucket too (design/sync/manifest-applier.md): what
    // that one changed comes here through the manifest, and its content through the branches below. So does what this server
    // wrote itself before it was restored from an older backup (storage/BucketAhead.hpp): no damage, but the newer state.
    const bool alone = ctx->opaque && !ctx->mergingAhead && (policy->soleWriter() || !ctx->remote().manifestNamesOtherWriters());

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

        if (readable) {
            readable->add(k, L, R);
            continue;
        }
        if (alone) {
            if (L) planAsServer(ctx, plan, k, L, R);   // an object no file names isn't touched (Cloud::keyByObjectUid)
            continue;
        }

        if (L && !R) {
            // The remote side of an open conflict went away: there is nothing left to decide between.
            if (ctx->hasOpenConflict(L->id)) ctx->closeOpenConflict(L->id, "superseded");
            // The provider said the object was removed (#96). A listing can't tell a deletion from an absence, an
            // event can: a local copy nobody changed since both sides last agreed follows the deletion; one that
            // changed (or never synced) is kept and uploaded again, as before.
            if (ctx->removedKeys.contains(k.rel)) {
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

    if (readable) {
        plan = std::move(*readable).finish();
        ctx->arriving.clear();
        for (const auto& a : plan)
            if (!a.local && (a.type == ActionType::Download || a.type == ActionType::IndexRemoteOnly)) ctx->arriving.push_back(a.remote);
    }
    if (ctx->fillTally.missing)
        log::Registry::sync()->error("[SyncPlanner] Vault {}: {} file(s) are neither on this server's disk nor in the bucket "
                                     "any more; nothing is sent, fetched or deleted for them (vh fs keep show <vault> / lists them)",
                                     ctx->vaultId(), ctx->fillTally.missing);
    return plan;
}

S3CostEstimate Planner::estimateS3Cost(const std::vector<Action>& plan, const bool opaque,
                                      const storage::CloudEngine* engine) {
    S3CostEstimate estimate;
    bool mutatesRemoteIndex = false;
    auto asksFirst = [&, known = std::optional<bool>{}]() mutable {
        if (!known)
            known = engine && engine->vault && engine->vault->id &&
                    !vl::vaultfmt::manifest::sendsPreconditions(
                        vh::db::query::vault::BucketCapability::get(engine->onlyRemote().ref()).capability);
        return *known;
    };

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
            // Readable names: a look at what an upload takes the place of, but where the bucket checks it (storage::Over).
            if (!opaque && (action.remote || (action.local && action.local->size_bytes >= storage::s3::Controller::MIN_PART_SIZE) ||
                            asksFirst()))
                ++estimate.head_requests;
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
            if (!opaque) ++estimate.head_requests;   // whether it is still the one that is meant
            mutatesRemoteIndex = true;
            break;
        case ActionType::DeleteLocal:
            if (!opaque) ++estimate.head_requests;   // whether the object is gone
            break;
        case ActionType::EnsureDirectories:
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
