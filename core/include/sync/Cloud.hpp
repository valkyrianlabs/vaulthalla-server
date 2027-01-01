#pragma once

#include "Local.hpp"
#include "sync/tasks/Delete.hpp"
#include "model/helpers.hpp"
#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"
#include "storage/Over.hpp"
#include "storage/Remote.hpp"
#include "sync/BucketChange.hpp"
#include "sync/Fwd.hpp"
#include "sync/Progress.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Baseline.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Conflict.hpp"
#include "sync/model/Scope.hpp"

#include <chrono>
#include <ctime>
#include <functional>
#include <mutex>
#include <unordered_set>

#include <memory>
#include <optional>
#include <unordered_map>
#include <string>
#include <vector>

namespace vh::sync {
    struct Cloud final : Local {
        std::vector<std::shared_ptr<fs::model::File> > localFiles, s3Files;
        std::unordered_map<std::u8string, std::shared_ptr<fs::model::File> > localMap, s3Map;
        std::unordered_map<std::u8string, std::optional<std::string> > remoteHashMap;
        // The plan's remote changes (uploads, remote deletes) whose operation reported success (Executor::run): what
        // a pass with some failed operations still records in the remote index and the manifest.
        std::vector<model::Action> completedActions;

        // Conflict state for this pass (#187): loaded with the bins, decided by the planner, written by
        // flushConflictState() before anything executes.
        std::unordered_map<uint32_t, model::Baseline> baselines;                       // by file id
        std::unordered_map<uint32_t, db::query::sync::ConflictRecord> openConflicts;    // by file id
        db::query::sync::ConflictPassWrites conflictWrites;

        // Event-driven sync (#96). A scoped pass reconciles only scope->keys from the remote index; a regular pass has
        // no scope. Either way, keys with a pending upstream removal (an applied removal event not yet settled) follow
        // the removal rule instead of being re-uploaded as "local only".
        std::shared_ptr<const model::PassScope> scope;
        std::unordered_set<std::u8string> removedKeys;

        // opaque_v1 (design/encryption/01-provider-blind-storage.md §4.4): sync identity is the file uid. Both maps are
        // keyed by the object key (/o/<uid>); a remote row is bound to the local file with its uid (its path becomes
        // the file's, so the planner compares like with like), and a rename or move is no difference at all. Remote
        // objects no live file names are not files: those of trashed files wait for the trash purge, the rest are
        // orphans (an interrupted write) and are reported, never downloaded or deleted. Keys outside o/ and
        // .vaulthalla/ are foreign: reported (foreign_objects = ignore, the default) or imported once as
        // /Imported/<key> (import).
        bool opaque = false;
        // Another writer is named in the vault's root and the bucket keeps no versions (design/sync/manifest-applier.md,
        // "Content edit/edit across replicas"): a two-sided content change is never decided by the policy (the loser's
        // bytes would be lost); it stays an open conflict, both sides kept, as under `ask`.
        bool askTwoSided = false;
        // The state of a bucket that was ahead of this server is being merged (storage/BucketAhead.hpp): asked about too.
        bool mergingAhead = false;
        // A vault with several buckets (design/storage/several-buckets.md): this server's catalogue is the truth, and the
        // pass only brings its bucket up to it. What the planner found it can't send in this pass:
        struct FillTally {
            uint64_t waiting_for_restore{};   // not on disk, and archived in every bucket that has it
            uint64_t source_unavailable{};    // not on disk, and the bucket that has it can't be read now
            uint64_t missing{};               // not on disk and in no bucket: damage nothing here can repair
            [[nodiscard]] uint64_t total() const { return waiting_for_restore + source_unavailable + missing; }
        } fillTally;
        // Those missing ones, by file id: recorded by planPass() (table file_lost), for whoever has to be told.
        std::unordered_map<uint32_t, db::query::fs::LocalSpace::Lost> lostFiles;

        // What the pass found that somebody else did in the bucket, and what waits because of a rule (bucket-rule.md).
        struct BucketTally {
            uint64_t put_back{};      // objects sent again over a change or a deletion
            uint64_t followed{};      // files added, replaced or removed here
            uint64_t held{};          // files that stay as they are, though the two sides differ
            uint64_t conflicts{};     // of those: they wait for somebody's decision
            uint64_t gone{};          // files both sides had, whose object isn't there
            uint64_t unsent_files{}, unsent_bytes{};   // uploads of files the bucket never had
        } tally;

        // Readable names: what this server remembers of the bucket (db/query/sync/BucketRule.hpp).
        using Rule = db::query::sync::BucketRule;
        std::unordered_map<std::string, std::vector<Rule::Sent>> sentBefore;
        std::unordered_map<std::string, std::string> leftBehind;
        std::vector<Rule::Left> notTaken;                       // by this pass's plan
        std::vector<Rule::Left> oddNames;                       // of the list it took: names no file can have
        std::vector<std::shared_ptr<fs::model::File>> arriving;  // the plan's objects this server has no file for
        std::unordered_map<std::u8string, std::string> hidden;   // objects of files in the trash, and their ETags
        bool preview = false;                                   // the plan is only shown: no request, nothing recorded

        struct OpaqueTally {
            uint64_t orphans{};
            uint64_t foreign_ignored{};
            uint64_t foreign_imported{};
        } opaqueTally;

        // Installed by the event service: the vault's keys with an applied, unsettled removal event.
        using PendingRemovalsProvider = std::function<std::unordered_set<std::u8string>(uint32_t vaultId)>;
        static void setPendingRemovalsProvider(PendingRemovalsProvider provider);

        // Also installed by the event service (all optional):
        //   baselineNeeded  an adopted bucket's subscription waits for one full listing: list even with an index
        //   baselineListed  that listing finished (its start time supersedes older events)
        //   indexFresh      an active subscription keeps the index fresh: skip the stale-index stall
        struct EventHooks {
            std::function<bool(uint32_t vaultId)> baselineNeeded;
            std::function<void(uint32_t vaultId, std::time_t listStartedAt)> baselineListed;
            std::function<bool(uint32_t vaultId, std::chrono::seconds maxAge)> indexFresh;
        };
        static void setEventHooks(EventHooks hooks);

        // A scoped pass destroyed without running (dropped by the pool) still releases the lease runScoped() took and
        // reports failure, so its inbox rows are retried instead of waiting forever.
        ~Cloud() override;
        void adoptPassLease() { passLeaseAdopted_ = true; }

        explicit Cloud(const std::shared_ptr<storage::Engine> &engine) : Local(engine) {
        }

        // The pass of one of the vault's remotes; without one, of its only remote.
        Cloud(const std::shared_ptr<storage::Engine> &engine, const storage::Remote &remote) : Local(engine) {
            remote_ = &remote;
        }

        Cloud(const std::shared_ptr<storage::Engine> &engine, std::shared_ptr<const model::PassScope> passScope)
            : Local(engine), scope(std::move(passScope)) {
        }

        [[nodiscard]] bool requeueAfterRun() const override { return scope == nullptr; }

        // What this pass shows of itself (sync/Progress.hpp).
        progress::Pass live;

        // A long upload keeps the event's heartbeat going for as long as bytes move; without one the pass looks stuck. With it goes
        // what the pass did so far, so many small files beat as well. And what is finished by then is recorded, when files wait
        // for that to leave this server's disk.
        void whileWaiting() override;
        void betweenOperations() override;
        static constexpr std::chrono::seconds kBeat{10};
        static void setBeatForTesting(std::optional<std::chrono::milliseconds> after);
        // How long into the uploads that first happens, and then each time twice as long after the last, up to an hour.
        static constexpr std::chrono::minutes kFirstRecording{5};
        static void setFirstRecordingForTesting(std::optional<std::chrono::milliseconds> after);

    private:
        bool passLeaseAdopted_ = false;
        bool listed_ = false;
        std::unordered_map<const fs::model::File *, std::size_t> shownFiles_;   // of the plan, by the file they move
        void showPlan(const std::vector<model::Action> &plan);
        [[nodiscard]] progress::Pass::Transfer shown(const fs::model::File &file) const;
        void showEnd() const;
        void beat(std::chrono::milliseconds after);   // unless one was tried that short a time ago
        uint64_t relayedBytes_{};   // fetched from other buckets by this pass
        std::optional<std::chrono::steady_clock::time_point> lastBeat_{};   // tried by beat()

        // The uploads of this pass that are through, told by their tasks, and those of them whose index rows are written and
        // published before the pass ends (recordFinished()): it may go on for hours, and until then no file it sent may be
        // taken for one the bucket has (vault/LocalSpace.hpp).
        struct Sent {
            std::mutex mutex;
            std::vector<std::shared_ptr<fs::model::File>> files;
        };
        std::shared_ptr<Sent> sent_;
        std::unordered_set<const fs::model::File *> recorded_;
        bucket_change::Event bucketEvent_;
        [[nodiscard]] bucket_change::Event eventOf(const std::vector<model::Action> &plan) const;
        std::chrono::milliseconds recordEvery_{};
        std::chrono::steady_clock::time_point nextRecording_{};
        uint64_t plannedPuts_{}, plannedHeads_{};   // of the pass's budget: a multipart upload has its own
        void beginRecording(const std::vector<model::Action> &plan, const model::S3CostEstimate &planned);
        void recordFinished();
        [[nodiscard]] std::vector<model::Action> unrecorded(const std::vector<model::Action> &actions) const;
        uint64_t relayed_{};
        std::size_t lastPlanned_{};  // actions of the last plan
        bool ran_ = false;

    public:

        // ##########################################
        // ########### FSTask Overrides #############
        // ##########################################

        void operator()() override;
        // A scoped pass's on_finish, after finishRun() (never throws).
        void reportScopedFinish() noexcept;

        // ##########################################
        // ############# Sync Operations ############
        // ##########################################

        void sync();

        void initBins();
        void initScopedBins();
        // The bins of a plan that is only shown: from the recorded index, without a request.
        void initPreviewBins();
        // The live files beside s3Map, keyed as the vault's layout asks, and the conflict state.
        void loadLocalBins();
        // removedKeys from the pending-removals provider (and the scope's own removals).
        void loadRemovedKeys();
        // opaque_v1: re-keys localMap and s3Map by object key and binds remote rows to their files (see `opaque`).
        void keyByObjectUid();
        // opaque_v1 rows a full listing left without a generation, for objects proven to be a file's current content: the
        // index says so again, and the manifest published next names them. Without that nothing but this server's own
        // database could tell which content an object holds.
        void regainGenerations();
        // Uploads from just before the server went away (Baseline::after_index): the bucket is asked for each, and what it has goes
        // into the index. Without that they read as deleted there by somebody, and under object keys were all sent again.
        void learnUnindexed();
        // Every other layout: takes the objects of files in the trash off s3Map.
        void hideTrashed();
        // Says once what an upgraded mirror is about to send for the first time (RemotePolicy::tell_unsent).
        void tellUnsent();
        // Readable names: whether the bucket is to be listed now (RemotePolicy::list_every).
        [[nodiscard]] bool listingDue(uint64_t objects, bool keptFresh) const;
        static constexpr uint64_t kListedHourlyUpTo = 100'000;
        // Without a setting of its own.
        [[nodiscard]] static std::chrono::seconds listedEvery(uint64_t objects) {
            return objects > kListedHourlyUpTo ? std::chrono::hours(24) : std::chrono::hours(1);
        }
        // Readable names: whether this is the bucket the vault knew. Vaulthalla's own index went together with files it had:
        // the vault stops syncing with it, which SyncStalled says. Without an answer nothing is removed here (`plan`).
        void requireSameBucket(std::vector<model::Action> &plan);
        // An encrypted bucket that lacks the vault's manifest root: the same question. It is listed, as only that tells what went with
        // the root. Files it had are missing: the vault stops syncing with it. They are all there, or it starts over: the root is
        // written again, with the list to go by. Throws SyncStalled where that can't be told.
        [[nodiscard]] storage::Remote::OpaqueListing lookAtEncryptedBucket(bool startsOver);
        // A bucket that was stopped stays so until somebody decides: throws SyncStalled.
        void requireNotStopped() const;
        // Takes back what a killed server was still uploading to the bucket (storage/OpenUploads.hpp). Never ends the pass.
        void clearUnfinishedUploads();
        // It isn't the vault's any more, with `gone` files that were there. Those it had alone are recorded as lost, for whoever
        // decides what to do about it, and the vault stops syncing with it (SyncStalled).
        [[noreturn]] void stopSyncing(uint64_t gone, const std::vector<std::shared_ptr<fs::model::File>> &files,
                                      const std::function<bool(const fs::model::File &)> &there);
        // opaque_v1: foreign keys of a listing or an event scope, reported or imported (see `opaque`).
        void handleForeignObjects(const std::vector<std::string>& keys);

        void clearBins();

        // ##########################################
        // ########### File Operations #############
        // ##########################################

        void upload(const model::Action &action);
        // Readable names: a Download, IndexRemoteOnly or DeleteLocal of the plan (sync/BucketChange.hpp).
        void follow(const model::Action &action);
        // What each of the two hands on: what the bucket had under the name, and the change to follow.
        [[nodiscard]] std::optional<storage::Over> over(const fs::model::File &file,
                                                                     const std::shared_ptr<fs::model::File> &there) const;
        [[nodiscard]] bucket_change::Change changeOf(const model::Action &action) const;
        // What the last plan found that somebody else did to files of this vault: one event, whatever becomes of each file.
        [[nodiscard]] const bucket_change::Event &bucketEvent() const { return bucketEvent_; }

        // The upload of a file that is not on disk, from another bucket, done before it returns (one at a time). Throws
        // RequestBudgetExceeded once the pass has downloaded what its budget allows.
        void relay(const std::shared_ptr<fs::model::File> &file);

        void download(const std::shared_ptr<fs::model::File> &file, bool freeAfterDownload = false);

        void indexRemoteOnly(const std::shared_ptr<fs::model::File> &file);

        void remove(const std::shared_ptr<fs::model::File> &file,
                    const tasks::Delete::Type &type = tasks::Delete::Type::PURGE);

        // ##########################################
        // ############ Internal Helpers ############
        // ##########################################

        std::shared_ptr<storage::CloudEngine> cloudEngine() const;
        // The bucket this pass works with.
        [[nodiscard]] const storage::Remote &remote() const;

        std::vector<model::EntryKey> allKeysSorted() const;

        void ensureDirectoriesFromRemote();

        // ##########################################
        // ########### Conflict Handling ############
        // ##########################################

        [[nodiscard]] static bool hasPotentialConflict(const std::shared_ptr<fs::model::File> &local,
                                                       const std::shared_ptr<fs::model::File> &upstream,
                                                       bool upstream_decryption_failure);

        std::shared_ptr<model::Conflict> maybeBuildConflict(const std::shared_ptr<fs::model::File> &local,
                                                            const std::shared_ptr<fs::model::File> &upstream) const;

        // Both sides changed since they last agreed, whatever their sizes and hashes say.
        [[nodiscard]] std::shared_ptr<model::Conflict> conflictBetween(const std::shared_ptr<fs::model::File> &local,
                                                                       const std::shared_ptr<fs::model::File> &upstream) const;
        // Records the conflict on the event; an unresolved one is queued for its single open row (or left alone
        // when that row already describes both sides), an auto-resolved one closes the file's open row.
        // True when it stays unresolved (nothing is planned for the file).
        bool handleConflict(const std::shared_ptr<model::Conflict> &c);

        void loadConflictState();
        void flushConflictState();
        // Planner::build followed by flushConflictState(): what one pass plans and records.
        std::vector<model::Action> planPass(model::S3CostEstimate *planningNotes = nullptr);

        [[nodiscard]] const model::Baseline *baselineFor(uint32_t fileId) const;
        [[nodiscard]] bool hasOpenConflict(uint32_t fileId) const;
        // Both sides agree: refresh the file's baseline if it moved and close an open conflict as converged.
        void noteInSync(const fs::model::File &local, const fs::model::File &remote);
        void closeOpenConflict(uint32_t fileId, const std::string &resolution);

        // ##########################################
        // ########### Static Helpers ###############
        // ##########################################

        static uintmax_t computeReqFreeSpaceForDownload(const std::vector<std::shared_ptr<fs::model::File> > &files);

        static std::vector<std::shared_ptr<fs::model::File> > uMap2Vector(
            std::unordered_map<std::u8string, std::shared_ptr<fs::model::File> > &map);

        static std::unordered_map<std::u8string, std::shared_ptr<fs::model::File> > intersect(
            const std::unordered_map<std::u8string, std::shared_ptr<fs::model::File> > &a,
            const std::unordered_map<std::u8string, std::shared_ptr<fs::model::File> > &b);
    };
}
