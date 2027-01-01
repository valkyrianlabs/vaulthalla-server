#pragma once

#include "diag/Failure.hpp"
#include "sync/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vh::db::query::sync {

class Event {
    using E = vh::sync::model::Event;

public:
    using EventPtr = std::shared_ptr<E>;

    static void create(const EventPtr& event);
    static void upsert(const EventPtr& event);
    static EventPtr getLatest(unsigned int vaultId);
    // Why the last pass of a remote that ended did not succeed; nullopt when it did, or none ended.
    [[nodiscard]] static std::optional<std::string> lastFailure(::vh::vault::model::RemoteRef remote);
    // The last pass of a remote, whether it has ended or not.
    struct LastPass {
        std::string status;                      // as sync_event has it
        std::time_t started_at{};
        std::optional<std::time_t> finished_at;
        std::optional<std::string> error;        // or why it stalled
    };
    [[nodiscard]] static std::optional<LastPass> lastPass(::vh::vault::model::RemoteRef remote);
    // When a remote's last successful pass ended.
    [[nodiscard]] static std::optional<std::time_t> lastSuccess(::vh::vault::model::RemoteRef remote);
    // What somebody else did in the bucket, and what became of it: over the last days, and `held` by the last pass that got to its end.
    struct BucketChanges {
        uint32_t days{};
        uint64_t put_back{}, followed{};
        std::optional<std::time_t> last_at;
        uint64_t held{};
    };
    [[nodiscard]] static BucketChanges bucketChanges(::vh::vault::model::RemoteRef remote,
                                                     std::chrono::days within = std::chrono::days(30));
    // A vault's recorded passes, the newest first, without what each one moved or its conflicts.
    struct Run {
        std::uint64_t id{};
        unsigned int vault_id{};
        std::string run_uuid{};
        std::optional<std::uint64_t> remote_id{};        // none: a local vault, or a remote that is gone
        std::string status{}, trigger{};                 // as sync_event has them
        std::uint64_t retry_attempt{};
        std::time_t started_at{};
        std::optional<std::time_t> ended_at{}, heartbeat_at{};
        std::uint64_t num_ops_total{}, num_failed_ops{}, num_conflicts{}, bytes_up{}, bytes_down{};
        std::optional<std::string> error_code{}, error_message{}, stall_reason{};
        std::optional<diag::Failure> failure{};          // why it failed or stalled, as data; none: it did neither, or is an older one
        std::vector<diag::FailedOperations> failed_operations{};
        std::optional<std::string> remote_name{};        // as `vh vault remote list` has it
        std::optional<std::string> bucket{};             // that it ran against, also when the remote has another one now or is gone
    };
    struct RunsWanted {
        std::optional<std::uint64_t> since{}, until{};   // since <= its start < until (epoch seconds)
        std::optional<std::uint64_t> before_id{};        // older than this one
        std::size_t limit{100};
    };
    static std::vector<Run> runs(unsigned int vaultId, const RunsWanted& wanted);
    [[nodiscard]] static std::optional<Run> run(std::uint64_t id);
    // Of every vault, that were at work between two times (epoch seconds), the newest first.
    [[nodiscard]] static std::vector<Run> runsDuring(std::uint64_t since, std::uint64_t until, std::size_t limit);
    // With what the run did so far (sync::model::Event::soFar), called by the pass's own thread.
    static void heartbeat(const EventPtr& event);
    // Closes every run still open, each at its last heartbeat (or its start), and returns how many. For the start of the server, before
    // anything syncs: one server per database, so whoever ran them is gone. They end as `cancelled` with kServerStopped as stall_reason:
    // that is no error, neither in the counts nor as the last one. What their last heartbeat stored of what they did stays.
    static constexpr std::string_view kServerStopped = "The server stopped during this run.";
    static std::size_t closeInterrupted();
    // The newest run of each bucket in use, where it was cancelled with files to move: how far it got, for who watched it
    // (sync::progress::Registry::restore, at the start).
    struct CutShort {
        ::vh::vault::model::RemoteRef remote;
        std::string run_uuid{}, trigger{};
        std::time_t started_at{}, ended_at{};
        std::string reason{};
        std::uint64_t files_planned{}, bytes_planned{}, files{}, bytes{};
    };
    static std::vector<CutShort> cutShort();

    // Vaults (sync on) whose last kFailingRuns finished passes all ended in error, by id, each with its last error. A pass that is running, or
    // one a budget stopped (stalled, a finding of its own), changes nothing.
    static constexpr unsigned int kFailingRuns = 3;
    struct Failing {
        unsigned int vault_id{};
        std::optional<std::string> error{};   // the last failed pass's
        std::optional<std::time_t> last_at{};
        std::string vault_name{};
        unsigned int runs = kFailingRuns;     // failed since the last one that succeeded
        std::optional<std::time_t> since{};   // the start of the first of these
        std::optional<diag::Failure> failure{};   // the last one's
    };
    static std::vector<Failing> vaultsFailing(std::optional<unsigned int> vaultId = std::nullopt);   // of every vault, or of one
    // Vaults (sync on) with a pass that succeeded, by id.
    static std::vector<unsigned int> vaultsSynced(std::optional<unsigned int> vaultId = std::nullopt);

    // Buckets in use (sync on) whose last kFailingRuns finished passes all stalled, such as at their request limit, by vault. What a vault
    // without a bucket recorded counts as one.
    struct Stalling {
        unsigned int vault_id{};
        std::string vault_name{};
        std::string remote_name{};            // "" when the vault has only one
        std::string reason{};                 // the last one's
        std::optional<std::time_t> last_at{};
        unsigned int runs = kFailingRuns;     // stalled since the last one that ended otherwise
        std::optional<std::time_t> since{};   // the start of the first of these
        std::optional<diag::Failure> failure{};   // the last one's
    };
    static std::vector<Stalling> bucketsStalling(std::optional<unsigned int> vaultId = std::nullopt);

    // Passes that ended in error, since <= end < until, newest first (health::events).
    struct FailedRun {
        std::uint64_t id{};
        std::uint64_t at{};
        unsigned int vault_id{};
        std::string vault_name{};
        std::optional<std::string> error{};
    };
    static std::vector<FailedRun> failedBetween(std::uint64_t since, std::uint64_t until, std::size_t limit);

    static void purgeOld();
};

}
