#pragma once

#include "sync/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <ctime>
#include <optional>
#include <string>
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
    static std::vector<EventPtr> getEvents(unsigned int vaultId, unsigned int limit, unsigned int offset);
    static std::vector<EventPtr> getEvents(unsigned int vaultId);
    static void heartbeat(const EventPtr& event);

    // Vaults (sync on) whose last kFailingRuns finished passes all ended in error, by id, each with its last error. A pass that is running, or
    // one a budget stopped (stalled, a finding of its own), changes nothing.
    static constexpr unsigned int kFailingRuns = 3;
    struct Failing {
        unsigned int vault_id{};
        std::optional<std::string> error{};   // the last failed pass's
        std::optional<std::time_t> last_at{};
    };
    static std::vector<Failing> vaultsFailing();

    // Passes that ended in error, since <= end < until, newest first (health::events).
    struct FailedRun {
        std::uint64_t at{};
        unsigned int vault_id{};
        std::string vault_name{};
        std::optional<std::string> error{};
    };
    static std::vector<FailedRun> failedBetween(std::uint64_t since, std::uint64_t until, std::size_t limit);

    static void purgeOld();
};

}
