#pragma once

#include "concurrency/AsyncService.hpp"
#include "db/query/fs/ChangeLog.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

// The opaque copies' publisher service (#554 slice E2; .claude/context/opaque-mirror.md "The publisher service"),
// runtime service "OpaqueCopyPublisher" on the key-owning core: after a vault with accepted opaque copies changes, its
// opaque chain takes a new generation and each copy is brought to it (Publisher.hpp), without anyone running
// `vh mirror opaque sync`.
//
//  - Woken by the filesystem change journal: every sequencing pass that numbers changes of a vault with copies reaches
//    noteSequenced (db::query::fs::ChangeLog::setObserver, set while this server has accepted copies; the ws change
//    push sequences while it is set). No polling of its own: the loop sleeps until the next thing is due, and reads
//    the accepted rows again every `refresh` (and when an offer is accepted, linksChanged).
//  - Debounced like sync::Controller's writes: a change makes the vault due `quiet` after it, later changes move that
//    up to `max_delay` after the first, so a burst is one publish.
//  - One chain publish per vault at a time; one delivery per link at a time; a link's delivery waits while its vault's
//    chain publishes. Links are delivered independently (each on its own transfer thread), so a slow or down server
//    holds back no other.
//  - Failures (Publisher.hpp's reasons): a retried reason (behind) is tried again after an exponential backoff from
//    `backoff_base`, doubling to `backoff_cap`, less up to a quarter by jitter, never before a busy host's Retry-After;
//    content_changed publishes the chain again after `quiet` for the first `prompt_retries` in a row, then backs off; a
//    reason that needs a person (failed) stops that link until a manual sync. A success resets the count.
//  - The count and the next attempt are kept on the link's row (opaque_link_publish.attempts, next_attempt_at,
//    migration 188), so the status shows them. On start every vault with copies publishes its chain and every copy
//    that is behind (or was publishing) is delivered, without a change being needed; a busy host's Retry-After holds.
//  - A link coming up (peer::LinkService::setLinkUpObserver, set with the journal's observer; the one link-up hook)
//    first runs replay detection (publisher::check, slice F) for each copy on that server, before any of them is
//    delivered: a copy whose host rolled back or diverged is failed (needs a person) and gets nothing. Then each copy
//    behind for a transport reason (peer_link_down, host_unreachable) is retried at once: its count is kept, and it
//    gets at most one such retry until a scheduled attempt has run, so a flapping link does not spin. Every delivery
//    checks the host's chain again before it sends anything (Publisher.hpp).
//  - A manual sync (syncNow) runs through the service: never alongside another publish of the link, a failed link
//    included, backoff skipped (a busy host's Retry-After still holds).
//
// Injected: the backend (the database and the publisher; tests use a fake), the clock (seconds), a random source in
// [0, 1) for jitter, and the runner that runs a job (the daemon: a peer::Transfers thread; tests: inline or queued).
namespace vh::mirror::opaque {

// An accepted copy as the service schedules it (the core's linked row and its publish state).
struct PublishLink {
    uint32_t link_id{};
    uint32_t vault_id{};
    uint32_t peer_id{};
    std::string state{"never"};          // never | publishing | current | behind | failed
    std::optional<std::string> reason{};
    std::optional<uint64_t> head{};      // the generation the copy holds
    uint32_t attempts{};
    std::optional<std::time_t> not_before{};
};

// What one delivery ended in.
struct PublishDelivered {
    std::string state{};
    std::optional<std::string> reason{};
    std::optional<std::time_t> not_before{};
    std::optional<uint64_t> head{}, chain_head{};
};

// What one chain publish ended in.
struct PublishChain {
    std::optional<uint64_t> head{};
    bool fresh{false};
    std::optional<std::string> refused{};   // recorded on the vault's links by the backend
};

class PublishBackend {
public:
    virtual ~PublishBackend() = default;
    // Every accepted copy on this server's core side.
    virtual std::vector<PublishLink> links() = 0;
    // The vault's chain (a refusal is recorded on its links that are not being delivered).
    virtual PublishChain publishChain(uint32_t vaultId, std::time_t now) = 0;
    virtual PublishDelivered deliver(uint32_t linkId, std::time_t now) = 0;
    // Replay detection alone (publisher::check): nothing sent. The row's state after it: failed with
    // host_chain_rolled_back or host_chain_diverged when the host's chain contradicts what was committed there.
    virtual PublishDelivered check(uint32_t linkId, std::time_t now) = 0;
    virtual void schedule(uint32_t linkId, uint32_t attempts, std::optional<std::time_t> nextAttemptAt) = 0;
    // A manual sync taken: the row shows publishing at once.
    virtual void markPublishing(uint32_t linkId, std::time_t now) = 0;
};

// The daemon's backend: db::query::mirror and mirror::opaque::publisher.
[[nodiscard]] std::shared_ptr<PublishBackend> databaseBackend();

struct PublishPolicy {
    std::chrono::seconds quiet{2};           // sync::Controller::kWriteQuiet
    std::chrono::seconds max_delay{30};      // sync::Controller::kWriteMaxDelay
    std::chrono::seconds backoff_base{30};
    std::chrono::seconds backoff_cap{15 * 60};
    unsigned prompt_retries{3};
    std::chrono::seconds refresh{5 * 60};
};

class PublishService final : public concurrency::AsyncService,
                             public std::enable_shared_from_this<PublishService> {
public:
    using Clock = std::function<std::time_t()>;
    using Random = std::function<double()>;
    // Runs a job (it may run it before returning); false when it can't (the job is then not run).
    using Runner = std::function<bool(std::function<void()>)>;

    // The daemon's: databaseBackend(), the wall clock, libsodium's random, peer::Transfers threads.
    PublishService();
    PublishService(std::shared_ptr<PublishBackend> backend, Clock clock, Random random, Runner runner,
                   PublishPolicy policy = {});
    ~PublishService() override;

    static const std::shared_ptr<PublishService>& instance();
    // The instance manual syncs go through: the daemon's while it runs (or a test's), else null (the caller then
    // publishes itself, as without the service).
    [[nodiscard]] static std::shared_ptr<PublishService> active();
    static void setActiveForTesting(std::shared_ptr<PublishService> service);

    // What a sequencing pass of the journal numbered (the observer); noteChanged per vault.
    void noteSequenced(const db::query::fs::Sequenced& sequenced);
    // A vault's files changed: its chain publishes `quiet` after the last change, at most `max_delay` after the first.
    // Ignored for a vault without accepted copies.
    void noteChanged(uint32_t vaultId);
    // The accepted rows changed (an offer accepted, a copy ended, a vault deleted or restored): read them at the next
    // pass. A copy no longer accepted gets no new job; one running is forgotten when it ends.
    void linksChanged();
    // A linked server's link came up (the link-up observer): each of its copies is checked for replay before its next
    // delivery, and those behind for a transport reason are due now.
    void linkUp(uint32_t peerId);
    // A manual sync of an accepted copy. False when it is not one (after reading the rows again). `wait`: returns once
    // a delivery of the link that started after this call ended (or the vault's chain was refused, or the service
    // stopped).
    bool syncNow(uint32_t linkId, bool wait);

    // One pass: reads the rows when due, then starts every job that is due. How many it started. The loop; tests.
    std::size_t tick();
    // When the next job or row read is due (blocked jobs are not counted: what blocks them wakes the loop).
    [[nodiscard]] std::optional<std::time_t> nextDue() const;

    // Tests.
    struct LinkView {
        bool running{false};
        bool needs_person{false};
        uint32_t attempts{};
        std::optional<std::time_t> due{};
    };
    [[nodiscard]] std::optional<LinkView> link(uint32_t linkId) const;
    [[nodiscard]] std::optional<std::time_t> vaultDue(uint32_t vaultId) const;
    // The backoff before attempt `attempts` + 1 with jitter `r` (pure).
    [[nodiscard]] static std::chrono::seconds backoff(const PublishPolicy& policy, uint32_t attempts, double r);
    // Tests: this instance sets the journal and link-up observers while it has copies even though its thread was never
    // started (they are otherwise the running daemon's only).
    void watchWithoutRunningForTesting();

protected:
    void runLoop() override;
    void onStop() override;

private:
    struct Link {
        uint32_t vault_id{};
        uint32_t peer_id{};
        std::string state{"never"};
        std::optional<std::string> reason{};
        std::optional<uint64_t> head{};
        std::optional<std::time_t> not_before{};
        uint32_t attempts{};
        std::optional<std::time_t> due{};
        bool running{false};
        bool needs_person{false};
        bool forced{false};        // a manual sync waits: deliver after the next chain publish, backoff skipped
        bool chain_moved{false};   // the chain took a generation while this link was being delivered
        bool woke{false};          // its due comes from a link-up
        bool wake_used{false};     // a link-up retried it since its last scheduled attempt
        std::optional<std::time_t> check_at{};   // its server's link came up: the replay check runs before any delivery
        uint64_t rounds{};         // deliveries (or chain refusals) that ended for it
        bool gone{false};          // no longer an accepted copy (ended, #554 slice G1): forgotten when its job ends
    };
    struct Vault {
        std::optional<std::time_t> cap{}, due{};   // the chain publish owed (debounce window)
        bool running{false};
        std::optional<uint64_t> head{};
    };
    struct Job {
        bool chain{false};
        bool check{false};
        uint32_t id{};
    };

    void refresh(std::time_t now);
    // A chain publish owed at `at` (or earlier, if one already is); later changes can't move it past that.
    void owe(Vault& vault, std::time_t at);
    void owe(Vault& vault, std::time_t now, std::chrono::seconds after);
    [[nodiscard]] bool deliverable(const Link& l) const;
    [[nodiscard]] std::optional<std::time_t> nextDueLocked() const;
    void runChain(uint32_t vaultId);
    void runDelivery(uint32_t linkId);
    void runCheck(uint32_t linkId);
    void chainEnded(uint32_t vaultId, const PublishChain& outcome, std::time_t now);
    void deliveryEnded(uint32_t linkId, const PublishDelivered& outcome, std::time_t now);
    void checkEnded(uint32_t linkId, const PublishDelivered& outcome, std::time_t now);
    // A link refresh found gone, whose job just ended: forgotten (true), nothing else done for it.
    bool forgetIfGone(uint32_t linkId);
    // A retried failure: the attempt counted, the next one scheduled (caller holds mutex_). Returns the next time.
    std::time_t retryLater(Link& l, std::time_t now);
    void persist(uint32_t linkId, uint32_t attempts, std::optional<std::time_t> next);
    // The journal's and the link-up observers, set while this server has accepted copies (and the thread runs).
    void watch(bool on);

    std::shared_ptr<PublishBackend> backend_;
    Clock clock_;
    Random random_;
    Runner runner_;
    PublishPolicy policy_;

    mutable std::mutex mutex_;
    std::condition_variable cv_;      // the loop's wake and the manual syncs' waits
    bool woken_{false};
    bool loaded_{false};              // the rows were read once (the first read resumes every vault)
    bool reread_{true};
    std::time_t nextRefresh_{};
    std::map<uint32_t, Link> links_;
    std::map<uint32_t, Vault> vaults_;
    bool watching_{false};
    bool stopped_{false};
    bool watchUnstarted_{false};
};

}
