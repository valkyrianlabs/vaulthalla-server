#pragma once

#include "concurrency/AsyncService.hpp"
#include "ops/SyncStatus.hpp"
#include "protocols/ws/Fwd.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <nlohmann/json_fwd.hpp>
#include <optional>
#include <set>
#include <string>

// ws push for live sync progress (design/sync/progress.md): sync.progress.subscribe / unsubscribe and the unsolicited
//   {"command": "sync.progress.changed", "data": {"now": T, "vault": {SyncVaultProgress}}}
// a subscribed session gets when something moved in a vault it follows. Each event says all there is to say about the
// vault, so a lost or skipped one costs nothing.
//  - Who and what: ops::sync_status::Viewer, one per session and vault. Access is asked again every kRevalidateInterval and
//    as soon as anybody's changes (accessChanged); while that fails, nothing goes out. A vault the person may no longer
//    follow ends with {"vault_id": N, "subscribed": false}. A sign-in that ended gets nothing more, its socket open or not.
//  - When: at most every kPushInterval for each vault, and rarer when an answer takes long to make (a pass over a million
//    files); while a pass runs also every kIdlePush without news, so a transfer that hangs is seen to hang. Nobody
//    subscribed, nothing computed.
//  - Backpressure: nothing is queued. A session with kMaxQueuedFrames or more frames waiting gets the next event later.
namespace vh::protocols::ws {

class SyncNotifier : public concurrency::AsyncService {
public:
    using Clock = std::chrono::steady_clock;

    static constexpr std::chrono::milliseconds kWakeInterval{250};
    static constexpr std::chrono::milliseconds kPushInterval{1000};
    static constexpr std::chrono::seconds kIdlePush{5};
    static constexpr std::chrono::milliseconds kSlowAnswer{100};   // one that takes longer comes at a twentieth of the time,
    static constexpr std::chrono::seconds kSlowPush{10};           // and still this often
    // A change of access is written before what the daemon keeps in memory of it is renewed, so it is looked at twice.
    static constexpr std::chrono::seconds kSettle{2};
    static constexpr std::chrono::seconds kRevalidateInterval{30};
    static constexpr std::size_t kMaxQueuedFrames = 64;

    // Delivers one event to a session; false when the session can't take it now. The default checks queuedFrames()
    // against kMaxQueuedFrames and calls pushEvent.
    using Delivery = std::function<bool(const std::shared_ptr<Session>&, const nlohmann::json&)>;

    SyncNotifier();
    // The process's notifier (registered with runtime::Manager as "SyncNotifier").
    static const std::shared_ptr<SyncNotifier>& instance();

    // Follows one vault, or every vault the person may follow, those that come later included. Answers what
    // sync.progress.get does; refused as that is.
    [[nodiscard]] nlohmann::json subscribe(const std::shared_ptr<Session>& session, std::optional<uint32_t> vaultId);
    // One vault, or everything.
    void unsubscribe(const std::shared_ptr<Session>& session, std::optional<uint32_t> vaultId);
    [[nodiscard]] std::size_t sessionCount() const;
    [[nodiscard]] bool followed() const;   // by anybody; cheap

    // One look at `now`: what is due goes out. The loop calls it; tests call it.
    void tick(Clock::time_point now);

    void setDeliveryForTesting(Delivery delivery);
    void reset();

    // Whether a vault's file names may go to the session now (ops::sync_status::Viewer::Names).
    [[nodiscard]] static ops::sync_status::Viewer::Names namesFor(const std::shared_ptr<Session>& session);

protected:
    void runLoop() override;

private:
    struct Followed {
        ops::sync_status::Viewer viewer;
        uint64_t revision{};                 // of what was sent last
        Clock::time_point sent{};
        bool running{};                      // what was sent last showed a running pass
        Clock::duration pause{kPushInterval};   // until the next one
    };
    struct Subscription {
        std::mutex mutex;
        std::weak_ptr<Session> session;
        uint32_t user{};                     // whose sign-in it is,
        uint32_t signIn{};                   // and which one (Session::signInEpoch)
        bool all{};
        std::set<uint32_t> vaults;           // asked for by id
        std::map<uint32_t, Followed> followed;
        std::set<uint32_t> ended;            // whose last event is owed
        Clock::time_point revalidate{};
        Clock::time_point again{};           // not before then, after an attempt that failed
        uint64_t access{};                   // ChangeLog::accessEpoch this was looked at with
        bool recheck{};                      // it changed since
        std::optional<Clock::time_point> settle{};   // and once more then
        bool closed{};
    };

    void refresh(Subscription& sub, const std::shared_ptr<Session>& session, Clock::time_point now);
    void look(Subscription& sub, const std::shared_ptr<Session>& session, Clock::time_point now, const Delivery& deliver);

    mutable std::mutex mutex_;               // of the map and delivery_; taken last, never held while a vault is looked at
    std::map<std::string, std::shared_ptr<Subscription>> subscriptions_;   // by Session::uuid
    Delivery delivery_;
};

}
