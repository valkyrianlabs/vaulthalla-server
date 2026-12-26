#include "protocols/ws/SyncNotifier.hpp"

#include "auth/identity/Gate.hpp"
#include "db/query/fs/ChangeLog.hpp"
#include "identities/Manager.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"
#include "rbac/identities/User.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <ctime>
#include <exception>
#include <utility>
#include <vector>

namespace vh::protocols::ws {

namespace {

nlohmann::json progressEvent(nlohmann::json data) {
    return {{"command", "sync.progress.changed"}, {"data", std::move(data)}};
}

bool pushToSession(const std::shared_ptr<Session>& session, const nlohmann::json& event) {
    if (session->queuedFrames() >= SyncNotifier::kMaxQueuedFrames) return false;
    session->pushEvent(event);
    return true;
}

bool showsRunningPass(const nlohmann::json& vault) {
    return std::ranges::any_of(vault.at("remotes"), [](const auto& remote) { return !remote.at("running").is_null(); });
}

}

SyncNotifier::SyncNotifier() : AsyncService("SyncNotifier") {}

const std::shared_ptr<SyncNotifier>& SyncNotifier::instance() {
    static const auto notifier = std::make_shared<SyncNotifier>();
    return notifier;
}

ops::sync_status::Viewer::Names SyncNotifier::namesFor(const std::shared_ptr<Session>& session) {
    return [weak = std::weak_ptr<Session>(session)](const vault::model::Vault& vault) {
        const auto now = weak.lock();
        return now && auth::identity::pushesTo(now, vault);
    };
}

nlohmann::json SyncNotifier::subscribe(const std::shared_ptr<Session>& session, const std::optional<uint32_t> vaultId) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    const auto access = db::query::fs::ChangeLog::accessEpoch();
    const auto signIn = session->signInEpoch();
    auto answer = ops::sync_status::progress(session->user, vaultId, namesFor(session));   // refuses what it has to
    std::shared_ptr<Subscription> sub;
    {
        std::scoped_lock lock(mutex_);
        auto& slot = subscriptions_[session->uuid];
        if (!slot) {
            slot = std::make_shared<Subscription>();
            slot->access = access;
        }
        sub = slot;
    }
    std::scoped_lock lock(sub->mutex);
    if (sub->user != session->user->id || sub->signIn != signIn) {   // another sign-in on this socket: nothing of the earlier one's stays
        sub->vaults.clear();
        sub->followed.clear();
        sub->ended.clear();
        sub->all = false;
    }
    sub->session = session;
    sub->user = session->user->id;
    sub->signIn = signIn;
    if (vaultId) sub->vaults.insert(*vaultId);
    else sub->all = true;
    refresh(*sub, session, Clock::now());
    std::scoped_lock map(mutex_);
    subscriptions_[session->uuid] = sub;   // tick() may have taken it out meanwhile, as closed
    return answer;
}

void SyncNotifier::unsubscribe(const std::shared_ptr<Session>& session, const std::optional<uint32_t> vaultId) {
    if (!session) return;
    std::shared_ptr<Subscription> sub;
    {
        std::scoped_lock lock(mutex_);
        const auto it = subscriptions_.find(session->uuid);
        if (it == subscriptions_.end()) return;
        sub = it->second;
    }
    std::scoped_lock lock(sub->mutex);
    if (vaultId) {
        sub->vaults.erase(*vaultId);
        if (sub->all) return;
        sub->followed.erase(*vaultId);
        if (!sub->vaults.empty()) return;
    }
    sub->closed = true;   // tick() takes it out of the map
    sub->all = false;
    sub->vaults.clear();
    sub->followed.clear();
}

bool SyncNotifier::followed() const {
    std::scoped_lock lock(mutex_);
    return !subscriptions_.empty();
}

std::size_t SyncNotifier::sessionCount() const {
    std::vector<std::shared_ptr<Subscription>> all;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [_, sub] : subscriptions_) all.push_back(sub);
    }
    return static_cast<std::size_t>(std::ranges::count_if(all, [](const auto& sub) {
        std::scoped_lock lock(sub->mutex);
        return !sub->closed;
    }));
}

void SyncNotifier::refresh(Subscription& sub, const std::shared_ptr<Session>& session, const Clock::time_point now) {
    sub.closed = false;
    sub.revalidate = now;   // until this went through
    const auto user = identities::manager().user(sub.user);   // the current one; session->user belongs to its own thread
    auto wanted = sub.vaults;
    if (sub.all)
        for (const auto vaultId : ops::sync_status::followable(user)) wanted.insert(vaultId);
    for (const auto& [vaultId, _] : sub.followed)
        if (!wanted.contains(vaultId)) sub.ended.insert(vaultId);
    std::erase_if(sub.followed, [&](const auto& kv) { return !wanted.contains(kv.first); });
    for (const auto vaultId : wanted) {
        auto viewer = user ? ops::sync_status::Viewer::of(user, vaultId, namesFor(session)) : std::nullopt;
        const auto it = sub.followed.find(vaultId);
        if (!viewer) {
            if (it == sub.followed.end()) continue;
            sub.followed.erase(it);
            sub.vaults.erase(vaultId);
            sub.ended.insert(vaultId);
        } else if (it == sub.followed.end()) {
            sub.followed.emplace(vaultId, Followed{.viewer = std::move(*viewer)});
            sub.ended.erase(vaultId);
        } else if (sub.recheck || !it->second.viewer.sameAccess(*viewer)) {   // else what it found out still holds
            it->second.viewer = std::move(*viewer);
            it->second.revision = 0;
        }
    }
    sub.revalidate = now + kRevalidateInterval;
    sub.recheck = false;
}

void SyncNotifier::tick(const Clock::time_point now) {
    std::vector<std::pair<std::string, std::shared_ptr<Subscription>>> all;
    Delivery deliver;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [uuid, sub] : subscriptions_) all.emplace_back(uuid, sub);
        deliver = delivery_ ? delivery_ : pushToSession;
    }
    for (const auto& [uuid, sub] : all) {
        std::scoped_lock lock(sub->mutex);
        const auto session = sub->session.lock();
        if (sub->closed || !session || session->closing() || session->signInEpoch() != sub->signIn) {
            sub->closed = true;
            std::scoped_lock map(mutex_);
            if (const auto it = subscriptions_.find(uuid); it != subscriptions_.end() && it->second == sub)
                subscriptions_.erase(it);
            continue;
        }
        try {   // one session's trouble is not the others'
            look(*sub, session, now, deliver);
        } catch (const std::exception& e) {
            log::Registry::ws()->warn("[SyncNotifier] What session {} may follow could not be checked: {}", uuid, e.what());
            sub->again = now + kPushInterval;   // nothing goes out until it was
        }
    }
}

void SyncNotifier::look(Subscription& sub, const std::shared_ptr<Session>& session, const Clock::time_point now,
                        const Delivery& deliver) {
    if (now < sub.again) return;
    if (const auto access = db::query::fs::ChangeLog::accessEpoch(); access != sub.access) {
        sub.access = access;
        sub.recheck = true;
        sub.settle = now + kSettle;
    } else if (sub.settle && now >= *sub.settle) {
        sub.settle.reset();
        sub.recheck = true;
    }
    if (sub.recheck || now >= sub.revalidate) refresh(sub, session, now);
    std::erase_if(sub.ended, [&](const uint32_t vaultId) {
        return deliver(session, progressEvent({{"vault_id", vaultId}, {"subscribed", false}}));
    });
    for (auto& [vaultId, followed] : sub.followed) {
        const auto since = now - followed.sent;
        if (since < followed.pause) continue;
        const auto revision = followed.viewer.revision();
        if (revision == followed.revision && !(followed.running && since >= kIdlePush)) continue;
        const auto began = Clock::now();
        nlohmann::json vault;
        try {
            vault = followed.viewer.progress();
        } catch (const std::exception& e) {
            log::Registry::ws()->warn("[SyncNotifier] No sync progress of vault {}: {}", vaultId, e.what());
            followed.sent = now;
            continue;
        }
        const auto took = Clock::now() - began;
        const bool running = showsRunningPass(vault);
        if (!deliver(session, progressEvent({{"now", std::time(nullptr)}, {"vault", std::move(vault)}}))) break;
        followed.revision = revision;
        followed.sent = now;
        followed.running = running;
        followed.pause = took > kSlowAnswer ? std::clamp<Clock::duration>(20 * took, kPushInterval, kSlowPush) : kPushInterval;
    }
}

void SyncNotifier::setDeliveryForTesting(Delivery delivery) {
    std::scoped_lock lock(mutex_);
    delivery_ = std::move(delivery);
}

void SyncNotifier::reset() {
    std::scoped_lock lock(mutex_);
    subscriptions_.clear();
}

void SyncNotifier::runLoop() {
    while (!shouldStop()) {
        try {
            tick(Clock::now());
        } catch (const std::exception& e) {
            log::Registry::ws()->warn("[SyncNotifier] Sync progress not pushed: {}", e.what());
        }
        lazySleep(kWakeInterval);
    }
}

}
