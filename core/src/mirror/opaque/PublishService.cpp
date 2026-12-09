#include "mirror/opaque/PublishService.hpp"

#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "log/Registry.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "peer/Links.hpp"
#include "peer/Transfers.hpp"

#include <sodium.h>

#include <algorithm>
#include <cmath>
#include <set>
#include <tuple>
#include <utility>

namespace vh::mirror::opaque {

namespace publish_service_detail {

namespace pub = vh::mirror::opaque::publisher;
using L = vh::db::query::mirror::OpaqueLinks;
using P = vh::db::query::mirror::OpaqueLinkPublish;

class DatabaseBackend final : public PublishBackend {
public:
    std::vector<PublishLink> links() override {
        std::vector<PublishLink> out;
        // Linked copies of live vaults: an ended copy, or one whose vault is pending deletion (or gone), is not
        // published to (#554 slice G1).
        for (const auto& l : L::publishable()) {
            if (!l.vault_id) continue;
            const auto s = P::get(l.id);
            out.push_back({.link_id = l.id, .vault_id = *l.vault_id, .peer_id = l.peer_id, .state = s.state,
                           .reason = s.reason,
                           .head = s.head_generation, .attempts = s.attempts, .not_before = s.not_before});
        }
        return out;
    }

    PublishChain publishChain(const uint32_t vaultId, const std::time_t now) override {
        std::vector<db::query::mirror::OpaqueLink> linked;
        for (const auto& l : L::forVault(vaultId, "core"))
            if (l.state == "linked") linked.push_back(l);
        // Its last copy ended meanwhile: nothing to publish for (a chain started now would be one nobody needs).
        if (linked.empty()) return {};
        const auto r = pub::publishChain(vaultId, linked, now);
        return {.head = r.head, .fresh = r.fresh, .refused = r.refused};
    }

    PublishDelivered deliver(const uint32_t linkId, const std::time_t now) override {
        const auto link = L::byId(linkId);
        if (!link) return {.state = std::string(pub::kFailed), .reason = std::string(pub::kNotLinked)};
        const auto r = pub::deliver(*link, now);
        return {.state = r.state.state, .reason = r.state.reason, .not_before = r.state.not_before,
                .head = r.state.head_generation, .chain_head = r.chain_head};
    }

    PublishDelivered check(const uint32_t linkId, const std::time_t now) override {
        const auto link = L::byId(linkId);
        if (!link) return {.state = std::string(pub::kFailed), .reason = std::string(pub::kNotLinked)};
        const auto r = pub::check(*link, now);
        return {.state = r.state.state, .reason = r.state.reason, .not_before = r.state.not_before,
                .head = r.state.head_generation};
    }

    void schedule(const uint32_t linkId, const uint32_t attempts, const std::optional<std::time_t> next) override {
        P::schedule(linkId, attempts, next);
    }

    void markPublishing(const uint32_t linkId, const std::time_t now) override { pub::markPublishing(linkId, now); }
};

std::mutex& activeMutex() {
    static std::mutex m;
    return m;
}
std::shared_ptr<PublishService>& activeOverride() {
    static std::shared_ptr<PublishService> s;
    return s;
}

double sodiumRandom() {
    constexpr uint32_t kSpan = 1u << 30;
    return static_cast<double>(randombytes_uniform(kSpan)) / static_cast<double>(kSpan);
}

bool transferThread(std::function<void()> job) {
    const auto links = vh::peer::linkService();
    if (!links || links->transfers().stopping()) return false;
    return links->transfers().spawn(std::move(job));
}

using Write = std::tuple<uint32_t, uint32_t, std::optional<std::time_t>>;

}

std::shared_ptr<PublishBackend> databaseBackend() {
    return std::make_shared<publish_service_detail::DatabaseBackend>();
}

PublishService::PublishService()
    : PublishService(databaseBackend(), [] { return std::time(nullptr); }, publish_service_detail::sodiumRandom,
                     publish_service_detail::transferThread) {}

PublishService::PublishService(std::shared_ptr<PublishBackend> backend, Clock clock, Random random, Runner runner,
                               PublishPolicy policy)
    : AsyncService("OpaqueCopyPublisher"), backend_(std::move(backend)), clock_(std::move(clock)),
      random_(std::move(random)), runner_(std::move(runner)), policy_(policy) {}

PublishService::~PublishService() {
    // A test instance that set the observers (nobody stops a thread it never started) clears them as it goes.
    bool watching = false;
    {
        std::scoped_lock lock(mutex_);
        watching = watching_;
    }
    if (watching) {
        db::query::fs::ChangeLog::setObserver({});
        vh::peer::LinkService::setLinkUpObserver({});
    }
}

void PublishService::watchWithoutRunningForTesting() {
    std::scoped_lock lock(mutex_);
    watchUnstarted_ = true;
}

const std::shared_ptr<PublishService>& PublishService::instance() {
    static const auto service = std::make_shared<PublishService>();
    return service;
}

std::shared_ptr<PublishService> PublishService::active() {
    {
        std::scoped_lock lock(publish_service_detail::activeMutex());
        if (publish_service_detail::activeOverride()) return publish_service_detail::activeOverride();
    }
    const auto& service = instance();
    return service->isRunning() ? service : nullptr;
}

void PublishService::setActiveForTesting(std::shared_ptr<PublishService> service) {
    std::scoped_lock lock(publish_service_detail::activeMutex());
    publish_service_detail::activeOverride() = std::move(service);
}

std::chrono::seconds PublishService::backoff(const PublishPolicy& policy, const uint32_t attempts, const double r) {
    // base, 2 base, 4 base, ... up to the cap; then less up to a quarter of it by jitter (never above the cap).
    auto nominal = policy.backoff_base.count();
    for (uint32_t i = 1; i < attempts && nominal < policy.backoff_cap.count(); ++i) nominal *= 2;
    nominal = std::min(nominal, policy.backoff_cap.count());
    const auto jitter = std::clamp(r, 0.0, 1.0);
    const auto quarter = static_cast<double>(nominal) / 4.0;
    return std::chrono::seconds(nominal - nominal / 4 + static_cast<int64_t>(std::floor(quarter * jitter * 0.999999)));
}

// ---- the inputs -------------------------------------------------------------------------------------------------------

void PublishService::noteSequenced(const db::query::fs::Sequenced& sequenced) {
    for (const auto& v : sequenced.vaults) noteChanged(v.vault_id);
}

void PublishService::noteChanged(const uint32_t vaultId) {
    const auto now = clock_();
    {
        std::scoped_lock lock(mutex_);
        const auto it = vaults_.find(vaultId);
        if (it == vaults_.end()) return;
        auto& v = it->second;
        const std::time_t quiet = now + static_cast<std::time_t>(policy_.quiet.count());
        if (!v.due) {
            v.cap = now + policy_.max_delay.count();
            v.due = quiet;
        } else {
            // A burst moves the publish later, never past the window's cap; an earlier one owed stays.
            if (!v.cap) v.cap = now + policy_.max_delay.count();
            v.due = std::min(*v.cap, std::max(*v.due, quiet));
        }
        woken_ = true;
    }
    cv_.notify_all();
}

void PublishService::linkUp(const uint32_t peerId) {
    const auto now = clock_();
    bool any = false;
    {
        std::scoped_lock lock(mutex_);
        for (auto& [_, l] : links_) {
            if (l.peer_id != peerId || l.running || l.needs_person) continue;
            // Replay detection first (a delivery under way checks for itself): the host's chain against what was
            // committed there, before anything is delivered to it.
            l.check_at = now;
            any = true;
            if (l.wake_used) continue;
            if (l.state != publisher::kBehind ||
                (l.reason != publisher::kLinkDown && l.reason != publisher::kHostUnreachable))
                continue;
            // Due now (a busy host's Retry-After still holds); the count stays until a delivery succeeds.
            l.due = std::max(now, l.not_before.value_or(now));
            l.woke = true;
            l.wake_used = true;
            any = true;
        }
        if (any) woken_ = true;
    }
    if (any) cv_.notify_all();
}

void PublishService::linksChanged() {
    {
        std::scoped_lock lock(mutex_);
        reread_ = true;
        woken_ = true;
    }
    cv_.notify_all();
}

bool PublishService::syncNow(const uint32_t linkId, const bool wait) {
    const auto now = clock_();
    bool known = false;
    {
        std::scoped_lock lock(mutex_);
        known = links_.contains(linkId);
    }
    if (!known) refresh(now);

    std::unique_lock lock(mutex_);
    const auto it = links_.find(linkId);
    if (it == links_.end()) return false;
    auto& l = it->second;
    l.needs_person = false;
    l.forced = true;
    // A delivery under way started before this call: the one after it is the manual sync's, and the chain publishes
    // only once it ended (deliveryEnded), so a manual sync never runs alongside the service's publish of the copy.
    if (!l.running) owe(vaults_[l.vault_id], now, std::chrono::seconds(0));
    const auto target = l.rounds + (l.running ? 2 : 1);
    const bool mark = !l.running;
    woken_ = true;
    lock.unlock();
    cv_.notify_all();
    if (mark) {
        try {
            backend_->markPublishing(linkId, now);
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[OpaqueCopyPublisher] Opaque copy {}: {}", linkId, e.what());
        }
    }
    if (!wait) return true;
    lock.lock();
    cv_.wait(lock, [&] {
        const auto found = links_.find(linkId);
        return stopped_ || found == links_.end() || found->second.rounds >= target;
    });
    return true;
}

// ---- the schedule -----------------------------------------------------------------------------------------------------

void PublishService::owe(Vault& vault, const std::time_t at) {
    if (!vault.due || at < *vault.due) vault.due = at;
    vault.cap = vault.cap ? std::min(*vault.cap, *vault.due) : *vault.due;
}

void PublishService::owe(Vault& vault, const std::time_t now, const std::chrono::seconds after) {
    owe(vault, now + after.count());
}

bool PublishService::deliverable(const Link& l) const {
    if (l.running || l.needs_person) return false;
    const auto v = vaults_.find(l.vault_id);
    return v == vaults_.end() || !v->second.running;
}

std::optional<std::time_t> PublishService::nextDueLocked() const {
    std::optional<std::time_t> next;
    const auto consider = [&](const std::time_t t) { next = next ? std::min(*next, t) : t; };
    if (loaded_) consider(nextRefresh_);
    for (const auto& [_, v] : vaults_)
        if (!v.running && v.due) consider(*v.due);
    for (const auto& [_, l] : links_) {
        if (!deliverable(l)) continue;
        if (l.due) consider(*l.due);
        if (l.check_at) consider(*l.check_at);
    }
    return next;
}

std::optional<std::time_t> PublishService::nextDue() const {
    std::scoped_lock lock(mutex_);
    return nextDueLocked();
}

void PublishService::refresh(const std::time_t now) {
    std::vector<PublishLink> rows;
    try {
        rows = backend_->links();
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[OpaqueCopyPublisher] The accepted opaque copies could not be read: {}", e.what());
        std::scoped_lock lock(mutex_);
        reread_ = false;
        nextRefresh_ = now + policy_.backoff_base.count();
        return;
    }
    bool wanted = false;
    {
        std::scoped_lock lock(mutex_);
        std::set<uint32_t> seen;
        for (const auto& r : rows) {
            seen.insert(r.link_id);
            const auto [it, inserted] = links_.try_emplace(r.link_id);
            auto& l = it->second;
            if (!inserted) continue;   // known: the service's own view of it stands
            l.vault_id = r.vault_id;
            l.peer_id = r.peer_id;
            l.state = r.state;
            l.reason = r.reason;
            l.head = r.head;
            l.attempts = r.attempts;
            l.not_before = r.not_before;
            l.needs_person = r.state == publisher::kFailed && r.reason && !publisher::retried(*r.reason);
            auto& v = vaults_[r.vault_id];
            // New to the service (every copy at start, one just accepted): its vault's chain publishes now, and the
            // chain's end delivers each copy that lacks its head or is not current. Nothing needs to have changed.
            if (!l.needs_person) owe(v, now, std::chrono::seconds(0));
        }
        std::erase_if(links_, [&](const auto& kv) { return !seen.contains(kv.first) && !kv.second.running; });
        // Ended (or its vault gone) while its job runs: forgotten once that job ends (deliveryEnded, checkEnded).
        for (auto& [id, l] : links_)
            if (!seen.contains(id)) l.gone = true;
        std::erase_if(vaults_, [&](const auto& kv) {
            if (kv.second.running) return false;
            return std::ranges::none_of(links_, [&](const auto& l) { return l.second.vault_id == kv.first; });
        });
        loaded_ = true;
        reread_ = false;
        nextRefresh_ = now + policy_.refresh.count();
        wanted = !links_.empty();
    }
    watch(wanted);
}

std::size_t PublishService::tick() {
    const auto now = clock_();
    bool read = false;
    {
        std::scoped_lock lock(mutex_);
        read = reread_ || !loaded_ || now >= nextRefresh_;
    }
    if (read) refresh(now);

    std::vector<Job> jobs;
    {
        std::scoped_lock lock(mutex_);
        for (auto& [id, v] : vaults_) {
            if (v.running || !v.due || *v.due > now) continue;
            v.due.reset();
            v.cap.reset();
            const auto vaultId = id;
            if (std::ranges::none_of(links_, [&](const auto& l) {
                    return l.second.vault_id == vaultId && !l.second.needs_person;
                }))
                continue;   // every copy waits on a person: nothing to publish for
            v.running = true;
            jobs.push_back({.chain = true, .id = id});
        }
        for (auto& [id, l] : links_) {
            if (!deliverable(l)) continue;
            if (l.check_at && *l.check_at <= now) {   // the replay check runs before any delivery after a link-up
                l.running = true;
                l.check_at.reset();
                jobs.push_back({.check = true, .id = id});
                continue;
            }
            if (!l.due || *l.due > now) continue;
            l.running = true;
            l.due.reset();
            l.forced = false;
            l.chain_moved = false;
            if (!l.woke) l.wake_used = false;   // a scheduled attempt: the next link-up may retry it again
            l.woke = false;
            jobs.push_back({.chain = false, .id = id});
        }
    }

    std::size_t started = 0;
    for (const auto& job : jobs) {
        const auto self = shared_from_this();
        const bool ok = runner_([self, job] {
            if (job.chain) self->runChain(job.id);
            else if (job.check) self->runCheck(job.id);
            else self->runDelivery(job.id);
        });
        if (ok) {
            ++started;
            continue;
        }
        // No thread for it now (shutting down): looked at again shortly, nothing counted.
        std::scoped_lock lock(mutex_);
        if (job.chain) {
            auto& v = vaults_[job.id];
            v.running = false;
            owe(v, now, policy_.quiet);
        } else if (const auto it = links_.find(job.id); it != links_.end()) {
            it->second.running = false;
            if (job.check) it->second.check_at = now + policy_.quiet.count();
            else it->second.due = now + policy_.quiet.count();
        }
    }
    return started;
}

// ---- the jobs ---------------------------------------------------------------------------------------------------------

void PublishService::runChain(const uint32_t vaultId) {
    PublishChain outcome;
    try {
        outcome = backend_->publishChain(vaultId, clock_());
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[OpaqueCopyPublisher] Vault {}: the opaque chain could not be published: {}",
                                     vaultId, e.what());
        outcome.refused = std::string(publisher::kPublishError);
    }
    chainEnded(vaultId, outcome, clock_());
}

void PublishService::runDelivery(const uint32_t linkId) {
    PublishDelivered outcome;
    try {
        outcome = backend_->deliver(linkId, clock_());
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[OpaqueCopyPublisher] Opaque copy {}: publishing failed: {}", linkId, e.what());
        outcome.state = std::string(publisher::kBehind);
        outcome.reason = std::string(publisher::kPublishError);
    }
    deliveryEnded(linkId, outcome, clock_());
}

void PublishService::runCheck(const uint32_t linkId) {
    PublishDelivered outcome;   // no state: nothing decided, the link goes on as it was
    try {
        outcome = backend_->check(linkId, clock_());
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[OpaqueCopyPublisher] Opaque copy {}: its chain could not be checked: {}", linkId,
                                    e.what());
    }
    checkEnded(linkId, outcome, clock_());
}

bool PublishService::forgetIfGone(const uint32_t linkId) {
    {
        std::scoped_lock lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end() || !it->second.gone) return false;
        links_.erase(it);
        woken_ = true;
    }
    cv_.notify_all();   // a manual sync waiting on it returns
    return true;
}

std::time_t PublishService::retryLater(Link& l, const std::time_t now) {
    ++l.attempts;
    std::time_t next{};
    if (l.reason == publisher::kContentChanged) {
        // The head is never sent incomplete: the chain publishes again (a newer generation), promptly at first.
        const auto after = l.attempts <= policy_.prompt_retries
                               ? policy_.quiet
                               : backoff(policy_, l.attempts - policy_.prompt_retries, random_());
        next = now + after.count();
        owe(vaults_[l.vault_id], next);
        l.due.reset();
    } else {
        next = now + backoff(policy_, l.attempts, random_()).count();
        if (l.not_before) next = std::max(next, *l.not_before);   // a busy host's Retry-After
        l.due = next;
    }
    return next;
}

void PublishService::chainEnded(const uint32_t vaultId, const PublishChain& outcome, const std::time_t now) {
    std::vector<publish_service_detail::Write> writes;
    {
        std::scoped_lock lock(mutex_);
        auto& v = vaults_[vaultId];
        v.running = false;
        if (outcome.head) v.head = outcome.head;
        std::optional<std::time_t> retry;
        for (auto& [id, l] : links_) {
            if (l.vault_id != vaultId) continue;
            if (l.running) {   // being delivered: what this generation adds follows its delivery
                if (outcome.fresh) l.chain_moved = true;
                continue;
            }
            if (l.needs_person) continue;
            if (outcome.refused) {
                ++l.rounds;
                l.forced = false;
                l.reason = outcome.refused;
                if (!publisher::retried(*outcome.refused)) {
                    l.state = std::string(publisher::kFailed);
                    l.needs_person = true;
                    ++l.attempts;
                    l.due.reset();
                    writes.emplace_back(id, l.attempts, std::nullopt);
                } else {
                    l.state = std::string(publisher::kBehind);
                    ++l.attempts;
                    const std::time_t next =
                        now + static_cast<std::time_t>(backoff(policy_, l.attempts, random_()).count());
                    retry = retry ? std::min(*retry, next) : next;
                    l.due.reset();
                    writes.emplace_back(id, l.attempts, next);
                }
                continue;
            }
            if (!outcome.head && !l.forced) continue;   // nothing published yet
            const bool lacks = !l.head || l.head != outcome.head || l.state != publisher::kCurrent;
            if (!lacks && !l.forced) continue;
            if (!l.forced && l.due && *l.due > now) continue;   // waiting out its backoff
            l.due = l.forced ? now : std::max(now, l.not_before.value_or(now));
        }
        if (retry) owe(v, *retry);
        // What this job made due (each copy that lacks the new head) is picked up now: the loop's wait was computed while
        // the chain ran, when nothing of this vault was due, and a notify without woken_ does not end it.
        woken_ = true;
    }
    for (const auto& [id, attempts, next] : writes) persist(id, attempts, next);
    cv_.notify_all();
}

void PublishService::deliveryEnded(const uint32_t linkId, const PublishDelivered& d, const std::time_t now) {
    if (forgetIfGone(linkId)) return;
    std::vector<publish_service_detail::Write> writes;
    {
        std::scoped_lock lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end()) return;
        auto& l = it->second;
        l.running = false;
        ++l.rounds;
        l.state = d.state;
        l.reason = d.reason;
        l.head = d.head;
        l.not_before = d.not_before;
        if (d.chain_head) {
            auto& v = vaults_[l.vault_id];
            v.head = v.head ? std::max(*v.head, *d.chain_head) : *d.chain_head;
        }
        if (d.state == publisher::kCurrent || d.state == publisher::kNever) {
            l.attempts = 0;
            l.wake_used = false;
            l.due.reset();
            // The chain moved on while this delivery ran: the rest follows now.
            if (d.state == publisher::kCurrent && (l.chain_moved || (d.chain_head && d.head != d.chain_head)))
                l.due = now;
            writes.emplace_back(linkId, 0, std::nullopt);
        } else if (d.state == publisher::kFailed || !d.reason || !publisher::retried(*d.reason)) {
            l.needs_person = true;
            ++l.attempts;
            l.due.reset();
            writes.emplace_back(linkId, l.attempts, std::nullopt);
        } else {
            const auto next = retryLater(l, now);
            writes.emplace_back(linkId, l.attempts, next);
        }
        l.chain_moved = false;
        if (l.forced) {   // a manual sync came during this delivery: the chain, then this copy, now
            l.needs_person = false;
            owe(vaults_[l.vault_id], now, std::chrono::seconds(0));
        }
        woken_ = true;   // its next due time (a retry, the chain moved on, a manual sync) counts from now
    }
    for (const auto& [id, attempts, next] : writes) persist(id, attempts, next);
    cv_.notify_all();
}

void PublishService::checkEnded(const uint32_t linkId, const PublishDelivered& d, const std::time_t now) {
    if (forgetIfGone(linkId)) return;
    std::vector<publish_service_detail::Write> writes;
    {
        std::scoped_lock lock(mutex_);
        const auto it = links_.find(linkId);
        if (it == links_.end()) return;
        auto& l = it->second;
        l.running = false;
        ++l.rounds;   // a manual sync that came during the check waits for the delivery after it
        if (d.state == publisher::kFailed && d.reason && !publisher::retried(*d.reason)) {
            // The host rolled back or diverged (the row says so, its recorded head kept): nothing is delivered to it
            // until a person acts; a manual sync checks again.
            l.state = d.state;
            l.reason = d.reason;
            l.head = d.head;
            l.needs_person = true;
            ++l.attempts;
            l.due.reset();
            writes.emplace_back(linkId, l.attempts, std::nullopt);
        } else if (l.chain_moved) {   // the chain took a generation during the check: it follows now
            l.due = std::max(now, l.not_before.value_or(now));
        }
        l.chain_moved = false;
        if (l.forced) {   // a manual sync came during the check: the chain, then this copy, now
            l.needs_person = false;
            owe(vaults_[l.vault_id], now, std::chrono::seconds(0));
        }
        woken_ = true;   // what waited on the check is due
    }
    for (const auto& [id, attempts, next] : writes) persist(id, attempts, next);
    cv_.notify_all();
}

void PublishService::persist(const uint32_t linkId, const uint32_t attempts, const std::optional<std::time_t> next) {
    try {
        backend_->schedule(linkId, attempts, next);
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[OpaqueCopyPublisher] Opaque copy {}: its retry schedule was not saved: {}", linkId,
                                    e.what());
    }
}

// ---- the loop ---------------------------------------------------------------------------------------------------------

void PublishService::watch(const bool on) {
    // Only the running daemon's service wakes on the journal and on links coming up (a test's is driven by hand).
    bool want = false;
    {
        std::scoped_lock lock(mutex_);
        want = on && (isRunning() || watchUnstarted_) && !stopped_;
        if (watching_ == want) return;
        watching_ = want;
    }
    if (!want) {
        db::query::fs::ChangeLog::setObserver({});
        vh::peer::LinkService::setLinkUpObserver({});
        return;
    }
    db::query::fs::ChangeLog::setObserver([weak = weak_from_this()](const db::query::fs::Sequenced& s) {
        if (const auto self = weak.lock()) self->noteSequenced(s);
    });
    vh::peer::LinkService::setLinkUpObserver([weak = weak_from_this()](const uint32_t peerId) {
        if (const auto self = weak.lock()) self->linkUp(peerId);
    });
}

void PublishService::runLoop() {
    {
        std::scoped_lock lock(mutex_);
        stopped_ = false;
        loaded_ = false;   // a (re)start reads every row again and resumes each vault
        links_.clear();
        vaults_.clear();
    }
    while (!shouldStop()) {
        try {
            (void)tick();
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[OpaqueCopyPublisher] {}", e.what());
        }
        std::unique_lock lock(mutex_);
        if (shouldStop()) break;
        if (!woken_) {
            const auto now = clock_();
            auto wait = policy_.refresh;
            if (const auto next = nextDueLocked())
                wait = std::clamp(std::chrono::seconds(*next - now), std::chrono::seconds(0), policy_.refresh);
            if (wait > std::chrono::seconds(0))
                cv_.wait_for(lock, wait, [&] { return woken_ || stopped_ || shouldStop(); });
        }
        woken_ = false;
    }
    watch(false);
}

void PublishService::onStop() {
    bool watching = false;
    {
        std::scoped_lock lock(mutex_);
        stopped_ = true;
        watching = watching_;
        watching_ = false;
    }
    cv_.notify_all();
    if (watching) {
        db::query::fs::ChangeLog::setObserver({});
        vh::peer::LinkService::setLinkUpObserver({});
    }
}

std::optional<PublishService::LinkView> PublishService::link(const uint32_t linkId) const {
    std::scoped_lock lock(mutex_);
    const auto it = links_.find(linkId);
    if (it == links_.end()) return std::nullopt;
    return LinkView{.running = it->second.running, .needs_person = it->second.needs_person,
                    .attempts = it->second.attempts, .due = it->second.due};
}

std::optional<std::time_t> PublishService::vaultDue(const uint32_t vaultId) const {
    std::scoped_lock lock(mutex_);
    const auto it = vaults_.find(vaultId);
    return it == vaults_.end() ? std::nullopt : it->second.due;
}

}
