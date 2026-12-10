#include "mirror/retention/Retention.hpp"

#include "audit/Trail.hpp"
#include "db/query/mirror/MirrorVault.hpp"
#include "log/Registry.hpp"
#include "mirror/RetentionRule.hpp"
#include "mirror/start/Start.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <mutex>
#include <utility>

namespace vh::mirror::retention {

namespace mirror_retention_detail {

using Q = vh::db::query::mirror::MirrorRetention;
using SteadyClock = std::chrono::steady_clock;
namespace rule = vh::mirror::retention_rule;

constexpr std::chrono::seconds kSweepEvery{60};

struct Timers {
    std::mutex mutex;
    std::optional<SteadyClock::time_point> lastSweep;
    std::function<bool(uint32_t)> supports;   // tests
};

Timers& timers() {
    static Timers t;
    return t;
}

json optionalJson(const std::optional<uint32_t>& v) { return v ? json(*v) : json(nullptr); }
json optionalTime(const std::optional<std::time_t>& t) { return t ? json(static_cast<int64_t>(*t)) : json(nullptr); }

std::string daysText(const std::optional<uint32_t>& d, const char* none) {
    return d ? fmt::format("{} day(s)", *d) : std::string(none);
}

void wakeStarter() { vh::mirror::start::Service::instance()->wake(); }

void applyServer(Policy& p, const MirrorPeerRetention& s) {
    if (s.keep_removed_set) {
        p.keep_removed = s.keep_removed;
        p.keep_removed_source = "server";
    }
    if (s.set && s.own_days) {
        p.own_days = s.own_days;
        p.own_days_source = "server";
    }
    if (s.set) {
        p.at_end = s.at_end;
        p.at_end_source = "server";
    }
}

}

namespace mrd = mirror_retention_detail;

// ---- the policy -------------------------------------------------------------------------------------------------------

Policy resolve(const MirrorCopyRetention& c, const MirrorPeerRetention& s) {
    Policy p;
    p.vault = c.vault_id;
    p.peer_id = c.peer_id;
    p.core_ask = c.core_ask && *c.core_ask > 0 ? c.core_ask : std::nullopt;
    mrd::applyServer(p, s);
    if (c.keep_removed) {
        p.keep_removed = *c.keep_removed;
        p.keep_removed_source = "mirror";
    }
    if (c.own_days_override) {
        p.own_days = c.own_days;
        p.own_days_source = "mirror";
    }
    if (c.at_end) {
        p.at_end = *c.at_end;
        p.at_end_source = "mirror";
    }
    p.days = mrd::rule::effectiveDays(p.core_ask, p.own_days);
    p.orphaned_at = c.role == "orphaned" ? c.orphaned_at : std::nullopt;
    p.discard_at = mrd::rule::discardAt(p.orphaned_at, p.days, p.at_end);
    return p;
}

Policy resolveForServer(const std::optional<uint32_t> coreAsk, const MirrorPeerRetention& s) {
    MirrorCopyRetention none;
    none.peer_id = s.peer_id;
    none.core_ask = coreAsk;
    none.role = "mirror";
    return resolve(none, s);
}

std::optional<Policy> policyOf(const uint32_t vaultId) {
    const auto c = mrd::Q::copy(vaultId);
    if (!c) return std::nullopt;
    return resolve(*c, mrd::Q::peer(c->peer_id));
}

json policyJson(const Policy& p) {
    using namespace mrd;
    return {{"vault_id", p.vault},
            {"core_ask_days", optionalJson(p.core_ask)},
            {"keep_removed", p.keep_removed},
            {"own_days", optionalJson(p.own_days)},
            {"at_end", p.at_end},
            {"days", optionalJson(p.days)},
            {"sources", {{"keep_removed", p.keep_removed_source}, {"own_days", p.own_days_source},
                         {"at_end", p.at_end_source}}},
            {"orphaned_at", optionalTime(p.orphaned_at)},
            {"discard_at", optionalTime(p.discard_at)},
            {"held", p.held()}};
}

json reportOf(const Policy& p) {
    json out{{"keep_removed", p.keep_removed}, {"at_end", p.at_end}};
    if (p.days) out["retain_days"] = *p.days;
    return out;
}

// ---- the mirror node --------------------------------------------------------------------------------------------------

std::optional<uint32_t> askFrom(const json& payload) {
    if (!payload.is_object()) return std::nullopt;
    const auto it = payload.find("retain_days");
    if (it == payload.end() || it->is_null()) return std::nullopt;
    if (!it->is_number_integer() || it->get<int64_t>() < 0 ||
        it->get<int64_t>() > static_cast<int64_t>(mrd::rule::kMaxDays))
        throw ops::Invalid(fmt::format("retain_days is 0 to {} days", mrd::rule::kMaxDays));
    return static_cast<uint32_t>(it->get<int64_t>());
}

void askReceived(const uint32_t vaultId, const uint32_t days) {
    (void)mrd::Q::setCoreAsk(vaultId, days == 0 ? std::nullopt : std::optional<uint32_t>(days));
}

bool keepsRemoved(const uint32_t vaultId, const uint32_t peerId) {
    if (const auto p = policyOf(vaultId)) return p->keep_removed;
    return mrd::Q::peer(peerId).keep_removed;
}

void addReport(json& answer, const uint32_t peerId, const std::optional<uint32_t> vaultId,
               const std::optional<uint32_t> coreAsk, const bool withDate) {
    if (!supported(peerId)) return;
    std::optional<Policy> p;
    if (vaultId) p = policyOf(*vaultId);
    if (!p) p = resolveForServer(coreAsk, mrd::Q::peer(peerId));
    const auto report = reportOf(*p);
    for (const auto& [k, v] : report.items()) answer[k] = v;
    if (withDate && p->discard_at) answer["discard_at"] = static_cast<int64_t>(*p->discard_at);
}

SweepResult sweep(const std::time_t now) {
    using namespace mrd;
    SweepResult out;
    for (const auto vaultId : Q::orphanedCopies()) {
        const auto p = policyOf(vaultId);
        if (!p || !p->discard_at || *p->discard_at > now) continue;
        if (const auto why = Q::busy(vaultId)) {
            log::Registry::sync()->info("[mirror retention] Vault {} is past its retention but {}: kept for now", vaultId,
                                        *why);
            out.waiting.push_back(vaultId);
            continue;
        }
        bool removed = false;
        try {
            // Under the start's lock (a detach, a relink's steps and a "detach a copy" job's start take it too): still
            // orphaned, still due, still idle.
            removed = vh::mirror::start::removeOrphanedIf(vaultId, [&] {
                const auto again = policyOf(vaultId);
                return again && again->discard_at && *again->discard_at <= now && !Q::busy(vaultId);
            });
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[mirror retention] Vault {} could not be removed: {}", vaultId, e.what());
        }
        if (!removed) {
            out.waiting.push_back(vaultId);
            continue;
        }
        out.discarded.push_back(vaultId);
        audit::record({.action = "mirror.copy.discard", .outcome = audit::Outcome::Info, .vault_id = vaultId,
                       .details = {{"vault", vaultId}, {"peer", p->peer_id}, {"reason", std::string(kExpired)},
                                   {"days", optionalJson(p->days)}, {"core_ask_days", optionalJson(p->core_ask)},
                                   {"own_days", optionalJson(p->own_days)}, {"at_end", p->at_end},
                                   {"orphaned_at", optionalTime(p->orphaned_at)},
                                   {"discard_at", optionalTime(p->discard_at)}}},
                      fmt::format("[mirror retention] Removed vault {}, an orphaned copy of linked server {}'s vault, "
                                  "with its keys: its retention of {} ended",
                                  vaultId, p->peer_id, daysText(p->days, "no days")),
                      spdlog::level::warn);
    }
    return out;
}

void sweepIfDue() {
    using namespace mrd;
    {
        auto& t = timers();
        std::scoped_lock lock(t.mutex);
        const auto now = SteadyClock::now();
        if (t.lastSweep && now - *t.lastSweep < kSweepEvery) return;
        t.lastSweep = now;
    }
    (void)sweep(std::time(nullptr));
}

void resetSweepForTesting() {
    auto& t = mrd::timers();
    std::scoped_lock lock(t.mutex);
    t.lastSweep.reset();
}

// ---- the core ---------------------------------------------------------------------------------------------------------

std::optional<uint32_t> askOf(const uint32_t vaultId, const uint32_t peerId) {
    if (const auto c = mrd::Q::core(vaultId); c && c->ask_override) return c->ask_days;
    return mrd::Q::peer(peerId).ask_days;
}

uint32_t wireAsk(const uint32_t vaultId, const uint32_t peerId) { return askOf(vaultId, peerId).value_or(0); }

bool supported(const uint32_t peerId) {
    {
        auto& t = mrd::timers();
        std::scoped_lock lock(t.mutex);
        if (t.supports) return t.supports(peerId);
    }
    const auto links = vh::peer::linkService();
    if (!links) return false;
    const auto h = links->health(peerId);
    return h.connected && std::ranges::find(h.features, vh::peer::kFeatureMirrorRetention) != h.features.end();
}

void setSupportedForTesting(std::function<bool(uint32_t peerId)> supports) {
    auto& t = mrd::timers();
    std::scoped_lock lock(t.mutex);
    t.supports = std::move(supports);
}

std::optional<HolderReport> reportFrom(const json& data) { return vh::mirror::opaque::retention::reportFrom(data); }

// ---- settings ---------------------------------------------------------------------------------------------------------

MirrorPeerRetention setForServer(const uint32_t peerId, const Change& change, const std::optional<uint32_t> actorId,
                                 const std::string& actorName) {
    using namespace mrd;
    if (change.empty()) return Q::peer(peerId);
    auto s = Q::peer(peerId);
    const auto before = serverJson(s);
    if (change.ask) s.ask_days = change.ask->inherit ? std::nullopt : change.ask->days;
    if (s.ask_days && (*s.ask_days < 1 || *s.ask_days > rule::kMaxDays))
        throw ops::Invalid(fmt::format("the ask is 1 to {} days, or off", rule::kMaxDays));
    if (change.keep_removed) s.keep_removed = change.keep_removed->value_or(false);
    if (change.own_days) s.own_days = change.own_days->inherit ? std::nullopt : change.own_days->days;
    if (s.own_days && *s.own_days > rule::kMaxDays)
        throw ops::Invalid(fmt::format("this server's own period is 0 to {} days, or none", rule::kMaxDays));
    if (change.at_end) s.at_end = change.at_end->value_or(std::string(rule::kHold));
    if (s.at_end != rule::kDiscard && s.at_end != rule::kHold) throw ops::Invalid("at_end is discard or hold");
    s.peer_id = peerId;
    Q::setPeer(s, actorId);
    const auto after = Q::peer(peerId);
    audit::record({.action = "mirror.retention.server", .actor_id = actorId, .actor = actorName,
                   .details = {{"peer", peerId}, {"before", before}, {"after", serverJson(after)}}},
                  fmt::format("[mirror retention] {} set the mirror retention for linked server {}: asks {}; keeps the "
                              "mirrors it asks to remove: {}; own period {}, then {}",
                              actorName, peerId, daysText(after.ask_days, "nothing"), after.keep_removed ? "yes" : "no",
                              daysText(after.own_days, "none"), after.at_end));
    wakeStarter();   // the ask reaches that server's mirrors with their next grant
    return after;
}

void setForMirror(const uint32_t vaultId, const Change& change, const std::optional<uint32_t> actorId,
                  const std::string& actorName) {
    using namespace mrd;
    if (change.empty()) return;
    json details{{"vault", vaultId}};
    if (const auto core = Q::core(vaultId)) {
        if (change.holderPart())
            throw ops::Invalid("this server is that vault's core: it sets only what it asks the mirror node (--ask); how "
                               "long an orphaned copy is kept there is that server's to decide");
        if (change.ask) {
            const auto& a = *change.ask;
            if (!a.inherit && a.days && (*a.days < 1 || *a.days > rule::kMaxDays))
                throw ops::Invalid(fmt::format("the ask is 1 to {} days, off or default", rule::kMaxDays));
            (void)Q::setAsk(vaultId, a.days, !a.inherit);
            details["side"] = "core";
            details["peer"] = core->peer_id;
            details["ask_days"] = a.inherit ? json("default") : optionalJson(a.days);
        }
    } else if (const auto copy = Q::copy(vaultId)) {
        if (change.ask)
            throw ops::Invalid("that vault is held here as another server's mirror: its core sets what it asks; this "
                               "server sets --keep-removed, --days and --at-end");
        auto c = *copy;
        if (change.keep_removed) c.keep_removed = *change.keep_removed;
        if (change.own_days) {
            c.own_days_override = !change.own_days->inherit;
            c.own_days = change.own_days->inherit ? std::nullopt : change.own_days->days;
            if (c.own_days && *c.own_days > rule::kMaxDays)
                throw ops::Invalid(fmt::format("the mirror's own period is 0 to {} days, none or default", rule::kMaxDays));
        }
        if (change.at_end) c.at_end = *change.at_end;
        Q::setCopy(c);
        details["side"] = "mirror";
        details["peer"] = c.peer_id;
        if (const auto p = policyOf(vaultId)) details["policy"] = policyJson(*p);
    } else if (vh::mirror::start::mirroredOrStarting(vaultId)) {
        throw ops::Invalid("the mirror of that vault has not begun yet: until it has, the linked server's ask applies "
                           "(vh mirror retain-default); set this mirror's own once it has begun");
    } else {
        throw ops::NotFound("vault " + std::to_string(vaultId) + " is not mirrored here");
    }
    audit::record({.action = "mirror.retention.mirror", .actor_id = actorId, .actor = actorName, .vault_id = vaultId,
                   .details = details},
                  fmt::format("[mirror retention] {} set the retention of vault {}'s mirror ({} side)", actorName, vaultId,
                              details.value("side", std::string("?"))));
    wakeStarter();
}

json serverJson(const MirrorPeerRetention& s) {
    using namespace mrd;
    return {{"peer_id", s.peer_id},
            {"ask_days", optionalJson(s.ask_days)},
            {"keep_removed", s.keep_removed},
            {"own_days", optionalJson(s.own_days)},
            {"at_end", s.at_end},
            {"set_by", optionalJson(s.set_by)},
            {"set_at", optionalTime(s.set_at)}};
}

// ---- what each side shows ---------------------------------------------------------------------------------------------

json coreJson(const CoreView& v) {
    using namespace mrd;
    json holder = nullptr;
    if (v.holder)
        holder = {{"keep_removed", v.holder->keep_removed},
                  {"days", optionalJson(v.holder->days)},
                  {"at_end", v.holder->at_end},
                  {"reported_at", optionalTime(v.reported_at)}};
    return {{"side", "core"},
            {"ask_days", optionalJson(v.ask)},
            {"ask_source", v.source},
            {"told", v.told ? json(*v.told) : json(nullptr)},
            {"holder", std::move(holder)},
            {"core_ask_days", nullptr},
            {"policy", nullptr},
            {"discard_at", optionalTime(v.discard_at)},
            {"held", v.held}};
}

json copyJson(const Policy& p) {
    using namespace mrd;
    return {{"side", "mirror"},
            {"ask_days", nullptr},
            {"ask_source", nullptr},
            {"told", nullptr},
            {"holder", nullptr},
            {"core_ask_days", optionalJson(p.core_ask)},
            {"policy", policyJson(p)},
            {"discard_at", optionalTime(p.discard_at)},
            {"held", p.held()}};
}

json mirroredJson(const uint32_t vaultId, const std::string& role,
                  const std::optional<db::query::mirror::Offer>& latestOffer) {
    using namespace mrd;
    if (role == "mirror" || role == "orphaned") {
        if (const auto p = policyOf(vaultId)) return copyJson(*p);
        return nullptr;
    }
    if (role == "core") {
        const auto c = Q::core(vaultId);
        if (!c) return nullptr;
        const auto server = Q::peer(c->peer_id).ask_days;
        CoreView v;
        v.ask = c->ask_override ? c->ask_days : server;
        v.source = c->ask_override ? "mirror" : server ? "server" : "default";
        if (supported(c->peer_id)) v.told = c->ask_told.has_value() && *c->ask_told == v.ask.value_or(0);
        v.holder = c->holder;
        v.reported_at = c->holder_reported_at;
        return coreJson(v);
    }
    // No core row: a start still running on this side, or a mirror that ended here (the cancel's record).
    if (!latestOffer || latestOffer->side != "core") return nullptr;
    const auto& o = *latestOffer;
    const auto r = Q::offer(o.id);
    CoreView v;
    if (!o.finished()) {
        v.ask = Q::peer(o.peer_id).ask_days;
        v.source = v.ask ? "server" : "default";
        if (supported(o.peer_id) && !o.notify) v.told = r.retain_days.value_or(0) == v.ask.value_or(0);
    } else if (o.state == "cancelled") {
        v.ask = r.retain_days && *r.retain_days > 0 ? r.retain_days : std::nullopt;
        v.source = "at_end";
        if (o.copy_outcome == std::optional<std::string>("kept")) {
            v.discard_at = r.copy_discard_at;
            v.held = !r.copy_discard_at && r.holder_reported_at.has_value();
        }
    } else {
        return nullptr;
    }
    v.holder = r.holder;
    v.reported_at = r.holder_reported_at;
    return coreJson(v);
}

}
