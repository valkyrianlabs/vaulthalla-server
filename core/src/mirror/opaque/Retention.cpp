#include "mirror/opaque/Retention.hpp"

#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/Wire.hpp"

#include "audit/Trail.hpp"
#include "log/Registry.hpp"
#include "mirror/start/Start.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <fmt/format.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <map>
#include <mutex>

namespace vh::mirror::opaque::retention {

namespace opaque_retention_detail {

using L = vh::db::query::mirror::OpaqueLinks;
using Q = vh::db::query::mirror::OpaqueRetention;
using SteadyClock = std::chrono::steady_clock;
namespace store = vh::vault::opaque;

constexpr std::chrono::seconds kSweepEvery{60};
constexpr std::chrono::seconds kAskRetry{30};
constexpr std::chrono::seconds kAskGone{3600};   // the holder answered not_found: its copy is gone or not ours

struct Timers {
    std::mutex mutex;
    std::optional<SteadyClock::time_point> lastSweep;
    std::map<uint32_t, SteadyClock::time_point> askAt;   // core row -> not before
};

Timers& timers() {
    static Timers t;
    return t;
}

bool digitsOnly(const std::string& s) {
    return !s.empty() && s.size() <= 6 && std::ranges::all_of(s, [](const unsigned char c) { return std::isdigit(c) != 0; });
}

std::optional<std::time_t> discardAt(const std::optional<std::time_t> closedAt, const std::optional<uint32_t> days,
                                     const std::string& atEnd) {
    if (!closedAt || !days || atEnd != kDiscard) return std::nullopt;
    return *closedAt + static_cast<std::time_t>(*days) * kDay;
}

json optionalJson(const std::optional<uint32_t>& v) { return v ? json(*v) : json(nullptr); }
json optionalTime(const std::optional<std::time_t>& t) { return t ? json(static_cast<int64_t>(*t)) : json(nullptr); }

std::string daysText(const std::optional<uint32_t>& d, const char* none) {
    return d ? fmt::format("{} day(s)", *d) : std::string(none);
}

void wakeOffers() { vh::mirror::start::Service::instance()->wake(); }

}

namespace ord = opaque_retention_detail;

// ---- parsing ----------------------------------------------------------------------------------------------------------

DaysChoice daysFrom(const std::string& text, const std::string& what, const bool allowZero) {
    if (text == "default") return {.inherit = true};
    if (text == "off" || text == "none") return {};
    if (!ord::digitsOnly(text))
        throw ops::Invalid(fmt::format("{} is a number of days (0 to {}), off/none or default", what,
                                       wire::kMaxRetainDays));
    const auto n = static_cast<uint32_t>(std::strtoul(text.c_str(), nullptr, 10));
    if (n > wire::kMaxRetainDays || (n == 0 && !allowZero))
        throw ops::Invalid(fmt::format("{} is {} to {} days, off/none or default", what, allowZero ? 0 : 1,
                                       wire::kMaxRetainDays));
    return {.days = n};
}

std::optional<bool> keepFrom(const std::string& text) {
    if (text == "on") return true;
    if (text == "off") return false;
    if (text == "default") return std::nullopt;
    throw ops::Invalid("keep_removed is on, off or default");
}

std::optional<std::string> atEndFrom(const std::string& text) {
    if (text == kDiscard || text == kHold) return text;
    if (text == "default") return std::nullopt;
    throw ops::Invalid("at_end is discard, hold or default");
}

Change changeFrom(const json& payload) {
    Change c;
    if (!payload.is_object()) return c;
    const auto days = [&](const char* key, const bool allowZero) -> std::optional<DaysChoice> {
        const auto it = payload.find(key);
        if (it == payload.end() || it->is_null()) return std::nullopt;
        if (it->is_string()) return daysFrom(it->get<std::string>(), key, allowZero);
        if (it->is_number_integer() && it->get<int64_t>() >= 0 && it->get<int64_t>() <= wire::kMaxRetainDays) {
            const auto n = static_cast<uint32_t>(it->get<int64_t>());
            if (n == 0 && !allowZero) return DaysChoice{};   // an ask of 0 days is off
            return DaysChoice{.days = n};
        }
        throw ops::Invalid(fmt::format("{} is a number of days (0 to {}) or a word (off, none, default)", key,
                                       wire::kMaxRetainDays));
    };
    if (const auto a = days("ask_days", false)) c.ask = *a;
    if (const auto d = days("days", true)) c.own_days = *d;
    if (const auto it = payload.find("keep_removed"); it != payload.end() && !it->is_null()) {
        if (it->is_boolean()) c.keep_removed = std::optional<bool>(it->get<bool>());
        else if (it->is_string()) c.keep_removed = keepFrom(it->get<std::string>());
        else throw ops::Invalid("keep_removed is a boolean or default");
    }
    if (const auto it = payload.find("at_end"); it != payload.end() && !it->is_null()) {
        if (!it->is_string()) throw ops::Invalid("at_end is discard, hold or default");
        c.at_end = atEndFrom(it->get<std::string>());
    }
    return c;
}

// ---- the policy -------------------------------------------------------------------------------------------------------

Policy resolve(const db::query::mirror::OpaqueCopyRetention& c, const db::query::mirror::OpaquePeerRetention& s) {
    Policy p;
    p.copy = c.vault_id;
    p.peer_id = c.peer_id;
    p.owner_ask = c.owner_ask && *c.owner_ask > 0 ? c.owner_ask : std::nullopt;
    if (c.keep_removed) {
        p.keep_removed = *c.keep_removed;
        p.keep_removed_source = "copy";
    } else if (s.set) {
        p.keep_removed = s.keep_removed;
        p.keep_removed_source = "server";
    }
    if (c.own_days_override) {
        p.own_days = c.own_days;
        p.own_days_source = "copy";
    } else if (s.set && s.own_days) {
        p.own_days = s.own_days;
        p.own_days_source = "server";
    }
    if (c.at_end) {
        p.at_end = *c.at_end;
        p.at_end_source = "copy";
    } else if (s.set) {
        p.at_end = s.at_end;
        p.at_end_source = "server";
    }
    if (p.owner_ask && p.own_days) p.days = std::max(*p.owner_ask, *p.own_days);
    else if (p.owner_ask) p.days = p.owner_ask;
    else p.days = p.own_days;
    p.closed_at = c.closed_at;
    p.discard_at = ord::discardAt(p.closed_at, p.days, p.at_end);
    return p;
}

Policy policyOf(const uint32_t copy) {
    const auto c = ord::Q::copy(copy);
    if (!c) throw ops::NotFound("no opaque vault " + std::to_string(copy) + " is held here");
    return resolve(*c, c->peer_id ? ord::Q::peer(*c->peer_id) : db::query::mirror::OpaquePeerRetention{});
}

json policyJson(const Policy& p) {
    return {{"copy", p.copy},
            {"owner_ask_days", ord::optionalJson(p.owner_ask)},
            {"keep_removed", p.keep_removed},
            {"own_days", ord::optionalJson(p.own_days)},
            {"at_end", p.at_end},
            {"days", ord::optionalJson(p.days)},
            {"sources", {{"keep_removed", p.keep_removed_source}, {"own_days", p.own_days_source},
                         {"at_end", p.at_end_source}}},
            {"closed_at", ord::optionalTime(p.closed_at)},
            {"discard_at", ord::optionalTime(p.discard_at)},
            {"held", p.held()}};
}

json reportOf(const Policy& p) {
    json out{{"keep_removed", p.keep_removed}, {"at_end", p.at_end}};
    if (p.days) out["retain_days"] = *p.days;
    return out;
}

// ---- the holder -------------------------------------------------------------------------------------------------------

void askReceived(const uint32_t copy, const uint32_t days) {
    ord::Q::setOwnerAsk(copy, days == 0 ? std::nullopt : std::optional<uint32_t>(days));
}

bool keepsRemoved(const uint32_t copy) {
    try {
        return policyOf(copy).keep_removed;
    } catch (const ops::NotFound&) {
        return false;
    }
}

SweepResult sweep(const std::time_t now) {
    using namespace ord;
    SweepResult out;
    for (const auto copy : Q::closedCopies()) {
        Policy p;
        try {
            p = policyOf(copy);
        } catch (const ops::NotFound&) {
            continue;   // removed meanwhile
        }
        if (!p.discard_at || *p.discard_at > now) continue;
        std::vector<OpaqueLink> rows;
        store::RemoveResult removed;
        bool discarded = false;
        try {
            std::scoped_lock lock(stepMutex());
            // Only an orphan, and no claim over the link is granted while it goes (the claims' lock is held).
            discarded = orphans::discardIfOrphan(copy, [&] {
                rows = L::forVault(copy, "host");
                removed = store::remove(copy);
                for (const auto& row : rows)
                    if (row.state == "ended")
                        (void)L::transition(row.id, {"ended"},
                                            {.to = "removed", .notify = false, .reason = std::string(kExpired),
                                             .detail = "its retention ended: the copy was discarded here",
                                             .copy_outcome = "removed"});
            });
        } catch (const ops::Refused& e) {
            // A dump or a claim in place holds it: the next sweep tries again.
            log::Registry::sync()->info("[opaque retention] Opaque vault {} is past its retention but {}: kept for "
                                        "now",
                                        copy, e.what());
        } catch (const ops::NotFound&) {
            continue;
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[opaque retention] Opaque vault {} could not be discarded: {}", copy, e.what());
        }
        if (!discarded) {
            out.waiting.push_back(copy);
            continue;
        }
        out.discarded.push_back(copy);
        audit::record({.action = "opaque.copy.discard", .outcome = audit::Outcome::Info, .vault_id = copy,
                       .details = {{"copy", copy}, {"peer", optionalJson(p.peer_id)},
                                   {"reason", std::string(kExpired)}, {"days", optionalJson(p.days)},
                                   {"closed_at", optionalTime(p.closed_at)}, {"discard_at", optionalTime(p.discard_at)},
                                   {"objects", removed.objects}, {"generations", removed.generations},
                                   {"bytes", removed.bytes}}},
                      fmt::format("[opaque retention] Discarded opaque vault {} (an orphaned copy of linked server {}): "
                                  "its retention of {} ended",
                                  copy, p.peer_id ? std::to_string(*p.peer_id) : std::string("?"),
                                  daysText(p.days, "no days")));
    }
    return out;
}

void sweepIfDue() {
    using namespace ord;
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
    auto& t = ord::timers();
    std::scoped_lock lock(t.mutex);
    t.lastSweep.reset();
}

// ---- the key owner ----------------------------------------------------------------------------------------------------

std::optional<uint32_t> askOf(const OpaqueLink& link) {
    if (link.retain_days_override) return link.retain_days;
    return ord::Q::peer(link.peer_id).ask_days;
}

uint32_t wireAsk(const OpaqueLink& link) { return askOf(link).value_or(0); }

bool supported(const uint32_t peerId) {
    const auto t = wire::transport();
    return t.supports && t.supports(peerId, vh::peer::kFeatureOpaqueRetention);
}

std::optional<db::query::mirror::HolderReport> reportFrom(const json& data) {
    if (!data.is_object() || !data.contains("at_end") || !data.at("at_end").is_string()) return std::nullopt;
    db::query::mirror::HolderReport r;
    r.at_end = data.at("at_end").get<std::string>();
    if (r.at_end != kDiscard && r.at_end != kHold) return std::nullopt;
    if (const auto k = data.find("keep_removed"); k != data.end() && k->is_boolean()) r.keep_removed = k->get<bool>();
    if (const auto d = data.find("retain_days"); d != data.end()) {
        if (!d->is_number_integer() || d->get<int64_t>() < 0 || d->get<uint64_t>() > wire::kMaxRetainDays)
            return std::nullopt;
        r.days = static_cast<uint32_t>(d->get<uint64_t>());
    }
    if (const auto t = data.find("discard_at"); t != data.end()) {
        if (!t->is_number_integer() || t->get<int64_t>() < 0 || t->get<uint64_t>() > (uint64_t{1} << 62))
            return std::nullopt;
        r.discard_at = static_cast<std::time_t>(t->get<uint64_t>());
    }
    return r;
}

void tellAsks() {
    using namespace ord;
    const auto t = wire::transport();
    if (!t.request || !t.upSince) return;
    for (const auto& l : L::linkedAsCore()) {
        if (!t.upSince(l.peer_id) || !supported(l.peer_id)) continue;
        {
            auto& tm = timers();
            std::scoped_lock lock(tm.mutex);
            if (const auto it = tm.askAt.find(l.id); it != tm.askAt.end() && SteadyClock::now() < it->second) continue;
        }
        const auto want = wireAsk(l);
        if (l.retain_days_told == want) continue;
        const auto payload = wire::build(wire::kRetention, {{"vault_uid", vl::keykit::toBase32(l.vault_uid)},
                                                            {"retain_days", want}});
        const auto a = wire::request(l.peer_id, wire::kRetention, payload, std::chrono::seconds(15));
        std::optional<json> data;
        std::string code;
        if (a && a->value("status", "") == "OK") {
            try {
                data = json(wire::parseReply(wire::kRetention, a->contains("data") ? a->at("data") : json::object()));
            } catch (const ops::Invalid&) {
                code = "invalid";
            }
        } else if (a && a->contains("data") && a->at("data").is_object()) {
            code = a->at("data").value("code", std::string());
        }
        if (!data) {
            auto& tm = timers();
            std::scoped_lock lock(tm.mutex);
            tm.askAt[l.id] = SteadyClock::now() + (code == "not_found" ? kAskGone : kAskRetry);
            continue;
        }
        L::recordTold(l.id, want, reportFrom(*data));
    }
}

void resetAsksForTesting() {
    auto& t = ord::timers();
    std::scoped_lock lock(t.mutex);
    t.askAt.clear();
}

// ---- settings ---------------------------------------------------------------------------------------------------------

db::query::mirror::OpaquePeerRetention setForServer(const uint32_t peerId, const Change& change,
                                                    const std::optional<uint32_t> actorId, const std::string& actorName) {
    using namespace ord;
    if (change.empty()) return Q::peer(peerId);
    auto s = Q::peer(peerId);
    const auto before = serverJson(s);
    if (change.ask) s.ask_days = change.ask->inherit ? std::nullopt : change.ask->days;
    if (s.ask_days && (*s.ask_days < 1 || *s.ask_days > wire::kMaxRetainDays))
        throw ops::Invalid(fmt::format("the ask is 1 to {} days, or off", wire::kMaxRetainDays));
    if (change.keep_removed) s.keep_removed = change.keep_removed->value_or(false);
    if (change.own_days) s.own_days = change.own_days->inherit ? std::nullopt : change.own_days->days;
    if (s.own_days && *s.own_days > wire::kMaxRetainDays)
        throw ops::Invalid(fmt::format("this server's own period is 0 to {} days, or none", wire::kMaxRetainDays));
    if (change.at_end) s.at_end = change.at_end->value_or(std::string(kHold));
    if (s.at_end != kDiscard && s.at_end != kHold) throw ops::Invalid("at_end is discard or hold");
    s.peer_id = peerId;
    Q::setPeer(s, actorId);
    const auto after = Q::peer(peerId);
    audit::record({.action = "opaque.retention.server", .actor_id = actorId, .actor = actorName,
                   .details = {{"peer", peerId}, {"before", before}, {"after", serverJson(after)}}},
                  fmt::format("[opaque retention] {} set the opaque copy retention for linked server {}: asks {}; keeps "
                              "copies it asks to remove: {}; own period {}, then {}",
                              actorName, peerId, daysText(after.ask_days, "nothing"),
                              after.keep_removed ? "yes" : "no", daysText(after.own_days, "none"), after.at_end));
    wakeOffers();   // the ask reaches that server's copies at the next tick
    return after;
}

OpaqueLink setForCopy(const OpaqueLink& link, const Change& change, const std::optional<uint32_t> actorId,
                      const std::string& actorName) {
    using namespace ord;
    if (change.empty()) return link;
    json details{{"peer", link.peer_id}, {"side", link.side}, {"link_uid", link.link_uid}};
    if (link.side == "core") {
        if (change.holderPart())
            throw ops::Invalid("this server owns that copy's keys: it sets only what it asks the other server (--ask); "
                               "how long the copy is kept there is that server's to decide");
        if (change.ask) {
            const auto& a = *change.ask;
            if (!a.inherit && a.days && (*a.days < 1 || *a.days > wire::kMaxRetainDays))
                throw ops::Invalid(fmt::format("the ask is 1 to {} days, off or default", wire::kMaxRetainDays));
            L::setRetainDays(link.id, a.days, !a.inherit);
            details["ask_days"] = a.inherit ? json("default") : optionalJson(a.days);
        }
    } else {
        if (change.ask)
            throw ops::Invalid("that copy is held here for another server: its key owner sets what it asks; this server "
                               "sets --keep-removed, --days and --at-end");
        if (!link.vault_id || !Q::copy(*link.vault_id))
            throw ops::Refused("opaque_copy_not_held", "no copy is held here for that link (it is " + link.state + ")");
        auto c = *Q::copy(*link.vault_id);
        if (change.keep_removed) c.keep_removed = *change.keep_removed;
        if (change.own_days) {
            c.own_days_override = !change.own_days->inherit;
            c.own_days = change.own_days->inherit ? std::nullopt : change.own_days->days;
            if (c.own_days && *c.own_days > wire::kMaxRetainDays)
                throw ops::Invalid(fmt::format("the copy's own period is 0 to {} days, none or default",
                                               wire::kMaxRetainDays));
        }
        if (change.at_end) c.at_end = *change.at_end;
        Q::setCopy(c);
        details["policy"] = policyJson(policyOf(*link.vault_id));
    }
    audit::record({.action = "opaque.retention.copy", .actor_id = actorId, .actor = actorName,
                   .vault_id = link.vault_id, .details = details},
                  fmt::format("[opaque retention] {} set the retention of opaque copy {} ({} side)", actorName, link.id,
                              link.side));
    wakeOffers();
    return L::byId(link.id).value_or(link);
}

json serverJson(const db::query::mirror::OpaquePeerRetention& s) {
    return {{"peer_id", s.peer_id},
            {"ask_days", ord::optionalJson(s.ask_days)},
            {"keep_removed", s.keep_removed},
            {"own_days", ord::optionalJson(s.own_days)},
            {"at_end", s.at_end},
            {"set_by", ord::optionalJson(s.set_by)},
            {"set_at", ord::optionalTime(s.set_at)}};
}

json linkJson(const OpaqueLink& l) {
    if (l.side == "core") return linkJson(l, l.retain_days_override ? std::nullopt : ord::Q::peer(l.peer_id).ask_days,
                                          std::nullopt);
    std::optional<Policy> policy;
    if (l.vault_id && (l.state == "linked" || l.state == "ended")) {
        try {
            policy = policyOf(*l.vault_id);
        } catch (const ops::NotFound&) {
        }
    }
    return linkJson(l, std::nullopt, policy);
}

json linkJson(const OpaqueLink& l, const std::optional<uint32_t> serverAsk, const std::optional<Policy>& policy) {
    using namespace ord;
    json out{{"ask_days", nullptr},       {"ask_source", nullptr}, {"told", nullptr}, {"holder", nullptr},
             {"owner_ask_days", nullptr}, {"policy", nullptr},     {"discard_at", nullptr}, {"held", false}};
    if (l.side == "core") {
        const auto ask = l.retain_days_override ? l.retain_days : serverAsk;
        out["ask_days"] = optionalJson(ask);
        out["ask_source"] = l.retain_days_override ? "copy" : ask ? "server" : "default";
        out["told"] = l.retain_days_told.has_value() && *l.retain_days_told == ask.value_or(0);
        if (l.holder_reported_at)
            out["holder"] = {{"keep_removed", l.holder_keep_removed.value_or(false)},
                             {"days", optionalJson(l.holder_days)},
                             {"at_end", l.holder_at_end ? json(*l.holder_at_end) : json(nullptr)},
                             {"reported_at", optionalTime(l.holder_reported_at)}};
        if (l.state == "ended" && l.copy_outcome == std::optional<std::string>("kept")) {
            out["discard_at"] = optionalTime(l.copy_discard_at);
            out["held"] = !l.copy_discard_at && l.holder_reported_at.has_value();
        }
        return out;
    }
    out["owner_ask_days"] = optionalJson(l.retain_days);
    if (policy) {
        out["owner_ask_days"] = optionalJson(policy->owner_ask);
        out["policy"] = policyJson(*policy);
        out["discard_at"] = optionalTime(policy->discard_at);
        out["held"] = policy->held();
    }
    return out;
}

}
