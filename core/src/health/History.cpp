#include "health/History.hpp"

#include "db/Transactions.hpp"
#include "db/query/health/FindingEvent.hpp"
#include "log/Registry.hpp"

#include <pqxx/pqxx>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>
#include <mutex>

namespace vh::health::history {

namespace {

using Stored = db::query::health::FindingEvent;

constexpr std::uint64_t kWeek = 7 * 86400;
constexpr std::uint64_t kPurgeEvery = 3600;

struct Recorder {
    std::mutex mutex;                      // one evaluation at a time compares and writes
    std::map<Key, Event> missed;           // opened while the database was away
    std::uint64_t purgedAt = 0;
};

Recorder& recorder() {
    static Recorder held;
    return held;
}

std::atomic<bool>& paused() {
    static std::atomic<bool> value{false};
    return value;
}

std::atomic<bool>& startRecorded() {
    static std::atomic<bool> value{false};
    return value;
}

Event openedEvent(const Active& raised, const std::uint64_t at) {
    return {.cls = raised.code, .subject = raised.subject, .kind = "opened", .severity = raised.severity, .message = raised.message,
            .at = at, .openedAt = at, .evidence = raised.why.evidence, .subjects = raised.why.subjects};
}

// The rule as it was, with what the card shows of it now. A value no card shows is unknown.
std::vector<Evidence> evidenceNow(const Event& last, const Seen& seen, const std::uint64_t now) {
    const auto* cls = findClass(last.cls);
    auto out = last.evidence;
    for (auto& e : out) {
        e.value.reset();
        e.observedAt = now;
        if (!e.metricKey || !cls) continue;
        if (const auto it = seen.metrics.find({cls->cardId, *e.metricKey}); it != seen.metrics.end()) e.value = it->second;
    }
    return out;
}

// What an operation's error said can hold a path, and the history outlives the operation: it says that one failed, not on what.
void withoutErrorTexts(std::vector<Event>& events) {
    for (auto& e : events)
        for (auto& s : e.subjects)
            if (s.kind == "operation" && s.at) s.detail.reset();
}

}

std::set<std::string> unknownClasses(const std::vector<Active>& active, const Seen& seen) {
    constexpr std::string_view suffix = ".unavailable";
    auto out = seen.unchecked;
    std::set<std::string> cards;
    for (const auto& raised : active)
        if (raised.code.ends_with(suffix)) cards.insert(raised.code.substr(0, raised.code.size() - suffix.size()));
    if (!cards.empty())
        for (const auto& cls : catalog())
            if (cards.contains(cls.cardId)) out.insert(cls.code);
    return out;
}

std::vector<Event> changes(const std::vector<Event>& open, const std::vector<Active>& active, const Seen& seen, const std::uint64_t now) {
    std::vector<Event> out;
    std::map<Key, const Event*> last;
    for (const auto& e : open) last[{e.cls, e.subject}] = &e;

    std::set<Key> raisedNow;
    for (const auto& raised : active) {
        const Key key{raised.code, raised.subject};
        if (!raisedNow.insert(key).second) continue;
        const auto it = last.find(key);
        if (it == last.end()) {
            out.push_back(openedEvent(raised, now));
        } else if (it->second->severity != raised.severity) {
            auto e = openedEvent(raised, now);
            e.kind = "severity_changed";
            e.previousSeverity = it->second->severity;
            e.openedAt = it->second->openedAt;
            out.push_back(std::move(e));
        }
    }

    const auto unknown = unknownClasses(active, seen);
    for (const auto& [key, e] : last) {
        if (raisedNow.contains(key) || unknown.contains(key.first)) continue;
        out.push_back({.cls = e->cls, .subject = e->subject, .kind = "cleared", .severity = e->severity, .at = now,
                       .openedAt = e->openedAt, .evidence = evidenceNow(*e, seen, now), .subjects = e->subjects});
    }
    return out;
}

std::map<Key, Since> record(const std::vector<Active>& active, const Seen& seen, const std::uint64_t now) noexcept {
    std::map<Key, Since> out;
    if (paused().load(std::memory_order_acquire)) return out;
    auto& held = recorder();
    try {
        std::scoped_lock lock(held.mutex);
        try {
            db::Transactions::exec("health::history::record", [&](pqxx::work& txn) {
                auto open = Stored::open(txn);
                std::vector<Event> added;
                // What opened while nothing could be written opened then, not now.
                for (const auto& [key, e] : held.missed) {
                    if (std::ranges::any_of(open, [&](const auto& o) { return o.cls == key.first && o.subject == key.second; })) continue;
                    added.push_back(e);
                    open.push_back(e);
                }
                const auto fresh = changes(open, active, seen, now);
                added.insert(added.end(), fresh.begin(), fresh.end());
                withoutErrorTexts(added);
                Stored::add(txn, added);
                if (now >= held.purgedAt + kPurgeEvery) Stored::purge(txn, now);

                out.clear();   // the transaction may have been tried before
                const auto counts = Stored::openedSince(txn, now > kWeek ? now - kWeek : 0);
                const auto count = [&](const Key& key) {
                    const auto it = counts.find(key);
                    return it == counts.end() ? std::uint64_t{0} : it->second;
                };
                for (const auto& e : open) out[{e.cls, e.subject}] = {.openedAt = e.openedAt, .opened7d = count({e.cls, e.subject})};
                for (const auto& e : fresh) {
                    if (e.kind == "cleared") out.erase({e.cls, e.subject});
                    else out[{e.cls, e.subject}] = {.openedAt = e.openedAt, .opened7d = count({e.cls, e.subject})};
                }
            });
            held.missed.clear();
            if (now >= held.purgedAt + kPurgeEvery) held.purgedAt = now;
        } catch (const std::exception& e) {
            log::Registry::vaulthalla()->debug("[health] history not recorded: {}", e.what());
            // Whether one of these was open before is not known until the database answers: only then is it told apart.
            out.clear();
            for (const auto& raised : active) held.missed.try_emplace({raised.code, raised.subject}, openedEvent(raised, now));
        }
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[health] history: {}", e.what());
    }
    return out;
}

bool recordServerStart(const std::string& version) noexcept {
    if (startRecorded().load(std::memory_order_acquire)) return true;
    static const auto started = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                               std::chrono::system_clock::now().time_since_epoch()).count());
    try {
        db::query::health::ServerStart::add(started, version);
        startRecorded().store(true, std::memory_order_release);
        return true;
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->debug("[health] server start not recorded: {}", e.what());
        return false;
    }
}

void setPaused(const bool value) noexcept { paused().store(value, std::memory_order_release); }

void resetForTesting() {
    auto& held = recorder();
    std::scoped_lock lock(held.mutex);
    held.missed.clear();
    held.purgedAt = 0;
    startRecorded().store(false, std::memory_order_release);
    setPaused(false);
}

}
