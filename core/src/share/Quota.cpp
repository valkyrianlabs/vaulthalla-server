#include "share/Quota.hpp"

#include "config/Registry.hpp"
#include "units/Size.hpp"

#include <nlohmann/json.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <list>
#include <map>
#include <mutex>
#include <utility>

namespace vh::share::quota {

namespace quota_detail {

using Clock = std::chrono::steady_clock;

constexpr std::chrono::minutes kSameReference{10};
constexpr std::chrono::hours kReferenceHour{1};
constexpr unsigned kReferencesAnHour = 60;  // of one link: each is a line in the audit trail

std::atomic<int64_t> keptMs{std::chrono::duration_cast<std::chrono::milliseconds>(kKept).count()};

// Without the letters and digits that look alike: people read it to each other.
[[nodiscard]] std::string newReference() {
    static constexpr char kLetters[] = "23456789ABCDEFGHJKMNPQRSTVWXYZ";
    std::string out;
    for (int i = 0; i < 8; ++i) {
        if (i == 4) out += '-';
        out += kLetters[randombytes_uniform(sizeof(kLetters) - 1)];
    }
    return out;
}

struct Rule {
    uint64_t volume;
    std::string period;
    std::chrono::hours window;
};
[[nodiscard]] std::optional<Rule> rule() {
    const auto& sharing = config::Registry::get().sharing;
    if (!sharing.enable_max_share_bandwidth) return std::nullopt;
    return Rule{.volume = sharing.max_share_bandwidth_volume_bytes, .period = sharing.max_share_bandwidth_period,
                .window = config::shareBandwidthHours(sharing.max_share_bandwidth_period)};
}

}
namespace detail = quota_detail;

nlohmann::json roomJson(const uint64_t volume, const uint64_t left, const std::string_view period) {
    return {{"volume", volume}, {"left", left}, {"period", period}};
}

std::string_view per(const std::string_view period) { return period == "1w" ? "per week" : period == "1m" ? "per month" : "per day"; }

std::string story(const Shortage& why, const std::string& server) {
    using units::sizeText;
    const std::string what = why.upload ? "upload" : "download";
    std::string out = "This " + what + " can't start: the server's share quota " + (why.room ? "is used up.\n" : "is too small for it.\n");
    out += "It needs " + sizeText(why.needs) + ". " + server + " has " + sizeText(why.left) + " left of " + sizeText(why.volume) + " " + std::string(per(why.period)) + ".\n";
    if (why.room) {
        std::tm when{};
        gmtime_r(&*why.room, &when);
        std::array<char, 64> text{};
        (void)std::strftime(text.data(), text.size(), "%A, %d %B, %H:%M UTC", &when);
        out += std::string("There should be room from about ") + text.data() + ". The link still works.\n";
    } else {
        out += "It can never start with this setting.\n";
    }
    return out + "\nTell the administrator of " + server + ":\nShare quota reached. " + (why.upload ? "Upload" : "Download") + " of " + sizeText(why.needs) +
           " refused, " + sizeText(why.left) + " of " + sizeText(why.volume) + " " + std::string(per(why.period)) +
           " left.\nSetting: sharing.max_share_bandwidth_volume. Reference: " + why.reference + "\n";
}

struct Promise {
    struct Live {
        uint64_t left;
        detail::Clock::time_point moved;
    };
    Claim claim{};
    uint64_t room{0};   // put aside, and not gone through yet
    uint64_t spare{kLostInAll};
    bool kept{false};   // also when nobody is at it: something of it went through, or it is an upload
    std::map<uint64_t, Live> live{};
    detail::Clock::time_point idle{};

    // What a new connection may go on with: not what another one is busy with.
    [[nodiscard]] uint64_t free(const detail::Clock::time_point now) const {
        uint64_t busy = 0;
        for (const auto& [_, one] : live)
            if (now - one.moved < kStalled) busy += one.left;
        return room > busy ? room - busy : 0;
    }
};

class Ledger {
public:
    [[nodiscard]] std::optional<Standing> standing() {
        const auto rule = detail::rule();
        if (!rule) return std::nullopt;
        (void)traffic::Meter::instance()->hours();  // reads the database the first time, which nobody else should wait for
        std::scoped_lock lock(mutex_);
        return standingNow(*rule, traffic::Meter::instance()->hours());
    }

    [[nodiscard]] std::shared_ptr<Hold> take(const Claim& claim, const uint64_t length, const bool resume, const bool upload, const bool keep) {
        const auto rule = detail::rule();
        if (!rule) return nullptr;
        (void)traffic::Meter::instance()->hours();
        std::scoped_lock lock(mutex_);
        const auto hours = traffic::Meter::instance()->hours();
        const auto now = detail::Clock::now();
        auto promise = find(claim, resume, now);
        const auto standing = standingNow(*rule, hours);
        const auto pool = promise ? promise->free(now) : 0;
        const auto more = length > pool ? length - pool : 0;
        // It was let in for all of it, so what got lost on the way is not a reason to end it now.
        const auto lost = promise && promise->kept ? std::min({more, kLostOnTheWay, promise->spare}) : 0;
        if (more - lost > standing.left())
            throw Full(shortage(claim, *rule, hours, {.needs = length, .left = standing.left() + pool, .volume = rule->volume, .period = rule->period, .upload = upload}));
        if (!keep) return nullptr;
        if (!promise) promise = promises_.emplace_back(std::make_shared<Promise>(Promise{.claim = claim}));
        promise->claim.visitor = claim.visitor;
        promise->room += more;
        promise->spare -= lost;
        const auto id = ++last_;
        promise->live.emplace(id, Promise::Live{.left = length, .moved = now});
        return std::make_shared<Hold>(*this, std::move(promise), id, length);
    }

    void passed(Promise& promise, const uint64_t id, const uint64_t bytes) {
        std::scoped_lock lock(mutex_);
        promise.room -= std::min(promise.room, bytes);
        promise.kept = true;
        if (const auto it = promise.live.find(id); it != promise.live.end()) {
            it->second.left -= std::min(it->second.left, bytes);
            it->second.moved = detail::Clock::now();
        }
    }
    void leave(Promise& promise, const uint64_t id) {
        std::scoped_lock lock(mutex_);
        promise.live.erase(id);
        promise.idle = detail::Clock::now();
        tidy(promise.idle);
    }
    void rename(Promise& promise, const std::string& what) {
        std::scoped_lock lock(mutex_);
        promise.claim.what = what;
        promise.kept = true;
    }
    void release(const Claim& claim) {
        std::scoped_lock lock(mutex_);
        std::erase_if(promises_, [&](const auto& p) { return p->claim.party == claim.party && p->claim.what == claim.what; });
    }
    void forget() {
        std::scoped_lock lock(mutex_);
        promises_.clear();
        references_.clear();
    }

private:
    using Hours = std::map<std::time_t, uint64_t>;
    using System = std::chrono::system_clock;

    // Under the lock, all of them.

    void tidy(const detail::Clock::time_point now) {
        const std::chrono::milliseconds kept(detail::keptMs.load());
        std::erase_if(promises_, [&](const auto& p) { return p->live.empty() && (!p->kept || p->room == 0 || now - p->idle >= kept); });
    }

    [[nodiscard]] std::shared_ptr<Promise> find(const Claim& claim, const bool resume, const detail::Clock::time_point now) {
        tidy(now);
        std::shared_ptr<Promise> other;
        for (const auto& p : promises_) {
            if (p->claim.party != claim.party || p->claim.what != claim.what) continue;
            if (p->claim.visitor == claim.visitor) return p;
            const bool left = std::ranges::all_of(p->live, [&](const auto& one) { return now - one.second.moved >= kStalled; });
            if (resume && left && p->kept) other = p;
        }
        return other;
    }

    [[nodiscard]] Standing standingNow(const detail::Rule& rule, const Hours& hours) {
        tidy(detail::Clock::now());
        Standing out{.volume = rule.volume, .period = rule.period};
        for (auto it = hours.upper_bound(oldest(rule)); it != hours.end(); ++it) out.used += it->second;
        for (const auto& p : promises_) out.reserved += p->room;
        return out;
    }
    // An hour counts until the last minute of it is out of the window.
    [[nodiscard]] static std::time_t oldest(const detail::Rule& rule) {
        return System::to_time_t(System::now() - rule.window - std::chrono::hours(1));
    }

    [[nodiscard]] Shortage shortage(const Claim& claim, const detail::Rule& rule, const Hours& hours, Shortage out) {
        if (out.needs <= rule.volume) {
            // Hour by hour, the oldest goes first. What is put aside now goes through soon, and leaves with the last of them.
            auto missing = out.needs - std::min(out.needs, out.left);
            const auto gone = [&](const std::time_t hour) {
                return hour + std::chrono::seconds(std::chrono::hours(1) + rule.window).count();
            };
            for (auto it = hours.upper_bound(oldest(rule)); it != hours.end() && !out.room; ++it) {
                missing -= std::min(missing, it->second);
                if (missing == 0) out.room = gone(it->first);
            }
            if (!out.room) out.room = gone(System::to_time_t(std::chrono::ceil<std::chrono::hours>(System::now())));
        }
        const auto now = detail::Clock::now();
        std::erase_if(references_, [&](const Said& one) { return now - one.at > detail::kReferenceHour; });
        const auto of = [&](const Said& one) { return one.claim.party == claim.party; };
        const auto same = std::ranges::find_if(references_, [&](const Said& one) {
            return of(one) && one.claim.visitor == claim.visitor && one.claim.what == claim.what && one.needs == out.needs && now - one.at < detail::kSameReference;
        });
        if (same != references_.end()) {
            out.reference = same->reference;
        } else if (std::ranges::count_if(references_, of) >= detail::kReferencesAnHour) {
            out.reference = std::ranges::find_if(references_, of)->reference;
        } else {
            out.reference = detail::newReference();
            out.fresh = true;
            references_.push_front({.claim = claim, .needs = out.needs, .reference = out.reference, .at = now});
        }
        return out;
    }

    struct Said {
        Claim claim;
        uint64_t needs;
        std::string reference;
        detail::Clock::time_point at;
    };

    std::mutex mutex_;
    std::list<std::shared_ptr<Promise>> promises_;
    std::list<Said> references_;  // the last one first
    uint64_t last_{0};
};

namespace quota_detail {

// Never destroyed: a connection may still end while the process exits.
[[nodiscard]] Ledger& ledger() {
    static auto& value = *new Ledger;
    return value;
}

}

Hold::Hold(Ledger& ledger, std::shared_ptr<Promise> promise, const uint64_t id, const uint64_t length)
    : ledger_(ledger), promise_(std::move(promise)), id_(id), length_(length) {}
Hold::~Hold() { ledger_.leave(*promise_, id_); }
void Hold::passed(const uint64_t bytes) noexcept { ledger_.passed(*promise_, id_, bytes); }
void Hold::keepAs(const std::string& what) { ledger_.rename(*promise_, what); }

std::optional<Standing> standing() { return detail::ledger().standing(); }
std::shared_ptr<Hold> take(const Claim& claim, const uint64_t length, const bool resume, const bool upload) {
    return detail::ledger().take(claim, length, resume, upload, true);
}
void check(const Claim& claim, const uint64_t length, const bool resume, const bool upload) {
    (void)detail::ledger().take(claim, length, resume, upload, false);
}
void release(const Claim& claim) { detail::ledger().release(claim); }

void forgetForTesting() { detail::ledger().forget(); }
void setKeptForTesting(const std::chrono::milliseconds kept) { detail::keptMs.store(kept.count()); }

}
