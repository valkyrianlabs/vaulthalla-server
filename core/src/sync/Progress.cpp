#include "sync/Progress.hpp"
#include "json/Bounded.hpp"

#include <algorithm>
#include <cmath>
#include <functional>
#include <queue>
#include <string>
#include <unordered_map>
#include <utility>

namespace vh::sync::progress {

namespace {

constexpr double kEnoughSeconds = 20;       // measured stream-seconds before a number is answered
constexpr double kRememberSeconds = 1800;   // older measurements fade beyond this many stream-seconds
constexpr double kLoneGain = 1.5;           // what fewer files at once may each gain, at best
constexpr double kSmallFilesRemembered = 200;
constexpr auto kPassWindow = std::chrono::seconds(30);
constexpr auto kFileWindow = std::chrono::seconds(12);

// A provider's error text, as it may be kept and sent on: short, and UTF-8 whatever a proxy answered.
std::string shownError(std::string text) {
    if (text.size() > kMaxErrorBytes) text.resize(kMaxErrorBytes);
    const auto quoted = nlohmann::json(std::move(text)).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return vh::bounded_json::parse(quoted).get<std::string>();
}

double secondsOf(const Clock::duration d) { return std::chrono::duration<double>(d).count(); }

struct Simulated {
    double seconds{};    // until the last counted file is through
    std::optional<Eta::Alone> alone{};
};

// The files as a queue that `streams` workers take from the front: every moving file goes at the speed that many files
// at once were measured to have, a small one takes its usual time.
std::optional<Simulated> simulate(const std::vector<const Remaining*>& files, const std::size_t streams,
                                  const Rates& rates, const bool cautious) {
    struct Job {
        double end{};        // in moved bytes per stream, or in seconds for a small file
        const Remaining* file{};
        bool operator>(const Job& other) const { return end > other.end; }
    };
    std::priority_queue<Job, std::vector<Job>, std::greater<>> large, small;
    double now = 0, moved = 0, counted = 0;
    std::size_t next = 0;
    const auto take = [&] {
        while (next < files.size() && large.size() + small.size() < streams) {
            const auto* f = files[next++];
            if (f->bytes < Rates::kSmall && f->whole) small.push({now + rates.smallFileSeconds(), f});
            else large.push({moved + static_cast<double>(f->bytes), f});
        }
    };
    take();
    const auto startedWith = large.size() + small.size();
    std::optional<double> aloneFrom;
    Eta::Alone alone;
    while (!large.empty() || !small.empty()) {
        const auto active = large.size() + small.size();
        if (!aloneFrom && next == files.size() && active <= 2 && startedWith > 2 && !large.empty()) {
            aloneFrom = now;
            for (auto rest = large; !rest.empty(); rest.pop())
                if (const auto left = rest.top().end - moved; left >= 1) {   // less: it ends in this very moment
                    ++alone.files;
                    alone.bytes += static_cast<uint64_t>(left);
                }
        }
        std::optional<double> speed;
        if (!large.empty()) {
            speed = rates.perStream(active, cautious);
            if (!speed || *speed <= 0) return std::nullopt;
        }
        const double largeIn = large.empty() ? HUGE_VAL : std::max(large.top().end - moved, 0.0) / *speed;
        const double smallIn = small.empty() ? HUGE_VAL : std::max(small.top().end - now, 0.0);
        const double step = std::min(largeIn, smallIn);
        now += step;
        if (speed) moved += step * *speed;
        auto& ended = largeIn <= smallIn ? large : small;
        if (ended.top().file->counted) counted = now;
        ended.pop();
        take();
    }
    Simulated out{.seconds = counted, .alone = {}};
    if (aloneFrom && counted > *aloneFrom && counted - *aloneFrom >= counted / 4 && counted - *aloneFrom >= 600) {
        alone.time = std::chrono::seconds(std::llround(counted - *aloneFrom));
        alone.speed = static_cast<double>(alone.bytes) / (counted - *aloneFrom);
        out.alone = alone;
    }
    return out;
}

}

const char* toString(const Phase phase) noexcept {
    switch (phase) {
    case Phase::Preparing: return "preparing";
    case Phase::Comparing: return "comparing";
    case Phase::Transferring: return "transferring";
    case Phase::Finishing: return "finishing";
    }
    return "preparing";
}

const char* toString(const Direction direction) noexcept { return direction == Direction::Up ? "up" : "down"; }

const char* toString(const State state) noexcept {
    switch (state) {
    case State::Waiting: return "waiting";
    case State::Active: return "active";
    case State::Retrying: return "retrying";
    case State::Done: return "done";
    case State::Failed: return "failed";
    case State::NotDone: return "not_done";
    }
    return "waiting";
}

// ---- Rates -----------------------------------------------------------------------------------------------------------

void Rates::moved(const std::size_t streams, const uint64_t bytes, const double seconds) noexcept {
    if (streams == 0 || seconds <= 0) return;
    auto& sample = byStreams_[std::min(streams, kMaxStreams)];
    sample.bytes += static_cast<double>(bytes);
    sample.seconds += seconds;
    if (sample.seconds > kRememberSeconds) {
        sample.bytes *= kRememberSeconds / sample.seconds;
        sample.seconds = kRememberSeconds;
    }
}

void Rates::smallFile(const double seconds) noexcept {
    if (seconds < 0) return;
    smallSeconds_ += seconds;
    smallFiles_ += 1;
    if (smallFiles_ > kSmallFilesRemembered) {
        smallSeconds_ *= kSmallFilesRemembered / smallFiles_;
        smallFiles_ = kSmallFilesRemembered;
    }
}

double Rates::smallFileSeconds() const noexcept { return smallFiles_ >= 3 ? smallSeconds_ / smallFiles_ : 1.0; }

std::optional<double> Rates::perStream(const std::size_t streams, const bool cautious) const noexcept {
    const auto wanted = std::clamp<std::size_t>(streams, 1, kMaxStreams);
    std::optional<std::size_t> nearest;
    for (std::size_t k = 1; k <= kMaxStreams; ++k) {
        if (byStreams_[k].seconds < kEnoughSeconds) continue;
        const auto distance = [&](const std::size_t at) { return at > wanted ? at - wanted : wanted - at; };
        if (!nearest || distance(k) < distance(*nearest)) nearest = k;
    }
    if (!nearest) return std::nullopt;
    const auto measured = byStreams_[*nearest].bytes / byStreams_[*nearest].seconds;
    if (*nearest == wanted) return measured;
    const auto share = static_cast<double>(*nearest) / static_cast<double>(wanted);
    if (*nearest > wanted) return cautious ? measured : measured * std::min(share, kLoneGain);
    return cautious ? measured * share : measured;
}

std::optional<Eta> estimate(const std::vector<Remaining>& files, const std::size_t streams, const Rates& rates) {
    // Uploads first, then downloads, as the pass does (Executor); what is moving already before what waits. A relay is
    // fetched and sent one at a time, beside the uploads.
    std::vector<const Remaining*> queues[2];
    std::vector<const Remaining*> relays;
    for (const bool active : {true, false})
        for (const auto& f : files) {
            if (f.active != active) continue;
            if (f.relayed) relays.push_back(&f);
            else queues[f.direction == Direction::Up ? 0 : 1].push_back(&f);
        }
    const auto run = [&](const bool cautious) -> std::optional<Simulated> {
        Simulated all;
        for (std::size_t d = 0; d < 2; ++d) {
            auto one = simulate(queues[d], std::max<std::size_t>(streams, 1), rates, cautious);
            if (!one) return std::nullopt;
            if (d == 0 && !relays.empty()) {
                auto sent = simulate(relays, 1, rates, cautious);
                if (!sent) return std::nullopt;
                if (2 * sent->seconds > one->seconds) one = Simulated{.seconds = 2 * sent->seconds, .alone = {}};
            }
            all.seconds += one->seconds;
            if (one->alone && (!all.alone || one->alone->time > all.alone->time)) all.alone = one->alone;
        }
        return all;
    };
    if (std::ranges::none_of(files, &Remaining::counted)) return std::nullopt;
    const auto quick = run(false), slow = run(true);
    if (!quick || !slow) return std::nullopt;
    return Eta{.low = std::chrono::seconds(std::llround(std::min(quick->seconds, slow->seconds) * 0.9)),
               .high = std::chrono::seconds(std::llround(std::ceil(std::max(quick->seconds, slow->seconds) * 1.1))),
               .alone = slow->alone};
}

// ---- Registry --------------------------------------------------------------------------------------------------------

void Registry::Meter::add(const Clock::time_point now, const uint64_t bytes) {
    if (!first_) first_ = now;
    if (seconds_.empty() || now - seconds_.back().from >= std::chrono::seconds(1)) seconds_.push_back({now, 0});
    seconds_.back().bytes += bytes;
    while (seconds_.size() > 60) seconds_.pop_front();
}

double Registry::Meter::speed(const Clock::time_point now, const std::chrono::seconds window) const {
    if (!first_) return 0;
    const auto span = std::min<Clock::duration>(now - *first_, window);
    if (span < std::chrono::seconds(1)) return 0;
    uint64_t bytes = 0;
    for (const auto& s : seconds_)
        if (now - s.from <= window) bytes += s.bytes;
    return static_cast<double>(bytes) / secondsOf(span);
}

Registry::Registry(std::function<Now()> now) : now_(std::move(now)) {
    if (!now_) now_ = [] { return Now{.steady = Clock::now(), .wall = std::time(nullptr)}; };
}

const std::shared_ptr<Registry>& registry() {
    static const auto instance = std::make_shared<Registry>();
    return instance;
}

template <class Change>
void Registry::change(const uint64_t pass, Change&& apply) noexcept {
    try {
        const auto now = now_();
        std::scoped_lock lock(mutex_);
        const auto known = passes_.find(pass);
        if (known == passes_.end()) return;
        const auto slot = slots_.find(known->second);
        if (slot == slots_.end() || !slot->second.running || slot->second.running_id != pass) return;
        apply(slot->second, *slot->second.running, now);
        ++slot->second.revision;
    } catch (...) {
        // Out of memory while noting progress: the transfer matters, the display doesn't.
    }
}

Pass Registry::begin(Start start) {
    Pass out;
    const auto now = now_();
    std::scoped_lock lock(mutex_);
    out.registry_ = shared_from_this();
    out.id_ = nextPass_++;
    auto& slot = slots_[start.remote];
    if (slot.running) passes_.erase(slot.running_id);   // it ended without a word
    slot.running = std::make_unique<Running>();
    slot.running_id = out.id_;
    auto& shown = slot.running->shown;
    shown.remote = start.remote;
    shown.run_uuid = std::move(start.run_uuid);
    shown.trigger = std::move(start.trigger);
    shown.scoped = start.scoped;
    shown.failures_before = start.failures_before;
    shown.started_at = now.wall;
    passes_.emplace(out.id_, start.remote);
    ++slot.revision;
    return out;
}

uint64_t Registry::revision(const RemoteRef remote) const {
    std::scoped_lock lock(mutex_);
    const auto slot = slots_.find(remote);
    return slot == slots_.end() ? 0 : slot->second.revision;
}

Registry::Read Registry::read(const RemoteRef remote) const {
    const auto now = now_();
    std::scoped_lock lock(mutex_);
    Read out;
    const auto found = slots_.find(remote);
    if (found == slots_.end()) return out;
    const auto& slot = found->second;
    out.revision = slot.revision;
    out.last = slot.last;
    if (out.last) out.last->revision = slot.revision;
    if (!slot.running) return out;
    auto& running = out.running.emplace(slot.running->shown);
    running.revision = slot.revision;
    running.rates = slot.rates;
    running.speed = slot.running->meter.speed(now.steady, kPassWindow);
    running.moved = running.done.bytes;
    for (const auto& [file, moving] : slot.running->moving) {
        auto& detail = running.details[file];
        detail.speed = moving.meter.speed(now.steady, kFileWindow);
        running.moved += detail.moved;
    }
    return out;
}

void Registry::restore(Snapshot ended) {
    std::scoped_lock lock(mutex_);
    auto& slot = slots_[ended.remote];
    if (slot.running || slot.last) return;
    ended.reason = shownError(std::move(ended.reason));
    slot.last = std::move(ended);
    ++slot.revision;
}

void Registry::forget(const uint32_t vaultId) {
    std::scoped_lock lock(mutex_);
    std::erase_if(passes_, [&](const auto& kv) { return kv.second.vault_id == vaultId; });
    std::erase_if(slots_, [&](const auto& kv) { return kv.first.vault_id == vaultId; });
}

void Registry::position(const uint64_t pass, const std::size_t file, const uint64_t bytes, const bool fetching) noexcept {
    change(pass, [&](Slot& slot, Running& running, const Now& now) {
        const auto at = running.moving.find(file);
        if (at == running.moving.end()) return;
        auto& moving = at->second;
        auto& detail = running.shown.details[file];
        const auto size = (*running.shown.planned)[file].bytes;
        auto& position = fetching ? detail.fetched : detail.moved;
        // What is sent is the sealed object, a little larger than the file.
        const auto before = moving.position;
        moving.position = bytes;
        const auto more = bytes > before ? bytes - before : 0;
        position = std::min(bytes, size);
        const auto seconds = secondsOf(now.steady - moving.last);
        moving.last = now.steady;
        moving.meter.add(now.steady, more);
        running.meter.add(now.steady, more);
        if (more) running.last_move = now.steady;
        if (!fetching && size >= Rates::kSmall) slot.rates.moved(running.moving.size(), more, seconds);
        running.shown.states[file] = State::Active;
        detail.retry.reset();
    });
}

void Registry::end(const uint64_t pass, const std::size_t file, const State state, const bool sent, std::string error) noexcept {
    change(pass, [&](Slot& slot, Running& running, const Now& now) {
        auto& shown = running.shown;
        if (file >= shown.states.size()) return;
        const auto size = (*shown.planned)[file].bytes;
        if (const auto at = running.moving.find(file); at != running.moving.end()) {
            if (state == State::Done && sent) {
                // A file sent in one request was never reported on its way: it counts now.
                const auto rest = size - std::min(shown.details[file].moved, size);
                if (rest) running.meter.add(now.steady, rest);
                if (size < Rates::kSmall) slot.rates.smallFile(secondsOf(now.steady - at->second.started));
            }
            running.moving.erase(at);
        }
        shown.states[file] = state;
        running.last_move = now.steady;
        if (state == State::Failed) {
            shown.failed.bytes += size;
            if (++shown.failed.files > kKeptErrors) {
                shown.details.erase(file);
                return;
            }
            auto& detail = shown.details[file];
            detail.error = shownError(std::move(error));
            detail.ended_at = now.wall;
            detail.retry.reset();
            detail.speed = 0;
            return;
        }
        shown.details.erase(file);
        if (state == State::Done) {
            ++shown.done.files;
            shown.done.bytes += size;
        }
    });
}

// ---- Pass -----------------------------------------------------------------------------------------------------------

void Pass::phase(const Phase phase) const noexcept {
    if (registry_) registry_->change(id_, [&](auto&, auto& running, const auto&) { running.shown.phase = phase; });
}

void Pass::plan(std::vector<Planned> files, const uint64_t removals, const std::size_t streams) const noexcept {
    if (!registry_) return;
    registry_->change(id_, [&](auto&, auto& running, const auto&) {
        auto& shown = running.shown;
        shown.total = {};
        for (const auto& f : files) shown.total.bytes += f.bytes;
        shown.total.files = files.size();
        shown.states.assign(files.size(), State::Waiting);
        shown.details.clear();
        shown.planned = std::make_shared<const std::vector<Planned>>(std::move(files));
        shown.removals = removals;
        shown.streams = streams;
        shown.phase = Phase::Transferring;
        running.has_plan = true;
    });
}

void Pass::removed() const noexcept {
    if (registry_) registry_->change(id_, [](auto&, auto& running, const auto& now) {
        ++running.shown.removals_done;
        running.last_move = now.steady;
    });
}

void Pass::finish(std::string status, std::string reason, const bool stopped) const noexcept {
    if (!registry_) return;
    registry_->change(id_, [&](auto& slot, auto& running, const auto& now) {
        auto shown = std::move(running.shown);
        const bool hadPlan = running.has_plan;
        registry_->passes_.erase(id_);
        slot.running.reset();
        shown.ended_at = now.wall;
        shown.status = std::move(status);
        shown.reason = shownError(std::move(reason));
        shown.moved = shown.done.bytes;
        const bool nothingHappened = shown.status == "success" && shown.total.files == 0 && shown.removals == 0;
        if (nothingHappened) {
            // It found nothing left to do, so what an earlier pass failed at is settled too.
            if (!shown.scoped && slot.last && (slot.last->status != "success" || slot.last->failed.files > 0)) slot.last.reset();
            return;
        }
        if (stopped) {   // what it had to leave failed only because it was stopped
            std::ranges::replace(shown.states, State::Failed, State::NotDone);
            shown.failed = {};
        }
        std::vector<Planned> failed;
        std::map<std::size_t, Detail> details;
        const auto keep = [&](const Snapshot& from, const std::size_t i) {
            if (const auto detail = from.details.find(i); detail != from.details.end() && details.size() < kKeptErrors)
                details.emplace(failed.size(), detail->second);
            failed.push_back((*from.planned)[i]);
        };
        for (std::size_t i = 0; i < shown.states.size(); ++i)
            if (shown.states[i] == State::Failed) keep(shown, i);
        // What failed before and it never got to is still to be sent. A full pass that ended well has looked at every file,
        // and what isn't in a full pass's plan needs nothing any more.
        if (slot.last && slot.last->failed.files > 0 && (shown.scoped || shown.status != "success")) {
            const auto keyOf = [](const Planned& f) { return f.file_id ? std::to_string(f.file_id) : f.path; };
            std::unordered_map<std::string, bool> open;   // what failed before: still to be sent?
            for (const auto& before : *slot.last->planned) open.emplace(keyOf(before), shown.scoped || !hadPlan);
            for (std::size_t i = 0; i < shown.states.size(); ++i)
                if (const auto it = open.find(keyOf((*shown.planned)[i])); it != open.end())
                    it->second = shown.states[i] != State::Failed && shown.states[i] != State::Done;
            for (std::size_t i = 0; i < slot.last->planned->size(); ++i) {
                const auto& before = (*slot.last->planned)[i];
                if (!open.at(keyOf(before))) continue;
                keep(*slot.last, i);
                ++shown.failed.files;
                shown.failed.bytes += before.bytes;
            }
        }
        shown.states.assign(failed.size(), State::Failed);
        shown.details = std::move(details);
        shown.planned = std::make_shared<const std::vector<Planned>>(std::move(failed));
        slot.last = std::move(shown);
    });
}

std::optional<Clock::time_point> Pass::lastMove() const noexcept {
    if (!registry_) return std::nullopt;
    std::scoped_lock lock(registry_->mutex_);
    const auto known = registry_->passes_.find(id_);
    if (known == registry_->passes_.end()) return std::nullopt;
    const auto slot = registry_->slots_.find(known->second);
    return slot == registry_->slots_.end() || !slot->second.running ? std::nullopt : slot->second.running->last_move;
}

Pass::Transfer Pass::transfer(const std::size_t file) const { return {registry_, id_, file}; }

void Pass::Transfer::start() noexcept {
    if (!registry_) return;
    registry_->change(pass_, [&](auto&, auto& running, const auto& now) {
        if (file_ >= running.shown.states.size()) return;
        running.shown.states[file_] = State::Active;
        running.shown.details[file_] = Detail{.started_at = now.wall};
        running.moving[file_] = Registry::Moving{.meter = {}, .started = now.steady, .last = now.steady};
    });
}

void Pass::Transfer::done(const bool sent) noexcept {
    if (registry_) registry_->end(pass_, file_, State::Done, sent, {});
}

void Pass::Transfer::failed(std::string error) noexcept {
    if (registry_) registry_->end(pass_, file_, State::Failed, false, std::move(error));
}

void Pass::Transfer::notDone() noexcept {
    if (registry_) registry_->end(pass_, file_, State::NotDone, false, {});
}

void Pass::Transfer::sent(const std::uint64_t bytes) noexcept {
    if (!registry_) return;
    registry_->position(pass_, file_, bytes, false);
    try {
        if (onMove_) onMove_();
    } catch (...) {
    }
}

void Pass::Transfer::received(const std::uint64_t bytes) noexcept {
    if (!registry_) return;
    bool relayed = false, down = false;
    registry_->change(pass_, [&](auto&, auto& running, const auto&) {
        if (file_ >= running.shown.planned->size()) return;
        const auto& file = (*running.shown.planned)[file_];
        relayed = file.relayed;
        down = file.direction == Direction::Down;
    });
    if (relayed || down) registry_->position(pass_, file_, bytes, relayed);
    try {
        if (onMove_) onMove_();
    } catch (...) {
    }
}

void Pass::Transfer::retrying(const storage::s3::PartRetry& retry) noexcept {
    if (!registry_) return;
    registry_->change(pass_, [&](auto&, auto& running, const auto& now) {
        if (!running.moving.contains(file_)) return;
        running.shown.states[file_] = State::Retrying;
        auto& detail = running.shown.details[file_];
        ++detail.retries;
        const auto pause = std::chrono::ceil<std::chrono::seconds>(retry.pause).count();
        detail.retry = Retry{.part = retry, .next_try_at = now.wall + static_cast<std::time_t>(pause)};
    });
}

}
