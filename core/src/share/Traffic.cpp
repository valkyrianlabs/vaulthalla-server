#include "share/Traffic.hpp"

#include "log/Registry.hpp"

#include <utility>

namespace vh::share::traffic {

namespace traffic_detail {

constexpr std::chrono::seconds kWrite{10};
constexpr std::chrono::hours kPrune{6};

[[nodiscard]] std::time_t hourOf(const std::chrono::system_clock::time_point time) {
    return std::chrono::system_clock::to_time_t(std::chrono::floor<std::chrono::hours>(time));
}

}

const std::shared_ptr<Meter>& Meter::instance() {
    static const auto meter = std::make_shared<Meter>();
    return meter;
}

Meter::Meter() : AsyncService("ShareTraffic") {}
Meter::~Meter() { AsyncService::stop(); }

void Meter::add(const Party& party, const uint64_t bytes) noexcept {
    if (bytes == 0) return;
    try {
        std::scoped_lock lock(mutex_);
        fresh_[{.hour = traffic_detail::hourOf(std::chrono::system_clock::now()), .party = party}] += bytes;
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Traffic] {} bytes were not counted: {}", bytes, e.what());
    }
}

void Meter::flush() {
    std::scoped_lock flushing(flushing_);
    Rows due;
    {
        std::scoped_lock lock(mutex_);
        due.swap(fresh_);
    }
    if (due.empty()) return;
    try {
        db::query::peer::ShareTraffic::add(due);
    } catch (...) {
        std::scoped_lock lock(mutex_);
        for (const auto& [key, bytes] : due) fresh_[key] += bytes;
        throw;
    }
}

std::map<Party, uint64_t> Meter::since(const std::chrono::system_clock::time_point from) {
    flush();
    return db::query::peer::ShareTraffic::since(std::chrono::system_clock::to_time_t(from));
}

void Meter::start() { AsyncService::start(); }

void Meter::stop() {
    AsyncService::stop();
    try {
        flush();
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[Traffic] The last bytes were not written down: {}", e.what());
    }
}

void Meter::runLoop() {
    auto pruned = std::chrono::steady_clock::time_point{};
    while (!shouldStop()) {
        try {
            flush();
            if (const auto now = std::chrono::steady_clock::now(); now - pruned > traffic_detail::kPrune) {
                pruned = now;
                db::query::peer::ShareTraffic::prune();
                db::query::peer::ProxyLink::prune();
            }
        } catch (const std::exception& e) {
            log::Registry::http()->warn("[Traffic] What went through was not written down yet: {}", e.what());
        }
        lazySleep(traffic_detail::kWrite);
    }
}

void Meter::forgetForTesting() {
    std::scoped_lock lock(mutex_);
    fresh_.clear();
}

std::function<void(uint64_t)> counting(Party party, std::function<void(uint64_t)> next) {
    return [party = std::move(party), next = std::move(next), had = uint64_t{0}](const uint64_t sent) mutable {
        if (sent > had) add(party, sent - had);
        had = sent;
        if (next) next(sent);
    };
}

}
