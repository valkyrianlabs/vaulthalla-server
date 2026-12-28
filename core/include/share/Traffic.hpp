#pragma once

#include "concurrency/AsyncService.hpp"
#include "db/query/peer/ProxyLink.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

// How much goes to and from visitors of links and gifts (design/sharing/proxy-mirror.md): of this server's own, and of those it
// hands out for linked ones. Counted always, by the hour, whether or not anything depends on it.
namespace vh::share::traffic {

using Party = db::query::peer::ShareTraffic::Party;

class Meter final : public concurrency::AsyncService {
public:
    static const std::shared_ptr<Meter>& instance();
    Meter();
    ~Meter() override;

    // From the threads that carry the bytes: only adds up. A crash loses what wasn't written yet, some seconds of it.
    void add(const Party& party, uint64_t bytes) noexcept;
    // Writes down what was added since the last time.
    void flush();
    // Per link since `from`, what isn't written down yet included.
    [[nodiscard]] std::map<Party, uint64_t> since(std::chrono::system_clock::time_point from);
    // Everybody's together, by the hour it began in, of the last month at least. From memory: asked for before every download.
    [[nodiscard]] std::map<std::time_t, uint64_t> hours();

    void start() override;
    void stop() override;
    void forgetForTesting();

private:
    using Rows = std::map<db::query::peer::ShareTraffic::Key, uint64_t>;
    void runLoop() override;

    std::mutex flushing_;  // before mutex_
    std::mutex mutex_;
    Rows fresh_;
    std::optional<std::map<std::time_t, uint64_t>> hours_;  // read once, then kept up
};

inline void add(const Party& party, const uint64_t bytes) noexcept { Meter::instance()->add(party, bytes); }

// For the `onSent` of a stream, which says how much has gone out in all: adds what is new of it, then calls `next`.
[[nodiscard]] std::function<void(uint64_t sent)> counting(Party party, std::function<void(uint64_t sent)> next);

}
