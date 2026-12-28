#pragma once

#include "share/Traffic.hpp"

#include <nlohmann/json_fwd.hpp>

#include <chrono>
#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

// The most that links and gifts may take in a while (sharing.max_share_bandwidth_*, design/sharing/proxy-mirror.md). Everything
// counts, this server's own links too. What is refused is only what it hands out for linked servers, and only before it starts:
// whatever starts has its bytes put aside, so it also ends.
namespace vh::share::quota {

struct Standing {
    uint64_t volume{}, used{}, reserved{};  // bytes; reserved: promised to what is under way, or broke off a moment ago
    std::string period{};                   // 1d, 1w, 1m
    [[nodiscard]] uint64_t left() const noexcept { return volume > used + reserved ? volume - used - reserved : 0; }
};
// nullopt while it is switched off.
[[nodiscard]] std::optional<Standing> standing();

// "per day", "per week", "per month".
[[nodiscard]] std::string_view per(std::string_view period);
// What is said of it to whoever is about to share something: model ShareQuota.
[[nodiscard]] nlohmann::json roomJson(uint64_t volume, uint64_t left, std::string_view period);

struct Shortage {
    uint64_t needs{}, left{}, volume{};
    std::string period{};
    std::optional<std::time_t> room{};  // when there should be enough; never, with this setting, when it says nothing
    bool upload{false};
    std::string reference{};            // the same one for the same thing asked for again a moment later
    bool fresh{false};                  // it was made now: nobody has been told yet
};
// The whole story in a few lines, for a program or a log: `server` is where the visitor is.
[[nodiscard]] std::string story(const Shortage& why, const std::string& server);

struct Full final : std::runtime_error {
    Shortage shortage;
    explicit Full(Shortage s) : std::runtime_error("the share quota has no room for it"), shortage(std::move(s)) {}
};

// Who wants what. Somebody who asks for the same thing again goes on with what was put aside for it.
struct Claim {
    traffic::Party party{};
    std::string visitor{}, what{};
};

class Ledger;
struct Promise;

// One connection's part of what is put aside. What it didn't use stays aside for a while after it ends, unless nothing of it went
// through at all.
class Hold {
public:
    Hold(Ledger& ledger, std::shared_ptr<Promise> promise, uint64_t id, uint64_t length);
    ~Hold();
    Hold(const Hold&) = delete;
    Hold& operator=(const Hold&) = delete;

    [[nodiscard]] uint64_t length() const noexcept { return length_; }
    void passed(uint64_t bytes) noexcept;
    // An upload: its parts come one by one, under this name.
    void keepAs(const std::string& what);

private:
    Ledger& ledger_;
    const std::shared_ptr<Promise> promise_;
    const uint64_t id_, length_;
};

inline constexpr std::chrono::minutes kKept{30};            // as long as a download that broke off is waited for (transfers.md)
inline constexpr std::chrono::seconds kStalled{10};         // a connection that moves nothing for so long may have been replaced
// What had left here when a connection broke, and never arrived, is asked for again.
inline constexpr uint64_t kLostOnTheWay = 32ULL << 20, kLostInAll = 256ULL << 20;

// Puts `length` bytes aside, or throws Full. `resume`: it begins in the middle, so it may go on with what somebody else at the same
// thing left behind (the same person, in another network). nullptr while the quota is off.
[[nodiscard]] std::shared_ptr<Hold> take(const Claim& claim, uint64_t length, bool resume = false, bool upload = false);
// The same question, and nothing is put aside.
void check(const Claim& claim, uint64_t length, bool resume = false, bool upload = false);
// Nothing more of it comes.
void release(const Claim& claim);

void forgetForTesting();
void setKeptForTesting(std::chrono::milliseconds kept);

}
