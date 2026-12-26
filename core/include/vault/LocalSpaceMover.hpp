#pragma once

#include "concurrency/AsyncService.hpp"
#include "vault/LocalSpace.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

namespace vh::vault::local_space {

// Files of a vault that are stored in the cloud and stay here for a reason that doesn't end by itself.
struct Stuck {
    uint32_t vault_id{};
    Stays stays;
};

// Takes the files that are stored in the cloud off this server's disk (moveOut()): the runtime service "LocalSpaceMover". It
// has one thread for the whole server and reads one file at a time, slowly, so that it never competes with what people
// wait for. A vault gets a turn when something changed (wake(): a pass ended or recorded finished uploads, a setting was
// given), when the server starts, and every kEvery; a turn that ends with files left goes to the end of the line.
//
// Nothing about it is stored: what is on the disk says what is left to do, so a stop, a restart or a crash at any point
// leaves nothing wrong and the next turn goes on. On shutdown it ends within a file.
class Mover final : public concurrency::AsyncService {
public:
    static constexpr std::chrono::minutes kTurn{10};
    static constexpr std::chrono::minutes kEvery{15};
    static constexpr std::chrono::seconds kFirst{30};   // after the start, when the vaults are up

    Mover();
    ~Mover() override;
    static const std::shared_ptr<Mover>& instance();

    // The vault may have files to take away now. Cheap, from any thread; does nothing while the service isn't running but
    // remember it.
    void wake(uint32_t vaultId);

    // One turn, on the calling thread: what the service does. nullopt: the vault stores nothing in the cloud.
    std::optional<MoveOut> turn(uint32_t vaultId, std::chrono::seconds time = kTurn);

    // What the vault's last turn found since the server started.
    [[nodiscard]] std::optional<MoveOut> last(uint32_t vaultId) const;
    // By the last turns.
    [[nodiscard]] std::vector<Stuck> stuck() const;

    // While one lives, somebody keeps or frees files of the vault by hand: the service begins no further file there.
    class ByHand {
    public:
        explicit ByHand(uint32_t vaultId);
        ~ByHand();
        ByHand(const ByHand&) = delete;
        ByHand& operator=(const ByHand&) = delete;

    private:
        uint32_t vault_;
    };

    void resetForTesting();
    void setFirstForTesting(std::optional<std::chrono::milliseconds> first) { first_ = first.value_or(kFirst); }

protected:
    void runLoop() override;
    void onStop() override;

private:
    void queue(uint32_t vaultId);   // under mutex_
    [[nodiscard]] bool byHand(uint32_t vaultId) const;

    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::deque<uint32_t> line_;
    std::map<uint32_t, MoveOut> last_;
    std::map<uint32_t, unsigned int> hands_;
    std::atomic<bool> cancelled_{false};
    std::chrono::milliseconds first_{kFirst};
};

}
