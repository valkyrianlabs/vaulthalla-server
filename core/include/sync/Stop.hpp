#pragma once

#include "vault/model/RemoteRef.hpp"

#include <atomic>
#include <cstdint>
#include <exception>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>

// Why a sync pass ends before it is done because somebody wanted that, and how it learns of it. Such a run ends as `cancelled`
// with the reason in words: no error, no stall, and no failure of the files it left.
namespace vh::sync {

enum class StopReason : uint8_t {
    Replaced,         // the vault's settings changed: what this pass does now is finished, and the next one goes by them
    ServerStopped,
    SyncOff,
    VaultRemoved,
    BucketRemoved,
    BucketPaused,
    BucketRemoving,
    Restarted         // somebody ended a run that stood still: the next one starts at once
};
// As the run is stored with it (sync_event.stall_reason) and shown.
[[nodiscard]] std::string toString(StopReason reason);

// The pass ends here: thrown by the pass itself, never by one of its operations.
class SyncCancelled final : public std::runtime_error {
public:
    explicit SyncCancelled(const StopReason reason) : std::runtime_error(toString(reason)) {}
};

// An operation of the pass to `remote` that ended with `e` was cut off: its request was broken off, or refused because the bucket
// was paused or is going away. It is left for a later pass, and no failure (ScopedOp::cutOff).
[[nodiscard]] bool isCutOff(const std::exception& e, vault::model::RemoteRef remote) noexcept;

// Shared by a pass and its operations. The first reason found in a run stays, also when the bucket is resumed meanwhile.
class StopSignal {
public:
    struct Stopped {
        StopReason reason{};
    };

    // The pass must not go on. Not for Replaced (Local::interrupt). Ends the operations' running requests too.
    void request(StopReason reason) noexcept;
    // That, or what the access gate says of the bucket: paused, or going away.
    [[nodiscard]] std::optional<Stopped> observe(vault::model::RemoteRef remote) noexcept;
    // The next run of the same task: a pause may be over. What was requested holds for good.
    void beginRun() noexcept;
    // For curl::http::ScopedCancellation.
    [[nodiscard]] const std::atomic<bool>* requested() const noexcept { return &requested_; }

private:
    std::mutex mutex_;
    std::optional<Stopped> stopped_;
    std::atomic<bool> requested_{false};
};

}
