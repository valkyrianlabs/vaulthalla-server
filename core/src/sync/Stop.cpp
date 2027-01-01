#include "sync/Stop.hpp"
#include "storage/RemoteAccess.hpp"

namespace vh::sync {

std::string toString(const StopReason reason) {
    switch (reason) {
    case StopReason::Replaced: return "The vault's settings were changed. The next run goes by the new ones.";
    case StopReason::ServerStopped: return "The server was stopped.";
    case StopReason::SyncOff: return "Sync was turned off for this vault.";
    case StopReason::VaultRemoved: return "The vault was removed.";
    case StopReason::BucketRemoved: return "The bucket was removed from the vault.";
    case StopReason::BucketPaused: return "The bucket was paused.";
    case StopReason::BucketRemoving: return "The bucket is being removed from the vault.";
    case StopReason::Restarted: return "The run stood still and was started again.";
    }
    return "The run was stopped.";
}

void StopSignal::request(const StopReason reason) noexcept {
    std::scoped_lock lock(mutex_);
    if (!requested_.load()) stopped_ = Stopped{.reason = reason, .since = std::time(nullptr)};
    requested_.store(true);
}

std::optional<StopSignal::Stopped> StopSignal::observe(const vault::model::RemoteRef remote) noexcept {
    std::scoped_lock lock(mutex_);
    if (stopped_) return stopped_;
    namespace access = storage::remote_access;
    if (const auto held = access::heldBack(remote)) {
        const auto reason = held->cause == access::Cause::Paused     ? StopReason::BucketPaused
                            : held->cause == access::Cause::Removing ? StopReason::BucketRemoving
                                                                     : StopReason::BucketRemoved;
        stopped_ = Stopped{.reason = reason, .since = held->since};
    }
    return stopped_;
}

void StopSignal::beginRun() noexcept {
    std::scoped_lock lock(mutex_);
    if (!requested_.load()) stopped_.reset();
}

}
