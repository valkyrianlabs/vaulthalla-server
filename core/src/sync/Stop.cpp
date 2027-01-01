#include "sync/Stop.hpp"
#include "diag/Reason.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/curl/Http.hpp"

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

bool isCutOff(const std::exception& e, const vault::model::RemoteRef remote) noexcept {
    if (dynamic_cast<const storage::s3::curl::http::Cancelled*>(&e)) return true;
    try {
        return diag::reasonOf(e).code == diag::Code::BucketRestricted && storage::remote_access::heldBack(remote).has_value();
    } catch (...) {
        return false;
    }
}

void StopSignal::request(const StopReason reason) noexcept {
    std::scoped_lock lock(mutex_);
    if (!requested_.load()) stopped_ = Stopped{.reason = reason};
    requested_.store(true);
}

std::optional<StopSignal::Stopped> StopSignal::observe(const vault::model::RemoteRef remote) noexcept {
    std::scoped_lock lock(mutex_);
    if (stopped_) return stopped_;
    namespace access = storage::remote_access;
    if (const auto held = access::heldBack(remote)) {
        const auto reason = *held == access::Cause::Paused     ? StopReason::BucketPaused
                            : *held == access::Cause::Removing ? StopReason::BucketRemoving
                                                               : StopReason::BucketRemoved;
        stopped_ = Stopped{.reason = reason};
    }
    return stopped_;
}

void StopSignal::beginRun() noexcept {
    std::scoped_lock lock(mutex_);
    if (!requested_.load()) stopped_.reset();
}

}
