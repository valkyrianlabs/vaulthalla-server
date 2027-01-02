#pragma once

#include "diag/Failure.hpp"
#include "storage/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

// The multipart uploads this server has open in its vaults' buckets. Each is recorded when it starts (sync_open_upload), so one that
// a killed server left behind is found again and aborted: a provider bills its parts until somebody does.
//
// Only what is recorded here is ever aborted. A bucket is never asked for its open uploads: it may have other writers, and an upload
// in progress is somebody's data on its way.
namespace vh::storage::open_uploads {

// One upload, for as long as it runs: nobody else aborts it meanwhile.
class Recorded {
public:
    // Throws when it can't be recorded. Nothing is, for a controller that works for no bucket of a vault.
    Recorded(vault::model::RemoteRef remote, const std::string& bucket, const std::string& key, std::string uploadId);
    ~Recorded();
    Recorded(const Recorded&) = delete;
    Recorded& operator=(const Recorded&) = delete;

    // It is complete or aborted. Without this its record stays, and the bucket's next pass aborts it.
    void ended() const noexcept;

private:
    // Before its record is there and until after it is gone.
    struct Running {
        Running(vault::model::RemoteRef r, std::string id);
        ~Running();
        Running(const Running&) = delete;
        Running& operator=(const Running&) = delete;
        vault::model::RemoteRef remote;
        std::string upload_id;
    } running_;
};

struct Cleared {
    uint64_t aborted{};   // or gone already
    uint64_t kept{};      // the bucket didn't take the abort: a later pass tries again
    std::optional<diag::Failure> why{};   // of the first one kept
};

// Aborts the recorded uploads to the remote's bucket that nobody is at any more: an earlier process started them, or their upload
// ended without taking them back. At most `limit` requests, and none once `stop` says so; what is left waits. Throws only for the
// database.
[[nodiscard]] Cleared clearLeftBehind(const Remote& remote, std::optional<uint64_t> limit, const std::function<bool()>& stop);

// This process, as its uploads are recorded.
[[nodiscard]] const std::string& serverRun();

}
