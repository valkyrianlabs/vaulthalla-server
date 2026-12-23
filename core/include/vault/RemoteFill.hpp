#pragma once

#include "fs/Fwd.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Fwd.hpp"
#include "sync/model/Baseline.hpp"
#include "vault/model/RemoteRef.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// What one of a vault's several buckets lacks (design/storage/several-buckets.md §3), and how a new one becomes active.
namespace vh::vault::remotes {

// A live file whose current content the bucket doesn't hold.
struct Lacking {
    std::shared_ptr<fs::model::File> file;
    std::shared_ptr<fs::model::File> indexed;   // what the bucket has under its key: another generation, or nothing
    bool on_disk{};
    storage::CloudEngine::Elsewhere elsewhere{storage::CloudEngine::Elsewhere::Nowhere};   // when it isn't on disk
};
struct LackingQuery {
    std::vector<std::shared_ptr<fs::model::File>> files;   // the vault's live files
    std::function<std::shared_ptr<fs::model::File>(const std::string& key)> indexed;   // the bucket's rows
    std::function<const sync::model::Baseline*(uint32_t fileId)> baseline;
    std::function<void(const fs::model::File& file, const fs::model::File& indexed)> held;   // optional: it does
    bool ask{true};   // false: no request (CloudEngine::elsewhere)
};
[[nodiscard]] std::vector<Lacking> lackingIn(const storage::CloudEngine& engine, const storage::Remote& remote,
                                             const LackingQuery& query);

// Where a remote's pass keeps the sealed object it is copying or reading back, one at a time.
[[nodiscard]] std::filesystem::path stagingDir(model::RemoteRef remote);

// For a list of remotes: from the database and the disk alone.
struct FillStatus {
    uint64_t files{}, bytes{};                               // the vault's files, sealed
    uint64_t pending_files{}, pending_bytes{};               // sent in the next passes
    uint64_t waiting_for_restore{}, waiting_bytes{};         // not on disk, and archived wherever there is a copy
    uint64_t source_unavailable{};                           // not on disk, and the bucket that has it can't be read now
    uint64_t missing{};                                      // not on disk and in no bucket
    std::optional<std::string> last_error;                   // the last pass that ended did not succeed
};
[[nodiscard]] FillStatus fillStatus(const storage::CloudEngine& engine, const storage::Remote& remote);

// The end of a filling remote's pass that had nothing left to send: what an attach checks before its cutover. A complete
// listing shows every file's object with its recorded ETag and size and nothing that isn't the vault's; the bucket holds
// the vault's recovery envelopes; its manifest loads back and names every file as it was stored; what no checksum proved
// is read back and authenticated, and so is a sample of the rest (`sampleMinimum` or 1 % of them, at most kFillSampleBytes
// and what the pass's request budget has left), except in a class that needs a restore. Then the remote is active. False:
// an object is missing or another one and is sent again, or the budget ended before everything unproven was read (what was
// is recorded; an object larger than the budget is read alone); the next pass goes on. Throws what stopped the checks.
inline constexpr unsigned int kFillSampleMinimum = 100;
inline constexpr uint64_t kFillSampleBytes = uint64_t{1} << 30;
bool finishFilling(const storage::CloudEngine& engine, const storage::Remote& remote,
                   unsigned int sampleMinimum = kFillSampleMinimum);

}
