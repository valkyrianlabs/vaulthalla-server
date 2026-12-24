#pragma once

#include "fs/Fwd.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Fwd.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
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

// Created through the mount, still open there and never sealed: its row says 0 bytes and there is nothing to send yet. A
// pass leaves it alone; once it is sealed (flush, fsync, close) or closed empty, the next pass sends it.
[[nodiscard]] bool neverSealedYet(const fs::model::File& file);

// A live file whose current content the bucket doesn't hold.
struct Lacking {
    std::shared_ptr<fs::model::File> file;
    std::shared_ptr<fs::model::File> indexed;   // what the bucket has under its key: another generation, or nothing
    bool on_disk{};
    storage::CloudEngine::Elsewhere elsewhere{storage::CloudEngine::Elsewhere::Nowhere};   // when it isn't on disk
    const storage::Remote* from{};                                                         // the bucket that is about
};
struct LackingQuery {
    std::vector<std::shared_ptr<fs::model::File>> files;   // the vault's live files
    std::function<std::shared_ptr<fs::model::File>(const std::string& key)> indexed;   // the bucket's rows
    std::function<const sync::model::Baseline*(uint32_t fileId)> baseline;
    std::function<void(const fs::model::File& file, const fs::model::File& indexed)> held;   // optional: it does
    bool ask{true};   // false: no request (CloudEngine::elsewhere)
};
// `remote` null: a bucket the vault doesn't have yet.
[[nodiscard]] std::vector<Lacking> lackingIn(const storage::CloudEngine& engine, const storage::Remote* remote,
                                             const LackingQuery& query);

// Answers from the buckets' index rows, each bucket's read once, when it is first asked for.
[[nodiscard]] storage::CloudEngine::IndexLookup indexReadOnce();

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

// What filling a bucket the vault doesn't have yet will send, fetch and cost, from the database, the disk and the price
// catalogue: no request. A price is the list price without any free tier; none when it isn't known.
struct FillEstimate {
    struct Part {
        uint64_t files{}, bytes{};
        std::optional<std::string> cost{};
    };
    struct Source {
        uint32_t remote_id{};
        std::string name;
        std::string bucket;
        Part part;
    };
    uint64_t files{}, bytes{};            // the vault's files, sealed
    Part disk;                            // sent from this server's disk (its price: `upload`'s)
    std::vector<Source> fetched;          // not on disk: downloaded from another bucket first, which its provider bills
    Part upload;                          // disk and fetched together, into the new bucket
    Part check;                           // read back from the new bucket at the end, at most (priced with the upload)
    Part waiting_for_restore;             // archived wherever there is a copy: sent once restored
    uint64_t source_unavailable{};        // the bucket that has it can't be read now
    uint64_t missing{};                   // not on disk and in no bucket
    std::string currency;                 // of every price; empty without any
    std::optional<std::string> unpriced{};   // why a price is missing
};
[[nodiscard]] FillEstimate estimateFill(const storage::CloudEngine& engine,
                                        const storage::s3::pricing::PriceSubject& bucket);

// ---- key rotation ("Key rotation") ---------------------------------------------------------------------------------------

// A bucket that still uses a key version older than `keyVersion`, by its index and its recorded manifest, whatever state
// it is in: a rotation doesn't finish before every one of them is through with it.
struct OlderKeyUse {
    const storage::Remote* remote{};
    uint64_t objects{};   // of files whose new generation it lacks, and of trashed files not deleted there yet
    bool manifest{};      // its last manifest was sealed under an older key (or isn't known here)
};
[[nodiscard]] std::vector<OlderKeyUse> olderKeyUse(const storage::CloudEngine& engine, uint32_t keyVersion);

// What rotating the vault's key will send, fetch and rewrite in each bucket, from the database, the disk and the price
// catalogue: no request. Prices as in FillEstimate.
struct RotationEstimate {
    using Part = FillEstimate::Part;
    // Objects of a storage class with a minimum duration: replacing one sooner is billed as if it had stayed.
    struct Early {
        std::string storage_class;
        unsigned int days{};
        Part part;
    };
    struct Bucket {
        uint32_t remote_id{};
        std::string name;
        std::string bucket;
        std::string state;
        bool closed{};           // paused or restricted: gets nothing until that is over, and the old key stays till then
        Part upload;
        Part download;           // for this rotation and for the other buckets' copies, which its provider bills
        Part archived;           // archived objects that are replaced by new ones
        std::vector<Early> early;
    };
    uint64_t files{}, bytes{};   // the vault's files, sealed
    std::vector<Bucket> buckets;
    Part waiting_for_restore;    // archived wherever there is a copy: keep the old key until they are restored
    uint64_t source_unavailable{};
    uint64_t missing{};
    std::string currency;
    std::optional<std::string> unpriced{};
    // Several buckets, or archived objects: a rotation starts only once someone has seen this.
    bool needs_confirmation{};
};
[[nodiscard]] RotationEstimate estimateRotation(const storage::CloudEngine& engine);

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
