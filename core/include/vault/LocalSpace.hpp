#pragma once

#include "db/query/fs/LocalSpace.hpp"
#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Freeing this server's disk of a cache vault's files (design/storage/several-buckets.md §5). Decider is the one place
// that says whether a file's local copy may go, and the only one that deletes it: a copy goes when it is proven that the
// file's current generation can be read back from a bucket. Whatever is unknown, unreachable or under way keeps the file.
// A freed file is one whose backing file isn't there; no row says so, so a crash leaves nothing wrong.
namespace vh::vault::local_space {

// Why a copy stays. The codes are a contract (ws fs.free, `not_releasable`).
enum class Why {
    // the whole vault
    NotCache,          // every file is on this disk by the vault's sync strategy, or it has no bucket
    ReadableNames,     // the bucket's objects lie under the files' names, where other programs change and delete them
    Mirrored,          // held as another server's copy, or copied to one from this disk
    Versioned,         // local versioning keeps what an overwrite replaces, which it takes from this disk
    BucketsChanging,   // a bucket is being added, removed, attached, detached or converted
    Rotating,          // the vault's key is being rotated, or files are salvaged from an old one
    // the file
    Kept,
    Unfinished,        // an upload that isn't finished
    Open,
    Conflict,
    Backlog,           // earlier versions wait for their upload
    // one bucket
    NotUploaded,       // it doesn't have the file's current content
    Filling,
    Paused,
    Restricted,
    NotPublished,      // its manifest doesn't name that content yet: a recovery from it wouldn't find it
    Archived,          // no bucket can read it back at once
    ChangedInBucket,   // the object is gone, or isn't what was stored
    Unproven,          // the bucket's checksum proves nothing and the object hasn't been read back
    Unreachable,
    Budget,            // the vault's request or price budget has no room for the questions
    // the copy on this disk
    Snapshot,          // a snapshot or an earlier version shares its bytes: deleting it frees nothing
    Damaged,
    Changed,           // written, renamed or deleted while it was looked at
    Busy               // the vault is busy with something that must be alone with it
};
[[nodiscard]] std::string_view code(Why why);
[[nodiscard]] bool temporary(Why why);   // it ends by itself, as an upload does: nobody has to do anything about it

struct Stay {
    Why why{};
    std::string bucket{};   // the bucket it is about
    [[nodiscard]] bool operator==(const Stay&) const = default;
};
[[nodiscard]] std::string text(const Stay& stay);   // one sentence without a full stop, as "stays: …"

// The settings of a vault's files and folders: the nearest one at or above a path decides.
class Pins {
public:
    explicit Pins(uint32_t vaultId);
    struct Setting {
        bool keep{};
        std::filesystem::path from{};
    };
    [[nodiscard]] std::optional<Setting> at(const std::filesystem::path& vaultPath) const;
    [[nodiscard]] bool keeps(const std::filesystem::path& vaultPath) const;
    [[nodiscard]] const std::vector<db::query::fs::LocalSpace::Pin>& all() const { return pins_; }

private:
    std::vector<db::query::fs::LocalSpace::Pin> pins_;
    std::map<std::string, bool> byPath_;
};

struct Choices {
    // A copy may go though its only other copies are archived. A person's word for one path (`vh fs free --archived-ok`);
    // nothing automatic sets it.
    bool archived_ok{false};
    // Where a bucket's ETag is no checksum, the object may be downloaded once to prove it.
    bool read_back{false};
};

class Decider {
public:
    explicit Decider(std::shared_ptr<storage::CloudEngine> engine, Choices choices = {});
    ~Decider();

    // For every file of the vault, from the database.
    [[nodiscard]] std::optional<Stay> vault() const;
    // For one file that is on this disk, from the database and the disk: what a dry run says. The buckets are asked by
    // free() only. Doesn't ask vault().
    [[nodiscard]] std::optional<Stay> file(const fs::model::File& f) const;
    // Whether free() may have to read an object back first (no checksum of it is recorded yet).
    [[nodiscard]] std::vector<const storage::Remote*> unproven(const fs::model::File& f) const;

    // Proves that the buckets hold the bytes on this disk, asks everything again with the file's content locked, and
    // deletes the copy. nullopt: it is gone. A bucket's request budget running out is thrown (RequestBudgetExceeded).
    std::optional<Stay> free(const fs::model::File& f);

    [[nodiscard]] const Pins& pins() const;

    // Test seam: called at "proven" (nothing is locked yet), "locked" (checked, right before the unlink) and "unlinked";
    // throwing from it leaves what a crash there would.
    static void setStepForTesting(std::function<void(std::string_view)> step);

private:
    struct Facts;
    struct Published;
    [[nodiscard]] std::optional<Stay> decide(const fs::model::File& f, const Facts& facts) const;

    std::shared_ptr<storage::CloudEngine> engine_;
    Choices choices_;
    std::unique_ptr<Published> published_;
    std::unique_ptr<Facts> facts_;   // read once, for a run over many files; free() reads them again
};

// The vault's files whose sealed bytes are on this disk.
struct Held {
    std::vector<std::shared_ptr<fs::model::File>> files;
    uint64_t bytes{};
};
[[nodiscard]] Held onDisk(const storage::CloudEngine& engine, const std::filesystem::path& below = "/");
[[nodiscard]] uint64_t sealedSize(const fs::model::File& f);

struct Count {
    uint64_t files{}, bytes{};
    void add(uint64_t size) {
        ++files;
        bytes += size;
    }
};
using Stays = std::map<Why, Count>;
[[nodiscard]] nlohmann::json toJson(const Stays& stays);   // {code: {files, bytes}}

// Who watches a run over many files.
struct Watch {
    std::function<std::optional<std::string>()> stop{};   // asked before each file: why it must not begin another one
    std::function<void(const Count&)> progress{};         // after each file: what it got to so far
};

// Frees these files in their order, within the vault's request and price budgets. `seconds`: it begins no further file after
// that; none: until it is through. On a thread with an http::ScopedCancellation it also ends within a file.
inline constexpr std::size_t kReservedFiles = 100;   // whose requests are reserved in the price budget at once
struct FreeRun {
    Count freed;
    std::vector<std::pair<std::shared_ptr<fs::model::File>, Stay>> stayed;
    std::optional<std::string> stopped;   // why it ended before the end: the time, a budget, a bucket that doesn't answer
    std::size_t looked_at{};              // files it got to
    std::size_t reserved{};               // files whose requests were reserved
};
[[nodiscard]] FreeRun freeAll(const storage::CloudEngine& engine, Decider& decider,
                              const std::vector<std::shared_ptr<fs::model::File>>& files, std::optional<uint64_t> enough,
                              std::optional<unsigned int> seconds, const std::string& operation, const std::string& path,
                              const Watch& watch = {});

// The background step of a vault with a limit (the end of its sync pass): while more is on this disk than the limit, the
// least recently used files that may go are freed, for at most kLimitRunSeconds. Nothing waits for it. What it found is
// recorded (db::query::fs::LocalSpace::recordMeasured). A file whose proof failed isn't tried again for a day unless its
// content changed. nullopt: the vault has no limit.
inline constexpr unsigned int kLimitRunSeconds = 120;
struct LimitRun {
    uint64_t limit{}, before{}, after{};
    Count freed;
    Stays stays;              // of the vault's files on disk, while the limit isn't met
    bool unfinished{false};   // the time was up, or a bucket couldn't be asked: the next pass goes on
};
std::optional<LimitRun> enforceLimit(const std::shared_ptr<storage::CloudEngine>& engine,
                                     std::time_t now = std::time(nullptr));

// A file's content was opened or written: recorded for a cache vault, at most once an hour per file. Never throws.
void noteUse(const storage::Engine& engine, const fs::model::File& f, std::time_t now = std::time(nullptr)) noexcept;
void resetForTesting();   // the hour, and the day of a failed proof

}
