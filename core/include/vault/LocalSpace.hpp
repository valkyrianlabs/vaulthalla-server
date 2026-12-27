#pragma once

#include "db/query/fs/LocalSpace.hpp"
#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Freeing this server's disk of an S3 vault's files (design/storage/several-buckets.md §5). Decider is the one place
// that says whether a file's local copy may go, and the only one that deletes it: a copy goes when it is proven that the
// file's current generation can be read back from a bucket. Whatever is unknown, unreachable or under way keeps the file.
// A freed file is one whose backing file isn't there; no row says so, so a crash leaves nothing wrong.
//
// Whose files may go: a cache vault's, all of them; in a hybrid vault those of the top-level entries that are stored in the
// cloud (Setting::Cloud), which also leave by themselves (moveOut(), run by LocalSpaceMover.hpp).
namespace vh::vault::local_space {

// Why a copy stays. The codes are a contract (ws fs.free, `not_releasable`).
enum class Why {
    // the whole vault
    NotCache,          // every file is on this disk by the vault's sync strategy, or it has no bucket
    OnDisk,            // a hybrid vault, and the file's top-level entry is stored on disk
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
    NotAgreed,         // the same for a file that is stored in the cloud, and nobody agreed to that when it was set
    ChangedInBucket,   // the object is gone, or isn't what was stored
    Unproven,          // the bucket's checksum proves nothing and the object hasn't been read back
    Unreachable,
    Budget,            // the vault's request or price budget has no room for the questions
    // the copy on this disk
    Snapshot,          // a snapshot or an earlier version shares its bytes: deleting it frees nothing
    Damaged,
    OpenedLately,      // it goes by itself, but not so soon after somebody opened it or it was fetched
    Previews,          // its poster, details or thumbnails are still being made, which can't be done without the copy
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

using Setting = db::query::fs::LocalSpace::Setting;

// What the vault itself does with its files.
enum class Keeps {
    WhatItNeeds,   // strategy cache: any file may be freed, by a person or by the vault's limit
    ByEntry,       // strategy hybrid: on disk or in the cloud, as set for each top-level entry
    Everything     // there is no bucket, or the strategy keeps every file here
};
struct Behaviour {
    Keeps keeps{Keeps::Everything};
    std::string why{};   // Everything: a sentence without a full stop
};
[[nodiscard]] Behaviour behaviourOf(uint32_t vaultId, const storage::CloudEngine* engine);
// Why nothing of the vault can be stored in the cloud only, for a reason that doesn't end by itself. nullopt: it can.
[[nodiscard]] std::optional<std::string> cloudRefusal(uint32_t vaultId, const storage::CloudEngine* engine);

// While it is held, no local copy of the vault's files goes, whoever wants it to. For a short check of what is on the disk
// and the change that depends on it (a vault's strategy).
[[nodiscard]] std::unique_lock<std::mutex> holdFiles(uint32_t vaultId);

// "/films" of "/films/2024/a.mov": in a hybrid vault that is what storage is chosen for. "/" of the root.
[[nodiscard]] std::filesystem::path topOf(const std::filesystem::path& vaultPath);

// The settings of a vault's files and folders: the nearest one at or above a path decides.
class Pins {
public:
    using Pin = db::query::fs::LocalSpace::Pin;
    explicit Pins(uint32_t vaultId);
    // As they would be with this one, which replaces what the path has. For what a setting would do before it is given.
    [[nodiscard]] Pins with(const std::filesystem::path& vaultPath, Setting setting, bool archivedOk) const;
    struct Found {
        Setting setting{};
        std::filesystem::path from{};
        std::optional<db::query::fs::LocalSpace::ArchivedOk> archived_ok{};
    };
    [[nodiscard]] std::optional<Found> at(const std::filesystem::path& vaultPath) const;
    [[nodiscard]] bool keeps(const std::filesystem::path& vaultPath) const;
    [[nodiscard]] bool inCloud(const std::filesystem::path& vaultPath) const;
    [[nodiscard]] bool anyCloud() const;
    [[nodiscard]] const std::vector<Pin>& all() const { return pins_; }

private:
    void index();
    std::vector<Pin> pins_;
    std::map<std::string, std::size_t> byPath_;   // index in pins_
};

struct Choices {
    // A copy may go though its only other copies are archived: a person's word for one path (`vh fs free --archived-ok`).
    // Files that are stored in the cloud don't need it when that was agreed to with the setting.
    bool archived_ok{false};
    // Where a bucket's ETag is no checksum, the object may be downloaded once to prove it. Nothing automatic sets it.
    bool read_back{false};
    // Nobody asked for this file now (moveOut): only what is stored in the cloud goes, nothing that was opened or
    // fetched lately, and the disk is read slowly.
    bool automatic{false};
    std::optional<std::time_t> now{};   // automatic: as if it were then
};

// How long a file that goes by itself stays after somebody opened it, and after it was fetched back when only archived
// copies would be left, which take hours and money to read again.
inline constexpr std::time_t kOpenedStays = 24 * 60 * 60;
inline constexpr std::time_t kFetchedFromArchiveStays = 7 * 24 * 60 * 60;
inline constexpr uint64_t kAutomaticBytesPerSecond = 64ull << 20;   // of a copy that is read to prove it
inline constexpr std::chrono::minutes kPreviewsWait{5};             // for one file's

class Decider {
public:
    explicit Decider(std::shared_ptr<storage::CloudEngine> engine, Choices choices = {});
    // As if these were the vault's settings, for file() and vault(). free() goes by the real ones.
    Decider(std::shared_ptr<storage::CloudEngine> engine, Choices choices, Pins supposed);
    ~Decider();

    // For every file of the vault, from the database.
    [[nodiscard]] std::optional<Stay> vault() const;
    // For one file that is on this disk, from the database and the disk: what a dry run says. The buckets are asked by
    // free() only. Doesn't ask vault(), but for what the vault does with files that have no setting.
    [[nodiscard]] std::optional<Stay> file(const fs::model::File& f) const;
    // Whether free() may have to read an object back first (no checksum of it is recorded yet).
    [[nodiscard]] std::vector<const storage::Remote*> unproven(const fs::model::File& f) const;

    // Proves that the buckets hold the bytes on this disk, asks everything again with the file's content locked, and
    // deletes the copy. nullopt: it is gone. A bucket's request budget running out is thrown (RequestBudgetExceeded).
    std::optional<Stay> free(const fs::model::File& f);

    [[nodiscard]] const Pins& pins() const;
    [[nodiscard]] const Choices& choices() const { return choices_; }
    [[nodiscard]] const std::shared_ptr<storage::CloudEngine>& engine() const { return engine_; }

    // Test seam: called at "proven" (nothing is locked yet), "locked" (checked, right before the unlink) and "unlinked";
    // throwing from it leaves what a crash there would.
    static void setStepForTesting(std::function<void(std::string_view)> step);

private:
    struct Facts;
    struct Published;
    [[nodiscard]] std::optional<Stay> decide(const fs::model::File& f, const Facts& facts) const;
    // By the file's setting and the vault's behaviour alone.
    [[nodiscard]] std::optional<Stay> bySetting(const fs::model::File& f, const Pins& pins, Keeps keeps) const;
    [[nodiscard]] bool archivedOk(const fs::model::File& f, const Pins& pins) const;

    std::shared_ptr<storage::CloudEngine> engine_;
    Choices choices_;
    std::unique_ptr<Published> published_;
    std::unique_ptr<Facts> facts_;   // read once, for a run over many files; free() reads them again
};

// The vault's files at or below a path whose sealed bytes are on this disk.
struct Held {
    std::vector<std::shared_ptr<fs::model::File>> files;
    uint64_t bytes{};
};
[[nodiscard]] Held onDisk(const storage::CloudEngine& engine, const std::filesystem::path& at = "/");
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
    bool time_was_up{false};
    std::size_t looked_at{};              // files it got to
    std::size_t reserved{};               // files whose requests were reserved
};
[[nodiscard]] FreeRun freeAll(const storage::CloudEngine& engine, Decider& decider,
                              const std::vector<std::shared_ptr<fs::model::File>>& files, std::optional<uint64_t> enough,
                              std::optional<unsigned int> seconds, const std::string& operation, const std::string& path,
                              const Watch& watch = {});

// Lets the files go that are stored in the cloud and may, for at most `seconds` (it begins no further file after
// that); the oldest first. Their previews are made before, as they never are from a freed file. A file whose proof failed
// isn't tried again for a day unless its content changed. nullopt: the vault stores nothing in the cloud.
struct MoveOut {
    std::time_t at{};
    Count here{};            // on this disk when it began, though set to go
    Count freed{};
    Stays stays{};           // of those left: why
    Count left{};            // it didn't get to them, though they may go
    std::optional<std::string> stopped{};
    bool time_was_up{false};
};
std::optional<MoveOut> moveOut(const std::shared_ptr<storage::CloudEngine>& engine, unsigned int seconds,
                               const Watch& watch = {}, std::time_t now = std::time(nullptr));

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

// A file's content was opened: recorded for a vault with a bucket, at most once an hour per file. Never throws.
void noteUse(const storage::Engine& engine, const fs::model::File& f, std::time_t now = std::time(nullptr)) noexcept;
// It was fetched from a bucket to stay here for a while. Never throws.
void noteFetched(const storage::CloudEngine& engine, const fs::model::File& f, std::time_t now = std::time(nullptr)) noexcept;
void resetForTesting();   // the hour, and the day of a failed proof

}
