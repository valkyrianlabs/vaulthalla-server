#pragma once

#include "fs/Fwd.hpp"
#include "ops/Actor.hpp"
#include "storage/Fwd.hpp"
#include "vault/LocalSpace.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

// What of a vault stays on this server's disk (design/storage/several-buckets.md §5): `vh fs keep`, `vh fs free` and their
// ws commands. vault/LocalSpace.hpp decides what may be freed; nothing here does.
//
// Who: show needs Lookup on the path. set, clear and free also need what changing the vault's tier or limit needs (the
// admin's vault Edit permission, on a vault this server doesn't hold as another's copy); whatever downloads from a bucket
// needs the vault's sync Trigger permission besides. Audited fs.keep.set, fs.keep.clear, fs.free and fs.local.stop.
//
// Downloading and freeing are runs (FsLocalJobs.hpp), one per vault at a time: while one is under way another is refused
// (`local_job_running`, naming it). `vh` waits for its run, a ws request gets the run to ask about.
namespace vh::ops::fs::local {

using vh::vault::local_space::Count;

// `vh` begins no further file after this long; run it again for the rest. A run started over ws goes on to its end.
inline constexpr unsigned int kMaxRunSeconds = 300;
inline constexpr std::size_t kFilesNamed = 20;        // of each kind in a report

// A file's copy in one bucket.
struct BucketCopy {
    uint32_t remote_id{};
    std::string name{};
    // current: it has the file's content. behind: an older one. pending: nothing yet, and it is sent by the next passes.
    // missing: nothing, and the content isn't on this disk either.
    std::string state{};
    bool verified{false};
    std::string archive{};   // readable | archived | restoring | restored; empty without a copy
};
[[nodiscard]] std::vector<BucketCopy> copiesOf(const storage::CloudEngine& engine, const vh::fs::model::File& f);

struct KeepView {
    std::filesystem::path path{};
    bool folder{true};
    bool kept{false};                               // what holds for the path
    std::optional<std::filesystem::path> from{};    // whose setting it is; none: nothing is set at or above it
    struct Below {
        std::filesystem::path path{};
        bool keep{};
    };
    std::vector<Below> below{};                     // a folder: the settings under it
    Count files{};                                  // at the path, sealed
    Count on_disk{};
    std::vector<BucketCopy> copies{};               // a file's
    // The vault keeps every file here by its strategy (or has no bucket), and settings change nothing.
    std::optional<std::string> everything_stays{};
};
[[nodiscard]] KeepView show(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path);

struct KeepReport {
    KeepView view{};
    bool set{false};                  // false: only reported, as something has to be downloaded and `send` was not given
    struct Source {
        std::string bucket{};
        Count part{};
        std::optional<std::string> cost{};   // list price; none when it isn't known
    };
    Count wanted{};                   // files to keep that aren't on this disk and can be downloaded now
    std::vector<Source> sources{};    // by the bucket each is read from
    std::string currency{};
    std::optional<std::string> unpriced{};
    uint64_t free_space{};            // what the vault may still store here
    Count archived{};                 // in no bucket readable at once: never downloaded or restored by this
    std::vector<std::string> archived_files{};
    Count unavailable{};              // their bucket can't be read now, or none has them

    // With `send`:
    Count fetched{};
    uint64_t failed{};
    struct Failure {
        std::string path{}, error{};
    };
    std::vector<Failure> failures{};
    std::optional<std::string> stopped{};
    Count left{};
};
// `keep` false: files under it may be freed though a folder above it is kept. Throws Refused "fetch_no_space" with the
// numbers when what is missing doesn't fit; nothing is set then.
[[nodiscard]] KeepReport set(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path, bool keep, bool send);
KeepView clear(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path);

struct FreeAsk {
    bool send{false};                      // false: only report
    bool archived_ok{false};               // vault::local_space::Choices
    std::optional<std::string> confirm{};  // archived_ok with send: the vault's name
};
struct FreeReport {
    Count files{};      // at the path
    Count here{};       // of those on this disk
    Count goes{};       // may be freed, as far as the database and the disk tell
    struct Group {
        vh::vault::local_space::Stay stay{};
        Count count{};
        std::vector<std::string> files{};   // the first few
    };
    std::vector<Group> stays{};
    Count read_back{};                     // of `goes`: no checksum proves a bucket's copy yet, so it may be downloaded once
    std::optional<std::string> read_back_cost{};
    std::string currency{};
    Count archived_only{};                 // of `goes`: only archived copies are left (archived_ok)
    std::vector<std::string> archived_conditions{};   // the wait and the cost of reading those again

    // With `send`:
    Count freed{};
    std::optional<std::string> stopped{};
    uint64_t left{};                       // files this call didn't get to
};
// Throws Refused "not_releasable" with the reason when the path is a file that has to stay and `send` is given, and
// NeedsConfirmation "archived_only" when archived_ok isn't confirmed with the vault's name.
[[nodiscard]] FreeReport free(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path, const FreeAsk& ask);

// A run, as it is now or as it ended.
struct Job {
    enum class Kind { Keep, Free };
    uint64_t id{};
    Kind kind{Kind::Free};
    std::filesystem::path path{};
    bool folder{true};
    std::string by{};                             // the account's name
    std::time_t started_at{};
    std::optional<std::time_t> finished_at{};
    Count done{}, total{};                        // files it got to; the bytes include what of the next one has arrived
    bool stopping{false};                         // it ends after the file under way
    std::optional<std::string> error{};           // it broke off. Everything it did before that stays done
    std::optional<KeepReport> keep{};             // once it finished
    std::optional<FreeReport> free{};
};

// set() and free() for a ws request: the report as it is before the run, and the run when there is something to do. Without
// `apply` nothing changes, not even a setting that downloads nothing. The
// refusals are the same, but for a file that turns out to have to stay only once its buckets were asked: the run's report
// says so.
template <class Report>
struct Begun {
    Report report{};
    std::optional<Job> job{};
};
[[nodiscard]] Begun<KeepReport> beginSet(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path, bool keep,
                                         bool apply);
[[nodiscard]] Begun<FreeReport> beginFree(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path,
                                          const FreeAsk& ask);

// The vault's run, or its last one since the server started. nullopt: none, or its path is one the caller can't see. Names
// below it that the caller can't see are left out, whoever started it.
[[nodiscard]] std::optional<Job> job(const Actor& viewer, uint32_t vaultId);
// Ends that run after the file under way. Whoever sees it and may start one. Refused "local_job_not_running".
Job stopJob(const Actor& actor, uint32_t vaultId, uint64_t id);

// The vault as a whole. Lookup on its top folder.
struct Status {
    std::optional<vh::vault::local_space::Stay> cannot{};   // why nothing of it can be freed now
    Count files{}, on_disk{};
    Count kept{};                                           // of on_disk
    std::optional<uint64_t> limit{};
    std::optional<vh::db::query::fs::LocalSpace::Measured> checked{};   // against that limit
};
[[nodiscard]] Status status(const Actor& actor, uint32_t vaultId);

[[nodiscard]] nlohmann::json toJson(const KeepView& view);
[[nodiscard]] nlohmann::json toJson(const KeepReport& report);
[[nodiscard]] nlohmann::json toJson(const FreeReport& report);
[[nodiscard]] nlohmann::json toJson(const Job& job);
[[nodiscard]] nlohmann::json toJson(const Status& status);

// What a listing says of its entries, of an S3 vault only: `on_disk` of each file, and `kept` of each entry when files may be
// kept and freed at all (the strategy cache).
class Listing {
public:
    explicit Listing(uint32_t vaultId);
    void annotate(nlohmann::json& entry, const vh::fs::model::Entry& of) const;
    // `remotes` too: for one entry, as it asks each bucket's index.
    void describe(nlohmann::json& entry, const vh::fs::model::Entry& of) const;
    [[nodiscard]] bool applies() const { return engine_ != nullptr; }   // the vault may keep files in its buckets only
    // "kept", "yes", "no"; empty for what isn't a file with content.
    [[nodiscard]] std::string word(const vh::fs::model::Entry& of) const;

private:
    std::shared_ptr<storage::CloudEngine> engine_;
    std::optional<vh::vault::local_space::Pins> pins_;
};

}
