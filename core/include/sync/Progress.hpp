#pragma once

#include "diag/Failure.hpp"
#include "storage/s3/TransferObserver.hpp"
#include "vault/model/RemoteRef.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

// What the sync passes of cloud vaults are doing right now (design/sync/progress.md): the files of the running pass with
// their own progress, what failed or is being sent again, and how long the rest will take. Memory of this process only:
// a pass writes here as it goes, whoever shows it reads a snapshot, and neither asks the provider or the database. After
// a restart it knows of a run that was cut short how far that got (restore()), and the next pass fills it again.
namespace vh::sync::progress {

using Clock = std::chrono::steady_clock;
using vault::model::RemoteRef;

enum class Phase : uint8_t {
    Preparing,      // the vault's own housekeeping, and reading what the bucket holds
    Comparing,      // deciding what has to move
    Transferring,
    Finishing       // recording what moved: the index and the manifest
};
enum class Direction : uint8_t { Up, Down };
enum class State : uint8_t {
    Waiting,
    Active,
    Retrying,   // a part failed in passing; it is sent again at Retry::next_try_at
    Done,
    Failed,     // ended with an error; the next pass takes it again
    NotDone     // the pass ended before it (a request budget, a pause)
};
[[nodiscard]] const char* toString(Phase phase) noexcept;
[[nodiscard]] const char* toString(Direction direction) noexcept;
[[nodiscard]] const char* toString(State state) noexcept;

// A file the pass moves, in the order it was planned.
struct Planned {
    uint32_t file_id{};                   // 0: not in the vault yet (a download of something new)
    std::optional<uint32_t> parent_id{};
    std::string path;                     // in the vault
    std::string generation{};             // which content (parity::Row::generation)
    uint64_t bytes{};
    Direction direction{Direction::Up};
    bool relayed{};                       // not on this server's disk: fetched from another of the vault's buckets first
};

struct Retry {
    storage::s3::PartRetry part;
    std::time_t next_try_at{};
};

// Failures of a pass that keep what went wrong; of the others it is only known that they failed. A pass whose key was
// revoked fails at every file, and the text is the provider's.
inline constexpr std::size_t kKeptErrors = 200;
inline constexpr std::size_t kMaxErrorBytes = 600;

// Of a file that is moving, or that failed.
struct Detail {
    uint64_t moved{};       // of Planned::bytes
    uint64_t fetched{};     // relayed: what arrived from the other bucket so far
    double speed{};         // bytes a second, over the last few seconds
    unsigned retries{};     // parts sent again so far
    std::optional<Retry> retry{};
    std::string error{};
    std::time_t started_at{}, ended_at{};
};

// How fast files went, by how many went at once: what the estimate is made from. A lone upload is much slower than
// eight together, so a pass's average speed says nothing about its last file. Measured per file, waits between the tries
// of a part included, and forgotten slowly.
class Rates {
public:
    static constexpr uint64_t kSmall = 8ULL << 20;   // below this a file's time is requests and disk, not its bytes
    static constexpr std::size_t kMaxStreams = 64;

    void moved(std::size_t streams, uint64_t bytes, double seconds) noexcept;
    void smallFile(double seconds) noexcept;

    // Bytes a second of one of `streams` files moving at once. Where that was never measured: `cautious` answers from
    // the nearest measured number as if the line gave no more, otherwise as if every file kept, or alone gained, speed.
    [[nodiscard]] std::optional<double> perStream(std::size_t streams, bool cautious) const noexcept;
    [[nodiscard]] double smallFileSeconds() const noexcept;

private:
    struct Sample {
        double bytes{}, seconds{};
    };
    std::array<Sample, kMaxStreams + 1> byStreams_{};
    double smallSeconds_{};
    double smallFiles_{};
};

// Time left as a range, and never one made from too little. `alone` is why a big transfer's end is slower than its
// middle: the stretch where only the last large files are still moving, one or two at a time.
struct Eta {
    std::chrono::seconds low{}, high{};
    struct Alone {
        uint64_t files{}, bytes{};
        std::chrono::seconds time{};
        double speed{};
    };
    std::optional<Alone> alone{};
};
struct Remaining {
    uint64_t bytes{};       // still to move
    bool whole{true};       // none of it moved yet
    bool active{};
    bool relayed{};
    Direction direction{Direction::Up};
    bool counted{true};     // whether the answer waits for it (a viewer's own files among all the pass moves)
};
// `streams`: how many files move at once when there are enough.
[[nodiscard]] std::optional<Eta> estimate(const std::vector<Remaining>& files, std::size_t streams, const Rates& rates);

struct Tally {
    uint64_t files{}, bytes{};
};

// One pass, copied out. `planned` is shared, not copied.
struct Snapshot {
    RemoteRef remote;
    uint64_t revision{};
    std::string run_uuid;
    std::string trigger;
    bool scoped{};             // only the files a provider event named
    std::time_t started_at{};
    std::time_t ended_at{};    // 0: running
    Phase phase{Phase::Preparing};
    std::string status;        // once ended: sync::model::Event's
    std::string reason;        // once ended without success
    std::optional<diag::Failure> failure{};   // the same as data
    unsigned failures_before{};   // passes in a row that failed before this one

    std::shared_ptr<const std::vector<Planned>> planned = std::make_shared<const std::vector<Planned>>();
    std::vector<State> states;                 // of `planned`
    std::map<std::size_t, Detail> details;     // of those moving or retrying and the first kKeptErrors failed, by their place
    uint64_t removals{}, removals_done{};      // files deleted in the bucket or here

    // Of the whole pass. Once it ended, `planned` keeps only what failed, and these say what it was; what failed before and
    // this pass didn't get to is among its failures.
    Tally total, done, failed;
    uint64_t moved{};          // bytes, of finished and moving files
    double speed{};
    std::size_t streams{};     // how many files can move at once
    Rates rates;
};

class Registry;

// What a running pass reports. Every call is cheap and never throws; a default-constructed one ignores them all.
class Pass {
public:
    Pass() = default;

    void phase(Phase phase) const noexcept;
    void plan(std::vector<Planned> files, uint64_t removals, std::size_t streams) const noexcept;
    void removed() const noexcept;
    void finish(std::string status, std::string reason, std::optional<diag::Failure> failure = {}) const noexcept;

    // When a byte last moved or a file last ended; none before the first.
    [[nodiscard]] std::optional<Clock::time_point> lastMove() const noexcept;

    // One file of the plan, for the task that moves it. While it is alive on a thread that calls observe(), the thread's
    // S3 requests report here.
    class Transfer final : public storage::s3::TransferObserver {
    public:
        Transfer() = default;
        Transfer(std::shared_ptr<Registry> registry, uint64_t pass, std::size_t file)
            : registry_(std::move(registry)), pass_(pass), file_(file) {}

        void start() noexcept;
        void done(bool sent = true) noexcept;   // sent false: the bucket already had it
        void failed(std::string error) noexcept;
        void notDone() noexcept;
        // Called on the transferring thread with every report (a relay runs on the pass's own thread, which beats there).
        void onMove(std::function<void()> callback) { onMove_ = std::move(callback); }

        void sent(std::uint64_t bytes) noexcept override;
        void received(std::uint64_t bytes) noexcept override;
        void retrying(const storage::s3::PartRetry& retry) noexcept override;

    private:
        std::shared_ptr<Registry> registry_;
        uint64_t pass_{};
        std::size_t file_{};
        std::function<void()> onMove_;
    };
    [[nodiscard]] Transfer transfer(std::size_t file) const;

private:
    friend class Registry;
    std::shared_ptr<Registry> registry_;
    uint64_t id_{};
};

class Registry : public std::enable_shared_from_this<Registry> {
public:
    struct Now {
        Clock::time_point steady;
        std::time_t wall;
    };
    explicit Registry(std::function<Now()> now = {});

    struct Start {
        RemoteRef remote;
        std::string run_uuid;
        std::string trigger;
        bool scoped{};
        unsigned failures_before{};
    };
    [[nodiscard]] Pass begin(Start start);

    struct Read {
        uint64_t revision{};
        std::optional<Snapshot> running;
        // The last pass that ended: replaced by the next one that moved something or failed, so an idle look at the bucket
        // five minutes later doesn't hide what went wrong.
        std::optional<Snapshot> last;
    };
    [[nodiscard]] Read read(RemoteRef remote) const;
    // The last pass of a run that another process of this server left behind, by its numbers alone. What this process knows stays.
    void restore(Snapshot ended);
    // Changes whenever read() would answer something else.
    [[nodiscard]] uint64_t revision(RemoteRef remote) const;

    // A vault's or a remote's passes, forgotten (it was removed).
    void forget(uint32_t vaultId);

private:
    friend class Pass;
    friend class Pass::Transfer;

    // Bytes over a few seconds.
    class Meter {
    public:
        void add(Clock::time_point now, uint64_t bytes);
        [[nodiscard]] double speed(Clock::time_point now, std::chrono::seconds window) const;

    private:
        struct Second {
            Clock::time_point from;
            uint64_t bytes{};
        };
        std::deque<Second> seconds_;
        std::optional<Clock::time_point> first_;
    };
    struct Moving {
        Meter meter;
        Clock::time_point started{}, last{};
        uint64_t position{};   // what the transfer last said: `moved` or `fetched`
    };
    struct Running {
        Snapshot shown;
        Meter meter;
        std::map<std::size_t, Moving> moving;
        std::optional<Clock::time_point> last_move;
        bool has_plan{};
    };
    struct Slot {
        uint64_t revision{};
        uint64_t running_id{};
        std::unique_ptr<Running> running;
        std::optional<Snapshot> last;
        Rates rates;
    };

    // Runs `apply(slot, running, now)` for the pass while it is its remote's running one, and counts it as a change.
    template <class Change>
    void change(uint64_t pass, Change&& apply) noexcept;
    void position(uint64_t pass, std::size_t file, uint64_t bytes, bool fetching) noexcept;
    void end(uint64_t pass, std::size_t file, State state, bool sent, std::string error) noexcept;

    std::function<Now()> now_;
    mutable std::mutex mutex_;
    uint64_t nextPass_{1};
    std::map<RemoteRef, Slot> slots_;
    std::map<uint64_t, RemoteRef> passes_;
};

// The process's registry.
[[nodiscard]] const std::shared_ptr<Registry>& registry();

}
