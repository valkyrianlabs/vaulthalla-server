#pragma once

#include "storage/s3/pricing/PriceCatalog.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The node's own price source (#547 change 4): Vaulthalla Server runs the `vaulthalla-price-bot` executable (its own
// Debian package) as a supervised child process, so a node under either source policy has an independent price source
// of its own. The price bot's side is its runtime contract (vaulthalla-price-bot docs/runtime-contract.md, version 1):
// `contract` prints one JSON line; `run` is the daemon (no listener), configured only by its environment, publishing
// signed releases under PRICE_BOT_PUBLIC_DIR (`current` -> releases/<UTC>) and health.json; exit 0 stopped, 64 usage,
// 75 lock held, 78 configuration, anything else a crash; SIGTERM stops it within 5 s.
//
// PriceBotSupervisor is the decision logic only, kept free of threads, sleeps and processes: PriceBotService calls
// tick() with the system clock and a real PriceBotHost (PriceBotHost.hpp); tests drive it with explicit times and a
// fake host, so every rule below is checked in milliseconds.
namespace vh::storage::s3::pricing {

inline constexpr std::string_view kPriceBotExecutable = "/usr/bin/vaulthalla-price-bot";
inline constexpr std::string_view kPriceBotPackage = "vaulthalla-price-bot";
// The runtime contract version this server implements, and the catalog bundle schema major it reads.
inline constexpr int kPriceBotContractVersion = 1;
// The descriptor the signing key is passed on (the read end of a pipe the server filled and closed).
inline constexpr int kPriceBotKeyFd = 3;

// What the supervisor looks at to notice a replaced executable (a package upgrade without a server restart).
struct PriceBotExecutableIdentity {
    std::uint64_t device{0};
    std::uint64_t inode{0};
    std::int64_t size{0};
    std::int64_t mtime_ns{0};
    bool operator==(const PriceBotExecutableIdentity&) const = default;
};

struct PriceBotProbe {
    enum class Kind { Missing, Untrusted, Ready };
    Kind kind{Kind::Missing};
    std::string detail;          // Missing / Untrusted: why
    std::filesystem::path path;  // Ready: the canonical path that is executed
    PriceBotExecutableIdentity identity;
};

// `vaulthalla-price-bot contract`'s line.
struct PriceBotContractInfo {
    int contract{0};
    std::string bundle;
    std::string artifact_format;
    std::string version;
    std::optional<std::string> commit;
    std::vector<std::string> commands;
    std::string sandbox;  // how `run` confines itself ("landlock+seccomp"; "none" or "" when it does not)
};

// The line parsed, or nullopt with `error` set (not one JSON object, a member missing or of the wrong type).
[[nodiscard]] std::optional<PriceBotContractInfo> parsePriceBotContract(std::string_view line, std::string& error);
// Why this server must not run an executable that printed `info` ("" when it may): contract 1, a bundle of schema 1.x,
// a `run` command, and a `run` that confines itself (the child parses pages from the network under the server's user).
[[nodiscard]] std::string priceBotContractProblem(const PriceBotContractInfo& info);

// health.json, as far as the supervisor reads it. Every member is optional: unknown is never a value.
struct PriceBotHealth {
    std::optional<long long> pid;
    std::optional<int> contract;
    std::string status;  // starting | ok | degraded | failing ("" unknown)
    std::optional<PriceTime> updated_at;
    std::optional<PriceTime> last_publish_at;
    std::string version;
};

[[nodiscard]] std::optional<PriceBotHealth> parsePriceBotHealth(std::string_view json);

// How a child ended: an exit code or a signal.
struct PriceBotExit {
    std::optional<int> code;
    std::optional<int> signal;

    [[nodiscard]] bool operator==(const PriceBotExit&) const = default;
};

// `<executable> run` with exactly this environment (no other variable), the signing key on kPriceBotKeyFd.
struct PriceBotSpawnRequest {
    std::filesystem::path executable;
    std::vector<std::pair<std::string, std::string>> environment;
};

// The node's publisher key, as the supervisor sees it: its id when available, or why not.
struct PriceBotKeyState {
    bool ok{false};
    std::string key_id;
    std::string error;
};

// Everything the supervisor does to the outside world. The real one is PriceBotProcessHost; tests use a fake.
class PriceBotHost {
public:
    virtual ~PriceBotHost() = default;

    // The executable at kPriceBotExecutable: missing, untrusted (not a root-owned regular file, or writable by group or
    // others, or a directory above it is), or ready with its identity.
    [[nodiscard]] virtual PriceBotProbe probe() = 0;
    // `<executable> contract` with a short timeout: its standard output, or nullopt with `error` set.
    [[nodiscard]] virtual std::optional<std::string> runContract(const std::filesystem::path& executable,
                                                                 std::string& error) = 0;
    // The node's publisher key, generated and sealed on first need. ok=false with the reason when it cannot be had
    // (an existing key that cannot be read is reported, never replaced).
    [[nodiscard]] virtual PriceBotKeyState signingKey() = 0;
    // The state and public directories exist, owned by the server, mode 0700.
    [[nodiscard]] virtual bool prepareDirectories(std::string& error) = 0;
    // Starts the child (own process group, the key on its descriptor). Its pid, or nullopt with `error` set.
    [[nodiscard]] virtual std::optional<long long> spawn(const PriceBotSpawnRequest& request, std::string& error) = 0;
    // Sends `sig` to the child's process group.
    virtual void signal(long long pid, int sig) = 0;
    // Reaps the child if it has ended (never blocks).
    [[nodiscard]] virtual std::optional<PriceBotExit> reap(long long pid) = 0;
    // <public>/health.json, nullopt when absent or unreadable.
    [[nodiscard]] virtual std::optional<PriceBotHealth> readHealth() = 0;
    // The release <public>/current points at (its name under releases/), nullopt when none.
    [[nodiscard]] virtual std::optional<std::string> currentRelease() = 0;
};

// Whether this node needs its own price source now: pricing administratively enabled, a source policy chosen (either
// one), and an S3 upstream that pricing covers. `providers`: the price bot provider ids of those upstreams.
struct PriceBotNeed {
    bool enabled{false};
    bool decided{false};
    bool upstream{false};
    std::vector<std::string> providers;

    bool standby{false};
    [[nodiscard]] bool wanted() const noexcept { return enabled && decided && upstream && !standby; }
};

// The managed price bot's state, for `vh pricing status`, ws pricing.status, health findings and the catalog store.
// Unknown values are nullopt / "" (null in JSON), never zero.
struct ManagedPriceBotStatus {
    // not_installed | not_needed | standby | starting | running | backing_off | refused
    std::string state{"not_needed"};
    std::string reason;             // not_installed, backing_off, refused: why ("" otherwise)
    std::string refusal;            // refused: untrusted | contract | usage | configuration | key | sandbox ("" otherwise)
    bool supported{true};           // false where the price bot does not run (macOS)
    bool needed{false};
    std::string executable{kPriceBotExecutable};
    std::optional<int> contract;    // of the executable checked last
    std::string bundle;
    std::string version;
    std::optional<std::string> commit;
    std::optional<long long> pid;
    std::string health_status;      // the child's health.json status ("" unknown)
    std::optional<PriceTime> last_publish_at;
    std::optional<PriceBotExit> last_exit;
    std::optional<PriceTime> last_exit_at;
    bool last_exit_requested{false};  // the server asked for that stop
    std::optional<PriceTime> next_start_at;
    std::size_t consecutive_crashes{0};
    std::vector<std::string> providers;
    std::string upgrade_refused;    // a replaced executable that cannot run; the running child is kept
    std::string publish_error;      // the newest published catalog was refused ("" when none)
    bool crash_finding{false};      // repeated crashes (health finding)
    std::size_t crash_finding_after{3};  // from how many on (not in to_json)

    [[nodiscard]] bool operator==(const ManagedPriceBotStatus&) const = default;
};

// Whether the managed bot is failing as a price source: not installed, refused, backing off after a stop, or its
// health says the latest cycle could not publish. Sovereignty with Cloud Fallback fetches the hosted catalog then.
[[nodiscard]] bool managedPriceBotFailing(const ManagedPriceBotStatus& status);
// The plain reason prices are unavailable as far as the managed bot is concerned.
[[nodiscard]] std::string managedPriceBotUnavailableReason(const ManagedPriceBotStatus& status);
// "exit 78" | "signal 9 (Killed)".
[[nodiscard]] std::string describePriceBotExit(const PriceBotExit& exit);

// The process's latest status, published by PriceBotService (not_needed before it runs and outside the daemon).
[[nodiscard]] ManagedPriceBotStatus managedPriceBotStatus();
void publishManagedPriceBotStatus(ManagedPriceBotStatus status);

struct PriceBotSupervisorPolicy {
    std::filesystem::path state_dir;   // PRICE_BOT_STATE_DIR
    std::filesystem::path public_dir;  // PRICE_BOT_PUBLIC_DIR
    std::chrono::seconds refresh_interval{std::chrono::hours(24)};  // PRICE_BOT_REFRESH_INTERVAL
    std::chrono::seconds hang_margin{std::chrono::hours(3)};        // health.json older than interval + this: hung
    std::chrono::seconds first_backoff{std::chrono::seconds(5)};    // after a crash, doubling
    std::chrono::seconds max_backoff{std::chrono::minutes(10)};
    std::chrono::seconds healthy_run{std::chrono::minutes(10)};     // a healthy run this long resets the backoff
    std::chrono::seconds lock_backoff{std::chrono::minutes(5)};     // after exit 75
    std::chrono::seconds stop_grace{std::chrono::seconds(10)};      // SIGTERM, then SIGKILL after this
    std::chrono::seconds poll{std::chrono::seconds(2)};
    std::chrono::seconds retry{std::chrono::minutes(10)};           // a contract run or the key that failed to load
    std::size_t crash_finding_after{3};                             // consecutive crashes before the health finding
};

class PriceBotSupervisor final {
public:
    PriceBotSupervisor(PriceBotHost& host, PriceBotSupervisorPolicy policy, bool supported = true);

    struct Tick {
        PriceTime next;                      // tick again no later than this
        std::optional<std::string> publish;  // a release not consumed yet: read, verify and store it, then consumed()
    };

    // One decision at `now`:
    //  - a child is reaped when it ended, and its exit decides what follows: a stop the server asked for restarts at
    //    once (or not at all when the bot is no longer wanted); 0 the server did not ask for and any crash restart
    //    after a capped, doubling backoff (reset after a healthy run); 75 backs off for minutes; 64 and 78 are refused
    //    until the executable or the configuration changes;
    //  - nothing runs unless `need` wants it: a running child is stopped (SIGTERM, then SIGKILL after the grace), and an
    //    installed or upgraded executable starts nothing;
    //  - before a start the executable's `contract` must be compatible (checked once per executable identity), the key
    //    available and the directories prepared; never two children;
    //  - while a child runs: a replaced executable that is compatible, or a changed provider set or key, restarts it
    //    gracefully; an incompatible replacement is reported and the child kept; a child whose health.json (its own
    //    pid) is older than the refresh interval plus the hang margin is hung and is stopped, then treated as a crash.
    [[nodiscard]] Tick tick(const PriceBotNeed& need, PriceTime now);

    // The published release `tick` named was handled: `error` is why it was refused ("" when stored).
    void consumed(const std::string& release, const std::string& error);

    // Server shutdown: SIGTERM to the child; tick() then sends SIGKILL once the grace is over. finished() once reaped.
    void beginShutdown(PriceTime now);
    [[nodiscard]] bool finished() const noexcept { return !child_.has_value(); }

    [[nodiscard]] const ManagedPriceBotStatus& status() const noexcept { return status_; }
    [[nodiscard]] std::optional<long long> childPid() const;
    [[nodiscard]] const PriceBotSupervisorPolicy& policy() const noexcept { return policy_; }

    // The environment `run` gets for `need` (exactly the contract's variables).
    [[nodiscard]] std::vector<std::pair<std::string, std::string>> environmentFor(const PriceBotNeed& need) const;

private:
    enum class StopReason { None, Restart, NotWanted, Hung, Shutdown };

    struct Child {
        long long pid{0};
        PriceTime started;
        PriceBotExecutableIdentity identity;
        std::optional<PriceBotContractInfo> contract;
        std::string fingerprint;
        StopReason stop{StopReason::None};
        std::optional<PriceTime> kill_at;
        bool killed{false};
        bool healthy{false};  // its own health.json reported a finished cycle
        std::string hang_detail;
    };

    struct Refusal {
        std::string kind;
        std::string reason;
        PriceBotExecutableIdentity identity;
        std::string fingerprint;  // "" for refusals that hold for the executable whatever the configuration
    };

    struct ContractCheck {
        PriceBotExecutableIdentity identity;
        std::optional<PriceBotContractInfo> info;
        std::string problem;                 // incompatible ("" when compatible)
        bool failed_to_run{false};           // the command itself failed: retried after policy.retry
        PriceTime checked_at;
    };

    PriceBotHost& host_;
    PriceBotSupervisorPolicy policy_;
    bool supported_;

    std::optional<Child> child_;
    std::optional<ContractCheck> contract_;
    std::optional<Refusal> refusal_;
    std::optional<PriceTime> start_at_;
    std::string backoff_reason_;
    std::chrono::seconds backoff_;
    std::size_t crashes_{0};
    std::optional<PriceBotExit> last_exit_;
    std::optional<PriceTime> last_exit_at_;
    bool last_exit_requested_{false};
    std::string key_id_;
    std::string key_error_;
    std::optional<PriceTime> key_retry_at_;
    std::optional<std::string> consumed_;
    std::string publish_error_;
    std::string upgrade_refused_;
    std::optional<PriceBotHealth> health_;
    bool shutdown_{false};
    ManagedPriceBotStatus status_;

    [[nodiscard]] std::string fingerprintFor(const PriceBotNeed& need) const;
    const ContractCheck& checkContract(const PriceBotProbe& probe, PriceTime now);
    void onExit(const PriceBotExit& exit, PriceTime now);
    void crashed(PriceTime now, std::string reason);
    void requestStop(StopReason reason, PriceTime now);
    void escalate(PriceTime now, Tick& out);
    void tryStart(const PriceBotNeed& need, const PriceBotProbe& probe, PriceTime now, Tick& out);
    void superviseChild(const PriceBotNeed& need, const PriceBotProbe& probe, PriceTime now, Tick& out);
    void report(const PriceBotNeed& need, const PriceBotProbe& probe, PriceTime now);
};

} // namespace vh::storage::s3::pricing
