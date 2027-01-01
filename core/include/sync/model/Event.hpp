#pragma once

#include "sync/model/Throughput.hpp"
#include "db/Fwd.hpp"
#include "diag/Failure.hpp"
#include "sync/Fwd.hpp"

#include <ctime>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <stdexcept>
#include <pqxx/params>

#include <nlohmann/json_fwd.hpp>

namespace vh::storage::s3 { struct S3RequestMetrics; }
namespace vh::storage::s3::pricing { struct PriceEstimateReport; }

namespace vh::sync::model {

class SyncStalled final : public std::runtime_error, public diag::Reasoned {
public:
    explicit SyncStalled(const std::string& message, diag::Reason why = {}) : std::runtime_error(message), Reasoned(std::move(why)) {}
};

struct Event : public std::enable_shared_from_this<Event> {
    // Mirrors DB values:
    // status: running/success/stalled/error/cancelled
    // trigger: schedule/manual/startup/webhook/retry

    enum class Status : uint8_t {
        PENDING,
        RUNNING,
        SUCCESS,
        STALLED,
        ERROR,
        CANCELLED
    };

    enum class Trigger : uint8_t {
        SCHEDULE,
        MANUAL,
        STARTUP,
        WEBHOOK,
        RETRY
    };

    // Core identifiers
    uint32_t id{0};
    uint32_t vault_id{0};
    std::optional<uint32_t> remote_id;   // the bucket the pass syncs with (written once, by Event::create); none: a local vault
    std::string run_uuid;

    // Timing (0 means NULL / not set)
    std::time_t timestamp_begin{0};
    std::time_t timestamp_end{0};
    std::time_t heartbeat_at{0};

    // Run metadata
    Status status{Status::RUNNING};
    Trigger trigger{Trigger::SCHEDULE};
    uint32_t retry_attempt{0};

    // Diagnostics
    std::string stall_reason;   // optional
    std::string error_code;     // optional stable programmatic identifier
    std::string error_message;  // optional human readable
    // Why the run failed or stalled, as data (diag/Failure.hpp); its `detail` is the one of the two texts above that says so. None
    // for a run that did neither, for one that somebody stopped, and for one an older server recorded.
    std::optional<diag::Failure> failure;
    std::vector<diag::FailedOperations> failed_operations;   // what failed in it, each kind once

    // Detailed metrics
    std::vector<std::unique_ptr<Throughput>> throughputs;
    std::vector<std::shared_ptr<Conflict>> conflicts;

    // Summary counters (dashboard-friendly; derived from throughputs via computeDashboardStats())
    std::uint64_t num_ops_total{0};
    std::uint64_t num_failed_ops{0};
    std::uint64_t num_conflicts{0};
    std::uint64_t bytes_up{0};
    std::uint64_t bytes_down{0};
    std::uint64_t s3_list_requests{0};
    std::uint64_t s3_head_requests{0};
    std::uint64_t s3_get_requests{0};
    std::uint64_t s3_put_requests{0};
    std::uint64_t s3_copy_requests{0};
    std::uint64_t s3_delete_requests{0};
    std::uint64_t s3_downloaded_bytes{0};
    std::uint64_t s3_estimated_list_requests{0};
    std::uint64_t s3_estimated_head_requests{0};
    std::uint64_t s3_estimated_get_requests{0};
    std::uint64_t s3_estimated_put_requests{0};
    std::uint64_t s3_estimated_copy_requests{0};
    std::uint64_t s3_estimated_delete_requests{0};
    std::uint64_t s3_estimated_body_download_bytes{0};
    std::uint64_t s3_estimated_upload_bytes{0};
    std::uint64_t s3_remote_index_objects{0};
    std::uint64_t s3_archive_downloads_skipped{0};
    // What somebody else did in the bucket, and what became of it (.claude/context/bucket-rule.md).
    std::uint64_t bucket_put_back{0};   // files sent again over a change or deletion
    std::uint64_t bucket_followed{0};    // objects deleted that no file here put there
    std::uint64_t bucket_held{0};       // objects left as they are, though they aren't what is here
    std::optional<std::string> s3_estimated_cost;
    std::optional<std::string> s3_estimated_cost_currency;
    std::optional<std::string> s3_price_profile_id;
    std::optional<std::string> s3_price_catalog_version;
    std::optional<std::string> s3_price_confidence_level;
    std::optional<std::string> s3_price_estimate_mode;
    std::optional<std::string> s3_price_free_tier_policy;
    std::optional<bool> s3_price_free_tiers_applied;
    std::optional<std::string> s3_price_unknowns_json;
    std::optional<std::string> s3_price_breakdown_json;
    std::optional<std::string> s3_budget_estimated_cost;
    std::optional<std::string> s3_budget_estimated_cost_currency;
    std::optional<std::string> s3_budget_estimate_mode;
    std::optional<std::string> s3_budget_free_tier_policy;
    std::optional<bool> s3_budget_free_tiers_applied;

    // What the pass moves, by its plan (sync::Cloud::showPlan): files and bytes, up and down. Stored with each heartbeat.
    std::uint64_t files_planned{0};
    std::uint64_t bytes_planned{0};

    // Divergence / watermarks
    bool divergence_detected{false};
    std::string local_state_hash;   // optional
    std::string remote_state_hash;  // optional

    // Attribution (multi-worker debugging)
    std::string config_hash;

    // not DB field; runtime only
    std::time_t last_heartbeat_persisted_at{0};

    Event() = default;
    explicit Event(pqxx::row_ref row);

    // -------------------------
    // Convenience helpers
    // -------------------------
    void start();
    void stop();
    void heartbeat(std::time_t min_interval_seconds = 10);

    [[nodiscard]] bool hasEnded() const noexcept { return timestamp_end != 0; }
    [[nodiscard]] bool hasHeartbeat() const noexcept { return heartbeat_at != 0; }

    void parseCurrentStatus();

    // The run waits for something, which its next pass may find done: no error.
    void stall(const std::string& reason, const diag::Reason& why, diag::Stage at);
    // What the operations so far failed of, by kind, the most frequent first.
    [[nodiscard]] std::vector<diag::FailedOperations> failuresSoFar() const;

    [[nodiscard]] std::time_t durationSeconds() const noexcept {
        if (timestamp_begin == 0) return 0;
        const std::time_t end = (timestamp_end != 0) ? timestamp_end : std::time(nullptr);
        return (end >= timestamp_begin) ? (end - timestamp_begin) : 0;
    }

    // "Stalled" heuristic: running + no heartbeat for stall_after_seconds
    [[nodiscard]] bool looksStalled(std::time_t now,
                                    std::time_t stall_after_seconds) const noexcept {
        if (status != Status::RUNNING) return false;
        if (heartbeat_at == 0) return false;
        return (now > heartbeat_at) && ((now - heartbeat_at) >= stall_after_seconds);
    }

    // -------------------------
    // Throughput integration
    // -------------------------
    void addThroughput(std::unique_ptr<Throughput> t);

    // Find existing throughput bucket by metric (const/non-const)
    [[nodiscard]] const Throughput* getThroughput(const Throughput::Metric& metric) const noexcept;
    [[nodiscard]] Throughput* getThroughput(const Throughput::Metric& metric) noexcept;

    // Creates bucket if missing (uses Throughput::Metric)
    Throughput& getOrCreateThroughput(const Throughput::Metric& metric);

    // Recompute summary fields from throughputs.
    // Call at end-of-run (and optionally periodically for live dashboards).
    void computeDashboardStats();
    // The run is over, however: what it did is counted, and what it put off isn't (ScopedOp::not_done). While it runs, those count
    // as failed, as nothing may take the plan for done.
    void countWhatWasDone();
    // What the operations that are through did, while others still run: what a heartbeat stores. Called by the pass's own thread,
    // which alone adds operations. Nothing of the event changes: computeDashboardStats() counts them all at the end.
    struct SoFar {
        struct Metric {
            std::string name;
            std::uint64_t ops{}, failed{}, bytes{}, duration_ms{};
        };
        std::vector<Metric> metrics{};   // with an operation that ended
        std::uint64_t ops{}, failed{}, bytes_up{}, bytes_down{};
    };
    [[nodiscard]] SoFar soFar() const;
    // Somebody stopped the run: what it never got to was left, and failed at nothing. What was cut off says so (ScopedOp::cutOff), and
    // what failed of something else counts as ever.
    void cancel(const std::string& reason);
    // "3 upload(s), 1 download(s)" that were cut off; "" for none. For the log.
    [[nodiscard]] std::string cutOffSoFar() const;
    void applyS3RequestMetrics(const vh::storage::s3::S3RequestMetrics& metrics);
    void applyS3CostEstimate(const S3CostEstimate& estimate);
    void applyS3PriceEstimate(const vh::storage::s3::pricing::PriceEstimateReport& estimate);
    void applyS3BudgetPriceEstimate(const vh::storage::s3::pricing::PriceEstimateReport& estimate);

    // -------------------------
    // Enum ↔ string
    // -------------------------
    // An error as thrown, for people: without the log's prefix, and of a provider's XML or HTML only its code and message
    // ("... (HTTP 403): AccessDenied: Access Denied"). The raw text belongs in the log.
    [[nodiscard]] static std::string readableError(std::string_view raw);
    // "HTTP 403, AccessDenied: Access Denied" when the error is a provider's answer. It names no file, as the whole text may.
    [[nodiscard]] static std::optional<std::string> providerAnswer(std::string_view raw);

    static std::string_view toString(Status s) noexcept;
    static std::string_view toString(Trigger t) noexcept;

    // Returns false if unrecognized (and leaves out unchanged)
    static bool tryParseState(std::string_view in, Status& out) noexcept;
    static bool tryParseTrigger(std::string_view in, Trigger& out) noexcept;

    [[nodiscard]] pqxx::params getParams() const noexcept;
};

void to_json(nlohmann::json& j, const std::shared_ptr<Event>& e);

std::vector<std::shared_ptr<Event>> sync_events_from_pqxx_res(const pqxx::result& res);

}
