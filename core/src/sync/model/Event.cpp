#include "sync/model/Event.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/query/sync/Event.hpp"
#include "json/Bounded.hpp"
#include "log/Registry.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Conflict.hpp"
#include "storage/s3/pricing/PriceBotModels.hpp"
#include "storage/s3/Controller.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fmt/format.h>
#include <pugixml.hpp>
#include <pqxx/row>
#include <pqxx/result>
#include <nlohmann/json.hpp>

namespace {
    std::string lowerCopy(std::string_view sv) {
        std::string s(sv);
        std::ranges::transform(s.begin(), s.end(), s.begin(),
                               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    }

    // Safer helper: returns 0 when NULL.
    template <typename T>
    T as_or_default(pqxx::row_ref r, const char* col, T def) {
        const auto f = r[col];
        return f.is_null() ? def : f.as<T>();
    }

    // Safer helper: returns empty string when NULL.
    std::string as_or_empty(pqxx::row_ref r, const char* col) {
        const auto f = r[col];
        return f.is_null() ? std::string{} : f.as<std::string>();
    }

    // NULL, not '', for what the run doesn't have: queries ask with IS NOT NULL (#698).
    std::optional<std::string> nullIfEmpty(const std::string& value) {
        return value.empty() ? std::nullopt : std::make_optional(value);
    }

    std::optional<std::string> as_optional_string(pqxx::row_ref r, const char* col) {
        const auto f = r[col];
        return f.is_null() ? std::nullopt : std::make_optional(f.as<std::string>());
    }

    std::optional<bool> as_optional_bool(pqxx::row_ref r, const char* col) {
        const auto f = r[col];
        return f.is_null() ? std::nullopt : std::make_optional(f.as<bool>());
    }

    nlohmann::json parseOptionalJson(const std::optional<std::string>& payload, const nlohmann::json& fallback) {
        if (!payload || payload->empty()) return fallback;
        try {
            return vh::bounded_json::parse(*payload);
        } catch (...) {
            return fallback;
        }
    }
}

using namespace vh::sync::model;
using namespace vh::db::encoding;
using namespace std::chrono;

Event::Event(pqxx::row_ref row)
    : id(row["id"].as<uint32_t>())
    , vault_id(row["vault_id"].as<uint32_t>())
    , run_uuid(row["run_uuid"].as<std::string>())
    , timestamp_begin(parsePostgresTimestamp(row["timestamp_begin"].as<std::string>()))
    , timestamp_end(row["timestamp_end"].is_null()
        ? 0
        : parsePostgresTimestamp(row["timestamp_end"].as<std::string>()))
    , heartbeat_at(row["heartbeat_at"].is_null()
        ? 0
        : parsePostgresTimestamp(row["heartbeat_at"].as<std::string>()))
    , retry_attempt(as_or_default<uint32_t>(row, "retry_attempt", 0))
    , stall_reason(as_or_empty(row, "stall_reason"))
    , error_code(as_or_empty(row, "error_code"))
    , error_message(as_or_empty(row, "error_message"))
    , failure(vh::diag::fromStored(as_optional_string(row, "failure"), stall_reason.empty() ? error_message : stall_reason))
    , failed_operations(vh::diag::failedFromStored(as_optional_string(row, "failed_operations")))
    , num_ops_total(as_or_default<std::uint64_t>(row, "num_ops_total", 0))
    , num_failed_ops(as_or_default<std::uint64_t>(row, "num_failed_ops", 0))
    , num_conflicts(as_or_default<std::uint64_t>(row, "num_conflicts", 0))
    , bytes_up(as_or_default<std::uint64_t>(row, "bytes_up", 0))
    , bytes_down(as_or_default<std::uint64_t>(row, "bytes_down", 0))
    , s3_list_requests(as_or_default<std::uint64_t>(row, "s3_list_requests", 0))
    , s3_head_requests(as_or_default<std::uint64_t>(row, "s3_head_requests", 0))
    , s3_get_requests(as_or_default<std::uint64_t>(row, "s3_get_requests", 0))
    , s3_put_requests(as_or_default<std::uint64_t>(row, "s3_put_requests", 0))
    , s3_copy_requests(as_or_default<std::uint64_t>(row, "s3_copy_requests", 0))
    , s3_delete_requests(as_or_default<std::uint64_t>(row, "s3_delete_requests", 0))
    , s3_downloaded_bytes(as_or_default<std::uint64_t>(row, "s3_downloaded_bytes", 0))
    , s3_estimated_list_requests(as_or_default<std::uint64_t>(row, "s3_estimated_list_requests", 0))
    , s3_estimated_head_requests(as_or_default<std::uint64_t>(row, "s3_estimated_head_requests", 0))
    , s3_estimated_get_requests(as_or_default<std::uint64_t>(row, "s3_estimated_get_requests", 0))
    , s3_estimated_put_requests(as_or_default<std::uint64_t>(row, "s3_estimated_put_requests", 0))
    , s3_estimated_copy_requests(as_or_default<std::uint64_t>(row, "s3_estimated_copy_requests", 0))
    , s3_estimated_delete_requests(as_or_default<std::uint64_t>(row, "s3_estimated_delete_requests", 0))
    , s3_estimated_body_download_bytes(as_or_default<std::uint64_t>(row, "s3_estimated_body_download_bytes", 0))
    , s3_estimated_upload_bytes(as_or_default<std::uint64_t>(row, "s3_estimated_upload_bytes", 0))
    , s3_remote_index_objects(as_or_default<std::uint64_t>(row, "s3_remote_index_objects", 0))
    , s3_archive_downloads_skipped(as_or_default<std::uint64_t>(row, "s3_archive_downloads_skipped", 0))
    , bucket_put_back(as_or_default<std::uint64_t>(row, "bucket_put_back", 0))
    , bucket_followed(as_or_default<std::uint64_t>(row, "bucket_followed", 0))
    , bucket_held(as_or_default<std::uint64_t>(row, "bucket_held", 0))
    , s3_estimated_cost(as_optional_string(row, "s3_estimated_cost"))
    , s3_estimated_cost_currency(as_optional_string(row, "s3_estimated_cost_currency"))
    , s3_price_profile_id(as_optional_string(row, "s3_price_profile_id"))
    , s3_price_catalog_version(as_optional_string(row, "s3_price_catalog_version"))
    , s3_price_confidence_level(as_optional_string(row, "s3_price_confidence_level"))
    , s3_price_estimate_mode(as_optional_string(row, "s3_price_estimate_mode"))
    , s3_price_free_tier_policy(as_optional_string(row, "s3_price_free_tier_policy"))
    , s3_price_free_tiers_applied(as_optional_bool(row, "s3_price_free_tiers_applied"))
    , s3_price_unknowns_json(as_optional_string(row, "s3_price_unknowns"))
    , s3_price_breakdown_json(as_optional_string(row, "s3_price_breakdown"))
    , s3_budget_estimated_cost(as_optional_string(row, "s3_budget_estimated_cost"))
    , s3_budget_estimated_cost_currency(as_optional_string(row, "s3_budget_estimated_cost_currency"))
    , s3_budget_estimate_mode(as_optional_string(row, "s3_budget_estimate_mode"))
    , s3_budget_free_tier_policy(as_optional_string(row, "s3_budget_free_tier_policy"))
    , s3_budget_free_tiers_applied(as_optional_bool(row, "s3_budget_free_tiers_applied"))
    , divergence_detected(as_or_default<bool>(row, "divergence_detected", false))
    , local_state_hash(as_or_empty(row, "local_state_hash"))
    , remote_state_hash(as_or_empty(row, "remote_state_hash"))
    , config_hash(as_or_empty(row, "config_hash"))
{
    {
        if (auto s = Status::RUNNING; tryParseState(as_or_empty(row, "status"), s)) status = s;
    }
    {
        if (auto t = Trigger::SCHEDULE; tryParseTrigger(as_or_empty(row, "trigger"), t)) trigger = t;
    }
}

void Event::start() {
    timestamp_begin = system_clock::to_time_t(system_clock::now());
}

void Event::stop() {
    timestamp_end = system_clock::to_time_t(system_clock::now());
}

void Event::heartbeat(std::time_t min_interval_seconds) {
    const std::time_t now = std::time(nullptr);
    heartbeat_at = now;

    // only persist if enough time passed
    if (last_heartbeat_persisted_at != 0 &&
        now - last_heartbeat_persisted_at < min_interval_seconds)
        return;

    db::query::sync::Event::heartbeat(shared_from_this());
    last_heartbeat_persisted_at = now;
}

void Event::parseCurrentStatus() {
    // ---- Tunables (keep local for MVP; later pull from config) ----
    constexpr std::time_t kStallAfterSeconds = 90;  // heartbeat silence threshold
    constexpr bool kTreatDivergenceAsError   = false; // flip true if you want divergence to hard-fail
    constexpr bool kFailedOpsRequireEnd      = false; // flip true if failed ops during run shouldn't mark ERROR yet

    // Preserve terminal states. Once you're done, you're done.
    switch (status) {
        case Status::SUCCESS:
        case Status::ERROR:
        case Status::CANCELLED:
        case Status::STALLED:
            return;
        default:
            break;
    }

    // If you haven't started, don't invent drama.
    if (timestamp_begin == 0) {
        status = Status::PENDING;
        return;
    }

    computeDashboardStats();

    const std::time_t now = std::time(nullptr);
    const bool ended = (timestamp_end != 0);

    // -------------------------
    // 1) ERROR detection (highest priority)
    // -------------------------
    const bool hasExplicitError =
        (!error_code.empty()) || (!error_message.empty());

    const bool hasFailedOps =
        (num_failed_ops > 0);

    const bool divergenceError =
        kTreatDivergenceAsError && divergence_detected;

    const bool errorByFailures =
        hasFailedOps && (!kFailedOpsRequireEnd || ended);

    if (hasExplicitError || divergenceError || errorByFailures) {
        status = Status::ERROR;
        return;
    }

    // -------------------------
    // 2) STALLED detection (only meaningful if not ended)
    // -------------------------
    if (!ended) {
        // If heartbeat exists and is stale → stalled
        if (heartbeat_at != 0) {
            const std::time_t dt = (now > heartbeat_at) ? (now - heartbeat_at) : 0;
            if (dt >= kStallAfterSeconds) {
                status = Status::STALLED;
                if (stall_reason.empty()) {
                    stall_reason = "heartbeat timeout";
                }
                return;
            }
        }

        // If we are mid-run and not errored/stalled, we're RUNNING.
        status = Status::RUNNING;
        return;
    }

    // -------------------------
    // 3) SUCCESS (ended, no error, no stall)
    // -------------------------
    status = Status::SUCCESS;
}

void Event::addThroughput(std::unique_ptr<Throughput> t) {
    if (!t) return;
    throughputs.emplace_back(std::move(t));
}

const Throughput* Event::getThroughput(const Throughput::Metric& metric) const noexcept {
    const auto m = static_cast<Throughput::Metric>(metric);
    for (const auto& p : throughputs) {
        if (p && p->metric_type == m) return p.get();
    }
    return nullptr;
}

Throughput* Event::getThroughput(const Throughput::Metric& metric) noexcept {
    const auto m = static_cast<Throughput::Metric>(metric);
    for (auto& p : throughputs) if (p && p->metric_type == m) return p.get();
    return nullptr;
}

Throughput& Event::getOrCreateThroughput(const Throughput::Metric& metric) {
    if (auto* existing = getThroughput(metric)) return *existing;

    auto created = std::make_unique<Throughput>();
    created->run_uuid = run_uuid;
    created->metric_type = static_cast<Throughput::Metric>(metric);

    throughputs.emplace_back(std::move(created));
    return *throughputs.back();
}

void Event::computeDashboardStats() {
    // Reset derived values before recomputing so repeated status checks do not amplify counters.
    num_ops_total = 0;
    num_failed_ops = 0;
    num_conflicts = conflicts.size();
    bytes_up = 0;
    bytes_down = 0;

    for (const auto& p : throughputs) {
        if (!p) continue;

        p->computeDashboardStats();

        num_ops_total += p->num_ops;
        num_failed_ops += p->failed_ops;

        switch (p->metric_type) {
            case Throughput::UPLOAD:
                bytes_up += p->size_bytes;
                break;
            case Throughput::DOWNLOAD:
                bytes_down += p->size_bytes;
                break;
            default:
                break;
        }
    }
}

void Event::countWhatWasDone() {
    for (const auto& p : throughputs)
        if (p) std::erase_if(p->scoped_ops, [](const auto& op) { return op && op->not_done; });
    computeDashboardStats();
    failed_operations = failuresSoFar();
    if (status != Status::ERROR && status != Status::STALLED) failure.reset();
    else if (!failure) {
        failure = failed_operations.empty() ? vh::diag::Failure{} : failed_operations.front().failure;
        failure->detail = error_message.empty() ? stall_reason : error_message;
    }
}

void Event::stall(const std::string& reason, const vh::diag::Reason& why, const vh::diag::Stage at) {
    status = Status::STALLED;
    stall_reason = reason;
    failure = vh::diag::failure(why, at, reason);
}

std::vector<vh::diag::FailedOperations> Event::failuresSoFar() const {
    std::vector<vh::diag::FailedOperations> out;
    for (const auto& t : throughputs) {
        if (!t) continue;
        for (const auto& op : t->scoped_ops)
            if (op && op->ended.load(std::memory_order_acquire) && !op->success && !op->not_done)
                vh::diag::addTo(out, t->metricToString(), op->failure.value_or(vh::diag::Failure{}));
    }
    vh::diag::settle(out);
    return out;
}

Event::SoFar Event::soFar() const {
    SoFar out;
    for (const auto& t : throughputs) {
        if (!t) continue;
        SoFar::Metric m{.name = t->metricToString()};
        for (const auto& op : t->scoped_ops) {
            if (!op || !op->ended.load(std::memory_order_acquire) || op->not_done) continue;
            ++m.ops;
            if (op->success) {
                m.bytes += op->size_bytes;
                m.duration_ms += op->duration_ms();
            } else ++m.failed;
        }
        if (!m.ops) continue;
        out.ops += m.ops;
        out.failed += m.failed;
        if (t->metric_type == Throughput::UPLOAD) out.bytes_up += m.bytes;
        if (t->metric_type == Throughput::DOWNLOAD) out.bytes_down += m.bytes;
        out.metrics.push_back(std::move(m));
    }
    return out;
}

std::string Event::cutOffSoFar() const {
    std::string out;
    for (const auto& t : throughputs) {
        if (!t) continue;
        const auto n = std::ranges::count_if(t->scoped_ops, [](const auto& op) { return op && op->ended.load(std::memory_order_acquire) && op->cut_off; });
        if (n) out += fmt::format("{}{} {}(s)", out.empty() ? "" : ", ", n, t->metricToString());
    }
    return out;
}

void Event::cancel(const std::string& reason) {
    status = Status::CANCELLED;
    stall_reason = reason;
    error_code.clear();
    error_message.clear();
    failure.reset();
    for (const auto& t : throughputs) {
        if (!t) continue;
        for (const auto& op : t->scoped_ops)
            if (op && !op->ended.load(std::memory_order_acquire)) op->not_done = true;
    }
}

void Event::applyS3RequestMetrics(const vh::storage::s3::S3RequestMetrics& metrics) {
    s3_list_requests = metrics.list_requests;
    s3_head_requests = metrics.head_requests;
    s3_get_requests = metrics.get_requests;
    s3_put_requests = metrics.put_requests;
    s3_copy_requests = metrics.copy_requests;
    s3_delete_requests = metrics.delete_requests;
    s3_downloaded_bytes = metrics.downloaded_bytes;
}

void Event::applyS3CostEstimate(const S3CostEstimate& estimate) {
    s3_estimated_list_requests = estimate.list_requests;
    s3_estimated_head_requests = estimate.head_requests;
    s3_estimated_get_requests = estimate.get_requests;
    s3_estimated_put_requests = estimate.put_requests;
    s3_estimated_copy_requests = estimate.copy_requests;
    s3_estimated_delete_requests = estimate.delete_requests;
    s3_estimated_body_download_bytes = estimate.planned_body_download_bytes;
    s3_estimated_upload_bytes = estimate.planned_upload_bytes;
    s3_remote_index_objects = estimate.remote_index_objects;
    s3_archive_downloads_skipped = estimate.archive_tier_downloads_skipped;
}

void Event::applyS3PriceEstimate(const vh::storage::s3::pricing::PriceEstimateReport& estimate) {
    if (!estimate.available) return;

    s3_estimated_cost = estimate.estimated_cost;
    s3_estimated_cost_currency = estimate.currency;
    s3_price_profile_id = estimate.price_profile_id;
    s3_price_catalog_version = estimate.catalog_version;
    s3_price_confidence_level = estimate.confidence_level;
    s3_price_estimate_mode = estimate.estimate_mode;
    s3_price_free_tier_policy = estimate.free_tier_policy;
    s3_price_free_tiers_applied = estimate.free_tiers_applied;
    s3_price_unknowns_json = nlohmann::json(estimate.unknowns).dump();
    s3_price_breakdown_json = estimate.breakdown.is_null()
        ? nlohmann::json::array().dump()
        : estimate.breakdown.dump();
}

void Event::applyS3BudgetPriceEstimate(const vh::storage::s3::pricing::PriceEstimateReport& estimate) {
    if (!estimate.available) return;

    s3_budget_estimated_cost = estimate.estimated_cost;
    s3_budget_estimated_cost_currency = estimate.currency;
    s3_budget_estimate_mode = estimate.estimate_mode;
    s3_budget_free_tier_policy = estimate.free_tier_policy;
    s3_budget_free_tiers_applied = estimate.free_tiers_applied;
}

// -------------------------
// Errors for people
// -------------------------
namespace {
    // Where a provider's answer begins in an error text. Nothing else that looks like a tag is one.
    std::size_t markupAt(const std::string_view text) {
        auto at = std::string_view::npos;
        for (const auto* begin : {"<?xml", "<Error", "<!DOCTYPE", "<!doctype", "<html", "<HTML"}) at = std::min(at, text.find(begin));
        return at;
    }

    // "AccessDenied: Access Denied", or "" when it has no code.
    std::string answerText(const std::string_view markup) {
        pugi::xml_document doc;
        if (!doc.load_buffer(markup.data(), markup.size())) return {};
        const auto error = doc.child("Error");
        std::string code = error.child_value("Code");
        const std::string message = error.child_value("Message");
        return code.empty() || message.empty() ? code : code + ": " + message;
    }

    // "[FSTask:sync] ", "[CloudSync] "
    void dropLogPrefixes(std::string_view& text) {
        while (text.starts_with('[')) {
            const auto end = text.find(']');
            if (end == std::string_view::npos || end < 2 || !std::ranges::all_of(text.substr(1, end - 1), [](const unsigned char c) {
                    return std::isalnum(c) || c == ':' || c == '_' || c == '.';
                }))
                return;
            text.remove_prefix(end + 1);
            text.remove_prefix(std::min(text.find_first_not_of(' '), text.size()));
        }
    }
}

std::string Event::readableError(std::string_view raw) {
    dropLogPrefixes(raw);
    const auto at = markupAt(raw);
    std::string out(raw.substr(0, at));
    if (constexpr std::string_view none = "CURL 0, "; out.contains(none)) out.erase(out.find(none), none.size());
    if (at != std::string_view::npos) {
        if (const auto answer = answerText(raw.substr(at)); !answer.empty()) out += answer;
        else out.erase(out.find_last_not_of(" :") + 1);
    }
    std::ranges::replace(out, '\n', ' ');
    return out.empty() ? "unknown error" : out;
}

std::optional<std::string> Event::providerAnswer(const std::string_view raw) {
    const auto at = markupAt(raw);
    if (at == std::string_view::npos) return std::nullopt;
    const auto answer = answerText(raw.substr(at));
    if (answer.empty()) return std::nullopt;
    const auto before = raw.substr(0, at);
    const auto status = before.rfind("HTTP ");
    if (status == std::string_view::npos) return answer;
    const auto digits = before.substr(status + 5, 3);
    return std::ranges::all_of(digits, [](const unsigned char c) { return std::isdigit(c); })
        ? "HTTP " + std::string(digits) + ", " + answer : answer;
}

// -------------------------
// Enum ↔ string
// -------------------------
std::string_view Event::toString(Status s) noexcept {
    switch (s) {
        case Status::RUNNING:   return "running";
        case Status::SUCCESS:   return "success";
        case Status::STALLED:   return "stalled";
        case Status::ERROR:     return "error";
        case Status::CANCELLED: return "cancelled";
        case Status::PENDING:   return "pending";
        default:               return "running";
    }
}

std::string_view Event::toString(Trigger t) noexcept {
    switch (t) {
        case Trigger::SCHEDULE: return "schedule";
        case Trigger::MANUAL:   return "manual";
        case Trigger::STARTUP:  return "startup";
        case Trigger::WEBHOOK:  return "webhook";
        case Trigger::RETRY:    return "retry";
        default:                return "schedule";
    }
}

bool Event::tryParseState(std::string_view in, Status& out) noexcept {
    const std::string s = lowerCopy(in);
    if (s == "running")   { out = Status::RUNNING; return true; }
    if (s == "success")   { out = Status::SUCCESS; return true; }
    if (s == "stalled")   { out = Status::STALLED; return true; }
    if (s == "error")     { out = Status::ERROR; return true; }
    if (s == "cancelled") { out = Status::CANCELLED; return true; }
    if (s == "canceled")  { out = Status::CANCELLED; return true; }
    if (s == "pending")   { out = Status::PENDING; return true; }
    return false;
}

bool Event::tryParseTrigger(std::string_view in, Trigger& out) noexcept {
    const std::string s = lowerCopy(in);
    if (s == "schedule" || s == "scheduled") { out = Trigger::SCHEDULE; return true; }
    if (s == "manual")                       { out = Trigger::MANUAL; return true; }
    if (s == "startup")                      { out = Trigger::STARTUP; return true; }
    if (s == "webhook")                      { out = Trigger::WEBHOOK; return true; }
    if (s == "retry")                        { out = Trigger::RETRY; return true; }
    return false;
}

pqxx::params Event::getParams() const noexcept {
    return {
        vault_id,
        run_uuid,

        timestampToString(timestamp_begin),
        timestampToString(timestamp_end),

        std::string(toString(status)),
        std::string(toString(trigger)),
        retry_attempt,

        timestampToString(heartbeat_at),

        nullIfEmpty(stall_reason),
        nullIfEmpty(error_code),
        nullIfEmpty(error_message),

        num_ops_total,
        num_failed_ops,
        num_conflicts,
        bytes_up,
        bytes_down,

        s3_list_requests,
        s3_head_requests,
        s3_get_requests,
        s3_put_requests,
        s3_copy_requests,
        s3_delete_requests,
        s3_downloaded_bytes,
        s3_estimated_list_requests,
        s3_estimated_head_requests,
        s3_estimated_get_requests,
        s3_estimated_put_requests,
        s3_estimated_copy_requests,
        s3_estimated_delete_requests,
        s3_estimated_body_download_bytes,
        s3_estimated_upload_bytes,
        s3_remote_index_objects,
        s3_archive_downloads_skipped,
        s3_estimated_cost,
        s3_estimated_cost_currency,
        s3_price_profile_id,
        s3_price_catalog_version,
        s3_price_confidence_level,
        s3_price_estimate_mode,
        s3_price_free_tier_policy,
        s3_price_free_tiers_applied,
        s3_price_unknowns_json,
        s3_price_breakdown_json,
        s3_budget_estimated_cost,
        s3_budget_estimated_cost_currency,
        s3_budget_estimate_mode,
        s3_budget_free_tier_policy,
        s3_budget_free_tiers_applied,

        divergence_detected,
        local_state_hash,
        remote_state_hash,

        config_hash,

        bucket_put_back,
        bucket_followed,
        bucket_held,

        failure ? std::make_optional(vh::diag::stored(*failure)) : std::nullopt,
        failed_operations.empty() ? std::nullopt : std::make_optional(vh::diag::stored(failed_operations))
    };
}

// -------------------------
// JSON
// -------------------------
void vh::sync::model::to_json(nlohmann::json& j, const std::shared_ptr<Event>& e) {
    if (!e) {
        j = nullptr;
        return;
    }

    j = {
        {"id", e->id},
        {"vault_id", e->vault_id},
        {"run_uuid", e->run_uuid},

        {"timestamp_begin", e->timestamp_begin},
        {"timestamp_end", e->timestamp_end},
        {"heartbeat_at", e->heartbeat_at},

        {"status", std::string(Event::toString(e->status))},
        {"trigger", std::string(Event::toString(e->trigger))},
        {"retry_attempt", e->retry_attempt},

        {"stall_reason", e->stall_reason},
        {"error_code", e->error_code},
        {"error_message", e->error_message},
        {"failure", vh::diag::orNull(e->failure)},
        {"failed_operations", e->failed_operations},

        {"num_ops_total", e->num_ops_total},
        {"num_failed_ops", e->num_failed_ops},
        {"num_conflicts", e->num_conflicts},
        {"bytes_up", e->bytes_up},
        {"bytes_down", e->bytes_down},
        {"s3_list_requests", e->s3_list_requests},
        {"s3_head_requests", e->s3_head_requests},
        {"s3_get_requests", e->s3_get_requests},
        {"s3_put_requests", e->s3_put_requests},
        {"s3_copy_requests", e->s3_copy_requests},
        {"s3_delete_requests", e->s3_delete_requests},
        {"s3_downloaded_bytes", e->s3_downloaded_bytes},
        {"s3_estimated_list_requests", e->s3_estimated_list_requests},
        {"s3_estimated_head_requests", e->s3_estimated_head_requests},
        {"s3_estimated_get_requests", e->s3_estimated_get_requests},
        {"s3_estimated_put_requests", e->s3_estimated_put_requests},
        {"s3_estimated_copy_requests", e->s3_estimated_copy_requests},
        {"s3_estimated_delete_requests", e->s3_estimated_delete_requests},
        {"s3_estimated_body_download_bytes", e->s3_estimated_body_download_bytes},
        {"s3_estimated_upload_bytes", e->s3_estimated_upload_bytes},
        {"s3_remote_index_objects", e->s3_remote_index_objects},
        {"s3_archive_downloads_skipped", e->s3_archive_downloads_skipped},
        {"bucket_put_back", e->bucket_put_back},
        {"bucket_followed", e->bucket_followed},
        {"bucket_held", e->bucket_held},
        {"s3_estimated_cost", e->s3_estimated_cost ? nlohmann::json(*e->s3_estimated_cost) : nlohmann::json(nullptr)},
        {"s3_estimated_cost_currency", e->s3_estimated_cost_currency ? nlohmann::json(*e->s3_estimated_cost_currency) : nlohmann::json(nullptr)},
        {"s3_price_profile_id", e->s3_price_profile_id ? nlohmann::json(*e->s3_price_profile_id) : nlohmann::json(nullptr)},
        {"s3_price_catalog_version", e->s3_price_catalog_version ? nlohmann::json(*e->s3_price_catalog_version) : nlohmann::json(nullptr)},
        {"s3_price_confidence_level", e->s3_price_confidence_level ? nlohmann::json(*e->s3_price_confidence_level) : nlohmann::json(nullptr)},
        {"s3_price_estimate_mode", e->s3_price_estimate_mode ? nlohmann::json(*e->s3_price_estimate_mode) : nlohmann::json(nullptr)},
        {"s3_price_free_tier_policy", e->s3_price_free_tier_policy ? nlohmann::json(*e->s3_price_free_tier_policy) : nlohmann::json(nullptr)},
        {"s3_price_free_tiers_applied", e->s3_price_free_tiers_applied ? nlohmann::json(*e->s3_price_free_tiers_applied) : nlohmann::json(nullptr)},
        {"s3_price_unknowns", parseOptionalJson(e->s3_price_unknowns_json, nlohmann::json::array())},
        {"s3_price_breakdown", parseOptionalJson(e->s3_price_breakdown_json, nlohmann::json::array())},
        {"s3_budget_estimated_cost", e->s3_budget_estimated_cost ? nlohmann::json(*e->s3_budget_estimated_cost) : nlohmann::json(nullptr)},
        {"s3_budget_estimated_cost_currency", e->s3_budget_estimated_cost_currency ? nlohmann::json(*e->s3_budget_estimated_cost_currency) : nlohmann::json(nullptr)},
        {"s3_budget_estimate_mode", e->s3_budget_estimate_mode ? nlohmann::json(*e->s3_budget_estimate_mode) : nlohmann::json(nullptr)},
        {"s3_budget_free_tier_policy", e->s3_budget_free_tier_policy ? nlohmann::json(*e->s3_budget_free_tier_policy) : nlohmann::json(nullptr)},
        {"s3_budget_free_tiers_applied", e->s3_budget_free_tiers_applied ? nlohmann::json(*e->s3_budget_free_tiers_applied) : nlohmann::json(nullptr)},

        {"conflicts", e->conflicts},
        {"throughputs", e->throughputs},

        {"divergence_detected", e->divergence_detected},
        {"local_state_hash", e->local_state_hash},
        {"remote_state_hash", e->remote_state_hash},

        {"config_hash", e->config_hash},
    };
}

std::vector<std::shared_ptr<Event>> vh::sync::model::sync_events_from_pqxx_res(const pqxx::result& res) {
    std::vector<std::shared_ptr<Event>> events;
    for (const auto& row : res) {
        try {
            auto event = std::make_shared<Event>(row);
            events.push_back(std::move(event));
        } catch (const std::exception& ex) {
            log::Registry::types()->error("Failed to parse Event from database row: {}", ex.what());
        }
    }
    return events;
}
