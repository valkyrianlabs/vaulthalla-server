#include "health/Evidence.hpp"

#include "units/Size.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <utility>

namespace vh::health {

namespace {

template <typename T>
nlohmann::json evidenceNullable(const std::optional<T>& value) {
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

template <typename T>
std::optional<T> evidenceOptional(const nlohmann::json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) return std::nullopt;
    return it->get<T>();
}

std::string evidenceDuration(const std::uint64_t seconds) {
    if (seconds >= 2 * 86400) return counted(seconds / 86400, "day");
    if (seconds >= 3600) return counted(seconds / 3600, "hour");
    if (seconds >= 60) return counted(seconds / 60, "minute");
    return counted(seconds, "second");
}

std::string evidenceNumber(const double value, const int digits) {
    char buffer[64];
    std::snprintf(buffer, sizeof buffer, "%.*f", digits, value);
    std::string out = buffer;
    if (out.find('.') != std::string::npos) {
        out.erase(out.find_last_not_of('0') + 1);
        if (out.back() == '.') out.pop_back();
    }
    return out;
}

}

std::string counted(const std::uint64_t n, const std::string& one) { return std::to_string(n) + " " + one + (n == 1 ? "" : "s"); }

Evidence anyOf(std::string rule, std::string label, const std::uint64_t n, std::optional<std::string> metricKey,
               const std::optional<std::uint64_t> windowSeconds) {
    return {.rule = std::move(rule), .label = std::move(label), .metricKey = std::move(metricKey),
            .value = static_cast<double>(n), .comparison = "gt", .threshold = 0.0, .windowSeconds = windowSeconds};
}

Evidence notSo(std::string rule, std::string label) {
    return {.rule = std::move(rule), .label = std::move(label), .value = 0.0, .unit = "boolean", .comparison = "eq", .threshold = 0.0};
}

Evidence unmeasured(std::string rule, std::string label) {
    return {.rule = std::move(rule), .label = std::move(label), .unit = "boolean"};
}

Subject vaultSubject(const std::uint64_t id, std::optional<std::string> reason, std::optional<std::string> detail,
                     const std::string& name) {
    return {.kind = "vault", .id = std::to_string(id),
            .name = name.empty() ? std::nullopt : std::optional<std::string>(name),
            .reason = std::move(reason), .detail = std::move(detail)};
}

std::optional<bool> holds(const Evidence& evidence) {
    if (!evidence.value || !evidence.comparison || !evidence.threshold) return std::nullopt;
    const auto a = *evidence.value;
    const auto b = *evidence.threshold;
    const auto& c = *evidence.comparison;
    if (c == "gt") return a > b;
    if (c == "gte") return a >= b;
    if (c == "lt") return a < b;
    if (c == "lte") return a <= b;
    if (c == "eq") return !(a < b) && !(b < a);
    return std::nullopt;
}

std::string valueText(const std::optional<double>& value, const std::string& unit) {
    if (!value) return "unknown";
    if (unit == "ratio") return evidenceNumber(*value * 100.0, 1) + "%";
    if (unit == "boolean") return *value > 0.5 ? "yes" : "no";
    const auto whole = static_cast<std::uint64_t>(std::llround(std::max(0.0, *value)));
    if (unit == "bytes") return units::sizeText(whole);
    if (unit == "seconds") return *value < 0 ? "none" : evidenceDuration(whole);
    return evidenceNumber(*value, 2);
}

std::string describe(const Evidence& evidence) {
    auto out = evidence.label + ": " + valueText(evidence.value, evidence.unit);
    if (evidence.windowSeconds)
        out += *evidence.windowSeconds == 3600 ? " in the last hour" : " in the last " + (*evidence.windowSeconds == 86400
                                                                                       ? std::string("24 hours")
                                                                                       : evidenceDuration(*evidence.windowSeconds));
    // "3 failed" says enough: any would be told.
    if (!evidence.comparison || !evidence.threshold || evidence.unit == "boolean" ||
        (*evidence.comparison == "gt" && *evidence.threshold <= 0.0))
        return out;
    const auto limit = valueText(evidence.threshold, evidence.unit);
    const auto& c = *evidence.comparison;
    if (c == "gt") return out + " (reported above " + limit + ")";
    if (c == "gte") return out + " (reported from " + limit + " on)";
    if (c == "lt") return out + " (reported below " + limit + ")";
    if (c == "lte") return out + " (reported at " + limit + " or less)";
    return out;
}

void to_json(nlohmann::json& j, const Evidence& evidence) {
    j = nlohmann::json{
        {"rule", evidence.rule},
        {"label", evidence.label},
        {"metric_key", evidenceNullable(evidence.metricKey)},
        {"value", evidenceNullable(evidence.value)},
        {"unit", evidence.unit},
        {"comparison", evidenceNullable(evidence.comparison)},
        {"threshold", evidenceNullable(evidence.threshold)},
        {"window_seconds", evidenceNullable(evidence.windowSeconds)},
        {"observed_at", evidenceNullable(evidence.observedAt)},
        {"text", describe(evidence)},
    };
}

void to_json(nlohmann::json& j, const Subject& subject) {
    j = nlohmann::json{
        {"kind", subject.kind},
        {"id", subject.id},
        {"name", evidenceNullable(subject.name)},
        {"reason", evidenceNullable(subject.reason)},
        {"detail", evidenceNullable(subject.detail)},
        {"at", evidenceNullable(subject.at)},
        {"record_id", evidenceNullable(subject.recordId)},
        {"failure", diag::orNull(subject.failure)},
    };
}

void from_json(const nlohmann::json& j, Evidence& evidence) {
    evidence.rule = j.value("rule", "");
    evidence.label = j.value("label", "");
    evidence.metricKey = evidenceOptional<std::string>(j, "metric_key");
    evidence.value = evidenceOptional<double>(j, "value");
    evidence.unit = j.value("unit", "count");
    evidence.comparison = evidenceOptional<std::string>(j, "comparison");
    evidence.threshold = evidenceOptional<double>(j, "threshold");
    evidence.windowSeconds = evidenceOptional<std::uint64_t>(j, "window_seconds");
    evidence.observedAt = evidenceOptional<std::uint64_t>(j, "observed_at");
}

void from_json(const nlohmann::json& j, Subject& subject) {
    subject.kind = j.value("kind", "");
    subject.id = j.value("id", "");
    subject.name = evidenceOptional<std::string>(j, "name");
    subject.reason = evidenceOptional<std::string>(j, "reason");
    subject.detail = evidenceOptional<std::string>(j, "detail");
    subject.at = evidenceOptional<std::uint64_t>(j, "at");
    subject.recordId = evidenceOptional<std::string>(j, "record_id");
    subject.failure = evidenceOptional<diag::Failure>(j, "failure");
}

}
