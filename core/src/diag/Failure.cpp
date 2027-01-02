#include "diag/Failure.hpp"

#include "json/Bounded.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <utility>

namespace vh::diag {

namespace {

Stage stageFor(const Cause cause, const Code code, const Stage at) {
    const bool sending = at == Stage::Upload || at == Stage::Multipart;
    if (cause == Cause::Database) return Stage::Database;
    if (cause == Cause::Disk) return sending ? Stage::LocalRead : at == Stage::Download ? Stage::LocalWrite : at;
    if (code == Code::KeyMissing || code == Code::IntegrityMismatch)
        return sending ? Stage::Encrypt : at == Stage::Download ? Stage::Decrypt : at;
    return at;
}

nlohmann::json wordOrNull(const std::string& text) { return text.empty() ? nlohmann::json(nullptr) : nlohmann::json(text); }

nlohmann::json storedJson(const Failure& f) {
    nlohmann::json j{{"stage", named(f.stage).id}, {"code", entryOf(f.code).id}, {"cause", named(f.cause).id}, {"retryable", f.retryable}};
    if (!f.upstream) return j;
    if (f.upstream->http_status) j["http_status"] = *f.upstream->http_status;
    if (!f.upstream->code.empty()) j["provider_code"] = f.upstream->code;
    if (!f.upstream->request_id.empty()) j["request_id"] = f.upstream->request_id;
    if (!f.upstream->region.empty()) j["region"] = f.upstream->region;
    return j;
}

Failure failureFromFields(const nlohmann::json& j, const nlohmann::json& answer) {
    Failure f{.stage = stageOf(j.value("stage", "")), .code = codeOf(j.value("code", "")), .cause = causeOf(j.value("cause", "")),
              .retryable = j.value("retryable", false)};
    const auto text = [&](const char* key) {
        const auto it = answer.find(key);
        return it != answer.end() && it->is_string() ? it->get<std::string>() : std::string{};
    };
    if (!answer.is_object()) return f;
    const auto status = answer.find("http_status");
    if (const auto said = upstream(status != answer.end() && status->is_number_integer() ? status->get<long>() : 0, text("provider_code"),
                                   text("request_id"), text("region")); !said.empty())
        f.upstream = said;
    return f;
}

// "HTTP 403 AccessDenied, request 4TX9"
std::string answerText(const Upstream& said) {
    std::string out;
    if (said.http_status) out = "HTTP " + std::to_string(*said.http_status);
    if (!said.code.empty()) out += (out.empty() ? "" : " ") + said.code;
    if (!said.request_id.empty()) out += (out.empty() ? "request " : ", request ") + said.request_id;
    return out;
}

}

Failure failure(const Reason& reason, const Stage fallback, std::string detail) {
    const auto& entry = entryOf(reason.code);
    return {.stage = reason.stage ? *reason.stage : stageFor(entry.cause, reason.code, fallback), .code = reason.code, .cause = entry.cause,
            .retryable = reason.retryable.value_or(entry.retryable),
            .upstream = reason.upstream && !reason.upstream->empty() ? reason.upstream : std::nullopt, .detail = std::move(detail)};
}

Failure failureOf(const std::exception& e, const Stage fallback) { return failure(reasonOf(e), fallback, e.what()); }

void addTo(std::vector<FailedOperations>& all, const std::string& operation, const Failure& failure) {
    const auto answer = [](const Failure& f) {
        return f.upstream ? std::pair(f.upstream->http_status, f.upstream->code) : std::pair(std::optional<int>{}, std::string{});
    };
    const auto same = std::ranges::find_if(all, [&](const FailedOperations& f) {
        return f.operation == operation && f.failure.stage == failure.stage && f.failure.code == failure.code &&
               answer(f.failure) == answer(failure);
    });
    if (same != all.end()) ++same->count;
    else {
        all.push_back({.operation = operation, .count = 1, .failure = failure});
        all.back().failure.detail.clear();   // it may name a file, and the kind stands for many
    }
}

void settle(std::vector<FailedOperations>& all) {
    std::ranges::stable_sort(all, std::greater{}, &FailedOperations::count);
    if (all.size() > kFailedOperationKinds) all.resize(kFailedOperationKinds);
}

std::string stored(const Failure& failure) { return storedJson(failure).dump(); }

std::string stored(const std::vector<FailedOperations>& all) {
    auto out = nlohmann::json::array();
    for (const auto& f : all) {
        auto j = storedJson(f.failure);
        j["operation"] = f.operation;
        j["count"] = f.count;
        out.push_back(std::move(j));
    }
    return out.dump();
}

std::optional<Failure> fromStored(const std::optional<std::string>& column, std::string detail) {
    if (!column) return std::nullopt;
    try {
        const auto j = bounded_json::parse(*column);
        if (!j.is_object()) return std::nullopt;
        auto f = failureFromFields(j, j);
        f.detail = std::move(detail);
        return f;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::vector<FailedOperations> failedFromStored(const std::optional<std::string>& column) {
    std::vector<FailedOperations> out;
    if (!column) return out;
    try {
        for (const auto& j : bounded_json::parse(*column))
            out.push_back({.operation = j.value("operation", ""), .count = j.value("count", std::uint64_t{0}), .failure = failureFromFields(j, j)});
    } catch (const std::exception&) {
        out.clear();
    }
    return out;
}

void to_json(nlohmann::json& j, const Failure& f) {
    const auto& entry = entryOf(f.code);
    j = nlohmann::json{{"stage", named(f.stage).id},
                       {"stage_words", named(f.stage).words},
                       {"code", entry.id},
                       {"words", entry.words},
                       {"cause", named(f.cause).id},
                       {"cause_words", named(f.cause).words},
                       {"retryable", f.retryable},
                       {"upstream", nullptr},
                       {"detail", wordOrNull(f.detail)},
                       {"docs", "/admin/failure-codes#" + std::string(entry.docs)}};
    if (f.upstream)
        j["upstream"] = {{"http_status", f.upstream->http_status ? nlohmann::json(*f.upstream->http_status) : nlohmann::json(nullptr)},
                         {"provider_code", wordOrNull(f.upstream->code)},
                         {"request_id", wordOrNull(f.upstream->request_id)}};
    if (f.upstream && !f.upstream->region.empty()) j["upstream"]["region"] = f.upstream->region;
}

void from_json(const nlohmann::json& j, Failure& f) {
    const auto answer = j.find("upstream");
    f = failureFromFields(j, answer == j.end() ? nlohmann::json(nullptr) : *answer);
    if (const auto it = j.find("detail"); it != j.end() && it->is_string()) f.detail = it->get<std::string>();
}

void to_json(nlohmann::json& j, const FailedOperations& failed) {
    j = nlohmann::json{{"operation", failed.operation}, {"count", failed.count}, {"failure", failed.failure}};
}

nlohmann::json orNull(const std::optional<Failure>& failure) { return failure ? nlohmann::json(*failure) : nlohmann::json(nullptr); }

std::string inWords(const Failure& f) {
    const auto& entry = entryOf(f.code);
    auto out = std::string(entry.words) + " (" + std::string(entry.id);
    if (f.stage != Stage::Unknown) out += ", while " + std::string(named(f.stage).words);
    if (f.upstream)
        if (const auto said = answerText(*f.upstream); !said.empty()) out += "; " + said;
    out += ")";
    if (f.cause != Cause::Unknown) out += " Cause: " + std::string(named(f.cause).words) + ".";
    return out + (f.retryable ? " It can be retried." : "");
}

}
