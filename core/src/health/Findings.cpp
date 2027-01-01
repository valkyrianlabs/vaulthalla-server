#include "health/Findings.hpp"

#include "db/query/health/FindingState.hpp"
#include "diag/rules/Service.hpp"
#include "health/History.hpp"
#include "log/Registry.hpp"
#include "stats/model/DashboardOverview.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <exception>
#include <functional>
#include <map>
#include <mutex>

namespace vh::health {

namespace {

std::uint64_t nowSeconds() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

nlohmann::json nullable(const std::optional<std::string>& value) {
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

// The marks as stored, or nothing when they can't be read: then no finding is marked, which hides nothing.
std::vector<Mark> readMarks() {
    try {
        return db::query::health::FindingState::list();
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[health] finding state unavailable: {}", e.what());
        return {};
    }
}

// What is most likely behind it, when whoever asked may hear it (diag/guess).
void addLikelyCauses(nlohmann::json& j, const Finding& finding) {
    j["likely"] = finding.likely ? nlohmann::json(*finding.likely) : nlohmann::json(nullptr);
}

// The findings as the cards raise them now, with the dashboard's own status and counts.
struct Raised {
    std::string status;
    std::uint32_t errors = 0;
    std::uint32_t warnings = 0;
    std::uint64_t checkedAt = 0;
    std::vector<Active> active;
    history::Seen seen;
};

history::Seen seenIn(const stats::model::DashboardOverview& overview) {
    history::Seen seen;
    for (const auto& card : overview.cards) {
        seen.unchecked.insert(card.unchecked.begin(), card.unchecked.end());
        for (const auto& metric : card.metrics) seen.metrics[{card.id, metric.key}] = metric.numericValue;
    }
    return seen;
}

// What can't be judged now is not over: its acknowledgement waits, too.
void forgetWhatIsOver(std::vector<Key> stale, const std::vector<Active>& active, const std::vector<Mark>& marks,
                      const history::Seen& seen, std::uint64_t now);

std::function<std::vector<Active>()>& testSource() {
    static std::function<std::vector<Active>()> source;
    return source;
}

Raised raisedNow() {
    Raised out;
    if (const auto& source = testSource()) {
        out.active = source();
        out.checkedAt = nowSeconds();
        for (const auto& finding : out.active) {
            if (finding.severity == "error") ++out.errors;
            else ++out.warnings;
        }
        out.status = out.errors > 0 ? "error" : out.warnings > 0 ? "warning" : "healthy";
        return out;
    }
    const auto overview = stats::model::DashboardOverview::severity();
    out.status = overview.overallStatus;
    out.errors = overview.errorCount;
    out.warnings = overview.warningCount;
    out.checkedAt = overview.checkedAt;
    out.active = activeFindings(overview);
    out.seen = seenIn(overview);
    return out;
}

void forget(const std::vector<Key>& stale) {
    if (stale.empty()) return;
    try {
        db::query::health::FindingState::remove(stale);
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[health] stale finding state not removed: {}", e.what());
    }
}

void forgetWhatIsOver(std::vector<Key> stale, const std::vector<Active>& active, const std::vector<Mark>& marks,
                      const history::Seen& seen, const std::uint64_t now) {
    const auto unknown = history::unknownClasses(active, seen);
    std::erase_if(stale, [&](const Key& key) {
        if (!unknown.contains(key.first) || std::ranges::any_of(active, [&](const auto& a) { return a.code == key.first; })) return false;
        return std::ranges::none_of(marks, [&](const auto& m) {
            return m.cls == key.first && m.subject == key.second && m.expiresAt && *m.expiresAt <= now;
        });
    });
    forget(stale);
}

}

int severityRank(const std::string_view severity) noexcept {
    if (severity == "error") return 2;
    if (severity == "warning") return 1;
    return 0;
}

Resolution resolve(const std::vector<Active>& active, const std::vector<Mark>& marks, const std::uint64_t now) {
    Resolution out;
    std::map<Key, const Mark*> live;
    for (const auto& mark : marks) {
        if (mark.expiresAt && *mark.expiresAt <= now) {
            out.stale.emplace_back(mark.cls, mark.subject);
            continue;
        }
        live[{mark.cls, mark.subject}] = &mark;
    }

    std::map<Key, bool> seen;
    out.findings.reserve(active.size());
    for (const auto& raised : active) {
        const Key key{raised.code, raised.subject};
        seen[key] = true;
        Finding finding{.raised = raised};
        if (const auto it = live.find(key); it != live.end()) {
            const auto& mark = *it->second;
            const bool covered = severityRank(raised.severity) <= severityRank(mark.severity);
            if (covered) {
                finding.state = mark.state;
                finding.mark = mark;
            } else if (mark.state == "acknowledged") {
                // It got worse than what was acknowledged: that acknowledgement is over.
                out.stale.push_back(key);
            }
            // A silence the severity outgrew stays: it still covers the class at the severity it was set for.
        }
        if (finding.state == "active") {
            if (raised.severity == "error") ++out.unattendedErrors;
            else ++out.unattendedWarnings;
        }
        out.findings.push_back(std::move(finding));
    }

    for (const auto& [key, mark] : live) {
        if (seen.contains(key)) continue;
        if (mark->state == "acknowledged") out.stale.push_back(key);  // its occurrence is over
        else out.silences.push_back(*mark);
    }
    return out;
}

std::vector<Active> activeFindings(const stats::model::DashboardOverview& overview) {
    std::vector<Active> out;
    out.reserve(overview.attention.size());
    for (const auto& item : overview.attention)
        out.push_back({.code = item.code,
                       .subject = "",
                       .cardId = item.cardId,
                       .severity = item.severity,
                       .title = item.title,
                       .message = item.message,
                       .href = item.href,
                       .metricKey = item.metricKey,
                       .why = item.why});
    return out;
}

namespace {

struct HealthStateListener {
    std::mutex mutex;
    std::function<void()> listener;
};

HealthStateListener& healthStateListener() {
    static HealthStateListener held;
    return held;
}

}

void stateChanged() noexcept {
    try {
        std::function<void()> listener;
        {
            auto& held = healthStateListener();
            std::scoped_lock lock(held.mutex);
            listener = held.listener;
        }
        if (listener) listener();
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[health] state change not passed on: {}", e.what());
    } catch (...) {
        log::Registry::vaulthalla()->warn("[health] state change not passed on");
    }
}

void setStateListener(std::function<void()> listener) {
    auto& held = healthStateListener();
    std::scoped_lock lock(held.mutex);
    held.listener = std::move(listener);
}

namespace {

void findingFixesAdd(std::vector<Finding>& findings, const std::vector<diag::rules::Fix>& open) {
    if (open.empty()) return;
    for (auto& finding : findings) {
        std::vector<std::uint32_t> vaults;
        for (const auto& s : finding.raised.why.subjects)
            if (std::uint32_t id = 0; s.kind == "vault" && std::from_chars(s.id.data(), s.id.data() + s.id.size(), id).ec == std::errc{})
                vaults.push_back(id);
        finding.fixes = diag::rules::of(finding.raised.code, vaults, open);
    }
}

nlohmann::json findingFixes(const std::vector<diag::rules::Fix>& fixes) { return nlohmann::json(fixes); }

}

void setActiveSourceForTesting(std::function<std::vector<Active>()> source) { testSource() = std::move(source); }

Snapshot snapshot() {
    const auto raised = raisedNow();
    const auto now = nowSeconds();
    const auto marks = readMarks();
    auto resolved = resolve(raised.active, marks, now);
    forgetWhatIsOver(std::move(resolved.stale), raised.active, marks, raised.seen, now);
    const auto since = history::record(raised.active, raised.seen, now);
    for (auto& finding : resolved.findings)
        if (const auto it = since.find({finding.raised.code, finding.raised.subject}); it != since.end()) {
            finding.openedAt = it->second.openedAt;
            finding.opened7d = it->second.opened7d;
        }
    auto fixes = diag::rules::board();
    findingFixesAdd(resolved.findings, fixes.open);
    return {.overallStatus = raised.status,
            .errorCount = raised.errors,
            .warningCount = raised.warnings,
            .unattendedErrorCount = resolved.unattendedErrors,
            .unattendedWarningCount = resolved.unattendedWarnings,
            .checkedAt = raised.checkedAt,
            .findings = std::move(resolved.findings),
            .silences = std::move(resolved.silences),
            .fixedRecently = std::move(fixes.helped)};
}

void annotate(stats::model::DashboardOverview& overview) {
    const auto active = activeFindings(overview);
    const auto marks = readMarks();
    const auto now = nowSeconds();
    auto resolved = resolve(active, marks, now);
    if (overview.complete) {
        const auto seen = seenIn(overview);
        forgetWhatIsOver(std::move(resolved.stale), active, marks, seen, now);
        (void)history::record(active, seen, now);
    }
    // resolve() keeps the order of activeFindings(), which is the attention list's.
    for (std::size_t i = 0; i < overview.attention.size() && i < resolved.findings.size(); ++i)
        overview.attention[i].state = resolved.findings[i].state;
    overview.unattendedErrorCount = resolved.unattendedErrors;
    overview.unattendedWarningCount = resolved.unattendedWarnings;
}

std::string digest(const Snapshot& snapshot) {
    std::vector<std::string> parts;
    parts.reserve(snapshot.findings.size() + snapshot.silences.size());
    for (const auto& finding : snapshot.findings) {
        auto part = finding.raised.code + "\x1f" + finding.raised.subject + "\x1f" + finding.raised.severity + "\x1f" + finding.state;
        for (const auto& s : finding.raised.why.subjects) part += "\x1f" + s.kind + ":" + s.id + ":" + s.reason.value_or("") + ":" + s.recordId.value_or("");
        for (const auto& f : finding.fixes)
            part += "\x1f" + std::string(f.rule->id) + ":" + std::to_string(f.remote.id) + ":" + std::to_string(f.id) + ":" + std::string(idOf(f.state));
        parts.push_back(std::move(part));
    }
    for (const auto& mark : snapshot.silences)
        parts.push_back("~" + mark.cls + "\x1f" + mark.subject + "\x1f" + mark.severity + "\x1f" +
                        std::to_string(mark.expiresAt.value_or(0)));
    for (const auto& f : snapshot.fixedRecently) parts.push_back("+" + std::to_string(f.id));
    std::ranges::sort(parts);
    std::string out = snapshot.overallStatus;
    for (const auto& part : parts) {
        out.push_back('\x1e');
        out += part;
    }
    return out;
}

void to_json(nlohmann::json& j, const Mark& mark) {
    j = nlohmann::json{
        {"class", mark.cls},
        {"subject", mark.subject},
        {"state", mark.state},
        {"severity", mark.severity},
        {"set_by", mark.setBy ? nlohmann::json(*mark.setBy) : nlohmann::json(nullptr)},
        {"set_by_name", mark.setByName},
        {"set_at", mark.setAt},
        {"expires_at", mark.expiresAt ? nlohmann::json(*mark.expiresAt) : nlohmann::json(nullptr)},
        {"note", nullable(mark.note)},
    };
}

void to_json(nlohmann::json& j, const Finding& finding) {
    const auto* cls = findClass(finding.raised.code);
    j = nlohmann::json{
        {"class", finding.raised.code},
        {"subject", finding.raised.subject},
        {"card_id", finding.raised.cardId},
        {"severity", finding.raised.severity},
        {"title", finding.raised.title},
        {"class_title", cls ? cls->title : finding.raised.title},
        {"message", finding.raised.message},
        {"href", nullable(finding.raised.href)},
        {"metric_key", nullable(finding.raised.metricKey)},
        // A class the catalog doesn't know is still shown, and is worth a person's attention until it is known.
        {"notifies", cls ? cls->notifies : true},
        {"state", finding.state},
        {"mark", finding.mark ? nlohmann::json(*finding.mark) : nlohmann::json(nullptr)},
        {"remedies", cls ? nlohmann::json(remediesFor(*cls, finding.raised.why.subjects)) : nlohmann::json::array()},
        {"evidence", finding.raised.why.evidence},
        {"subjects", finding.raised.why.subjects},
        {"opened_at", finding.openedAt ? nlohmann::json(*finding.openedAt) : nlohmann::json(nullptr)},
        {"opened_count_7d", finding.opened7d ? nlohmann::json(*finding.opened7d) : nlohmann::json(nullptr)},
        {"explanation", cls ? nlohmann::json(cls->explanation) : nlohmann::json(nullptr)},
        {"fixes", findingFixes(finding.fixes)},
    };
    addLikelyCauses(j, finding);
}

void to_json(nlohmann::json& j, const Snapshot& snapshot) {
    j = nlohmann::json{
        {"overall_status", snapshot.overallStatus},
        {"error_count", snapshot.errorCount},
        {"warning_count", snapshot.warningCount},
        {"unattended_error_count", snapshot.unattendedErrorCount},
        {"unattended_warning_count", snapshot.unattendedWarningCount},
        {"checked_at", snapshot.checkedAt},
        {"findings", snapshot.findings},
        {"silences", snapshot.silences},
        {"fixed_recently", findingFixes(snapshot.fixedRecently)},
    };
}

}
