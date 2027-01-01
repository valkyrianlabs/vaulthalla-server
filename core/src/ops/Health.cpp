#include "ops/Health.hpp"

#include "audit/Trail.hpp"
#include "db/query/fixes/Fix.hpp"
#include "db/query/health/FindingEvent.hpp"
#include "db/query/health/FindingState.hpp"
#include "db/query/sync/Event.hpp"
#include "ops/Audit.hpp"
#include "ops/Fixes.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Stats.hpp"
#include "rbac/permission/admin/Stats.hpp"
#include "rbac/resolver/admin/all.hpp"

#include <algorithm>
#include <chrono>

namespace vh::ops::health {

namespace {

std::uint64_t nowSeconds() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

void requireManage(const Actor& actor, const std::string_view what) {
    requireActor(actor);
    if (!canManage(actor))
        throw Denied(std::string(what) + " a health finding needs the admin.stats.manage permission");
}

const vh::health::FindingClass& knownClass(const std::string& cls) {
    const auto* known = vh::health::findClass(cls);
    if (!known) throw NotFound("no health finding class '" + cls + "'");
    return *known;
}

// Every finding today is about the whole server.
void requireNoSubject(const std::string& subject) {
    if (!subject.empty()) throw Invalid("health findings have no subjects yet: leave subject empty");
}

std::optional<std::string> cleanNote(const std::optional<std::string>& note) {
    if (!note) return std::nullopt;
    auto text = *note;
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return std::nullopt;
    text = text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
    if (text.size() > kMaxNoteLength)
        throw Invalid("a note is at most " + std::to_string(kMaxNoteLength) + " characters");
    return text;
}

const vh::health::Finding* activeFinding(const vh::health::Snapshot& snapshot, const std::string& cls,
                                         const std::string& subject) {
    const auto it = std::ranges::find_if(snapshot.findings, [&](const auto& finding) {
        return finding.raised.code == cls && finding.raised.subject == subject;
    });
    return it == snapshot.findings.end() ? nullptr : &*it;
}

void record(const Actor& actor, const std::string& action, const std::string& what, const vh::health::Mark& mark) {
    nlohmann::json details{{"class", mark.cls}, {"severity", mark.severity}, {"note", mark.note.has_value()}};
    if (!mark.subject.empty()) details["subject"] = mark.subject;
    if (mark.expiresAt) details["expires_at"] = *mark.expiresAt;
    vh::audit::record({.action = action, .actor_id = actor->id, .actor = actor->name(), .details = std::move(details)},
                      "[health] " + actor->name() + " " + what + " " + mark.cls);
}

nlohmann::json answer(const Actor& actor, const bool includeCatalog) {
    auto snapshot = vh::health::snapshot();
    for (auto& finding : snapshot.findings)
        for (auto& fix : finding.fixes)
            if (fix.state == ::vh::diag::rules::Fix::State::Offered) fix.can_apply = fixes::mayApply(actor, fix);
    nlohmann::json j = snapshot;
    j["can_manage"] = canManage(actor);
    if (includeCatalog) j["catalog"] = vh::health::catalog();
    return j;
}

}

namespace {

template <typename T>
nlohmann::json timelineValue(const std::optional<T>& value) {
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

// Older servers told a changed section as its whole JSON ("device_server -> {...}"). Such events stay in the trail for as long as it is
// kept: which section it was is all they say about the change.
std::string timelineChange(const std::string& message) {
    const auto json = message.find(" -> {");
    const auto told = message.starts_with("[ops::config] ") && json != std::string::npos ? message.substr(0, json) + " was changed" : message;
    // The tag names the code that wrote the log line, which tells a reader nothing. The audit trail keeps it.
    const auto tag = told.starts_with('[') ? told.find("] ") : std::string::npos;
    return tag == std::string::npos ? told : told.substr(tag + 2);
}

TimelineEvent timelineFinding(const vh::health::history::Event& e) {
    const auto* cls = vh::health::findClass(e.cls);
    const auto title = cls ? cls->title : e.cls;
    return {.kind = "finding_" + e.kind, .at = e.at, .message = e.kind == "cleared" ? title + ": over." : e.message,
            .severity = e.severity, .previousSeverity = e.previousSeverity, .cls = e.cls, .subject = e.subject, .title = title,
            .openedAt = e.openedAt, .why = {.evidence = e.evidence, .subjects = e.subjects}};
}

// One event for a remedy, at the time it was applied, which says what became of it.
TimelineEvent timelineFix(const ::vh::diag::rules::Fix& fix) {
    return {.kind = "fix", .at = static_cast<std::uint64_t>(fix.at),
            .message = "Vault " + std::to_string(fix.remote.vault_id) + " ('" + fix.vault_name + "'): " + sentence(fix),
            .cls = fix.finding, .title = std::string(fix.rule->title), .vaultId = fix.remote.vault_id, .vaultName = fix.vault_name,
            .runId = fix.run_id, .action = std::string(fix.rule->id), .actor = fix.by.empty() ? std::nullopt : std::optional(fix.by)};
}

}

void to_json(nlohmann::json& j, const TimelineEvent& event) {
    j = {{"kind", event.kind},
         {"at", event.at},
         {"message", event.message},
         {"severity", timelineValue(event.severity)},
         {"previous_severity", timelineValue(event.previousSeverity)},
         {"class", timelineValue(event.cls)},
         {"subject", timelineValue(event.subject)},
         {"title", timelineValue(event.title)},
         {"opened_at", timelineValue(event.openedAt)},
         {"evidence", event.why.evidence},
         {"subjects", event.why.subjects},
         {"version", timelineValue(event.version)},
         {"previous_version", timelineValue(event.previousVersion)},
         {"vault_id", timelineValue(event.vaultId)},
         {"vault_name", timelineValue(event.vaultName)},
         {"error", timelineValue(event.error)},
         {"run_id", timelineValue(event.runId)},
         {"action", timelineValue(event.action)},
         {"actor", timelineValue(event.actor)}};
}

bool canManage(const Actor& actor) {
    if (!actor) return false;
    using Perm = rbac::permission::admin::StatsPermissions;
    return rbac::resolver::Admin::has<Perm>({.user = actor, .permission = Perm::Manage});
}

nlohmann::json list(const Actor& actor, const bool includeCatalog) {
    stats::requireSystem(actor, "health findings");
    return answer(actor, includeCatalog);
}

nlohmann::json events(const Actor& actor, const EventsRequest& request) {
    stats::requireSystem(actor, "health events");
    const auto until = request.until.value_or(nowSeconds() + 1);
    const auto since = request.since.value_or(until > 86400 ? until - 86400 : 0);
    const auto limit = request.limit.value_or(kDefaultEvents);
    if (limit < 1 || limit > kMaxEvents) throw Invalid("limit must be 1.." + std::to_string(kMaxEvents));
    if (since >= until) throw Invalid("since must be before until");
    // A minute more: "90 days ago" was worked out a moment before now.
    if (until - since > kMaxEventRange + 60) throw Invalid("the time between since and until is at most 90 days");
    if (until > 253402300800ull) throw Invalid("until is out of range");

    // Each source gives its newest `limit` and one more, so the newest of all are among them.
    const auto wanted = static_cast<std::size_t>(limit) + 1;
    std::vector<TimelineEvent> found;
    for (const auto& e : db::query::health::FindingEvent::between(since, until, wanted)) found.push_back(timelineFinding(e));
    for (const auto& s : db::query::health::ServerStart::between(since, until, wanted)) {
        const bool changed = s.previousVersion && *s.previousVersion != s.version;
        found.push_back({.kind = changed ? "version_changed" : "server_started", .at = s.at,
                         .message = changed ? "Vaulthalla started with version " + s.version + ", before it was " + *s.previousVersion + "."
                                            : "Vaulthalla started, version " + s.version + ".",
                         .version = s.version, .previousVersion = s.previousVersion});
    }
    for (const auto& run : db::query::sync::Event::failedBetween(since, until, wanted))
        found.push_back({.kind = "sync_failed", .at = run.at,
                         .message = "A sync of vault " + std::to_string(run.vault_id) + " ('" + run.vault_name + "') failed.",
                         .severity = "error", .vaultId = run.vault_id, .vaultName = run.vault_name, .error = run.error,
                         .runId = run.id});
    for (const auto& fix : db::query::fixes::Fix::between(since, until, wanted)) found.push_back(timelineFix(fix));
    auto omitted = nlohmann::json::array();
    if (audit::canView(actor)) {
        for (const auto& r : audit::configChanges(actor, since * 1'000'000, until * 1'000'000, wanted))
            found.push_back({.kind = "config_changed", .at = r.occurred_us / 1'000'000, .message = timelineChange(r.message),
                             .vaultId = r.vault_id ? std::optional<std::uint64_t>(*r.vault_id) : std::nullopt, .action = r.action,
                             .actor = r.actor.empty() ? std::nullopt : std::optional(r.actor)});
    } else {
        omitted.push_back("config_changed");
    }

    std::ranges::stable_sort(found, std::ranges::greater{}, &TimelineEvent::at);
    const bool truncated = found.size() > limit;
    if (truncated) found.resize(limit);
    return {{"events", found}, {"since", since}, {"until", until}, {"limit", limit}, {"truncated", truncated},
            {"omitted", std::move(omitted)}};
}

nlohmann::json acknowledge(const Actor& actor, const std::string& cls, const std::string& subject,
                           const std::optional<std::string>& note) {
    requireManage(actor, "acknowledging");
    knownClass(cls);
    requireNoSubject(subject);
    const auto cleaned = cleanNote(note);

    const auto snapshot = vh::health::snapshot();
    const auto* finding = activeFinding(snapshot, cls, subject);
    if (!finding)
        throw Conflict("'" + cls + "' is not active now, so there is nothing to acknowledge. To stop hearing about "
                       "it when it returns, silence it.");
    if (finding->state == "silenced") throw Conflict("'" + cls + "' is silenced already");

    const auto mark = db::query::health::FindingState::put({.cls = cls,
                                                            .subject = subject,
                                                            .state = "acknowledged",
                                                            .severity = finding->raised.severity,
                                                            .setBy = actor->id,
                                                            .setByName = actor->name(),
                                                            .note = cleaned});
    record(actor, "health.finding.acknowledge", "acknowledged", mark);
    vh::health::stateChanged();
    return answer(actor, false);
}

nlohmann::json silence(const Actor& actor, const SilenceRequest& request) {
    requireManage(actor, "silencing");
    const auto& known = knownClass(request.cls);
    requireNoSubject(request.subject);
    const auto cleaned = cleanNote(request.note);
    if (request.forSeconds && request.until) throw Invalid("give for_seconds or until, not both");

    const auto now = nowSeconds();
    std::optional<std::uint64_t> expiresAt;
    if (request.forSeconds) {
        if (*request.forSeconds < kMinSilenceSeconds || *request.forSeconds > kMaxSilenceSeconds)
            throw Invalid("a silence lasts between one minute and 366 days; leave the time out to silence until "
                          "it is turned back on");
        expiresAt = now + *request.forSeconds;
    } else if (request.until) {
        if (*request.until <= now + kMinSilenceSeconds || *request.until > now + kMaxSilenceSeconds)
            throw Invalid("until must be between one minute and 366 days from now");
        expiresAt = *request.until;
    }

    // What the silence covers: what was asked, else the severity the class has now, else the worst it can have.
    std::string severity;
    if (request.severity) {
        if (*request.severity != "warning" && *request.severity != "error")
            throw Invalid("severity is \"warning\" or \"error\"");
        severity = *request.severity;
    } else {
        const auto snapshot = vh::health::snapshot();
        const auto* finding = activeFinding(snapshot, request.cls, request.subject);
        severity = finding ? finding->raised.severity : known.maxSeverity;
    }

    const auto mark = db::query::health::FindingState::put({.cls = request.cls,
                                                            .subject = request.subject,
                                                            .state = "silenced",
                                                            .severity = severity,
                                                            .setBy = actor->id,
                                                            .setByName = actor->name(),
                                                            .expiresAt = expiresAt,
                                                            .note = cleaned});
    record(actor, "health.finding.silence", "silenced", mark);
    vh::health::stateChanged();
    return answer(actor, false);
}

nlohmann::json unsilence(const Actor& actor, const std::string& cls, const std::string& subject) {
    requireManage(actor, "turning back on");
    knownClass(cls);
    requireNoSubject(subject);
    if (!db::query::health::FindingState::remove(cls, subject))
        throw NotFound("'" + cls + "' is neither silenced nor acknowledged");
    record(actor, "health.finding.unsilence", "turned back on",
           {.cls = cls, .subject = subject, .state = "", .severity = vh::health::findClass(cls)->maxSeverity});
    vh::health::stateChanged();
    return answer(actor, false);
}

}
