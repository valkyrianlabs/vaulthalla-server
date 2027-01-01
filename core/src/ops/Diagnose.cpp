#include "ops/Diagnose.hpp"

#include "config/Registry.hpp"
#include "config/config_yaml.hpp"
#include "db/query/health/Diagnosis.hpp"
#include "db/query/health/FindingEvent.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/vault/Vault.hpp"
#include "log/Registry.hpp"
#include "ops/Audit.hpp"
#include "ops/Config.hpp"
#include "ops/Fixes.hpp"
#include "ops/Health.hpp"
#include "ops/Stats.hpp"
#include "rbac/identities/User.hpp"

#include <paths.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <set>
#include <utility>

namespace vh::ops::diagnose {

namespace {

namespace guess = vh::diag::guess;
using DiagHappened = guess::Happened;

std::uint64_t diagNow() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

// What happened in a time that ends a little after a first failure, read once for all findings that began together.
struct DiagHistory {
    std::vector<DiagHappened> starts{};
    std::vector<std::pair<std::optional<std::uint64_t>, DiagHappened>> changes{};   // with the vault it is about
    bool withChanges = false;
};

DiagHistory diagHistory(const Actor& actor, const std::uint64_t first) {
    constexpr std::size_t kMost = 200;
    const auto since = first > guess::kChangeWindow ? first - guess::kChangeWindow : 0;
    const auto until = first + guess::kStartWindow + 1;
    DiagHistory out;
    for (const auto& s : db::query::health::ServerStart::between(since, until, kMost)) {
        const bool newer = s.previousVersion && *s.previousVersion != s.version;
        out.starts.push_back({.kind = newer ? DiagHappened::Kind::NewVersion : DiagHappened::Kind::Started, .at = s.at,
                              .what = newer ? *s.previousVersion + " to " + s.version : s.version});
    }
    if (!audit::canView(actor)) return out;
    out.withChanges = true;
    for (const auto& r : audit::configChanges(actor, since * 1'000'000, until * 1'000'000, kMost))
        if (auto h = happened(r.action, r.message, r.occurred_us / 1'000'000))
            out.changes.emplace_back(r.vault_id ? std::optional<std::uint64_t>(*r.vault_id) : std::nullopt, std::move(*h));
    return out;
}

std::set<std::uint64_t> diagVaults(const std::vector<vh::health::Subject>& subjects) {
    std::set<std::uint64_t> out;
    for (const auto& s : subjects)
        if (s.kind == "vault" && !s.id.empty() && s.id.size() < 19 && std::ranges::all_of(s.id, [](const char c) { return c >= '0' && c <= '9'; }))
            out.insert(std::stoull(s.id));
    return out;
}

vh::health::Snapshot diagSnapshot(const Actor& actor) {
    auto snapshot = vh::health::snapshot();
    addLikely(actor, snapshot);
    fixes::markApplicable(actor, snapshot);
    std::ranges::stable_sort(snapshot.findings, std::ranges::greater{}, [](const auto& f) { return vh::health::severityRank(f.raised.severity); });
    return snapshot;
}

std::optional<std::filesystem::path>& diagLogDirectory() {
    static std::optional<std::filesystem::path> dir;
    return dir;
}

// "sync.max_concurrent_passes": a setting's name, not a file's.
void diagSettingNames(const YAML::Node& node, const std::string& name, std::set<std::string>& out) {
    if (!name.empty()) out.insert(name);
    if (!node.IsMap()) return;
    for (const auto& entry : node) diagSettingNames(entry.second, name.empty() ? entry.first.Scalar() : name + "." + entry.first.Scalar(), out);
}

vh::diag::redact::Known diagKnown() {
    using Kind = vh::diag::redact::Kind;
    vh::diag::redact::Known known{.names = db::query::health::Diagnosis::names()};
    char host[256] = {};
    if (::gethostname(host, sizeof(host) - 1) == 0 && host[0] != '\0') {
        const std::string name = host;
        known.names.emplace_back(Kind::Host, name);
        if (const auto dot = name.find('.'); dot != std::string::npos && dot > 0) known.names.emplace_back(Kind::Host, name.substr(0, dot));
    }
    for (const auto& cls : vh::health::catalog()) known.vocabulary.insert(cls.code);
    diagSettingNames(vh::config::markedSections(vh::config::Config{}), "", known.vocabulary);
    return known;
}

bool isUuidText(const std::string& s) {
    if (s.size() != 36) return false;
    for (std::size_t i = 0; i < s.size(); ++i)
        if (i == 8 || i == 13 || i == 18 || i == 23 ? s[i] != '-' : std::isxdigit(static_cast<unsigned char>(s[i])) == 0) return false;
    return true;
}

}

std::optional<DiagHappened> happened(const std::string& action, const std::string& message, const std::uint64_t at) {
    // Acknowledging a finding changes nothing the server does.
    if (action.starts_with("health.finding.")) return std::nullopt;
    static constexpr std::array<std::string_view, 6> kCredentials{"api_key.update", "aws.authority.", "cloud.storage.rotate", "cloud.storage.switch",
                                                                  "s3.upstream_profile.", "secrets.set"};
    const bool credential = std::ranges::any_of(kCredentials, [&](const auto known) { return known.ends_with('.') ? action.starts_with(known) : action == known; });
    return DiagHappened{.kind = credential ? DiagHappened::Kind::Credential : DiagHappened::Kind::Setting, .at = at, .what = health::changeText(message)};
}

void addLikely(const Actor& actor, vh::health::Snapshot& snapshot) noexcept {
    try {
        if (snapshot.findings.empty()) return;
        bool away = false;   // the database: asking it again for every finding would only take longer
        std::vector<guess::Bucket> buckets;
        const auto read = [&](const std::string& what, const auto& fn) {
            if (away) return false;
            try {
                fn();
                return true;
            } catch (const std::exception& e) {
                log::Registry::vaulthalla()->warn("[diag] {} couldn't be read for the likely causes: {}", what, e.what());
                away = true;
                return false;
            }
        };
        const bool haveBuckets = read("the buckets' state", [&] { buckets = db::query::health::Diagnosis::buckets(); });
        std::map<std::uint64_t, DiagHistory> histories;
        for (auto& finding : snapshot.findings) {
            guess::Facts facts{.finding = finding.raised.code, .now = diagNow(), .openedAt = finding.openedAt, .opened7d = finding.opened7d,
                               .evidence = finding.raised.why.evidence, .subjects = finding.raised.why.subjects, .buckets = buckets};
            if (!haveBuckets) facts.missing.emplace_back("buckets");
            if (const auto first = guess::firstFailure(facts)) {
                auto it = histories.find(*first);
                if (it == histories.end())
                    (void)read("what happened before", [&] { it = histories.emplace(*first, diagHistory(actor, *first)).first; });
                if (it == histories.end()) facts.missing.emplace_back("events");
                else {
                    facts.happened = it->second.starts;
                    const auto vaults = diagVaults(facts.subjects);
                    for (const auto& [vault, change] : it->second.changes)
                        if (!vault || vaults.empty() || vaults.contains(*vault)) facts.happened.push_back(change);
                    if (!it->second.withChanges) facts.missing.emplace_back("config_changed");
                }
            }
            finding.likely = guess::causesOf(facts);
        }
    } catch (const std::exception& e) {
        log::Registry::vaulthalla()->warn("[diag] likely causes left out: {}", e.what());
    }
}

nlohmann::json summary(const Actor& actor) {
    stats::requireSystem(actor, "health findings");
    const auto snapshot = diagSnapshot(actor);
    nlohmann::json whole = snapshot;
    auto findings = nlohmann::json::array();
    for (const auto& f : whole.at("findings")) {
        nlohmann::json told;
        for (const auto* key : {"class", "class_title", "severity", "state", "message", "opened_at", "opened_count_7d", "likely", "fixes"}) told[key] = f.at(key);
        findings.push_back(std::move(told));
    }
    whole["findings"] = std::move(findings);
    whole.erase("silences");
    return whole;
}

nlohmann::json explain(const Actor& actor, const std::string& cls) {
    stats::requireSystem(actor, "health findings");
    const auto snapshot = diagSnapshot(actor);
    for (const auto& f : snapshot.findings)
        if (f.raised.code == cls) return f;
    if (!vh::health::findClass(cls)) throw NotFound("no health finding '" + cls + "'. See: vh diag summary");
    throw NotFound("'" + cls + "' isn't there now. When it was: vh health events --since 7d");
}

nlohmann::json run(const Actor& actor, const std::uint64_t id) {
    requireActor(actor);
    // Whether there is one is not told to who may not see it.
    const auto found = id > 0 && id <= 9'007'199'254'740'991ull ? db::query::sync::Event::run(id) : std::nullopt;
    if (!found || !stats::canViewVault(actor, found->vault_id)) throw NotFound("no sync run " + std::to_string(id) + " that you may see");
    auto j = stats::syncRunJson(*found);
    const auto names = db::query::vault::Vault::names();
    const auto name = names.find(found->vault_id);
    j["vault_id"] = found->vault_id;
    j["vault_name"] = name == names.end() ? nlohmann::json(nullptr) : nlohmann::json(name->second);
    return j;
}

nlohmann::json operation(const Actor& actor, const std::string& id) {
    requireActor(actor);
    const bool number = !id.empty() && id.size() < 16 && std::ranges::all_of(id, [](const char c) { return c >= '0' && c <= '9'; });
    if (!number && !isUuidText(id)) throw Invalid("an operation is a number, an upload through a share link a UUID, as `vh health --json` has them in record_id");
    const auto found = number ? db::query::health::Diagnosis::operation(std::stoull(id)) : db::query::health::Diagnosis::upload(id);
    if (!found || !(stats::canViewSystem(actor) || (found->vaultId && stats::canViewVault(actor, *found->vaultId))))
        throw NotFound("no operation " + id + " that you may see");
    nlohmann::json j = found->row;
    const auto orNull = [](const auto& value) { return value ? nlohmann::json(*value) : nlohmann::json(nullptr); };
    j["vault_id"] = orNull(found->vaultId);
    j["started_at"] = orNull(found->startedAt);
    j["ended_at"] = orNull(found->endedAt);
    return j;
}

nlohmann::json around(const Actor& actor, const std::uint64_t at, const std::uint64_t minutes) {
    stats::requireSystem(actor, "health events");
    if (minutes < 1 || minutes > kMostAround) throw Invalid("minutes must be 1.." + std::to_string(kMostAround));
    const auto span = minutes * 60;
    const auto since = at > span ? at - span : 0;
    const auto until = at + span + 1;
    auto out = health::events(actor, {.since = since, .until = until, .limit = health::kMaxEvents});

    constexpr std::size_t kMostRuns = 500;
    std::map<unsigned int, bool> mayView;
    auto runs = nlohmann::json::array();
    bool hidden = false;
    const auto found = db::query::sync::Event::runsDuring(since, until, kMostRuns + 1);
    for (const auto& r : found) {
        if (runs.size() == kMostRuns) break;
        const auto [it, asked] = mayView.try_emplace(r.vault_id, false);
        if (asked) it->second = stats::canViewVault(actor, r.vault_id);
        if (!it->second) {
            hidden = true;
            continue;
        }
        auto j = stats::syncRunJson(r);
        j["vault_id"] = r.vault_id;
        runs.push_back(std::move(j));
    }
    out["at"] = at;
    out["minutes"] = minutes;
    out["runs"] = std::move(runs);
    if (found.size() > kMostRuns) out["truncated"] = true;
    if (hidden) out["omitted"].push_back("sync_runs");
    return out;
}

nlohmann::json redacted(std::vector<log::Entry> entries, vh::diag::redact::Known known, const std::optional<std::uint64_t> since, const std::size_t lines) {
    const auto oldest = entries.empty() ? nlohmann::json(nullptr) : nlohmann::json(entries.front().at);
    if (since) std::erase_if(entries, [&](const auto& e) { return e.at < *since; });
    const bool more = entries.size() > lines;
    if (more) entries.erase(entries.begin(), entries.end() - static_cast<std::ptrdiff_t>(lines));
    vh::diag::redact::Redactor redactor(std::move(known));
    // A very long entry is cut. What the cut went through (half a name) stands at the end, so the end of the result goes, too.
    constexpr std::size_t kMostText = 8192, kMargin = 1024;
    const auto text = [&](const std::string& whole) {
        if (whole.size() <= kMostText) return redactor.text(whole);
        auto cut = redactor.text(std::string_view(whole).substr(0, kMostText));
        auto end = cut.size() > kMargin ? cut.size() - kMargin : 0;
        while (end > 0 && (static_cast<unsigned char>(cut[end]) & 0xC0) == 0x80) --end;
        return cut.substr(0, end) + " [cut]";
    };
    auto out = nlohmann::json::array();
    for (const auto& e : entries) out.push_back({{"at", e.at}, {"level", e.level}, {"logger", e.logger}, {"text", text(e.text)}});
    return {{"entries", std::move(out)}, {"truncated", more}, {"oldest_read", oldest}, {"redacted", true}, {"replaced", redactor.replaced()},
            {"removed", redactor.removed()}};
}

nlohmann::json logs(const Actor& actor, const std::optional<std::uint64_t> since, const std::size_t lines) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may read the server's log");
    if (lines < 1 || lines > kMostLines) throw Invalid("lines must be 1.." + std::to_string(kMostLines));
    constexpr std::size_t kMostBytes = 4 * 1024 * 1024;
    auto known = diagKnown();   // first: without the names nothing is read
    auto out = redacted(log::entriesOf(log::tailOf(diagLogDirectory().value_or(paths::getLogPath()), kMostBytes)), std::move(known), since, lines);
    out["file_level"] = std::string(spdlog::level::to_string_view(vh::config::Registry::get().logging.levels.file_log_level).data());
    return out;
}

nlohmann::json config(const Actor& actor) {
    auto settings = nlohmann::json::array();
    for (const auto& s : ops::config::differingSettings(actor))
        settings.push_back({{"name", s.name}, {"value", s.value}, {"default", s.told ? nlohmann::json(s.usual) : nlohmann::json(nullptr)}, {"told", s.told},
                            {"after_restart", s.atStart}});
    return {{"settings", std::move(settings)}};
}

void setLogDirectoryForTesting(std::optional<std::filesystem::path> dir) { diagLogDirectory() = std::move(dir); }

}
