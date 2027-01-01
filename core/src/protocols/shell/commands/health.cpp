// `vh health [list] | events | ack | silence | unsilence` (design/health/findings.md): ops::health, the same checks as ws
// health.* (admin.stats.view to read, admin.stats.manage to change).

#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "health/Evidence.hpp"
#include "ops/Health.hpp"
#include "runtime/Deps.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"
#include "diag/Failure.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <ctime>
#include <string>

namespace vh::protocols::shell::commands::health_cli {

namespace {

// "30m", "24h", "7d" -> seconds.
std::uint64_t durationArg(const std::string& value) {
    std::uint64_t amount = 0;
    const auto* end = value.data() + value.size();
    const auto [p, ec] = std::from_chars(value.data(), end, amount);
    if (ec == std::errc{} && p + 1 == end && amount > 0) {
        if (*p == 'm') return amount * 60;
        if (*p == 'h') return amount * 3600;
        if (*p == 'd') return amount * 86400;
    }
    throw ops::Invalid("--for takes a number with m, h or d (30m, 24h, 7d), not '" + value + "'");
}

std::string when(const nlohmann::json& epoch) {
    if (epoch.is_null()) return "";
    const auto t = static_cast<std::time_t>(epoch.get<std::uint64_t>());
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", &tm);
    return buf;
}

std::string markLine(const nlohmann::json& mark) {
    auto out = mark.at("state").get<std::string>() + " by " + mark.at("set_by_name").get<std::string>();
    if (!mark.at("expires_at").is_null()) out += " until " + when(mark.at("expires_at"));
    if (!mark.at("note").is_null()) out += ": " + mark.at("note").get<std::string>();
    return out;
}

// "the second time", "the 12th time"
std::string timesText(const std::uint64_t n) {
    constexpr std::array<const char*, 11> words{"", "first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth"};
    if (n > 0 && n < words.size()) return std::string("the ") + words[n] + " time";
    const auto teens = n % 100 / 10 == 1;
    const auto* ending = teens ? "th" : n % 10 == 1 ? "st" : n % 10 == 2 ? "nd" : n % 10 == 3 ? "rd" : "th";
    return "the " + std::to_string(n) + ending + " time";
}

// `vault "photos" (6)`, "copy 812", "upload 9f31", "pool fuse"
std::string subjectText(const nlohmann::json& s) {
    const auto text = [&s](const char* key) { return s.at(key).is_null() ? std::string{} : s.at(key).get<std::string>(); };
    const auto kind = text("kind"), id = text("id"), name = text("name"), record = text("record_id");
    if (kind == "operation") {   // its id says which table, record_id which row
        auto label = !name.empty() ? name : id == "share_upload" ? std::string("upload") : kind;
        return record.empty() ? label : label + " " + record;
    }
    auto label = kind;
    std::ranges::replace(label, '_', ' ');
    if (kind == "vault" && !name.empty()) return label + " \"" + name + "\"" + (id.empty() ? "" : " (" + id + ")");
    return id.empty() ? label : label + " " + id;
}

// What this server did about it, and what it offers.
std::string fixLines(const nlohmann::json& fixes, const std::string& cls) {
    std::string out;
    for (const auto& x : fixes) {
        out += "    " + x.at("vault_name").get<std::string>() + ": " + x.at("said").get<std::string>();
        if (!x.at("at").is_null()) out += " (" + when(x.at("at")) + ")";
        out += "\n";
        if (x.at("state") == "offered" && x.at("can_apply").get<bool>())
            out += "    $ vh diag fix " + cls + (fixes.size() > 1 ? " --vault " + std::to_string(x.at("vault_id").get<std::uint64_t>()) + " --rule " +
                                                                        x.at("rule").get<std::string>()
                                                                  : std::string{}) + "\n";
    }
    return out;
}

std::string format(const nlohmann::json& health) {
    std::string out;
    const auto& findings = health.at("findings");
    if (findings.empty()) out += "No health findings.\n";
    for (const auto& f : findings) {
        out += f.at("severity").get<std::string>() + "  " + f.at("class").get<std::string>() + "  " +
               f.at("message").get<std::string>() + "\n";
        if (!f.at("mark").is_null()) out += "    " + markLine(f.at("mark")) + "\n";
        // Why: the numbers, and what each vault, pool or service has to say that the message doesn't.
        for (const auto& e : f.at("evidence")) out += "    " + e.at("text").get<std::string>() + "\n";
        for (const auto& s : f.at("subjects")) {
            if (const auto failure = s.find("failure"); failure != s.end() && !failure->is_null() && failure->at("code") != "unknown") {
                out += "    " + subjectText(s) + ": " + diag::inWords(failure->get<diag::Failure>()) + "\n";
                if (!s.at("detail").is_null()) out += "      " + s.at("detail").get<std::string>() + "\n";
                continue;
            }
            if (s.at("detail").is_null()) continue;
            out += "    " + subjectText(s) + ": " + s.at("detail").get<std::string>() + "\n";
        }
        if (!f.at("opened_at").is_null()) {
            out += "    since " + when(f.at("opened_at"));
            if (!f.at("opened_count_7d").is_null() && f.at("opened_count_7d").get<std::uint64_t>() > 1)
                out += ", " + timesText(f.at("opened_count_7d").get<std::uint64_t>()) + " in 7 days";
            out += "\n";
        }
        out += fixLines(f.at("fixes"), f.at("class").get<std::string>());
        if (f.at("state") != "active") continue;
        if (const auto& explained = f.at("explanation"); !explained.is_null())
            for (const auto& step : explained.at("try")) out += "    - " + step.get<std::string>() + "\n";
        for (const auto& r : f.at("remedies"))
            if (r.at("kind") == "shell") out += "    $ " + r.at("shell").get<std::string>() + "\n";
    }
    if (const auto& silences = health.at("silences"); !silences.empty()) {
        out += "Silenced, not active now:\n";
        for (const auto& s : silences) out += "  " + s.at("class").get<std::string>() + "  " + markLine(s) + "\n";
    }
    if (const auto& fixed = health.at("fixed_recently"); !fixed.empty()) {
        out += "Fixed in the last day:\n";
        for (const auto& x : fixed) out += "  " + when(x.at("at")) + "  " + x.at("vault_name").get<std::string>() + ": " + x.at("said").get<std::string>() + "\n";
    }
    const auto errors = health.at("unattended_error_count").get<std::uint64_t>();
    const auto warnings = health.at("unattended_warning_count").get<std::uint64_t>();
    if (!findings.empty())
        out += errors + warnings == 0 ? std::string("Nothing new asks for a person.\n")
                                      : (errors == 0 ? "" : ::vh::health::counted(errors, "error")) + (errors && warnings ? " and " : "") +
                                            (warnings == 0 ? "" : ::vh::health::counted(warnings, "warning")) + " still " +
                                            (errors + warnings == 1 ? "asks" : "ask") + " for a person.\n";
    return out;
}

bool wantsJson(const CommandCall& call, const std::string& leaf) {
    return hasFlag(call, resolveUsage({"health", leaf})->resolveFlag("json_output")->aliases);
}

CommandResult answer(const std::string_view prefix, const bool json, const std::function<nlohmann::json()>& op,
                     const bool statusFromFindings = false) {
    std::optional<nlohmann::json> health;
    auto out = runOp(prefix, op, [&](const nlohmann::json& h) {
        health = h;
        return json ? nlohmann::json{{"health", h}}.dump(2) + "\n" : format(h);
    });
    if (statusFromFindings && health) {
        if (health->at("unattended_error_count").get<std::uint64_t>() > 0) out.exit_code = 2;
        else if (health->at("unattended_warning_count").get<std::uint64_t>() > 0) out.exit_code = 1;
    }
    return out;
}

CommandResult list(const CommandCall& call) {
    return answer("health", wantsJson(call, "list"), [&] { return ops::health::list(call.user); }, true);
}

std::string formatHealthEvents(const nlohmann::json& timeline) {
    std::string out;
    const auto& events = timeline.at("events");
    if (events.empty()) out = "Nothing recorded in this time.\n";
    for (const auto& e : events) {
        const auto kind = e.at("kind").get<std::string>();
        out += when(e.at("at")) + "  ";
        if (kind == "finding_opened") out += e.at("severity").get<std::string>() + " began: ";
        else if (kind == "finding_severity_changed")
            out += e.at("previous_severity").get<std::string>() + " became " + e.at("severity").get<std::string>() + ": ";
        else if (kind == "config_changed") out += "changed: ";
        out += e.at("message").get<std::string>() + "\n";
        if (!e.at("error").is_null()) out += "    " + e.at("error").get<std::string>() + "\n";
    }
    if (timeline.at("truncated").get<bool>()) out += "There are more: use --limit, or --until with the oldest time above.\n";
    if (!timeline.at("omitted").empty()) out += "Configuration changes are left out: they need admin.audits.view.\n";
    return out;
}

CommandResult events(const CommandCall& call) {
    const bool json = wantsJson(call, "events");
    return runOp("health events", [&] {
        ops::health::EventsRequest request{.since = epochArg(call, "since"), .until = epochArg(call, "until")};
        if (const auto n = optVal(call, "limit")) {
            std::uint64_t limit = 0;
            const auto [p, ec] = std::from_chars(n->data(), n->data() + n->size(), limit);
            if (ec != std::errc{} || p != n->data() + n->size()) throw ops::Invalid("--limit must be a number");
            request.limit = limit;
        }
        return ops::health::events(call.user, request);
    }, [&](const nlohmann::json& timeline) { return json ? timeline.dump(2) + "\n" : formatHealthEvents(timeline); });
}

CommandResult ack(const CommandCall& call) {
    if (call.positionals.empty()) return invalid(call.constructFullArgs(), "health ack: which class?");
    return answer("health ack", wantsJson(call, "ack"), [&] {
        return ops::health::acknowledge(call.user, call.positionals[0], "", optVal(call, "note"));
    });
}

CommandResult silence(const CommandCall& call) {
    if (call.positionals.empty()) return invalid(call.constructFullArgs(), "health silence: which class?");
    return answer("health silence", wantsJson(call, "silence"), [&] {
        ops::health::SilenceRequest request{.cls = call.positionals[0]};
        if (const auto duration = optVal(call, "for")) request.forSeconds = durationArg(*duration);
        request.severity = optVal(call, "severity");
        request.note = optVal(call, "note");
        return ops::health::silence(call.user, request);
    });
}

CommandResult unsilence(const CommandCall& call) {
    if (call.positionals.empty()) return invalid(call.constructFullArgs(), "health unsilence: which class?");
    return answer("health unsilence", wantsJson(call, "unsilence"),
                  [&] { return ops::health::unsilence(call.user, call.positionals[0], ""); });
}

CommandResult handle(const CommandCall& call) {
    // Help for the group or the subcommand named, before anything runs (`vh health --help` used to list).
    if (hasKey(call, "help") || hasKey(call, "h")) return usage(call.constructFullArgs());
    // `vh health` alone lists.
    if (call.positionals.empty()) return list(call);
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"health", "list"}, sub)) return list(subcall);
    if (isCommandMatch({"health", "events"}, sub)) return events(subcall);
    if (isCommandMatch({"health", "ack"}, sub)) return ack(subcall);
    if (isCommandMatch({"health", "silence"}, sub)) return silence(subcall);
    if (isCommandMatch({"health", "unsilence"}, sub)) return unsilence(subcall);
    return unknownSubcommand(call, sub);
}

}

}

void vh::protocols::shell::commands::registerHealthCommands(const std::shared_ptr<Router>& r) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    r->registerCommand(usageManager->resolve("health"), health_cli::handle);
}
