// `vh diag [summary] | explain | run | operation | around | logs | config`: ops::diagnose in words, or with --json as it is. Everything
// here only reads; `vh diag rules | fix` are in diag_fixes.cpp. In the text, what comes from names, logs or a provider stands after a label of ours and never looks like one.

#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/diag_fixes.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "diag/Failure.hpp"
#include "health/Evidence.hpp"
#include "ops/Diagnose.hpp"
#include "runtime/Deps.hpp"
#include "units/Size.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <ctime>
#include <functional>
#include <string>
#include <vector>

namespace vh::protocols::shell::commands::diag_cli {

namespace {

using Json = nlohmann::json;
namespace dg = vh::ops::diagnose;

std::string utc(const Json& epoch, const bool seconds = false) {
    if (epoch.is_null()) return "";
    const auto t = static_cast<std::time_t>(epoch.get<std::uint64_t>());
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, seconds ? "%Y-%m-%d %H:%M:%S" : "%Y-%m-%d %H:%M", &tm);
    return buf;
}

// Data in a line of text: one line, and nothing that drives the terminal.
std::string data(const Json& value) {
    if (value.is_null()) return "";
    auto out = text::sanitize(value.is_string() ? value.get<std::string>() : value.dump());
    std::ranges::replace_if(out, [](const unsigned char c) { return c < 0x20 || c == 0x7F; }, ' ');
    return out;
}

std::string placeToLook(const Json& look) {
    if (look.at("kind") == "shell") return look.at("label").get<std::string>() + ": " + look.at("shell").get<std::string>();
    return look.at("label").get<std::string>() + ": " + look.at("href").get<std::string>() + " in the web console";
}

std::string factLine(const Json& fact) {
    auto out = fact.at("label").get<std::string>();
    if (const auto value = data(fact.at("value")); !value.empty()) out += ": " + value;
    if (!fact.at("at").is_null()) out += (fact.at("value") == "" ? ": " : ", ") + utc(fact.at("at")) + " UTC";
    return out;
}

// What an account that may not see everything should know about the guess.
std::string missingNote(const Json& missing) {
    std::string out;
    for (const auto& m : missing) {
        if (m == "config_changed") out += "Changed settings didn't count: they need admin.audits.view.\n";
        else if (m == "buckets" || m == "events") out += "Part of what was recorded couldn't be read, so this may leave something out.\n";
        if (!out.empty() && m != "config_changed") break;
    }
    return out;
}

std::string likelyText(const Json& likely) {
    if (likely.is_null()) return "";
    std::string out;
    const auto& causes = likely.at("causes");
    if (causes.empty()) out = "Most likely cause\n  " + likely.at("note").get<std::string>() + "\n";
    std::string heading;
    for (const auto& c : causes) {
        const std::string wanted = c.at("confidence") == "likely" ? "Most likely" : "Possible";
        if (wanted != heading) out += (heading = wanted) + "\n";
        out += "  " + c.at("words").get<std::string>() + "\n";
        for (const auto& fact : c.at("evidence")) out += "    - " + factLine(fact) + "\n";
        out += "    Look first: " + placeToLook(c.at("look")) + "\n";
    }
    return out + missingNote(likely.at("missing"));
}

std::string summaryText(const Json& j) {
    const auto& findings = j.at("findings");
    const auto fixed = diag_fixes::recentText(j.at("fixed_recently"));
    if (findings.empty()) return "Nothing is wrong that this server knows of.\n" + (fixed.empty() ? "" : "\n" + fixed);
    std::string out;
    for (const auto& f : findings) {
        out += f.at("severity").get<std::string>() + "  " + f.at("class").get<std::string>() + (f.at("state") == "active" ? "" : "  (" + f.at("state").get<std::string>() + ")") +
               "\n  " + data(f.at("message")) + "\n";
        if (!f.at("opened_at").is_null()) out += "  since " + utc(f.at("opened_at")) + " UTC\n";
        if (const auto& likely = f.at("likely"); !likely.is_null()) {
            if (likely.at("causes").empty()) out += "  Most likely: " + likely.at("note").get<std::string>() + "\n";
            else {
                const auto& c = likely.at("causes").front();
                out += std::string(c.at("confidence") == "likely" ? "  Most likely: " : "  Possible: ") + c.at("words").get<std::string>() + "\n  Look first: " +
                       placeToLook(c.at("look")) + "\n";
            }
        }
        out += diag_fixes::lines(f.at("fixes"), f.at("class").get<std::string>(), "  ") + "\n";
    }
    if (!fixed.empty()) out += fixed + "\n";
    return out + "One of them in full: vh diag explain <finding>\n";
}

std::string failureText(const Json& failure, const std::string& indent) {
    auto out = indent + vh::diag::inWords(failure.get<vh::diag::Failure>()) + "\n";
    if (!failure.at("detail").is_null()) out += indent + "Message: " + data(failure.at("detail")) + "\n";
    return out + indent + "About this code: https://vaulthalla.io/docs/server" + failure.at("docs").get<std::string>() + "\n";
}

std::string explainText(const Json& f) {
    auto out = f.at("severity").get<std::string>() + "  " + f.at("class").get<std::string>() + "\n  " + data(f.at("message")) + "\n";
    if (!f.at("opened_at").is_null()) {
        out += "  since " + utc(f.at("opened_at")) + " UTC";
        if (const auto& n = f.at("opened_count_7d"); !n.is_null() && n.get<std::uint64_t>() > 1) out += ", began " + std::to_string(n.get<std::uint64_t>()) + " times in 7 days";
        out += "\n";
    }
    out += "\n" + likelyText(f.at("likely"));
    if (const auto fixes = diag_fixes::lines(f.at("fixes"), f.at("class").get<std::string>(), "  "); !fixes.empty()) out += "\nFix\n" + fixes;
    if (!f.at("evidence").empty()) {
        out += "\nMeasured\n";
        for (const auto& e : f.at("evidence")) out += "  " + e.at("text").get<std::string>() + "\n";
    }
    if (!f.at("subjects").empty()) {
        out += "\nAbout\n";
        for (const auto& s : f.at("subjects")) {
            auto what = s.at("kind").get<std::string>();
            std::ranges::replace(what, '_', ' ');
            if (!s.at("name").is_null()) what += " \"" + data(s.at("name")) + "\"";
            if (const auto id = data(s.at("record_id").is_null() ? s.at("id") : s.at("record_id")); !id.empty()) what += " " + id;
            if (!s.at("at").is_null()) what += ", " + utc(s.at("at")) + " UTC";
            out += "  " + what + "\n";
            if (!s.at("failure").is_null()) out += failureText(s.at("failure"), "    ");
            else if (!s.at("detail").is_null()) out += "    " + data(s.at("detail")) + "\n";
        }
    }
    if (const auto& e = f.at("explanation"); !e.is_null()) {
        out += "\nWhat it means\n  " + e.at("meaning").get<std::string>() + "\n\nWhat to do\n";
        for (const auto& step : e.at("try")) out += "  - " + step.get<std::string>() + "\n";
    }
    return out;
}

std::string runText(const Json& r) {
    auto out = "Sync run " + std::to_string(r.at("id").get<std::uint64_t>()) + " of vault " + std::to_string(r.at("vault_id").get<std::uint64_t>()) +
               (r.at("vault_name").is_null() ? "" : " \"" + data(r.at("vault_name")) + "\"") + ": " + r.at("status").get<std::string>() + "\n";
    out += "  started " + utc(r.at("started_at"), true) + " UTC";
    if (!r.at("ended_at").is_null()) out += ", ended " + utc(r.at("ended_at"), true) + " UTC";
    out += ", by " + r.at("trigger").get<std::string>() + (r.at("retry_attempt").get<std::uint64_t>() > 0 ? ", try " + std::to_string(r.at("retry_attempt").get<std::uint64_t>() + 1) : "") + "\n";
    if (!r.at("bucket").is_null()) out += "  bucket " + data(r.at("bucket")) + "\n";
    out += "  " + std::to_string(r.at("num_ops_total").get<std::uint64_t>()) + " operations, " + std::to_string(r.at("num_failed_ops").get<std::uint64_t>()) + " failed; " +
           units::sizeText(r.at("bytes_up").get<std::uint64_t>()) + " up, " + units::sizeText(r.at("bytes_down").get<std::uint64_t>()) + " down\n";
    if (!r.at("failure").is_null()) out += "\nWhy\n" + failureText(r.at("failure"), "  ");
    else if (const auto& why = r.at("stall_reason").is_null() ? r.at("error_message") : r.at("stall_reason"); !why.is_null()) out += "\nMessage\n  " + data(why) + "\n";
    if (r.at("failed_operations").empty()) return out;
    out += "\nFailed operations\n";
    Table table({{"OPERATION"}, {"COUNT", Align::Right}, {"CODE"}, {"WHILE"}, {"ANSWER"}});
    for (const auto& f : r.at("failed_operations")) {
        const auto& failure = f.at("failure");
        std::string answer;
        if (const auto& u = failure.at("upstream"); !u.is_null()) answer = data(u.at("http_status")) + (u.at("provider_code").is_null() ? "" : " " + data(u.at("provider_code")));
        table.add_row({data(f.at("operation")), std::to_string(f.at("count").get<std::uint64_t>()), failure.at("code").get<std::string>(),
                       failure.at("stage_words").get<std::string>(), answer});
    }
    return out + table.render() + "\n";
}

std::string operationText(const Json& o) {
    auto out = data(o.at("operation")) + " " + data(o.at("id")) + ": " + data(o.at("status")) + "\n";
    out += "  started " + utc(o.at("started_at"), true) + " UTC" + (o.at("ended_at").is_null() ? "" : ", ended " + utc(o.at("ended_at"), true) + " UTC") + "\n";
    if (!o.at("vault_id").is_null()) out += "  vault " + data(o.at("vault_id")) + "\n";
    out += "  " + data(o.at("target")) + " path: " + data(o.at("path")) + "\n";
    if (!o.at("failure").is_null()) return out + "\nWhy\n" + failureText(o.at("failure"), "  ");
    return o.at("error").is_null() ? out : out + "\nMessage\n  " + data(o.at("error")) + "\n";
}

std::string aroundText(const Json& j) {
    struct Line { std::uint64_t at; std::string kind, what; };
    std::vector<Line> lines;
    for (const auto& e : j.at("events")) {
        auto kind = e.at("kind").get<std::string>();
        if (kind == "sync_failed") continue;   // among the runs, unless those are hidden
        std::ranges::replace(kind, '_', ' ');
        lines.push_back({e.at("at").get<std::uint64_t>(), kind, data(e.at("message"))});
    }
    std::vector<std::uint64_t> shown;
    for (const auto& r : j.at("runs")) {
        shown.push_back(r.at("id").get<std::uint64_t>());
        auto what = "run " + std::to_string(shown.back()) + " of vault " + std::to_string(r.at("vault_id").get<std::uint64_t>()) + ": " + r.at("status").get<std::string>();
        if (!r.at("failure").is_null()) what += ", " + vh::diag::inWords(r.at("failure").get<vh::diag::Failure>());
        lines.push_back({r.at("started_at").get<std::uint64_t>(), "sync run", std::move(what)});
    }
    for (const auto& e : j.at("events"))
        if (e.at("kind") == "sync_failed" && std::ranges::find(shown, e.at("run_id").get<std::uint64_t>()) == shown.end())
            lines.push_back({e.at("at").get<std::uint64_t>(), "sync failed", data(e.at("message"))});
    std::ranges::stable_sort(lines, {}, &Line::at);

    auto out = "Around " + utc(j.at("at")) + " UTC, " + std::to_string(j.at("minutes").get<std::uint64_t>()) + " minutes to each side\n";
    if (lines.empty()) out += "Nothing recorded in this time.\n";
    else {
        Table table({{"TIME (UTC)"}, {"WHAT"}, {"DETAILS", Align::Left, 20, 110, true}});
        for (auto& l : lines) table.add_row({utc(l.at, true), std::move(l.kind), std::move(l.what)});
        out += table.render() + "\n";
    }
    if (j.at("truncated").get<bool>()) out += "There is more: use fewer --minutes.\n";
    for (const auto& o : j.at("omitted")) {
        if (o == "config_changed") out += "Changed settings are left out: they need admin.audits.view.\n";
        if (o == "sync_runs") out += "Sync runs of vaults whose stats you may not see are left out.\n";
    }
    return out;
}

std::string logsText(const Json& j) {
    std::string out;
    for (const auto& e : j.at("entries")) {
        std::string line = utc(e.at("at"), true) + "  " + e.at("level").get<std::string>() + "  " + e.at("logger").get<std::string>() + "  ";
        for (const char c : e.at("text").get<std::string>()) line += c == '\n' ? std::string("\n    ") : std::string(1, c);
        out += line + "\n";
    }
    if (j.at("entries").empty()) out = "The log has nothing from this time.\n";
    const auto level = j.at("file_level").get<std::string>();
    out += "\nTimes in UTC. Names, addresses and paths are replaced, secrets removed. The log has entries from level \"" + level + "\" on.\n";
    if (j.at("truncated").get<bool>()) out += "There are older ones: use --lines.\n";
    return out;
}

std::string configText(const Json& j) {
    if (j.at("settings").empty()) return "Every setting is at its default.\n";
    Table table({{"SETTING"}, {"VALUE", Align::Left, 8, 60, true}, {"DEFAULT", Align::Left, 8, 40, true}});
    for (const auto& s : j.at("settings")) table.add_row({data(s.at("name")), data(s.at("value")), s.at("default").is_null() ? "" : data(s.at("default"))});
    return table.render() + "\n";
}

std::uint64_t diagNumber(const std::string& value, const std::string& what) {
    std::uint64_t n = 0;
    const auto [p, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
    if (value.empty() || ec != std::errc{} || p != value.data() + value.size()) throw ops::Invalid(what + " must be a number");
    return n;
}

CommandResult told(const CommandCall& call, const std::string& leaf, const std::function<Json()>& op, std::string (*format)(const Json&)) {
    const bool json = hasFlag(call, std::string("json"));
    return runOp("diag " + leaf, op, [&](const Json& j) { return json ? j.dump(2) + "\n" : format(j); });
}

CommandResult needs(const CommandCall& call, const std::string& what) { return invalid(call.constructFullArgs(), "diag " + what); }

CommandResult diagSummary(const CommandCall& call) {
    return told(call, "summary", [&] { return dg::summary(call.user); }, summaryText);
}

CommandResult diagExplain(const CommandCall& call) {
    if (call.positionals.empty()) return needs(call, "explain: which finding? See: vh diag summary");
    return told(call, "explain", [&] { return dg::explain(call.user, call.positionals[0]); }, explainText);
}

CommandResult diagRun(const CommandCall& call) {
    if (call.positionals.empty()) return needs(call, "run: which run? See: vh vault sync runs <vault>");
    return told(call, "run", [&] { return dg::run(call.user, diagNumber(call.positionals[0], "a run's id")); }, runText);
}

CommandResult diagOperation(const CommandCall& call) {
    if (call.positionals.empty()) return needs(call, "operation: which one?");
    return told(call, "operation", [&] { return dg::operation(call.user, call.positionals[0]); }, operationText);
}

CommandResult diagAround(const CommandCall& call) {
    if (call.positionals.empty()) return needs(call, "around: which time?");
    return told(call, "around", [&] {
        const auto minutes = optVal(call, "minutes");
        return dg::around(call.user, epochFrom(call.positionals[0], "the time"), minutes ? diagNumber(*minutes, "--minutes") : dg::kDefaultAround);
    }, aroundText);
}

CommandResult diagLogs(const CommandCall& call) {
    return told(call, "logs", [&] {
        const auto lines = optVal(call, "lines");
        return dg::logs(call.user, epochArg(call, "since"), lines ? diagNumber(*lines, "--lines") : dg::kDefaultLines);
    }, logsText);
}

CommandResult diagConfig(const CommandCall& call) {
    return told(call, "config", [&] { return dg::config(call.user); }, configText);
}

CommandResult handle(const CommandCall& call) {
    if (call.positionals.empty()) return diagSummary(call);
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"diag", "summary"}, sub)) return diagSummary(subcall);
    if (isCommandMatch({"diag", "explain"}, sub)) return diagExplain(subcall);
    if (isCommandMatch({"diag", "run"}, sub)) return diagRun(subcall);
    if (isCommandMatch({"diag", "operation"}, sub)) return diagOperation(subcall);
    if (isCommandMatch({"diag", "around"}, sub)) return diagAround(subcall);
    if (isCommandMatch({"diag", "logs"}, sub)) return diagLogs(subcall);
    if (isCommandMatch({"diag", "config"}, sub)) return diagConfig(subcall);
    if (isCommandMatch({"diag", "rules"}, sub)) return diag_fixes::rules(subcall);
    if (isCommandMatch({"diag", "fix"}, sub)) return diag_fixes::fix(subcall);
    return unknownSubcommand(call, sub);
}

}

}

void vh::protocols::shell::commands::registerDiagCommands(const std::shared_ptr<Router>& r) {
    r->registerCommand(runtime::Deps::get().shellUsageManager->resolve("diag"), diag_cli::handle);
}
