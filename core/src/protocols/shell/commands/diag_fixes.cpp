// `vh diag rules` and `vh diag fix`: ops::fixes, the same checks as ws diag.rules.list and diag.fix.apply.

#include "protocols/shell/commands/diag_fixes.hpp"

#include "ops/Fixes.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "rbac/identities/User.hpp"
#include "CommandUsage.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <ctime>

namespace vh::protocols::shell::commands::diag_fixes {

namespace {

namespace known = ::vh::diag::rules;

bool fixesJson(const CommandCall& call, const char* leaf) {
    return hasFlag(call, resolveUsage({"diag", leaf})->resolveFlag("json_output")->aliases);
}

std::string fixRulesText(const nlohmann::json& answer) {
    std::string out;
    for (const auto& r : answer.at("rules")) {
        const bool enabled = r.at("enabled").get<bool>();
        const auto does = !enabled ? "switched off" : r.at("by_itself").get<bool>() ? "by itself" : "offered";
        out += r.at("id").get<std::string>() + "  (" + does + ")  " + r.at("title").get<std::string>() + "\n" +
               "    Cause: " + r.at("cause").get<std::string>() + "\n" +
               "    Fix:   " + r.at("remedy").get<std::string>() + "\n" +
               "    Check: " + r.at("check").get<std::string>() + "\n";
        if (const auto n = r.at("applied").get<std::uint64_t>(); n > 0)
            out += "    Applied " + std::to_string(n) + (n == 1 ? " time" : " times") + ", helped " + std::to_string(r.at("helped").get<std::uint64_t>()) + ".\n";
    }
    if (!answer.at("automatic").get<bool>()) out += "Nothing is done by itself: fixes.automatic is off.\n";
    return out;
}

std::string fixPlace(const known::Fix& fix) {
    return "vault \"" + fix.vault_name + "\" (" + std::to_string(fix.remote.vault_id) + ")" + (fix.remote_name.empty() ? "" : ", bucket " + fix.remote_name);
}

// "2027-01-01 14:03 UTC"
std::string fixTime(const nlohmann::json& epoch) {
    const auto t = static_cast<std::time_t>(epoch.get<std::uint64_t>());
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", &tm);
    return buf;
}

// The one that is meant, or why none is.
known::Fix fixChosen(const CommandCall& call, const std::string& about) {
    auto offers = ops::fixes::offeredFor(call.user, about);
    if (const auto rule = optVal(call, "rule")) std::erase_if(offers, [&](const auto& o) { return o.rule->id != *rule; });
    if (const auto vault = optVal(call, "vault"))
        std::erase_if(offers, [&](const auto& o) { return o.vault_name != *vault && std::to_string(o.remote.vault_id) != *vault; });
    if (offers.empty()) throw ops::Conflict("no fix is offered for '" + about + "' now");
    if (offers.size() == 1) return std::move(offers.front());
    std::string several = "several fixes are offered; say which with --rule or --vault:";
    for (const auto& o : offers) several += "\n  --rule " + std::string(o.rule->id) + " --vault " + std::to_string(o.remote.vault_id) + "  " + fixPlace(o) + ": " + sentence(o);
    throw ops::Invalid(several);
}

}

std::string lines(const nlohmann::json& fixes, const std::string& cls, const std::string& indent) {
    std::string out;
    for (const auto& x : fixes) {
        out += indent + x.at("vault_name").get<std::string>() + ": " + x.at("said").get<std::string>();
        if (!x.at("at").is_null()) out += " (" + fixTime(x.at("at")) + ")";
        out += "\n";
        if (x.at("state") != "offered" || !x.at("can_apply").get<bool>()) continue;
        out += indent + "$ vh diag fix " + cls;
        if (fixes.size() > 1) out += " --vault " + std::to_string(x.at("vault_id").get<std::uint64_t>()) + " --rule " + x.at("rule").get<std::string>();
        out += "\n";
    }
    return out;
}

std::string recentText(const nlohmann::json& fixed) {
    if (fixed.empty()) return "";
    std::string out = "Fixed in the last day:\n";
    for (const auto& x : fixed) out += "  " + fixTime(x.at("at")) + "  " + x.at("vault_name").get<std::string>() + ": " + x.at("said").get<std::string>() + "\n";
    return out;
}

CommandResult rules(const CommandCall& call) {
    const bool json = fixesJson(call, "rules");
    return runOp("diag rules", [&] { return ops::fixes::rules(call.user); },
                 [&](const nlohmann::json& answer) { return json ? answer.dump(2) + "\n" : fixRulesText(answer); });
}

CommandResult fix(const CommandCall& call) {
    if (call.positionals.empty()) return invalid(call.constructFullArgs(), "diag fix: which finding or sync run?");
    const bool json = fixesJson(call, "fix");
    std::string place;
    return runOp("diag fix", [&] {
        const auto chosen = fixChosen(call, call.positionals[0]);
        place = fixPlace(chosen);
        return ops::fixes::apply(call.user, {.rule = std::string(chosen.rule->id), .vault_id = chosen.remote.vault_id, .remote_id = chosen.remote.id});
    }, [&](const nlohmann::json& done) {
        if (json) return done.dump(2) + "\n";
        return place + ": " + done.at("fix").at("said").get<std::string>() + "\n" +
               (done.at("fix").at("state") == "trying" ? "Its next sync shows whether that helped: vh health events\n" : "");
    });
}

}
