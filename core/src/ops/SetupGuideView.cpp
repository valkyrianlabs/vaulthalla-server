#include "ops/SetupGuide.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <map>
#include <string>
#include <string_view>
#include <utility>

namespace vh::ops::setup_guide {

using json = nlohmann::json;

namespace {

std::string guideFill(std::string text, const std::map<std::string, std::string>& values) {
    for (const auto& [name, value] : values)
        for (auto at = text.find("{" + name + "}"); at != std::string::npos; at = text.find("{" + name + "}", at + value.size()))
            text.replace(at, name.size() + 2, value);
    return text;
}

json guideFactJson(const Fact& f) {
    json out{{"text", f.text}, {"keys", f.keys}};
    if (!f.url.empty()) out["url"] = f.url;
    return out;
}

std::map<std::string, std::string> guideTextValues(const Situation& now) {
    return {
        {"host", now.passkey_host.empty() ? "a name such as files.example.com" : now.passkey_host},
        {"signin_days", std::to_string(now.config.auth.refresh_token_expiry_days)},
        {"device_port", std::to_string(now.config.device_server.port)},
        {"amount", now.warn_above.value_or(kSuggestedAmount)},
        {"vault", now.vault_name},
        {"your_vault", now.vaults == 1 ? "Yours is called “" + now.vault_name + "”. " : ""},
    };
}

// What the administrator still has to do, whatever was answered.
json guideOpen(const Situation& now) {
    json out = json::array();
    const auto add = [&](const char* id, const char* title, const char* text) {
        out.push_back({{"id", id}, {"title", title}, {"text", text}});
    };
    if (!now.vaults) add("vault", "No vault yet", "Create one to store files.");
    else if (!now.keys_backed_up)
        add("keys", "Your keys aren’t backed up", "If this machine breaks, nobody can open the files again.");
    // The server can't see a copy somebody makes of it, so this one never goes away by itself.
    add("backup", "No backup that the server knows of", "Copy the database, the server’s folder and the keys to another place.");
    if (!now.config.email.enabled || now.config.email.provider == vh::config::EmailProviderKind::None)
        add("email", "Email isn’t set up", "Without it, the server can’t send warnings, and links for named people don’t work.");
    return out;
}

}

std::string passkeyHost(const std::string& origin) {
    constexpr std::string_view scheme = "https://";
    if (!origin.starts_with(scheme)) return {};
    auto host = origin.substr(scheme.size());
    host = host.substr(0, host.find(':'));
    try {
        vh::config::validateWebAuthn({.rp_id = host, .origins = {origin}});
    } catch (const std::exception&) {
        return {};
    }
    return host;
}

std::pair<std::string, std::string> current(const Question& q, const Situation& now) {
    std::string choice, words;
    if (q.now) {
        choice = q.now(now.config);
        if (choice.empty() && q.other) words = q.other(now.config);
    } else if (q.id == "cost_warning") {
        if (now.budget_other.empty()) choice = now.warn_above ? "on" : "off";
        else words = now.budget_other;
    } else if (q.id == "vault") {
        if (now.vaults > 1) words = std::to_string(now.vaults) + " vaults";
        else if (now.vaults == 1) choice = now.vault_has_bucket ? "bucket" : "disk";
    } else if (q.id == "keys") {
        words = now.keys_backed_up ? "Backed up" : now.keys_exist ? "Not backed up yet" : "Nothing to back up yet";
    } else if (q.id == "versions") {
        if (!now.vaults) words = "Needs a vault first";
        else if (!now.versions) words = "Each vault has its own";
        else if (!now.versions->enabled) choice = "no";
        else if (now.versions->keep_last == kKeepVersions) choice = "last_10";
        else words = "On";
    }
    if (!choice.empty()) words = std::ranges::find(q.choices, choice, &Choice::id)->answer;
    return {choice, words};
}

std::string unavailable(const Question& q, const std::string& choice, const Situation& now) {
    using vh::config::PricingSourcePolicy;
    if (q.id == "passkeys" && choice == "yes" && now.passkey_host.empty())
        return "Open the console under a name with HTTPS first, for example https://files.example.com.";
    if (q.id == "prices" && choice == "self" && !now.looks_up_prices) return "A server on a Mac can’t look prices up itself.";
    if (q.id == "prices" && choice == "later" && now.config.pricing.source_policy != PricingSourcePolicy::Undecided)
        return "Already chosen.";
    if (q.id == "cost_warning" && !now.budget_other.empty())
        return "There is a budget in another currency already. Change it under Cost control, or with `vh pricing`.";
    if (q.id == "cost_warning" && choice == "off" && now.warn_above && now.budget_limits)
        return "This budget has other limits too. Change it under Cost control, or with `vh pricing`.";
    if (q.id == "versions" && !now.vaults) return "This is set for a vault, and there is none yet.";
    if (q.id == "versions" && !now.versions) return "Each vault has its own setting, under its recovery options.";
    if (q.id == "vault" && now.vaults > 1) return "There are several vaults already. Each has its own settings under Vaults.";
    if (q.id == "vault" && choice == "disk" && now.vault_has_bucket) return "This vault has a bucket already.";
    return {};
}

bool answered(const Question& q, const Progress& progress, const Situation& now) {
    if (q.id == "vault") return now.vaults > 1 || (now.vaults == 1 && progress.answers.contains(q.id));
    if (q.id == "keys") return now.keys_backed_up || progress.answers.contains(q.id);
    if (progress.answers.contains(q.id)) return true;
    if (q.id == "versions" && !now.vaults) return false;
    return current(q, now).first.empty();
}

std::optional<std::string> recommendedChange(const Question& q, const Situation& now) {
    if (q.recommended.empty() || q.id == "vault") return std::nullopt;
    if (current(q, now).first == q.recommended || !unavailable(q, q.recommended, now).empty()) return std::nullopt;
    if (q.careful && q.careful(now.config)) return std::nullopt;
    // Versions somebody keeps protect more than the recommendation does.
    if (q.id == "versions") return std::nullopt;
    return q.recommended;
}

std::string preselected(const Question& q, const Progress& progress, const Situation& now) {
    const auto set = current(q, now).first;
    // The other questions show a value of their own instead, never an old answer over it.
    if (q.id == "keys" && progress.answers.contains(q.id)) return progress.answers.at(q.id).get<std::string>();
    if (progress.fresh && !answered(q, progress, now)) {
        if (const auto change = recommendedChange(q, now)) return *change;
        if (q.id == "vault" && set.empty()) return q.recommended;
    }
    return set;
}

json renderQuestion(const Question& q, const Situation& now, const Progress& progress) {
    const auto values = guideTextValues(now);
    const auto [choice, words] = current(q, now);
    json choices = json::array();
    for (const auto& c : q.choices)
        choices.push_back({{"id", c.id}, {"title", guideFill(c.title, values)}, {"text", guideFill(c.text, values)},
                           {"unavailable", unavailable(q, c.id, now)}});
    return {{"id", q.id}, {"name", q.name}, {"title", q.title}, {"text", guideFill(q.text, values)},
            {"keep_in_mind", q.keep_in_mind}, {"applies", q.applies}, {"keys", q.keys}, {"choices", std::move(choices)},
            {"recommended", q.recommended}, {"current", choice}, {"preselected", preselected(q, progress, now)},
            {"answer", guideFill(words, values)}, {"answered", answered(q, progress, now)},
            {"value", q.id == "cost_warning" ? json(values.at("amount")) : json(nullptr)}};
}

json render(const Situation& now, const Progress& progress) {
    json out{{"status", progress.status}, {"question", progress.question ? json(*progress.question) : json(nullptr)},
             {"vault_id", now.vault_id ? json(*now.vault_id) : json(nullptr)}, {"steps", json::array()},
             {"facts", json::array()}, {"open", guideOpen(now)}};
    int done = 0;
    for (const auto& step : steps()) {
        json s{{"id", step.id}, {"title", step.title}, {"facts", json::array()}, {"questions", json::array()}};
        for (const auto& f : step.facts) s["facts"].push_back(guideFactJson(f));
        for (const auto& q : questions()) {
            if (q.step != step.id) continue;
            done += answered(q, progress, now);
            s["questions"].push_back(renderQuestion(q, now, progress));
        }
        out["steps"].push_back(std::move(s));
    }
    for (const auto& f : facts()) out["facts"].push_back(guideFactJson(f));
    out["answered"] = done;
    out["total"] = questions().size();
    return out;
}

}
