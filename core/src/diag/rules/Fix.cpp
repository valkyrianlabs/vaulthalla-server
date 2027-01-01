#include "diag/rules/Fix.hpp"

#include <nlohmann/json.hpp>

namespace vh::diag::rules {

std::string_view idOf(const Fix::State state) {
    switch (state) {
    case Fix::State::Offered: return "offered";
    case Fix::State::Trying: return "trying";
    case Fix::State::Fixed: return "fixed";
    case Fix::State::NotHelped: return "not_helped";
    }
    return {};
}

namespace {

// What happened after a try that didn't help, where there is more to say than that.
std::string fixAfterwards(const Fix& fix) {
    if (fix.state != Fix::State::NotHelped || !fix.after || fix.after->code == fix.code || fix.after->code == Code::Unknown) return {};
    return "The next sync stopped for another reason: " + std::string(entryOf(fix.after->code).words);
}

// The part of the sentence behind the time.
std::string fixText(const Fix& fix) {
    switch (fix.state) {
    case Fix::State::Offered: return filled(fix.rule->offer, fix.value);
    case Fix::State::Fixed: return filled(fix.rule->done, fix.value);
    case Fix::State::Trying:
    case Fix::State::NotHelped: return filled(fix.rule->tried, fix.value);
    }
    return {};
}

}

std::string sentence(const Fix& fix, const std::string& when) {
    const auto at = when.empty() ? std::string{} : " at " + when;
    const auto by = fix.automatic || fix.by.empty() ? std::string{} : " by " + fix.by;
    const auto text = fixText(fix);
    switch (fix.state) {
    case Fix::State::Offered: return text;
    case Fix::State::Trying: return "Trying" + (when.empty() ? "" : " since " + when) + " to " + text + ".";
    case Fix::State::Fixed: return "Fixed" + (fix.automatic ? " by itself" : std::string{}) + at + by + ": " + text + ".";
    case Fix::State::NotHelped: {
        auto out = "Tried" + at + by + " to " + text + ". It did not help" + (fix.note.empty() ? "." : ": " + fix.note);
        if (!out.ends_with('.')) out += '.';
        if (const auto after = fixAfterwards(fix); !after.empty()) out += " " + after;
        return out;
    }
    }
    return text;
}

void to_json(nlohmann::json& j, const Fix& fix) {
    const auto orNone = [](const std::string& text) { return text.empty() ? nlohmann::json(nullptr) : nlohmann::json(text); };
    const auto time = [](const std::time_t t) { return t ? nlohmann::json(static_cast<std::int64_t>(t)) : nlohmann::json(nullptr); };
    j = nlohmann::json{{"rule", fix.rule->id},
                       {"title", fix.rule->title},
                       {"state", idOf(fix.state)},
                       {"vault_id", fix.remote.vault_id},
                       {"vault_name", fix.vault_name},
                       {"remote_id", fix.remote.id ? nlohmann::json(fix.remote.id) : nlohmann::json(nullptr)},
                       {"remote_name", orNone(fix.remote_name)},
                       {"finding", fix.finding},
                       {"run_id", fix.run_id},
                       {"automatic", fix.automatic},
                       {"by", orNone(fix.by)},
                       {"at", time(fix.at)},
                       {"text", fixText(fix)},
                       {"note", orNone(fix.note)},
                       {"after", orNone(fixAfterwards(fix))},
                       {"said", sentence(fix)},
                       {"can_apply", fix.state == Fix::State::Offered && fix.can_apply},
                       {"button", fix.state == Fix::State::Offered ? nlohmann::json(filled(fix.rule->button, fix.value)) : nlohmann::json(nullptr)}};
}

}
