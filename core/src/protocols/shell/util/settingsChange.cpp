#include "protocols/shell/util/settingsChange.hpp"

#include "ops/SettingsChange.hpp"
#include "protocols/shell/util/setupGuide.hpp"

#include <algorithm>

namespace vh::protocols::shell::settings_change {

using json = nlohmann::json;

namespace {

using vh::ops::settings_change::kOneVault;

const json* changeFind(const json& list, const std::string& id) {
    for (const auto& x : list)
        if (x.at("id").is_string() ? x.at("id") == id : std::to_string(x.at("id").get<uint64_t>()) == id) return &x;
    return nullptr;
}

std::vector<const json*> changeVaultsFor(const json& catalog, const std::string& part) {
    std::vector<const json*> out;
    for (const auto& v : catalog.at("vaults"))
        if (changeFind(v.at("parts"), part)) out.push_back(&v);
    return out;
}

std::string changeId(const json& x) { return x.at("id").is_string() ? x.at("id").get<std::string>() : std::to_string(x.at("id").get<uint64_t>()); }

std::string changeValue(const json& catalog, const json& part, const std::string& vault) {
    const auto id = part.at("id").get<std::string>();
    if (const auto* v = vault.empty() || vault == kAll ? nullptr : changeFind(catalog.at("vaults"), vault))
        if (const auto* own = changeFind(v->at("parts"), id)) return own->at("answer").get<std::string>();
    if (part.at("server").get<bool>()) return part.at("answer").get<std::string>();
    const auto vaults = changeVaultsFor(catalog, id);
    return vaults.size() == 1 ? changeFind(vaults.front()->at("parts"), id)->at("answer").get<std::string>() : "Each vault has its own";
}

std::vector<const json*> changeParts(const json& catalog, const Picked& picked) {
    std::vector<const json*> out;
    const auto* vault = picked.topic == kOneVault ? changeFind(catalog.at("vaults"), picked.vault) : nullptr;
    for (const auto& p : catalog.at("parts"))
        if (picked.topic == kOneVault ? vault && changeFind(vault->at("parts"), p.at("id").get<std::string>()) : p.at("topic") == picked.topic)
            out.push_back(&p);
    return out;
}

}

Step next(const json& catalog, Picked& p) {
    const auto& vaults = catalog.at("vaults");
    if (p.part.empty()) {
        if (p.topic.empty()) return Step::Topic;
        if (p.topic == kOneVault && p.vault.empty()) {
            if (vaults.size() != 1) return Step::Vault;
            p.vault = changeId(vaults.front());
        }
        const auto parts = changeParts(catalog, p);
        if (parts.size() != 1) return Step::Part;
        p.part = changeId(*parts.front());
    }
    if (p.vault.empty()) {
        const auto of = changeVaultsFor(catalog, p.part);
        const bool server = changeFind(catalog.at("parts"), p.part)->at("server").get<bool>();
        // Without a vault that goes its own way, there is nothing to tell apart: the server's setting is the one.
        if (server && (of.empty() || (of.size() == 1 && !changeFind(of.front()->at("parts"), p.part)->at("own").get<bool>()))) p.vault = kAll;
        else if (!server && of.size() == 1) p.vault = changeId(*of.front());
        else return Step::Vault;
    }
    return Step::Question;
}

std::vector<Row> rows(const json& catalog, const Picked& p, const Step step) {
    std::vector<Row> out;
    if (step == Step::Topic) {
        for (const auto& t : catalog.at("topics"))
            if (t.at("id") != kOneVault || !catalog.at("vaults").empty()) out.push_back({changeId(t), t.at("title"), ""});
    } else if (step == Step::Part) {
        for (const auto* part : changeParts(catalog, p)) out.push_back({changeId(*part), part->at("name"), changeValue(catalog, *part, p.vault)});
    } else if (step == Step::Vault) {
        const auto* part = p.part.empty() ? nullptr : changeFind(catalog.at("parts"), p.part);
        if (part && part->at("server").get<bool>()) out.push_back({kAll, "All vaults without their own", part->at("answer")});
        for (const auto& v : catalog.at("vaults")) {
            if (!part) out.push_back({changeId(v), v.at("name"), ""});
            else if (changeFind(v.at("parts"), p.part)) out.push_back({changeId(v), v.at("name"), changeValue(catalog, *part, changeId(v))});
        }
    }
    return out;
}

std::string menu(const std::string& title, const std::vector<Row>& rows) {
    std::string out = "\n" + title + "\n\n";
    std::size_t width = 0;
    for (const auto& r : rows) width = std::max(width, r.title.size());
    int n = 0;
    for (const auto& r : rows) {
        const auto number = std::to_string(++n);
        out += std::string(number.size() < 3 ? 3 - number.size() : 0, ' ') + number + "  " + r.title;
        if (!r.value.empty()) out += std::string(width - r.title.size() + 2, ' ') + r.value;
        out += "\n";
    }
    return out + "\n";
}

std::string sentence(const json& catalog, const Picked& p) {
    std::string what;
    const auto add = [&](const std::string& words) { what += (what.empty() ? "" : " › ") + words; };
    const auto* topic = changeFind(catalog.at("topics"), p.topic);
    const auto* part = changeFind(catalog.at("parts"), p.part);
    const auto* vault = changeFind(catalog.at("vaults"), p.vault);
    const auto addVault = [&] {
        if (vault) add("“" + vault->at("name").get<std::string>() + "”");
        else if (p.vault == kAll && part && !changeVaultsFor(catalog, p.part).empty()) add("in all vaults");
    };
    if (topic && !(part && p.topic != kOneVault && changeParts(catalog, {.topic = p.topic, .part = {}, .vault = {}}).size() == 1))
        add(topic->at("say"));
    if (p.topic == kOneVault) addVault();
    if (part) add(part->at("say"));
    if (p.topic != kOneVault) addVault();
    return "I'd like to change " + what + (what.empty() ? "…" : " › …");
}

std::string overview(const json& catalog) {
    std::vector<Row> all;
    for (const auto& p : catalog.at("parts")) all.push_back({"", p.at("name"), changeValue(catalog, p, "")});
    std::size_t width = 0;
    for (const auto& r : all) width = std::max(width, r.title.size());
    std::string out = "What can be changed, and what is set:\n\n";
    for (const auto& r : all) out += "  " + r.title + std::string(width - r.title.size() + 2, ' ') + r.value + "\n";
    return out + "\nChange one with `vh setup change` in a terminal, or in the web console under Settings.\n";
}

std::string review(const json& catalog, const Picked& p, const json& r) {
    const auto* part = changeFind(catalog.at("parts"), p.part);
    const auto* vault = changeFind(catalog.at("vaults"), p.vault);
    std::string out = "\n" + part->at("name").get<std::string>() + (vault ? ", " + vault->at("name").get<std::string>() : "") + "\n";
    if (r.at("same").get<bool>()) return out + "  " + r.at("from").get<std::string>() + " is set already.\n";
    out += "  " + r.at("from").get<std::string>() + " → " + r.at("to").get<std::string>() + "\n";
    for (const auto& text : r.at("effects")) out += setup_guide::wrapped(text, "  ");
    if (r.at("gone").is_string()) out += "\n" + setup_guide::wrapped(r.at("gone"), "  ");
    return out + "\n";
}

}
