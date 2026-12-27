#include "ops/SettingsChange.hpp"
#include "ops/SetupGuide.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/commands/router.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "protocols/shell/util/settingsChange.hpp"
#include "protocols/shell/util/setupGuide.hpp"

#include <algorithm>
#include <charconv>
#include <optional>
#include <string>

namespace vh::protocols::shell::commands::setup {

namespace {

namespace changeView = shell::settings_change;
namespace changeOps = ops::settings_change;
using ChangeJson = nlohmann::json;
using changeView::Picked;
using changeView::Step;

constexpr auto* kChangePrefix = "setup change";
constexpr auto* kChangeNothing = "Nothing was changed.\n";

std::string changeTrimmed(std::string line) {
    line.erase(line.begin(), std::ranges::find_if_not(line, [](const unsigned char c) { return std::isspace(c); }));
    while (!line.empty() && std::isspace(static_cast<unsigned char>(line.back()))) line.pop_back();
    return line;
}

// The row a line names by its number; nullopt when it is no number of the list.
std::optional<std::size_t> changeNumber(const std::string& line, const std::size_t rows) {
    std::size_t n = 0;
    const auto [end, error] = std::from_chars(line.data(), line.data() + line.size(), n);
    if (error != std::errc{} || end != line.data() + line.size() || n < 1 || n > rows) return std::nullopt;
    return n - 1;
}

// A word instead of a number: the setting it means, asked back when there are several. Empty: none, which is said.
std::string changeByWord(const CommandCall& call, const std::string& typed) {
    const auto found = changeOps::search(typed);
    if (found.empty()) {
        call.io->print("Nothing goes by “" + typed + "”. Try another word, or pick a number.\n");
        return {};
    }
    if (found.size() == 1) return found.front()->id;
    std::vector<changeView::Row> rows;
    for (const auto* p : found) rows.push_back({p->id, p->name, ""});
    call.io->print(changeView::menu("Which of these?", rows));
    const auto n = changeNumber(changeTrimmed(call.io->prompt("A number, Enter for none:", "")), rows.size());
    return n ? rows[*n].id : "";
}

// Asks one step. False: stop.
bool changeAsk(const CommandCall& call, const ChangeJson& catalog, Picked& picked, const Step step) {
    const auto rows = changeView::rows(catalog, picked, step);
    if (rows.empty()) {
        call.io->print(catalog.at("vaults").empty() ? "There is no vault yet. Create one with `vh vault create`.\n"
                                                    : "No vault has this setting.\n");
        picked = {};
        return true;
    }
    const bool first = step == Step::Topic;
    if (!first) call.io->print("\n" + changeView::sentence(catalog, picked) + "\n");
    call.io->print(changeView::menu(first ? "What would you like to change?" : step == Step::Part ? "Which part?"
                                                                             : picked.part.empty() ? "Which vault?" : "For which vaults?", rows));
    const auto line = changeTrimmed(call.io->prompt(first ? "A number, or a word such as trash or price. Enter to stop:"
                                                          : "A number, b to go back, Enter to stop:", ""));
    if (line.empty() || line == "q") return false;
    if (line == "b" && !first) {
        // Back to before this list: what led here goes, and what followed from it.
        picked = step == Step::Part && !picked.vault.empty() ? Picked{.topic = picked.topic, .part = {}, .vault = {}}
               : step == Step::Vault && !picked.part.empty() ? Picked{.topic = picked.topic, .part = {}, .vault = {}} : Picked{};
        // A topic with a single setting would lead straight back here.
        if (auto again = picked; changeView::next(catalog, again) == step) picked = {};
        return true;
    }
    if (const auto n = changeNumber(line, rows.size())) {
        const auto& id = rows[*n].id;
        (step == Step::Topic ? picked.topic : step == Step::Part ? picked.part : picked.vault) = id;
    } else if (first) {
        picked = {.topic = {}, .part = changeByWord(call, line), .vault = {}};
    } else call.io->print("Type a number from 1 to " + std::to_string(rows.size()) + ".\n");
    return true;
}

// What to do for the settings that aren't saved here. True: it was said.
bool changeElsewhere(const CommandCall& call, const std::string& part, const std::string& choice) {
    if (part == "keys") {
        if (choice == "command")
            call.io->print("With your own GPG key, then move both files off this machine:\n"
                           "  vh vault keys export all --recipient <your GPG key> --output vault-keys.json.gpg\n"
                           "  vh secret export all --recipient <your GPG key> --output server-secrets.json.gpg\n");
        else if (choice == "desktop") call.io->print("Pair the Mac with this server, then open Recovery Keys in Vaulthalla Desktop.\n");
        return true;
    }
    if (part != "place") return false;
    call.io->print("A bucket is added with `vh vault remote attach` and taken off with `vh vault remote detach`. An account with the "
                   "provider comes first: `vh api-key create`.\n");
    return true;
}

// The question, the review and the save. True: something was saved, `saved` has it.
bool changeOne(const CommandCall& call, const ChangeJson& catalog, Picked& picked, ChangeJson& saved) {
    changeOps::Change change{.of = {.part = picked.part}, .choice = {}};
    if (picked.vault != changeView::kAll) change.of.vault_id = static_cast<uint32_t>(std::stoul(picked.vault));
    const auto question = changeOps::question(call.user, change.of);
    call.io->print("\n" + changeView::sentence(catalog, picked) + "\n\n" + shell::setup_guide::questionText(question));
    const auto input = shell::setup_guide::parse(question, call.io->prompt(shell::setup_guide::choicePrompt(question) + ", b to go back:", ""));
    using enum shell::setup_guide::Input::Kind;
    if (input.kind == Unknown) {
        call.io->print(input.why + "\n");
        return false;
    }
    if (input.kind != Choice) {
        picked = {};
        return false;
    }
    change.choice = input.choice;
    if (changeElsewhere(call, picked.part, change.choice)) {
        picked = {};
        return false;
    }
    if (picked.part == "cost_warning" && change.choice == "on") {
        const auto suggested = question.at("value").get<std::string>();
        const auto amount = changeTrimmed(call.io->prompt("Dollars a month [" + suggested + "]:", suggested));
        change.value = amount.empty() ? suggested : amount;
    }
    const auto review = changeOps::review(call.user, change);
    call.io->print(changeView::review(catalog, picked, review));
    if (review.at("same").get<bool>()) {
        picked = {};
        return false;
    }
    if (!call.io->confirm("Save this? [y/N]", true)) return false;
    change.confirm = review.at("gone").is_string();
    saved = changeOps::save(call.user, change);
    return true;
}

}

CommandResult handleChange(const CommandCall& call) {
    // Refuse before asking anything of someone who may not run it.
    ChangeJson catalog;
    if (const auto refused = runOp(kChangePrefix, [&] { catalog = changeOps::get(call.user); }, [] { return std::string{}; });
        refused.exit_code != 0)
        return refused;
    if (!call.io) return ok(changeView::overview(catalog));

    Picked picked;
    std::string word;
    for (const auto& w : call.positionals) word += (word.empty() ? "" : " ") + w;
    if (!word.empty()) picked.part = changeByWord(call, word);
    bool changed = false;
    while (true) {
        try {
            const auto step = changeView::next(catalog, picked);
            if (step != Step::Question) {
                if (!changeAsk(call, catalog, picked, step)) return ok(changed ? "" : kChangeNothing);
                continue;
            }
            ChangeJson saved;
            if (!changeOne(call, catalog, picked, saved)) continue;
            changed = true;
            call.io->print("Saved: " + saved.at("to").get<std::string>() + ".\n");
            const bool canUndo = saved.at("undo").is_string();
            const auto then = changeTrimmed(call.io->prompt(canUndo ? "Anything else? y for something else, u to undo, Enter to stop:"
                                                                    : "Anything else? y for something else, Enter to stop:", ""));
            if (canUndo && then == "u") {
                std::string to;
                try {
                    to = changeOps::undo(call.user, saved.at("undo")).at("to");
                } catch (const ops::NeedsConfirmation& e) {
                    if (call.io->confirm(std::string(e.what()) + " Go on? [y/N]", true))
                        to = changeOps::undo(call.user, saved.at("undo"), true).at("to");
                }
                if (!to.empty()) call.io->print("Undone: " + to + " again.\n");
            } else if (then != "y") return ok("");
            picked = {};
            catalog = changeOps::get(call.user);
        } catch (const ops::Error& e) {
            call.io->print("Not saved: " + std::string(e.what()) + "\n");
            picked = {};
        }
    }
}

}
