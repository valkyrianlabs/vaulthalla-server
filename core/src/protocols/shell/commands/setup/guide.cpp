#include "ops/SetupGuide.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/commands/router.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "protocols/shell/util/setupGuide.hpp"

#include <string>

namespace vh::protocols::shell::commands::setup {

namespace {

namespace guideView = shell::setup_guide;
namespace guideOps = ops::setup_guide;

constexpr auto* kGuidePrefix = "setup guide";

// What an answer needs besides its number, or what to do outside the guide. False: nothing to save, go on.
bool completeGuideAnswer(const CommandCall& call, const nlohmann::json& question, guideOps::Answer& a) {
    if (a.question == "cost_warning" && a.choice == "on") {
        const auto suggested = question.at("value").is_string() ? question.at("value").get<std::string>() : guideOps::kSuggestedAmount;
        const auto amount = call.io->prompt("Dollars a month [" + suggested + "]:", suggested);
        a.value = amount.empty() ? suggested : amount;
        return true;
    }
    if (a.question == "vault" && question.at("current") != a.choice) {
        if (a.choice == "bucket") {
            call.io->print("Adding a bucket needs an account with the provider: `vh api-key create`, then `vh vault remote attach`.\n"
                           "The guide sees it as soon as it is there.\n");
            return false;
        }
        if (question.at("current") == "") {
            call.io->print("Create it with `vh vault create \"My files\" --local`. The guide sees it as soon as it is there.\n");
            return false;
        }
    }
    if (a.question == "keys" && a.choice == "command")
        call.io->print("With your own GPG key, then move both files off this machine:\n"
                       "  vh vault keys export all --recipient <your GPG key> --output vault-keys.json.gpg\n"
                       "  vh secret export all --recipient <your GPG key> --output server-secrets.json.gpg\n");
    return true;
}

}

CommandResult handleGuide(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"setup", "guide"}));

    // Refuse before asking anything of someone who may not run it.
    nlohmann::json guide;
    if (const auto refused = runOp(kGuidePrefix, [&] { guide = guideOps::get(call.user); }, [] { return std::string{}; });
        refused.exit_code != 0)
        return refused;
    if (!call.io) return ok(guideView::summary(guide));

    (void)guideOps::setState(call.user, "started", std::nullopt);
    auto at = guideView::startAt(guide);
    if (at.empty()) {
        call.io->print(guideView::summary(guide));
        if (!call.io->confirm("Go through the questions again? Enter keeps what is set. [y/N]", true)) {
            (void)guideOps::setState(call.user, "finished", std::nullopt);
            return ok("Nothing was changed.\n");
        }
        at = guideOps::questions().front().id;
    }
    while (!at.empty()) {
        call.io->print(guideView::page(guide, at));
        const auto& question = guideView::questionOf(guide, at);
        const auto input = guideView::parse(question, call.io->prompt(guideView::ask(guide, at), ""));
        using enum guideView::Input::Kind;
        try {
            switch (input.kind) {
                case Unknown: call.io->print(input.why + "\n"); continue;
                case Skip: at = guideView::after(guide, at); continue;
                case Back: at = guideView::before(guide, at).value_or(at); continue;
                case Quit:
                    (void)guideOps::setState(call.user, "later", at);
                    return ok("Your answers are kept. Go on with `vh setup guide`, or in the web console.\n");
                case Recommended:
                    if (!call.io->confirm("Use the recommended setting for every question nobody has answered yet? Protections that "
                                          "are on stay on. [y/N]", true)) continue;
                    guide = guideOps::useRecommended(call.user);
                    at.clear();
                    continue;
                case Choice: break;
            }
            guideOps::Answer answer{.question = at, .choice = input.choice};
            // The amount can be wrong or new even where the choice stays.
            const bool saves = guideView::needsSaving(question, input.choice) || (at == "cost_warning" && input.choice == "on");
            if (saves && completeGuideAnswer(call, question, answer)) {
                try {
                    guide = guideOps::answer(call.user, answer);
                } catch (const ops::NeedsConfirmation& e) {
                    if (!call.io->confirm(std::string(e.what()) + " Go on? [y/N]", false)) continue;
                    answer.confirm = true;
                    guide = guideOps::answer(call.user, answer);
                }
            }
            at = guideView::after(guide, at);
        } catch (const ops::Error& e) {
            call.io->print("Not saved: " + std::string(e.what()) + "\n");
        }
    }
    (void)guideOps::setState(call.user, guide.at("answered") == guide.at("total") ? "finished" : "later", std::nullopt);
    return ok(guideView::summary(guide));
}

}
