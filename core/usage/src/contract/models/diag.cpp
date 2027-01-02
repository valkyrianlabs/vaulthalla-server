// Models: diag.* (core/src/diag/rules/Fix.cpp to_json; ops::fixes::rules).

#include "models.hpp"

namespace vh::contract::ws::detail {

std::vector<WsModel> diagFixModels() {
    std::vector<WsModel> out;

    out.push_back(model("FixRule",
        "A cause this release knows a fix for (core/src/diag/rules/Rule.cpp). A release may add and drop rules: show the words.",
        {str("id").desc("Stable: outage_cleared."), str("title"), str("cause"), str("remedy"), str("check").desc("How it is known whether it helped."),
         str("mode").oneOf({"automatic", "offered"}), boolean("enabled").desc("Its own switch."),
         boolean("by_itself").desc("Done without anybody asking, by its mode and both switches."), str("setting").desc("fixes.rules.outage_cleared"),
         uinteger("applied").desc("How often, in the last 90 days at least."), uinteger("helped"),
         uinteger("last_at").nullable().desc("Epoch seconds.")}));

    out.push_back(model("HealthFix",
        "What this server did about a finding's cause, or offers (core/src/diag/rules/Fix.cpp to_json; capability diag.fixes).",
        {str("rule").desc("FixRule.id."), str("title"),
         str("state").oneOf({"offered", "trying", "fixed", "not_helped"}).desc("trying: the next sync shows whether it helped."),
         uinteger("vault_id"), str("vault_name"), uinteger("remote_id").nullable().desc("The bucket; null for a vault without one."),
         str("remote_name").nullable().desc("null when the vault has only one."), str("finding").desc("The class of finding."),
         uinteger("run_id").desc("The sync it is about."), boolean("automatic"), str("by").nullable().desc("Who applied it; null by itself."),
         uinteger("at").nullable().desc("When it was applied (epoch seconds); null while offered."),
         str("text").desc("fixed: what was done, to follow \"Fixed at 14:03:\". trying, not_helped: what was tried, to follow \"Tried at 14:03 "
                          "to\". offered: a sentence of its own."),
         str("note").nullable().desc("Why it could not be done."), str("after").nullable().desc("A sentence: what the next sync stopped of, when that "
                                                                                               "was something else."),
         str("said").desc("All of it as a line, without the time."), str("button").nullable().desc("offered: the button's words."),
         boolean("can_apply").desc("offered: whether this account may (diag.fix.apply).")}));

    return out;
}

}
