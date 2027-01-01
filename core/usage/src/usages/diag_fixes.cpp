#include "usages.hpp"

// `vh diag rules` and `vh diag fix` (ops::fixes, the same checks as ws diag.rules.list and diag.fix.apply). Handler:
// core/src/protocols/shell/commands/diag_fixes.cpp.
namespace vh::protocols::shell::diag_book {

std::shared_ptr<CommandUsage> rules(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    cmd->aliases = {"rules"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "The causes this server knows a fix for: what it does by itself, what it offers, which are switched off, and how "
                       "often each was applied and helped. Switch one off with fixes.rules.<id>, and everything done by itself with "
                       "fixes.automatic. Needs admin.stats.view.";
    cmd->optional_flags = {Flag::Alias("json_output", "Print the result as JSON (the ws shapes)", "json")};
    cmd->examples = {{"vh diag rules", "What this server can fix."}, {"vh diag rules --json", "The same as JSON."}};
    return cmd;
}

std::shared_ptr<CommandUsage> fix(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    cmd->aliases = {"fix"};
    // Ends a running sync, or changes the region of an API key: a person says yes first.
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Apply the fix that is offered for a finding or for a sync that failed. It is refused when nothing is offered now. "
                       "Whether it helped shows with the vault's next sync, in `vh health` and `vh health events`. Needs the permission "
                       "to start a sync of the vault, and to edit the API key where its region changes. Recorded in the audit trail.";
    cmd->positionals = {Positional::Alias("about", "The finding's class, as `vh health` prints it, or the number of a sync run, as `vh "
                                          "vault sync runs` does", "class|run", contract::gen::pattern("system.storage.sync_failing"))};
    cmd->optional = {Optional::Single("vault", "Only for this vault (its name or id), when several are concerned", "vault", "vault")
                         .withGen("vault", contract::gen::pattern("1")),
                     Optional::Single("rule", "Only this fix, when several are offered (`vh diag rules`)", "rule", "id")
                         .withGen("id", contract::gen::pattern("use_region"))};
    cmd->optional_flags = {Flag::Alias("json_output", "Print the result as JSON (the ws shapes)", "json")};
    cmd->examples = {{"vh diag fix system.storage.sync_failing", "Apply what is offered for the vault that keeps failing."},
                     {"vh diag fix 4711", "Apply what is offered for what made sync 4711 fail."},
                     {"vh diag fix system.storage.sync_stands_still --vault photos", "Restart the sync of one vault."}};
    return cmd;
}

}
