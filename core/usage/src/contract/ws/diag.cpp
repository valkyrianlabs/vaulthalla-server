// ws book: diag.* (core/src/protocols/ws/handler/Fixes.cpp -> ops::fixes). Shapes: vh::diag::rules::to_json (core/src/diag/rules/Fix.cpp).

#include "fields.hpp"

namespace vh::contract::ws::detail {

std::vector<WsCommandUsage> diagFixCommands() {
    std::vector<WsCommandUsage> out;

    out.push_back({
        .command = "diag.rules.list",
        .description = "The causes this release knows a fix for, each with what it does, whether it does so by itself or offers it, whether "
                       "it is switched on (fixes.*), and how often it was applied and helped. Needs admin.stats.view.",
        .input = "none",
        .response = {boolean("automatic").desc("fixes.automatic: whether anything is done by itself."), objectArray("rules", "FixRule")},
        .refusal_codes = {"denied", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "diag.fix.apply",
        .description = "Applies a fix that is offered now (HealthFinding.fixes, state offered). Refused (conflict) when its cause is over, the "
                       "rule is switched off or it is being tried. Needs the permission to start a sync of the vault, and for use_region to "
                       "edit the API key as well, which may ask for a step-up. Recorded in the audit trail. It answers at once: whether it "
                       "helped shows with the next sync.",
        .payload = {str("rule").gen(gen::pattern("restart_sync")).desc("FixRule.id."), vaultId(),
                    uinteger("remote_id").opt().nullable().desc("Needed when it is offered for several of the vault's buckets.")},
        .response = {object("fix", "HealthFix")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
