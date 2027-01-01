// `vh diag rules | fix`.

#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/diag_fixes.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "runtime/Deps.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

namespace vh::protocols::shell::commands::diag_cli {

namespace {

CommandResult handleDiag(const CommandCall& call) {
    if (call.positionals.empty() || hasKey(call, "help") || hasKey(call, "h")) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"diag", "rules"}, sub)) return diag_fixes::rules(subcall);
    if (isCommandMatch({"diag", "fix"}, sub)) return diag_fixes::fix(subcall);
    return unknownSubcommand(call, sub);
}

}

}

void vh::protocols::shell::commands::registerDiagCommands(const std::shared_ptr<Router>& r) {
    r->registerCommand(runtime::Deps::get().shellUsageManager->resolve("diag"), diag_cli::handleDiag);
}
