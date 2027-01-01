#include "usages.hpp"

// `vh diag`: why something failed, and what can be done about it.
namespace vh::protocols::shell::diag_book {

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    cmd->aliases = {"diag"};
    cmd->description = "Why something on this server failed, and the fixes it knows.";
    cmd->examples = {{"vh diag rules", "What this server can fix."},
                     {"vh diag fix system.storage.sync_failing", "Apply what is offered for a finding."}};
    cmd->subcommands = {rules(cmd->weak_from_this()), fix(cmd->weak_from_this())};

    const auto book = std::make_shared<CommandBook>();
    book->title = "Diagnosis Commands";
    book->root = cmd;
    return book;
}

}
