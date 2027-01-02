#include "usages.hpp"
#include "ArgsGenerator.hpp"

// `vh diag summary | explain | run | operation | around | logs | config`: finding out what is wrong, for a person or an agent. Handler:
// core/src/protocols/shell/commands/diag.cpp (ops::diagnose). Every one of them only reads (CommandEffect::Read), so agents run them
// through vh_read without a confirmation. `rules | fix` are in diag_fixes.cpp, and `fix` is no read.
namespace vh::protocols::shell::diag_book {

namespace {

std::shared_ptr<CommandUsage> diagNode(const std::weak_ptr<CommandUsage>& parent, std::vector<std::string> aliases, std::string description) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    cmd->aliases = std::move(aliases);
    cmd->effect = CommandEffect::Read;
    cmd->description = std::move(description);
    return cmd;
}

const auto jsonOut = Flag::Alias("json_output", "Print the result as JSON", "json");

std::shared_ptr<CommandUsage> summary(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = diagNode(parent, {"summary"}, "What is wrong now, the worst first, each with its most likely causes and the first place to look. Needs "
                                             "admin.stats.view, and admin.audits.view for changed settings to count.");
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag summary", "Where to begin."}, {"vh diag summary --json", "The same as JSON."}};
    return cmd;
}

std::shared_ptr<CommandUsage> explain(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = diagNode(parent, {"explain"}, "One finding: the numbers behind it, what it is about and why that failed, the likely causes with what speaks for "
                                             "each, and the first place to look. Needs admin.stats.view, and admin.audits.view for changed settings to count.");
    cmd->positionals = {Positional::Alias("finding", "The finding's class, as `vh diag summary` prints it (system.storage.sync_failing)", "finding",
                                          contract::gen::pattern("system.db.warning"))};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag explain system.storage.sync_failing", "Why the syncs fail."}};
    return cmd;
}

std::shared_ptr<CommandUsage> run(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = diagNode(parent, {"run"}, "One sync run: when, what it did, why it failed or stalled, and which kinds of operations failed in it. For the "
                                         "vault's owner and who may see the vault's stats.");
    cmd->positionals = {Positional::Alias("id", "The run's id, as `vh vault sync runs` and `vh diag around` print it", "id", contract::gen::intRange(1, 100000))};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag run 812", "What happened in run 812."}};
    return cmd;
}

std::shared_ptr<CommandUsage> operation(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = diagNode(parent, {"operation", "op"}, "One move, copy or rename, or one upload through a share link: its state, its path and why it failed. Needs "
                                                     "admin.stats.view, or the right to see its vault's stats.");
    cmd->positionals = {Positional::Alias("id", "A number, or for an upload a UUID: the record_id in `vh health --json`", "id",
                                          contract::gen::intRange(1, 100000))};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag operation 4711", "Why a copy failed."}};
    return cmd;
}

std::shared_ptr<CommandUsage> around(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = diagNode(parent, {"around"}, "What happened around a time: starts and new versions, findings that began and ended, changed settings, and the sync "
                                            "runs at work then. Nearness in time, not a cause. Needs admin.stats.view, admin.audits.view for changed settings, "
                                            "and for a vault's runs the right to see its stats.");
    cmd->positionals = {Positional::Alias("time", "A time ago (30m, 24h, 7d), YYYY-MM-DD or \"YYYY-MM-DD HH:MM\" (UTC), or Unix seconds", "time",
                                          contract::gen::pattern("1h"))};
    cmd->optional = {Optional::Single("minutes", "How many minutes before and after it (1..1440)", "minutes", "n", "30")
                         .withGen("n", contract::gen::intRange(1, 1440))};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag around \"2026-12-30 14:00\"", "The half hours before and after."},
                     {"vh diag around 2h --minutes 10", "Two hours ago, ten minutes to each side."}};
    return cmd;
}

std::shared_ptr<CommandUsage> logs(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = diagNode(parent, {"logs", "log"}, "The end of the server's log, redacted: names, addresses and paths are replaced by words that stay the same "
                                                 "within the output (vault-1, host-3, path-4), and keys, tokens, passwords and signed links are removed. "
                                                 "Super admins only. The whole log is on the server itself.");
    cmd->optional = {Optional::Single("since", "From this time on: a time ago (30m, 24h, 7d), YYYY-MM-DD or \"YYYY-MM-DD HH:MM\" (UTC), or Unix seconds",
                                      "since", "time").withGen("time", contract::gen::pattern("24h")),
                     Optional::Single("lines", "How many entries at most, the newest ones (1..2000)", "lines", "n", "200")
                         .withGen("n", contract::gen::intRange(1, 2000))};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag logs", "The last 200 entries."}, {"vh diag logs --since 1h --lines 50", "The last 50 of the last hour."}};
    return cmd;
}

std::shared_ptr<CommandUsage> config(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = diagNode(parent, {"config"}, "The settings of config.yaml that aren't at their defaults, and what the default is. Of an address or a secret it "
                                            "says only that it is set. Super admins only.");
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag config", "What was changed on this server."}};
    return cmd;
}

std::shared_ptr<CommandUsage> base(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    cmd->aliases = {"diag"};
    cmd->description = "Find out what is wrong: the findings with their likely causes, single runs and operations, what happened around a time, the log, the "
                       "changed settings, and the fixes this server knows. `vh diag` alone is `vh diag summary`.";
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh diag", "What is wrong, and what is most likely behind it."},
                     {"vh diag explain system.storage.sync_failing", "One of them in full."},
                     {"vh diag logs --since 1h", "The log of the last hour, redacted."},
                     {"vh diag fix system.storage.sync_failing", "Apply the fix that is offered for a finding."}};
    const auto self = cmd->weak_from_this();
    cmd->subcommands = {summary(self), explain(self), run(self), operation(self), around(self), logs(self), config(self), rules(self), fix(self)};
    return cmd;
}

}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "Diagnostic Commands";
    book->root = base(parent);
    return book;
}

}
