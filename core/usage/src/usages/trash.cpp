#include "usages.hpp"
#include "ArgsGenerator.hpp"

// `vh trash list | restore | empty | keep | server` (.claude/context/trash.md). Handler: core/src/protocols/shell/commands/trash.cpp
// (ops::trash, the same checks as ws trash.*). What ends a file for good is never offered to agents (mcp::exclusions).
namespace vh::protocols::shell::trash_book {

namespace trash_usage {

std::shared_ptr<CommandUsage> node(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    return cmd;
}

const auto vaultPos = Positional::WithAliases("vault", "Vault name or ID", {"name", "id"},
                                              contract::gen::ref("vault", {"name", "id"}));
const auto idPos = Positional::WithAliases("id", "A file's id in the trash, as `vh trash list` prints it. Several are "
                                           "separated by spaces", {"id"}, contract::gen::ref("trash_item", {"id"}));
const auto owner = Optional::Multi("owner", "User ID or username of the vault owner (required if using a name)",
                                   {"owner", "o"}, {"id", "name"});
const auto jsonOut = Flag::Alias("json_output", "Print the result as JSON (the ws shapes)", "json");
const auto yes = Flag::Alias("yes", "Don't ask: confirm the action (for scripts)", "yes");

std::shared_ptr<CommandUsage> list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "What is in a vault's trash, the newest first (or only what was at or below a path): who deleted it, "
                       "how much time it has left, and where its content is. Content that only a bucket has is downloaded "
                       "when the file is restored, at the price shown; archived content has to be restored in the bucket "
                       "first. Files you may not see are left out.";
    cmd->positionals = {vaultPos, Positional::Same("path", "Only what was at or below this vault path (\"/docs\")",
                                                   contract::gen::path("/{a}{a}{a}{9}"))};
    cmd->optional = {owner, Optional::Single("before", "Go on before this id (the last listing says which)", "before", "id")
                                .withGen("id", contract::gen::intRange(2, 100000))};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh trash list photos", "Everything in the trash of the vault 'photos'."},
                     {"vh trash list 42 /docs --json", "What was deleted under /docs of vault 42, as JSON."}};
    return cmd;
}

std::shared_ptr<CommandUsage> restore(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"restore", "undelete"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Put files back where they were. Folders that are gone are made again. When another file has the name "
                       "by now, the restored one comes back beside it as \"name (restored)\". So does the earlier content of a "
                       "file that was replaced; with --in-place the file gets it back, and what it holds now goes to the trash. "
                       "Exit status 1 when a file could not be restored.";
    cmd->positionals = {vaultPos, idPos};
    cmd->optional = {owner};
    cmd->optional_flags = {Flag::Alias("in_place", "Put replaced content back into its file", "in-place"), jsonOut};
    cmd->examples = {{"vh trash restore photos 118", "Bring back the file with id 118."},
                     {"vh trash restore 42 118 119 124", "Bring back three files of vault 42."},
                     {"vh trash restore photos 131 --in-place", "Undo a replacement: the file has its earlier content again."}};
    return cmd;
}

std::shared_ptr<CommandUsage> empty(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"empty", "purge"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Delete files in the trash for good, here and in every bucket of the vault, without waiting for their "
                       "time to end. Name them by id, or all with --all, which leaves out what waits for a decision (vh vault "
                       "sync outside). Asks first. Needs the right to delete each file.";
    cmd->positionals = {vaultPos, idPos};
    cmd->optional = {owner};
    cmd->optional_flags = {Flag::Alias("all", "Everything in this vault's trash that you may delete", "all"), yes};
    cmd->examples = {{"vh trash empty photos 118", "Delete one file for good."},
                     {"vh trash empty photos --all", "Empty the whole trash of the vault 'photos'."}};
    return cmd;
}

std::shared_ptr<CommandUsage> keep(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"keep", "time"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Show or set how long a deleted or replaced file stays in a vault's trash: minutes, hours or days (90m, "
                       "12h, 7d, up to 365d), off, or default for this server's setting (vh trash server, a day unless it was "
                       "changed). A vault with a bucket keeps them for at least an hour, and what somebody replaces or deletes "
                       "in the bucket itself for at least a day. With --max-size its trash also has a size limit of its own, below the server's. What would end "
                       "the time of files asks first and says how many go.";
    cmd->positionals = {vaultPos, Positional::Same("time", "90m, 12h, 7d, off or default; leave it out to see the setting",
                                                   contract::gen::pattern("{1-9}d"))};
    cmd->optional = {owner, Optional::Single("max_size", "What this vault's trash may take of the server's disk: 20GB, or default "
                                                         "for only the server's limit", "max-size", "size")
                                .withGen("size", contract::gen::pattern("{1-9}GB"))};
    cmd->optional_flags = {yes, jsonOut};
    cmd->examples = {{"vh trash keep photos", "How long files stay in the trash of 'photos'."},
                     {"vh trash keep photos 7d", "A week."},
                     {"vh trash keep photos --max-size 20GB", "Never more than 20 GB of it on this server."},
                     {"vh trash keep scratch off --yes", "No trash for the vault 'scratch', without asking."}};
    return cmd;
}

std::shared_ptr<CommandUsage> server(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"server", "status"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "The trash of all vaults together: what it takes of this server's disk and of the buckets, how much of the "
                       "disk is free, and the server's settings (trash in config.yaml). With an option, change them, without a "
                       "restart and for every vault that has no time of its own. What would end the time of files asks first and "
                       "says how many go.";
    cmd->optional = {Optional::Single("keep", "How long files stay: 90m, 2h, 7d or off", "keep", "time")
                         .withGen("time", contract::gen::pattern("{1-9}d")),
                     Optional::Single("max_size", "The most the trash may take of the disk: 5%, 200GB or off. The oldest files go "
                                                  "first, and a larger file isn't kept", "max-size", "size")
                         .withGen("size", contract::gen::pattern("{1-9}0%")),
                     Optional::Single("low_space", "Empty the trash early while less of the disk is free than this: 10% or 50GB",
                                      "low-space", "size")
                         .withGen("size", contract::gen::pattern("{1-9}%"))};
    cmd->optional_flags = {yes, jsonOut};
    cmd->examples = {{"vh trash server", "How large the trash is, and the server's settings for it."},
                     {"vh trash server --keep 2h", "Keep deleted files for two hours, in every vault without a time of its own."},
                     {"vh trash server --max-size 100GB", "Never more than 100 GB of trash on this server."}};
    return cmd;
}

std::shared_ptr<CommandUsage> base(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"trash"};
    cmd->description = "Deleted and replaced files, which wait in their vault's trash for a while: see them, bring them back, "
                       "delete them for good, and set how long they wait.";
    cmd->examples = {{"vh trash list photos", "What can be brought back."},
                     {"vh trash restore photos 118", "Bring back one file."},
                     {"vh trash keep photos 7d", "Keep deleted files for a week."},
                     {"vh trash server", "How much of this server's disk the trash takes."}};
    cmd->subcommands = {list(cmd->weak_from_this()), restore(cmd->weak_from_this()), empty(cmd->weak_from_this()),
                        keep(cmd->weak_from_this()), server(cmd->weak_from_this())};
    return cmd;
}

}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "Trash Commands";
    book->root = trash_usage::base(parent);
    return book;
}

}
