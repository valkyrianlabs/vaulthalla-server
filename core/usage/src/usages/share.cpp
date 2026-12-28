#include "usages.hpp"

// `vh share servers | create | list | move | end` (design/sharing/links.md, proxy-mirror.md). Handler:
// core/src/protocols/shell/commands/share.cpp (the same calls as ws share.link.*). Never offered to agents (mcp::exclusions).
namespace vh::protocols::shell::share_book {

namespace share_usage {

std::shared_ptr<CommandUsage> node(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    return cmd;
}

const auto vaultPos = Positional::WithAliases("vault", "Vault name or ID", {"name", "id"},
                                              contract::gen::ref("vault", {"name", "id"}));
const auto linkPos = Positional::WithAliases("link", "A link's id, as `vh share list` prints it; its first 8 characters are enough",
                                             {"link", "id"}, contract::gen::pattern("{a}{a}{a}{a}{a}{a}{a}{a}"));
const auto owner = Optional::Multi("owner", "User ID or username of the vault owner (required if using a name)",
                                   {"owner", "o"}, {"id", "name"});
const auto jsonOut = Flag::Alias("json_output", "Print the result as JSON (the ws shapes)", "json");
const auto yes = Flag::Alias("yes", "Don't ask: confirm the action (for scripts)", "yes");

const auto through = Optional::Single("through", "Where it opens: here, a linked server's name, or one public address of either "
                                                 "(`vh share servers` lists them)", "through", "server");

std::shared_ptr<CommandUsage> servers(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"servers", "places"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Where links can open: at this server's public addresses, or at those of a linked server that hands out this "
                       "one's links (Proxy Mirror), and why one can't be used right now. With a vault, whether you may share its files "
                       "that way counts too.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh share servers", "What --through can be."},
                     {"vh share servers photos", "The same, for files of the vault 'photos'."}};
    return cmd;
}

std::shared_ptr<CommandUsage> create(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"create", "new"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Make a link to a file or a folder and print its address, which is shown this once. Anyone with the link can "
                       "open it, unless it is for named people (--email), who confirm their address with a code.";
    cmd->positionals = {vaultPos, Positional::Same("path", "The file or folder (starting at /)", contract::gen::path("/{a}{a}{a}{9}"))};
    cmd->optional = {owner, through,
                     Optional::Single("type", "download: only the download, a folder as one ZIP file. browse: a page to look through it. "
                                              "upload: people put files into the folder. Left out: download", "type", "type"),
                     Optional::Single("expires", "When it stops working: 12h, 7d or never. Left out: 30d", "expires", "time"),
                     Optional::Single("email", "Only for these people, separated by commas", "email", "addresses"),
                     Optional::Single("name", "What people see it called. Left out: the file's name", "name", "text"),
                     Optional::Single("max_downloads", "How often it can be downloaded", "max-downloads", "number")};
    cmd->optional_flags = {jsonOut};
    cmd->examples = {{"vh share create photos /trip.zip", "A link to one file that works for 30 days."},
                     {"vh share create photos /trip --type browse --through files.example.com", "A folder to look through, at one of the "
                                                                                                "addresses `vh share servers` lists."},
                     {"vh share create photos /trip --email alex@example.com --expires 7d", "Only for one person, for a week."}};
    return cmd;
}

std::shared_ptr<CommandUsage> list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "The links you made, or with a vault all links to its files that you may manage: what each gives, where it opens, "
                       "and when it stops working. Not their addresses, which are only known when a link is made.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {Flag::Alias("all", "Links that have ended as well", "all"), jsonOut};
    cmd->examples = {{"vh share list", "Your links."}, {"vh share list photos --all", "Every link there was to files of 'photos'."}};
    return cmd;
}

std::shared_ptr<CommandUsage> moveLink(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"move"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Let a link open at another address. It gets a new one, which is printed, and the one you sent stops working. "
                       "Asks first.";
    cmd->positionals = {linkPos};
    cmd->required = {Option::Single("through", "here, a linked server's name, or one public address of either (`vh share servers`)",
                                    "through", "server")};
    cmd->optional_flags = {yes, jsonOut};
    cmd->examples = {{"vh share move 3f2a81c4 --through here", "Back to this server's own address."}};
    return cmd;
}

std::shared_ptr<CommandUsage> endLink(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"end", "revoke"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "End a link: it stops working at once, running downloads included, and can't be brought back. The files stay. "
                       "Asks first.";
    cmd->positionals = {linkPos};
    cmd->optional_flags = {yes};
    cmd->examples = {{"vh share end 3f2a81c4", "End one link."}};
    return cmd;
}

std::shared_ptr<CommandUsage> base(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = node(parent);
    cmd->aliases = {"share"};
    cmd->description = "Links to files and folders, for people without an account: make them, see them, let them open at another address, "
                       "and end them.";
    cmd->examples = {{"vh share create photos /trip.zip", "A link to one file."},
                     {"vh share servers", "Where links can open."},
                     {"vh share list", "Your links."}};
    cmd->subcommands = {servers(cmd->weak_from_this()), create(cmd->weak_from_this()), list(cmd->weak_from_this()),
                        moveLink(cmd->weak_from_this()), endLink(cmd->weak_from_this())};
    return cmd;
}

}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "Share Commands";
    book->root = share_usage::base(parent);
    return book;
}

}
