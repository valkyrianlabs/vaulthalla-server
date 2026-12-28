#include "usages.hpp"

using namespace vh::protocols::shell;

// `vh peer ...`: linked servers (design/peers/link.md).
namespace vh::protocols::shell::peer_book {

namespace {

std::shared_ptr<CommandUsage> build(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    return cmd;
}

const auto peerPos = Positional::WithAliases(
    "peer", "The linked server: its number from `vh peer list`, its node id, its name, or 8+ hex digits of its key",
    {"peer", "id"}, contract::gen::pattern("{9}"));

const auto requestPos = Positional::WithAliases("request", "The link request id (from `vh peer pending`)",
                                                {"request", "request_id"}, contract::gen::pattern("{a}{a}{a}{a}{9}{9}"));

const auto trustOpt = Optional::ManyToOne(
    "trust", "api for read-only prices, full for normal pairing (default), upgrade for an existing API peer by id",
    {"trust"}, "trust");

const auto fingerprintOpt = Optional::ManyToOne(
    "fingerprint", "The other server's key (its SPKI SHA-256, 64 hex digits): refuse any other", {"fingerprint"},
    "hex");

std::shared_ptr<CommandUsage> pair(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"pair"};
    cmd->description = "Open a 10-minute window for linking another server to this one, and print this server's "
                       "address, node id and key. Interactively, wait for the other server (`vh peer link` there) and "
                       "pick the code it shows; otherwise approve with `vh peer approve`. Super admins only.";
    cmd->optional_flags = {Flag::WithAliases("close", "Close your window instead", {"close"}),
                           Flag::WithAliases("json_output", "Open the window without waiting and print it as JSON",
                                             {"json", "j"})};
    cmd->examples = {
        {"vh peer pair", "Open a window, then pick the code the other server shows when it asks to link."},
        {"vh peer pair --json", "Open the window and print its expiry, endpoints, node id and key as JSON."},
        {"vh peer pair --close", "Close your window; its requests expire."},
    };
    return cmd;
}

std::shared_ptr<CommandUsage> pending(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Read;
    cmd->aliases = {"pending", "requests"};
    cmd->description = "List the servers waiting in your window to be linked, each with three codes to choose from.";
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh peer pending", "Show link requests waiting for your approval."}};
    return cmd;
}

std::shared_ptr<CommandUsage> approve(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"approve"};
    cmd->description = "Approve a link request with the code the other server shows. Asks which of the three codes it "
                       "is; --code answers without asking. A wrong code denies the request. --fingerprint also "
                       "requires the requesting server's key to be that one.";
    cmd->positionals = {requestPos};
    cmd->optional = {Optional::ManyToOne("code", "The six-digit code the other server shows", {"code"}, "code"),
                     fingerprintOpt, trustOpt};
    cmd->examples = {{"vh peer approve 7f3a9c1d2e4b6a80 --code 482913", "Approve non-interactively."}};
    return cmd;
}

std::shared_ptr<CommandUsage> deny(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"deny"};
    cmd->description = "Decline a link request.";
    cmd->positionals = {requestPos};
    cmd->examples = {{"vh peer deny 7f3a9c1d2e4b6a80", "Decline a link request."}};
    return cmd;
}

std::shared_ptr<CommandUsage> link(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"link"};
    cmd->description = "Link this server with the one at <address> (host, host:port or [v6]:port; the device port "
                       "36972 by default), whose super admin has run `vh peer pair`. Shows a six-digit code to pick "
                       "there and waits for the decision; with --json it prints the code and returns while the link "
                       "waits (`vh peer list` shows it once approved). --fingerprint refuses any key but that one.";
    cmd->positionals = {Positional::Alias("address", "Where the other server's device listener is", "address",
                                          contract::gen::constant("127.0.0.1:36972"))};
    cmd->optional = {fingerprintOpt, trustOpt};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh peer link vps.example.net", "Link with the server at vps.example.net (port 36972)."},
        {"vh peer link 10.0.0.5:36972 --fingerprint 5cd2...", "The same, refusing any key but the given one."},
    };
    return cmd;
}

std::shared_ptr<CommandUsage> list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Read;
    cmd->aliases = {"list", "ls"};
    cmd->description = "List the linked servers and each link's health; --all includes unlinked ones.";
    cmd->optional_flags = {Flag::WithAliases("all", "Unlinked servers too", {"all", "a"}), jsonFlag};
    cmd->examples = {{"vh peer list", "Linked servers, connected or not."},
                     {"vh peers", "The same (plural alias)."}};
    return cmd;
}

std::shared_ptr<CommandUsage> info(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Read;
    cmd->aliases = {"info", "show"};
    cmd->description = "Show one linked server: its key, keys, endpoints and the link's health.";
    cmd->positionals = {peerPos};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh peer info 1", "Show linked server 1."}};
    return cmd;
}

std::shared_ptr<CommandUsage> publisherKey(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Read;
    cmd->aliases = {"publisher-key"};
    cmd->description = "Print this server's loaded public price verification key in PEM format (super admins).";
    cmd->examples = {{"vh peer publisher-key", "Read the local price bot's public verification key."}};
    return cmd;
}

std::shared_ptr<CommandUsage> introduce(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"introduce"};
    cmd->description = "Replace this peer's price introduction grants. Omitted grants are cleared. Automatic pairing also requires discovery.price_autodiscovery.";
    cmd->positionals = {peerPos, Positional::Alias("address", "This server's host:port, private to withhold it, or off to clear all grants", "address",
                                                   contract::gen::constant("off"))};
    cmd->optional_flags = {Flag::WithAliases("request", "Request API-only price links", {"request"}),
                           Flag::WithAliases("accept", "Accept automatic API-only links", {"accept"}),
                           Flag::WithAliases("relay", "Forward price introductions", {"relay"})};
    cmd->optional = {Optional::ManyToOne("radius", "Maximum pairing distance in hops (0-16, default 3)", {"radius"}, "hops")};
    cmd->examples = {{"vh peer introduce 1 private --request --radius 2", "Request price links up to two hops away."},
                     {"vh peer introduce 1 prices.example.org:36972", "Allow introductions through peer 1."},
                     {"vh peer introduce 1 off", "Withdraw permission."}};
    return cmd;
}

std::shared_ptr<CommandUsage> proxyMirror(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"proxy-mirror", "proxy"};
    cmd->description = "Hand out a linked server's share links and gifts at this one's public address, or let it hand out this one's (super "
                       "admins). One has the files, the other passes them on and stores nothing. Both servers have to agree: switching it on "
                       "asks the other one. Without options: how it is now.";
    cmd->positionals = {peerPos};
    cmd->optional = {Optional::ManyToOne("serve", "This server hands out that one's links, at its public addresses (sharing.public_urls)",
                                         {"serve"}, "on|off"),
                     Optional::ManyToOne("allow", "That server may hand out this one's links", {"allow"}, "on|off"),
                     Optional::ManyToOne("speed", "How fast this server sends through that one, a second and for everything together, such as 5MB",
                                         {"speed"}, "size|off"),
                     Optional::ManyToOne("stop", "End one of that server's links here, by its id (see --links)", {"stop"}, "link"),
                     Optional::ManyToOne("allow_link", "Allow a link again that was ended here", {"allow-link"}, "link")};
    cmd->optional_flags = {Flag::WithAliases("links", "List that server's links and gifts that go through this one, and how much of each", {"links"})};
    cmd->examples = {{"vh peer proxy-mirror 1", "Show who hands out whose links."},
                     {"vh peer proxy-mirror home --serve on", "On the server with the public address."},
                     {"vh peer proxy-mirror vps --allow on --speed 5MB", "On the server with the files."},
                     {"vh peer proxy-mirror home --links", "On the server with the public address: what goes through it."}};
    return cmd;
}

std::shared_ptr<CommandUsage> rename(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"rename"};
    cmd->description = "Rename a linked server here (the other server keeps its own name for this one).";
    cmd->positionals = {peerPos, Positional::Alias("name", "The new name (1-64 characters)", "name",
                                                   contract::gen::pattern("vps-{a}{a}{a}"))};
    cmd->examples = {{"vh peer rename 1 vps", "Call linked server 1 \"vps\"."}};
    return cmd;
}

std::shared_ptr<CommandUsage> unlink(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Destructive;
    cmd->aliases = {"unlink"};
    cmd->description = "Unlink a server: its key is refused from now on, its connections close, and it is told if it "
                       "is connected. Linking it again needs a new pairing.";
    cmd->positionals = {peerPos};
    cmd->examples = {{"vh peer unlink 1", "Unlink server 1."}};
    return cmd;
}

std::shared_ptr<CommandUsage> policyShow(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Read;
    cmd->aliases = {"show", "get", "info"};
    cmd->description = "Show a linked server's default vault role here: the role it holds on every vault mirrored with "
                       "it, unless the vault assigns it another (`vh vault role assign <vault> <role> --peer <server>`). "
                       "Needs vault.roles.view on every vault (super admins hold it).";
    cmd->positionals = {peerPos};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh peer policy show 1", "Linked server 1's default vault role."}};
    return cmd;
}

std::shared_ptr<CommandUsage> policySet(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->effect = CommandEffect::Write;
    cmd->aliases = {"set"};
    cmd->description = "Set a linked server's default vault role here (a vault role's name or id), or `none`. It is the "
                       "ceiling on what that server may submit for every vault mirrored with it (nothing sends or "
                       "enforces it yet). Needs vault.roles.assign on every vault (super admins hold it); audited.";
    cmd->positionals = {peerPos, Positional::Alias("role", "A vault role's name or id, or none", "role",
                                                   contract::gen::constant("reader"))};
    cmd->examples = {{"vh peer policy set 1 contributor", "Linked server 1 holds 'contributor' on vaults it mirrors."},
                     {"vh peer policy set vps none", "No default: only vaults that assign it a role grant it one."}};
    return cmd;
}

std::shared_ptr<CommandUsage> policy(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = build(parent);
    cmd->aliases = {"policy"};
    cmd->description = "A linked server's default vault role on this server: the role it "
                       "holds on every vault mirrored with it; a vault's own assignment for it overrides it, "
                       "implicit_deny meaning no access.";
    auto account = build(cmd->weak_from_this());
    account->effect = CommandEffect::Write;
    account->aliases = {"account-set"};
    account->description = "Approve or revoke an account's vault role on a mirror. Run this command on the vault's core.";
    account->positionals = {peerPos, Positional::Alias("vault", "Core vault ID", "vault", contract::gen::constant("1")),
                            Positional::Alias("account", "Mirror account ID", "account", contract::gen::constant("5")),
                            Positional::Alias("created", "Mirror account creation timestamp (UTC ISO 8601 or Unix seconds)",
                                              "created", contract::gen::constant("2026-01-01T00:00:00Z")),
                            Positional::Alias("role", "Vault role name or ID, or none to revoke",
                                              "role", contract::gen::constant("contributor"))};
    account->examples = {{"vh peer policy account-set mirror 1 5 2026-01-01T00:00:00Z contributor",
                          "Approve the account on vault 1 under the mirror's existing ceiling."}};
    cmd->subcommands = {policyShow(cmd->weak_from_this()), policySet(cmd->weak_from_this()), std::move(account)};
    cmd->examples = {{"vh peer policy show 1", "Show it."}, {"vh peer policy set 1 reader", "Set it."}};
    return cmd;
}

}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "Linked Server Commands";
    auto root = build(parent);
    root->aliases = {"peer"};
    root->pluralAliasImpliesList = true;
    root->description = "Link this server with other Vaulthalla servers. A linked server is its own kind of principal: it never acts as a user.";
    root->subcommands = {pair(root->weak_from_this()),   pending(root->weak_from_this()), approve(root->weak_from_this()),
                         deny(root->weak_from_this()),   link(root->weak_from_this()),    list(root->weak_from_this()),
                         info(root->weak_from_this()),   rename(root->weak_from_this()), introduce(root->weak_from_this()), proxyMirror(root->weak_from_this()),
                         publisherKey(root->weak_from_this()), unlink(root->weak_from_this()),
                         policy(root->weak_from_this())};
    root->examples = {
        {"vh peer pair", "On one server: open a window for the other."},
        {"vh peer link <address>", "On the other: link with it, then compare the codes."},
        {"vh peer list", "Linked servers and their health."},
    };
    book->root = root;
    return book;
}

}
