// The CLI rejects undeclared options (they used to be silently discarded). Options are declared by the usage
// definitions, so the definitions must cover what the commands read and what the help documents.

#include "CommandUsage.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/shell/ClientInput.hpp"
#include "UsageManager.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/types.hpp"
#include "protocols/shell/commands/all.hpp"
#include "runtime/Deps.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace vh::test_cli_options {

std::shared_ptr<protocols::shell::Router> fullRouter() {
    if (!runtime::Deps::get().shellUsageManager)
        runtime::Deps::get().shellUsageManager = std::make_shared<protocols::shell::UsageManager>();
    auto router = std::make_shared<protocols::shell::Router>();
    protocols::shell::commands::registerAllCommands(router);
    return router;
}

TEST(CliOptions, EveryDocumentedExamplePassesOptionValidation) {
    const auto router = fullRouter();
    const auto root = runtime::Deps::get().shellUsageManager->root();
    ASSERT_TRUE(root);

    std::size_t checked = 0;
    std::function<void(const std::shared_ptr<protocols::shell::CommandUsage>&)> walk =
        [&](const std::shared_ptr<protocols::shell::CommandUsage>& node) {
            for (const auto& example : node->examples) {
                auto line = example.cmd;
                if (line.starts_with("sudo ")) line = line.substr(5);
                if (line.starts_with("vh ")) line = line.substr(3);
                else if (line == "vh") continue;
                ++checked;
                const auto err = router->optionError(line);
                EXPECT_FALSE(err.has_value()) << "documented example rejected: vh " << line << "\n  " << err.value_or("");
            }
            for (const auto& child : node->subcommands) walk(child);
        };
    walk(root);
    EXPECT_GT(checked, 100u) << "expected the usage tree's examples";
}

// A vault name is only unique per owner, so a command that takes "name or ID of the vault" must declare --owner: without
// it the name form can never work, whatever its help says.
TEST(CliOptions, EveryCommandTakingAVaultNameDeclaresOwner) {
    fullRouter();
    const auto root = runtime::Deps::get().shellUsageManager->root();
    ASSERT_TRUE(root);

    std::size_t checked = 0;
    std::function<void(const std::shared_ptr<protocols::shell::CommandUsage>&, const std::string&)> walk =
        [&](const std::shared_ptr<protocols::shell::CommandUsage>& node, const std::string& parent) {
            const auto path = node->aliases.empty() ? parent : parent + " " + node->aliases.front();
            for (const auto& positional : node->positionals) {
                if (positional.label != "vault" || !std::ranges::contains(positional.aliases, "name")) continue;
                ++checked;
                EXPECT_TRUE(node->resolveOptional("owner") || node->resolveRequired("owner"))
                    << "takes a vault name but no --owner:" << path;
            }
            for (const auto& child : node->subcommands) walk(child, path);
        };
    walk(root, "");
    EXPECT_GT(checked, 20u) << "expected the usage tree's vault commands";
}

TEST(CliOptions, UndeclaredOptionsAreRejectedNotIgnored) {
    const auto router = fullRouter();
    EXPECT_TRUE(router->optionError("group create devs --description x").has_value()) << "--desc is the declared spelling";
    EXPECT_FALSE(router->optionError("group create devs --desc x").has_value());
    EXPECT_TRUE(router->optionError("vault list --no-such-flag").has_value());
    EXPECT_TRUE(router->optionError("user create bob --role admin --typo").has_value());
    // Help is accepted everywhere; declared permission-flag families stay open for the command to validate.
    EXPECT_FALSE(router->optionError("group create --help").has_value());
    // `vh health` alone lists, so it takes list's --json (it was refused there).
    EXPECT_FALSE(router->optionError("health --json").has_value());
    EXPECT_FALSE(router->optionError("health list --json").has_value());
    EXPECT_FALSE(router->optionError("role admin create r --allow-users-view").has_value());
    EXPECT_TRUE(router->optionError("role admin info r --allow-users-view").has_value()) << "info declares no permission flags";
}

// `--help` anywhere on a line prints that command's usage and runs nothing (`vh peer pair --help` opened a real pairing
// window; `vh peer link --help` ran far enough to complain about its positionals). Every command of the usage tree is
// served here by a handler that records it ran: none may, for any way of asking for help on any command.
TEST(CliOptions, HelpAnywhereOnALineShowsThatCommandsUsageAndRunsNothing) {
    (void)fullRouter();
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    const auto root = usageManager->root();
    ASSERT_TRUE(root);

    const auto router = std::make_shared<protocols::shell::Router>();
    std::vector<std::string> ran;
    for (const auto& book : root->subcommands)
        router->registerCommand(book, [&ran](const protocols::shell::CommandCall& call) {
            ran.push_back(call.name);
            return protocols::shell::CommandResult{0, "ran", ""};
        });

    rbac::identities::UserState state;
    state.name = "help_walker";
    const auto user = rbac::identities::User::detached(0, std::move(state));

    std::size_t checked = 0;
    std::function<void(const std::shared_ptr<protocols::shell::CommandUsage>&, std::vector<std::string>)> walk =
        [&](const std::shared_ptr<protocols::shell::CommandUsage>& node, std::vector<std::string> path) {
            if (node != root) {
                if (node->primary().starts_with("-")) return;
                path.push_back(node->primary());
                std::string shown;
                for (const auto& w : path) shown += (shown.empty() ? "" : " ") + w;
                // A usage registered under two books (`snapshot`, `recovery snapshot`) resolves to the other copy.
                const auto resolved = usageManager->resolve(path);
                ASSERT_TRUE(resolved) << shown;
                ASSERT_EQ(resolved->primary(), node->primary()) << shown;
                const auto expected = usageManager->renderHelp(path);
                std::string words;
                for (const auto& w : path) words += w + " ";
                std::string args;  // the command's own positionals, so help also comes after arguments
                for (std::size_t i = 0; i < node->positionals.size(); ++i) args += "arg" + std::to_string(i) + " ";
                std::vector<std::string> lines{words + "--help", words + "-h", words + args + "--help",
                                               words + args + "-h --yes", words + "--help " + args};
                // Help in the middle: the parser takes the next word as its value, which still names the subcommand.
                if (path.size() > 1) {
                    std::string rest;
                    for (std::size_t i = 1; i < path.size(); ++i) rest += " " + path[i];
                    lines.push_back(path[0] + " --help" + rest);
                }
                for (const auto& line : lines) {
                    ran.clear();
                    const auto result = router->executeLine(line, user, nullptr);
                    EXPECT_TRUE(ran.empty()) << "vh " << line << " ran its handler";
                    EXPECT_EQ(result.exit_code, 0) << "vh " << line << ": " << result.stderr_text;
                    EXPECT_EQ(result.stdout_text, expected) << "vh " << line << " shows the help of 'vh "
                                                            << words << "'";
                    ++checked;
                }
            }
            for (const auto& child : node->subcommands) walk(child, path);
        };
    walk(root, {});
    EXPECT_GT(checked, 1000u) << "expected the whole usage tree";

    // The commands that were reported, by name.
    const std::vector<std::pair<std::string, std::vector<std::string>>> reported{
        {"peer pair --help", {"peer", "pair"}}, {"peer link --help", {"peer", "link"}},
        {"peer approve --help", {"peer", "approve"}}, {"peer approve 7 -h", {"peer", "approve"}}};
    for (const auto& [line, path] : reported) {
        ran.clear();
        const auto result = router->executeLine(line, user, nullptr);
        EXPECT_TRUE(ran.empty()) << line;
        EXPECT_EQ(result.exit_code, 0) << line;
        EXPECT_EQ(result.stdout_text, usageManager->renderHelp(path)) << line;
    }
}

}

namespace vh::test_cli_options {

// Handlers dispatch subcommands with isCommandMatch(path, word), which only matches the aliases of the usage node
// `path` resolves to. A handler name the definition doesn't carry makes the subcommand unreachable (`vh vault keys`
// and `vh vault role remove` were). These are the dispatch paths the handlers use, harvested from their source.
TEST(CliOptions, EveryHandlerDispatchNameIsADefinedSubcommand) {
    (void)fullRouter();
    const auto usage = runtime::Deps::get().shellUsageManager;
    const std::vector<std::vector<std::string>> paths{
        {"api-key", "create"},
        {"api-key", "delete"},
        {"api-key", "info"},
        {"api-key", "list"},
        {"api-key", "update"},
        {"aws", "authority"},
        {"aws", "authority", "cancel"},
        {"aws", "authority", "confirm"},
        {"aws", "authority", "remove"},
        {"aws", "authority", "rotate"},
        {"aws", "authority", "show"},
        {"aws", "setup"},
        {"email", "alerting"},
        {"email", "doctor"},
        {"email", "history"},
        {"email", "provider"},
        {"email", "provider", "resend"},
        {"email", "provider", "resend", "set"},
        {"email", "provider", "ses"},
        {"email", "provider", "ses", "set"},
        {"email", "provider", "use"},
        {"email", "recipients"},
        {"email", "security"},
        {"email", "set"},
        {"email", "test"},
        {"email", "weekly"},
        {"fs", "get"},
        {"fs", "ls"},
        {"fs", "put"},
        {"group", "create"},
        {"group", "delete"},
        {"group", "info"},
        {"group", "list"},
        {"group", "update"},
        {"group", "user"},
        {"group", "user", "add"},
        {"group", "user", "list"},
        {"group", "user", "remove"},
        {"pricing", "budget"},
        {"pricing", "budget", "disable-global"},
        {"pricing", "budget", "disable-provider"},
        {"pricing", "budget", "disable-vault"},
        {"pricing", "budget", "ledger"},
        {"pricing", "budget", "list"},
        {"pricing", "budget", "set-global"},
        {"pricing", "budget", "set-provider"},
        {"pricing", "budget", "set-vault"},
        {"pricing", "budget", "status"},
        {"recovery", "costs"},
        {"recovery", "delete"},
        {"recovery", "inspect"},
        {"recovery", "list"},
        {"recovery", "plan"},
        {"recovery", "restore"},
        {"role", "admin"},
        {"role", "admin", "create"},
        {"role", "admin", "delete"},
        {"role", "admin", "info"},
        {"role", "admin", "list"},
        {"role", "admin", "update"},
        {"role", "vault"},
        {"role", "vault", "create"},
        {"role", "vault", "delete"},
        {"role", "vault", "info"},
        {"role", "vault", "list"},
        {"role", "vault", "update"},
        {"s3-gateway", "bucket"},
        {"s3-gateway", "bucket", "backfill"},
        {"s3-gateway", "bucket", "bind"},
        {"s3-gateway", "bucket", "create-local"},
        {"s3-gateway", "bucket", "create-remote-cache"},
        {"s3-gateway", "bucket", "list"},
        {"s3-gateway", "bucket", "unbind"},
        {"s3-gateway", "budget"},
        {"s3-gateway", "budget", "disable-key"},
        {"s3-gateway", "budget", "disable-key-vault"},
        {"s3-gateway", "budget", "ledger"},
        {"s3-gateway", "budget", "list"},
        {"s3-gateway", "budget", "set-key"},
        {"s3-gateway", "budget", "set-key-vault"},
        {"s3-gateway", "budget", "status"},
        {"s3-gateway", "creds"},
        {"s3-gateway", "creds", "create"},
        {"s3-gateway", "creds", "list"},
        {"s3-gateway", "creds", "revoke"},
        {"s3-gateway", "creds", "role"},
        {"s3-gateway", "creds", "role", "assign"},
        {"s3-gateway", "creds", "role", "list"},
        {"s3-gateway", "creds", "role", "override"},
        {"s3-gateway", "creds", "role", "override", "add"},
        {"s3-gateway", "creds", "role", "override", "list"},
        {"s3-gateway", "creds", "role", "override", "remove"},
        {"s3-gateway", "creds", "role", "revoke"},
        {"s3-gateway", "creds", "scope"},
        {"s3-gateway", "disable"},
        {"s3-gateway", "enable"},
        {"s3-gateway", "status"},
        {"s3-gateway", "upstream"},
        {"s3-gateway", "upstream", "create"},
        {"s3-gateway", "upstream", "delete"},
        {"s3-gateway", "upstream", "list"},
        {"s3-gateway", "upstream", "show"},
        {"s3-gateway", "upstream", "update"},
        {"sync", "resolve"},
        {"secrets", "export"},
        {"secrets", "set"},
        {"setup", "assign-admin"},
        {"setup", "change"},
        {"setup", "db"},
        {"setup", "guide"},
        {"setup", "nginx"},
        {"setup", "remote-db"},
        {"snapshot", "create"},
        {"snapshot", "delete"},
        {"snapshot", "list"},
        {"teardown", "db"},
        {"teardown", "nginx"},
        {"upstream", "admin"},
        {"upstream", "admin", "enable"},
        {"upstream", "admin", "disable"},
        {"upstream", "admin", "status"},
        {"upstream", "adopt-check"},
        {"upstream", "audit"},
        {"upstream", "buckets"},
        {"upstream", "cleanup"},
        {"upstream", "detach"},
        {"upstream", "events"},
        {"upstream", "events", "disable"},
        {"upstream", "events", "enable"},
        {"upstream", "events", "repair"},
        {"upstream", "events", "status"},
        {"upstream", "inspect"},
        {"upstream", "lifecycle"},
        {"upstream", "protect"},
        {"upstream", "unprotect"},
        {"user", "create"},
        {"user", "delete"},
        {"user", "info"},
        {"user", "list"},
        {"user", "ls"},
        {"user", "update"},
        {"vault", "create"},
        {"vault", "delete"},
        {"vault", "deleted"},
        {"vault", "info"},
        {"vault", "keys"},
        {"vault", "keys", "export"},
        {"vault", "keys", "inspect"},
        {"vault", "keys", "rotate"},
        {"vault", "list"},
        {"vault", "read-grant"},
        {"vault", "read-grant", "issue"},
        {"vault", "read-grant", "list"},
        {"vault", "read-grant", "recipient"},
        {"vault", "read-grant", "recipient", "add"},
        {"vault", "read-grant", "recipient", "list"},
        {"vault", "read-grant", "recipient", "remove"},
        {"vault", "read-grant", "revoke"},
        {"vault", "read-grant", "show"},
        {"vault", "recovery"},
        {"vault", "recovery", "disclosure"},
        {"vault", "recovery", "set"},
        {"vault", "recovery", "status"},
        {"vault", "recovery", "suspend"},
        {"vault", "restore"},
        {"vault", "role"},
        {"vault", "role", "assign"},
        {"vault", "role", "list"},
        {"vault", "role", "override"},
        {"vault", "role", "override", "add"},
        {"vault", "role", "override", "list"},
        {"vault", "role", "override", "remove"},
        {"vault", "role", "override", "update"},
        {"vault", "role", "remove"},
        {"vault", "sync"},
        {"vault", "sync", "dry-run"},
        {"vault", "sync", "dryrun"},
        {"vault", "sync", "events"},
        {"vault", "sync", "info"},
        {"vault", "sync", "inventory"},
        {"vault", "sync", "plan"},
        {"vault", "sync", "reconcile"},
        {"vault", "sync", "update"},
        {"vault", "update"}
    };
    for (const auto& path : paths) {
        const auto node = usage->resolve(path);
        ASSERT_TRUE(node) << path.front();
        std::string joined;
        for (const auto& p : path) joined += p + " ";
        EXPECT_TRUE(std::ranges::find(node->aliases, path.back()) != node->aliases.end())
            << "'vh " << joined << "' is dispatched by a handler but not defined (resolves to '" << node->primary() << "')";
    }
}

}

namespace vh::test_cli_options {

// `vh vault read-grant recipient add --key-file <path|->`: the public key is read by vh and attached, never opened by
// the daemon; --keyserver needs nothing from the client.
TEST(CliOptions, AReadGrantRecipientKeyFileIsReadByTheClient) {
    namespace ci = protocols::shell::client_input;
    const auto file = ci::plan({"vault", "read-grant", "recipient", "add", "--fingerprint", "A6A1", "--key-file", "k.asc"});
    EXPECT_TRUE(file.active);
    EXPECT_EQ(file.path, "k.asc");
    EXPECT_TRUE(file.error.empty());
    const auto stdinPlan = ci::plan({"vault", "read-grant", "recipient", "pin", "--key-file", "-"});
    EXPECT_TRUE(stdinPlan.active);
    EXPECT_EQ(stdinPlan.path, "-");
    EXPECT_FALSE(ci::plan({"vault", "read-grant", "recipient", "add", "--keyserver", "https://k.example"}).active);
    EXPECT_FALSE(ci::plan({"vault", "read-grant", "issue", "12", "--recipient", "A6A1"}).active);
    EXPECT_FALSE(ci::plan({"vault", "read-grant", "recipient", "add", "--key-file"}).error.empty()) << "a file name is required";
}

}
