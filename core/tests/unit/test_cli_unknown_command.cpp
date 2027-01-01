// A mistyped command is told in a line: what was unknown, what is near it, and where the help is. The help itself used to bury it.

#include "../helpers/identities.hpp"

#include "UsageManager.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/types.hpp"
#include "rbac/role/Admin.hpp"
#include "runtime/Deps.hpp"

#include <gtest/gtest.h>

#include <memory>
#include <string>

namespace vh::test_cli_unknown_command {

class UnknownCommand : public ::testing::Test {
protected:
    static protocols::shell::CommandResult run(const std::string& line) {
        if (!runtime::Deps::get().shellUsageManager)
            runtime::Deps::get().shellUsageManager = std::make_shared<protocols::shell::UsageManager>();
        const auto router = std::make_shared<protocols::shell::Router>();
        protocols::shell::commands::registerAllCommands(router);
        const auto user = test::identities::detachedUser(9301, "cooper", std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()));
        const auto result = router->executeLine(line, user, nullptr);
        EXPECT_EQ(result.exit_code, 2) << line;
        EXPECT_EQ(result.stdout_text, "") << "the help buries what was wrong: " << line;
        return result;
    }
};

TEST_F(UnknownCommand, SaysWhatWasUnknownAndWhatIsNear) {
    EXPECT_EQ(run("fs lst").stderr_text, "vh fs: unknown subcommand 'lst'. Did you mean ls? See: vh fs --help");
    EXPECT_EQ(run("health evnts").stderr_text, "vh health: unknown subcommand 'evnts'. Did you mean events? See: vh health --help");
}

TEST_F(UnknownCommand, ListsWhatThereIsWhenNothingIsNear) {
    const auto said = run("health frobnicate").stderr_text;
    EXPECT_EQ(said, "vh health: unknown subcommand 'frobnicate'. There are list, events, ack, silence and unsilence. See: vh health --help");
}

TEST_F(UnknownCommand, IsTheSameBelowAGroupAndForACommand) {
    EXPECT_TRUE(run("fs tier sett 3 /").stderr_text.starts_with("vh fs tier: unknown subcommand 'sett'. Did you mean set?"));
    EXPECT_TRUE(run("vault sync rns 3").stderr_text.starts_with("vh vault sync: unknown subcommand 'rns'. Did you mean "));
    EXPECT_TRUE(run("s3-gateway creds scope 3 sett").stderr_text.starts_with("vh s3-gateway creds scope: unknown subcommand 'sett'."));
    EXPECT_EQ(run("helth").stderr_text, "vh: unknown command 'helth'. Did you mean health? See: vh --help");
    EXPECT_EQ(run("frobnicate").stderr_text, "vh: unknown command 'frobnicate'. See: vh --help");
    EXPECT_NE(run("sync now").stderr_text.find("'vh vault sync'"), std::string::npos);
}

}
