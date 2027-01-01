// How a command gets a secret (protocols/shell/util/secretInput.hpp), and what the client offers it (ClientInput.hpp): `--yes` answers
// confirmations only, and nobody has to give a secret as an argument.

#include "../helpers/terminal.hpp"

#include "ops/Error.hpp"
#include "protocols/shell/ClientInput.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/secretInput.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace vh::test_secret_input {

namespace shell = protocols::shell;
namespace secret_input = shell::secret_input;
using shell::client_input::Questions;
using test::terminal::At;
using test::terminal::run;

TEST(SecretInput, YesAnswersConfirmationsOnly) {
    const auto rule = [](const std::vector<std::string>& more, const bool terminal, const bool off = false) {
        std::vector<std::string> argv{"email", "provider", "resend", "set"};
        argv.insert(argv.end(), more.begin(), more.end());
        const auto q = shell::client_input::questions(argv, terminal, off);
        return std::string(q.interactive ? "asks, " : "asks nothing, ") + std::string(q.secrets);
    };
    EXPECT_EQ(rule({}, true), "asks, terminal");
    EXPECT_EQ(rule({"--yes"}, true), "asks nothing, terminal");
    EXPECT_EQ(rule({"--non-interactive"}, true), "asks nothing, none");
    EXPECT_EQ(rule({"--yes", "--non-interactive"}, true), "asks nothing, none");
    EXPECT_EQ(rule({}, true, true), "asks nothing, none") << "VAULTHALLA_NONINTERACTIVE";
    for (const auto& more : std::vector<std::vector<std::string>>{{}, {"--yes"}, {"--non-interactive"}}) {
        EXPECT_EQ(rule(more, false), "asks nothing, stdin");
        EXPECT_EQ(rule(more, false, true), "asks nothing, stdin");
    }
}

shell::CommandResult store(const shell::CommandCall& call) {
    try {
        const auto key = secret_input::ask(call, "the key", "Key:", "thing set");
        return shell::ok((secret_input::typed(call) ? "typed " : "read ") + std::to_string(key.size()));
    } catch (const ops::Error& e) {
        return shell::invalid(e.what());
    }
}

TEST(SecretInput, ItIsAskedForWhereverItCanBeGiven) {
    for (const auto& [at, says] : std::vector<std::pair<At, std::string>>{
             {At::Terminal, "typed 7"}, {At::TerminalWithoutQuestions, "typed 7"}, {At::Pipe, "read 7"}}) {
        const auto seen = run(store, {.name = "thing"}, {"hunter2"}, at);
        ASSERT_TRUE(seen.result);
        EXPECT_EQ(seen.result->stdout_text, says);
        EXPECT_EQ(seen.text.find("hunter2"), std::string::npos) << "never shown";
    }
    const auto nothing = run(store, {.name = "thing"}, {""}, At::Pipe);
    ASSERT_TRUE(nothing.result);
    EXPECT_EQ(nothing.result->stderr_text, "standard input had no line with the key; nothing was changed");
}

TEST(SecretInput, AsAnArgumentItIsRefusedAndNotRepeated) {
    const auto refusal = [](std::vector<shell::FlagKV> options) -> std::string {
        try {
            secret_input::refuseValue({.name = "thing", .options = std::move(options)}, "secret", "the key", "thing set --secret");
        } catch (const ops::Invalid& e) {
            return e.what();
        }
        return "";
    };
    EXPECT_EQ(refusal({}), "");
    EXPECT_EQ(refusal({{"secret", std::nullopt}, {"access", "AKIA"}}), "");
    const std::string says = "--secret takes no value, since the shell history and the process list would show it: type the key when it is "
                             "asked for, or give it on standard input: vh thing set --secret < file";
    EXPECT_EQ(refusal({{"secret", "hunter2"}}), says);
    EXPECT_EQ(refusal({{"secret", ""}}), says) << "--secret=";
}

TEST(SecretInput, WhereItCantBeGivenTheCommandSaysHow) {
    EXPECT_EQ(store({.name = "thing"}).stderr_text, "type the key in a terminal, or give it on standard input: vh thing set < file");
    const auto agent = run([](const auto& call) { const shell::AgentCallScope scope; return store(call); }, {.name = "thing"}, {"hunter2"});
    ASSERT_TRUE(agent.result);
    EXPECT_EQ(agent.asked, 0u);
    EXPECT_EQ(agent.result->stderr_text, "an agent can't give the key; run vh thing set yourself");
}

}
