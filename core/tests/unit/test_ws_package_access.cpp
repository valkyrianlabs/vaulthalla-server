// Who runs the commands of packages in the ws layer (design/sharing/packages.md), DB-free: package.public.* on a socket
// nobody is signed in on, every other package.* only for people who are, and the rate limits of the recipient's page.
#include "Contract.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "peer/Peer.hpp"
#include "protocols/ws/LogRedaction.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/ShareRateLimit.hpp"
#include "rbac/identities/User.hpp"
#include "share/Principal.hpp"
#include "share/Token.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <map>
#include <memory>
#include <string>

namespace vh::test_ws_package_access {

using protocols::ws::Router;
using protocols::ws::Session;
using Decision = Router::CommandAuthDecision;

std::shared_ptr<Session> anonymous() {
    auto session = std::make_shared<Session>(std::make_shared<Router>());
    session->ipAddress = "127.0.0.1";
    return session;
}

TEST(WsPackageAccess, TheRecipientsPageNeedsNobodySignedInAndNothingElseIsOpenToIt) {
    auto console = anonymous();
    console->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
    rbac::identities::UserState state;
    state.name = "package-sender";
    console->setAuthenticatedUser(rbac::identities::User::detached(7, std::move(state)));
    auto share = anonymous();
    auto principal = std::make_shared<vh::share::Principal>();
    principal->share_id = "00000000-0000-4000-8000-000000000011";
    principal->share_session_id = "00000000-0000-4000-8000-000000000012";
    principal->vault_id = 42;
    principal->root_path = "/";
    share->setSharePrincipal(principal, "vhss_ready");
    const auto peer = Session::peerForTesting(std::make_shared<vh::peer::Principal>());

    std::size_t open = 0, signedIn = 0;
    for (const auto& usage : contract::ws::commands()) {
        const auto& command = usage.command;
        if (!command.starts_with("package.")) continue;
        const bool visitor = command.starts_with("package.public.");
        visitor ? ++open : ++signedIn;
        EXPECT_EQ(Router::isPackageVisitorCommand(command), visitor) << command;
        EXPECT_EQ(usage.auth == "public", visitor) << command;
        EXPECT_EQ(Router::classifyCommand(command, *anonymous()), visitor ? Decision::Allow : Decision::Deny) << command;
        EXPECT_EQ(Router::classifyCommand(command, *share), visitor ? Decision::Allow : Decision::Deny) << command;
        EXPECT_EQ(Router::classifyCommand(command, *console), visitor ? Decision::Deny : Decision::RequireHumanAuth) << command;
        EXPECT_NE(Router::classifyCommand(command, *peer), Decision::Allow) << command;
    }
    EXPECT_EQ(open, 3u);
    EXPECT_EQ(signedIn, 11u);
}

TEST(WsPackageAccess, GuessingIsLimitedPerAddressAndLink) {
    vh::share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x57));  // needs no database for its tokens
    protocols::ws::ShareRateLimit limit;
    const auto session = anonymous();
    const auto now = protocols::ws::ShareRateLimit::Clock::now();
    const auto allowed = [&](const std::string& command, const std::string& token) {
        return limit.check(command, {{"payload", {{"token", token}, {"code", "123456"}}}}, *session, now).allowed;
    };
    const auto one = vh::share::Token::generate(vh::share::TokenKind::PublicShare).raw;
    const auto two = vh::share::Token::generate(vh::share::TokenKind::PublicShare).raw;
    for (const auto& [command, times] : std::map<std::string, int>{
             {"package.public.open", 30}, {"package.public.code", 5}, {"package.public.confirm", 8}}) {
        for (int i = 0; i < times; ++i) EXPECT_TRUE(allowed(command, one)) << command << " " << i;
        EXPECT_FALSE(allowed(command, one)) << command;
        EXPECT_TRUE(allowed(command, two)) << command;
        EXPECT_TRUE(protocols::ws::ShareRateLimit::isLimitedCommand(command)) << command;
    }
    vh::share::Token::clearPepperForTesting();
}

TEST(WsPackageAccess, ItsSecretsStayOutOfTheLog) {
    for (const auto* key : {"token", "session_token", "code"}) EXPECT_TRUE(protocols::ws::isSensitiveLogKey(key)) << key;
}

}
