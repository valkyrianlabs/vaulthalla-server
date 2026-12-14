// Lockbox's access rules in the ws layer (design/core/lockbox.md "Commands", property 7), DB-free: the /ws/lockbox
// socket runs its two commands and nothing else; no other session runs them; management runs only in signed-in
// console and paired (unscoped, direct) device sessions, never a share session or an agent (scoped device, MCP); and
// the public commands' rate limits key on the forwarded client and the token's lookup id.
#include "Contract.hpp"
#include "Mcp.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/session/Manager.hpp"
#include "device/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "lockbox/Token.hpp"
#include "peer/Peer.hpp"
#include "protocols/ws/ConnectionLifecycleManager.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/ShareRateLimit.hpp"
#include "share/Principal.hpp"
#include "runtime/Deps.hpp"
#include "share/Token.hpp"
#include "stats/model/ConnectionStats.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <string>
#include <variant>
#include <vector>

namespace vh::test_ws_lockbox_access {

using protocols::ws::Router;
using protocols::ws::Session;
using Decision = Router::CommandAuthDecision;

const std::vector<std::string>& managementCommands() {
    static const std::vector<std::string> commands{"lockbox.create",  "lockbox.list",   "lockbox.get",
                                                   "lockbox.collect", "lockbox.purge",  "lockbox.revoke",
                                                   "lockbox.delete"};
    return commands;
}

const std::vector<std::string>& publicCommands() {
    static const std::vector<std::string> commands{"lockbox.public.open", "lockbox.public.submit"};
    return commands;
}

std::shared_ptr<rbac::identities::User> user(const uint32_t id = 7) {
    rbac::identities::UserState state;
    state.name = "lockbox-owner";
    return rbac::identities::User::detached(id, std::move(state));
}

std::shared_ptr<Session> anonymousSession() {
    auto s = std::make_shared<Session>(std::make_shared<Router>());
    s->ipAddress = "127.0.0.1";
    return s;
}

std::shared_ptr<Session> consoleSession() {
    auto s = anonymousSession();
    s->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
    s->setAuthenticatedUser(user());
    return s;
}

std::shared_ptr<device::Peer> devicePeer(const std::string& scope = "destructive", const bool relayed = false) {
    auto peer = std::make_shared<device::Peer>();
    peer->spkiHex = std::string(64, 'a');
    peer->address = "10.0.0.20";
    peer->deviceRowId = 41;
    peer->scope = scope;
    peer->relayed = relayed;
    return peer;
}

std::shared_ptr<Session> deviceSession(const std::string& scope = "destructive", const bool relayed = false) {
    return Session::devicePrincipal(devicePeer(scope, relayed), user(), {});
}

std::shared_ptr<share::Principal> sharePrincipal() {
    auto p = std::make_shared<share::Principal>();
    p->share_id = "00000000-0000-4000-8000-000000000011";
    p->share_session_id = "00000000-0000-4000-8000-000000000012";
    p->vault_id = 42;
    p->root_path = "/";
    return p;
}

// Device sessions register with the session manager: a fresh one per test, the process's restored after.
class WsLockboxAccess : public ::testing::Test {
protected:
    std::shared_ptr<auth::session::Manager> previous;
    void SetUp() override {
        previous = runtime::Deps::get().sessionManager;
        runtime::Deps::get().sessionManager = std::make_shared<auth::session::Manager>();
    }
    void TearDown() override {
        (void)runtime::Deps::releaseSessions();
        runtime::Deps::get().sessionManager = previous;
    }
};

TEST(WsLockboxAccessTarget, TheLockboxHandshakeTargetIsExact) {
    EXPECT_TRUE(Session::isLockboxHandshakeTarget("/ws/lockbox"));
    EXPECT_TRUE(Session::isLockboxHandshakeTarget("/ws/lockbox?v=1"));
    EXPECT_FALSE(Session::isLockboxHandshakeTarget("/ws/lockboxes"));
    EXPECT_FALSE(Session::isLockboxHandshakeTarget("/ws/lockbox/x"));
    EXPECT_FALSE(Session::isLockboxHandshakeTarget("/ws"));
    EXPECT_FALSE(Session::isLockboxHandshakeTarget("/ws/share"));
}

// It has no refresh token by design: the sweeper times it out like any unauthenticated socket, never as an invalid
// token on its first sweep; the connection stats name it on its own (not "unauthenticated").
TEST(WsLockboxAccessTarget, TheSweeperTimesTheLockboxSocketOutLikeAnyAnonymousOne) {
    using Lifecycle = protocols::ws::ConnectionLifecycleManager;
    const auto s = Session::lockboxPublicForTesting("203.0.113.9");
    const auto opened = s->connectionOpenedAt;
    EXPECT_EQ(Lifecycle::verdict(*s, opened + std::chrono::seconds(5), std::chrono::seconds(60)),
              Lifecycle::SweepVerdict::Keep);
    EXPECT_EQ(Lifecycle::verdict(*s, opened + std::chrono::seconds(61), std::chrono::seconds(60)),
              Lifecycle::SweepVerdict::UnauthenticatedTimeout);
    EXPECT_EQ(stats::model::sessionModeName(protocols::ws::SessionMode::LockboxPublic), "lockbox_public");
}

TEST_F(WsLockboxAccess, TheLockboxSocketRunsItsTwoCommandsAndNothingElse) {
    const auto s = Session::lockboxPublicForTesting("203.0.113.9");
    ASSERT_TRUE(s->isLockboxPublic());
    EXPECT_FALSE(s->user);
    for (const auto& c : publicCommands()) EXPECT_EQ(Decision::Allow, Router::classifyCommand(c, *s)) << c;
    for (const auto& c : managementCommands()) EXPECT_EQ(Decision::Deny, Router::classifyCommand(c, *s)) << c;
    // Not even the session lifecycle, the handshake or the share bootstrap: every other registered command is refused.
    for (const auto& c : contract::ws::commands()) {
        if (std::ranges::find(publicCommands(), c.command) != publicCommands().end()) continue;
        EXPECT_EQ(Decision::Deny, Router::classifyCommand(c.command, *s)) << c.command;
    }
    EXPECT_EQ(Decision::Deny, Router::classifyCommand("no.such.command", *s));
}

TEST_F(WsLockboxAccess, NoOtherSessionRunsThePublicCommands) {
    auto pending = anonymousSession();
    pending->setPendingShareSession("00000000-0000-4000-8000-000000000010", "vhss_pending");
    auto share = anonymousSession();
    share->setSharePrincipal(sharePrincipal(), "vhss_ready");
    const auto peer = Session::peerForTesting(std::make_shared<vh::peer::Principal>());

    const std::vector<std::pair<std::string, std::shared_ptr<Session>>> sessions{
        {"anonymous /ws", anonymousSession()}, {"console", consoleSession()}, {"device", deviceSession()},
        {"share pending", pending},            {"share", share},              {"peer", peer}};
    for (const auto& [name, s] : sessions)
        for (const auto& c : publicCommands())
            EXPECT_NE(Decision::Allow, Router::classifyCommand(c, *s)) << name << " " << c;
}

TEST_F(WsLockboxAccess, ManagementIsForSignedInConsoleAndDeviceSessionsOnly) {
    const auto console = consoleSession();
    const auto device = deviceSession();
    auto pending = anonymousSession();
    pending->setPendingShareSession("00000000-0000-4000-8000-000000000010", "vhss_pending");
    auto share = anonymousSession();
    share->setSharePrincipal(sharePrincipal(), "vhss_ready");
    for (const auto& c : managementCommands()) {
        EXPECT_EQ(Decision::RequireHumanAuth, Router::classifyCommand(c, *console)) << c;
        EXPECT_EQ(Decision::Allow, Router::classifyCommand(c, *device)) << c;
        EXPECT_EQ(Decision::Deny, Router::classifyCommand(c, *anonymousSession())) << c;
        EXPECT_EQ(Decision::Deny, Router::classifyCommand(c, *pending)) << c;
        EXPECT_EQ(Decision::Deny, Router::classifyCommand(c, *share)) << c;
    }
}

// Agents: a scoped device (an AI app's pairing or a remote connector's grant) never reaches lockbox.*, whatever its
// scope, and neither does a relayed (read-only) browser.
TEST_F(WsLockboxAccess, AgentsAndRelayedDevicesNeverReachTheFamily) {
    for (const auto* scope : {"read", "write"}) {
        const auto agent = deviceSession(scope);
        for (const auto& c : managementCommands())
            EXPECT_EQ(Decision::DenyScope, Router::classifyCommand(c, *agent)) << scope << " " << c;
    }
    const auto relayed = deviceSession("destructive", true);
    for (const auto& c : managementCommands())
        EXPECT_EQ(Decision::DenyReadOnly, Router::classifyCommand(c, *relayed)) << c;
    // Every lockbox command in the book is one no scope can run.
    std::size_t lockboxCommands = 0;
    for (const auto& c : contract::ws::commands()) {
        if (!c.command.starts_with("lockbox.")) continue;
        ++lockboxCommands;
        EXPECT_TRUE(Router::isLockboxCommand(c.command)) << c.command;
        EXPECT_TRUE(Router::isScopedDeviceForbidden(c.command)) << c.command;
        EXPECT_FALSE(Router::scopedDeviceMayRun(c.command, "destructive")) << c.command;
    }
    EXPECT_EQ(lockboxCommands, managementCommands().size() + publicCommands().size());
}

// The MCP catalog (the local `vh mcp`, a paired device's /mcp and remote connectors) offers nothing of the family:
// no CLI leaf, no typed tool, and the family stays excluded even if a CLI or a CLI-bound operation is added later.
TEST_F(WsLockboxAccess, TheMcpCatalogNeverOffersTheFamily) {
    const mcp::Catalog catalog;
    for (const auto& leaf : catalog.leaves())
        EXPECT_FALSE(leaf.command.starts_with("lockbox") && !leaf.excluded) << leaf.command;
    for (const auto& tool : catalog.tools()) {
        const auto name = tool.at("name").get<std::string>();
        EXPECT_FALSE(name.starts_with("lockbox")) << name;
    }
    EXPECT_FALSE(catalog.hasTool("lockbox_create"));
    EXPECT_FALSE(catalog.hasTool("lockbox_collect"));

    const auto& families = mcp::familyExclusions();
    EXPECT_TRUE(std::ranges::any_of(families, [](const mcp::Exclusion& ex) {
        return ex.path == std::vector<std::string>{"lockbox"} && !ex.reason.empty();
    }));

    // vh_run / vh_read refuse a lockbox command line before anything runs.
    const auto refused = catalog.prepare("vh_run", nlohmann::json{{"command", "lockbox list"}});
    ASSERT_TRUE(std::holds_alternative<nlohmann::json>(refused));
    EXPECT_TRUE(std::get<nlohmann::json>(refused).value("isError", false));

    std::size_t ops = 0;
    for (const auto& op : contract::operations()) {
        if (!op.id.starts_with("lockbox.")) continue;
        ++ops;
        EXPECT_FALSE(op.cli) << op.id << ": a CLI binding would make it an MCP tool";
        ASSERT_TRUE(op.ws) << op.id;
    }
    EXPECT_EQ(ops, managementCommands().size() + publicCommands().size());
}

class WsLockboxRateLimit : public ::testing::Test {
protected:
    protocols::ws::ShareRateLimit limiter;
    protocols::ws::ShareRateLimit::Clock::time_point t0 = protocols::ws::ShareRateLimit::Clock::now();

    void SetUp() override { share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x6c)); }
    void TearDown() override { share::Token::clearPepperForTesting(); }

    static nlohmann::json frame(const std::string& command, const std::string& token) {
        return {{"command", command}, {"payload", {{"token", token}, {"envelope", "TEJYMQ=="}}}};
    }

    // How many of `n` requests in one instant pass.
    int passes(const std::string& command, const std::string& token, const Session& s, const int n) {
        int ok = 0;
        for (int i = 0; i < n; ++i) ok += limiter.check(command, frame(command, token), s, t0).allowed ? 1 : 0;
        return ok;
    }
};

TEST_F(WsLockboxRateLimit, OpenAndSubmitFollowTheSpec) {
    EXPECT_TRUE(protocols::ws::ShareRateLimit::isLimitedCommand("lockbox.public.open"));
    EXPECT_TRUE(protocols::ws::ShareRateLimit::isLimitedCommand("lockbox.public.submit"));
    const auto token = lockbox::issueToken().raw;
    const auto s = Session::lockboxPublicForTesting("203.0.113.9");
    EXPECT_EQ(passes("lockbox.public.open", token, *s, 25), 20);
    EXPECT_EQ(passes("lockbox.public.submit", token, *s, 10), 6);
    // The windows: open 5 minutes, submit 15.
    EXPECT_TRUE(limiter.check("lockbox.public.open", frame("lockbox.public.open", token), *s,
                              t0 + std::chrono::minutes(5) + std::chrono::seconds(1)).allowed);
    EXPECT_FALSE(limiter.check("lockbox.public.submit", frame("lockbox.public.submit", token), *s,
                               t0 + std::chrono::minutes(10)).allowed);
    EXPECT_TRUE(limiter.check("lockbox.public.submit", frame("lockbox.public.submit", token), *s,
                              t0 + std::chrono::minutes(15) + std::chrono::seconds(1)).allowed);
}

TEST_F(WsLockboxRateLimit, KeysAreTheForwardedClientAndTheTokensLookupId) {
    const auto a = lockbox::issueToken().raw;
    const auto b = lockbox::issueToken().raw;
    // Two clients behind the same proxy (both peers are 127.0.0.1): their own buckets.
    const auto first = Session::lockboxPublicForTesting("203.0.113.9", "127.0.0.1");
    const auto second = Session::lockboxPublicForTesting("198.51.100.4", "127.0.0.1");
    EXPECT_EQ(passes("lockbox.public.submit", a, *first, 6), 6);
    EXPECT_EQ(passes("lockbox.public.submit", a, *first, 1), 0);
    EXPECT_EQ(passes("lockbox.public.submit", a, *second, 6), 6) << "keyed on the forwarded client, not the proxy";
    // Another token from the same client: its own bucket.
    EXPECT_EQ(passes("lockbox.public.submit", b, *first, 6), 6);
    // The same token's lookup id with a different (wrong) secret is the same bucket: no fresh budget by guessing.
    const auto guessed = a.substr(0, a.size() - 1) + (a.back() == 'a' ? "b" : "a");
    EXPECT_EQ(passes("lockbox.public.submit", guessed, *first, 1), 0);
    // Garbage shares one bucket per client.
    EXPECT_EQ(passes("lockbox.public.open", "garbage-1", *second, 20), 20);
    EXPECT_EQ(passes("lockbox.public.open", "garbage-2", *second, 1), 0);
}

}
