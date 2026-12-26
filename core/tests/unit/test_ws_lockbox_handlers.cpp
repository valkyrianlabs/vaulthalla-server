// Lockbox through the ws layer (design/core/lockbox.md "Commands", "Openers", "Audit"), DB-free over the in-memory
// fakes: the handlers name the caller from the session (device opener rules on a device session, console rules on a
// console session), refuse every session that isn't theirs, record the forwarded client as the submitter, answer
// Manager's refusal codes; the router runs the public pair end to end on a /ws/lockbox socket; lockbox.changed reaches
// the owner's device and console sessions (and nobody else); and the audit entries carry what the spec asks.
#include "../helpers/lockbox_fakes.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/session/Manager.hpp"
#include "device/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Handler.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/ShareRateLimit.hpp"
#include "protocols/ws/handler/lockbox/Hooks.hpp"
#include "protocols/ws/handler/lockbox/Lockboxes.hpp"
#include "protocols/ws/handler/lockbox/Public.hpp"
#include "runtime/Deps.hpp"
#include "share/Principal.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_ws_lockbox_handlers {

using json = nlohmann::json;
using protocols::ws::Router;
using protocols::ws::Session;
using protocols::ws::handler::lockbox::ChainAudit;
using protocols::ws::handler::lockbox::Lockboxes;
using protocols::ws::handler::lockbox::Public;
using protocols::ws::handler::lockbox::PushObserver;
namespace lbt = test::lockboxes;

template <typename Fn>
std::string refusal(Fn&& fn) {
    try {
        (void)fn();
        return "";
    } catch (const ops::Refused& e) {
        return e.code;
    } catch (const ops::Denied&) {
        return "denied";
    } catch (const ops::NotFound&) {
        return "not_found";
    } catch (const ops::Invalid&) {
        return "invalid";
    }
}

class WsLockboxHandlers : public lbt::ManagerFixture {
protected:
    std::shared_ptr<auth::session::Manager> previousSessions;
    std::vector<std::pair<std::shared_ptr<Session>, json>> pushes;

    void SetUp() override {
        ManagerFixture::SetUp();
        previousSessions = runtime::Deps::get().sessionManager;
        runtime::Deps::get().sessionManager = std::make_shared<auth::session::Manager>();
        Lockboxes::setManagerFactoryForTesting(
            [this] { return std::make_shared<lockbox::Manager>(store, authz, sealed, options); });
        PushObserver::setDeliveryForTesting(
            [this](const std::shared_ptr<Session>& s, const json& event) { pushes.emplace_back(s, event); });
        protocols::ws::ShareRateLimit::instance().reset();
    }

    void TearDown() override {
        protocols::ws::ShareRateLimit::instance().reset();
        PushObserver::resetDeliveryForTesting();
        Lockboxes::resetManagerFactoryForTesting();
        pushes.clear();
        (void)runtime::Deps::releaseSessions();
        runtime::Deps::get().sessionManager = previousSessions;
        ManagerFixture::TearDown();
    }

    static std::shared_ptr<rbac::identities::User> user(const uint32_t id) {
        rbac::identities::UserState state;
        state.name = "user-" + std::to_string(id);
        return rbac::identities::User::detached(id, std::move(state));
    }

    static std::shared_ptr<Session> consoleSession(const uint32_t id = kOwner) {
        auto s = std::make_shared<Session>(std::make_shared<Router>());
        s->ipAddress = "127.0.0.1";
        s->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
        s->setAuthenticatedUser(user(id));
        runtime::Deps::get().sessionManager->cache(s);
        return s;
    }

    static std::shared_ptr<Session> deviceSession(const uint32_t id = kOwner, const uint32_t row = kOwnerDevice,
                                                  const std::string& scope = "destructive") {
        auto peer = std::make_shared<device::Peer>();
        peer->spkiHex = std::string(64, 'b');
        peer->address = "10.0.0.20";
        peer->deviceRowId = row;
        peer->scope = scope;
        // Never due for a last_seen_at write (no database here).
        peer->lastTouchSeconds.store(std::numeric_limits<int64_t>::max() / 2);
        return Session::devicePrincipal(std::move(peer), user(id), {});
    }

    static json consoleCreate() {
        return {{"template", lbt::simpleTemplate()},
                {"opener", {{"kind", "console"}, {"key_sha256", lbt::kKeySha}, {"wrap", "wrapped-key"}}}};
    }

    static json deviceCreate() {
        return {{"template", lbt::simpleTemplate()}, {"opener", {{"kind", "device"}, {"key_sha256", lbt::kKeySha}}}};
    }

    [[nodiscard]] std::string envelopeFor(const json& created) const {
        const auto& l = created.at("lockbox");
        return lbt::base64(lbt::envelopeFor(l.at("id").get<std::string>(), l.at("template").get<std::string>()));
    }
};

TEST_F(WsLockboxHandlers, OpenerRulesFollowTheSessionThroughTheWsLayer) {
    const auto console = consoleSession();
    const auto device = deviceSession();

    // A device session creates device openers bound to its own devices row; a console session console openers.
    const auto d = Lockboxes::create(deviceCreate(), device);
    EXPECT_EQ(d.at("lockbox").at("opener_kind"), "device");
    EXPECT_EQ(d.at("lockbox").at("opener_device_id"), kOwnerDevice);
    EXPECT_FALSE(d.at("lockbox").contains("opener_wrap"));
    EXPECT_EQ(refusal([&] { return Lockboxes::create(consoleCreate(), device); }), "denied");

    const auto c = Lockboxes::create(consoleCreate(), console);
    EXPECT_EQ(c.at("lockbox").at("opener_kind"), "console");
    EXPECT_EQ(c.at("lockbox").at("opener_wrap"), "wrapped-key");
    EXPECT_TRUE(c.at("public_token").get<std::string>().starts_with("vhl_"));
    EXPECT_EQ(c.at("public_url_path"), "/lockbox#" + c.at("public_token").get<std::string>());
    EXPECT_FALSE(c.dump().contains("token_hash"));
    EXPECT_EQ(refusal([&] { return Lockboxes::create(deviceCreate(), console); }), "denied");

    // Seal both through the lockbox socket, then collect: each only from its own opener.
    const auto page = Session::lockboxPublicForTesting("203.0.113.9");
    (void)Public::submit({{"token", c.at("public_token")}, {"envelope", envelopeFor(c)}}, page);
    (void)Public::submit({{"token", d.at("public_token")}, {"envelope", envelopeFor(d)}}, page);
    const auto cid = c.at("lockbox").at("id").get<std::string>();
    const auto did = d.at("lockbox").at("id").get<std::string>();

    EXPECT_EQ(Lockboxes::collect({{"id", cid}}, console).at("envelope"), envelopeFor(c));
    EXPECT_EQ(refusal([&] { return Lockboxes::collect({{"id", cid}}, device); }), "denied");
    EXPECT_EQ(Lockboxes::collect({{"id", did}}, device).at("envelope"), envelopeFor(d));
    EXPECT_EQ(refusal([&] { return Lockboxes::collect({{"id", did}}, console); }), "denied");
    EXPECT_EQ(refusal([&] { return Lockboxes::collect({{"id", did}}, deviceSession(kOwner, 99)); }), "denied");
    // Someone else: as if it did not exist.
    EXPECT_EQ(refusal([&] { return Lockboxes::collect({{"id", cid}}, consoleSession(kOther)); }), "not_found");

    // Purge, then delete; list is metadata only.
    EXPECT_EQ(Lockboxes::purge({{"id", cid}}, console).at("lockbox").at("state"), "collected");
    const auto listed = Lockboxes::list(json::object(), console).at("lockboxes");
    ASSERT_EQ(listed.size(), 2u);
    for (const auto& l : listed) {
        EXPECT_FALSE(l.contains("template"));
        EXPECT_FALSE(l.contains("opener_wrap"));
    }
    EXPECT_EQ(refusal([&] { return Lockboxes::remove({{"id", did}}, device); }), "lockbox_not_terminal");
    EXPECT_EQ(Lockboxes::revoke({{"id", did}}, device).at("lockbox").at("state"), "revoked");
    EXPECT_EQ(Lockboxes::remove({{"id", did}}, device), (json{{"id", did}, {"deleted", true}}));
    EXPECT_EQ(refusal([&] { return Lockboxes::get({{"id", did}}, device); }), "not_found");
}

TEST_F(WsLockboxHandlers, ManagementRefusesEverySessionThatIsNotItsOwn) {
    auto share = std::make_shared<Session>(std::make_shared<Router>());
    auto principal = std::make_shared<share::Principal>();
    principal->share_id = "00000000-0000-4000-8000-000000000011";
    principal->share_session_id = "00000000-0000-4000-8000-000000000012";
    share->setSharePrincipal(principal, "vhss_ready");
    const std::vector<std::pair<std::string, std::shared_ptr<Session>>> others{
        {"anonymous", std::make_shared<Session>(std::make_shared<Router>())},
        {"share", share},
        {"lockbox page", Session::lockboxPublicForTesting("203.0.113.9")},
        {"scoped device", deviceSession(kOwner, kOwnerDevice, "write")}};
    for (const auto& [name, s] : others) {
        EXPECT_EQ(refusal([&] { return Lockboxes::create(consoleCreate(), s); }), "denied") << name;
        EXPECT_EQ(refusal([&] { return Lockboxes::list(json::object(), s); }), "denied") << name;
    }
    EXPECT_TRUE(store->rows.empty());
    // Malformed requests are invalid, not faults.
    EXPECT_EQ(refusal([&] { return Lockboxes::create({{"template", 1}}, consoleSession()); }), "invalid");
    EXPECT_EQ(refusal([&] { return Lockboxes::create({{"template", "x"}, {"opener", {{"kind", "hsm"}}}}, consoleSession()); }),
              "invalid");
    EXPECT_EQ(refusal([&] { return Lockboxes::list({{"scope", "everyone"}}, consoleSession()); }), "invalid");
    EXPECT_EQ(refusal([&] { return Lockboxes::get(json::object(), consoleSession()); }), "invalid");
}

TEST_F(WsLockboxHandlers, PublicCommandsRunOnTheLockboxSocketOnlyAndAnswerTheCoreCodes) {
    const auto created = Lockboxes::create(consoleCreate(), consoleSession());
    const auto token = created.at("public_token").get<std::string>();
    const auto page = Session::lockboxPublicForTesting("203.0.113.9", "127.0.0.1");
    page->userAgent = "Browser/1";

    const auto opened = Public::open({{"token", token}}, page);
    EXPECT_EQ(opened.at("lockbox_id"), created.at("lockbox").at("id"));
    EXPECT_EQ(opened.at("state"), "open");
    EXPECT_EQ(opened.at("template"), lbt::simpleTemplate());
    EXPECT_EQ(opened.at("expires_at"), lbt::kNow + 7 * 86400);

    // Not from any other session, even with a good token.
    EXPECT_EQ(refusal([&] { return Public::open({{"token", token}}, consoleSession()); }), "denied");
    EXPECT_EQ(refusal([&] { return Public::open({{"token", token}}, deviceSession()); }), "denied");
    EXPECT_EQ(refusal([&] { return Public::open({{"token", token}}, std::make_shared<Session>(std::make_shared<Router>())); }),
              "denied");

    EXPECT_EQ(refusal([&] { return Public::open({{"token", "vhl_garbage"}}, page); }), "not_found");
    EXPECT_EQ(refusal([&] { return Public::submit({{"token", token}, {"envelope", "not base64!"}}, page); }),
              "lockbox_envelope_invalid");
    EXPECT_EQ(refusal([&] { return Public::submit({{"token", token}}, page); }), "invalid");

    const auto sealedAt = Public::submit({{"token", token}, {"envelope", envelopeFor(created)}}, page);
    EXPECT_EQ(sealedAt, (json{{"sealed_at", lbt::kNow}}));
    // The submitter is the forwarded client, never the proxy peer.
    const auto& row = store->rows.at(created.at("lockbox").at("id").get<std::string>());
    EXPECT_EQ(row.submitter_address, "203.0.113.9");
    EXPECT_EQ(row.submitter_user_agent, "Browser/1");
    EXPECT_EQ(audit->events.back().action, "lockbox.seal");
    EXPECT_EQ(audit->events.back().client_address, "203.0.113.9");

    EXPECT_EQ(refusal([&] { return Public::submit({{"token", token}, {"envelope", envelopeFor(created)}}, page); }),
              "lockbox_closed");
    // A closed lockbox opens to its state, without the template.
    const auto closed = Public::open({{"token", token}}, page);
    EXPECT_EQ(closed.at("state"), "sealed");
    EXPECT_FALSE(closed.contains("template"));

    options.enabled = false;
    EXPECT_EQ(refusal([&] { return Public::open({{"token", token}}, page); }), "lockbox_disabled");
}

// The router end to end on a /ws/lockbox socket: its two commands run (and are rate limited), everything else is
// UNAUTHORIZED; a device session's management command runs as that device.
TEST_F(WsLockboxHandlers, TheRouterRunsThePublicPairAndRefusesTheRest) {
    const auto created = Lockboxes::create(consoleCreate(), consoleSession());
    const auto token = created.at("public_token").get<std::string>();

    const auto router = std::make_shared<Router>();
    protocols::ws::Handler::registerAllHandlers(router);
    for (const auto* c : {"lockbox.create", "lockbox.list", "lockbox.get", "lockbox.collect", "lockbox.purge",
                          "lockbox.revoke", "lockbox.delete", "lockbox.public.open", "lockbox.public.submit"})
        EXPECT_TRUE(router->hasHandler(c)) << c;

    const auto page = Session::lockboxPublicForTesting("203.0.113.9");
    std::vector<json> answers;
    page->setSendSinkForTesting([&answers](const json& m) { answers.push_back(m); });
    const auto send = [&](const std::string& command, json payload) {
        router->routeMessage({{"command", command}, {"requestId", "r"}, {"payload", std::move(payload)}}, page);
        return answers.back();
    };

    EXPECT_EQ(send("lockbox.public.open", {{"token", token}}).at("status"), "OK");
    EXPECT_EQ(send("lockbox.list", json::object()).at("status"), "UNAUTHORIZED");
    EXPECT_EQ(send("auth.login", {{"name", "a"}, {"password", "b"}}).at("status"), "UNAUTHORIZED");
    EXPECT_EQ(send("share.session.open", {{"public_token", "x"}}).at("status"), "UNAUTHORIZED");
    EXPECT_EQ(send("meta.hello", json::object()).at("status"), "UNAUTHORIZED");
    const auto refused = send("lockbox.public.submit", {{"token", token}, {"envelope", "!"}});
    EXPECT_EQ(refused.at("status"), "ERROR");
    EXPECT_EQ(refused.at("data").at("code"), "lockbox_envelope_invalid");
    EXPECT_EQ(send("lockbox.public.open", {{"token", "vhl_nope"}}).at("data").at("code"), "not_found");

    // 20 opens per 5 minutes per client and token: one used above on this token ("vhl_nope" is another bucket).
    for (int i = 0; i < 19; ++i) (void)send("lockbox.public.open", {{"token", token}});
    const auto limited = send("lockbox.public.open", {{"token", token}});
    EXPECT_EQ(limited.at("status"), "ERROR");
    EXPECT_TRUE(limited.at("error").get<std::string>().starts_with("Rate limit exceeded")) << limited.dump();

    const auto device = deviceSession();
    std::vector<json> deviceAnswers;
    device->setSendSinkForTesting([&deviceAnswers](const json& m) { deviceAnswers.push_back(m); });
    router->routeMessage({{"command", "lockbox.create"}, {"requestId", "d"}, {"payload", deviceCreate()}}, device);
    ASSERT_FALSE(deviceAnswers.empty());
    EXPECT_EQ(deviceAnswers.back().at("status"), "OK") << deviceAnswers.back().dump();
    EXPECT_EQ(deviceAnswers.back().at("data").at("lockbox").at("opener_device_id"), kOwnerDevice);
    router->routeMessage({{"command", "lockbox.public.open"}, {"requestId", "e"}, {"payload", {{"token", token}}}},
                         device);
    EXPECT_EQ(deviceAnswers.back().at("status"), "UNAUTHORIZED");
}

TEST_F(WsLockboxHandlers, ChangesArePushedToEverySignedInSessionOfTheOwnerDevicesIncluded) {
    options.observer = std::make_shared<PushObserver>();
    const auto console = consoleSession();
    const auto device = deviceSession();
    const auto otherUser = consoleSession(kOther);
    const auto otherDevice = deviceSession(kOther, 77);

    const auto created = Lockboxes::create(consoleCreate(), console);
    const auto id = created.at("lockbox").at("id").get<std::string>();
    const json expected{{"command", "lockbox.changed"}, {"data", {{"lockbox_id", id}, {"state", "open"}}}};

    std::vector<std::shared_ptr<Session>> reached;
    for (const auto& [s, event] : pushes) {
        EXPECT_EQ(event, expected);
        reached.push_back(s);
    }
    EXPECT_EQ(reached.size(), 2u);
    EXPECT_NE(std::ranges::find(reached, device), reached.end()) << "the owner's device session gets it";
    EXPECT_NE(std::ranges::find(reached, console), reached.end());
    EXPECT_EQ(std::ranges::find(reached, otherUser), reached.end());
    EXPECT_EQ(std::ranges::find(reached, otherDevice), reached.end());

    // The seal (from the public page) and a revoke push the new state too.
    pushes.clear();
    (void)Public::submit({{"token", created.at("public_token")}, {"envelope", envelopeFor(created)}},
                         Session::lockboxPublicForTesting("203.0.113.9"));
    ASSERT_EQ(pushes.size(), 2u);
    EXPECT_EQ(pushes[0].second.at("data").at("state"), "sealed");
    pushes.clear();
    (void)Lockboxes::revoke({{"id", id}}, device);
    ASSERT_EQ(pushes.size(), 2u);
    EXPECT_EQ(pushes[1].second.at("data").at("state"), "revoked");
}

// Every command of a console session caches it again: a change still reaches it once.
TEST_F(WsLockboxHandlers, AChangeIsPushedOnceToASessionThatHasSentManyCommands) {
    options.observer = std::make_shared<PushObserver>();
    const auto console = consoleSession();
    for (int i = 0; i < 20; ++i) runtime::Deps::get().sessionManager->cache(console);

    (void)Lockboxes::create(consoleCreate(), console);
    ASSERT_EQ(pushes.size(), 1u);
    EXPECT_EQ(pushes[0].first, console);
}

TEST(WsLockboxAudit, ChainEntriesCarryTheSubmitterAddressAndNeverValues) {
    const auto [seal, sealLine] = ChainAudit::entryFor({.action = "lockbox.seal",
                                                        .lockbox_id = "00000000-0000-4000-8000-000000000001",
                                                        .owner_id = 7,
                                                        .title = "Staging \"login\"\n[forged] line",
                                                        .client_address = "203.0.113.9"});
    EXPECT_EQ(seal.action, "lockbox.seal");
    EXPECT_FALSE(seal.actor_id);
    EXPECT_EQ(seal.actor, "lockbox-submitter");
    EXPECT_EQ(seal.details.at("lockbox_id"), "00000000-0000-4000-8000-000000000001");
    EXPECT_EQ(seal.details.at("owner_id"), 7);
    EXPECT_EQ(seal.details.at("client_address"), "203.0.113.9");
    EXPECT_TRUE(sealLine.starts_with("[lockbox] lockbox.seal ")) << sealLine;
    EXPECT_FALSE(sealLine.contains('\n')) << "a title can't forge a log line";
    EXPECT_TRUE(sealLine.contains("203.0.113.9"));

    const auto [collect, collectLine] = ChainAudit::entryFor({.action = "lockbox.collect",
                                                              .lockbox_id = "id-2",
                                                              .owner_id = 7,
                                                              .title = "VPN",
                                                              .actor_user_id = 7,
                                                              .actor_device_id = 41});
    EXPECT_EQ(collect.actor_id, 7u);
    EXPECT_EQ(collect.details.at("device_id"), 41);
    EXPECT_FALSE(collect.details.contains("client_address"));
    EXPECT_TRUE(collectLine.contains("device 41"));

    const auto [lost, lostLine] = ChainAudit::entryFor({.action = "lockbox.lost", .lockbox_id = "id-3", .owner_id = 7});
    EXPECT_EQ(lost.actor, "system");
    (void)lostLine;
}

}
