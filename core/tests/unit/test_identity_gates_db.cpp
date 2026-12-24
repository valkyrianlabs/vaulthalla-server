// vh-test-tier: db-only
// Identity checks before protected vaults open (design/core/identity-gates.md; auth/identity/Gate.hpp), DB-backed:
// default off changes nothing; a protected vault refuses unverified web and device sessions (step_up_required family
// identity with the vault id) and opens after one check, on the sockets and HTTP lanes of the same sign-in; idle
// expiry and lock; the node-wide switch; agents and the host CLI refused with their own codes; FUSE (no person to ask)
// closed; the S3 gateway and share links only when allowed; weakening a gate needs a verified session; wrong answers
// pause instead of revoking; super admins are not exempt; change-journal pushes go only to a session verified at the
// moment of the push; share links through share::Manager only when the vault allows them.
#include "../helpers/db_suite.hpp"
#include "../helpers/share_fakes.hpp"
#include "../helpers/web_session.hpp"
#include "auth/identity/Gate.hpp"
#include "config/Registry.hpp"
#include "db/query/fs/ChangeLog.hpp"
#include "db/query/fs/Entry.hpp"
#include "device/ServerIdentity.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "ops/Config.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "ops/VaultIdentity.hpp"
#include "ops/Vaults.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/ws/ChangeNotifier.hpp"
#include "protocols/ws/handler/StepUp.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "share/Manager.hpp"
#include "share/Packages.hpp"
#include "share/Token.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>

#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace vh::auth::identity::test_identity_gates_db {

using namespace vh::test::web;
using FsAction = rbac::permission::vault::FilesystemAction;
namespace h = protocols::ws::handler;

class IdentityGatesDb : public vh::test::db::Suite {
protected:
    AuthRuntime auth_{{.level = mfa::policy::Level::Optional}};

    static void SetUpTestSuite() {
        if (!setUpDbSuite("identity_gates")) return;
        // Settings writes (ops::config::saveSettings) go to a private copy, never the tree's config.yaml: a real save
        // rewrote deploy/config/config.yaml in the source tree and broke the tests that read the shipped file.
        previousConfigPath = paths::configPath;
        if (std::filesystem::exists(previousConfigPath))
            std::filesystem::copy_file(previousConfigPath, root / "config.yaml",
                                       std::filesystem::copy_options::overwrite_existing);
        paths::configPath = root / "config.yaml";
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        paths::configPath = previousConfigPath;
        tearDownDbSuite();
    }
    inline static std::filesystem::path previousConfigPath;

    std::shared_ptr<const vh::device::ServerIdentity> previousIdentity_;

    void SetUp() override {
        Suite::SetUp();
        resetForTesting();
        // A device's approval signs over the listener's identity.
        previousIdentity_ = vh::device::currentServerIdentity();
        vh::device::setCurrentServerIdentity(vh::device::ServerIdentity::generate());
    }
    void TearDown() override {
        resetForTesting();
        setAllVaults(false);
        vh::device::setCurrentServerIdentity(previousIdentity_);
    }

    static void setAllVaults(const bool on) {
        auto cfg = config::Registry::get();
        cfg.auth.identity_check.all_vaults = on;
        config::Registry::set(cfg);
    }

    static SessionPtr signedIn(const UserPtr& user) {
        const auto s = connect();
        const auto answer = login(user, s);
        EXPECT_TRUE(answer.ok) << answer.code << " " << answer.message;
        return s;
    }

    static uint32_t vaultFor(const UserPtr& owner) {
        return ops::vaults::create(superUser, {.name = "ig_vault_" + tag(), .type = vault::model::VaultType::Local,
                                               .owner_id = owner->id})->id;
    }

    // As the daemon's own caller (no request in scope): turning a gate on needs nothing more.
    static void protect(const uint32_t vaultId, const bool allowS3 = false, const bool allowShares = false) {
        (void)ops::vault_identity::set(superUser, {.vault_id = vaultId, .required = true, .allow_s3 = allowS3,
                                                   .allow_shares = allowShares});
    }

    static std::shared_ptr<storage::Engine> engineOf(const uint32_t vaultId) {
        return runtime::Deps::get().storageManager->getEngine(vaultId);
    }

    static bool listsRoot(const UserPtr& user, const uint32_t vaultId) {
        return rbac::resolver::Vault::has<FsAction>(
            {.user = user, .permission = FsAction::List, .vault_id = vaultId,
             .path = engineOf(vaultId)->vaultPathToFusePath("/")});
    }

    // The ops layer's answer (ops::fs::check) as the caller in `s`'s scope sees it.
    static Answer listAs(const SessionPtr& s, const UserPtr& user, const uint32_t vaultId) {
        return run(s, [&] {
            return json{{"access", ops::fs::check(user, vaultId, "/", FsAction::List) == ops::fs::Access::Allowed}};
        });
    }

    static Answer verifyWithPassword(const SessionPtr& s, const std::string& password = kPassword) {
        const auto begun = run(s, [&] { return h::StepUp::begin(json{{"family", "identity"}}, s); });
        if (!begun.ok) return begun;
        return run(s, [&] {
            return h::StepUp::finish(json{{"stepup_id", begun.data.at("stepup_id")}, {"method", "password"},
                                          {"password", password}}, s);
        });
    }
};

TEST_F(IdentityGatesDb, DefaultOffChangesNothing) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    const auto s = signedIn(user);
    const auto web = listAs(s, user, vaultId);
    ASSERT_TRUE(web.ok) << web.code << " " << web.message;
    EXPECT_TRUE(web.data.at("access"));
    {
        const stepup::Scope agent(stepup::Channel::Agent);
        EXPECT_TRUE(listsRoot(user, vaultId)) << "agents open an unprotected vault as before";
    }
    EXPECT_TRUE(listsRoot(user, vaultId)) << "the daemon's own callers and FUSE as before";
    const auto v = engineOf(vaultId)->vault;
    const auto described = describe(*v);
    EXPECT_FALSE(described.at("required"));
    EXPECT_TRUE(described.at("by").is_null());
    EXPECT_FALSE(described.at("allow_s3"));
    EXPECT_FALSE(described.at("allow_shares"));
    EXPECT_FALSE(json(*v).at("identity_check").at("required"));
    EXPECT_TRUE(s3Warnings(*v).empty());
    EXPECT_TRUE(shareWarnings(*v).empty());
}

TEST_F(IdentityGatesDb, AProtectedVaultRefusesAnUnverifiedWebSessionAndOpensAfterOneCheck) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    const auto other = vaultFor(user);
    protect(vaultId);
    protect(other);
    const auto s = signedIn(user);

    const auto refused = listAs(s, user, vaultId);
    EXPECT_EQ(refused.code, "step_up_required");
    EXPECT_EQ(refused.data.at("family"), "identity");
    EXPECT_EQ(refused.data.at("vault_id"), vaultId);
    EXPECT_EQ(refused.data.at("methods"), json::array({"password"})) << "D3: an account without MFA";
    EXPECT_EQ(run(s, [&] { ops::fs::mkdir(user, vaultId, "/x"); return json{}; }).code, "step_up_required");

    // Still listed, with its lock state.
    {
        const stepup::Scope scope(s);
        const auto listed = ops::vaults::listAccessible(user);
        const auto it = std::ranges::find_if(listed, [&](const auto& e) { return e.vault->id == vaultId; });
        ASSERT_NE(it, listed.end()) << "a protected vault is still listed";
        EXPECT_FALSE(it->browse);
        const auto row = ops::vaults::toJson(*it);
        EXPECT_TRUE(row.at("identity_check").at("required"));
        EXPECT_EQ(row.at("identity_check").at("by"), "vault");
        EXPECT_FALSE(row.at("identity_check").at("verified"));
    }

    const auto granted = verifyWithPassword(s);
    ASSERT_TRUE(granted.ok) << granted.code << " " << granted.message;
    EXPECT_EQ(granted.data.at("family"), "identity");
    EXPECT_TRUE(listAs(s, user, vaultId).data.at("access"));
    EXPECT_TRUE(listAs(s, user, other).data.at("access")) << "one check covers every protected vault";
    EXPECT_TRUE(run(s, [&] { ops::fs::mkdir(user, vaultId, "/x"); return json{}; }).ok);
    {
        const stepup::Scope scope(s);
        const auto row = json(*engineOf(vaultId)->vault).at("identity_check");
        EXPECT_TRUE(row.at("verified"));
        EXPECT_GT(row.at("expires_in").get<int64_t>(), 0);
    }

    // The same sign-in's HTTP lane sees it; another sign-in of the same account doesn't.
    {
        const HttpLane lane;
        HttpLane::attach(s);
        EXPECT_NO_THROW(protocols::http::access::requireUser(user, engineOf(vaultId), "/", FsAction::List));
    }
    const auto second = signedIn(user);
    EXPECT_EQ(listAs(second, user, vaultId).code, "step_up_required");
    {
        const HttpLane lane;
        HttpLane::attach(second);
        EXPECT_THROW(protocols::http::access::requireUser(user, engineOf(vaultId), "/", FsAction::List),
                     ops::StepUpRequired);
    }
    {
        const HttpLane lane;  // a lane whose session isn't resolved is nobody: closed, quietly
        EXPECT_THROW(protocols::http::access::requireUser(user, engineOf(vaultId), "/", FsAction::List),
                     protocols::http::access::Forbidden);
    }
}

TEST_F(IdentityGatesDb, APairedDeviceIsRefusedUntilItsApprovalKeyAnswers) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    protect(vaultId);
    const ApprovalKey key;
    const auto device = pairedDevice(user, &key);

    const auto refused = listAs(device.session, user, vaultId);
    EXPECT_EQ(refused.code, "step_up_required");
    EXPECT_EQ(refused.data.at("family"), "identity");
    EXPECT_EQ(refused.data.at("methods"), json::array({"device_approval", "console_approval"}));

    const auto approved = approveWithKey(device.session, key, "identity", "");
    ASSERT_TRUE(approved.ok) << approved.code << " " << approved.message;
    EXPECT_TRUE(listAs(device.session, user, vaultId).data.at("access"));
    EXPECT_TRUE(listAs(reconnect(device, user), user, vaultId).data.at("access"))
        << "the device's sign-in, not one socket";
    {
        const HttpLane lane;  // the device listener's HTTP lanes
        HttpLane::attach(device.session);
        EXPECT_NO_THROW(protocols::http::access::requireUser(user, engineOf(vaultId), "/", FsAction::Read));
    }
    EXPECT_TRUE(lock(device.session));
    EXPECT_EQ(listAs(device.session, user, vaultId).code, "step_up_required");
}

TEST_F(IdentityGatesDb, IdleExpiryAndLockEndTheCheck) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    protect(vaultId);
    const auto s = signedIn(user);
    ASSERT_TRUE(verifyWithPassword(s).ok);

    advanceClockForTesting(idle() - std::chrono::seconds(10));
    EXPECT_TRUE(listAs(s, user, vaultId).data.at("access")) << "a use slides the window";
    advanceClockForTesting(idle() - std::chrono::seconds(10));
    EXPECT_TRUE(listAs(s, user, vaultId).data.at("access"));
    advanceClockForTesting(idle() + std::chrono::seconds(1));
    EXPECT_EQ(listAs(s, user, vaultId).code, "step_up_required") << "idle too long";

    ASSERT_TRUE(verifyWithPassword(s).ok);
    const auto locked = run(s, [&] { return h::Identity::lock(s); });
    ASSERT_TRUE(locked.ok);
    EXPECT_TRUE(locked.data.at("was_verified"));
    EXPECT_EQ(listAs(s, user, vaultId).code, "step_up_required") << "auth.identity.lock";
    const auto status = run(s, [&] { return h::Identity::status(s); });
    EXPECT_FALSE(status.data.at("verified"));
    EXPECT_TRUE(status.data.at("can_verify"));

    ASSERT_TRUE(verifyWithPassword(s).ok);
    sessions().invalidate(s);  // sign-out, revocation, idle sign-out
    EXPECT_FALSE(identity::status(s).verified);
}

TEST_F(IdentityGatesDb, TheNodeWideSwitchProtectsEveryVaultAndTurningItOffNeedsACheck) {
    const auto admin = newUser("super_admin");
    const auto vaultId = vaultFor(admin);
    const auto s = signedIn(admin);
    EXPECT_TRUE(listAs(s, admin, vaultId).data.at("access"));

    setAllVaults(true);
    const auto refused = listAs(s, admin, vaultId);
    EXPECT_EQ(refused.code, "step_up_required") << "super admins are not exempt";
    {
        const stepup::Scope scope(s);
        EXPECT_EQ(describe(*engineOf(vaultId)->vault).at("by"), "node");
    }

    // settings.update turning it off: the settings step-up, then the identity check.
    s->stepUp().addGrant(grantFor(s, stepup::Family::Settings));
    auto settings = json(config::Registry::get());
    settings["auth"]["identity_check"]["all_vaults"] = false;
    EXPECT_EQ(run(s, [&] { return json(ops::config::saveSettings(admin, settings)); }).code, "step_up_required");
    EXPECT_TRUE(config::Registry::get().auth.identity_check.all_vaults);
    ASSERT_TRUE(verifyWithPassword(s).ok);
    const auto off = run(s, [&] { return json(ops::config::saveSettings(admin, settings)); });
    ASSERT_TRUE(off.ok) << off.code << " " << off.message;
    EXPECT_FALSE(config::Registry::get().auth.identity_check.all_vaults);
}

TEST_F(IdentityGatesDb, AgentsAndTheHostCliAreRefusedWithTheirOwnCodes) {
    const auto admin = newUser("super_admin");
    const auto vaultId = vaultFor(admin);
    protect(vaultId);
    {
        const stepup::Scope agent(stepup::Channel::Agent);
        const auto answer = call([&] { return json{{"ok", listsRoot(admin, vaultId)}}; });
        EXPECT_EQ(answer.code, std::string(kAgentCode)) << "never step_up_required";
        EXPECT_EQ(answer.message, std::string(kAgentText));
        EXPECT_EQ(call([&] {
                      return ops::vault_identity::toJson(ops::vault_identity::set(admin, {.vault_id = vaultId,
                                                                                          .required = false}));
                  }).code,
                  std::string(kAgentCode))
            << "an agent can't weaken a gate";
    }
    {
        const stepup::Scope host(stepup::Channel::Host);
        const auto answer = call([&] { return json{{"ok", listsRoot(admin, vaultId)}}; });
        EXPECT_EQ(answer.code, std::string(kHostCode));
    }
    // A scoped device is an agent.
    const ApprovalKey key;
    const auto device = pairedDevice(admin, &key);
    auto scoped = std::make_shared<vh::device::Peer>();
    scoped->spki = device.peer->spki;
    scoped->spkiHex = device.peer->spkiHex;
    scoped->deviceRowId = device.peer->deviceRowId;
    scoped->scope = "read";
    const auto scopedSession = protocols::ws::Session::devicePrincipal(scoped, admin, [] {});
    EXPECT_EQ(listAs(scopedSession, admin, vaultId).code, std::string(kAgentCode));
}

TEST_F(IdentityGatesDb, FuseIsClosedAndTheGatewayAndShareLinksOnlyWhenAllowed) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    protect(vaultId);
    EXPECT_FALSE(listsRoot(user, vaultId)) << "no person to ask (FUSE, background work): closed";
    const auto root = runtime::Deps::get().fsCache->getEntry(engineOf(vaultId)->vaultPathToFusePath("/"));
    ASSERT_TRUE(root);
    EXPECT_FALSE(rbac::fs::visibility::canLookup(user, root)) << "hidden under the mount";
    {
        const SurfaceScope s3(Surface::S3);
        EXPECT_FALSE(listsRoot(user, vaultId));
    }
    {
        const SurfaceScope share(Surface::Share);
        EXPECT_FALSE(listsRoot(user, vaultId));
    }
    protect(vaultId, /*allowS3=*/true, /*allowShares=*/true);
    {
        const SurfaceScope s3(Surface::S3);
        EXPECT_TRUE(listsRoot(user, vaultId)) << "allow_s3";
    }
    {
        const SurfaceScope share(Surface::Share);
        EXPECT_TRUE(listsRoot(user, vaultId)) << "allow_shares";
    }
    const auto v = engineOf(vaultId)->vault;
    EXPECT_EQ(s3Warnings(*v), std::vector<std::string>{std::string(kS3Warning)});
    EXPECT_EQ(shareWarnings(*v), std::vector<std::string>{std::string(kShareWarning)});
    const auto status = ops::vault_identity::toJson(ops::vault_identity::status(superUser, vaultId));
    EXPECT_EQ(status.at("warnings").size(), 2u);
}

TEST_F(IdentityGatesDb, WeakeningAGateNeedsAVerifiedSession) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    const auto other = vaultFor(user);
    const auto s = signedIn(user);
    const auto set = [&](const ops::vault_identity::Change& c) {
        return run(s, [&] { return ops::vault_identity::toJson(ops::vault_identity::set(user, c)); });
    };
    // Before the switch: what turning it on would cut off (nothing reaches this new vault yet; the lookup runs).
    const auto preview = run(s, [&] { return ops::vault_identity::toJson(ops::vault_identity::status(user, vaultId)); });
    ASSERT_TRUE(preview.ok) << preview.code << " " << preview.message;
    EXPECT_TRUE(preview.data.at("cut_off").at("s3_credentials").is_array());
    EXPECT_TRUE(preview.data.at("cut_off").at("share_links").is_array());
    const auto on = set({.vault_id = vaultId, .required = true});
    ASSERT_TRUE(on.ok) << "turning a gate on needs nothing more: " << on.code << " " << on.message;
    EXPECT_TRUE(on.data.at("changed"));
    EXPECT_TRUE(on.data.at("cut_off").at("s3_credentials").empty());
    EXPECT_FALSE(on.data.contains("warnings"));

    EXPECT_EQ(set({.vault_id = vaultId, .required = false}).code, "step_up_required");
    EXPECT_EQ(set({.vault_id = vaultId, .allow_s3 = true}).code, "step_up_required");
    EXPECT_EQ(set({.vault_id = vaultId, .allow_shares = true}).code, "step_up_required");
    EXPECT_TRUE(set({.vault_id = other, .allow_s3 = true}).ok) << "allowing S3 on an unprotected vault weakens nothing";
    EXPECT_TRUE(engineOf(vaultId)->vault->require_identity_check);

    ASSERT_TRUE(verifyWithPassword(s).ok);
    const auto allowed = set({.vault_id = vaultId, .allow_s3 = true});
    ASSERT_TRUE(allowed.ok) << allowed.code;
    EXPECT_EQ(allowed.data.at("warnings"), json::array({std::string(kS3Warning)}));
    EXPECT_TRUE(set({.vault_id = vaultId, .required = false}).ok);
    EXPECT_FALSE(engineOf(vaultId)->vault->require_identity_check);
}

TEST_F(IdentityGatesDb, WrongAnswersPauseTheCheckAndNeverRevokeTheSession) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    protect(vaultId);
    const auto s = signedIn(user);
    const auto jti = jtiOf(s);
    for (int i = 1; i < kMaxFailures; ++i) {
        const auto failed = verifyWithPassword(s, "wrong");
        ASSERT_EQ(failed.code, "step_up_failed") << i;
        EXPECT_EQ(failed.data.at("attempts_remaining"), kMaxFailures - i);
    }
    const auto paused = verifyWithPassword(s, "wrong");
    EXPECT_EQ(paused.code, "identity_check_paused");
    EXPECT_GT(paused.data.at("retry_after_seconds").get<int64_t>(), 0);
    EXPECT_TRUE(rowLive(jti)) << "never signed out";
    EXPECT_TRUE(s->user);
    EXPECT_EQ(verifyWithPassword(s).code, "identity_check_paused") << "even the right answer waits";
    EXPECT_EQ(listAs(s, user, vaultId).code, "identity_check_paused");
    EXPECT_EQ(run(s, [&] { return h::Identity::status(s); }).data.at("paused_for").is_null(), false);

    advanceClockForTesting(std::chrono::minutes(15) + std::chrono::seconds(1));
    ASSERT_TRUE(verifyWithPassword(s).ok);
    EXPECT_TRUE(listAs(s, user, vaultId).data.at("access"));

    // A dismissed prompt is recorded and signs nothing out.
    const auto cancelled = run(s, [&] { return h::StepUp::cancel(json{{"family", "identity"}, {"vault_id", vaultId}}, s); });
    EXPECT_TRUE(cancelled.ok);
    EXPECT_TRUE(rowLive(jti));
}


TEST_F(IdentityGatesDb, ChangePushesGoOnlyToASessionVerifiedAtThePush) {
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    const auto open = vaultFor(user);
    protect(vaultId);
    const auto s = signedIn(user);

    protocols::ws::ChangeNotifier notifier;
    std::vector<json> events;
    notifier.setDeliveryForTesting([&](const SessionPtr& to, const json& event) {
        if (to == s) events.push_back(event);
        return true;
    });
    (void)db::query::fs::ChangeLog::sequence();  // what earlier tests left pending
    const auto write = [&](const uint32_t id, const std::string& path) {
        const auto engine = engineOf(id);
        ASSERT_TRUE(vh::fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                                    .buffer = std::vector<uint8_t>{'x'}, .engine = engine,
                                                    .user = superUser, .overwrite = true}));
    };
    const auto pushedFor = [&](const uint32_t id) {
        notifier.tick();
        const bool any = std::ranges::any_of(events, [&](const json& e) {
            return e.at("data").at("vault_id") == id && !e.at("data").contains("subscribed");
        });
        events.clear();
        return any;
    };

    // RBAC decides who follows: an unverified session subscribes to a protected vault, and keeps it.
    const auto subscribed = run(s, [&] {
        const auto r = notifier.subscribe(s, {vaultId, open});
        return json{{"vault_ids", r.vault_ids}, {"refused", r.refused.size()}};
    });
    ASSERT_TRUE(subscribed.ok) << subscribed.code;
    EXPECT_EQ(subscribed.data.at("vault_ids"), json::array({vaultId, open}));
    EXPECT_EQ(subscribed.data.at("refused"), 0);

    write(vaultId, "/a.txt");
    write(open, "/a.txt");
    notifier.tick();
    EXPECT_TRUE(std::ranges::none_of(events, [&](const json& e) { return e.at("data").at("vault_id") == vaultId; }))
        << "unverified: nothing about the protected vault";
    EXPECT_TRUE(std::ranges::any_of(events, [&](const json& e) { return e.at("data").at("vault_id") == open; }))
        << "an unprotected vault pushes as before";
    events.clear();
    notifier.revalidateAll();
    EXPECT_EQ(notifier.subscriptions(*s), (std::vector<uint32_t>{vaultId, open})) << "still subscribed";

    ASSERT_TRUE(verifyWithPassword(s).ok);
    write(vaultId, "/b.txt");
    EXPECT_TRUE(pushedFor(vaultId)) << "verified at the push";
    EXPECT_GT(identity::status(s).expires_in->count(), 0);

    const auto second = signedIn(user);  // another sign-in of the same account isn't verified
    std::vector<json> secondEvents;
    notifier.setDeliveryForTesting([&](const SessionPtr& to, const json& event) {
        (to == s ? events : secondEvents).push_back(event);
        return true;
    });
    (void)run(second, [&] { return json{{"n", notifier.subscribe(second, {vaultId}).vault_ids.size()}}; });
    write(vaultId, "/c.txt");
    EXPECT_TRUE(pushedFor(vaultId));
    EXPECT_TRUE(secondEvents.empty());

    // Lock and idle expiry end the pushes; the subscription stays for the next check.
    ASSERT_TRUE(lock(s));
    write(vaultId, "/d.txt");
    EXPECT_FALSE(pushedFor(vaultId)) << "locked";
    ASSERT_TRUE(verifyWithPassword(s).ok);
    advanceClockForTesting(idle() - std::chrono::seconds(5));
    write(vaultId, "/e.txt");
    EXPECT_TRUE(pushedFor(vaultId));
    advanceClockForTesting(std::chrono::seconds(10));
    write(vaultId, "/f.txt");
    EXPECT_FALSE(pushedFor(vaultId)) << "a push doesn't slide the idle window, and it lapsed";
    EXPECT_FALSE(identity::status(s).verified);
    EXPECT_EQ(notifier.subscriptions(*s), (std::vector<uint32_t>{vaultId, open}));
    ASSERT_TRUE(verifyWithPassword(s).ok);
    write(vaultId, "/g.txt");
    EXPECT_TRUE(pushedFor(vaultId)) << "verified again: pushes resume without subscribing again";
}

TEST_F(IdentityGatesDb, ShareLinksThroughTheShareManagerOnlyWhenTheVaultAllowsThem) {
    using namespace vh::share;
    namespace shares = vh::test::shares;
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    protect(vaultId);

    Token::setPepperForTesting(std::vector<uint8_t>(32, 0x61));
    const auto store = std::make_shared<shares::FakeStore>();
    const auto manager = std::make_shared<vh::share::Manager>(store, std::make_shared<shares::FakeAuthorizer>(),
                                                   vh::share::ManagerOptions{.session_ttl_seconds = 600,
                                                                  .clock = [] { return shares::kNow; }});
    auto link = shares::makeLink(bit(Operation::Metadata) | bit(Operation::List) | bit(Operation::Download));
    link.vault_id = vaultId;
    const auto request = [&] { return shares::linkRequest(link, rbac::role::Vault::Reader().name); };
    const auto refusedCode = [](const auto& fn) {
        try {
            fn();
        } catch (const ops::Refused& e) {
            return e.code;
        }
        return std::string("none");
    };

    // Not allowed: a link can't be made.
    EXPECT_EQ(refusedCode([&] { (void)manager->createLink(rbac::Actor::human(user), request()); }),
              "identity_check_shares_not_allowed");

    // Allowed: made, opened and used.
    protect(vaultId, /*allowS3=*/false, /*allowShares=*/true);
    const auto created = manager->createLink(rbac::Actor::human(user), request());
    ASSERT_TRUE(created.link);
    const auto opened = manager->openPublicSession(created.public_token);
    ASSERT_TRUE(opened.ready());
    const auto principal = manager->resolvePrincipal(opened.session_token);
    ASSERT_TRUE(principal);
    EXPECT_TRUE(manager->authorize(*principal, Operation::Download, "/reports/a.pdf", TargetType::File).allowed);

    // Allowance withdrawn (tightening needs no check): the live link stops at its next use.
    protect(vaultId, /*allowS3=*/false, /*allowShares=*/false);
    const auto denied = manager->authorize(*principal, Operation::Download, "/reports/a.pdf", TargetType::File);
    EXPECT_FALSE(denied.allowed);
    EXPECT_EQ(denied.reason, "identity_check_shares_not_allowed");
    EXPECT_EQ(refusedCode([&] { (void)manager->resolvePrincipal(opened.session_token); }),
              "identity_check_shares_not_allowed");

    // Gate off: shares as before.
    (void)ops::vault_identity::set(superUser, {.vault_id = vaultId, .required = false});
    EXPECT_TRUE(manager->authorize(*principal, Operation::Download, "/reports/a.pdf", TargetType::File).allowed);
    Token::clearPepperForTesting();
}


// Packages of a protected vault: a list is shown, asks for nothing and keeps nothing open; opening one to change it asks, so
// that what was picked is never taken for gone.
TEST_F(IdentityGatesDb, ThePackagesOfAProtectedVaultAskWhenTheyAreOpened) {
    share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x57));
    const auto user = newUser("super_admin");
    const auto vaultId = vaultFor(user);
    const auto engine = engineOf(vaultId);
    ASSERT_TRUE(fs::Filesystem::createFile({.path = "/a.txt", .fuse_path = engine->vaultPathToFusePath("/a.txt"),
                                            .buffer = {'a'}, .engine = engine, .user = superUser, .overwrite = true}));
    const auto entry = db::query::fs::Entry::getFSEntryByPath(vaultId, "/a.txt");
    ASSERT_TRUE(entry);
    const auto package = share::packages::create(user, vaultId, {.name = "One", .picks = std::vector<share::PackagePick>{{.entry_id = entry->id}},
                                                                 .draft = false});
    protect(vaultId, false, true);
    const auto s = signedIn(user);
    const auto listed = [&] { return run(s, [&] { return json{{"n", share::packages::list(user).size()}}; }); };
    const auto opened = [&] { return run(s, [&] { return json{{"n", share::packages::get(user, package->link->id).picks.size()}}; }); };
    const auto locked = listed();
    ASSERT_TRUE(locked.ok) << locked.code << " " << locked.message;
    EXPECT_GE(locked.data.at("n"), 1);
    EXPECT_EQ(opened().code, "step_up_required");
    EXPECT_EQ(run(s, [&] { (void)share::packages::update(user, package->link->id, {.message = "Hi"}); return json::object(); }).code, "step_up_required");
    ASSERT_TRUE(verifyWithPassword(s).ok);
    EXPECT_EQ(opened().data.at("n"), 1);
    share::Token::clearPepperForTesting();
}

}
