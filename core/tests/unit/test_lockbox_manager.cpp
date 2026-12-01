// lockbox::Manager (design/core/lockbox.md "Lifecycle on the node", "Commands", "Openers"): the state machine over
// in-memory fakes, opener rules, ownership, limits, lazy expiry and restart-to-lost.
#include "../helpers/lockbox_fakes.hpp"
#include "lockbox/Manager.hpp"
#include "ops/Error.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace lb = vh::lockbox;
namespace lbt = vh::test::lockboxes;

namespace {

template <typename Fn>
std::string refusedCode(Fn&& fn) {
    try {
        fn();
        return "";
    } catch (const vh::ops::Refused& e) {
        return e.code;
    } catch (const vh::ops::Denied&) {
        return "denied";
    } catch (const vh::ops::NotFound&) {
        return "not_found";
    }
}

}

class LockboxManagerTest : public lbt::ManagerFixture {};

TEST_F(LockboxManagerTest, CreateStoresTheTemplateVerbatimAndReturnsTheTokenOnce) {
    const auto tmpl = lbt::simpleTemplate();
    const auto created = manager().create(console(), consoleRequest(tmpl));
    EXPECT_EQ(created.lockbox.state, lb::State::Open);
    EXPECT_EQ(created.lockbox.template_json, tmpl);
    EXPECT_EQ(created.lockbox.title, "Staging login");
    EXPECT_EQ(created.lockbox.template_sha256, lb::templateSha256(tmpl));
    EXPECT_EQ(created.lockbox.opener_kind, lb::OpenerKind::Console);
    EXPECT_EQ(created.lockbox.opener_wrap, "wrapped-key");
    EXPECT_FALSE(created.lockbox.opener_device_id);
    EXPECT_EQ(lb::toHex(created.lockbox.opener_key_sha256), lbt::kKeySha);
    EXPECT_EQ(created.lockbox.expires_at, lbt::kNow + 7 * 86400);
    EXPECT_TRUE(created.lockbox.token_hash.empty());  // never handed out
    EXPECT_TRUE(created.public_token.starts_with("vhl_"));
    EXPECT_EQ(created.public_url_path, "/lockbox#" + created.public_token);
    EXPECT_FALSE(store->rows.at(created.lockbox.id).token_hash.empty());
    EXPECT_EQ(audit->actions(), std::vector<std::string>{"lockbox.create"});
    EXPECT_EQ(audit->events[0].actor_user_id, kOwner);
    ASSERT_EQ(observer->changes.size(), 1u);
    EXPECT_EQ(observer->changes[0].second, lb::State::Open);
}

TEST_F(LockboxManagerTest, OpenerRulesFollowTheSession) {
    // A device session creates only device openers, bound to its own device.
    const auto d = manager().create(device(), deviceRequest());
    EXPECT_EQ(d.lockbox.opener_device_id, kOwnerDevice);
    EXPECT_FALSE(d.lockbox.opener_wrap);
    EXPECT_EQ(refusedCode([&] { (void)manager().create(device(), consoleRequest()); }), "denied");
    // A console session creates only console openers.
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), deviceRequest()); }), "denied");

    auto req = consoleRequest();
    req.opener.wrap.reset();
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), req); }), "lockbox_opener_invalid");
    req.opener.wrap = std::string(4097, 'w');
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), req); }), "lockbox_opener_invalid");
    req.opener.wrap = std::string(4096, 'w');
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), req); }), "");
    req.opener.wrap = "line\nbreak";
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), req); }), "lockbox_opener_invalid");

    auto dev = deviceRequest();
    dev.opener.wrap = "not for a device";
    EXPECT_EQ(refusedCode([&] { (void)manager().create(device(), dev); }), "lockbox_opener_invalid");
    dev = deviceRequest();
    dev.opener.key_sha256 = "abc";
    EXPECT_EQ(refusedCode([&] { (void)manager().create(device(), dev); }), "lockbox_opener_invalid");
}

TEST_F(LockboxManagerTest, CreateNeedsUseAndRespectsExpiryLimitsAndTheSwitch) {
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(kManager), consoleRequest()); }), "denied");

    auto req = consoleRequest();
    req.expires_in_seconds = 0;
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), req); }), "lockbox_expiry_invalid");
    req.expires_in_seconds = 30 * 86400 + 1;
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), req); }), "lockbox_expiry_invalid");
    req.expires_in_seconds = 30 * 86400;
    EXPECT_EQ(manager().create(console(), req).lockbox.expires_at, lbt::kNow + 30 * 86400);

    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), consoleRequest(R"({"v":1})")); }),
              "lockbox_template_invalid");

    options.enabled = false;
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), consoleRequest()); }), "lockbox_disabled");
}

TEST_F(LockboxManagerTest, MaxActivePerUserCountsOpenAndSealedOnly) {
    options.max_active_per_user = 2;
    const auto a = manager().create(console(), consoleRequest());
    (void)manager().create(console(), consoleRequest());
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), consoleRequest()); }), "lockbox_limit_reached");
    // Another user's quota is their own.
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(kOther), consoleRequest()); }), "");
    // A closed lockbox no longer counts.
    (void)manager().revoke(console(), a.lockbox.id);
    EXPECT_EQ(refusedCode([&] { (void)manager().create(console(), consoleRequest()); }), "");
}

TEST_F(LockboxManagerTest, PublicOpenShowsTheTemplateOnlyWhileOpen) {
    const auto created = manager().create(console(), consoleRequest());
    const auto opened = manager().publicOpen(created.public_token);
    EXPECT_EQ(opened.lockbox_id, created.lockbox.id);
    EXPECT_EQ(opened.state, lb::State::Open);
    EXPECT_EQ(opened.template_json, created.lockbox.template_json);

    EXPECT_EQ(refusedCode([&] { (void)manager().publicOpen("vhl_garbage"); }), "not_found");
    // A well-formed token with the wrong secret is unknown too.
    const auto wrong = created.public_token.substr(0, created.public_token.size() - 1) +
                       (created.public_token.back() == 'a' ? "b" : "a");
    EXPECT_EQ(refusedCode([&] { (void)manager().publicOpen(wrong); }), "not_found");

    (void)submit(created);
    const auto closed = manager().publicOpen(created.public_token);
    EXPECT_EQ(closed.state, lb::State::Sealed);
    EXPECT_FALSE(closed.template_json);
}

TEST_F(LockboxManagerTest, SubmitSealsOnceAndASecondSubmitIsRefused) {
    const auto created = manager().create(console(), consoleRequest());
    now += 60;
    const auto result = submit(created);
    EXPECT_EQ(result.lockbox_id, created.lockbox.id);
    EXPECT_EQ(result.sealed_at, now);

    const auto& row = store->rows.at(created.lockbox.id);
    EXPECT_EQ(row.state, lb::State::Sealed);
    EXPECT_EQ(row.sealed_until, now + 7 * 86400);
    EXPECT_EQ(row.submitter_address, "203.0.113.9");
    EXPECT_EQ(row.submitter_user_agent, "Browser/1");
    EXPECT_TRUE(sealed.contains(created.lockbox.id, now));

    EXPECT_EQ(refusedCode([&] { (void)submit(created); }), "lockbox_closed");
    EXPECT_EQ(sealed.size(now), 1u);
    const auto seals = std::ranges::count(audit->actions(), std::string("lockbox.seal"));
    EXPECT_EQ(seals, 1);
    EXPECT_EQ(audit->events.back().client_address, "203.0.113.9");
}

TEST_F(LockboxManagerTest, ASubmitThatLosesTheRaceDropsItsEnvelope) {
    const auto created = manager().create(console(), consoleRequest());
    store->loseNextSeal = true;
    EXPECT_EQ(refusedCode([&] { (void)submit(created); }), "lockbox_closed");
    EXPECT_FALSE(sealed.contains(created.lockbox.id, now));
    EXPECT_EQ(store->rows.at(created.lockbox.id).state, lb::State::Open);
}

TEST_F(LockboxManagerTest, SubmitValidatesTheEnvelope) {
    const auto created = manager().create(console(), consoleRequest());
    const auto bad = [&](const std::string& b64) {
        return refusedCode([&] {
            (void)manager().publicSubmit({.token = created.public_token, .envelope_base64 = b64});
        });
    };
    EXPECT_EQ(bad("not base64!"), "lockbox_envelope_invalid");
    EXPECT_EQ(bad(lbt::base64(lbt::envelopeFor(created.lockbox.id, created.lockbox.template_json + " "))),
              "lockbox_envelope_invalid");
    EXPECT_EQ(bad(lbt::base64(lbt::envelopeFor("00000000-0000-4000-8000-000000000099", created.lockbox.template_json))),
              "lockbox_envelope_invalid");
    EXPECT_EQ(bad(std::string(lb::kMaxEnvelopeBytes * 2, 'A')), "lockbox_envelope_invalid");
    EXPECT_EQ(store->rows.at(created.lockbox.id).state, lb::State::Open);
    EXPECT_EQ(sealed.size(now), 0u);
}

TEST_F(LockboxManagerTest, CollectIsForTheOwnersMatchingOpenerAndDoesNotWipe) {
    const auto c = manager().create(console(), consoleRequest());
    const auto d = manager().create(device(), deviceRequest());
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(), c.lockbox.id); }), "lockbox_not_sealed");
    (void)submit(c);
    (void)submit(d);

    const auto envelope = lbt::base64(lbt::envelopeFor(c.lockbox.id, c.lockbox.template_json));
    const auto got = manager().collect(console(), c.lockbox.id);
    EXPECT_EQ(got.envelope_base64, envelope);
    EXPECT_EQ(got.lockbox.state, lb::State::Sealed);
    EXPECT_EQ(manager().collect(console(), c.lockbox.id).envelope_base64, envelope);  // not wiped

    // Console lockbox: not from a device session. Device lockbox: only its own device.
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(device(), c.lockbox.id); }), "denied");
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(), d.lockbox.id); }), "denied");
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(device(kOwner, 99), d.lockbox.id); }), "denied");
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(device(), d.lockbox.id); }), "");
    // Someone else: as if it did not exist. manage_all: visible, but never collectable.
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(kOther), c.lockbox.id); }), "not_found");
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(kManager), c.lockbox.id); }), "denied");
    EXPECT_EQ(std::ranges::count(audit->actions(), std::string("lockbox.collect")), 3);
}

TEST_F(LockboxManagerTest, PurgeMovesSealedToCollectedAndWipes) {
    const auto c = manager().create(console(), consoleRequest());
    EXPECT_EQ(refusedCode([&] { (void)manager().purge(console(), c.lockbox.id); }), "lockbox_not_sealed");
    (void)submit(c);
    EXPECT_EQ(refusedCode([&] { (void)manager().purge(console(kManager), c.lockbox.id); }), "not_found");
    const auto purged = manager().purge(console(), c.lockbox.id);
    EXPECT_EQ(purged.state, lb::State::Collected);
    EXPECT_EQ(purged.closed_at, now);
    EXPECT_FALSE(sealed.contains(c.lockbox.id, now));
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(), c.lockbox.id); }), "lockbox_not_sealed");
    EXPECT_EQ(manager().publicOpen(c.public_token).state, lb::State::Collected);
}

TEST_F(LockboxManagerTest, RevokeClosesOpenOrSealedForTheOwnerOrAManager) {
    const auto open = manager().create(console(), consoleRequest());
    const auto sealedOne = manager().create(console(), consoleRequest());
    (void)submit(sealedOne);

    EXPECT_EQ(refusedCode([&] { (void)manager().revoke(console(kOther), open.lockbox.id); }), "not_found");
    EXPECT_EQ(manager().revoke(console(), open.lockbox.id).state, lb::State::Revoked);
    EXPECT_EQ(refusedCode([&] { (void)submit(open); }), "lockbox_closed");

    const auto byManager = manager().revoke(console(kManager), sealedOne.lockbox.id);
    EXPECT_EQ(byManager.state, lb::State::Revoked);
    EXPECT_FALSE(byManager.opener_wrap);  // not the owner's view
    EXPECT_FALSE(sealed.contains(sealedOne.lockbox.id, now));
    EXPECT_EQ(refusedCode([&] { (void)manager().revoke(console(), open.lockbox.id); }), "lockbox_closed");
}

TEST_F(LockboxManagerTest, DeleteRemovesOnlyTerminalRows) {
    const auto c = manager().create(console(), consoleRequest());
    EXPECT_EQ(refusedCode([&] { manager().remove(console(), c.lockbox.id); }), "lockbox_not_terminal");
    (void)manager().revoke(console(), c.lockbox.id);
    EXPECT_EQ(refusedCode([&] { manager().remove(console(kOther), c.lockbox.id); }), "not_found");
    manager().remove(console(), c.lockbox.id);
    EXPECT_FALSE(store->rows.contains(c.lockbox.id));
    EXPECT_EQ(refusedCode([&] { manager().remove(console(), c.lockbox.id); }), "not_found");

    const auto other = manager().create(console(kOther), consoleRequest());
    (void)manager().revoke(console(kOther), other.lockbox.id);
    manager().remove(console(kManager), other.lockbox.id);
    EXPECT_FALSE(store->rows.contains(other.lockbox.id));
}

TEST_F(LockboxManagerTest, ListAndGetShowWhatTheCallerMaySee) {
    const auto mine = manager().create(console(), consoleRequest());
    const auto theirs = manager().create(console(kOther), consoleRequest());

    const auto own = manager().list(console(), lb::ListScope::Own);
    ASSERT_EQ(own.size(), 1u);
    EXPECT_EQ(own[0].id, mine.lockbox.id);
    EXPECT_TRUE(own[0].template_json.empty());  // metadata only
    EXPECT_FALSE(own[0].opener_wrap);
    EXPECT_TRUE(own[0].token_hash.empty());

    EXPECT_EQ(refusedCode([&] { (void)manager().list(console(), lb::ListScope::All); }), "denied");
    EXPECT_EQ(manager().list(console(kManager), lb::ListScope::All).size(), 2u);

    const auto got = manager().get(console(), mine.lockbox.id);
    EXPECT_EQ(got.template_json, mine.lockbox.template_json);
    EXPECT_EQ(got.opener_wrap, "wrapped-key");
    EXPECT_EQ(refusedCode([&] { (void)manager().get(console(), theirs.lockbox.id); }), "not_found");
    const auto managed = manager().get(console(kManager), theirs.lockbox.id);
    EXPECT_EQ(managed.template_json, theirs.lockbox.template_json);
    EXPECT_FALSE(managed.opener_wrap);  // only the owner gets the wrap
    EXPECT_EQ(refusedCode([&] { (void)manager().get(console(), "not-a-uuid"); }), "not_found");
}

TEST_F(LockboxManagerTest, OpenLockboxesExpireLazily) {
    auto req = consoleRequest();
    req.expires_in_seconds = 100;
    const auto c = manager().create(console(), req);
    now += 99;
    EXPECT_EQ(manager().publicOpen(c.public_token).state, lb::State::Open);
    now += 1;
    const auto opened = manager().publicOpen(c.public_token);
    EXPECT_EQ(opened.state, lb::State::Expired);
    EXPECT_FALSE(opened.template_json);
    EXPECT_EQ(refusedCode([&] { (void)submit(c); }), "lockbox_closed");
    EXPECT_EQ(std::ranges::count(audit->actions(), std::string("lockbox.expire")), 1);
    EXPECT_EQ(observer->changes.back(), std::make_pair(c.lockbox.id, lb::State::Expired));
}

TEST_F(LockboxManagerTest, SealedLockboxesExpireAtTheirRetentionAndAreWiped) {
    const auto c = manager().create(console(), consoleRequest());
    (void)submit(c);
    now += 7 * 86400 - 1;
    EXPECT_EQ(manager().get(console(), c.lockbox.id).state, lb::State::Sealed);
    now += 1;
    // list settles every due row first.
    const auto rows = manager().list(console(), lb::ListScope::Own);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].state, lb::State::Expired);
    EXPECT_EQ(sealed.size(now), 0u);
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(), c.lockbox.id); }), "lockbox_not_sealed");
}

TEST_F(LockboxManagerTest, ARestartTurnsSealedIntoLost) {
    const auto open = manager().create(console(), consoleRequest());
    const auto sealedOne = manager().create(console(), consoleRequest());
    (void)submit(sealedOne);

    // The process ends: memory is gone, the rows remain.
    sealed.clear();
    EXPECT_EQ(manager().markSealedAsLostAtStartup(), 1u);
    EXPECT_EQ(store->rows.at(sealedOne.lockbox.id).state, lb::State::Lost);
    EXPECT_EQ(store->rows.at(sealedOne.lockbox.id).closed_at, now);
    EXPECT_EQ(store->rows.at(open.lockbox.id).state, lb::State::Open);
    EXPECT_EQ(audit->events.back().action, "lockbox.lost");
    EXPECT_FALSE(audit->events.back().actor_user_id);
    EXPECT_EQ(manager().markSealedAsLostAtStartup(), 0u);
    EXPECT_EQ(manager().publicOpen(sealedOne.public_token).state, lb::State::Lost);
}

TEST_F(LockboxManagerTest, ASealedRowWithNoEnvelopeSettlesToLost) {
    const auto c = manager().create(console(), consoleRequest());
    (void)submit(c);
    sealed.clear();  // e.g. startup marking failed
    EXPECT_EQ(manager().get(console(), c.lockbox.id).state, lb::State::Lost);
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(), c.lockbox.id); }), "lockbox_not_sealed");
}

TEST_F(LockboxManagerTest, DisabledKeepsExistingLockboxesManageable) {
    const auto c = manager().create(console(), consoleRequest());
    (void)submit(c);
    options.enabled = false;
    EXPECT_EQ(refusedCode([&] { (void)manager().publicOpen(c.public_token); }), "lockbox_disabled");
    EXPECT_EQ(refusedCode([&] { (void)manager().collect(console(), c.lockbox.id); }), "");
    EXPECT_EQ(manager().purge(console(), c.lockbox.id).state, lb::State::Collected);
    EXPECT_EQ(manager().list(console(), lb::ListScope::Own).size(), 1u);
}

TEST_F(LockboxManagerTest, HookFailuresDoNotUndoTheOperation) {
    struct Throwing final : lb::Observer, lb::AuditSink {
        void changed(const lb::Lockbox&) override { throw std::runtime_error("push failed"); }
        void record(const lb::AuditEvent&) override { throw std::runtime_error("audit failed"); }
    };
    const auto t = std::make_shared<Throwing>();
    options.observer = t;
    options.audit = t;
    const auto c = manager().create(console(), consoleRequest());
    EXPECT_EQ(store->rows.at(c.lockbox.id).state, lb::State::Open);
}
