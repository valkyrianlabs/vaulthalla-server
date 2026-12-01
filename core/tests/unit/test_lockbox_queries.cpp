// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Lockbox on Postgres (migration 175): the query store's compare-and-set transitions, lazy expiry and restart-to-lost
// against real rows, the default authorizer over the seeded roles, and one Manager round trip over the query store.
#include "../helpers/db_suite.hpp"
#include "../helpers/lockbox_fakes.hpp"
#include "db/Transactions.hpp"
#include "db/query/lockbox/Lockbox.hpp"
#include "lockbox/Authorizer.hpp"
#include "lockbox/Manager.hpp"
#include "lockbox/SealedStore.hpp"
#include "lockbox/Store.hpp"
#include "lockbox/Template.hpp"
#include "lockbox/Token.hpp"
#include "ops/Error.hpp"
#include "share/Token.hpp"

#include <gtest/gtest.h>
#include <pqxx/pqxx>

#include <string>

namespace lb = vh::lockbox;
namespace lbt = vh::test::lockboxes;

class LockboxQueryTest : public vh::test::db::Suite {
protected:
    inline static uint32_t ownerId = 0;
    inline static uint32_t plainUserId = 0;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_lockbox_queries")) return;
        vh::share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x4c));
        ownerId = superUser->id;
        vh::db::Transactions::exec("LockboxQueryTest::seed", [&](pqxx::work& txn) {
            plainUserId = txn.exec("INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
                                   pqxx::params{"lockbox_plain_user", "lockbox-plain@vaulthalla.test", "hash"})
                              .one_field_ref()
                              .as<uint32_t>();
        });
    }

    static void TearDownTestSuite() {
        vh::share::Token::clearPepperForTesting();
        tearDownDbSuite();
    }

    static lb::NewLockbox newRow(const std::time_t createdAt, const std::time_t expiresAt,
                                 const lb::OpenerKind kind = lb::OpenerKind::Console) {
        const auto tmpl = lbt::simpleTemplate();
        const auto token = lb::issueToken();
        return {.owner_id = ownerId, .title = "Staging login", .template_json = tmpl,
                .template_sha256 = lb::templateSha256(tmpl), .token_lookup_id = token.lookup_id,
                .token_hash = token.hash, .opener_kind = kind,
                .opener_device_id = kind == lb::OpenerKind::Device ? std::optional<uint32_t>(12) : std::nullopt,
                .opener_wrap = kind == lb::OpenerKind::Console ? std::optional<std::string>("wrap") : std::nullopt,
                .opener_key_sha256 = *lb::sha256FromHex(lbt::kKeySha), .created_at = createdAt,
                .expires_at = expiresAt};
    }
};

TEST_F(LockboxQueryTest, InsertGetAndListRoundTripEveryColumn) {
    using Q = vh::db::query::lockbox::Lockbox;
    const auto row = newRow(lbt::kNow, lbt::kNow + 3600, lb::OpenerKind::Device);
    const auto created = Q::insert(row);
    EXPECT_EQ(created.owner_id, ownerId);
    EXPECT_EQ(created.state, lb::State::Open);
    EXPECT_EQ(created.template_json, row.template_json);
    EXPECT_EQ(created.template_sha256, row.template_sha256);
    EXPECT_EQ(created.token_lookup_id, row.token_lookup_id);
    EXPECT_EQ(created.token_hash, row.token_hash);
    EXPECT_EQ(created.opener_kind, lb::OpenerKind::Device);
    EXPECT_EQ(created.opener_device_id, 12u);
    EXPECT_FALSE(created.opener_wrap);
    EXPECT_EQ(created.opener_key_sha256, row.opener_key_sha256);
    EXPECT_EQ(created.created_at, lbt::kNow);
    EXPECT_EQ(created.expires_at, lbt::kNow + 3600);
    EXPECT_FALSE(created.sealed_at);
    EXPECT_FALSE(created.closed_at);

    EXPECT_EQ(Q::get(created.id)->id, created.id);
    EXPECT_EQ(Q::getByLookupId(row.token_lookup_id)->id, created.id);
    EXPECT_FALSE(Q::get("not-a-uuid"));
    EXPECT_FALSE(Q::get("00000000-0000-4000-8000-000000000000"));
    const auto listed = Q::listForOwner(ownerId);
    EXPECT_TRUE(std::ranges::any_of(listed, [&](const auto& l) { return l.id == created.id; }));
    EXPECT_TRUE(Q::listForOwner(plainUserId).empty());
    EXPECT_GE(Q::countLive(ownerId), 1u);

    // The opener columns must agree with the kind.
    auto broken = newRow(lbt::kNow, lbt::kNow + 3600);
    broken.opener_wrap.reset();
    EXPECT_ANY_THROW((void)Q::insert(broken));
}

TEST_F(LockboxQueryTest, SealIsOneAtomicTransitionAndRespectsExpiry) {
    using Q = vh::db::query::lockbox::Lockbox;
    const auto open = Q::insert(newRow(lbt::kNow, lbt::kNow + 3600));
    const auto sealedRow = Q::seal({.id = open.id, .sealed_at = lbt::kNow + 10, .sealed_until = lbt::kNow + 1000,
                                    .submitter_address = "198.51.100.4", .submitter_user_agent = "UA/2"});
    ASSERT_TRUE(sealedRow);
    EXPECT_EQ(sealedRow->state, lb::State::Sealed);
    EXPECT_EQ(sealedRow->sealed_at, lbt::kNow + 10);
    EXPECT_EQ(sealedRow->sealed_until, lbt::kNow + 1000);
    EXPECT_EQ(sealedRow->submitter_address, "198.51.100.4");
    EXPECT_FALSE(Q::seal({.id = open.id, .sealed_at = lbt::kNow + 11, .sealed_until = lbt::kNow + 1000}));

    const auto late = Q::insert(newRow(lbt::kNow, lbt::kNow + 60));
    EXPECT_FALSE(Q::seal({.id = late.id, .sealed_at = lbt::kNow + 60, .sealed_until = lbt::kNow + 1000}));
    EXPECT_EQ(Q::get(late.id)->state, lb::State::Open);
}

TEST_F(LockboxQueryTest, TransitionsExpiryLostAndDelete) {
    using Q = vh::db::query::lockbox::Lockbox;
    const auto a = Q::insert(newRow(lbt::kNow, lbt::kNow + 3600));
    EXPECT_FALSE(Q::transition(a.id, {lb::State::Sealed}, lb::State::Collected, lbt::kNow + 5));
    const auto revoked = Q::transition(a.id, {lb::State::Open, lb::State::Sealed}, lb::State::Revoked, lbt::kNow + 5);
    ASSERT_TRUE(revoked);
    EXPECT_EQ(revoked->state, lb::State::Revoked);
    EXPECT_EQ(revoked->closed_at, lbt::kNow + 5);
    EXPECT_TRUE(Q::removeTerminal(a.id));
    EXPECT_FALSE(Q::get(a.id));

    const auto stillOpen = Q::insert(newRow(lbt::kNow, lbt::kNow + 3600));
    EXPECT_FALSE(Q::removeTerminal(stillOpen.id));

    // Expiry: an open row past expires_at, a sealed row past sealed_until.
    const auto dueOpen = Q::insert(newRow(lbt::kNow, lbt::kNow + 100));
    const auto dueSealed = Q::insert(newRow(lbt::kNow, lbt::kNow + 100));
    ASSERT_TRUE(Q::seal({.id = dueSealed.id, .sealed_at = lbt::kNow + 1, .sealed_until = lbt::kNow + 200}));
    const auto expired = Q::expireDue(lbt::kNow + 150);
    EXPECT_TRUE(std::ranges::any_of(expired, [&](const auto& l) { return l.id == dueOpen.id; }));
    EXPECT_FALSE(std::ranges::any_of(expired, [&](const auto& l) { return l.id == dueSealed.id; }));
    EXPECT_EQ(Q::get(dueOpen.id)->state, lb::State::Expired);
    EXPECT_EQ(Q::get(dueOpen.id)->closed_at, lbt::kNow + 150);
    (void)Q::expireDue(lbt::kNow + 200);
    EXPECT_EQ(Q::get(dueSealed.id)->state, lb::State::Expired);

    // Restart: every sealed row is lost (this one and any an earlier test left sealed), and nothing else.
    const auto sealedRow = Q::insert(newRow(lbt::kNow, lbt::kNow + 3600));
    ASSERT_TRUE(Q::seal({.id = sealedRow.id, .sealed_at = lbt::kNow + 1, .sealed_until = lbt::kNow + 3000}));
    const auto lost = Q::markAllSealedLost(lbt::kNow + 2);
    EXPECT_TRUE(std::ranges::any_of(lost, [&](const auto& l) { return l.id == sealedRow.id; }));
    EXPECT_FALSE(std::ranges::any_of(lost, [&](const auto& l) { return l.id == stillOpen.id; }));
    for (const auto& l : lost) EXPECT_EQ(l.state, lb::State::Lost);
    EXPECT_EQ(Q::get(sealedRow.id)->closed_at, lbt::kNow + 2);
    EXPECT_TRUE(Q::markAllSealedLost(lbt::kNow + 3).empty());
}

TEST_F(LockboxQueryTest, SuperAdminsHoldBothPermissionsAndPlainUsersNeither) {
    const auto bits = vh::db::Transactions::exec("LockboxQueryTest::bits", [](pqxx::work& txn) {
        return txn.exec("SELECT lockbox_permissions::text FROM admin_role WHERE name = 'super_admin'")
            .one_field_ref()
            .as<std::string>();
    });
    EXPECT_EQ(bits, "00000011");
    const auto authz = lb::makeDefaultAuthorizer();
    EXPECT_TRUE(authz->canUse(ownerId));
    EXPECT_TRUE(authz->canManageAll(ownerId));
    EXPECT_FALSE(authz->canUse(plainUserId));
    EXPECT_FALSE(authz->canManageAll(plainUserId));
    EXPECT_FALSE(authz->canUse(0));
}

TEST_F(LockboxQueryTest, AManagerRoundTripOverThePostgresStore) {
    lb::SealedStore sealed;
    std::time_t now = lbt::kNow;
    lb::ManagerOptions options;
    options.clock = [&now] { return now; };
    lb::Manager manager(lb::makeQueryStore(), lb::makeDefaultAuthorizer(), sealed, options);
    const lb::Caller owner{.user_id = ownerId};

    const auto created = manager.create(owner, {.template_json = lbt::simpleTemplate(),
                                                .opener = {.kind = lb::OpenerKind::Console,
                                                           .key_sha256 = lbt::kKeySha, .wrap = "wrapped"}});
    EXPECT_EQ(manager.publicOpen(created.public_token).state, lb::State::Open);
    now += 5;
    const auto envelope = lbt::base64(lbt::envelopeFor(created.lockbox.id, created.lockbox.template_json));
    (void)manager.publicSubmit({.token = created.public_token, .envelope_base64 = envelope,
                                .client_address = "192.0.2.1"});
    EXPECT_THROW((void)manager.publicSubmit({.token = created.public_token, .envelope_base64 = envelope}),
                 vh::ops::Refused);
    EXPECT_EQ(manager.collect(owner, created.lockbox.id).envelope_base64, envelope);
    EXPECT_EQ(manager.purge(owner, created.lockbox.id).state, lb::State::Collected);
    EXPECT_EQ(sealed.size(now), 0u);
    manager.remove(owner, created.lockbox.id);
    EXPECT_THROW((void)manager.get(owner, created.lockbox.id), vh::ops::NotFound);
}
