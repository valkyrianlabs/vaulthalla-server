// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// API keys through both surfaces (Phase 2). vault::APIKeyManager used to hide its own "key belongs to the caller"
// rule under the resolver: the web passed the caller's id and refused admins the resolver allowed, the CLI passed
// the key owner's id and skipped it, and CloudEngine passed the vault owner's id, so an S3 vault using a key its
// owner may consume but does not own could not build its engine. Authorization now lives once in ops::api_keys.

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"
#include "db/Transactions.hpp"
#include "db/query/identities/User.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/vault/APIKey.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "ops/APIKeys.hpp"
#include "ops/Error.hpp"
#include "ops/Roles.hpp"
#include "ops/Users.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/vault/APIKeys.hpp"
#include "runtime/Deps.hpp"
#include "storage/Manager.hpp"
#include "vault/APIKeyManager.hpp"
#include "db/query/vault/Remote.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <string>

namespace vh::test_ops_parity_api_keys {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;

using vh::test::parity::tag;

class APIKeyParityTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;
    inline static UserPtr alice, bob;

    static UserPtr createUser(const std::string& name, const std::string& roleName) {
        auto user = vh::test::identities::createUser(name, db::query::rbac::role::Admin::get(roleName), name + "@vaulthalla.test", "x", std::nullopt);
        return vh::identities::manager().user(user->id);
    }

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_ops_parity_api_keys")) return;
        router = test::parity::shellRouter();
        protocols::shell::commands::registerAPIKeyCommands(router);

        superUser = createUser("ak_super_" + tag(), "super_admin");
        // Users who may manage only their own keys (no built-in role is that narrow).
        const auto selfOnly = "ak_self_only_" + tag();
        (void)ops::roles::createAdminRole(superUser, {.name = selfOnly, .permissions = {.changes = {
            {"admin.keys.api.self.view", true}, {"admin.keys.api.self.create", true},
            {"admin.keys.api.self.remove", true}, {"admin.keys.api.self.consume", true}}}}, "test");
        alice = createUser("ak_alice_" + tag(), selfOnly);
        bob = createUser("ak_bob_" + tag(), selfOnly);
    }

    static void TearDownTestSuite() { tearDownDbSuite(); }

    static int cli(const std::string& line, const UserPtr& user) { return test::parity::cli(*router, line, user).first; }
    static std::shared_ptr<protocols::ws::Session> ws(const UserPtr& user) { return test::parity::ws(user); }

    static unsigned int seedKey(const UserPtr& owner) {
        auto key = std::make_shared<vault::model::APIKey>(owner->id, "ak_key_" + tag(), vault::model::S3Provider::AWS,
                                                          "AKIATESTACCESSKEY000", "secret-value-0000000000000000000000000",
                                                          "us-east-1", "https://s3.example.com");
        return runtime::Deps::get().apiKeyManager->addAPIKey(key);
    }

    static unsigned int bindS3Vault(const UserPtr& owner, const unsigned int keyId, const std::string& bucket,
                                    std::string name = {}) {
        if (name.empty()) name = "ak_vault_" + tag();
        return db::Transactions::exec("APIKeyParityTest::bindS3Vault", [&](pqxx::work& txn) {
            const auto id = txn.exec(
                "INSERT INTO vault (type, name, owner_id, mount_point, description, uid) VALUES ('s3', $1, $2, $3, '', gen_random_uuid()) RETURNING id",
                pqxx::params{name, owner->id, name.substr(0, 30)}).one_field_ref().as<unsigned int>();
            txn.exec("INSERT INTO s3 (vault_id, storage_layout) VALUES ($1, 'path_v0')", pqxx::params{id});
            (void)db::query::vault::Remote::bind(txn, id, keyId, bucket, std::nullopt);
            txn.exec("WITH ins AS (INSERT INTO sync (vault_id, interval) VALUES ($1, 300) RETURNING id) "
                     "INSERT INTO rsync (sync_id, strategy, conflict_policy) SELECT id, 'cache', 'keep_remote' FROM ins",
                     pqxx::params{id});
            return id;
        });
    }

    // The key the vault's bucket is bound with; 0 when the row is gone.
    static unsigned int boundKey(const unsigned int vaultId) {
        return db::Transactions::exec("APIKeyParityTest::boundKey", [&](pqxx::work& txn) -> unsigned int {
            const auto res = txn.exec("SELECT api_key_id FROM vault_remote WHERE vault_id = $1", pqxx::params{vaultId});
            return res.empty() ? 0u : res.one_field_ref().as<unsigned int>();
        });
    }
};

TEST_F(APIKeyParityTest, CliAndWsCreateTheSameKeyForTheCaller) {
    const auto cliName = "ak_cli_" + tag(), wsName = "ak_ws_" + tag();
    ASSERT_EQ(test::parity::cliWithSecrets(*router, "api-key create " + cliName + " --access AKIACLI --provider aws --endpoint https://s3.example.com",
                                           alice, {"s3cr3t"}).first, 0);
    (void)protocols::ws::handler::APIKeys::add(json{{"name", wsName}, {"provider", "AWS"}, {"access_key", "AKIAWS"},
        {"secret_access_key", "s3cr3t"}, {"region", "auto"}, {"endpoint", "https://s3.example.com"}}, ws(alice));

    const auto a = db::query::vault::APIKey::getAPIKey(cliName), b = db::query::vault::APIKey::getAPIKey(wsName);
    ASSERT_TRUE(a && b);
    EXPECT_EQ(a->user_id, alice->id);
    EXPECT_EQ(b->user_id, alice->id);
    EXPECT_EQ(a->provider, b->provider);
    EXPECT_EQ(a->region, b->region);
    // The secret is sealed: the stored row never carries plaintext.
    EXPECT_TRUE(a->secret_access_key.empty());
}

// A secret key is typed or read from standard input. Given as an argument it is refused, not used and not repeated.
TEST_F(APIKeyParityTest, TheSecretKeyIsNeverAnArgument) {
    using test::terminal::At;
    const auto run = [&](const std::string& line, const std::vector<std::string>& secrets, const At at = At::Pipe) {
        auto said = test::parity::cliWithSecrets(*router, line, superUser, secrets, at);
        EXPECT_EQ(said.second.find("hunter2"), std::string::npos) << line << ": " << said.second;
        return said;
    };
    const auto secretOf = [](const std::string& name) {
        const auto key = db::query::vault::APIKey::getAPIKey(name);
        return key ? runtime::Deps::get().apiKeyManager->getAPIKey(key->id)->secret_access_key : std::string("(no key)");
    };
    const auto name = "ak_asks_" + tag();
    const auto create = "api-key create " + name + " --provider other --access AKIAASKS --endpoint https://s3.example.com";
    for (const auto* given : {" --secret hunter2", " --secret 'hunter2 and more'"}) {
        const auto refused = run(create + given, {"hunter2-piped"});
        EXPECT_NE(refused.first, 0);
        EXPECT_NE(refused.second.find("--secret takes no value"), std::string::npos) << refused.second;
        EXPECT_NE(refused.second.find("standard input: vh api-key create"), std::string::npos) << refused.second;
    }
    EXPECT_EQ(secretOf(name), "(no key)");
    EXPECT_NE(run("api-key create " + name + " --provider other --access AKIAASKS", {"hunter2"}).second.find("--endpoint"), std::string::npos);
    EXPECT_NE(cli(create, superUser), 0) << "nobody to ask";

    ASSERT_EQ(run(create, {"hunter2-typed"}, At::Terminal).first, 0);
    EXPECT_EQ(secretOf(name), "hunter2-typed");
    const auto refused = run("api-key update " + name + " --secret hunter2", {"hunter2-piped"});
    EXPECT_NE(refused.first, 0);
    EXPECT_NE(refused.second.find("standard input: vh api-key update"), std::string::npos) << refused.second;
    EXPECT_EQ(secretOf(name), "hunter2-typed");
    ASSERT_EQ(run("api-key update " + name + " --secret", {"hunter2-piped"}).first, 0);
    EXPECT_EQ(secretOf(name), "hunter2-piped");
    EXPECT_EQ(run("api-key update " + name + " --region eu-1", {}).first, 0) << "nothing is asked for what stays";

    const protocols::shell::AgentCallScope agent;
    EXPECT_NE(cli("api-key update " + name + " --secret", superUser), 0);
}

TEST_F(APIKeyParityTest, OwnersAndPrivilegedAdminsRemoveKeysOnBothSurfaces) {
    const auto viaCli = seedKey(alice), viaWs = seedKey(alice);
    // Someone with no rights over alice's keys is refused on both surfaces.
    EXPECT_NE(cli("api-key delete " + std::to_string(viaCli), bob), 0);
    EXPECT_THROW((void)protocols::ws::handler::APIKeys::remove(json{{"id", viaWs}}, ws(bob)), std::exception);
    EXPECT_TRUE(db::query::vault::APIKey::getAPIKey(viaCli));
    EXPECT_TRUE(db::query::vault::APIKey::getAPIKey(viaWs));

    // An admin the resolver allows succeeds on both (the web used to refuse: "does not belong to the user").
    EXPECT_EQ(cli("api-key delete " + std::to_string(viaCli), superUser), 0);
    EXPECT_NO_THROW((void)protocols::ws::handler::APIKeys::remove(json{{"id", viaWs}}, ws(superUser)));
    EXPECT_FALSE(db::query::vault::APIKey::getAPIKey(viaCli));
    EXPECT_FALSE(db::query::vault::APIKey::getAPIKey(viaWs));

    // The owner removes their own key.
    const auto own = seedKey(bob);
    EXPECT_EQ(cli("api-key delete " + std::to_string(own), bob), 0);
    EXPECT_FALSE(db::query::vault::APIKey::getAPIKey(own));
}

TEST_F(APIKeyParityTest, VisibilityMatchesAcrossSurfaces) {
    const auto alicesKey = seedKey(alice);
    EXPECT_NE(cli("api-key info " + std::to_string(alicesKey), bob), 0);
    EXPECT_THROW((void)protocols::ws::handler::APIKeys::get(json{{"id", alicesKey}}, ws(bob)), std::exception);
    EXPECT_EQ(cli("api-key info " + std::to_string(alicesKey), alice), 0);
    const auto got = protocols::ws::handler::APIKeys::get(json{{"id", alicesKey}}, ws(alice));
    EXPECT_EQ(got.at("api_key").at("api_key_id").get<unsigned int>(), alicesKey);
    EXPECT_FALSE(got.dump().contains("secret-value")) << "get must not expose the secret";

    // #154: a real array, not the array JSON-encoded into a string.
    const auto listed = protocols::ws::handler::APIKeys::list(ws(bob)).at("keys");
    ASSERT_TRUE(listed.is_array());
    for (const auto& k : listed) EXPECT_NE(k.at("user_id").get<unsigned int>(), alice->id) << "bob sees alice's key";
    const auto own = protocols::ws::handler::APIKeys::list(ws(alice)).at("keys");
    ASSERT_TRUE(own.is_array());
    EXPECT_TRUE(std::ranges::any_of(own, [&](const json& k) { return k.at("api_key_id").get<unsigned int>() == alicesKey; }));
}

// #137: an edit used to be delete + re-create, and the delete cascaded into every vault's s3 row.
TEST_F(APIKeyParityTest, UpdateEditsInPlaceKeepingTheIdAndEveryVaultBinding) {
    const auto keyId = seedKey(superUser);
    const auto vaultId = bindS3Vault(alice, keyId, "ak-update-bucket");
    const auto before = db::query::vault::APIKey::getAPIKey(keyId);

    // Without keys.api edit (alice's self-only role has none) the edit is refused and nothing changes.
    EXPECT_THROW((void)protocols::ws::handler::APIKeys::update(json{{"id", keyId}, {"name", "nope"}}, ws(alice)),
                 ops::Denied);

    const auto renamed = "ak_renamed_" + tag();
    const auto updated = protocols::ws::handler::APIKeys::update(json{
        {"id", keyId}, {"name", renamed}, {"provider", "Cloudflare R2"}, {"region", "auto"},
        {"endpoint", "https://r2.example.com"}, {"access_key", "AKIAROTATED"}, {"secret_access_key", ""}}, ws(superUser));
    EXPECT_EQ(updated.at("api_key").at("api_key_id").get<unsigned int>(), keyId);
    EXPECT_FALSE(updated.dump().contains("secret-value"));

    auto after = db::query::vault::APIKey::getAPIKey(keyId);
    ASSERT_TRUE(after);
    EXPECT_EQ(after->name, renamed);
    EXPECT_EQ(after->provider, vault::model::S3Provider::CloudflareR2);
    EXPECT_EQ(after->access_key, "AKIAROTATED");
    EXPECT_EQ(after->endpoint, "https://r2.example.com");
    // An empty secret keeps the sealed one.
    EXPECT_EQ(after->encrypted_secret_access_key, before->encrypted_secret_access_key);
    EXPECT_EQ(runtime::Deps::get().apiKeyManager->getAPIKey(keyId)->secret_access_key, "secret-value-0000000000000000000000000");
    EXPECT_EQ(boundKey(vaultId), keyId) << "the vault lost its S3 binding";

    // A new secret is re-sealed in place.
    (void)protocols::ws::handler::APIKeys::update(json{{"id", keyId}, {"secret_access_key", "rotated-secret"}}, ws(superUser));
    after = db::query::vault::APIKey::getAPIKey(keyId);
    EXPECT_NE(after->encrypted_secret_access_key, before->encrypted_secret_access_key);
    EXPECT_EQ(runtime::Deps::get().apiKeyManager->getAPIKey(keyId)->secret_access_key, "rotated-secret");
    EXPECT_EQ(after->name, renamed) << "omitted fields keep their value";
    EXPECT_EQ(boundKey(vaultId), keyId);

    EXPECT_THROW((void)protocols::ws::handler::APIKeys::update(json{{"id", keyId}, {"name", ""}}, ws(superUser)), ops::Invalid);
}

TEST_F(APIKeyParityTest, RemoveRefusesWhileAVaultUsesTheKeyOnBothSurfaces) {
    const auto keyId = seedKey(superUser);
    const auto vaultName = "ak_bound_" + tag();
    const auto vaultId = bindS3Vault(alice, keyId, "ak-remove-bucket", vaultName);

    EXPECT_NE(cli("api-key delete " + std::to_string(keyId), superUser), 0);
    try {
        (void)protocols::ws::handler::APIKeys::remove(json{{"id", keyId}}, ws(superUser));
        ADD_FAILURE() << "an in-use key was removed";
    } catch (const ops::Invalid& e) {
        EXPECT_TRUE(std::string(e.what()).contains(vaultName)) << e.what();
    }
    EXPECT_TRUE(db::query::vault::APIKey::getAPIKey(keyId));
    EXPECT_EQ(boundKey(vaultId), keyId);

    // The database refuses as well (migration 099: ON DELETE RESTRICT, was CASCADE).
    EXPECT_THROW(db::Transactions::exec("APIKeyParityTest::rawDelete", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM api_keys WHERE id = $1", pqxx::params{keyId});
    }), pqxx::foreign_key_violation);
    EXPECT_EQ(boundKey(vaultId), keyId);

    // Deleting the account that owns a key a surviving vault uses is refused up front, before anything changes.
    const auto owner = createUser("ak_owner_" + tag(), "unprivileged");
    const auto ownersKey = seedKey(owner);
    const auto othersVault = bindS3Vault(alice, ownersKey, "ak-owner-bucket");
    EXPECT_THROW((void)ops::users::remove(superUser, {.id = owner->id, .transfer_to = std::nullopt, .confirmed = true}), ops::Invalid);
    EXPECT_TRUE(vh::identities::manager().user(owner->id));
    EXPECT_EQ(boundKey(othersVault), ownersKey);

    // Once nothing uses it, the key goes.
    db::Transactions::exec("APIKeyParityTest::unbind", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM vault WHERE id = $1", pqxx::params{vaultId});
    });
    EXPECT_EQ(cli("api-key delete " + std::to_string(keyId), superUser), 0);
    EXPECT_FALSE(db::query::vault::APIKey::getAPIKey(keyId));
}

TEST_F(APIKeyParityTest, VaultUsingAConsumableKeyOfAnotherOwnerBuildsItsEngine) {
    const auto adminKey = seedKey(superUser);
    const auto vaultId = db::Transactions::exec("APIKeyParityTest::s3Vault", [&](pqxx::work& txn) {
        const auto name = "ak_vault_" + tag();
        const auto id = txn.exec(
            "INSERT INTO vault (type, name, owner_id, mount_point, description, uid) VALUES ('s3', $1, $2, $3, '', gen_random_uuid()) RETURNING id",
            pqxx::params{name, alice->id, name.substr(0, 30)}).one_field_ref().as<unsigned int>();
        txn.exec("INSERT INTO s3 (vault_id, storage_layout) VALUES ($1, 'path_v0')", pqxx::params{id});
        (void)db::query::vault::Remote::bind(txn, id, adminKey, "ak-bucket", std::nullopt);
        txn.exec("WITH ins AS (INSERT INTO sync (vault_id, interval) VALUES ($1, 300) RETURNING id) "
                 "INSERT INTO rsync (sync_id, strategy, conflict_policy) SELECT id, 'cache', 'keep_remote' FROM ins",
                 pqxx::params{id});
        return id;
    });
    EXPECT_NO_THROW(runtime::Deps::get().storageManager->initStorageEngines());
    EXPECT_NE(runtime::Deps::get().storageManager->getEngine(vaultId), nullptr)
        << "the engine used to throw 'API key does not belong to the user'";
}

}
