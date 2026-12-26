// A mirror goes one way, from this server to its bucket: over vault_buckets.hpp's fakes, through `vh`, the console's
// payload and the vault's own passes.

#include "../helpers/vault_buckets.hpp"

#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Policy.hpp"
#include "sync/Parity.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/S3Vault.hpp"

namespace vh::test_mirror_direction {

using namespace vh::test_buckets;

class MirrorDirectionTest : public VaultBucketsTest {
protected:
    void SetUp() override {
        VaultBucketsTest::SetUp();
        vault::model::setNewEncryptingLayoutForTesting(std::nullopt);
    }

    static unsigned int key() {
        auto made = std::make_shared<vault::model::APIKey>(
            superUser->id, "md_key_" + tag(), vault::model::S3Provider::AWS, "AKIATESTACCESSKEY000",
            "secret-value-0000000000000000000000000", "us-east-1", "https://s3.example.com");
        return runtime::Deps::get().apiKeyManager->addAPIKey(made);
    }
    static Fixture bound(const uint32_t vault, const std::string& bucket) {
        Fixture f{.vault = vault, .name = db::query::vault::Vault::getVault(vault)->name,
                  .a = std::make_shared<VersionedBucket>(Versioning::Enabled, bucket), .b = nullptr, .bucketA = bucket,
                  .bucketB = bucket + "-b", .keyB = 0};
        buckets[bucket] = f.a;
        (void)f.engine();
        return f;
    }
    static Fixture throughVh(const bool readable, const std::string& more) {
        const auto name = "md_cli_" + tag(), bucket = "md-" + tag();
        const auto [code, text] = cli("vault create " + name + " --s3 --api-key " + std::to_string(key()) + " --bucket " +
                                      bucket + " --sync-strategy mirror" + more +
                                      (readable ? " --no-encrypt --accept-overwrite-waiver" : ""));
        EXPECT_EQ(code, 0) << text;
        return bound(db::query::vault::Vault::getVault(name, superUser->id)->id, bucket);
    }
    static Fixture throughTheConsole(const bool readable, const std::string& policy) {
        const auto bucket = "md-" + tag();
        json sync{{"strategy", "mirror"}};
        if (!policy.empty()) sync["conflict_policy"] = policy;
        const auto added = WsVaults::add({{"name", "md_ws_" + tag()}, {"type", "s3"}, {"api_key_id", key()},
                                          {"bucket", bucket}, {"encrypt_upstream", !readable}, {"accept_encryption_waiver", readable},
                                          {"sync", sync}}, test::parity::ws(superUser));
        return bound(added.at("vault").at("id").get<uint32_t>(), bucket);
    }
};

TEST_F(MirrorDirectionTest, ReportToday) {
    std::string table;
    for (const bool console : {false, true})
        for (const bool readable : {false, true})
            for (const std::string policy : {"", "keep_local", "keep_newest", "keep_remote"}) {
                const auto f = console ? throughTheConsole(readable, policy)
                                       : throughVh(readable, policy.empty() ? "" : " --on-sync-conflict " + policy);
                const auto held = std::dynamic_pointer_cast<sync::model::RemotePolicy>(db::query::sync::Policy::getSync(f.vault));
                write(f, "/new.txt", "just added");
                const auto objectKey = keyOf(f, "/new.txt");
                std::string events;
                for (int i = 0; i < 2; ++i) {
                    const auto e = pass(f, f.engine()->onlyRemote().row().name, false);
                    events += fmt::format(" {}", sync::model::Event::toString(e->status));
                }
                const auto still = row(f, "/new.txt");
                const auto engine = f.engine();
                sync::parity::expire(engine->onlyRemote().ref());
                std::string missing = "-";
                for (const auto& r : sync::parity::survey(*engine, engine->onlyRemote()).rows)
                    missing = r.held ? std::string("held") : std::string(sync::parity::toString(r.missing));
                table += fmt::format("{:8}{:9}asked '{:11}' has {:12} in the bucket {:5} on the server {:5} trashed {} page {} passes{}\n",
                                     console ? "console" : "vh", readable ? "readable" : "opaque", policy,
                                     to_string(held->conflict_policy), f.a->current(objectKey).has_value(), still != nullptr,
                                     count("SELECT count(*) FROM files_trashed WHERE vault_id = $1", pqxx::params{f.vault}),
                                     missing, events);
            }
    std::cout << table;
}

}
