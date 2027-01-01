// vh-test-tier: db-only
// Recovery recipients and KEV1 envelopes (#370; design/encryption/03-metadata-recovery.md §5, §8): enrollment on the CLI
// or a paired device only, envelopes for every held and every future key version in the vault's bucket only (a
// rotation that can't write them never starts), revocation that stops new envelopes and asks for a rotation, the D2
// requirement in status and health, no silent custody, exports that name their signing key, and
// `vh vault keys import --recovery-kit` after the vault master is lost.

#include "../helpers/temp_dir.hpp"
#include "../helpers/remote_of.hpp"
#include "auth/stepup/StepUp.hpp"
#include "audit/Trail.hpp"
#include "crypto/SecretKey.hpp"
#include "crypto/id/ObjectUid.hpp"
#include <vl/keykit/kev1.hpp>
#include <vl/keykit/kit.hpp>
#include <vl/keykit/seed.hpp>
#include "crypto/util/encrypt.hpp"
#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/RecoveryGrants.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Audit.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "cloud/Identity.hpp"
#include "cloud/Signing.hpp"
#include "config/Registry.hpp"
#include "db/query/cloud/Link.hpp"
#include "db/query/cloud/RecoveryVault.hpp"
#include "ops/CloudKeys.hpp"
#include "ops/CloudRecovery.hpp"
#include "cloud/AccountPin.hpp"
#include "db/query/cloud/AccountKey.hpp"
#include <vl/keykit/account_key.hpp>
#include <vl/keykit/base64url.hpp>
#include <vl/keykit/recovery_policy.hpp>
#include "storage/s3/curl/Http.hpp"
#include "ops/Users.hpp"
#include "ops/VaultKeys.hpp"
#include "ops/Vaults.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/vault/Keys.hpp"
#include "device/Peer.hpp"
#include "runtime/Deps.hpp"
#include "seed/include/init_db_tables.hpp"
#include "seed/include/seed_db.hpp"
#include "stats/model/SystemHealth.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include <vl/vaultfmt/manifest/Store.hpp>
#include "vault/APIKeyManager.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/KeyCheck.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/Key.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <sodium.h>

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <vector>

namespace vh::test_recovery_recipients {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using EnginePtr = std::shared_ptr<storage::Engine>;
namespace rr = ops::recovery_recipients;
namespace keys = ops::vault_keys;
namespace kev1 = vl::keykit::kev1;
using Channel = keys::Channel;
using WsKeys = protocols::ws::handler::VaultKeys;

std::string tag() { return test::uniqueTag('r'); }

std::string b64(const std::vector<uint8_t>& bytes) { return crypto::util::b64_encode(bytes); }

// A bucket in memory: what the envelope writer and the kit import see of a vault's bucket. Every request is recorded.
class CaptureStore final : public vl::vaultfmt::manifest::ObjectStore {
public:
    std::optional<vl::vaultfmt::manifest::StoredObject> get(const std::string& key,
                                                    const std::optional<std::string>&) override {
        std::scoped_lock lock(mutex_);
        const auto it = objects_.find(key);
        if (it == objects_.end()) return std::nullopt;
        return vl::vaultfmt::manifest::StoredObject{.bytes = it->second, .etag = "\"e\"", .version_id = std::nullopt};
    }
    std::optional<std::vector<uint8_t>> getRange(const std::string&, uint64_t, uint64_t) override { return std::nullopt; }
    std::string putIfAbsent(const std::string& key, const std::vector<uint8_t>& bytes) override {
        std::scoped_lock lock(mutex_);
        if (failPuts) throw std::runtime_error("the bucket is unreachable (test)");
        if (objects_.contains(key)) throw vl::vaultfmt::manifest::PreconditionFailed("exists");
        objects_[key] = bytes;
        puts.push_back(key);
        return "\"e\"";
    }
    std::string putIfMatch(const std::string& key, const std::vector<uint8_t>& bytes, const std::string&) override {
        std::scoped_lock lock(mutex_);
        objects_[key] = bytes;
        puts.push_back(key);
        return "\"e\"";
    }
    std::vector<vl::vaultfmt::manifest::ListedObject> list(const std::string& prefix) override {
        std::scoped_lock lock(mutex_);
        std::vector<vl::vaultfmt::manifest::ListedObject> out;
        for (const auto& [k, v] : objects_)
            if (k.starts_with(prefix)) out.push_back({.key = k, .size = v.size(), .last_modified = std::nullopt, .etag = std::nullopt});
        return out;
    }
    std::vector<vl::vaultfmt::manifest::StoredVersion> versions(const std::string&) override { return {}; }
    void remove(const std::string& key) override {
        std::scoped_lock lock(mutex_);
        objects_.erase(key);
    }

    void plant(const std::string& key, std::vector<uint8_t> bytes) {
        std::scoped_lock lock(mutex_);
        objects_[key] = std::move(bytes);
    }
    std::map<std::string, std::vector<uint8_t>> objects() {
        std::scoped_lock lock(mutex_);
        return objects_;
    }

    std::atomic<bool> failPuts{false};
    std::vector<std::string> puts;

private:
    std::mutex mutex_;
    std::map<std::string, std::vector<uint8_t>> objects_;
};

class RecipientFixture : public ::testing::Test {
protected:
    inline static bool skipTests = false;
    inline static UserPtr superUser;
    inline static std::filesystem::path root;
    inline static std::mutex storesMutex;
    inline static std::map<uint32_t, std::shared_ptr<CaptureStore>> stores;
    inline static std::vector<uint32_t> storeRequests;

    inline static bool initialized = false;

    // Once per binary: the suites below share one schema and one runtime.
    static void SetUpTestSuite() {
        if (initialized || skipTests) return;
        if (!(std::getenv("VH_TEST_DB_USER") && std::getenv("VH_TEST_DB_PASS") && std::getenv("VH_TEST_DB_HOST") &&
              std::getenv("VH_TEST_DB_PORT") && std::getenv("VH_TEST_DB_NAME"))) {
            skipTests = true;
            std::cout << "[test_recovery_recipients] Skipping db tests due to missing environment variables." << std::endl;
            return;
        }
        paths::enableTestMode();
        root = std::filesystem::temp_directory_path() / ("vh_recovery_recipients_" + tag());
        paths::backingPath = root / "backing";
        paths::mountPath = root / "mount";
        std::filesystem::create_directories(paths::backingPath);
        std::filesystem::create_directories(paths::mountPath);

        db::Transactions::init();
        db::seed::nuke_and_recreate_schema_public();
        db::Transactions::dbPool_->initPreparedStatements();
        seed::seed_database();
        runtime::Deps::init();
        fs::Filesystem::init(runtime::Deps::get().storageManager);
        runtime::Deps::get().fsCache = std::make_shared<fs::cache::Registry>();
        runtime::Deps::get().storageManager->initStorageEngines();
        superUser = identities::manager().userByName("admin");
        static const struct RemoveRoot {
            ~RemoveRoot() {
                std::error_code ec;
                std::filesystem::remove_all(root, ec);
            }
        } removeRoot{};
        initialized = true;
    }

    void TearDown() override {
        if (skipTests) return;
        vault::envelopes::setStoreFactoryForTesting({});  // later suites reach no bucket of ours
        (void)runtime::Deps::releaseSessions();          // nor the sessions the device()/console() principals cached
    }

    void SetUp() override {
        if (skipTests) GTEST_SKIP() << "Skipping db tests due to missing environment variables.";
        installStores();
    }

    static void installStores() {
        vault::envelopes::setStoreFactoryForTesting([](const vault::model::RemoteRef bucket) -> std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> {
            const auto vaultId = bucket.vault_id;
            std::scoped_lock lock(storesMutex);
            storeRequests.push_back(vaultId);
            auto& s = stores[vaultId];
            if (!s) s = std::make_shared<CaptureStore>();
            return s;
        });
    }

    static std::shared_ptr<CaptureStore> storeOf(const uint32_t vaultId) {
        std::scoped_lock lock(storesMutex);
        auto& s = stores[vaultId];
        if (!s) s = std::make_shared<CaptureStore>();
        return s;
    }

    static EnginePtr s3Vault(const std::string& prefix = "rr") {
        auto apiKey = std::make_shared<vault::model::APIKey>(superUser->id, prefix + "_key_" + tag(),
                                                             vault::model::S3Provider::AWS, "AKIATESTACCESSKEY000",
                                                             "secret-value-0000000000000000000000000", "us-east-1",
                                                             "https://s3.example.com");
        const auto keyId = runtime::Deps::get().apiKeyManager->addAPIKey(apiKey);
        const auto created = ops::vaults::create(superUser, {.name = prefix + "_" + tag(), .type = vault::model::VaultType::S3,
                                                             .s3 = ops::vaults::S3Spec{.api_key_id = keyId,
                                                                                       .bucket = "rr-" + tag()}});
        return runtime::Deps::get().storageManager->getEngine(created->id);
    }

    static EnginePtr localVault() {
        const auto v = ops::vaults::create(superUser, {.name = "rrlocal_" + tag(), .type = vault::model::VaultType::Local});
        return runtime::Deps::get().storageManager->getEngine(v->id);
    }

    static void write(const EnginePtr& engine, const std::string& path, const std::string& content) {
        ASSERT_TRUE(fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                                .buffer = std::vector<uint8_t>(content.begin(), content.end()),
                                                .engine = engine, .user = superUser, .overwrite = true}));
    }

    static std::string readFile(const unsigned int vaultId, const std::string& path) {
        const auto engine = runtime::Deps::get().storageManager->getEngine(vaultId);
        const auto file = db::query::fs::File::getFileByPath(vaultId, path);
        if (!engine || !file) return "<missing>";
        const auto reader = engine->openPlaintextReader(file, {.integrity = storage::IntegrityPolicy::Strict});
        const auto bytes = storage::readAll(*reader, 1 << 20);
        return {bytes.begin(), bytes.end()};
    }

    static void rotate(const EnginePtr& engine) {
        engine->encryptionManager->prepare_key_rotation();
        engine->encryptionManager->finish_key_rotation();
    }

    static kev1::VaultUid uidOf(const EnginePtr& engine) { return *engine->vault->uid; }

    static rr::AddResult enroll(const EnginePtr& engine, const vl::keykit::RecoverySeed& seed,
                                const std::optional<std::string>& label = std::string("Recovery kit")) {
        return rr::add(superUser, {.vault_id = engine->vault->id, .public_key = b64(seed.x25519PublicKey()),
                                   .label = label},
                       Channel::Cli);
    }

    // The key versions of the vault's envelopes in its bucket that `seed` unwraps, with the keys they hold.
    static std::map<uint32_t, crypto::SecretKeyPtr> unwrapAll(const EnginePtr& engine,
                                                              const vl::keykit::RecoverySeed& seed) {
        std::map<uint32_t, crypto::SecretKeyPtr> out;
        const auto sk = seed.x25519SecretKey();
        for (const auto& [key, bytes] : storeOf(engine->vault->id)->objects()) {
            if (!key.starts_with(kev1::kObjectPrefix)) continue;
            try {
                auto u = kev1::unwrap(bytes, sk.bytes(), kev1::Suite::X25519, uidOf(engine));
                out[u.key_version] = std::make_shared<const crypto::SecretKey>(u.key.bytes());
            } catch (const kev1::Error&) {}
        }
        return out;
    }

    static bool sameKey(const crypto::SecretKeyPtr& a, const crypto::SecretKeyPtr& b) {
        return a && b && sodium_memcmp(a->bytes().data(), b->bytes().data(), 32) == 0;
    }

    static std::shared_ptr<protocols::ws::Session> console(const UserPtr& user) {
        auto s = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        s->user = user;
        return s;
    }

    static std::shared_ptr<protocols::ws::Session> device(const UserPtr& user) {
        auto peer = std::make_shared<vh::device::Peer>();
        peer->spkiHex = std::string(64, 'b');
        peer->address = "127.0.0.1";
        peer->deviceRowId = 1;
        return protocols::ws::Session::devicePrincipal(peer, user, {});
    }

    template <class Fn>
    static std::string code(Fn&& fn) {
        try {
            (void)fn();
            return "";
        } catch (const ops::NeedsConfirmation& e) {
            return e.code;
        } catch (const ops::Refused& e) {
            return e.code;
        } catch (const ops::Denied&) {
            return "denied";
        } catch (const ops::NotFound&) {
            return "not_found";
        } catch (const ops::Invalid&) {
            return "invalid";
        } catch (const ops::Conflict&) {
            return "conflict";
        }
    }

    static keys::KeyStatus statusOf(const unsigned int vaultId) { return keys::status(superUser, vaultId).at(0); }

    static void corruptCurrentKey(const unsigned int vaultId) {
        std::vector<uint8_t> junk(48);
        randombytes_buf(junk.data(), junk.size());
        db::Transactions::exec("RecipientFixture::corrupt", [&](pqxx::work& txn) {
            txn.exec("UPDATE vault_keys SET encrypted_key = $2 WHERE vault_id = $1",
                     pqxx::params{vaultId, db::encoding::to_hex_bytea(junk)});
        });
    }

    static json kitFor(const vl::keykit::RecoverySeed& seed, const std::vector<kev1::VaultUid>& vaults = {}) {
        json doc{{"type", "vh.recovery-kit"}, {"v", 1}, {"recovery_seed", seed.text()}, {"vaults", json::array()}};
        for (const auto& uid : vaults) doc["vaults"].push_back({{"vault_uid", vl::keykit::toBase32(uid)}});
        return doc;
    }

    static keys::ImportResult importKit(const EnginePtr& engine, const json& kit, const bool confirm = true) {
        return keys::importKeys(superUser,
                                {.vault_id = engine->vault->id, .keys = nullptr,
                                 .confirm_name = confirm ? std::make_optional(engine->vault->name) : std::nullopt,
                                 .mode = keys::ImportMode::Recover, .recovery_kit = &kit},
                                Channel::Cli);
    }

    static std::string outcome(const keys::ImportResult& r, const unsigned int version) {
        for (const auto& v : r.versions)
            if (v.version == version) return keys::to_string(v.outcome);
        return "<absent>";
    }

    static int64_t count(const std::string& sql) {
        return db::Transactions::exec("RecipientFixture::count", [&](pqxx::work& txn) {
            return txn.exec(sql).one_field_ref().as<int64_t>();
        });
    }
};

// The suites of spec 03 §8, one fixture each over the shared setup.
class RecoveryRecipient : public RecipientFixture {};
class RecoveryRequirement : public RecipientFixture {};
class RecoveryNoSilentCustody : public RecipientFixture {};
class KeysImportFromKit : public RecipientFixture {};
class VaultKeyExportProvenance : public RecipientFixture {};

// ---- RecoveryRecipient* ------------------------------------------------------------------------------------------------

TEST_F(RecoveryRecipient, EnrollmentWrapsEveryHeldVersionAndEveryFutureOne) {
    const auto engine = s3Vault();
    write(engine, "/a.txt", "sealed under version 1");
    rotate(engine);  // v2, before any recipient: no envelope, no request
    EXPECT_TRUE(storeOf(engine->vault->id)->puts.empty());

    const auto seed = vl::keykit::RecoverySeed::generate();
    const auto added = enroll(engine, seed);
    EXPECT_FALSE(added.note) << *added.note;
    EXPECT_EQ(added.envelopes_written, 2u);
    EXPECT_EQ(added.versions, (std::vector<unsigned int>{1, 2}));
    EXPECT_EQ(added.recipient.recipient_class, "customer");
    EXPECT_EQ(added.recipient.suite, 1u);
    EXPECT_EQ(added.recipient.public_key, b64(seed.x25519PublicKey()));

    auto unwrapped = unwrapAll(engine, seed);
    ASSERT_EQ(unwrapped.size(), 2u);
    for (const auto v : {1u, 2u})
        EXPECT_TRUE(sameKey(unwrapped[v], engine->encryptionManager->historicalKeySnapshot(v))) << v;

    // A rotation wraps the new version before it is used: the envelope is there once prepare_key_rotation returns.
    engine->encryptionManager->prepare_key_rotation();
    const auto [current, version] = engine->encryptionManager->currentKey();
    EXPECT_EQ(version, 3u);
    unwrapped = unwrapAll(engine, seed);
    ASSERT_TRUE(unwrapped.contains(3));
    EXPECT_TRUE(sameKey(unwrapped[3], current));
    engine->encryptionManager->finish_key_rotation();

    // The manifest root names the grant (class customer) and every version's envelopes.
    const auto content = db::query::sync::Manifest::collect(remoteOf(engine->vault->id));
    ASSERT_TRUE(content.recovery_policy);
    ASSERT_EQ(content.recovery_policy->grants.size(), 1u);
    EXPECT_EQ(content.recovery_policy->grants[0].recipient_class, "customer");
    EXPECT_EQ(content.recovery_policy->grants[0].grant_id, added.recipient.grant_id);
    EXPECT_TRUE(content.recovery_policy->grants[0].usableForDecryption());
    for (const auto& k : content.keys) {
        ASSERT_TRUE(k.envelopes) << "version " << k.version;
        EXPECT_EQ(k.envelopes->size(), 1u);
    }

    // Enrollment and the envelopes it wrote are in the audit trail.
    ASSERT_TRUE(audit::Trail::instance()->flushNow());
    const auto events = ops::audit::list(superUser, {.action_prefix = std::string("vault.recovery.recipient.")}, 20).events;
    EXPECT_TRUE(std::ranges::any_of(events, [&](const auto& e) {
        return e.action == "vault.recovery.recipient.add" && e.vault_id == engine->vault->id;
    }));
}

TEST_F(RecoveryRecipient, ARotationThatCantWriteItsEnvelopesNeverStarts) {
    const auto engine = s3Vault();
    write(engine, "/a.txt", "v1");
    const auto seed = vl::keykit::RecoverySeed::generate();
    (void)enroll(engine, seed);
    const auto store = storeOf(engine->vault->id);
    store->failPuts = true;
    EXPECT_ANY_THROW(engine->encryptionManager->prepare_key_rotation());
    store->failPuts = false;
    EXPECT_EQ(engine->encryptionManager->currentKey().version, 1u);
    EXPECT_FALSE(db::query::vault::Key::keyRotationInProgress(engine->vault->id));
    EXPECT_EQ(db::query::vault::Key::getVaultKey(engine->vault->id)->version, 1u);
    // New writes still seal under the version that has envelopes.
    write(engine, "/b.txt", "still v1");
    EXPECT_EQ(db::query::fs::File::getFileByPath(engine->vault->id, "/b.txt")->encrypted_with_key_version, 1u);
    EXPECT_FALSE(unwrapAll(engine, seed).contains(2));
}

TEST_F(RecoveryRecipient, EnrollmentIsForTheCliAndPairedDevicesWithTheExportPermission) {
    const auto engine = s3Vault();
    const auto seed = vl::keykit::RecoverySeed::generate();
    const auto pk = b64(seed.x25519PublicKey());
    const json payload{{"vault_id", engine->vault->id}, {"public_key", pk}};

    EXPECT_EQ(code([&] { return WsKeys::addRecipient(payload, console(superUser)); }), "recipient_requires_device");
    EXPECT_EQ(code([&] { return rr::add(superUser, {.vault_id = engine->vault->id, .public_key = pk}, Channel::Agent); }),
              "denied");
    const auto created = ops::users::create(superUser, {.name = "rr_plain_" + tag(), .role = "unprivileged",
                                                        .password = std::string("Recovery-Pass-123456")});
    const auto plain = identities::manager().user(created.user->id);
    EXPECT_EQ(code([&] { return rr::add(plain, {.vault_id = engine->vault->id, .public_key = pk}, Channel::Cli); }),
              "denied");
    EXPECT_EQ(code([&] { return rr::list(plain, engine->vault->id); }), "denied");

    // Step-up (#359): a paired device's request is refused until device approvals (#361) can answer it; the host CLI
    // is exempt by design.
    {
        const auto session = device(superUser);
        auth::stepup::Scope scope(session);
        EXPECT_EQ(code([&] { return WsKeys::addRecipient(payload, session); }), "step_up_required");
    }
    {
        auth::stepup::Scope scope(auth::stepup::Channel::Host);
        EXPECT_EQ(code([&] { return rr::add(superUser, {.vault_id = engine->vault->id, .public_key = pk}, Channel::Cli); }),
                  "");
    }
    EXPECT_EQ(code([&] { return rr::add(superUser, {.vault_id = engine->vault->id, .public_key = pk}, Channel::Cli); }),
              "conflict") << "the same key enrolled twice";

    // Malformed and degenerate keys.
    EXPECT_EQ(code([&] { return rr::add(superUser, {.vault_id = engine->vault->id, .public_key = "AAAA"}, Channel::Cli); }),
              "invalid");
    EXPECT_EQ(code([&] {
                  return rr::add(superUser, {.vault_id = engine->vault->id, .public_key = std::string(64, '0')},
                                 Channel::Cli);
              }),
              "invalid");
    // A local vault has no bucket: its envelopes are kept in the database, for an attach to copy into its bucket.
    const auto local = localVault();
    const auto localAdded = rr::add(superUser, {.vault_id = local->vault->id, .public_key = pk}, Channel::Cli);
    EXPECT_EQ(localAdded.envelopes_written, 1u);
    const auto held = db::query::vault::RemoteAttach::envelopes(local->vault->id);
    ASSERT_EQ(held.size(), 1u);
    EXPECT_EQ(vl::keykit::kev1::kid(held[0].bytes), held[0].kid);

    // Listing is public data: any session with the View permission, the console included.
    const auto listed = WsKeys::listRecipients({{"vault_id", engine->vault->id}}, console(superUser));
    ASSERT_EQ(listed.at("recipients").size(), 1u);
    EXPECT_EQ(listed.at("recipients").at(0).at("public_key"), pk);
    EXPECT_EQ(listed.at("vault_uid"), vl::keykit::toBase32(uidOf(engine)));
}

TEST_F(RecoveryRecipient, RevocationStopsNewEnvelopesAndAsksForARotation) {
    const auto engine = s3Vault();
    const auto a = vl::keykit::RecoverySeed::generate();
    const auto b = vl::keykit::RecoverySeed::generate();
    const auto grantA = enroll(engine, a).recipient.grant_id;
    (void)enroll(engine, b);

    const auto revoked = rr::revoke(superUser, engine->vault->id, grantA, Channel::Cli);
    ASSERT_TRUE(revoked.recipient.revoked_at);
    EXPECT_TRUE(revoked.recovery.rotation_needed) << "A still holds the current version's envelope";
    EXPECT_TRUE(statusOf(engine->vault->id).recovery.rotation_needed);
    EXPECT_EQ(code([&] { return rr::revoke(superUser, engine->vault->id, grantA, Channel::Cli); }), "conflict");
    EXPECT_EQ(code([&] { return rr::revoke(superUser, engine->vault->id, "0000000000000000000000000", Channel::Cli); }),
              "not_found");

    rotate(engine);  // v2: wrapped to B only
    EXPECT_FALSE(unwrapAll(engine, a).contains(2));
    EXPECT_TRUE(unwrapAll(engine, b).contains(2));
    EXPECT_TRUE(unwrapAll(engine, a).contains(1)) << "an envelope already written can't be taken back";
    // No file is sealed under v1 any more: the rotation cut A off.
    EXPECT_FALSE(statusOf(engine->vault->id).recovery.rotation_needed);

    // The root keeps the revoked grant, marked.
    const auto content = db::query::sync::Manifest::collect(remoteOf(engine->vault->id));
    ASSERT_EQ(content.recovery_policy->grants.size(), 2u);
    const auto& g = content.recovery_policy->grants[0].grant_id == grantA ? content.recovery_policy->grants[0]
                                                                          : content.recovery_policy->grants[1];
    EXPECT_TRUE(g.revoked_at);
    EXPECT_FALSE(g.usableForDecryption());
}

// ---- RecoveryRequirement* (D2, spec 03 §5.5) ---------------------------------------------------------------------------

TEST_F(RecoveryRequirement, ByosWithoutRecipientOrCurrentExportIsReportedMissing) {
    const auto engine = s3Vault();
    write(engine, "/a.txt", "x");
    const auto s = statusOf(engine->vault->id);
    EXPECT_TRUE(s.recovery.required);
    EXPECT_EQ(s.recovery.state, "recovery_material_missing");
    ASSERT_TRUE(s.recovery.detail);
    EXPECT_NE(s.recovery.detail->find("its keys were never exported"), std::string::npos) << *s.recovery.detail;
    EXPECT_EQ(s.recovery.detail->find("last key export"), std::string::npos) << "there was none: " << *s.recovery.detail;
    EXPECT_EQ(keys::toJson(s).at("recovery").at("state"), "recovery_material_missing");

    const auto health = stats::model::SystemHealth::snapshot();
    EXPECT_TRUE(std::ranges::any_of(health.vaultsRecoveryMaterialMissing,
                                    [&](const auto& v) { return v.vaultId == engine->vault->id; }));
    EXPECT_FALSE(health.healthy());
    EXPECT_TRUE(json(health).at("vaults_recovery_material_missing").is_array());

    // Local vaults keep the export guidance.
    const auto local = localVault();
    EXPECT_EQ(statusOf(local->vault->id).recovery.state, "not_required");
    EXPECT_FALSE(std::ranges::any_of(stats::model::SystemHealth::snapshot().vaultsRecoveryMaterialMissing,
                                     [&](const auto& v) { return v.vaultId == local->vault->id; }));
}

TEST_F(RecoveryRequirement, ACurrentExportCoversTheVaultUntilARotation) {
    const auto engine = s3Vault();
    keys::recordExport(keys::exportVault(superUser, engine->vault->id, Channel::Cli));
    auto s = statusOf(engine->vault->id);
    EXPECT_EQ(s.recovery.state, "export");
    EXPECT_TRUE(s.recovery.export_current);
    rotate(engine);
    s = statusOf(engine->vault->id);
    EXPECT_EQ(s.recovery.state, "recovery_material_missing") << "a rotation makes the export stale";
    EXPECT_NE(s.recovery.detail.value_or("").find("the last key export is not of the current key version"), std::string::npos);
    EXPECT_FALSE(s.recovery.export_current);
}

TEST_F(RecoveryRequirement, ARecipientCoversEveryNeededVersionOnlyWithItsEnvelopes) {
    const auto engine = s3Vault();
    write(engine, "/a.txt", "x");
    const auto seed = vl::keykit::RecoverySeed::generate();
    (void)enroll(engine, seed);
    EXPECT_EQ(statusOf(engine->vault->id).recovery.state, "recipient");

    // The bucket was unreachable for the next rotation's catch-up: the version is uncovered until the sync pass.
    db::Transactions::exec("RecipientFixture::dropEnvelopes", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM vault_key_envelope WHERE vault_id = $1", pqxx::params{engine->vault->id});
    });
    auto s = statusOf(engine->vault->id);
    EXPECT_EQ(s.recovery.state, "recovery_material_missing");
    EXPECT_EQ(s.recovery.uncovered_versions, (std::vector<unsigned int>{1}));
    const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(engine);
    ASSERT_TRUE(cloud);
    EXPECT_EQ(cloud->ensureRecoveryEnvelopes(cloud->onlyRemote()), 1u);  // what each sync pass runs first
    EXPECT_EQ(statusOf(engine->vault->id).recovery.state, "recipient");
}

// ---- RecoveryNoSilentCustody -------------------------------------------------------------------------------------------

TEST_F(RecoveryNoSilentCustody, NoFlowAddsANonCustomerGrantOrSendsKeyMaterialAnywhereButTheBucket) {
    {
        std::scoped_lock lock(storesMutex);
        storeRequests.clear();
    }
    const auto grantsBefore = count("SELECT COUNT(*) FROM vault_recovery_grant");
    // Creating vaults (local and S3, with files and a rotation) never enrolls a recipient or touches a bucket for one.
    const auto local = localVault();
    write(local, "/l.txt", "local");
    const auto engine = s3Vault("custody");
    write(engine, "/a.txt", "x");
    rotate(engine);
    EXPECT_EQ(count("SELECT COUNT(*) FROM vault_recovery_grant"), grantsBefore);
    const auto requestsFor = [](const uint32_t vaultId) {
        std::scoped_lock lock(storesMutex);
        return std::ranges::count(storeRequests, vaultId);
    };
    EXPECT_EQ(requestsFor(local->vault->id), 0) << "no recovery request without a recipient the customer enrolled";
    EXPECT_EQ(requestsFor(engine->vault->id), 0) << "no recovery request without a recipient the customer enrolled";

    // Enrolling a recipient writes envelopes to that vault's bucket and nowhere else: customer class, purpose 1, this
    // vault, this recipient.
    const auto seed = vl::keykit::RecoverySeed::generate();
    (void)enroll(engine, seed);
    EXPECT_GE(requestsFor(engine->vault->id), 1);
    EXPECT_EQ(requestsFor(local->vault->id), 0);
    const auto rid = kev1::recipientId(seed.x25519PublicKey());
    const auto store = storeOf(engine->vault->id);
    ASSERT_FALSE(store->puts.empty());
    for (const auto& key : store->puts) {
        EXPECT_TRUE(key.starts_with(kev1::kObjectPrefix)) << key;
        const auto h = kev1::inspect(store->objects().at(key));
        EXPECT_EQ(h.recipient_class, kev1::kClassCustomer);
        EXPECT_EQ(h.purpose, kev1::kPurposeVaultKey);
        EXPECT_EQ(h.vault_uid, uidOf(engine));
        EXPECT_EQ(h.recipient_id, rid);
    }
    for (const auto& g : db::query::vault::RecoveryGrants::list(engine->vault->id))
        EXPECT_EQ(g.recipient_class, "customer");

    // A local vault has no bucket: enrolling a recipient there keeps the envelope in this server's own database and
    // sends nothing anywhere (no bucket request at all). The same envelope: customer class, purpose 1, this vault,
    // this recipient. An S3 vault's rows never carry envelope bytes.
    (void)enroll(local, seed);
    EXPECT_EQ(requestsFor(local->vault->id), 0) << "a local vault's envelope goes to no bucket";
    const auto held = db::query::vault::RemoteAttach::envelopes(local->vault->id);
    ASSERT_EQ(held.size(), 1u);
    const auto localHeader = kev1::inspect(held[0].bytes);
    EXPECT_EQ(localHeader.recipient_class, kev1::kClassCustomer);
    EXPECT_EQ(localHeader.purpose, kev1::kPurposeVaultKey);
    EXPECT_EQ(localHeader.vault_uid, uidOf(local));
    EXPECT_EQ(localHeader.recipient_id, rid);
    for (const auto& e : db::query::vault::RemoteAttach::envelopes(engine->vault->id))
        EXPECT_TRUE(e.bytes.empty()) << "an S3 vault's envelopes live in its bucket only";

    // No code path can record a non-customer grant: the database refuses it outright.
    EXPECT_ANY_THROW(db::Transactions::exec("RecipientFixture::custodian", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO vault_recovery_grant (vault_id, grant_id, recipient_id, public_key, suite, class, "
                 "authorized_by) VALUES ($1, $2, $3, $4::bytea, 1, 'custodian', 'test')",
                 pqxx::params{engine->vault->id, vl::keykit::toBase32(crypto::id::newObjectUid()), std::string(64, 'a'),
                              db::encoding::to_hex_bytea(seed.x25519PublicKey())});
    }));
}

// ---- KeysImportFromKit* (spec 03 §5.6) ---------------------------------------------------------------------------------

TEST_F(KeysImportFromKit, RestoresTheVaultAfterItsVaultMasterIsLost) {
    const auto engine = s3Vault();
    write(engine, "/a.txt", "readable again");
    const auto seed = vl::keykit::RecoverySeed::generate();
    (void)enroll(engine, seed);
    const auto id = engine->vault->id;
    const auto name = engine->vault->name;

    // The vault master that wrapped the key is gone: the row no longer unseals and the vault doesn't run.
    corruptCurrentKey(id);
    runtime::Deps::get().storageManager->retireVault(id);
    EXPECT_FALSE(statusOf(id).key_available);

    const auto kit = kitFor(seed, {uidOf(engine)});
    EXPECT_EQ(code([&] { return importKit(engine, kit, false); }), "vault_key_import");
    const auto r = importKit(engine, kit);
    EXPECT_EQ(outcome(r, 1), "restored");
    EXPECT_TRUE(r.written);
    EXPECT_TRUE(r.key_available) << r.note.value_or("");
    ASSERT_TRUE(r.recovery_kit);
    EXPECT_EQ(r.recovery_kit->unwrapped, 1u);
    EXPECT_EQ(readFile(id, "/a.txt"), "readable again");
    EXPECT_TRUE(statusOf(id).key_available);
    EXPECT_EQ(keys::toJson(r).at("recovery_kit").at("unwrapped"), 1);

    ASSERT_TRUE(audit::Trail::instance()->flushNow());
    const auto events = ops::audit::list(superUser, {.action_prefix = std::string("vault.keys.import.")}, 20).events;
    EXPECT_TRUE(std::ranges::any_of(events, [&](const auto& e) { return e.vault_id == id; }));
    (void)name;
}

TEST_F(KeysImportFromKit, RefusesAnotherVaultsKitAWrongSeedAndSalvage) {
    const auto engine = s3Vault();
    const auto seed = vl::keykit::RecoverySeed::generate();
    (void)enroll(engine, seed);
    corruptCurrentKey(engine->vault->id);
    runtime::Deps::get().storageManager->retireVault(engine->vault->id);

    EXPECT_EQ(code([&] { return importKit(engine, kitFor(seed, {crypto::id::newObjectUid()})); }), "invalid");
    EXPECT_EQ(code([&] { return importKit(engine, kitFor(vl::keykit::RecoverySeed::generate())); }), "invalid");
    const auto kit = kitFor(seed);
    EXPECT_EQ(code([&] {
                  return keys::importKeys(superUser,
                                          {.vault_id = engine->vault->id, .keys = nullptr,
                                           .confirm_name = engine->vault->name, .mode = keys::ImportMode::Salvage,
                                           .recovery_kit = &kit},
                                          Channel::Cli);
              }),
              "invalid");
    EXPECT_EQ(code([&] {
                  return keys::importKeys(superUser,
                                          {.vault_id = engine->vault->id, .keys = nullptr,
                                           .confirm_name = engine->vault->name, .mode = keys::ImportMode::Recover,
                                           .recovery_kit = &kit},
                                          Channel::Console);
              }),
              "import_requires_device");
    EXPECT_FALSE(statusOf(engine->vault->id).key_available) << "nothing was written";
}

TEST_F(KeysImportFromKit, SkipsReservedEnvelopesIgnoresPlantedKeysAndNeverIntroducesAVersion) {
    const auto engine = s3Vault();
    write(engine, "/a.txt", "genuine");
    const auto seed = vl::keykit::RecoverySeed::generate();
    (void)enroll(engine, seed);
    const auto id = engine->vault->id;
    const auto store = storeOf(id);
    const auto pk = seed.x25519PublicKey();

    // Anyone who can write to the bucket can wrap a key of their own to the recipient's public key.
    const auto planted = crypto::SecretKey::random();
    const auto fake1 = kev1::wrap(planted->bytes(), kev1::Suite::X25519, 1, uidOf(engine), pk);
    store->plant(kev1::objectKey(kev1::kid(fake1)), fake1);
    const auto fake9 = kev1::wrap(planted->bytes(), kev1::Suite::X25519, 9, uidOf(engine), pk);
    store->plant(kev1::objectKey(kev1::kid(fake9)), fake9);
    // A reserved recipient class (a future custodian) and a reserved purpose: skipped, never fatal.
    auto reservedClass = fake1;
    reservedClass[13] = 1;
    store->plant(kev1::objectKey(kev1::kid(reservedClass)), reservedClass);
    auto reservedPurpose = fake1;
    reservedPurpose[12] = 2;
    store->plant(kev1::objectKey(kev1::kid(reservedPurpose)), reservedPurpose);
    // Another recipient's envelope.
    const auto other = vl::keykit::RecoverySeed::generate();
    const auto others = kev1::wrap(planted->bytes(), kev1::Suite::X25519, 1, uidOf(engine), other.x25519PublicKey());
    store->plant(kev1::objectKey(kev1::kid(others)), others);

    corruptCurrentKey(id);
    runtime::Deps::get().storageManager->retireVault(id);
    const auto r = importKit(engine, kitFor(seed));
    EXPECT_EQ(outcome(r, 1), "restored");
    EXPECT_EQ(outcome(r, 9), "refused") << "a kit never introduces a key version";
    ASSERT_TRUE(r.recovery_kit);
    EXPECT_EQ(r.recovery_kit->skipped, 3u);
    EXPECT_EQ(r.recovery_kit->ignored, 1u) << "the planted version-1 key isn't the one the records name";
    EXPECT_EQ(readFile(id, "/a.txt"), "genuine");
    EXPECT_EQ(db::query::vault::Key::getVaultKey(id)->version, 1u) << "the current version never moves";
}

// ---- exports name their signing key (spec 03 §5.4) --------------------------------------------------------------------

TEST_F(VaultKeyExportProvenance, ExportsCarryTheAttestationPublicKeyAndOldExportsStillImport) {
    const auto engine = s3Vault();
    write(engine, "/a.txt", "x");
    const auto exported = WsKeys::exportKeys({{"vault_id", engine->vault->id}}, device(superUser));
    const auto& att = exported.at("attestation");
    ASSERT_TRUE(att.contains("public_key")) << exported.dump();
    const auto own = db::query::vault::Key::attestationPublicKey(att.at("key_id").get<unsigned int>());
    ASSERT_TRUE(own);
    EXPECT_EQ(att.at("public_key"), b64(*own));
    const auto status = keys::toJson(statusOf(engine->vault->id));
    EXPECT_FALSE(status.at("attestation_public_keys").empty());
    EXPECT_FALSE(status.at("node_id").get<std::string>().empty());

    const auto id = engine->vault->id;
    corruptCurrentKey(id);
    runtime::Deps::get().storageManager->retireVault(id);

    // Another node's public key under this node's key id: not this node's attestation.
    auto foreign = exported;
    std::vector<uint8_t> otherKey(32, 7);
    foreign["attestation"]["public_key"] = b64(otherKey);
    foreign["key_info"]["attestation"]["public_key"] = b64(otherKey);
    auto r = WsKeys::importKeys({{"vault_id", id}, {"keys", foreign}, {"confirm_name", engine->vault->name}},
                                device(superUser));
    EXPECT_EQ(r.at("versions").at(0).at("outcome"), "needs_salvage") << r.dump();

    // An export from before #370 (no public_key) still imports on its own node.
    auto old = exported;
    old["attestation"].erase("public_key");
    old["key_info"]["attestation"].erase("public_key");
    r = WsKeys::importKeys({{"vault_id", id}, {"keys", old}, {"confirm_name", engine->vault->name}}, device(superUser));
    EXPECT_EQ(r.at("versions").at(0).at("outcome"), "restored") << r.dump();
    EXPECT_EQ(readFile(id, "/a.txt"), "x");
}

// ---- Cloud recovery enrollment (Tier B, spec 05 §3.2) ------------------------------------------------------------------
//
// `vh cloud recovery enroll|status|unenroll` against a fake Vaulthalla Cloud (the http seam): what leaves the server is
// exactly the bucket's envelopes, byte for byte, and public provenance; never a key. Explicit per vault, refused without
// a link or a recipient, by an agent or the browser, or when the bucket object isn't the envelope this server wrote.

class CloudRecoveryEnrollment : public RecipientFixture {
protected:
    void SetUp() override {
        RecipientFixture::SetUp();
        if (IsSkipped()) return;
        auto cfg = config::Registry::get();
        previousEndpoint_ = cfg.cloud.endpoint;
        cfg.cloud.endpoint = "https://api.vaulthalla.test";
        config::Registry::set(cfg);
        storage::s3::curl::http::setTransportForTesting(
            [this](const storage::s3::curl::http::Request& r) { return cloud(r); });
    }
    void TearDown() override {
        if (!IsSkipped()) {
            storage::s3::curl::http::setTransportForTesting(std::nullopt);
            for (const auto& row : db::query::cloud::RecoveryVaults::list())  // the suite shares one database
                (void)db::query::cloud::RecoveryVaults::remove(row.vault_id);
            db::query::cloud::Link::clear();
            cloud::identity::destroy();
            auto cfg = config::Registry::get();
            cfg.cloud.endpoint = previousEndpoint_;
            config::Registry::set(cfg);
        }
        RecipientFixture::TearDown();
    }

    void link() {
        const auto seed = cloud::identity::create();
        db::query::cloud::LinkRow row{.endpoint = "https://api.vaulthalla.test", .status = "pending",
                                      .public_key = cloud::publicKeyOf(seed.bytes()), .name = "test",
                                      .request_id = std::string("0123456789abcdefghjkmnpqrs"), .request_expires_at = 0,
                                      .installation_id = std::nullopt, .account_id = std::nullopt,
                                      .requested_by = "admin", .requested_at = 0, .linked_at = std::nullopt};
        ASSERT_TRUE(db::query::cloud::Link::putPending(row));
        ASSERT_TRUE(db::query::cloud::Link::markLinked("0123456789abcdefghjkmnpqrs", installation_, 7, std::nullopt, std::nullopt));
    }

    // Enough of the cloud: it checks the request is signed as the linked installation, keeps each vault's upload and
    // reports coverage from the envelopes it holds.
    storage::s3::curl::http::Response cloud(const storage::s3::curl::http::Request& r) {
        storage::s3::curl::http::Response res;
        const std::string prefix = "https://api.vaulthalla.test/v1/recovery/vaults/";
        std::string auth;
        for (const auto& [k, v] : r.headers)
            if (k == "Authorization") auth = v;
        if (!r.url.starts_with(prefix) || auth.find("Installation=" + installation_) == std::string::npos) {
            res.status = 401;
            res.body = R"({"error":{"code":"unauthenticated","message":"request signature rejected"}})";
            return res;
        }
        const auto uid = r.url.substr(prefix.size());
        requests.push_back(r.method + " " + uid);
        if (r.method == "PUT") {
            uploads[uid] = json::parse(r.body);
            rawUploads.push_back(r.body);
        } else if (r.method == "DELETE") {
            if (!uploads.erase(uid)) {
                res.status = 404;
                return res;
            }
            res.status = 204;
            return res;
        }
        const auto it = uploads.find(uid);
        if (it == uploads.end()) {
            res.status = 404;
            res.body = R"({"error":{"code":"not_found","message":"not enrolled"}})";
            return res;
        }
        std::map<unsigned, json> versions;
        for (const auto& e : it->second.at("envelopes")) {
            const auto h = kev1::inspect(*vl::keykit::base64Decode(e.get<std::string>()));
            versions[h.key_version] = {{"version", h.key_version}, {"recipients", {"r"}}};
        }
        json list = json::array();
        for (const auto& [v, j] : versions) list.push_back(j);
        const json coverage{{"vault_uid", uid}, {"versions", list}, {"ready", true}};
        res.status = 200;
        res.body = (r.method == "PUT" ? json{{"created", true}, {"envelopes_added", it->second.at("envelopes").size()},
                                             {"versions_added", versions.size()}, {"coverage", coverage}}
                                      : coverage).dump();
        return res;
    }

    std::string installation_ = "kceypk9vfn5tv6yx5c6qpfebdm";
    std::map<std::string, json> uploads;
    std::vector<std::string> rawUploads;
    std::vector<std::string> requests;
    std::string previousEndpoint_;
};

TEST_F(CloudRecoveryEnrollment, IsRefusedWithoutALinkARecipientOrAHumanAtTheTerminal) {
    const auto engine = s3Vault("cr_refused");
    const auto id = engine->vault->id;
    EXPECT_THROW((void)ops::cloud_recovery::enroll(superUser, id, Channel::Cli), ops::Conflict) << "not linked";
    link();
    EXPECT_THROW((void)ops::cloud_recovery::enroll(superUser, id, Channel::Cli), ops::Conflict) << "no recipient";
    (void)enroll(engine, vl::keykit::RecoverySeed::generate());
    EXPECT_THROW((void)ops::cloud_recovery::enroll(superUser, id, Channel::Agent), ops::Denied);
    EXPECT_THROW((void)ops::cloud_recovery::enroll(superUser, id, Channel::Console), ops::Refused);
    EXPECT_TRUE(requests.empty()) << "nothing reached the cloud";
    EXPECT_FALSE(db::query::cloud::RecoveryVaults::get(id).has_value());
}

TEST_F(CloudRecoveryEnrollment, SendsTheBucketsEnvelopesByteForByteAndNeverAKey) {
    link();
    const auto engine = s3Vault("cr_send");
    write(engine, "/a.txt", "x");
    const auto seed = vl::keykit::RecoverySeed::generate();
    (void)enroll(engine, seed);
    rotate(engine);  // two versions, both wrapped to the recipient
    const auto keysOf = unwrapAll(engine, seed);
    ASSERT_GE(keysOf.size(), 2u);

    const auto e = ops::cloud_recovery::enroll(superUser, engine->vault->id, Channel::Cli);
    EXPECT_TRUE(e.created);
    const auto uid = vl::keykit::toBase32(uidOf(engine));
    EXPECT_EQ(e.vault_uid, uid);
    ASSERT_TRUE(uploads.contains(uid));
    const auto& body = uploads.at(uid);

    // The envelopes are the bucket's objects, unchanged, and nothing else.
    std::set<std::vector<uint8_t>> bucket, sent;
    for (const auto& [key, bytes] : storeOf(engine->vault->id)->objects())
        if (key.starts_with(kev1::kObjectPrefix)) bucket.insert(bytes);
    for (const auto& env : body.at("envelopes")) sent.insert(*vl::keykit::base64Decode(env.get<std::string>()));
    EXPECT_EQ(sent, bucket);
    EXPECT_EQ(e.envelopes_sent, bucket.size());

    // The provenance is the vault's key status: needed versions with their key checks and attestations, this node.
    const auto ks = keys::status(superUser, engine->vault->id).front();
    ASSERT_EQ(body.at("key_versions").size(), ks.needed_versions.size());
    for (std::size_t i = 0; i < ks.needed_versions.size(); ++i) {
        EXPECT_EQ(body.at("key_versions")[i].at("version"), ks.needed_versions[i].version);
        EXPECT_EQ(body.at("key_versions")[i].at("key_check"), *ks.needed_versions[i].key_check);
    }
    EXPECT_EQ(body.at("origin").at("node_id"), ks.node_id);
    EXPECT_EQ(body.at("attestation_public_keys").size(), ks.attestation_public_keys.size());

    // No vault key, in any encoding, is in what was sent.
    for (const auto& [version, key] : keysOf) {
        const std::vector<uint8_t> raw(key->bytes().begin(), key->bytes().end());
        for (const auto& text : rawUploads) {
            EXPECT_EQ(text.find(crypto::util::b64_encode(raw)), std::string::npos) << "version " << version;
            EXPECT_EQ(text.find(std::string(raw.begin(), raw.end())), std::string::npos) << "version " << version;
        }
    }
    EXPECT_TRUE(db::query::cloud::RecoveryVaults::get(engine->vault->id).has_value());
}

TEST_F(CloudRecoveryEnrollment, RefusesABucketObjectThatIsntTheEnvelopeItRecorded) {
    link();
    const auto engine = s3Vault("cr_tamper");
    write(engine, "/a.txt", "x");
    (void)enroll(engine, vl::keykit::RecoverySeed::generate());
    // Someone with write access to the bucket swaps an envelope for one wrapped to their own key.
    const auto store = storeOf(engine->vault->id);
    std::string victim;
    for (const auto& [key, bytes] : store->objects())
        if (key.starts_with(kev1::kObjectPrefix)) victim = key;
    ASSERT_FALSE(victim.empty());
    const auto attacker = vl::keykit::RecoverySeed::generate();
    const std::vector<uint8_t> fake(32, 7);
    store->plant(victim, kev1::wrap(fake, kev1::Suite::X25519, 1, uidOf(engine), attacker.x25519PublicKey()));
    EXPECT_THROW((void)ops::cloud_recovery::enroll(superUser, engine->vault->id, Channel::Cli), ops::Conflict);
    EXPECT_TRUE(requests.empty()) << "nothing was sent";
}

TEST_F(CloudRecoveryEnrollment, StatusComparesWithTheCloudAndUnenrollingDeletesItsRecords) {
    link();
    const auto engine = s3Vault("cr_status");
    write(engine, "/a.txt", "x");
    (void)enroll(engine, vl::keykit::RecoverySeed::generate());
    const auto id = engine->vault->id;
    EXPECT_TRUE(ops::cloud_recovery::status(superUser).empty());
    (void)ops::cloud_recovery::enroll(superUser, id, Channel::Cli);
    auto s = ops::cloud_recovery::status(superUser, id);
    ASSERT_EQ(s.size(), 1u);
    EXPECT_EQ(s[0].state, "ready") << s[0].detail.value_or("");

    // A rotation: the new version's envelope is in the bucket, not yet in the cloud.
    rotate(engine);
    s = ops::cloud_recovery::status(superUser, id);
    EXPECT_EQ(s[0].state, "behind");
    EXPECT_FALSE(s[0].not_in_cloud.empty());
    (void)ops::cloud_recovery::enroll(superUser, id, Channel::Cli);
    EXPECT_EQ(ops::cloud_recovery::status(superUser, id)[0].state, "ready");

    EXPECT_THROW(ops::cloud_recovery::unenroll(superUser, id, Channel::Agent), ops::Denied);
    ops::cloud_recovery::unenroll(superUser, id, Channel::Cli);
    EXPECT_TRUE(uploads.empty()) << "the cloud's records are gone";
    EXPECT_FALSE(db::query::cloud::RecoveryVaults::get(id).has_value());
    EXPECT_THROW((void)ops::cloud_recovery::status(superUser, id), ops::NotFound);
    EXPECT_THROW(ops::cloud_recovery::unenroll(superUser, id, Channel::Cli), ops::NotFound);
}


// ---- The account recovery key (design/cloud/key-manager.md, work items 2, 3 and 6) -------------------------------------
//
// Against a fake vaulthalla.cloud serving GET /v1/keys/account in the shape of the cloud's key-manager.md "As built" 5
// ({public_id, current, chain[], offline_copy_confirmed_at, policy}, base64url signatures): the statements and policies
// are made here with vl-keykit's own signing functions, as Desktop or the portal would.

namespace account = vl::keykit::account;

// An account's key history as a device holding the keys makes it.
struct AccountKeyHistory {
    std::string publicId = "5f0c3a3e-8d1b-4c2a-9e47-6b1d2f3a4c5e";
    std::vector<vl::keykit::RecoverySeed> seeds;
    std::vector<account::KeyStatement> statements;
    std::vector<account::SignedStatement> chain;

    void initial() { add(account::Reason::Initial, false); }
    void rotate(const account::Reason r = account::Reason::Routine) { add(r, true); }
    void replace() { add(account::Reason::Routine, false); }

    [[nodiscard]] std::string fingerprint(const std::size_t generation) const {
        return account::fingerprintText(account::fingerprint(statements.at(generation - 1)));
    }
    [[nodiscard]] const vl::keykit::RecoverySeed& seed(const std::size_t generation) const { return seeds.at(generation - 1); }

    [[nodiscard]] json chainJson(std::size_t upTo = 0) const {
        if (upTo == 0) upTo = chain.size();
        json out = json::array();
        for (std::size_t i = 0; i < upTo; ++i)
            out.push_back({{"generation", i + 1}, {"statement", chain[i].statement},
                           {"signature", vl::keykit::base64UrlEncode(chain[i].signature)},
                           {"previous_signature", chain[i].previous_signature
                                                      ? json(vl::keykit::base64UrlEncode(*chain[i].previous_signature))
                                                      : json(nullptr)},
                           {"fingerprint", fingerprint(i + 1)},
                           {"reason", std::string(account::reasonName(statements[i].reason))},
                           {"link", chain[i].previous_signature || i == 0 ? (i == 0 ? "initial" : "rotation")
                                                                          : "replacement"},
                           {"status", i + 1 == upTo ? "current" : "retired"}, {"created_at", 1770000000},
                           {"retired_at", nullptr}, {"offline_copy_confirmed_at", nullptr}});
        return out;
    }

    // A signed policy listing `recipients`, by generation `generation`'s key (default: the newest).
    [[nodiscard]] json policy(const uint32_t sequence, const std::vector<std::vector<uint8_t>>& recipients,
                              std::size_t generation = 0, std::optional<std::string> otherAccount = std::nullopt) const {
        if (generation == 0) generation = statements.size();
        account::RecoveryPolicy p{.public_id = otherAccount.value_or(publicId), .sequence = sequence,
                                  .generation = static_cast<uint32_t>(generation), .issued_at = "2026-11-14T00:00:00Z",
                                  .recipients = {}};
        for (std::size_t i = 0; i < recipients.size(); ++i) {
            account::PolicyRecipient r{.x25519_public = {}, .label = "Recipient " + std::to_string(i + 1)};
            std::ranges::copy(recipients[i], r.x25519_public.begin());
            p.recipients.push_back(r);
        }
        // signPolicy refuses another account; sign the bytes directly then (what a forger would send).
        const auto text = account::encode(p);
        const auto sig = otherAccount ? account::signBytes({reinterpret_cast<const uint8_t*>(text.data()), text.size()},
                                                           seed(generation))
                                      : account::signPolicy(p, seed(generation), statements.at(generation - 1)).signature;
        return {{"sequence", sequence}, {"generation", generation}, {"policy", text},
                {"signature", vl::keykit::base64UrlEncode(sig)}, {"created_by", "installation:test"},
                {"created_at", 1770000000}};
    }

private:
    void add(const account::Reason reason, const bool signedByPrevious) {
        const auto generation = static_cast<uint32_t>(statements.size() + 1);
        seeds.push_back(vl::keykit::RecoverySeed::generate());
        std::optional<account::Fingerprint> previous;
        if (generation > 1) previous = account::fingerprint(statements.back());
        auto st = account::statementFor(seeds.back(), publicId, generation, previous, reason);
        const auto* prev = signedByPrevious ? &seeds[seeds.size() - 2] : nullptr;
        chain.push_back(account::sign(st, seeds.back(), prev));
        statements.push_back(std::move(st));
    }
};

class AccountKeyFixture : public RecipientFixture {
protected:
    static constexpr const char* kDeployment = "d3p1qymnt00000000000000000";

    void SetUp() override {
        RecipientFixture::SetUp();
        if (IsSkipped()) return;
        auto cfg = config::Registry::get();
        previousEndpoint_ = cfg.cloud.endpoint;
        cfg.cloud.endpoint = "https://api.vaulthalla.test";
        config::Registry::set(cfg);
        storage::s3::curl::http::setTransportForTesting(
            [this](const storage::s3::curl::http::Request& r) { return cloud(r); });
        reset();
    }
    void TearDown() override {
        if (!IsSkipped()) {
            storage::s3::curl::http::setTransportForTesting(std::nullopt);
            reset();
            auto cfg = config::Registry::get();
            cfg.cloud.endpoint = previousEndpoint_;
            config::Registry::set(cfg);
        }
        RecipientFixture::TearDown();
    }

    // The suites share one database: every account-managed grant, pin and link of a test goes with it.
    static void reset() {
        db::Transactions::exec("AccountKeyFixture::reset", [&](pqxx::work& txn) {
            txn.exec("DELETE FROM vault_recovery_grant WHERE account_key_generation IS NOT NULL OR "
                     "account_policy_sequence IS NOT NULL");
            txn.exec("DELETE FROM cloud_account_policy_vault");
            txn.exec("DELETE FROM cloud_account_policy_waiting");
        });
        for (const auto& row : db::query::cloud::RecoveryVaults::list())
            (void)db::query::cloud::RecoveryVaults::remove(row.vault_id);
        db::query::cloud::AccountKeys::clear();
        cloud::pin::destroy();
        db::query::cloud::Link::clear();
        cloud::identity::destroy();
    }

    void link() {
        const auto seed = cloud::identity::create();
        db::query::cloud::LinkRow row{.endpoint = "https://api.vaulthalla.test", .status = "pending",
                                      .public_key = cloud::publicKeyOf(seed.bytes()), .name = "test",
                                      .request_id = std::string("0123456789abcdefghjkmnpqrs"), .request_expires_at = 0,
                                      .installation_id = std::nullopt, .account_id = std::nullopt,
                                      .requested_by = "admin", .requested_at = 0, .linked_at = std::nullopt};
        ASSERT_TRUE(db::query::cloud::Link::putPending(row));
        ASSERT_TRUE(db::query::cloud::Link::markLinked("0123456789abcdefghjkmnpqrs", installation_, 7,
                                                       std::string(kDeployment), history.publicId));
    }

    // What GET /v1/keys/account answers now.
    void serve(std::optional<std::size_t> upTo = std::nullopt, const json& policy = nullptr) {
        const auto n = upTo.value_or(history.chain.size());
        answer = {{"public_id", history.publicId},
                  {"current", {{"generation", n}, {"fingerprint", history.fingerprint(n)}, {"link", "initial"},
                               {"offline_copy_confirmed_at", 1770000000}}},
                  {"offline_copy_confirmed_at", 1770000000},
                  {"chain", history.chainJson(n)},
                  {"policy", policy}};
    }

    ops::cloud_keys::Status check() { return ops::cloud_keys::check("test"); }

    // Serves `policy`, checks, and confirms it as a super admin at the terminal would (it names new recipients).
    void serveAndConfirm(const json& policy) {
        serve(std::nullopt, policy);
        const auto s = check();
        ASSERT_TRUE(s.waiting_policy) << "a policy with new recipients waits";
        ASSERT_NO_THROW((void)ops::cloud_keys::confirmPolicy(superUser, s.waiting_policy->policy.sha256,
                                                            kDeployment, Channel::Cli));
    }

    // The active grants the policy added on `engine`, by public key.
    static std::set<std::vector<uint8_t>> policyGrantKeys(const EnginePtr& engine) {
        std::set<std::vector<uint8_t>> out;
        for (const auto& g : active(engine))
            if (g.account_policy_sequence) out.insert(g.public_key);
        return out;
    }

    // Linked, the first generation fetched and confirmed.
    void pinFirst() {
        link();
        history.initial();
        serve();
        ASSERT_EQ(check().state, "pending");
        ASSERT_NO_THROW((void)ops::cloud_keys::confirm(superUser, history.fingerprint(1), Channel::Cli));
    }

    // A vault (local unless said otherwise) with the pinned account key as a recipient.
    EnginePtr coveredVault(const bool s3 = false) {
        const auto engine = s3 ? s3Vault("ak") : localVault();
        write(engine, "/a.txt", "x");
        (void)rr::add(superUser, {.vault_id = engine->vault->id, .public_key = {}, .label = std::nullopt,
                                  .account_key = true},
                      Channel::Cli);
        return engine;
    }

    // Key versions whose stored envelope (bucket or database) `seed` unwraps.
    static std::set<uint32_t> unwrappable(const EnginePtr& engine, const vl::keykit::RecoverySeed& seed) {
        std::set<uint32_t> out;
        const auto store = vault::envelopes::storeFor(engine->vault->id);
        const auto sk = seed.x25519SecretKey();
        for (const auto& o : store->list(std::string(kev1::kObjectPrefix))) {
            const auto bytes = store->get(o.key, std::nullopt);
            if (!bytes) continue;
            try {
                out.insert(kev1::unwrap(bytes->bytes, sk.bytes(), kev1::Suite::X25519, uidOf(engine)).key_version);
            } catch (const kev1::Error&) {}
        }
        return out;
    }

    static std::vector<db::query::vault::RecoveryGrant> active(const EnginePtr& engine) {
        return db::query::vault::RecoveryGrants::usable(engine->vault->id);
    }

    storage::s3::curl::http::Response cloud(const storage::s3::curl::http::Request& r) {
        storage::s3::curl::http::Response res;
        const std::string base = "https://api.vaulthalla.test";
        std::string auth;
        for (const auto& [k, v] : r.headers)
            if (k == "Authorization") auth = v;
        const auto path = r.url.substr(base.size());
        requests.push_back(r.method + " " + path);
        if (!r.url.starts_with(base) || auth.find("Installation=" + installation_) == std::string::npos) {
            res.status = 401;
            res.body = R"({"error":{"code":"unauthenticated","message":"request signature rejected"}})";
            return res;
        }
        if (r.method == "GET" && path == "/v1/keys/account") {
            if (answer.is_null()) {
                res.status = 404;
                res.body = R"({"error":{"code":"not_found","message":"this account has no recovery key yet"}})";
            } else {
                res.status = 200;
                res.body = answer.dump();
            }
            return res;
        }
        if (r.method == "GET" && path == "/v1/installation") {
            res.status = 200;
            res.body = json{{"id", installation_}, {"account_id", 7}, {"account_public_id", history.publicId},
                            {"deployment_id", "d3p1qymnt00000000000000000"}}.dump();
            return res;
        }
        const std::string recovery = "/v1/recovery/vaults/";
        if (path.starts_with(recovery) && r.method == "PUT") {
            uploads[path.substr(recovery.size())] = json::parse(r.body);
            res.status = 200;
            res.body = json{{"created", true}, {"envelopes_added", 1}, {"versions_added", 1}, {"coverage", nullptr}}.dump();
            return res;
        }
        res.status = 404;
        res.body = R"({"error":{"code":"not_found","message":"no route"}})";
        return res;
    }

    AccountKeyHistory history;
    json answer;
    std::string installation_ = "kceypk9vfn5tv6yx5c6qpfebdm";
    std::map<std::string, json> uploads;
    std::vector<std::string> requests;
    std::string previousEndpoint_;
};

class AccountKeyPin : public AccountKeyFixture {};
class AccountKeyRecipient : public AccountKeyFixture {};
class AccountKeyRotation : public AccountKeyFixture {};
class AccountPolicy : public AccountKeyFixture {};
class LocalVaultEnvelopes : public AccountKeyFixture {};

TEST_F(AccountKeyPin, WaitsForOneFingerprintConfirmationAndRefusesAMismatch) {
    EXPECT_EQ(ops::cloud_keys::status(superUser).state, "unlinked");
    EXPECT_THROW((void)check(), ops::Conflict) << "nothing runs unless linked";
    EXPECT_TRUE(requests.empty()) << "an unlinked server contacts nobody";
    link();
    EXPECT_EQ(check().state, "none") << "404: the account has no key yet";
    EXPECT_EQ(db::query::cloud::Link::get()->key_check, "none");

    history.initial();
    serve();
    auto s = check();
    EXPECT_EQ(s.state, "pending");
    ASSERT_TRUE(s.waiting);
    EXPECT_EQ(s.waiting->fingerprint, history.fingerprint(1)) << "computed here from the statement";
    EXPECT_EQ(s.offline_copy, "confirmed");
    EXPECT_FALSE(ops::cloud_keys::pinnedKey().has_value()) << "a pending key is never used";
    EXPECT_EQ(code([&] { return rr::add(superUser, {.vault_id = localVault()->vault->id, .account_key = true},
                                        Channel::Cli); }), "conflict") << "nothing to add before a person confirms";

    // A wrong fingerprint pins nothing.
    AccountKeyHistory other;
    other.initial();
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirm(superUser, other.fingerprint(1), Channel::Cli); }),
              "cloud_key_mismatch");
    EXPECT_EQ(ops::cloud_keys::status(superUser).state, "pending");
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirm(superUser, "not a fingerprint", Channel::Cli); }), "invalid");

    // What a person types: upper case, spaces between the groups.
    auto typed = history.fingerprint(1);
    std::ranges::replace(typed, '-', ' ');
    std::ranges::transform(typed, typed.begin(), [](const unsigned char c) { return static_cast<char>(std::toupper(c)); });
    const auto c = ops::cloud_keys::confirm(superUser, typed, Channel::Cli);
    EXPECT_EQ(c.generation.state, "pinned");
    EXPECT_FALSE(c.replacement);
    EXPECT_EQ(c.generation.confirmed_by, "user:" + std::to_string(superUser->id) + " via cli");
    s = ops::cloud_keys::status(superUser);
    EXPECT_EQ(s.state, "pinned");
    ASSERT_TRUE(ops::cloud_keys::pinnedKey().has_value());
    EXPECT_EQ(ops::cloud_keys::pinnedKey()->generation, 1u);
    EXPECT_FALSE(ops::cloud_keys::health().has_value());

    // The check is idempotent: nothing new is stored, the pin stays.
    EXPECT_EQ(check().state, "pinned");
    EXPECT_EQ(db::query::cloud::AccountKeys::list(history.publicId).size(), 1u);
}

TEST_F(AccountKeyPin, ConfirmIsForSuperAdminsOnTheCliOrAPairedDevice) {
    link();
    history.initial();
    serve();
    (void)check();
    const auto fp = history.fingerprint(1);
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirm(superUser, fp, Channel::Console); }), "cloud_key_requires_device");
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirm(superUser, fp, Channel::Agent); }), "denied");
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirm(nullptr, fp, Channel::Cli); }), "denied");
    EXPECT_EQ(code([&] { return WsKeys::cloudKeyConfirm({{"fingerprint", fp}}, console(superUser)); }),
              "cloud_key_requires_device");
    EXPECT_EQ(code([&] { return ops::cloud_keys::forget(superUser, Channel::Device); }), "denied") << "CLI only";
    EXPECT_EQ(ops::cloud_keys::status(superUser).state, "pending");
    // The console reads it (public values) and may ask for a check; the link status shows the pin once there is one.
    EXPECT_EQ(WsKeys::cloudKeyStatus(json::object(), console(superUser)).at("state"), "pending");
    EXPECT_EQ(WsKeys::cloudLinkStatus(json::object(), console(superUser)).at("account_key"), nullptr);
    (void)ops::cloud_keys::confirm(superUser, fp, Channel::Cli);
    const auto ls = WsKeys::cloudLinkStatus(json::object(), console(superUser));
    EXPECT_EQ(ls.at("linked"), true);
    EXPECT_EQ(ls.at("account_public_id"), history.publicId);
    EXPECT_EQ(ls.at("account_key").at("fingerprint"), fp);
}

TEST_F(AccountKeyPin, RefusesAnotherAccountAndABrokenChain) {
    link();
    history.initial();
    serve();
    answer["public_id"] = "0b7e4d21-6a3c-4f8e-b1d2-93c4e5f60718";
    EXPECT_EQ(check().check, "refused");
    EXPECT_TRUE(db::query::cloud::AccountKeys::list("").empty()) << "nothing stored";

    // A chain whose statements name another account, served under ours.
    AccountKeyHistory other;
    other.publicId = "0b7e4d21-6a3c-4f8e-b1d2-93c4e5f60718";
    other.initial();
    serve();
    answer["chain"] = other.chainJson();
    auto s = check();
    EXPECT_EQ(s.check, "refused");
    EXPECT_TRUE(s.check_detail && s.check_detail->starts_with("account_mismatch")) << s.check_detail.value_or("");

    // A statement altered after signing.
    serve();
    auto statement = answer["chain"][0]["statement"].get<std::string>();
    statement.back() = 'x';  // "initial" -> "initiax": not the signed bytes
    answer["chain"][0]["statement"] = statement;
    s = check();
    EXPECT_EQ(s.check, "refused");
    EXPECT_TRUE(db::query::cloud::AccountKeys::list("").empty());
}

TEST_F(AccountKeyPin, AMacTamperStopsEveryWrapAndIsReported) {
    pinFirst();
    const auto engine = coveredVault();
    const auto id = engine->vault->id;
    EXPECT_FALSE(unwrappable(engine, history.seed(1)).empty()) << "the account key opens the vault's envelopes";

    // A database writer swaps the pinned key for one of their own.
    const auto attacker = vl::keykit::RecoverySeed::generate();
    db::Transactions::exec("tamper", [&](pqxx::work& txn) {
        txn.exec("UPDATE cloud_account_key SET x25519_public = $1::bytea",
                 pqxx::params{db::encoding::to_hex_bytea(attacker.x25519PublicKey())});
        txn.exec("UPDATE vault_recovery_grant SET public_key = $1::bytea WHERE vault_id = $2 AND "
                 "account_key_generation IS NOT NULL",
                 pqxx::params{db::encoding::to_hex_bytea(attacker.x25519PublicKey()), id});
    });
    EXPECT_EQ(ops::cloud_keys::status(superUser).state, "tampered");
    ASSERT_TRUE(ops::cloud_keys::health().has_value());
    EXPECT_EQ(ops::cloud_keys::health()->code, "cloud_account_key_tampered");
    EXPECT_EQ(stats::model::SystemHealth::snapshot().cloudAccountKey->issue, "cloud_account_key_tampered");
    EXPECT_EQ(code([&] { return ops::cloud_keys::pinnedKey(); }), "cloud_account_key_tampered");
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirm(superUser, history.fingerprint(1), Channel::Cli); }),
              "cloud_account_key_tampered");

    rotate(engine);
    EXPECT_TRUE(unwrappable(engine, attacker).empty()) << "nothing is wrapped to the swapped key";
    EXPECT_EQ(check().check, "tampered") << "a check changes nothing either";
}

TEST_F(AccountKeyPin, ALinkAgainToTheSameAccountFollowsItsOldPinAndForgetStartsOver) {
    pinFirst();
    db::query::cloud::Link::clear();  // `vh cloud unlink --force`: the pin's slot survives
    cloud::identity::destroy();
    link();
    serve();
    EXPECT_EQ(check().state, "pinned") << "compared against the old pin, nobody is asked again";

    const auto engine = coveredVault();
    EXPECT_EQ(code([&] { return ops::cloud_keys::forget(superUser, Channel::Cli); }), "conflict")
        << "a vault still holds a grant that rests on the pin";
    for (const auto& g : active(engine))
        if (g.account_key_generation) (void)rr::revoke(superUser, engine->vault->id, g.grant_id, Channel::Cli);
    EXPECT_EQ(ops::cloud_keys::forget(superUser, Channel::Cli).generations, 1u);
    EXPECT_FALSE(cloud::pin::exists());
    EXPECT_EQ(check().state, "pending") << "forgotten: a person confirms again";
}

TEST_F(AccountKeyRotation, ASignedRotationWaitsForAPersonAndRefusesARollbackOrAnotherChain) {
    pinFirst();
    const auto engine = coveredVault();
    history.rotate();
    serve();
    auto s = check();
    // Verified and recorded as a rotation, but nothing moves until a person confirms it.
    EXPECT_EQ(s.state, "change_pending");
    ASSERT_TRUE(s.pinned);
    EXPECT_EQ(s.pinned->generation, 1u);
    ASSERT_TRUE(s.waiting);
    EXPECT_EQ(s.waiting->generation, 2u);
    EXPECT_EQ(s.waiting->state, "refused");
    EXPECT_EQ(s.waiting->link, "rotation");
    EXPECT_TRUE(s.next_step && s.next_step->find("rotated (signed by the pinned key)") != std::string::npos)
        << s.next_step.value_or("");
    ASSERT_TRUE(ops::cloud_keys::health());
    EXPECT_EQ(ops::cloud_keys::health()->code, "cloud_account_key_change_pending");
    EXPECT_NE(ops::cloud_keys::health()->detail.find("rotated, signed by the pinned key"), std::string::npos);
    EXPECT_EQ(ops::cloud_keys::pinnedKey()->generation, 1u);
    EXPECT_TRUE(unwrappable(engine, history.seed(2)).empty()) << "nothing is wrapped to an unconfirmed rotation";
    EXPECT_EQ(check().waiting->generation, 2u) << "a second check keeps the one waiting row";
    EXPECT_EQ(db::query::cloud::AccountKeys::list(history.publicId).size(), 2u);

    // The confirmation does what an automatic rotation did: the vault's grant moved, the new key opens every version,
    // and the old grant is revoked without asking for a vault key rotation (a routine rotation of the account key).
    const auto c = ops::cloud_keys::confirm(superUser, history.fingerprint(2), Channel::Cli);
    EXPECT_EQ(c.generation.link, "rotation");
    EXPECT_EQ(c.vaults, std::vector<unsigned int>{engine->vault->id});
    s = ops::cloud_keys::status(superUser);
    EXPECT_EQ(s.state, "pinned");
    EXPECT_EQ(s.pinned->generation, 2u);
    EXPECT_EQ(s.pinned->confirmed_by, "user:" + std::to_string(superUser->id) + " via cli");
    EXPECT_FALSE(ops::cloud_keys::health().has_value());
    EXPECT_EQ(unwrappable(engine, history.seed(2)), unwrappable(engine, history.seed(1)));
    std::optional<uint32_t> generation;
    for (const auto& g : active(engine))
        if (g.account_key_generation) generation = g.account_key_generation;
    EXPECT_EQ(generation, 2u);
    EXPECT_FALSE(vault::envelopes::material(engine->vault->id).rotation_needed);

    // A rollback: the cloud serves the chain without its newest generation.
    serve(1);
    s = check();
    EXPECT_EQ(s.check, "refused");
    EXPECT_TRUE(s.check_detail && s.check_detail->starts_with("rollback")) << s.check_detail.value_or("");
    EXPECT_EQ(s.pinned->generation, 2u);

    // A chain that doesn't reach the pin: another key under the numbers already pinned.
    AccountKeyHistory substitute;
    substitute.initial();
    substitute.rotate();
    serve();
    answer["chain"] = substitute.chainJson();
    s = check();
    EXPECT_TRUE(s.check_detail && s.check_detail->starts_with("pin_mismatch")) << s.check_detail.value_or("");
    EXPECT_EQ(ops::cloud_keys::pinnedKey()->generation, 2u);
}

TEST_F(AccountKeyRotation, AChainNotSignedAllTheWayFromThePinIsAReplacementAndACompromiseRaisesRotationNeeded) {
    pinFirst();
    const auto engine = coveredVault();
    // Generation 2 isn't signed by the pin; generation 3 is signed by 2: from the pin, 3 is a replacement.
    history.replace();
    history.rotate();
    serve();
    auto s = check();
    EXPECT_EQ(s.state, "change_pending");
    ASSERT_TRUE(s.waiting);
    EXPECT_EQ(s.waiting->generation, 3u);
    EXPECT_EQ(s.waiting->link, "replacement");
    (void)ops::cloud_keys::confirm(superUser, history.fingerprint(3), Channel::Cli);
    EXPECT_EQ(ops::cloud_keys::pinnedKey()->generation, 3u);
    EXPECT_FALSE(vault::envelopes::material(engine->vault->id).rotation_needed);

    // A signed rotation for a compromise: confirmed like any rotation, and the old grant's revocation asks for a vault
    // key rotation, as the automatic rotation did.
    history.rotate(account::Reason::Compromise);
    serve();
    s = check();
    ASSERT_TRUE(s.waiting);
    EXPECT_EQ(s.waiting->link, "rotation");
    EXPECT_EQ(s.waiting->reason, "compromise");
    (void)ops::cloud_keys::confirm(superUser, history.fingerprint(4), Channel::Cli);
    EXPECT_EQ(ops::cloud_keys::pinnedKey()->generation, 4u);
    EXPECT_TRUE(vault::envelopes::material(engine->vault->id).rotation_needed);
}

TEST_F(AccountKeyRotation, AReplacementWaitsForAPersonAndOneDressedAsARotationIsRefused) {
    pinFirst();
    const auto engine = coveredVault();

    // Generation 2 claims a previous signature, but the pinned key never made it.
    history.replace();
    serve();
    const auto forger = vl::keykit::RecoverySeed::generate();
    const auto st = history.chain.back().statement;
    answer["chain"][1]["previous_signature"] = vl::keykit::base64UrlEncode(
        account::signBytes({reinterpret_cast<const uint8_t*>(st.data()), st.size()}, forger));
    answer["chain"][1]["link"] = "rotation";
    auto s = check();
    EXPECT_TRUE(s.check_detail && s.check_detail->starts_with("bad_previous_signature")) << s.check_detail.value_or("");
    EXPECT_EQ(s.state, "pinned");
    EXPECT_FALSE(s.waiting) << "nothing stored";

    // The honest replacement: stored refused, the server keeps wrapping to its pin, health says so.
    serve();
    s = check();
    EXPECT_EQ(s.state, "change_pending");
    ASSERT_TRUE(s.waiting);
    EXPECT_EQ(s.waiting->state, "refused");
    EXPECT_EQ(s.waiting->link, "replacement");
    EXPECT_EQ(s.pinned->generation, 1u);
    EXPECT_EQ(ops::cloud_keys::health()->code, "cloud_account_key_change_pending");
    rotate(engine);
    EXPECT_TRUE(unwrappable(engine, history.seed(2)).empty()) << "nothing is wrapped to an unconfirmed key";
    EXPECT_EQ(unwrappable(engine, history.seed(1)).size(), 2u) << "writes never wait for the confirmation";

    // A person confirms it: the pin moves and the grant follows.
    const auto c = ops::cloud_keys::confirm(superUser, history.fingerprint(2), Channel::Cli);
    EXPECT_TRUE(c.replacement);
    EXPECT_EQ(ops::cloud_keys::status(superUser).state, "pinned");
    EXPECT_EQ(unwrappable(engine, history.seed(2)).size(), 2u);
    EXPECT_FALSE(ops::cloud_keys::health().has_value());
}

TEST_F(AccountKeyRecipient, IsAddedByAPersonAndOnlyThePinnedKeyIsWrappedTo) {
    pinFirst();
    const auto engine = coveredVault();
    const auto id = engine->vault->id;
    std::optional<db::query::vault::RecoveryGrant> grant;
    for (const auto& g : active(engine))
        if (g.account_key_generation) grant = g;
    ASSERT_TRUE(grant);
    EXPECT_EQ(grant->account_key_generation, 1u);
    EXPECT_NE(grant->authorized_by.find("account_key:1 confirmed by user:"), std::string::npos) << grant->authorized_by;
    EXPECT_EQ(grant->label, "Vaulthalla Cloud recovery key (generation 1)");
    EXPECT_EQ(unwrappable(engine, history.seed(1)).size(), 1u);
    EXPECT_EQ(code([&] { return rr::add(superUser, {.vault_id = id, .public_key = b64(history.seed(1).x25519PublicKey()),
                                                    .account_key = true}, Channel::Cli); }), "invalid");
    EXPECT_EQ(code([&] { return rr::add(superUser, {.vault_id = id, .account_key = true}, Channel::Agent); }), "denied");
    EXPECT_EQ(code([&] { return WsKeys::addRecipient({{"vault_id", id}, {"account_key", true}}, console(superUser)); }),
              "recipient_requires_device");

    // A grant planted in the database as an account-key grant of a key nobody pinned is never wrapped to.
    const auto planted = vl::keykit::RecoverySeed::generate();
    db::query::vault::RecoveryGrant g;
    g.vault_id = id;
    g.grant_id = vl::keykit::toBase32(crypto::id::newObjectUid());
    const auto pk = planted.x25519PublicKey();
    g.recipient_id = std::string(64, '0');
    std::string hexId;
    for (const auto b : kev1::recipientId(pk)) hexId += fmt::format("{:02x}", b);
    g.recipient_id = hexId;
    g.public_key = pk;
    g.account_key_generation = 1;
    g.authorized_by = "planted";
    ASSERT_TRUE(db::query::vault::RecoveryGrants::add(g));
    rotate(engine);
    EXPECT_TRUE(unwrappable(engine, planted).empty());
    EXPECT_EQ(unwrappable(engine, history.seed(1)).size(), 2u);
}

TEST_F(AccountPolicy, CoveredVaultsGrantsEqualTheVerifiedPolicy) {
    pinFirst();
    const auto engine = coveredVault();
    const auto bystander = localVault();  // never added the account key: the policy doesn't touch it
    write(bystander, "/b.txt", "y");
    const auto k1 = vl::keykit::RecoverySeed::generate(), k2 = vl::keykit::RecoverySeed::generate();

    serveAndConfirm(history.policy(1, {k1.x25519PublicKey()}));
    auto s = ops::cloud_keys::status(superUser);
    ASSERT_TRUE(s.policy);
    EXPECT_EQ(s.policy->sequence, 1u);
    EXPECT_EQ(unwrappable(engine, k1).size(), 1u) << "the policy's recipient gets every version";
    EXPECT_TRUE(active(bystander).empty());
    ASSERT_EQ(s.vaults.size(), 1u);
    EXPECT_EQ(s.vaults[0].applied_sequence, 1u);

    // A grant the policy added is the policy's to remove.
    std::string k1Grant;
    for (const auto& g : active(engine))
        if (g.account_policy_sequence) k1Grant = g.grant_id;
    ASSERT_FALSE(k1Grant.empty());
    EXPECT_EQ(code([&] { return rr::revoke(superUser, engine->vault->id, k1Grant, Channel::Cli); }),
              "recovery_policy_account_managed");

    // Sequence 2 drops k1 and adds k2: k1's grant is revoked at once, as a revocation is today; k2 is wrapped to once a
    // person confirms the policy.
    serve(std::nullopt, history.policy(2, {k2.x25519PublicKey()}));
    (void)check();
    const auto k1Row = db::query::vault::RecoveryGrants::get(engine->vault->id, k1Grant);
    ASSERT_TRUE(k1Row);
    EXPECT_EQ(k1Row->revoked_by, "account_policy:2");
    EXPECT_TRUE(unwrappable(engine, k2).empty()) << "a new recipient waits for the confirmation";
    const auto waitingHash = ops::cloud_keys::status(superUser).waiting_policy->policy.sha256;
    ASSERT_NO_THROW((void)ops::cloud_keys::confirmPolicy(superUser, waitingHash, kDeployment, Channel::Cli));
    EXPECT_EQ(unwrappable(engine, k2).size(), 1u);
    bool accountKeyGrant = false;
    for (const auto& g : active(engine)) accountKeyGrant = accountKeyGrant || g.account_key_generation.has_value();
    EXPECT_TRUE(accountKeyGrant) << "no policy removes the account key itself";
    EXPECT_TRUE(vault::envelopes::material(engine->vault->id).rotation_needed) << "k1 holds a needed version";
}

TEST_F(AccountPolicy, ARefusedPolicyChangesNothing) {
    pinFirst();
    const auto engine = coveredVault();
    const auto k1 = vl::keykit::RecoverySeed::generate(), k2 = vl::keykit::RecoverySeed::generate();
    serveAndConfirm(history.policy(2, {k1.x25519PublicKey()}));
    const auto before = active(engine).size();
    const auto floorOf = [&] { return ops::cloud_keys::status(superUser).policy->sha256; };
    const auto floor = floorOf();

    auto refused = [&](const json& policy, const char* what) {
        serve(std::nullopt, policy);
        (void)check();
        EXPECT_EQ(floorOf(), floor) << what;
        EXPECT_FALSE(ops::cloud_keys::status(superUser).waiting_policy) << what << ": nothing waits either";
        EXPECT_EQ(active(engine).size(), before) << what;
        EXPECT_TRUE(unwrappable(engine, k2).empty()) << what;
    };
    // A bad signature: k2's policy signed by a key that isn't the account's.
    auto forged = history.policy(3, {k2.x25519PublicKey()});
    const auto other = vl::keykit::RecoverySeed::generate();
    const auto text = forged["policy"].get<std::string>();
    forged["signature"] = vl::keykit::base64UrlEncode(
        account::signBytes({reinterpret_cast<const uint8_t*>(text.data()), text.size()}, other));
    refused(forged, "bad signature");
    refused(history.policy(1, {k2.x25519PublicKey()}), "a lower sequence (rollback)");
    refused(history.policy(2, {k2.x25519PublicKey()}), "the accepted sequence with other bytes (conflict)");
    refused(history.policy(3, {k2.x25519PublicKey()}, 1, std::string("0b7e4d21-6a3c-4f8e-b1d2-93c4e5f60718")),
            "another account");
    // Another generation: one the server never pinned signs nothing.
    history.replace();
    refused(history.policy(3, {k2.x25519PublicKey()}, 2), "an unpinned generation");
}

// A policy that names a recipient the accepted one doesn't is a new decryption path for every covered vault: like a
// newer account key, it waits for a super admin at the terminal or on a paired device, never the console or an agent.
TEST_F(AccountPolicy, NewRecipientsWaitForAPersonOnTheCliOrAPairedDevice) {
    pinFirst();
    const auto engine = coveredVault();
    const auto k1 = vl::keykit::RecoverySeed::generate();
    const auto policy = history.policy(1, {k1.x25519PublicKey()});
    serve(std::nullopt, policy);
    auto s = check();
    EXPECT_EQ(s.state, "pinned");
    EXPECT_FALSE(s.policy) << "nothing accepted yet";
    ASSERT_TRUE(s.waiting_policy);
    const auto& w = *s.waiting_policy;
    EXPECT_EQ(w.policy.sequence, 1u);
    EXPECT_EQ(w.source, "Vaulthalla Cloud");
    ASSERT_EQ(w.added.size(), 1u);
    EXPECT_EQ(w.added[0].label, "Recipient 1");
    EXPECT_TRUE(w.removed.empty());
    const auto text = policy["policy"].get<std::string>();
    const auto hash = account::policyHash(text);
    account::Fingerprint expected{};
    std::copy_n(hash.begin(), expected.size(), expected.begin());
    EXPECT_EQ(w.fingerprint, account::fingerprintText(expected)) << "the first 16 bytes of the policy's SHA-256";
    EXPECT_EQ(s.issue, "cloud_recovery_policy_pending");
    EXPECT_TRUE(s.next_step && s.next_step->find("confirm-policy") != std::string::npos)
        << s.next_step.value_or("");
    ASSERT_TRUE(ops::cloud_keys::health());
    EXPECT_EQ(ops::cloud_keys::health()->code, "cloud_recovery_policy_pending");
    EXPECT_EQ(stats::model::SystemHealth::snapshot().cloudAccountKey->issue, "cloud_recovery_policy_pending");
    EXPECT_TRUE(policyGrantKeys(engine).empty()) << "no grant for a recipient nobody confirmed";
    EXPECT_TRUE(unwrappable(engine, k1).empty());
    rotate(engine);
    EXPECT_TRUE(unwrappable(engine, k1).empty()) << "nor at a rotation";
    EXPECT_EQ(check().waiting_policy->policy.sequence, 1u) << "a second check keeps the one waiting policy";

    // Who may confirm it, and where.
    const auto fp = w.fingerprint;
    const auto sha256 = w.policy.sha256;
    const json request{{"sha256", sha256}, {"deployment_id", kDeployment}};
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(superUser, sha256, kDeployment, Channel::Console); }),
              "cloud_key_requires_device");
    EXPECT_EQ(code([&] { return WsKeys::cloudKeyPolicyConfirm(request, console(superUser)); }),
              "cloud_key_requires_device");
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(superUser, sha256, kDeployment, Channel::Agent); }),
              "denied");
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(nullptr, sha256, kDeployment, Channel::Cli); }), "denied");
    const auto created = ops::users::create(superUser, {.name = "ak_plain_" + tag(), .role = "unprivileged",
                                                        .password = std::string("Recovery-Pass-123456")});
    const auto plain = identities::manager().user(created.user->id);
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(plain, sha256, kDeployment, Channel::Cli); }), "denied");
    EXPECT_EQ(code([&] { return WsKeys::cloudKeyPolicyConfirm(request, device(plain)); }), "denied");
    {
        // A paired device needs a person's approval on its session (the keys step-up).
        const auto session = device(superUser);
        auth::stepup::Scope scope(session);
        EXPECT_EQ(code([&] { return WsKeys::cloudKeyPolicyConfirm(request, session); }), "step_up_required");
    }
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(superUser, fp, kDeployment, Channel::Cli); }),
              "invalid");
    EXPECT_EQ(code([&] {
                  return ops::cloud_keys::confirmPolicy(superUser, std::string(64, '0'), kDeployment, Channel::Cli);
              }), "cloud_key_mismatch");
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(superUser, sha256, "other-deployment", Channel::Cli); }),
              "conflict");
    EXPECT_TRUE(ops::cloud_keys::status(superUser).waiting_policy) << "nothing accepted by any of these";
    EXPECT_TRUE(unwrappable(engine, k1).empty());

    const auto c = ops::cloud_keys::confirmPolicy(superUser, sha256, kDeployment, Channel::Cli);
    EXPECT_EQ(c.policy.sequence, 1u);
    EXPECT_EQ(c.fingerprint, fp);
    EXPECT_EQ(c.added, 1u);
    s = ops::cloud_keys::status(superUser);
    ASSERT_TRUE(s.policy);
    EXPECT_EQ(s.policy->sequence, 1u);
    EXPECT_FALSE(s.waiting_policy);
    EXPECT_FALSE(s.issue);
    EXPECT_FALSE(ops::cloud_keys::health().has_value());
    EXPECT_EQ(unwrappable(engine, k1).size(), 2u) << "every version the vault holds, now";
    const auto retried = ops::cloud_keys::confirmPolicy(superUser, sha256, kDeployment, Channel::Cli);
    EXPECT_EQ(retried.policy.sha256, sha256);
    EXPECT_EQ(retried.added, 0u) << "retrying after a lost answer never grants again";
    EXPECT_EQ(check().policy->sequence, 1u) << "the same policy served again changes nothing";
}

// Narrowing needs nobody: a policy that only drops recipients, or changes nothing but its sequence or signing
// generation, is accepted on its own. Adding one back waits again.
TEST_F(AccountPolicy, RemovalsAndUnchangedPoliciesApplyOnTheirOwn) {
    pinFirst();
    const auto engine = coveredVault();
    const auto k1 = vl::keykit::RecoverySeed::generate(), k2 = vl::keykit::RecoverySeed::generate();
    serveAndConfirm(history.policy(1, {k1.x25519PublicKey(), k2.x25519PublicKey()}));
    EXPECT_EQ(policyGrantKeys(engine).size(), 2u);

    // Sequence 2 drops k2.
    serve(std::nullopt, history.policy(2, {k1.x25519PublicKey()}));
    auto s = check();
    ASSERT_TRUE(s.policy);
    EXPECT_EQ(s.policy->sequence, 2u);
    EXPECT_FALSE(s.waiting_policy);
    EXPECT_FALSE(ops::cloud_keys::health().has_value());
    EXPECT_EQ(policyGrantKeys(engine), (std::set<std::vector<uint8_t>>{k1.x25519PublicKey()}));
    for (const auto& g : db::query::vault::RecoveryGrants::list(engine->vault->id)) {
        if (g.public_key == k2.x25519PublicKey()) {
            EXPECT_EQ(g.revoked_by, "account_policy:2");
        }
    }

    // Sequence 3: the same recipients again.
    serve(std::nullopt, history.policy(3, {k1.x25519PublicKey()}));
    s = check();
    EXPECT_EQ(s.policy->sequence, 3u);
    EXPECT_FALSE(s.waiting_policy);

    // The account key rotates; once the rotation is confirmed, the account signs the same recipients anew.
    history.rotate();
    serve();
    (void)check();
    (void)ops::cloud_keys::confirm(superUser, history.fingerprint(2), Channel::Cli);
    serve(std::nullopt, history.policy(4, {k1.x25519PublicKey()}));
    s = check();
    EXPECT_EQ(s.policy->sequence, 4u);
    EXPECT_EQ(s.policy->generation, 2u);
    EXPECT_FALSE(s.waiting_policy);
    EXPECT_EQ(unwrappable(engine, k1), unwrappable(engine, history.seed(2)));

    // k2 back: a new recipient again, so it waits.
    serve(std::nullopt, history.policy(5, {k1.x25519PublicKey(), k2.x25519PublicKey()}));
    s = check();
    EXPECT_EQ(s.policy->sequence, 4u);
    ASSERT_TRUE(s.waiting_policy);
    ASSERT_EQ(s.waiting_policy->added.size(), 1u);
    EXPECT_EQ(policyGrantKeys(engine), (std::set<std::vector<uint8_t>>{k1.x25519PublicKey()}));
}

// A policy that drops one recipient and adds another: the drop applies now, the addition on confirmation. While it
// waits, a newer policy replaces it, an older one is refused, and one that adds nothing over the accepted policy
// supersedes it on its own.
TEST_F(AccountPolicy, AMixedPolicyRevokesNowAndAddsOnlyOnConfirmation) {
    pinFirst();
    const auto engine = coveredVault();
    const auto k1 = vl::keykit::RecoverySeed::generate(), k2 = vl::keykit::RecoverySeed::generate(),
               k3 = vl::keykit::RecoverySeed::generate();
    serveAndConfirm(history.policy(1, {k1.x25519PublicKey()}));

    serve(std::nullopt, history.policy(2, {k2.x25519PublicKey()}));
    auto s = check();
    EXPECT_EQ(s.policy->sequence, 1u) << "the accepted policy stays until the confirmation";
    ASSERT_TRUE(s.waiting_policy);
    ASSERT_EQ(s.waiting_policy->removed.size(), 1u);
    EXPECT_TRUE(policyGrantKeys(engine).empty()) << "k1 revoked now, k2 not added";
    for (const auto& g : db::query::vault::RecoveryGrants::list(engine->vault->id)) {
        if (g.public_key == k1.x25519PublicKey()) {
            EXPECT_EQ(g.revoked_by, "account_policy:2");
        }
    }

    // A vault the account key covers from now on gets neither: k1 is dropped, k2 unconfirmed.
    const auto later = coveredVault(true);
    EXPECT_TRUE(policyGrantKeys(later).empty());
    EXPECT_TRUE(unwrappable(later, k1).empty());
    EXPECT_TRUE(unwrappable(later, k2).empty());

    // Sequence 3 replaces the waiting one; sequence 2 again is a rollback against it.
    serve(std::nullopt, history.policy(3, {k2.x25519PublicKey(), k3.x25519PublicKey()}));
    s = check();
    EXPECT_EQ(s.waiting_policy->policy.sequence, 3u);
    EXPECT_EQ(s.waiting_policy->added.size(), 2u);
    const auto waitingHash = s.waiting_policy->policy.sha256;
    serve(std::nullopt, history.policy(2, {k2.x25519PublicKey()}));
    s = check();
    ASSERT_TRUE(s.waiting_policy);
    EXPECT_EQ(s.waiting_policy->policy.sequence, 3u) << "an older policy than the waiting one is refused";

    // A recipient withdrawn by an earlier pending policy still needs a fresh approval to return.
    serve(std::nullopt, history.policy(4, {k1.x25519PublicKey(), k2.x25519PublicKey()}));
    s = check();
    ASSERT_TRUE(s.waiting_policy);
    EXPECT_EQ(s.waiting_policy->added.size(), 2u);
    EXPECT_TRUE(policyGrantKeys(engine).empty());
    EXPECT_TRUE(policyGrantKeys(coveredVault()).empty());
    EXPECT_FALSE(cloud::pin::isPolicyRecipient(k1.x25519PublicKey()));

    // Sequence 5 lists nobody, so it is accepted and the waiting one goes.
    serve(std::nullopt, history.policy(5, {}));
    s = check();
    EXPECT_EQ(s.policy->sequence, 5u);
    EXPECT_FALSE(s.waiting_policy);
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(superUser, waitingHash, kDeployment, Channel::Cli); }),
              "conflict");
    EXPECT_TRUE(policyGrantKeys(engine).empty());
    EXPECT_TRUE(unwrappable(engine, k2).empty());
    EXPECT_TRUE(unwrappable(engine, k3).empty());
}

// The waiting row is untrusted: one that no longer verifies is ignored and dropped, and a grant planted for a recipient
// only the waiting policy names is never wrapped to. A restored manifest root's policy waits like the cloud's.
TEST_F(AccountPolicy, AWaitingPolicyIsCheckedAgainstThePinEveryTime) {
    pinFirst();
    const auto engine = coveredVault();
    const auto k1 = vl::keykit::RecoverySeed::generate();
    const auto policy = history.policy(1, {k1.x25519PublicKey()});
    EXPECT_FALSE(ops::cloud_keys::offerPolicy(policy["policy"].get<std::string>(), policy["signature"].get<std::string>(),
                                              "the restored manifest root"));
    auto s = ops::cloud_keys::status(superUser);
    ASSERT_TRUE(s.waiting_policy);
    EXPECT_EQ(s.waiting_policy->source, "the restored manifest root");

    // A grant planted in the database for k1, as if the policy had added it.
    db::query::vault::RecoveryGrant g;
    g.vault_id = engine->vault->id;
    g.grant_id = vl::keykit::toBase32(crypto::id::newObjectUid());
    std::string hexId;
    for (const auto b : kev1::recipientId(k1.x25519PublicKey())) hexId += fmt::format("{:02x}", b);
    g.recipient_id = hexId;
    g.public_key = k1.x25519PublicKey();
    g.account_policy_sequence = 1;
    g.authorized_by = "planted";
    ASSERT_TRUE(db::query::vault::RecoveryGrants::add(g));
    rotate(engine);
    EXPECT_TRUE(unwrappable(engine, k1).empty()) << "the wrap guard follows the accepted policy only";
    (void)db::query::vault::RecoveryGrants::revoke(engine->vault->id, g.grant_id, "test");

    // The stored bytes changed after the check: it no longer verifies, so nothing waits and nothing can be confirmed.
    const auto sha256 = s.waiting_policy->policy.sha256;
    db::Transactions::exec("tamper", [&](pqxx::work& txn) {
        txn.exec("UPDATE cloud_account_policy_waiting SET policy = policy || 'x'");
    });
    EXPECT_FALSE(ops::cloud_keys::status(superUser).waiting_policy);
    EXPECT_FALSE(ops::cloud_keys::health().has_value());
    EXPECT_EQ(code([&] { return ops::cloud_keys::confirmPolicy(superUser, sha256, kDeployment, Channel::Cli); }),
              "conflict");
    EXPECT_FALSE(db::query::cloud::PoliciesWaiting::get(history.publicId)) << "dropped";

    // A policy the previous generation signed signs nothing once a rotation is confirmed: it is dropped.
    serve(std::nullopt, policy);
    ASSERT_TRUE(check().waiting_policy);
    history.rotate();
    serve();
    (void)check();
    (void)ops::cloud_keys::confirm(superUser, history.fingerprint(2), Channel::Cli);
    EXPECT_FALSE(ops::cloud_keys::status(superUser).waiting_policy);
    EXPECT_FALSE(db::query::cloud::PoliciesWaiting::get(history.publicId));
    EXPECT_TRUE(unwrappable(engine, k1).empty());
}

TEST_F(LocalVaultEnvelopes, ALocalVaultEnrollsWithTheEnvelopesItsDatabaseHolds) {
    pinFirst();
    const auto engine = localVault();
    write(engine, "/a.txt", "x");
    const auto id = engine->vault->id;
    const auto e = ops::cloud_recovery::enroll(superUser, id, Channel::Cli, true);
    const auto uid = vl::keykit::toBase32(uidOf(engine));
    ASSERT_TRUE(uploads.contains(uid));
    std::set<std::vector<uint8_t>> held, sent;
    for (const auto& r : db::query::vault::RemoteAttach::envelopes(id))
        if (!r.bytes.empty()) held.insert(r.bytes);
    for (const auto& env : uploads.at(uid).at("envelopes")) sent.insert(*vl::keykit::base64Decode(env.get<std::string>()));
    EXPECT_FALSE(sent.empty());
    EXPECT_EQ(sent, held) << "exactly the database's envelopes, byte for byte";
    EXPECT_EQ(e.envelopes_sent, held.size());
    EXPECT_EQ(unwrappable(engine, history.seed(1)).size(), 1u) << "--account-key added the pinned key first";
}

}
