// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// IAM Roles Anywhere on a node (.claude/context/aws-roles-anywhere.md): its certificate authority and the rotation of
// it, API keys that sign in with it and the conversion both ways, SES email, and the commands over them. AWS is a fake
// CreateSession and a fake STS; nothing leaves the process.

#include "../helpers/aws_sessions.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"
#include "aws/Authority.hpp"
#include "aws/Identity.hpp"
#include "aws/Overview.hpp"
#include "config/Registry.hpp"
#include "crypto/secrets/Manager.hpp"
#include "crypto/secrets/Rewrap.hpp"
#include "db/Transactions.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/vault/APIKey.hpp"
#include "email/providers/SesProvider.hpp"
#include "ops/APIKeys.hpp"
#include "ops/AwsAuthority.hpp"
#include "ops/Config.hpp"
#include "ops/Error.hpp"
#include "ops/Roles.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/handler/Aws.hpp"
#include "protocols/ws/handler/vault/APIKeys.hpp"
#include "vault/APIKeyManager.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <pqxx/pqxx>
#include <vl/sigv4/crypto.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <utility>

namespace vh::test_aws_roles_anywhere_db {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using test::aws_sessions::Fake;
using test::parity::tag;
using vault::model::S3Provider;
namespace authority = aws::authority;
namespace http = storage::s3::curl::http;

// ARNs as AWS returns them, without the common name the server adds.
aws::RolesAnywhere arns(const std::string& role = "archive") {
    auto c = test::aws_sessions::config(role);
    c.subject.clear();
    return c;
}

const std::string kArnOptions = " --trust-anchor " + arns().trust_anchor_arn + " --profile " + arns().profile_arn +
                                " --role " + arns().role_arn;

template <class E, class Fn>
std::string refusedWith(Fn&& fn) {
    try {
        fn();
    } catch (const E& e) {
        return e.what();
    }
    return {};
}

class AwsRolesAnywhereDb : public test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;
    inline static UserPtr alice;
    std::unique_ptr<Fake> cloud;
    std::string stsAccount = "111122223333";
    int stsCalls = 0;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_aws_roles_anywhere_db")) return;
        router = test::parity::shellRouter();
        protocols::shell::commands::registerAPIKeyCommands(router);
        protocols::shell::commands::registerAwsCommands(router);
        protocols::shell::commands::registerEmailCommands(router);
        superUser = user("ra_super_" + tag(), "super_admin");
        const auto selfOnly = "ra_self_" + tag();
        (void)ops::roles::createAdminRole(superUser, {.name = selfOnly, .permissions = {.changes = {
            {"admin.keys.api.self.view", true}, {"admin.keys.api.self.create", true},
            {"admin.keys.api.self.edit", true}}}}, "test");
        alice = user("ra_alice_" + tag(), selfOnly);
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        cloud = std::make_unique<Fake>();
        cloud->identity = &aws::loadIdentity;   // this node's own authority
        http::setTransportForTesting([this](const http::Request& r) {
            http::Response out;
            if (r.url.find("GetCallerIdentity") == std::string::npos) {
                out.status = 500;
                return out;
            }
            ++stsCalls;
            out.status = 200;
            out.body = "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::" + stsAccount +
                       ":assumed-role/archive/x</Arn><Account>" + stsAccount +
                       "</Account></GetCallerIdentityResult></GetCallerIdentityResponse>";
            return out;
        });
    }
    void TearDown() override {
        if (skipTests) return;
        http::setTransportForTesting(std::nullopt);
        db::Transactions::exec("test::cleanup", [](pqxx::work& txn) {
            txn.exec("DELETE FROM api_keys");
            txn.exec("DELETE FROM aws_authorities");
        });
        auto config = config::Registry::get();
        config.email = {};
        config::Registry::save(config);   // the file too: every suite after this one saves into the same copy
        cloud.reset();
    }

    static UserPtr user(const std::string& name, const std::string& role) {
        const auto made = test::identities::createUser(name, db::query::rbac::role::Admin::get(role),
                                                       name + "@vaulthalla.test", "x", std::nullopt);
        return vh::identities::manager().user(made->id);
    }
    static ops::api_keys::APIKeyPtr accessKey(const UserPtr& owner, const S3Provider provider = S3Provider::AWS) {
        return ops::api_keys::create(owner, {.name = "ra_key_" + tag(), .provider = provider,
                                             .access_key = "AKIATESTACCESSKEY000",
                                             .secret_access_key = "secret-value-0000000000000000000000000",
                                             .endpoint = provider == S3Provider::AWS
                                                             ? "https://s3.us-east-2.amazonaws.com"
                                                             : "https://s3.us-west-004.backblazeb2.com",
                                             .region = "us-east-2"});
    }
    static std::pair<int, std::string> cli(const std::string& line, const UserPtr& as) {
        return test::parity::cli(*router, line, as);
    }
    static std::string column(const std::string& sql, const unsigned int id) {
        return db::Transactions::exec("test::column", [&](pqxx::work& txn) {
            const auto field = txn.exec(sql, pqxx::params{id}).one_field();
            return field.is_null() ? std::string("NULL") : field.as<std::string>();
        });
    }
};

// ---- the authority --------------------------------------------------------------------------------------------------

TEST_F(AwsRolesAnywhereDb, TheAuthorityIsMadeOnceSealedAndIssuesOneFreshCertificatePerSession) {
    EXPECT_FALSE(authority::find(authority::State::Active));
    const auto now = vl::sigv4::Clock::now();
    const auto made = authority::ensure(now);
    EXPECT_EQ(authority::ensure(now).fingerprint, made.fingerprint);
    EXPECT_GT(made.not_after - now, std::chrono::days(3650));
    EXPECT_LE(made.not_before, now - std::chrono::minutes(59));
    EXPECT_TRUE(made.certificate_pem.starts_with("-----BEGIN CERTIFICATE-----"));

    const auto stored = db::Transactions::exec("test::sealed", [](pqxx::work& txn) {
        return txn.exec("SELECT encode(encrypted_private_key, 'escape') || row_to_json(a)::text FROM aws_authorities a")
            .one_field().as<std::string>();
    });
    EXPECT_EQ(stored.find("PRIVATE KEY"), std::string::npos) << "the key is stored sealed";

    const auto subject = arns().subject.empty() ? std::string("vaulthalla-test") : arns().subject;
    const auto first = authority::issue(authority::State::Active, subject, now);
    const auto second = authority::issue(authority::State::Active, subject, now);
    EXPECT_NE(first.serial(), second.serial());
    EXPECT_NE(first.certificate(), second.certificate());
    EXPECT_LE(first.notAfter() - now, std::chrono::hours(1));
    EXPECT_GE(now - first.notBefore(), std::chrono::minutes(5));
    EXPECT_NE(refusedWith<std::runtime_error>([&] {
                  (void)authority::issue(authority::State::Active, subject, now + std::chrono::days(3660));
              }).find("vh aws authority rotate"), std::string::npos);
}

TEST_F(AwsRolesAnywhereDb, TheAuthoritySurvivesARotationOfTheMasterThatSealsIt) {
    namespace rw = crypto::secrets::rewrap;
    const auto now = vl::sigv4::Clock::now();
    const auto made = authority::ensure(now);
    const auto next = authority::stage(now);
    try {
        (void)rw::rotate(crypto::secrets::versioned::Slot::ApiKeyMaster, {.window = std::chrono::hours(1), .batch = 1});
    } catch (const std::exception& e) {
        GTEST_SKIP() << "sealing does not work on this host: " << e.what();
    }
    crypto::secrets::versioned::resetForTesting();
    for (const auto state : {authority::State::Active, authority::State::Next})
        EXPECT_NO_THROW((void)authority::issue(state, "vaulthalla-test", now));
    EXPECT_EQ(authority::find(authority::State::Active)->fingerprint, made.fingerprint);
    EXPECT_EQ(authority::find(authority::State::Next)->fingerprint, next.fingerprint);
    (void)rw::finalize(crypto::secrets::versioned::Slot::ApiKeyMaster);
    crypto::secrets::versioned::resetForTesting();
    EXPECT_NO_THROW((void)authority::issue(authority::State::Active, "vaulthalla-test", now));
}

TEST_F(AwsRolesAnywhereDb, RotationKeepsTheOldCertificateUntilAwsAcceptsTheNewOne) {
    const auto key = ops::api_keys::create(alice, {.name = "ra_rot_" + tag(), .provider = S3Provider::AWS,
                                                   .roles_anywhere = arns()});
    const auto old = ops::aws_authority::get(superUser);
    ASSERT_TRUE(old.active);
    EXPECT_EQ(old.used_by, std::vector<std::string>{"API key '" + key->name + "'"});
    EXPECT_NE(refusedWith<ops::Denied>([&] { (void)ops::aws_authority::rotate(alice); }), "");
    EXPECT_NE(refusedWith<ops::Conflict>([&] { (void)ops::aws_authority::confirm(superUser); }), "");

    const auto staged = ops::aws_authority::rotate(superUser);
    ASSERT_TRUE(staged.next);
    EXPECT_EQ(staged.active->fingerprint, old.active->fingerprint);
    EXPECT_EQ(ops::aws_authority::rotate(superUser).next->fingerprint, staged.next->fingerprint) << "asked twice";
    const auto commands = ops::aws_authority::trustAnchorCommands(staged);
    EXPECT_NE(commands.find("update-trust-anchor --region us-east-2"), std::string::npos) << commands;
    EXPECT_NE(commands.find("END CERTIFICATE-----\\n-----BEGIN CERTIFICATE"), std::string::npos) << "both certificates";

    // AWS still trusts the old certificate only: the leaf's issuer decides.
    const auto trusts = [&](const std::string& pem) {
        cloud->handler = [this, pem](const http::Request& r) {
            std::string der;
            for (const auto& [name, value] : r.headers)
                if (name == "x-amz-x509") der = value;
            std::string raw(der.size(), '\0');
            raw.resize(static_cast<std::size_t>(std::max(0, EVP_DecodeBlock(reinterpret_cast<unsigned char*>(raw.data()),
                reinterpret_cast<const unsigned char*>(der.data()), static_cast<int>(der.size())))));
            const auto* p = reinterpret_cast<const unsigned char*>(raw.data());
            const std::unique_ptr<X509, decltype(&X509_free)> leaf(
                d2i_X509(nullptr, &p, static_cast<long>(raw.size())), &X509_free);
            const std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.data(), -1), &BIO_free);
            const std::unique_ptr<X509, decltype(&X509_free)> ca(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr),
                                                                 &X509_free);
            if (!leaf || X509_verify(leaf.get(), X509_get0_pubkey(ca.get())) != 1)
                return Fake::refuse(403, "AccessDeniedException", "Untrusted certificate");
            const int n = ++cloud->issued;
            http::Response out;
            out.status = 201;
            out.body = json{{"credentialSet", {{{"credentials", {{"accessKeyId", Fake::accessKey(n)},
                {"secretAccessKey", Fake::secretKey(n)}, {"sessionToken", Fake::token(n)},
                {"expiration", test::aws_sessions::rfc3339(cloud->now.load() + std::chrono::hours(1))}}}}}}}.dump();
            return out;
        };
    };
    trusts(old.active->certificate_pem);
    const auto refused = refusedWith<ops::Conflict>([&] { (void)ops::aws_authority::confirm(superUser); });
    EXPECT_NE(refused.find(key->name), std::string::npos) << refused;
    EXPECT_NE(refused.find("Untrusted certificate"), std::string::npos) << refused;
    EXPECT_EQ(authority::find(authority::State::Active)->fingerprint, old.active->fingerprint);

    trusts(staged.next->certificate_pem);
    const auto done = ops::aws_authority::confirm(superUser);
    EXPECT_EQ(done.active->fingerprint, staged.next->fingerprint);
    EXPECT_FALSE(done.next);
    EXPECT_NO_THROW((void)aws::credentialsFor(*key)) << "signed by the new authority from the next session on";

    (void)ops::aws_authority::rotate(superUser);
    EXPECT_FALSE(ops::aws_authority::cancel(superUser).next);
    EXPECT_NE(refusedWith<ops::Conflict>([&] { ops::aws_authority::remove(superUser, true); }).find(key->name),
              std::string::npos);
    (void)ops::api_keys::remove(superUser, key->id);
    EXPECT_NE(refusedWith<ops::NeedsConfirmation>([&] { ops::aws_authority::remove(superUser, false); }), "");
    ops::aws_authority::remove(superUser, true);
    EXPECT_FALSE(authority::find(authority::State::Active));
}

TEST_F(AwsRolesAnywhereDb, AnOutageNeverPromotesTheNewCertificateAndABrokenKeyDoesNotBlockIt) {
    const auto key = ops::api_keys::create(alice, {.name = "ra_out_" + tag(), .provider = S3Provider::AWS,
                                                   .roles_anywhere = arns()});
    const auto staged = ops::aws_authority::rotate(superUser);
    ASSERT_TRUE(staged.active && staged.next);
    http::Response down;
    down.transport_ok = false;
    down.transport_error = "Could not resolve host";
    const std::vector<std::pair<http::Response, std::string>> unclear{
        {down, "could not be reached"},
        {Fake::refuse(503, "ServiceUnavailableException", "busy"), "HTTP 503"},
        {Fake::refuse(429, "ThrottlingException", "Rate exceeded"), "Rate exceeded"},
        {Fake::refuse(403, "SomethingNewException", "hm"), "SomethingNewException"}};
    for (const auto& [answer, why] : unclear) {
        SCOPED_TRACE(why);
        cloud->handler = [&answer](const http::Request&) { return answer; };
        const auto refused = refusedWith<ops::Conflict>([&] { (void)ops::aws_authority::confirm(superUser); });
        EXPECT_NE(refused.find(key->name), std::string::npos) << refused;
        EXPECT_NE(refused.find(why), std::string::npos) << refused;
        const auto kept = ops::aws_authority::get(superUser);
        ASSERT_TRUE(kept.active && kept.next);
        EXPECT_EQ(kept.active->fingerprint, staged.active->fingerprint);
        EXPECT_EQ(kept.next->fingerprint, staged.next->fingerprint);
    }

    for (const auto* code : {"AccessDeniedException", "ResourceNotFoundException", "ValidationException"}) {
        SCOPED_TRACE(code);
        const auto next = ops::aws_authority::rotate(superUser).next;
        ASSERT_TRUE(next);
        cloud->handler = [code](const http::Request&) { return Fake::refuse(403, code, "no such role"); };
        EXPECT_EQ(ops::aws_authority::confirm(superUser).active->fingerprint, next->fingerprint);
    }
}

// ---- API keys -------------------------------------------------------------------------------------------------------

TEST_F(AwsRolesAnywhereDb, AKeyIsCheckedWithARealSessionAndStoresNoSecret) {
    auto asked = arns();
    asked.subject = "vaulthalla-somebody-elses";
    const auto name = "ra_new_" + tag();
    const auto key = ops::api_keys::create(alice, {.name = name, .provider = S3Provider::AWS, .roles_anywhere = asked});
    EXPECT_EQ(cloud->requests.size(), 1u);
    EXPECT_EQ(stsCalls, 1);
    EXPECT_TRUE(key->rolesAnywhere());
    EXPECT_EQ(key->region, "us-east-2") << "the trust anchor's";
    EXPECT_EQ(key->endpoint, "https://s3.us-east-2.amazonaws.com");
    EXPECT_EQ(key->provider_account_id, "111122223333");
    EXPECT_NE(key->roles_anywhere->subject, asked.subject) << "the server decides the common name";
    EXPECT_EQ(column("SELECT encrypted_secret_access_key FROM api_keys WHERE id = $1", key->id), "NULL");
    EXPECT_EQ(column("SELECT access_key FROM api_keys WHERE id = $1", key->id), "");
    EXPECT_EQ(aws::credentialsFor(*runtime::Deps::get().apiKeyManager->getAPIKey(key->id)).get().session_token,
              Fake::token(1)) << "the session the check made is used";
    EXPECT_EQ(cloud->requests.size(), 1u);

    EXPECT_NE(refusedWith<ops::Conflict>([&] {
                  (void)ops::api_keys::create(alice, {.name = name, .provider = S3Provider::AWS, .roles_anywhere = arns()});
              }), "");
    cloud->handler = [](const auto&) { return Fake::refuse(403, "AccessDeniedException", "Unable to assume role"); };
    const auto refused = refusedWith<ops::Invalid>([&] {
        (void)ops::api_keys::create(alice, {.name = "ra_bad_" + tag(), .provider = S3Provider::AWS,
                                            .roles_anywhere = arns("wrong")});
    });
    EXPECT_NE(refused.find("Unable to assume role"), std::string::npos) << refused;
    EXPECT_EQ(db::query::vault::APIKey::listAPIKeys().size(), 1u);
}

TEST_F(AwsRolesAnywhereDb, AnAccessKeyConvertsInPlaceAndBack) {
    const auto before = accessKey(alice);
    EXPECT_FALSE(before->rolesAnywhere());
    const auto converted = ops::api_keys::update(alice, before->id, {.roles_anywhere = arns()});
    EXPECT_EQ(converted->id, before->id);
    EXPECT_EQ(converted->endpoint, before->endpoint);
    EXPECT_TRUE(converted->rolesAnywhere());
    EXPECT_EQ(column("SELECT encrypted_secret_access_key FROM api_keys WHERE id = $1", before->id), "NULL");
    EXPECT_EQ(column("SELECT iv FROM api_keys WHERE id = $1", before->id), "NULL");

    // A rename keeps the common name the role trusts; one half of an access key is refused.
    const auto renamed = ops::api_keys::update(alice, before->id, {.name = "ra_renamed_" + tag()});
    EXPECT_EQ(renamed->roles_anywhere, converted->roles_anywhere);
    EXPECT_NE(refusedWith<ops::Invalid>([&] { (void)ops::api_keys::update(alice, before->id, {.access_key = "AKIANEW"}); })
                  .find("both the access key and its secret"), std::string::npos);
    EXPECT_NE(refusedWith<ops::Invalid>([&] {
                  (void)ops::api_keys::update(alice, before->id, {.access_key = "AKIANEW", .secret_access_key = "s",
                                                                  .roles_anywhere = arns()});
              }), "");

    const auto back = ops::api_keys::update(alice, before->id, {.access_key = "AKIATESTACCESSKEY001",
                                                                .secret_access_key = "another-secret-value"});
    EXPECT_FALSE(back->rolesAnywhere());
    EXPECT_FALSE(back->roles_anywhere);
    EXPECT_EQ(column("SELECT roles_anywhere::text FROM api_keys WHERE id = $1", before->id), "NULL");
    const auto opened = runtime::Deps::get().apiKeyManager->getAPIKey(before->id);
    EXPECT_EQ(opened->secret_access_key, "another-secret-value");
    EXPECT_EQ(opened->access_key, "AKIATESTACCESSKEY001");
}

TEST_F(AwsRolesAnywhereDb, AFailedConversionLeavesTheAccessKeyWorking) {
    const auto key = accessKey(alice);
    cloud->handler = [](const auto&) { return Fake::refuse(403, "AccessDeniedException", "no"); };
    EXPECT_NE(refusedWith<ops::Invalid>([&] { (void)ops::api_keys::update(alice, key->id, {.roles_anywhere = arns()}); }),
              "");
    const auto kept = runtime::Deps::get().apiKeyManager->getAPIKey(key->id);
    EXPECT_FALSE(kept->rolesAnywhere());
    EXPECT_EQ(kept->secret_access_key, "secret-value-0000000000000000000000000");
}

TEST_F(AwsRolesAnywhereDb, OnlyAwsKeysOfAPersonAndFilesOnlyForSuperAdmins) {
    const auto b2 = accessKey(alice, S3Provider::BackblazeB2);
    EXPECT_NE(refusedWith<ops::Invalid>([&] { (void)ops::api_keys::update(alice, b2->id, {.roles_anywhere = arns()}); })
                  .find("AWS feature"), std::string::npos);
    EXPECT_NE(refusedWith<ops::Invalid>([&] {
                  (void)ops::api_keys::create(alice, {.name = "ra_ep", .provider = S3Provider::AWS,
                                                      .endpoint = "https://s3.example.com", .roles_anywhere = arns()});
              }).find("AWS S3 endpoint"), std::string::npos) << "a session token goes to AWS only";
    auto files = arns();
    files.source = aws::CertificateSource::Files;
    files.certificate_path = "/etc/vaulthalla/aws/vh.pem";
    files.private_key_path = "/etc/vaulthalla/aws/vh.key";
    EXPECT_NE(refusedWith<ops::Denied>([&] {
                  (void)ops::api_keys::create(alice, {.name = "ra_files", .provider = S3Provider::AWS,
                                                      .roles_anywhere = files});
              }), "");
    cloud->identity = nullptr;
    const auto made = ops::api_keys::create(superUser, {.name = "ra_files", .provider = S3Provider::AWS,
                                                        .roles_anywhere = files});
    EXPECT_EQ(made->roles_anywhere->subject, "");

    const auto cloudKey = accessKey(alice);
    db::Transactions::exec("test::issued", [&](pqxx::work& txn) {
        txn.exec("UPDATE api_keys SET origin = 'cloud', cloud_access = 'full' WHERE id = $1", pqxx::params{cloudKey->id});
    });
    EXPECT_NE(refusedWith<ops::Conflict>([&] {
                  (void)ops::api_keys::update(superUser, cloudKey->id, {.roles_anywhere = arns()});
              }).find("read-only"), std::string::npos);
}

// ---- the command line and the console --------------------------------------------------------------------------------

TEST_F(AwsRolesAnywhereDb, TheCliLeadsWithRolesAnywhereAndNamesTheConversionOfAnAccessKey) {
    const auto name = "ra_cli_" + tag();
    const auto bare = cli("api-key create " + name + " --provider aws", alice);
    EXPECT_NE(bare.first, 0);
    EXPECT_NE(bare.second.find("vh aws setup " + name), std::string::npos) << bare.second;

    const auto setup = cli("aws setup " + name + " --region us-east-2 --bucket vhs --json", alice);
    ASSERT_EQ(setup.first, 0) << setup.second;
    const auto printed = json::parse(setup.second);
    const auto created = cli("api-key create " + name + " --provider aws" + kArnOptions, alice);
    ASSERT_EQ(created.first, 0) << created.second;
    const auto key = db::query::vault::APIKey::getAPIKey(name);
    ASSERT_TRUE(key && key->rolesAnywhere());
    EXPECT_EQ(printed.at("subject"), key->roles_anywhere->subject) << "what the role's trust policy pins";

    const auto old = accessKey(alice);
    const auto shown = cli("api-key show " + std::to_string(old->id), alice);
    EXPECT_NE(shown.second.find("vh aws setup " + std::to_string(old->id)), std::string::npos) << shown.second;
    const auto converted = cli("api-key update " + std::to_string(old->id) + kArnOptions, alice);
    ASSERT_EQ(converted.first, 0) << converted.second;
    EXPECT_TRUE(db::query::vault::APIKey::getAPIKey(old->id)->rolesAnywhere());
    const auto again = cli("api-key show " + std::to_string(old->id), alice);
    EXPECT_NE(again.second.find(arns().role_arn), std::string::npos) << again.second;
    EXPECT_NE(cli("api-key update " + std::to_string(old->id), alice).first, 0) << "nothing to change";

    const auto warned = vh::test::parity::cliWithSecrets(*router, "api-key create ra_ak_" + tag() +
                                " --access AKIATESTACCESSKEY009 --provider aws --endpoint https://s3.us-east-2.amazonaws.com",
                            alice, {"s3cr3ts3cr3ts3cr3ts3cr3t"});
    EXPECT_EQ(warned.first, 0) << warned.second;
    EXPECT_NE(warned.second.find("Roles Anywhere"), std::string::npos) << warned.second;
    EXPECT_EQ(warned.second.find("s3cr3t"), std::string::npos) << warned.second;
}

TEST_F(AwsRolesAnywhereDb, TheAuthorityCommandsShowRotateAndRemove) {
    EXPECT_NE(cli("aws authority show", superUser).second.find("no AWS certificate yet"), std::string::npos);
    ASSERT_EQ(cli("aws setup tapes", superUser).first, 0);
    const auto active = authority::find(authority::State::Active);
    ASSERT_TRUE(active);
    EXPECT_EQ(cli("aws authority show --pem", superUser).second, active->certificate_pem);
    EXPECT_NE(cli("aws authority show", superUser).second.find(active->fingerprint), std::string::npos);
    EXPECT_NE(cli("aws authority rotate", alice).first, 0);
    EXPECT_NE(cli("aws authority rotate", superUser).second.find("vh aws authority confirm"), std::string::npos);
    EXPECT_EQ(cli("aws authority cancel", superUser).first, 0);
    EXPECT_NE(cli("aws authority remove", superUser).second.find("--yes"), std::string::npos);
    EXPECT_EQ(cli("aws authority remove --yes", superUser).first, 0);
    EXPECT_FALSE(authority::find(authority::State::Active));
}

TEST_F(AwsRolesAnywhereDb, TheConsoleMakesConvertsAndSetsUpTheSameKeys) {
    using protocols::ws::handler::APIKeys;
    const auto session = test::parity::ws(alice);
    json config = arns();
    const auto name = "ra_ws_" + tag();
    (void)APIKeys::add(json{{"name", name}, {"provider", "AWS"}, {"roles_anywhere", config}}, session);
    const auto key = db::query::vault::APIKey::getAPIKey(name);
    ASSERT_TRUE(key && key->rolesAnywhere());

    const auto old = accessKey(alice);
    (void)APIKeys::update(json{{"id", old->id}, {"roles_anywhere", config}}, session);
    EXPECT_TRUE(db::query::vault::APIKey::getAPIKey(old->id)->rolesAnywhere());

    const auto setup = protocols::ws::handler::Aws::setup(json{{"id", old->id}}, session);
    EXPECT_NE(setup.dump().find("vh api-key update " + std::to_string(old->id)), std::string::npos) << setup.dump();
}

// ---- SES email ------------------------------------------------------------------------------------------------------

TEST_F(AwsRolesAnywhereDb, SesEmailSignsInWithTheSameAuthority) {
    auto& secrets = *runtime::Deps::get().secretsManager;
    secrets.setSecret(email::providers::SesProvider::kAccessKeySecret, "AKIASES");
    secrets.setSecret(email::providers::SesProvider::kSecretKeySecret, "ses-secret");
    const auto setup = cli("aws setup --email --region us-east-2", superUser);
    ASSERT_EQ(setup.first, 0) << setup.second;
    EXPECT_NE(setup.second.find("&param_Purpose=SES&"), std::string::npos) << setup.second;
    EXPECT_NE(cli("aws setup --email --region us-east-2 --commands", superUser).second.find("ses:SendEmail"),
              std::string::npos);
    EXPECT_NE(cli("aws setup --email", alice).first, 0);

    cloud->handler = [](const auto&) { return Fake::refuse(403, "AccessDeniedException", "Untrusted certificate"); };
    const auto refused = cli("email provider ses set --region us-east-2" + kArnOptions, superUser);
    EXPECT_NE(refused.first, 0);
    EXPECT_NE(refused.second.find("Untrusted certificate"), std::string::npos) << refused.second;
    EXPECT_EQ(config::Registry::get().email.ses.auth, aws::AuthMode::AccessKey) << "nothing was saved";
    EXPECT_TRUE(secrets.getSecret(email::providers::SesProvider::kSecretKeySecret));

    cloud->handler = nullptr;
    const auto set = cli("email provider ses set --region us-east-2" + kArnOptions, superUser);
    ASSERT_EQ(set.first, 0) << set.second;
    const auto& ses = config::Registry::get().email.ses;
    ASSERT_EQ(ses.auth, aws::AuthMode::RolesAnywhere);
    EXPECT_EQ(ses.roles_anywhere->role_arn, arns().role_arn);
    EXPECT_FALSE(secrets.getSecret(email::providers::SesProvider::kSecretKeySecret))
        << "the access key Roles Anywhere replaced is gone";
    const auto uses = aws::configured();
    ASSERT_EQ(uses.size(), 1u);
    EXPECT_EQ(uses.front().label, aws::kEmailLabel);
    EXPECT_NE(setup.second.find(uses.front().config.subject), std::string::npos) << "the role trusts this name";
}

}
