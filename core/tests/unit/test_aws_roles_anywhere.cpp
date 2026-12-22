// AWS IAM Roles Anywhere without AWS, a database or a wait (.claude/context/aws-roles-anywhere.md): the configuration's
// rules, the session cache under an injected clock, certificate files, the setup commands, the health findings and
// what must never reach a log. The session token on each kind of signed request is pinned where those requests are
// tested: test_s3_data_path_wire, test_upstream_providers and test_operator_email.

#include "../helpers/aws_sessions.hpp"
#include "../helpers/temp_dir.hpp"
#include "aws/Identity.hpp"
#include "aws/Overview.hpp"
#include "aws/Setup.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/s3/sigv4/Signer.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <vl/sigv4/x509.hpp>

#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace vh::test_aws_roles_anywhere {

namespace fs = std::filesystem;
using aws::SessionError;
using aws::SessionEvent;
using aws::CertificateSource;
using test::aws_sessions::config;
using test::aws_sessions::Fake;
using std::chrono::minutes;
using std::chrono::seconds;

const vl::sigv4::TimePoint kNow = std::chrono::system_clock::from_time_t(1'766'400'000);   // 2025-12-22

std::string sessionFailure(Fake& aws, const aws::RolesAnywhere& c = config()) {
    try {
        (void)aws.sessions->credentials(c, "API key 'archive'");
    } catch (const SessionError& e) {
        return e.what();
    }
    return {};
}

std::string accessKeyOf(Fake& aws, const aws::RolesAnywhere& c = config()) {
    return aws.sessions->credentials(c, "API key 'archive'").get().access_key;
}

std::vector<SessionEvent> eventsOf(const Fake& aws) {
    std::vector<SessionEvent> out;
    for (const auto& [event, status] : aws.events) out.push_back(event);
    return out;
}

// ---- the configuration ----------------------------------------------------------------------------------------------

TEST(AwsRolesAnywhereConfig, NamesWhatIsWrong) {
    EXPECT_EQ(aws::problemWith(config()), std::nullopt);
    const auto problem = [](const std::function<void(aws::RolesAnywhere&)>& change) {
        auto c = config();
        change(c);
        return aws::problemWith(c).value_or("");
    };
    EXPECT_NE(problem([](auto& c) { c.trust_anchor_arn = "arn:aws:iam::111122223333:role/x"; }).find("trust anchor ARN"),
              std::string::npos);
    EXPECT_NE(problem([](auto& c) { std::swap(c.trust_anchor_arn, c.profile_arn); }).find("trust anchor ARN"),
              std::string::npos);
    EXPECT_NE(problem([](auto& c) { c.role_arn = "arn:aws:iam::111122223333:user/x"; }).find("role ARN"),
              std::string::npos);
    EXPECT_NE(problem([](auto& c) { c.role_arn = "arn:aws:iam::999922223333:role/x"; }).find("one AWS account"),
              std::string::npos);
    EXPECT_NE(problem([](auto& c) {
                  c.profile_arn.replace(c.profile_arn.find("us-east-2"), 9, "us-west-2");
              }).find("both in one region"),
              std::string::npos);
    EXPECT_NE(problem([](auto& c) { c.duration_seconds = 899; }).find("900 to 43200"), std::string::npos);
    EXPECT_NE(problem([](auto& c) { c.duration_seconds = 43201; }).find("900 to 43200"), std::string::npos);
    EXPECT_EQ(problem([](auto& c) { c.duration_seconds = 900; }), "");
    EXPECT_NE(problem([](auto& c) { c.source = CertificateSource::Files; }).find("certificate path"), std::string::npos);
    EXPECT_NE(problem([](auto& c) {
                  c.source = CertificateSource::Files;
                  c.certificate_path = "vh.pem";
                  c.private_key_path = "/etc/vh.key";
              }).find("absolute"),
              std::string::npos);
    // A region is part of the host a signed request goes to: nothing else may stand there.
    EXPECT_NE(problem([](auto& c) {
                  for (auto* arn : {&c.trust_anchor_arn, &c.profile_arn})
                      arn->replace(arn->find("us-east-2"), 9, "evil.example/");
              }),
              "");
}

TEST(AwsRolesAnywhereConfig, JsonRoundTripsWithoutTakingACommonNameFromTheCaller) {
    auto c = config();
    c.duration_seconds = 3600;
    const nlohmann::json j = c;
    auto back = j.get<aws::RolesAnywhere>();
    EXPECT_EQ(j.at("subject"), c.subject);
    EXPECT_EQ(back.subject, "") << "whoever could choose it could use another key's role";
    back.subject = c.subject;
    EXPECT_EQ(back, c);
    EXPECT_NE(back.cacheKey(), config().cacheKey());
}

TEST(AwsRolesAnywhereConfig, OnlyAwsS3HostsAreEndpoints) {
    for (const auto* good : {"https://s3.amazonaws.com", "https://s3.us-east-2.amazonaws.com/",
                             "https://s3.dualstack.us-gov-west-1.amazonaws.com", "https://s3-fips.us-east-1.amazonaws.com",
                             "https://s3.cn-north-1.amazonaws.com.cn",
                             "https://bucket.vpce-1a2b-5e6f.s3.us-east-1.vpce.amazonaws.com"})
        EXPECT_TRUE(aws::isS3Endpoint(good)) << good;
    for (const auto* bad : {"", "http://s3.us-east-2.amazonaws.com", "https://s3.example.com",
                            "https://s3.us-east-2.amazonaws.com:x@example.com", "https://example.com?s3.amazonaws.com",
                            "https://example.com/s3.us-east-2.amazonaws.com", "https://s3.us-east-2.amazonaws.com.example",
                            "https://ec2-1-2-3-4.compute-1.amazonaws.com", "https://s3-x.us-east-1.elb.amazonaws.com",
                            "https://s3.us-east-2.amazonaws.com\nhttps://example.com"})
        EXPECT_FALSE(aws::isS3Endpoint(bad)) << bad;
}

TEST(AwsRolesAnywhereConfig, EveryKeyAndOwnerHasItsOwnCommonName) {
    const auto name = aws::subjectForKey("node", 1, "archive");
    EXPECT_EQ(name, aws::subjectForKey("node", 1, "archive"));
    EXPECT_NE(name, aws::subjectForKey("node", 2, "archive"));
    EXPECT_NE(name, aws::subjectForKey("node", 1, "photos"));
    EXPECT_NE(name, aws::subjectForKey("other", 1, "archive"));
    EXPECT_NE(name, aws::subjectForEmail("node"));
    EXPECT_TRUE(name.starts_with("vaulthalla-")) << name;
    EXPECT_LE(name.size(), 64u);
}

// ---- sessions -------------------------------------------------------------------------------------------------------

TEST(AwsSessions, CreateSessionIsAskedAsAwsDocumentsIt) {
    Fake aws(kNow, false);
    auto c = config();
    c.duration_seconds = 1800;
    const auto got = aws.sessions->credentials(c, "API key 'archive'");
    EXPECT_EQ(got.get().access_key, Fake::accessKey(1));
    EXPECT_EQ(got.get().secret_key, Fake::secretKey(1));
    EXPECT_EQ(got.get().session_token, Fake::token(1));

    ASSERT_EQ(aws.requests.size(), 1u);
    const auto& r = aws.requests.front();
    EXPECT_EQ(r.method, "POST");
    EXPECT_EQ(r.url, "https://rolesanywhere.us-east-2.amazonaws.com/sessions");
    EXPECT_EQ(nlohmann::json::parse(r.body),
              (nlohmann::json{{"trustAnchorArn", c.trust_anchor_arn}, {"profileArn", c.profile_arn},
                              {"roleArn", c.role_arn}, {"durationSeconds", 1800}}));
    std::string authorization, certificate;
    for (const auto& [name, value] : r.headers) {
        if (name == "authorization") authorization = value;
        if (name == "x-amz-x509") certificate = value;
        EXPECT_NE(name, "host") << "curl sends it from the URL";
    }
    EXPECT_TRUE(authorization.starts_with("AWS4-X509-ECDSA-SHA256 ")) << authorization;
    EXPECT_NE(authorization.find("/us-east-2/rolesanywhere/aws4_request"), std::string::npos) << authorization;
    EXPECT_FALSE(certificate.empty());

    (void)aws.sessions->credentials(config("other"), "API key 'other'");
    EXPECT_FALSE(nlohmann::json::parse(aws.requests.back().body).contains("durationSeconds"))
        << "without a duration the profile's own applies";
}

TEST(AwsSessions, OneSessionIsUsedUntilItIsDueForRenewal) {
    Fake aws(kNow, false);   // an hour each: due with a fifth (12 minutes) left
    EXPECT_EQ(accessKeyOf(aws), Fake::accessKey(1));
    aws.now = kNow + minutes(47);
    EXPECT_EQ(accessKeyOf(aws), Fake::accessKey(1));
    EXPECT_EQ(aws.issued.load(), 1);
    aws.now = kNow + minutes(48);
    EXPECT_EQ(accessKeyOf(aws), Fake::accessKey(2));
    EXPECT_EQ(aws.issued.load(), 2);
    EXPECT_TRUE(aws.events.empty()) << "a renewal is not news";

    EXPECT_EQ(aws::renewalDue(kNow, kNow + minutes(15)), kNow + minutes(10)) << "never less than 5 minutes";
    EXPECT_EQ(aws::renewalDue(kNow, kNow + minutes(60)), kNow + minutes(48));
}

TEST(AwsSessions, ConfigurationsDoNotShareASession) {
    Fake aws(kNow, false);
    EXPECT_EQ(accessKeyOf(aws, config("a")), Fake::accessKey(1));
    EXPECT_EQ(accessKeyOf(aws, config("b")), Fake::accessKey(2));
    EXPECT_EQ(accessKeyOf(aws, config("a")), Fake::accessKey(1));
    auto other = config("a");
    other.subject = "vaulthalla-ffffffffffffffffffffffffffffffff";
    EXPECT_EQ(accessKeyOf(aws, other), Fake::accessKey(3)) << "another key's certificate is another session";
    aws.sessions->forget(config("a"));
    EXPECT_EQ(accessKeyOf(aws, config("a")), Fake::accessKey(4));
}

// The first request holds CreateSession open until the others are waiting for it.
TEST(AwsSessions, ConcurrentFirstUsesMakeOneSession) {
    Fake aws(kNow, false);
    std::mutex m;
    std::condition_variable cv;
    bool asked = false, release = false;
    aws.handler = [&](const auto&) {
        std::unique_lock lock(m);
        asked = true;
        cv.notify_all();
        cv.wait(lock, [&] { return release; });
        storage::s3::curl::http::Response r;
        r.status = 201;
        r.body = nlohmann::json{{"credentialSet", {{{"credentials", {{"accessKeyId", "ASIAONE"}, {"secretAccessKey", "s"},
                                                                     {"sessionToken", "t"},
                                                                     {"expiration", "2099-01-01T00:00:00Z"}}}}}}}
                     .dump();
        return r;
    };
    std::vector<std::string> got(8);
    {
        std::vector<std::jthread> threads;
        threads.emplace_back([&] { got[0] = accessKeyOf(aws); });
        {
            std::unique_lock lock(m);
            cv.wait(lock, [&] { return asked; });
        }
        for (std::size_t i = 1; i < got.size(); ++i) threads.emplace_back([&, i] { got[i] = accessKeyOf(aws); });
        {
            std::scoped_lock lock(m);
            release = true;
        }
        cv.notify_all();
    }
    EXPECT_EQ(got, std::vector<std::string>(8, "ASIAONE"));
    EXPECT_EQ(aws.requests.size(), 1u);
}

TEST(AwsSessions, AFailedRenewalKeepsTheOldSessionUntilItExpiresAndThenRefuses) {
    Fake aws(kNow, false);
    (void)accessKeyOf(aws);
    aws.handler = [](const auto&) {
        return Fake::refuse(403, "AccessDeniedException", "Untrusted certificate. Certificate revoked");
    };
    aws.now = kNow + minutes(50);
    EXPECT_EQ(accessKeyOf(aws), Fake::accessKey(1));
    ASSERT_EQ(eventsOf(aws), std::vector{SessionEvent::RenewalFailing});
    const auto failing = aws.sessions->statusOf(config());
    ASSERT_TRUE(failing);
    EXPECT_TRUE(failing->usable);
    EXPECT_EQ(failing->failing_since, kNow + minutes(50));
    EXPECT_NE(failing->error.find("Certificate revoked"), std::string::npos) << failing->error;

    aws.now = kNow + minutes(60);
    const auto refused = sessionFailure(aws);
    EXPECT_NE(refused.find("API key 'archive'"), std::string::npos) << refused;
    EXPECT_NE(refused.find("AccessDeniedException: Untrusted certificate. Certificate revoked"), std::string::npos)
        << "AWS's own words: " << refused;
    EXPECT_FALSE(aws.sessions->statusOf(config())->usable);
    aws.now = kNow + minutes(90);
    (void)sessionFailure(aws);
    EXPECT_EQ(eventsOf(aws), (std::vector{SessionEvent::RenewalFailing, SessionEvent::Unavailable})) << "told once each";

    aws.handler = nullptr;
    aws.now = kNow + minutes(120);
    EXPECT_EQ(accessKeyOf(aws), Fake::accessKey(2));
    EXPECT_EQ(eventsOf(aws).back(), SessionEvent::Recovered);
    EXPECT_EQ(aws.sessions->statusOf(config())->error, "");
}

TEST(AwsSessions, AFailureIsNotRepeatedForEveryRequest) {
    Fake aws(kNow, false);
    aws.handler = [](const auto&) { return Fake::refuse(400, "ValidationException", "no such profile"); };
    for (int i = 0; i < 5; ++i) EXPECT_NE(sessionFailure(aws).find("no such profile"), std::string::npos);
    EXPECT_EQ(aws.requests.size(), 1u);
    aws.now = kNow + seconds(30);
    (void)sessionFailure(aws);
    EXPECT_EQ(aws.requests.size(), 2u);
    aws.now = kNow + seconds(60);
    (void)sessionFailure(aws);
    EXPECT_EQ(aws.requests.size(), 2u) << "the second wait is twice as long";
    aws.now = kNow + seconds(90);
    (void)sessionFailure(aws);
    EXPECT_EQ(aws.requests.size(), 3u);
}

TEST(AwsSessions, EveryWayToFailSaysWhichItWas) {
    Fake aws(kNow, false);
    const auto kindOf = [&] {
        try {
            (void)aws.sessions->create(config(), "API key 'archive'");
        } catch (const SessionError& e) {
            return std::pair{e.kind(), std::string(e.what())};
        }
        return std::pair{SessionError::Kind::Refused, std::string("no failure")};
    };
    aws.handler = [](const auto&) {
        storage::s3::curl::http::Response r;
        r.transport_ok = false;
        r.transport_error = "Could not resolve host";
        return r;
    };
    EXPECT_EQ(kindOf().first, SessionError::Kind::Unreachable);
    EXPECT_NE(kindOf().second.find("rolesanywhere.us-east-2.amazonaws.com"), std::string::npos);

    aws.handler = [](const auto&) {
        storage::s3::curl::http::Response r;
        r.status = 201;
        r.body = R"({"credentialSet":[{"credentials":{"accessKeyId":"A","secretAccessKey":"s","expiration":"2099-01-01T00:00:00Z"}}]})";
        return r;
    };
    EXPECT_NE(kindOf().second.find("without usable credentials"), std::string::npos)
        << "without a token it would sign as an access key";

    aws.handler = nullptr;
    aws.life = seconds(-1);
    EXPECT_NE(kindOf().second.find("clock"), std::string::npos);

    aws.identity = [](const auto&, auto) -> vl::sigv4::x509::Identity { throw std::runtime_error("no such file"); };
    const auto before = aws.requests.size();
    EXPECT_EQ(kindOf().first, SessionError::Kind::Certificate);
    aws.identity = [&](const auto& c, const auto at) {
        return aws.certificates.issue(c.subject, at - std::chrono::hours(3), std::chrono::hours(1));
    };
    EXPECT_NE(kindOf().second.find("the certificate expired on"), std::string::npos);
    EXPECT_EQ(aws.requests.size(), before) << "an unusable certificate is not sent";
}

TEST(AwsSessions, AnExpiringCertificateFileIsReportedOncePerCertificate) {
    Fake aws(kNow, false);
    auto c = config();
    c.source = CertificateSource::Files;
    c.certificate_path = "/etc/pki/vh.pem";
    c.private_key_path = "/etc/pki/vh.key";
    c.subject.clear();
    aws.certificate_life = std::chrono::days(13);
    const auto expiry = kNow + std::chrono::days(13);
    aws.identity = [&](const auto&, const auto) { return aws.certificates.issue("file", kNow, std::chrono::days(13)); };
    (void)accessKeyOf(aws, c);
    aws.now = kNow + minutes(50);
    (void)accessKeyOf(aws, c);
    EXPECT_EQ(eventsOf(aws), std::vector{SessionEvent::CertificateExpiring});
    EXPECT_EQ(aws.sessions->statusOf(c)->certificate_expires, expiry);

    aws.identity = [&](const auto&, const auto at) { return aws.certificates.issue("file", at, std::chrono::days(60)); };
    aws.now = kNow + minutes(100);
    (void)accessKeyOf(aws, c);
    EXPECT_EQ(aws.events.size(), 1u) << "the renewed certificate is fine";
    EXPECT_EQ(accessKeyOf(aws), Fake::accessKey(4));
    EXPECT_EQ(aws.events.size(), 1u) << "an hour is how long a managed certificate lives";
}

TEST(AwsSessions, EstablishReplacesAFailingSessionAndRefusesWithoutANotice) {
    Fake aws(kNow, false);
    aws.handler = [](const auto&) { return Fake::refuse(403, "AccessDeniedException", "no"); };
    EXPECT_THROW(aws.sessions->establish(config(), "API key 'archive'"), SessionError);
    EXPECT_TRUE(aws.events.empty());
    (void)sessionFailure(aws);
    aws.handler = nullptr;
    aws.sessions->establish(config(), "API key 'archive'");
    EXPECT_EQ(accessKeyOf(aws), Fake::accessKey(1)) << "at once, not after the wait";
    EXPECT_EQ(aws.issued.load(), 1);
}

TEST(AwsSessions, ExpirationsAreRfc3339) {
    const auto at = [](const std::string& text) -> std::optional<std::time_t> {
        const auto t = aws::parseRfc3339(text);
        if (!t) return std::nullopt;
        return std::chrono::system_clock::to_time_t(*t);
    };
    EXPECT_EQ(at("2025-12-22T10:40:00Z"), 1'766'400'000);
    EXPECT_EQ(at("2025-12-22T10:40:00.123Z"), 1'766'400'000);
    EXPECT_EQ(at("2025-12-22T12:40:00+02:00"), 1'766'400'000);
    EXPECT_EQ(at("2025-12-22T05:10:00-05:30"), 1'766'400'000);
    for (const auto* bad : {"", "2025-12-22", "2025-12-22T10:40:00", "2025-13-22T10:40:00Z", "2025-12-22T10:40:00.Z",
                            "2025-12-22T10:40:00+2"})
        EXPECT_EQ(at(bad), std::nullopt) << bad;
}

// AWS echoes the canonical request of a signature it refuses, the session token included.
TEST(AwsSessions, AnErrorBodyNeverCarriesTheSessionTokenIntoALog) {
    const std::string token = "IQoJb3JpZ2luX2VjEXAMPLEtoken+/==";
    const auto xml = aws::redactSignedEcho(
        "<Error><Code>SignatureDoesNotMatch</Code><CanonicalRequest>GET\n/\n\nhost:x\nx-amz-security-token:" + token +
        "\n\nhost;x-amz-security-token</CanonicalRequest><Token-0>" + token + "</Token-0></Error>");
    EXPECT_EQ(xml.find(token), std::string::npos) << xml;
    EXPECT_NE(xml.find("SignatureDoesNotMatch"), std::string::npos);
    const auto json = aws::redactSignedEcho(
        nlohmann::json{{"message", "The Canonical String should have been 'POST\n/\n\nx-amz-security-token:" + token +
                                       "\n\nhost'"}}
            .dump());
    EXPECT_EQ(json.find(token), std::string::npos) << json;
    EXPECT_EQ(aws::redactSignedEcho("<Error><Code>AccessDenied</Code></Error>"), "<Error><Code>AccessDenied</Code></Error>");
}

// A self-signed end-entity certificate and its key, as an operator's own PKI tooling would write them.
struct PemPair {
    std::string certificate, key;
};
PemPair endEntityPem(const std::time_t notAfter) {
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    const std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), &X509_free);
    X509_set_version(cert.get(), X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 42);
    ASN1_TIME_set(X509_getm_notBefore(cert.get()), notAfter - 90 * 86400);
    ASN1_TIME_set(X509_getm_notAfter(cert.get()), notAfter);
    X509_set_pubkey(cert.get(), key.get());
    auto* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("vh-files"), -1, -1, 0);
    X509_set_issuer_name(cert.get(), name);
    X509_sign(cert.get(), key.get(), EVP_sha256());
    const auto pem = [](const auto& write) {
        const std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
        write(bio.get());
        char* data = nullptr;
        const auto size = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(size));
    };
    return {pem([&](BIO* b) { PEM_write_bio_X509(b, cert.get()); }),
            pem([&](BIO* b) { PEM_write_bio_PrivateKey(b, key.get(), nullptr, nullptr, 0, nullptr, nullptr); })};
}

// ---- certificate files ----------------------------------------------------------------------------------------------

class AwsCertificateFiles : public ::testing::Test {
protected:
    void SetUp() override {
        dir_ = fs::temp_directory_path() / ("vh-aws-files-" + std::to_string(::getpid()));
        fs::create_directories(dir_);
        install(endEntityPem(std::chrono::system_clock::to_time_t(kNow) + 86400));
        c_.source = CertificateSource::Files;
        c_.certificate_path = dir_ / "vh.pem";
        c_.private_key_path = dir_ / "vh.key";
    }
    void TearDown() override { fs::remove_all(dir_); }

    void write(const std::string& name, const std::string& text, const fs::perms mode = fs::perms::owner_read |
                                                                                       fs::perms::owner_write) const {
        std::ofstream(dir_ / name, std::ios::trunc) << text;
        fs::permissions(dir_ / name, mode);
    }
    void install(const PemPair& pair) const {
        write("vh.pem", pair.certificate);
        write("vh.key", pair.key);
    }
    std::string refusal() const {
        try {
            (void)aws::loadIdentity(c_, kNow);
        } catch (const std::exception& e) {
            return e.what();
        }
        return {};
    }

    fs::path dir_;
    aws::RolesAnywhere c_ = config();
};

TEST_F(AwsCertificateFiles, AFileOthersCanReadIsRefused) {
    // Refused for the mode, before a byte is parsed.
    for (const auto mode : {fs::perms::group_read, fs::perms::others_read, fs::perms::group_write})
        for (const auto* name : {"vh.key", "vh.pem"}) {
            fs::permissions(dir_ / name, mode, fs::perm_options::add);
            EXPECT_NE(refusal().find("chmod 600 " + (dir_ / name).string()), std::string::npos) << refusal();
            fs::permissions(dir_ / name, fs::perms::owner_read | fs::perms::owner_write);
        }
    EXPECT_EQ(refusal(), "");
}

TEST_F(AwsCertificateFiles, AreReadAgainForEverySession) {
    const auto first = aws::loadIdentity(c_, kNow);
    EXPECT_EQ(first.notAfter(), kNow + std::chrono::days(1));
    install(endEntityPem(std::chrono::system_clock::to_time_t(kNow) + 60 * 86400));
    const auto renewed = aws::loadIdentity(c_, kNow);
    EXPECT_EQ(renewed.notAfter(), kNow + std::chrono::days(60));
    EXPECT_NE(first.certificate(), renewed.certificate());
}

TEST_F(AwsCertificateFiles, SaysWhatIsWrongWithoutQuotingTheKey) {
    c_.private_key_path = dir_ / "absent.key";
    EXPECT_NE(refusal().find("private key " + c_.private_key_path + " cannot be opened"), std::string::npos) << refusal();
    c_.private_key_path = dir_;
    EXPECT_NE(refusal().find("not a regular file"), std::string::npos) << refusal();
    write("other.key", endEntityPem(std::chrono::system_clock::to_time_t(kNow)).key);
    c_.private_key_path = dir_ / "other.key";
    const auto mismatch = refusal();
    EXPECT_FALSE(mismatch.empty()) << "the key of another certificate";
    EXPECT_EQ(mismatch.find("BEGIN"), std::string::npos) << mismatch;
    write("empty.key", "");
    c_.private_key_path = dir_ / "empty.key";
    EXPECT_NE(refusal().find("empty or too large"), std::string::npos) << refusal();
}

// ---- setup commands -------------------------------------------------------------------------------------------------

TEST(AwsSetup, TheRoleTrustsOnlyThisServersCertificateForThisKey) {
    const aws::setup::Input in{.certificate_pem = "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
                               .subject = config().subject, .region = "us-east-2", .key_name = "tapes 'n film",
                               .key_id = std::nullopt, .bucket = "vhs", .trust_anchor_arn = std::nullopt};
    const auto text = aws::setup::commands(in);
    const auto has = [&](const std::string& part) { return text.find(part) != std::string::npos; };
    EXPECT_TRUE(has(R"("aws:PrincipalTag/x509Subject/CN":")" + in.subject + "\"")) << text;
    EXPECT_TRUE(has(R"("aws:SourceArn":"$TRUST_ANCHOR_ARN")")) << text;
    EXPECT_TRUE(has("aws rolesanywhere create-trust-anchor --region us-east-2")) << text;
    EXPECT_TRUE(has("aws iam create-role")) << text;
    EXPECT_TRUE(has("aws iam put-role-policy")) << text;
    EXPECT_TRUE(has("aws rolesanywhere create-profile --region us-east-2")) << text;
    EXPECT_TRUE(has("arn:aws:s3:::vhs/*")) << text;
    EXPECT_FALSE(has(aws::setup::kBucketPlaceholder)) << text;
    EXPECT_TRUE(has("--trust-anchor $TRUST_ANCHOR_ARN --profile $PROFILE_ARN --role $ROLE_ARN")) << text;

    auto existing = in;
    existing.key_id = 7;
    existing.bucket.reset();
    existing.trust_anchor_arn = config().trust_anchor_arn;
    const auto again = aws::setup::commands(existing);
    EXPECT_EQ(again.find("create-trust-anchor"), std::string::npos) << "one trust anchor serves every key";
    EXPECT_NE(again.find("echo 'vh api-key update 7'\" --trust-anchor "), std::string::npos) << again;
    EXPECT_NE(again.find(aws::setup::kBucketPlaceholder), std::string::npos) << again;

    for (auto change : std::vector<std::function<void(aws::setup::Input&)>>{
             [](auto& i) { i.region = "us-east-2; rm -rf /"; }, [](auto& i) { i.bucket = "a b"; },
             [](auto& i) { i.bucket = "$(id)"; }}) {
        auto bad = in;
        change(bad);
        EXPECT_THROW((void)aws::setup::commands(bad), std::invalid_argument);
    }
    for (const auto& policy : {aws::setup::s3Policy("aws", "vhs"), aws::setup::sesPolicy()})
        EXPECT_FALSE(nlohmann::json::parse(policy, nullptr, false).is_discarded());
}

TEST(AwsSetup, TheConsoleLinkFillsInWhatTheTemplateAsksFor) {
    const aws::setup::Input in{.certificate_pem = "-----BEGIN CERTIFICATE-----\nA+/A\nBB==\n-----END CERTIFICATE-----\n",
                               .subject = config().subject, .region = "us-east-2", .key_name = "tapes 'n film",
                               .key_id = std::nullopt, .bucket = "vhs", .trust_anchor_arn = std::nullopt};
    const auto url = aws::setup::consoleUrl(in);
    const auto has = [&](const std::string& part) { return url.find(part) != std::string::npos; };
    EXPECT_TRUE(url.starts_with("https://us-east-2.console.aws.amazon.com/cloudformation/home?region=us-east-2"
                                "#/stacks/create/review?templateURL=https%3A%2F%2F")) << url;
    EXPECT_TRUE(has("&stackName=" + in.subject.substr(0, 23) + "-")) << url;
    EXPECT_TRUE(has("&param_Purpose=S3&param_Bucket=vhs&param_Subject=" + in.subject)) << url;
    EXPECT_TRUE(url.ends_with("&param_Certificate=A%2B%2FABB%3D%3D")) << "one line, percent-encoded: " << url;
    EXPECT_FALSE(has("tapes")) << "the key's name stays here";
    EXPECT_FALSE(has("CreateBucket")) << url;
    EXPECT_EQ(url.find_first_of(" '\"<>\n"), std::string::npos) << url;
    EXPECT_EQ(aws::setup::finishCommand(in),
              R"(vh api-key create 'tapes '\''n film' --provider aws --setup-code '<SetupCode>')");

    // Every parameter of the link is one of the template's, and every one without a default is in the link.
    const auto parameters = nlohmann::json::parse(aws::setup::stackTemplate()).at("Parameters");
    for (std::size_t at = 0; (at = url.find("&param_", at)) != std::string::npos;) {
        at += 7;
        EXPECT_TRUE(parameters.contains(url.substr(at, url.find('=', at) - at))) << url.substr(at);
    }
    for (const auto& [name, parameter] : parameters.items())
        if (!parameter.contains("Default")) { EXPECT_TRUE(has("&param_" + name + "=")) << name; }

    auto made = in;
    made.create_bucket = true;
    EXPECT_NE(aws::setup::consoleUrl(made).find("&param_CreateBucket=yes"), std::string::npos);
    const auto stackOf = [](const std::string& link) {
        const auto at = link.find("&stackName=");
        return link.substr(at, link.find('&', at + 1) - at);
    };
    EXPECT_EQ(stackOf(url), stackOf(aws::setup::consoleUrl(in)));
    EXPECT_NE(stackOf(url), stackOf(aws::setup::consoleUrl(made))) << "AWS refuses the name of a stack that failed";
    EXPECT_NE(aws::setup::commands(made).find("aws s3api create-bucket --region us-east-2 --bucket vhs"), std::string::npos);
    made.bucket.reset();
    EXPECT_THROW((void)aws::setup::consoleUrl(made), std::invalid_argument);

    auto email = in;
    email.key_name.reset();
    email.bucket.reset();
    EXPECT_NE(aws::setup::consoleUrl(email).find("&param_Purpose=SES&param_Subject="), std::string::npos);
    EXPECT_EQ(aws::setup::finishCommand(email), "vh email provider ses set --region us-east-2 --setup-code '<SetupCode>'");

    auto china = in;
    china.region = "cn-north-1";
    EXPECT_EQ(aws::setup::consoleUrl(china), "") << "the published template can't be read from there";
    china.region = "us-east-2#x";
    EXPECT_THROW((void)aws::setup::consoleUrl(china), std::invalid_argument);
}

TEST(AwsSetup, TheTemplateGrantsWhatTheCommandsGrant) {
    const auto text = aws::setup::stackTemplate();
    const auto stack = nlohmann::json::parse(text);
    const auto& resources = stack.at("Resources");
    const auto& role = resources.at("Role").at("Properties");
    const auto& trust = role.at("AssumeRolePolicyDocument").at("Statement").at(0).at("Condition");
    EXPECT_EQ(trust.at("StringEquals").at("aws:PrincipalTag/x509Subject/CN"), nlohmann::json({{"Ref", "Subject"}}));
    EXPECT_EQ(trust.at("ArnEquals").at("aws:SourceArn").at("Fn::GetAtt").at(0), "TrustAnchor");

    const auto& choice = role.at("Policies").at("Fn::If");
    ASSERT_EQ(choice.at(0), "Email");
    const auto actionsOf = [](const nlohmann::json& document) {
        std::vector<nlohmann::json> out;
        for (const auto& statement : document.at("Statement")) out.push_back(statement.at("Action"));
        return out;
    };
    const auto& s3 = choice.at(2).at(0).at("PolicyDocument");
    EXPECT_EQ(actionsOf(s3), actionsOf(nlohmann::json::parse(aws::setup::s3Policy("aws", "vhs"))));
    EXPECT_EQ(s3.at("Statement").at(1).at("Resource").at("Fn::Sub"), "arn:${AWS::Partition}:s3:::${Bucket}");
    EXPECT_EQ(s3.at("Statement").at(2).at("Resource").at("Fn::Sub"), "arn:${AWS::Partition}:s3:::${Bucket}/*");
    EXPECT_EQ(choice.at(1).at(0).at("PolicyDocument"), nlohmann::json::parse(aws::setup::sesPolicy()));

    EXPECT_EQ(resources.at("VaultBucket").at("DeletionPolicy"), "RetainExceptOnCreate") << "no stack deletes a vault's bucket";
    EXPECT_EQ(resources.at("VaultBucket").at("Condition"), "NewBucket");

    // The published copy is these bytes: publish the template again, then update kTemplateUrl and kTemplateSha256.
    EXPECT_EQ(storage::s3::sigv4::sha256Hex(text), aws::setup::kTemplateSha256);
    EXPECT_NE(std::string(aws::setup::kTemplateUrl).find("?versionId="), std::string::npos);
}

TEST(AwsSetup, TheSetupCodeIsAnyTextThatNamesTheThreeArnsOnce) {
    const auto want = config();
    const auto code = want.trust_anchor_arn + "," + want.profile_arn + "," + want.role_arn;
    const auto same = [&](const aws::RolesAnywhere& got) {
        return got.trust_anchor_arn == want.trust_anchor_arn && got.profile_arn == want.profile_arn &&
               got.role_arn == want.role_arn;
    };
    EXPECT_TRUE(same(aws::withSetupCode({}, code)));
    EXPECT_TRUE(same(aws::withSetupCode({}, "  " + code + "\n")));
    EXPECT_TRUE(same(aws::withSetupCode({}, want.role_arn + "," + want.trust_anchor_arn + "," + want.profile_arn)));
    EXPECT_TRUE(same(aws::withSetupCode({}, "vh api-key create 'x' --provider aws --trust-anchor " + want.trust_anchor_arn +
                                                " --profile " + want.profile_arn + " --role " + want.role_arn)));
    auto kept = want;
    kept.duration_seconds = 3600;
    EXPECT_EQ(aws::withSetupCode(kept, code).duration_seconds, 3600U);

    for (const auto& bad : {std::string{}, std::string("yes"), want.trust_anchor_arn + "," + want.profile_arn,
                            code + "," + want.role_arn + "-other", std::string(9000, 'a')})
        EXPECT_THROW((void)aws::withSetupCode({}, bad), std::invalid_argument) << bad.substr(0, 80);
}

// ---- health ---------------------------------------------------------------------------------------------------------

class AwsHealth : public ::testing::Test {
protected:
    static std::map<std::string, std::string> findings(const aws::Overview& overview, std::string* severity = nullptr) {
        stats::model::DashboardCardSummary card;
        card.severity = "healthy";
        stats::model::addAwsFindings(card, overview);
        if (severity) *severity = card.severity;
        std::map<std::string, std::string> out;
        for (const auto* list : {&card.errors, &card.warnings})
            for (const auto& issue : *list) out[issue.code] = issue.severity + ": " + issue.message;
        return out;
    }
};

TEST_F(AwsHealth, AccessKeysAreANoticeThatNamesTheConversionAndLeavesTheCardHealthy) {
    std::string severity;
    const auto found = findings({.failing = {}, .files = {}, .authority = std::nullopt,
                                 .access_keys = {{"API key 'old'", "vh aws setup 3"}}, .now = kNow}, &severity);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_TRUE(found.begin()->second.starts_with("warning: ")) << found.begin()->second;
    EXPECT_NE(found.at("system.storage.aws_access_keys").find("vh aws setup 3"), std::string::npos);
    EXPECT_EQ(severity, "healthy");
    EXPECT_TRUE(findings({.failing = {}, .files = {}, .authority = std::nullopt, .access_keys = {}, .now = kNow}).empty());
}

TEST_F(AwsHealth, FailingSessionsAndExpiringCertificatesAreReported) {
    aws::SessionStatus status{.label = "API key 'a'", .role_arn = "r", .certificate_expires = std::nullopt,
                              .expires = std::nullopt, .failing_since = kNow, .error = "Certificate revoked",
                              .usable = true};
    std::string severity;
    const auto at = [&](const bool usable, const std::chrono::days file, const std::chrono::days authority) {
        status.usable = usable;
        aws::Overview o{.failing = {status}, .files = {{"API key 'a'", "/etc/vh.pem", kNow + file}},
                        .authority = aws::authority::Info{.state = {}, .certificate_pem = {}, .fingerprint = {},
                                                          .common_name = {}, .not_before = kNow,
                                                          .not_after = kNow + authority},
                        .access_keys = {}, .now = kNow};
        return findings(o, &severity);
    };
    using std::chrono::days;
    auto found = at(true, days(20), days(400));
    EXPECT_EQ(found.at("system.storage.aws_credentials_failing"), "warning: Certificate revoked");
    EXPECT_FALSE(found.contains("system.storage.aws_certificate_expiring"));
    EXPECT_EQ(severity, "warning");

    found = at(false, days(13), days(80));
    EXPECT_EQ(found.at("system.storage.aws_credentials_failing"), "error: Certificate revoked");
    const auto expiring = found.at("system.storage.aws_certificate_expiring");
    EXPECT_NE(expiring.find("/etc/vh.pem"), std::string::npos) << expiring;
    EXPECT_NE(expiring.find("vh aws authority rotate"), std::string::npos) << expiring;
    EXPECT_TRUE(expiring.starts_with("warning: ")) << expiring;
    EXPECT_EQ(severity, "error");

    found = at(true, days(20), days(-1));
    EXPECT_NE(found.at("system.storage.aws_certificate_expiring").find("has expired"), std::string::npos);
    EXPECT_EQ(severity, "error");
}

}
