// What `vh diag logs` and later a support bundle may say (diag/redact): planted names and secrets in every form a log line can have them
// in, and ordinary lines, which stay as they are. Also how the log is read back (log/Tail).

#include "../helpers/temp_dir.hpp"
#include "diag/Catalog.hpp"
#include "diag/redact/Redactor.hpp"
#include "log/Tail.hpp"
#include "ops/Diagnose.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <ctime>
#include <fstream>
#include <string>
#include <vector>

namespace vh::test_diag_redact {

using diag::redact::Kind;
using diag::redact::Known;
using diag::redact::Redactor;

Known names() {
    return {.names = {{Kind::Vault, "photos"}, {Kind::Vault, "Jane's Scans"}, {Kind::Vault, "Familie Größer"}, {Kind::Bucket, "acme-archive-eu"}, {Kind::Account, "jdoe"},
                      {Kind::Account, "admin"}, {Kind::Host, "nas01"}, {Kind::Name, "Old laptop"}, {Kind::Email, "jane@clinic.example"}},
            .vocabulary = {"sync.max_concurrent_passes"}};
}

std::string lower(std::string s) {
    std::ranges::transform(s, s.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string percent(const std::string& s, const bool everything, const bool upper = true) {
    std::string out;
    for (const unsigned char c : s) {
        if (!everything && (std::isalnum(c) || c == '-' || c == '.' || c == '_')) {
            out.push_back(static_cast<char>(c));
            continue;
        }
        char buf[4];
        std::snprintf(buf, sizeof buf, upper ? "%%%02X" : "%%%02x", c);
        out += buf;
    }
    return out;
}

std::string base64(const std::string& s, const bool url, const bool pad) {
    const std::string digits = std::string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") + (url ? "-_" : "+/");
    std::string out;
    for (std::size_t i = 0; i < s.size(); i += 3) {
        std::uint32_t v = 0;
        const auto n = std::min<std::size_t>(3, s.size() - i);
        for (std::size_t k = 0; k < 3; ++k) v = v << 8 | (k < n ? static_cast<unsigned char>(s[i + k]) : 0u);
        for (std::size_t k = 0; k < 4; ++k)
            if (k <= n) out.push_back(digits[v >> (18 - 6 * k) & 63]);
            else if (pad) out.push_back('=');
    }
    return out;
}

std::string hex(const std::string& s) {
    std::string out;
    for (const unsigned char c : s) {
        char buf[3];
        std::snprintf(buf, sizeof buf, "%02x", c);
        out += buf;
    }
    return out;
}

// Every form of a value that may not get through.
std::vector<std::string> forms(const std::string& value) {
    return {value, percent(value, false), percent(value, false, false), percent(value, true), percent(percent(value, false), false),
            base64(value, false, true), base64(value, true, false), percent(base64(value, false, true), false)};
}

void expectGone(const std::string& out, const std::string& value, const std::string& line) {
    const auto low = lower(out);
    for (const auto& form : forms(value))
        EXPECT_EQ(low.find(lower(form)), std::string::npos) << "'" << form << "' got through\n  in:  " << line << "\n  out: " << out;
    // No part of it that says something on its own either.
    std::string part;
    for (const char c : value + " ") {
        if (std::isalnum(static_cast<unsigned char>(c))) {
            part.push_back(c);
            continue;
        }
        if (part.size() >= 3) {
            EXPECT_EQ(low.find(lower(part)), std::string::npos) << "'" << part << "' got through\n  in:  " << line << "\n  out: " << out;
        }
        part.clear();
    }
}

std::string once(const std::string& line) { return Redactor(names()).text(line); }

TEST(DiagRedact, KnownNamesGoInEveryFormAndEveryPlace) {
    for (const auto& [kind, name] : names().names)
        for (const auto& form : forms(name))
            for (const std::string line : {"[Sync] Vault 6: {} could not be read", "opening {}", "{}: refused", "x={}&y=2", "(\"{}\")", "[{}] stopped", "a {}, b",
                                           "say '{}' twice", "{\"v\":\"{}\"}", "pre_{}_post", "{}"}) {
                auto given = line;
                given.replace(given.find("{}"), 2, form);
                expectGone(once(given), name, given);
            }
}

TEST(DiagRedact, TheSameNameIsTheSameWordAndAnotherIsAnother) {
    Redactor r(names());
    EXPECT_EQ(r.text("vault photos is open"), "vault vault-1 is open");
    EXPECT_EQ(r.text("Photos and jdoe and Jane's Scans"), "vault-1 and account-1 and vault-2");
    EXPECT_EQ(r.text("vault 'photos' by jdoe"), "vault 'vault-1' by account-1");
    EXPECT_EQ(r.text("photos, 10.1.2.3, 10.1.2.4, 10.1.2.3"), "vault-1, address-1, address-2, address-1");
    EXPECT_EQ(r.replaced(), (std::map<std::string, std::uint64_t>{{"account", 1}, {"address", 2}, {"vault", 2}}));
    EXPECT_EQ(r.removed(), 0u);
    EXPECT_EQ(once("photoshop and jdoes"), "photoshop and jdoes") << "inside another word it is that word";
    EXPECT_EQ(once("Jane's+Scans"), "vault-1") << "as a form sends it";
}

TEST(DiagRedact, SecretsGoInEveryForm) {
    const std::vector<std::string> secrets{"hunter2-Tr0ub4dor", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "correct horse battery staple", "s3cr3t,with;odd&chars"};
    for (const auto& secret : secrets)
        for (const auto& form : forms(secret))
            for (const std::string line : {"password={}", "password: {}", "\"password\": \"{}\"", "{\\\"secret_access_key\\\":\\\"{}\\\"}", "--password '{}'", "secret_key={}",
                                           "Authorization: Bearer {}", "authorization: Basic {}", "Cookie: session={}", "the password is {}", "x-amz-security-token: {}",
                                           "client_secret={}", "db_pass={}", "SECRET='{}' set"}) {
                auto given = line;
                given.replace(given.find("{}"), 2, form);
                expectGone(once(given), secret, given);
            }
}

TEST(DiagRedact, SecretsGoByTheirShapeAlone) {
    for (const std::string secret :
         {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "ghp_16C7e42F292c6912E7710c838347Ae178B4a", "0052c1a7e8f4b2d0000000003",
          "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqZG9lIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "5f4dcc3b5aa765d61d8327deb882cf995f4dcc3b5aa765d61d8327deb882cf99",
          "re_123456789abcdefghij", "K004xPqLmN0vRtYuIoPaSdFgHjKlZxC"})
        for (const std::string line : {"got {} back", "x.{}", "({})", "'{}'", "{}", "sent {}, then more", "key#{}"}) {
            auto given = line;
            given.replace(given.find("{}"), 2, secret);
            const auto out = once(given);
            EXPECT_EQ(out.find(secret), std::string::npos) << out;
            EXPECT_EQ(out.find(secret.substr(secret.size() - 8)), std::string::npos) << out;
        }
}

TEST(DiagRedact, KeyBlocksGoWholeAlsoWhenCutOff) {
    const std::string body = "MIIEpAIBAAKCAQEA7\nabc\nshort";
    EXPECT_EQ(once("before -----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY----- after"), "before [removed: key or certificate] after");
    EXPECT_EQ(once("x -----BEGIN CERTIFICATE-----\n" + body), "x [removed: key or certificate]");
    EXPECT_EQ(once(body + "\n-----END CERTIFICATE----- y"), "[removed: key or certificate] y");
    EXPECT_EQ(once("-----BEGIN PGP MESSAGE-----\n" + body + "\n-----END PGP MESSAGE-----"), "[removed: key or certificate]");
}

TEST(DiagRedact, LinksKeepOnlyWhatTellsNothing) {
    EXPECT_EQ(once("GET https://acme-archive-eu.s3.eu-central-1.amazonaws.com/a/Jane.pdf?X-Amz-Signature=abc&X-Amz-Date=1 failed"), "GET [removed: signed link] failed");
    EXPECT_EQ(once("open https://files.example.com:8443/share/AbC123"), "open https://host-1:8443/path-1");
    EXPECT_EQ(once("open https://files.example.com/?q=Jane"), "open https://host-1?[removed]");
    EXPECT_EQ(once("http://localhost:36968/health"), "http://localhost:36968/path-1");
    for (const std::string line : {"https://jdoe:hunter2@files.example.com/x", "postgres://vh:hunter2@10.0.0.9:5432/vaulthalla", "s3://old-bucket/Jane Doe/scan",
                                   "https://h.example.com/Jane Doe/hunter2 x.pdf", "otpauth://totp/Jane?secret=hunter2", "https%3A%2F%2Ffiles.example.com%2FJane%3Fsig%3Dhunter2"}) {
        const auto out = lower(once(line));
        for (const auto* part : {"hunter2", "jane", "doe", "example.com", "old-bucket", "10.0.0.9"}) EXPECT_EQ(out.find(part), std::string::npos) << line << " -> " << out;
    }
}

TEST(DiagRedact, PathsAndFilesGoWithTheWordsInTheirNames) {
    for (const std::string path : {"/Patients/Jane Doe/MRI.dcm", "/Patients/Doe, Jane/MRI scan", "Patients/Jane Doe.pdf", "Jane Doe MRI.dcm", "~/Jane/Doe", "/Jane's/Doe",
                                   "/Patients/Case: Jane/Doe.txt", "/Jane (Doe)/MRI", "/données/Jane", "/Jane"})
        for (const auto& form : {path, percent(path, false), percent(path, true), base64(path, false, true)})
            for (const std::string line : {"Could not open {}: Permission denied", "'{}' is gone", "reading {}", "path={}", "{} -> {}", "moved \"{}\""}) {
                auto given = line;
                for (auto at = given.find("{}"); at != std::string::npos; at = given.find("{}", at + form.size())) given.replace(at, 2, form);
                const auto out = lower(once(given));
                for (const auto* part : {"jane", "doe", "patients", "mri", "dcm", "donn"}) EXPECT_EQ(out.find(part), std::string::npos) << given << "\n -> " << out;
            }
    EXPECT_EQ(once("Could not open /srv/a b/c: Permission denied"), "Could not open path-1: Permission denied");
    Redactor r(names());
    EXPECT_EQ(r.text("/srv/a/b failed"), "path-1");
    EXPECT_EQ(r.text("opening /srv/a/b: no"), "opening path-1: no") << "the same path";
    EXPECT_EQ(r.text("opening /srv/a/c: no"), "opening path-2: no");
    EXPECT_EQ(r.text("entry 42 is path#3f9a1c2e5b7d0a46 now"), "entry 42 is path-3 now");
}

TEST(DiagRedact, AddressesMailsAndHostsGo) {
    EXPECT_EQ(once("from 192.168.1.20:443 to [2001:db8::1]:36972"), "from address-1:443 to [address-2]:36972");
    EXPECT_EQ(once("peer:10.0.0.5 left"), "peer:address-1 left");
    EXPECT_EQ(once("::ffff:10.0.0.5"), "address-1");
    EXPECT_EQ(once("on 127.0.0.1:36968 and ::1"), "on 127.0.0.1:36968 and ::1") << "every server has these";
    EXPECT_EQ(once("mail to bob.smith+x@mail.example.org failed"), "mail to email-1 failed");
    EXPECT_EQ(once("no route to backup.internal.lan"), "no route to host-1");
    EXPECT_EQ(once("user=bob bucket=old-things done"), "user=account-1 bucket=bucket-1 done") << "names this server doesn't have any more";
    EXPECT_EQ(once("user bob was removed"), "user account-1 was removed");
    EXPECT_EQ(once("device 'Bob phone' left"), "device 'name-1' left");
}

TEST(DiagRedact, WhatTellsNothingStays) {
    for (const std::string line : {
             "[CloudEngine] Vault 6: listing failed: AccessDenied (HTTP 403), request 4TX9",
             "[FUSE] FUSE requests still running 2s after the loop ended",
             "[sync::Local] pass: 12 of 40 operations failed in 3.5 s, 12:30:45",
             "the first pass: nothing to do",
             "s3.access_denied while uploading; sync.max_concurrent_passes is 4",
             "Vaulthalla started, version 1.46.0",
             "3/5 parts, 12 MB/s over HTTP/1.1, application/json",
             "user not found, bucket is paused, vault 12 has no key",
             "[ops::api_keys] API key 3 updated",
             "std::bad_alloc in vh::sync::Cloud",
             "[S3Provider] getHeadObject failed for .vaulthalla/root: CURL=7 HTTP=0",
             "S3 GET failed for .vaulthalla/index-v1.json (HTTP 503)",
             "SQLSTATE 23505, errno 28 (No space left on device)",
         })
        EXPECT_EQ(once(line), line);
    for (const auto& entry : diag::catalog()) EXPECT_EQ(once(std::string(entry.words)), entry.words) << entry.id;
    for (const std::string code : {"AccessDenied", "SignatureDoesNotMatch", "InvalidAccessKeyId", "RequestTimeTooSkewed", "NoSuchBucket", "SlowDown", "ServiceUnavailable",
                                   "AuthorizationHeaderMalformed", "ExpiredToken", "PreconditionFailed", "XAmzContentSHA256Mismatch"})
        EXPECT_EQ(once("answer " + code + " (HTTP 400)"), "answer " + code + " (HTTP 400)");
}

// Vaulthalla's own objects are named in the log, but only where nothing of a person's is around them.
TEST(DiagRedact, AnOwnObjectInALongerPathIsThatPath) {
    for (const std::string line : {"failed for Jane Doe/.vaulthalla/root", "failed for .vaulthalla/root/Jane Doe", "failed for /srv/jane/.vaulthalla/root", "failed for .vaulthalla/root-jane"})
        EXPECT_EQ(lower(once(line)).find("jane"), std::string::npos) << once(line);
    EXPECT_EQ(once("v=SmFuZQ=="), "v=[removed: encoded text]") << "padding is still padding";
    EXPECT_EQ(once("x_SmFuZQ== went"), "x_[removed: encoded text] went");
}

TEST(DiagRedact, ABrokenLineStaysText) {
    const auto out = once(std::string("bad \xff\xfe \x1b[31m red \x01 %00 %zz 100% \xc2\x9b end"));
    EXPECT_NO_THROW((void)nlohmann::json(out).dump());
    EXPECT_TRUE(std::ranges::none_of(out, [](const unsigned char c) { return c < 0x20 || c == 0x7f; })) << "nothing drives a terminal";
    EXPECT_EQ(out.find("\xc2\x9b"), std::string::npos);
    for (const std::string line : {"", "'", "\"", "/", "//", "://", "a://", "@", "=", "%", "-----BEGIN", "password=", "password", "--secret", "Bearer", "~/", "path#", "eyJ..", "'''", ":::"})
        EXPECT_NO_THROW((void)once(line)) << line;
    EXPECT_EQ(Redactor({.names = {{Kind::Vault, ""}, {Kind::Vault, "  "}}}).text("a b"), "a b") << "an empty name is none";
}

// Whoever can get a line into the log must not be able to keep the server busy with it, or to have half a name told.
TEST(DiagRedact, ALongEntryIsCutWithoutHalfANameAndCostsLittle) {
    const std::string half = "Jane's Sc";   // of "Jane's Scans"
    std::string text(8192 - half.size(), 'a');
    for (std::size_t i = 0; i < text.size(); i += 5) text[i] = ' ';
    const auto j = ops::diagnose::redacted({{.at = 1, .level = "warning", .logger = "sync", .text = text + "Jane's Scans and more"}}, names(), std::nullopt, 1);
    const auto out = j.at("entries")[0].at("text").get<std::string>();
    EXPECT_TRUE(out.ends_with(" [cut]"));
    EXPECT_EQ(out.find("Jane"), std::string::npos);
    for (const std::string piece : {":", "/", "'", "\"a", "1."}) {
        std::string line;
        while (line.size() < 4000) line += piece;
        const auto start = std::clock();
        (void)once(line);
        EXPECT_LT(std::clock() - start, CLOCKS_PER_SEC) << piece << " (processor time, generous for a build with sanitizers)";
    }
}

TEST(DiagRedact, TheLogIsReadBackByEntryAndCutAtAnEntry) {
    const auto entries = log::entriesOf("tail of a cut entry with hunter2\n[2027-01-01 12:55:31.123] [warning] [sync] [Sync] one\n  more of it\n"
                                        "[2027-01-01 12:55:32.000] [error] [cloud] two\r\n[not a head] x\n");
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(entries[0].level, "warning");
    EXPECT_EQ(entries[0].logger, "sync");
    EXPECT_EQ(entries[0].text, "[Sync] one\n  more of it");
    EXPECT_EQ(entries[1].text, "two\n[not a head] x");
    EXPECT_EQ(entries[1].at, entries[0].at + 1);
    std::tm tm{};
    tm.tm_year = 127, tm.tm_mday = 1, tm.tm_hour = 12, tm.tm_min = 55, tm.tm_sec = 31, tm.tm_isdst = -1;
    EXPECT_EQ(entries[0].at, static_cast<std::uint64_t>(std::mktime(&tm)));
}

TEST(DiagRedact, TheAnswerHasTheNewestEntriesAndNoNames) {
    std::vector<log::Entry> entries;
    for (std::uint64_t i = 0; i < 5; ++i) entries.push_back({.at = 100 + i, .level = "warning", .logger = "sync", .text = "vault photos " + std::to_string(i)});
    const auto j = ops::diagnose::redacted(entries, names(), 102, 2);
    ASSERT_EQ(j.at("entries").size(), 2u);
    EXPECT_EQ(j.at("entries")[0].at("text"), "vault vault-1 3");
    EXPECT_EQ(j.at("entries")[1].at("text"), "vault vault-1 4");
    EXPECT_EQ(j.at("truncated"), true);
    EXPECT_EQ(j.at("oldest_read"), 100);
    EXPECT_EQ(j.at("redacted"), true);
    EXPECT_EQ(j.at("replaced"), (nlohmann::json{{"vault", 1}}));
    EXPECT_EQ(ops::diagnose::redacted({}, names(), std::nullopt, 2).at("entries").size(), 0u);
}

}
