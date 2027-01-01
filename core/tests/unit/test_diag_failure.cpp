// Typed failures (diag/): the catalog's contract, what each origin makes of its own errors, and what a sync run stores and tells of
// those of its operations. No database, no network: curl's transport is replaced.

#include "../helpers/share_fakes.hpp"

#include "db/DBPool.hpp"
#include "diag/Failure.hpp"
#include "ops/Error.hpp"
#include "ops/Stats.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/Reasons.hpp"
#include "sync/Local.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/ScopedOp.hpp"
#include "sync/model/Throughput.hpp"
#include "vault/model/APIKey.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <pqxx/except>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace vh::test_diag_failure {

using diag::Cause;
using diag::Code;
using diag::Stage;
using json = nlohmann::json;
namespace reasons = storage::s3::reasons;

// ---- the catalog

// Each of them is stored in databases and will be matched by rules: a new one goes to the end, and none is ever renamed, moved or
// taken away.
TEST(FailureCatalog, IdsOnlyEverGrow) {
    const std::vector<std::string> shipped{
        "unknown", "s3.access_denied", "s3.bad_credentials", "s3.expired_credentials", "s3.clock_skew", "s3.wrong_region",
        "s3.no_such_bucket", "s3.no_such_key", "s3.changed", "s3.archived", "s3.slow_down", "s3.quota_exceeded", "s3.too_large",
        "s3.unavailable", "s3.request_timeout", "s3.unsupported", "s3.rejected", "s3.bad_answer", "aws.sign_in_refused",
        "aws.sign_in_unreachable", "aws.certificate", "net.dns", "net.connect", "net.timeout", "net.lost", "net.tls", "net.certificate",
        "net.failed", "disk.full", "disk.permission", "disk.read_only", "disk.missing", "disk.io", "disk.failed", "system.resources",
        "db.unavailable", "db.busy", "db.conflict", "db.full", "db.failed", "integrity.mismatch", "key.missing", "content.unavailable",
        "content.changed", "budget.requests", "budget.price", "bucket.restricted", "bucket.protected", "bucket.replaced",
        "bucket.unverified", "bucket.ahead", "manifest.refused", "manifest.conflict", "manifest.unsettled", "manifest.incomplete",
        "manifest.stopped", "server.outdated", "index.stale", "config.unsupported", "files.need_decision", "fs.exists", "fs.not_found",
        "fs.not_empty", "fs.cross_vault", "fs.into_itself", "fs.denied", "fs.read_only", "upload.interrupted", "internal.error"};
    std::vector<std::string> now;
    for (const auto& entry : diag::catalog()) now.emplace_back(entry.id);
    ASSERT_GE(now.size(), shipped.size());
    EXPECT_EQ(std::vector(now.begin(), now.begin() + static_cast<std::ptrdiff_t>(shipped.size())), shipped);
    EXPECT_EQ(now.size(), shipped.size()) << "add the new ids to this list";
    EXPECT_EQ(std::set(now.begin(), now.end()).size(), now.size()) << "each id once";
}

TEST(FailureCatalog, EveryCodeHasWordsAndIsInTheDocs) {
    // VH_PSQL_TEST_SCHEMAS_PATH is <repository>/deploy/psql.
    std::ifstream in(std::filesystem::path(VH_PSQL_TEST_SCHEMAS_PATH).parent_path().parent_path() / "docs/admin/failure-codes.md");
    ASSERT_TRUE(in);
    const std::string page{std::istreambuf_iterator<char>(in), {}};

    for (const auto& entry : diag::catalog()) {
        SCOPED_TRACE(entry.id);
        EXPECT_TRUE(entry.words.size() > 15 && entry.words.ends_with('.')) << "a sentence for people";
        EXPECT_EQ(diag::codeOf(entry.id), entry.code);
        // Under the heading its link goes to, with the cause and the retry it has here.
        std::string heading;
        std::string_view rest = page;
        bool found = false;
        const auto row = "| `" + std::string(entry.id) + "` | " + std::string(entry.words) + " | " +
                         std::string(diag::named(entry.cause).words) + " | " + (entry.retryable ? "yes" : "no") + " |";
        while (!rest.empty()) {
            const auto line = rest.substr(0, rest.find('\n'));
            rest.remove_prefix(std::min(rest.size(), line.size() + 1));
            if (line.starts_with("## ")) {
                heading.clear();
                for (const char c : line.substr(3))
                    if (c == ' ') heading += '-';
                    else if (std::isalnum(static_cast<unsigned char>(c)) || c == '-') heading += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            if (line.starts_with(row)) {
                found = true;
                EXPECT_EQ(heading, entry.docs);
            }
        }
        EXPECT_TRUE(found) << "docs/admin/failure-codes.md has no line that begins with\n" << row;
    }
}

TEST(FailureCatalog, StagesAndCausesHaveTheirOwnIds) {
    std::set<std::string_view> ids;
    for (std::size_t i = 0; i < diag::kStages; ++i) {
        const auto stage = static_cast<Stage>(i);
        EXPECT_TRUE(ids.insert(diag::named(stage).id).second) << diag::named(stage).id;
        EXPECT_EQ(diag::stageOf(diag::named(stage).id), stage);
        EXPECT_FALSE(diag::named(stage).words.empty());
    }
    ids.clear();
    for (std::size_t i = 0; i < diag::kCauses; ++i) {
        const auto cause = static_cast<Cause>(i);
        EXPECT_TRUE(ids.insert(diag::named(cause).id).second) << diag::named(cause).id;
        EXPECT_EQ(diag::causeOf(diag::named(cause).id), cause);
    }
    EXPECT_EQ(diag::codeOf("s3.from_a_newer_server"), Code::Unknown);
}

// ---- the origins

TEST(FailureReasons, AProviderAnswerIsReadByItsCodeThenItsStatus) {
    struct Case { long status; const char* code; Code is; };
    for (const auto& [status, code, is] : std::to_array<Case>({
             {403, "AccessDenied", Code::S3AccessDenied}, {403, "InvalidAccessKeyId", Code::S3BadCredentials},
             {403, "SignatureDoesNotMatch", Code::S3BadCredentials}, {400, "ExpiredToken", Code::S3ExpiredCredentials},
             {403, "RequestTimeTooSkewed", Code::S3ClockSkew}, {400, "AuthorizationHeaderMalformed", Code::S3WrongRegion},
             {404, "NoSuchBucket", Code::S3NoSuchBucket}, {404, "NoSuchKey", Code::S3NoSuchKey}, {503, "SlowDown", Code::S3SlowDown},
             {500, "InternalError", Code::S3Unavailable}, {400, "RequestTimeout", Code::S3RequestTimeout},
             {400, "EntityTooLarge", Code::S3TooLarge}, {403, "InvalidObjectState", Code::S3Archived},
             {400, "SomethingNew", Code::S3Rejected}, {403, "", Code::S3AccessDenied}, {404, "", Code::S3NoSuchKey},
             {429, "", Code::S3SlowDown}, {502, "", Code::S3Unavailable}, {301, "", Code::S3WrongRegion}, {412, "", Code::S3Changed},
             {501, "", Code::S3Unsupported}, {200, "InternalError", Code::S3Unavailable}, {200, "", Code::S3BadAnswer}})) {
        const auto body = *code ? "<Error><Code>" + std::string(code) + "</Code><RequestId>4TX9</RequestId></Error>" : std::string{};
        const auto why = reasons::ofAnswer(status, body);
        EXPECT_EQ(diag::entryOf(why.code).id, diag::entryOf(is).id) << status << " " << code;
        ASSERT_TRUE(why.upstream);
        EXPECT_EQ(*why.upstream, (diag::Upstream{.http_status = static_cast<int>(status), .code = code, .request_id = *code ? "4TX9" : ""}));
    }
    EXPECT_EQ(reasons::ofAnswer(403, {}, "HTTP/1.1 403 Forbidden\r\nX-Amz-Request-Id: HEAD1\r\n\r\n").upstream->request_id, "HEAD1");
}

TEST(FailureReasons, ACurlCodeSaysWhatTheNetworkDid) {
    EXPECT_EQ(reasons::ofTransport(CURLE_COULDNT_RESOLVE_HOST).code, Code::NetDns);
    EXPECT_EQ(reasons::ofTransport(CURLE_COULDNT_CONNECT).code, Code::NetConnect);
    EXPECT_EQ(reasons::ofTransport(CURLE_OPERATION_TIMEDOUT).code, Code::NetTimeout);
    EXPECT_EQ(reasons::ofTransport(CURLE_RECV_ERROR).code, Code::NetLost);
    EXPECT_EQ(reasons::ofTransport(CURLE_SSL_CONNECT_ERROR).code, Code::NetTls);
    EXPECT_EQ(reasons::ofTransport(CURLE_PEER_FAILED_VERIFICATION).code, Code::NetCertificate);
    EXPECT_EQ(reasons::ofTransport(CURLE_TFTP_ILLEGAL).code, Code::NetFailed);
    EXPECT_EQ(reasons::ofTransport(CURLE_ABORTED_BY_CALLBACK).code, Code::Unknown) << "somebody stopped it";
}

// A provider's answer is text from outside: nothing that isn't shaped like a code or a request id is kept.
TEST(FailureReasons, NothingButACodeAndARequestIdIsKeptOfAnAnswer) {
    const auto why = reasons::ofAnswer(403, "<Error><Code>Access Denied for /photos/taxes.pdf</Code><RequestId>" + std::string(500, 'x') +
                                                "</RequestId><StringToSign>secret</StringToSign></Error>");
    EXPECT_EQ(*why.upstream, (diag::Upstream{.http_status = 403}));
    EXPECT_EQ(why.code, Code::S3AccessDenied);
}

TEST(FailureReasons, AnExceptionSaysWhyByItsTypeNeverItsText) {
    const auto codeOf = [](const std::exception& e) { return diag::reasonOf(e).code; };
    EXPECT_EQ(codeOf(std::system_error(ENOSPC, std::generic_category(), "write")), Code::DiskFull);
    EXPECT_EQ(codeOf(std::filesystem::filesystem_error("open", std::make_error_code(std::errc::permission_denied))), Code::DiskPermission);
    EXPECT_EQ(codeOf(std::system_error(EROFS, std::generic_category())), Code::DiskReadOnly);
    EXPECT_EQ(codeOf(std::system_error(EIO, std::generic_category())), Code::DiskIo);
    EXPECT_EQ(codeOf(std::system_error(EMFILE, std::generic_category())), Code::SystemResources);
    EXPECT_EQ(codeOf(pqxx::broken_connection("gone")), Code::DbUnavailable);
    EXPECT_EQ(codeOf(pqxx::sql_error("full", "INSERT", "53100")), Code::DbFull);
    EXPECT_EQ(codeOf(pqxx::sql_error("busy", "INSERT", "53300")), Code::DbBusy);
    EXPECT_EQ(codeOf(pqxx::sql_error("twice", "INSERT", "40001")), Code::DbConflict);
    EXPECT_EQ(codeOf(pqxx::sql_error("no", "INSERT", "23505")), Code::DbFailed);
    EXPECT_EQ(codeOf(ops::ReadOnly("mirror", "a copy")), Code::FsReadOnly);
    EXPECT_EQ(codeOf(storage::IntegrityError("tag mismatch")), Code::IntegrityMismatch);
    EXPECT_EQ(codeOf(std::logic_error("not possible")), Code::InternalError);
    EXPECT_EQ(codeOf(std::runtime_error("HTTP 403 AccessDenied: No space left on device")), Code::Unknown) << "text says nothing";
}

TEST(FailureReasons, WhatIsThrownAnewKeepsTheReason) {
    try {
        try {
            throw storage::s3::ConditionalRequestFailed("changed", reasons::ofAnswer(412, "<Error><Code>PreconditionFailed</Code></Error>"));
        } catch (const std::exception& e) {
            std::throw_with_nested(std::runtime_error(std::string("publishing: ") + e.what()));
        }
    } catch (const std::exception& e) {
        const auto failure = diag::failureOf(e, Stage::Manifest);
        EXPECT_EQ(failure.code, Code::S3Changed);
        EXPECT_EQ(failure.stage, Stage::Manifest);
        EXPECT_EQ(failure.upstream->http_status, 412);
        EXPECT_EQ(failure.detail, "publishing: changed");
    }
    const storage::ContentUnavailable unavailable("temporarily unavailable", reasons::ofAnswer(503));
    EXPECT_EQ(diag::reasonOf(unavailable).code, Code::S3Unavailable);
    EXPECT_EQ(diag::reasonOf(storage::ContentUnavailable("off")).code, Code::ContentUnavailable);
}

TEST(FailureReasons, TheDiskTheDatabaseAndTheKeysHaveStepsOfTheirOwn) {
    EXPECT_EQ(diag::failure({.code = Code::DiskIo}, Stage::Upload, "").stage, Stage::LocalRead);
    EXPECT_EQ(diag::failure({.code = Code::DiskFull}, Stage::Download, "").stage, Stage::LocalWrite);
    EXPECT_EQ(diag::failure({.code = Code::DbBusy}, Stage::Upload, "").stage, Stage::Database);
    EXPECT_EQ(diag::failure({.code = Code::IntegrityMismatch}, Stage::Download, "").stage, Stage::Decrypt);
    EXPECT_EQ(diag::failure({.code = Code::KeyMissing}, Stage::Upload, "").stage, Stage::Encrypt);
    EXPECT_EQ(diag::failure({.code = Code::DiskIo, .stage = Stage::Trash}, Stage::Upload, "").stage, Stage::Trash) << "said by the thrower";
}

// ---- the S3 client

class FailureOfS3 : public ::testing::Test {
protected:
    storage::s3::curl::http::Response next;

    void SetUp() override {
        storage::upstream::guard::setForTesting({});
        storage::s3::curl::http::setTransportForTesting([this](const storage::s3::curl::http::Request&) { return next; });
    }
    void TearDown() override {
        storage::s3::curl::http::setTransportForTesting(std::nullopt);
        storage::upstream::guard::clearForTesting();
    }

    void answers(const long status, std::string body) {
        next.status = status;
        next.body = std::move(body);
    }

    static storage::s3::Controller controller() {
        auto key = std::make_shared<vault::model::APIKey>();
        key->access_key = "AKIAEXAMPLE";
        key->secret_access_key = "secret";
        key->region = "us-east-2";
        key->endpoint = "https://s3.us-east-2.amazonaws.com";
        key->provider = vault::model::S3Provider::AWS;
        return {key, "vh-test-bucket"};
    }
    template <class Fn>
    static diag::Failure of(Fn&& fn) {
        try {
            fn();
        } catch (const std::exception& e) {
            return diag::failureOf(e, Stage::Listing);
        }
        ADD_FAILURE() << "nothing was thrown";
        return {};
    }
};

TEST_F(FailureOfS3, AListingCarriesTheProvidersAnswer) {
    answers(403, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>4TX9</RequestId></Error>");
    const auto failure = of([] { (void)controller().listObjects(); });
    EXPECT_EQ(failure.code, Code::S3AccessDenied);
    EXPECT_EQ(failure.cause, Cause::Permission);
    EXPECT_FALSE(failure.retryable);
    EXPECT_EQ(*failure.upstream, (diag::Upstream{.http_status = 403, .code = "AccessDenied", .request_id = "4TX9"}));
    EXPECT_TRUE(failure.detail.contains("ListObjectsV2 failed")) << "the line is as it was: " << failure.detail;
}

TEST_F(FailureOfS3, ALostConnectionIsTheNetworks) {
    next.transport_ok = false;
    next.transport_error = "Could not resolve host";
    next.curl_code = CURLE_COULDNT_RESOLVE_HOST;
    const auto failure = of([] { (void)controller().listObjects(); });
    EXPECT_EQ(failure.code, Code::NetDns);
    EXPECT_TRUE(failure.retryable);
    EXPECT_FALSE(failure.upstream);
}

TEST_F(FailureOfS3, AnAnswerThatIsNoListing) {
    answers(200, "<html>a login page</html>");
    EXPECT_EQ(of([] { (void)controller().listObjects(); }).code, Code::S3BadAnswer);
}

TEST_F(FailureOfS3, AVersionThatMayNotBeDeletedKeepsItsRequestId) {
    answers(403, "<Error><Code>AccessDenied</Code></Error>");
    next.headers = {{"x-amz-request-id", "DEL1"}};
    const auto failure = of([] { controller().deleteObjectVersion("a", "v1"); });
    EXPECT_EQ(failure.code, Code::S3AccessDenied);
    EXPECT_EQ(failure.upstream->request_id, "DEL1");
}

// ---- a sync run

class FailureOfARun : public ::testing::Test {
protected:
    sync::Local task;
    sync::model::Event& event() const { return *task.event; }

    void SetUp() override { task.event = std::make_shared<sync::model::Event>(); }

    void failed(const std::exception& e, const Stage at, const sync::model::Throughput::Metric metric = sync::model::Throughput::UPLOAD) {
        const auto op = task.op(metric);
        op->failed(e, at);
        op->stop();
        std::promise<ExpectedFuture> promise;
        task.futures.push_back(promise.get_future());
        promise.set_value(false);
    }
};

TEST_F(FailureOfARun, ItFailsOfWhatMostOfItsOperationsFailedOf) {
    const diag::Error denied(reasons::ofAnswer(403, "<Error><Code>AccessDenied</Code><RequestId>R1</RequestId></Error>"),
                             "Failed to upload private/taxes.pdf (HTTP 403): <Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>");
    failed(std::system_error(EIO, std::generic_category(), "read /private/a"), Stage::Upload);
    failed(denied, Stage::Upload);
    failed(denied, Stage::Upload);
    task.processFutures();
    event().countWhatWasDone();

    ASSERT_TRUE(event().failure);
    EXPECT_EQ(event().failure->code, Code::S3AccessDenied);
    EXPECT_EQ(event().failure->stage, Stage::Upload);
    EXPECT_EQ(event().failure->detail, event().error_message) << "the line of before";
    EXPECT_EQ(event().error_message, "3 operations failed: HTTP 403, AccessDenied: Access Denied");

    ASSERT_EQ(event().failed_operations.size(), 2u);
    EXPECT_EQ(event().failed_operations[0].count, 2u);
    EXPECT_EQ(event().failed_operations[0].operation, "upload");
    EXPECT_EQ(event().failed_operations[1].failure.code, Code::DiskIo);
    EXPECT_EQ(event().failed_operations[1].failure.stage, Stage::LocalRead);
    for (const auto& text : {json(event().failed_operations).dump(), diag::stored(event().failed_operations), diag::stored(*event().failure)})
        EXPECT_FALSE(text.contains("private")) << "no file's name: " << text;
}

TEST_F(FailureOfARun, AStageThatThrowsSaysWhereAndWhy) {
    task.runningFlag = true;
    const sync::Stage stages[] = {{"initBins", [] { throw diag::Error(reasons::ofAnswer(503), "ListObjectsV2 failed"); }, Stage::Listing}};
    task.runStages(stages);
    EXPECT_EQ(event().status, sync::model::Event::Status::ERROR);
    ASSERT_TRUE(event().failure);
    EXPECT_EQ(event().failure->code, Code::S3Unavailable);
    EXPECT_EQ(event().failure->stage, Stage::Listing);
    EXPECT_EQ(event().failure->detail, "ListObjectsV2 failed");
}

TEST_F(FailureOfARun, AStallHasOneACancelledRunHasNone) {
    task.runningFlag = true;
    const sync::Stage stages[] = {{"sync", [] { throw sync::model::SyncStalled("too little room", {.code = Code::DiskFull}); }, Stage::Planning}};
    task.runStages(stages);
    event().countWhatWasDone();
    EXPECT_EQ(event().status, sync::model::Event::Status::STALLED);
    EXPECT_EQ(event().failure->code, Code::DiskFull);
    EXPECT_EQ(event().failure->detail, "too little room");

    event().cancel("The server stopped during this run.", 0);
    event().countWhatWasDone();
    EXPECT_FALSE(event().failure);
}

TEST_F(FailureOfARun, WhatHasNoNameIsUnknownAndKeepsItsLine) {
    task.handleError("[FSTask] the engine is gone");
    ASSERT_TRUE(event().failure);
    EXPECT_EQ(event().failure->code, Code::Unknown);
    EXPECT_EQ(event().failure->cause, Cause::Unknown);
    EXPECT_EQ(event().failure->detail, "the engine is gone");
}

// ---- stored and told

TEST(FailureStored, WithoutItsTextAndBackWithTheRows) {
    const auto failure = diag::failure({.code = Code::S3SlowDown, .upstream = diag::upstream(503, "SlowDown", "R/1+a=")}, Stage::Upload,
                                       "private/taxes.pdf was refused");
    const auto column = diag::stored(failure);
    EXPECT_FALSE(column.contains("taxes")) << column;
    const auto back = diag::fromStored(column, failure.detail);
    ASSERT_TRUE(back);
    EXPECT_EQ(json(*back), json(failure));

    EXPECT_FALSE(diag::fromStored(std::nullopt, "an older row"));
    EXPECT_FALSE(diag::fromStored("not json", "x"));
    EXPECT_EQ(diag::fromStored(R"({"stage":"upload","code":"s3.from_a_newer_server","cause":"network","retryable":true})", "x")->code, Code::Unknown);
    EXPECT_TRUE(diag::failedFromStored("{}").empty());
}

TEST(FailureStored, AsJsonItSaysItselfInWords) {
    const auto failure = diag::failure({.code = Code::S3AccessDenied, .upstream = diag::upstream(403, "AccessDenied", "R1")}, Stage::Upload, "the line");
    const json j = failure;
    EXPECT_EQ(j, json::parse(R"({"stage":"upload","stage_words":"uploading","code":"s3.access_denied","words":"The bucket refused access.",
        "cause":"permission","cause_words":"Permission","retryable":false,
        "upstream":{"http_status":403,"provider_code":"AccessDenied","request_id":"R1"},"detail":"the line",
        "docs":"/admin/failure-codes#the-buckets-answers"})"));
    EXPECT_EQ(json(j.get<diag::Failure>()), j) << "the health history reads it back";
    EXPECT_EQ(diag::inWords(failure),
              "The bucket refused access. (s3.access_denied, while uploading; HTTP 403 AccessDenied, request R1) Cause: Permission.");
    EXPECT_TRUE(ops::stats::syncRunJson({.failure = failure})["failure"] == j);
    EXPECT_TRUE(ops::stats::syncRunJson({})["failure"].is_null());
}

TEST(FailureStored, OnlyTheMostFrequentKindsAreKept) {
    std::vector<diag::FailedOperations> all;
    for (std::size_t i = 0; i < 40; ++i)
        for (std::size_t n = 0; n <= i; ++n)
            diag::addTo(all, "upload", diag::failure({.code = static_cast<Code>(i % diag::kCodes)}, Stage::Upload, ""));
    diag::settle(all);
    ASSERT_EQ(all.size(), diag::kFailedOperationKinds);
    EXPECT_EQ(all.front().count, 40u);
}

}
