// Archived S3 objects without a database: what HEADs, index rows and error answers say about them, RestoreObject on the
// wire, the refusal to give the vault's own objects a storage class, and how HTTP and the S3 gateway answer.
// The vault side (sync, reads, `vh fs restore`) is test_archive_tiers_db.cpp.

#include "protocols/http/handler/Common.hpp"
#include "protocols/s3/Error.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/curl/Http.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "storage/s3/provider/StorageTier.hpp"
#include "storage/upstream/Guard.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace vh::test_s3_archive_tiers {

namespace archive = storage::s3::archive;
namespace provider = storage::s3::provider;
namespace s3 = storage::s3;
namespace curlhttp = storage::s3::curl::http;
using archive::State;
using storage::ContentArchived;

constexpr const char* kArchivedBody =
    "<?xml version=\"1.0\"?><Error><Code>InvalidObjectState</Code><Message>The operation is not valid for the object's "
    "storage class</Message><StorageClass>DEEP_ARCHIVE</StorageClass></Error>";

std::shared_ptr<vault::model::APIKey> key() {
    return std::make_shared<vault::model::APIKey>(1, "archive-unit", vault::model::S3Provider::AWS,
                                                  "AKIAARCHIVEUNIT00000", "archive-unit-secret-00000000000000000000",
                                                  "us-east-1", "https://s3.us-east-1.amazonaws.com");
}

// ---- what the provider says -------------------------------------------------------------------------------------------

TEST(S3ArchiveStatus, HeadersSayWhetherAnObjectCanBeReadNow) {
    EXPECT_EQ(archive::fromHeaders(std::nullopt, std::nullopt, std::nullopt).state, State::Readable);
    for (const char* immediate : {"STANDARD", "STANDARD_IA", "ONEZONE_IA", "GLACIER_IR", "INTELLIGENT_TIERING"})
        EXPECT_EQ(archive::fromHeaders(immediate, std::nullopt, std::nullopt).state, State::Readable) << immediate;
    for (const char* cold : {"GLACIER", "DEEP_ARCHIVE", "deep_archive"}) {
        EXPECT_EQ(archive::fromHeaders(cold, std::nullopt, std::nullopt).state, State::Archived) << cold;
        EXPECT_EQ(archive::fromHeaders(cold, "ongoing-request=\"true\"", std::nullopt).state, State::Restoring) << cold;
        const auto done = archive::fromHeaders(
            cold, "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2027 00:00:00 GMT\"", std::nullopt);
        EXPECT_EQ(done.state, State::Restored) << cold;
        EXPECT_EQ(done.restored_until, "Fri, 21 Dec 2027 00:00:00 GMT");
        EXPECT_FALSE(done.blocksRead());
    }
    EXPECT_EQ(archive::fromHeaders("INTELLIGENT_TIERING", std::nullopt, "DEEP_ARCHIVE_ACCESS").state, State::Archived);
    EXPECT_EQ(archive::fromHeaders("INTELLIGENT_TIERING", "ongoing-request=\"true\"", "ARCHIVE_ACCESS").state,
              State::Restoring);
}

TEST(S3ArchiveStatus, AnIndexRowRemembersWhatAHeadSaid) {
    const std::vector<archive::Status> known{
        {.state = State::Archived, .storage_class = "DEEP_ARCHIVE", .restored_until = {}},
        {.state = State::Restoring, .storage_class = "GLACIER", .restored_until = {}},
        {.state = State::Restored, .storage_class = "GLACIER", .restored_until = "Fri, 21 Dec 2027 00:00:00 GMT"},
        {.state = State::Archived, .storage_class = "INTELLIGENT_TIERING", .restored_until = {}},
        {.state = State::Restoring, .storage_class = "INTELLIGENT_TIERING", .restored_until = {}},
        {.state = State::Readable, .storage_class = "GLACIER_IR", .restored_until = {}},
    };
    for (const auto& status : known)
        EXPECT_EQ(archive::fromIndex(status.storage_class, archive::indexValue(status)), status) << status.storage_class;

    // A listing's <RestoreStatus> and an inventory's access tier are kept as they came.
    EXPECT_EQ(archive::fromIndex("GLACIER", "<IsRestoreInProgress>true</IsRestoreInProgress>").state, State::Restoring);
    EXPECT_EQ(archive::fromIndex("INTELLIGENT_TIERING", "ARCHIVE_INSTANT_ACCESS").state, State::Readable);
    EXPECT_EQ(archive::fromIndex("INTELLIGENT_TIERING", "FREQUENT").state, State::Readable);
    EXPECT_EQ(archive::fromIndex("INTELLIGENT_TIERING", "DEEP_ARCHIVE").state, State::Archived);
}

TEST(S3ArchiveStatus, OnlyTheArchiveErrorsNameAnArchivedObject) {
    EXPECT_EQ(archive::archivedClassOf(403, kArchivedBody), "DEEP_ARCHIVE");
    EXPECT_EQ(archive::archivedClassOf(403, "<Error><Code>ObjectNotInActiveTierError</Code></Error>"), "");
    EXPECT_FALSE(archive::archivedClassOf(403, "<Error><Code>AccessDenied</Code></Error>"));
    EXPECT_FALSE(archive::archivedClassOf(403, "not xml"));
    EXPECT_FALSE(archive::archivedClassOf(500, kArchivedBody));
}

// ---- tiers --------------------------------------------------------------------------------------------------------------

TEST(S3ArchiveTiers, ChoosingATierStatesItsConditions) {
    const auto tiers = provider::resolve(vault::model::S3Provider::AWS)->storageTiers();
    const auto conditions = [&](const std::string& id) {
        const auto it = std::ranges::find(tiers, id, &provider::StorageTier::id);
        EXPECT_NE(it, tiers.end()) << id;
        std::string all;
        if (it != tiers.end())
            for (const auto& line : provider::tierConditions(*it)) all += line + "\n";
        return all;
    };
    EXPECT_EQ(conditions("standard"), "");
    const auto deep = conditions("deep_archive");
    for (const char* said : {"restore", "up to 12 hours", "up to 48 hours", "180 days"})
        EXPECT_NE(deep.find(said), std::string::npos) << said << "\n" << deep;
    EXPECT_NE(conditions("glacier").find("90 days"), std::string::npos);
    EXPECT_NE(conditions("glacier").find("3 to 5 hours"), std::string::npos);
    const auto instant = conditions("glacier_ir");
    EXPECT_NE(instant.find("90 days"), std::string::npos);
    EXPECT_NE(instant.find("128 KB"), std::string::npos);
    EXPECT_EQ(instant.find("hours"), std::string::npos) << instant;
    EXPECT_NE(conditions("onezone_ia").find("one Availability Zone"), std::string::npos);
    EXPECT_NE(conditions("intelligent_tiering").find("monitoring fee"), std::string::npos);

    const auto all = provider::describeTiers(tiers);
    for (const auto& tier : tiers) EXPECT_NE(all.find(tier.id + ": " + tier.display_name), std::string::npos) << tier.id;
}

// The seam every content write asks: today the vault's tier whatever the path.
TEST(S3ArchiveTiers, TheTierOfAPathIsTheVaultsTier) {
    auto vault = std::make_shared<vault::model::S3Vault>();
    vault->id = 99;
    storage::CloudEngine engine;
    engine.vault = vault;
    engine.setS3ProviderProfileForTesting(provider::resolve(vault::model::S3Provider::AWS));
    EXPECT_FALSE(engine.contentTierFor("/tapes/1.mkv"));
    EXPECT_FALSE(engine.writeStorageClass("/tapes/1.mkv"));

    vault->storage_tier_id = "deep_archive";
    engine.setS3ProviderProfileForTesting(provider::resolve(vault::model::S3Provider::AWS));
    for (const char* path : {"/", "/a.txt", "/tapes/1.mkv"}) {
        const auto tier = engine.contentTierFor(path);
        ASSERT_TRUE(tier) << path;
        EXPECT_EQ(tier->id, "deep_archive");
        EXPECT_EQ(engine.writeStorageClass(path), "DEEP_ARCHIVE");
        for (const auto op : {provider::RequestOperation::PutObject, provider::RequestOperation::CreateMultipartUpload,
                              provider::RequestOperation::CopyObjectRewrite}) {
            const auto options = engine.requestOptionsFor(op, "tapes/1.mkv", path);
            ASSERT_EQ(options.system_headers.size(), 1u);
            EXPECT_EQ(options.system_headers.begin()->second, "DEEP_ARCHIVE");
        }
    }
    // The vault's own objects get no class, whatever path is claimed for them.
    for (const char* own : {".vaulthalla/index-v1.json", ".vaulthalla/layout.json", ".vaulthalla/root"})
        EXPECT_TRUE(engine.requestOptionsFor(provider::RequestOperation::PutObject, own, "/a.txt").system_headers.empty());
}

// ---- the wire -----------------------------------------------------------------------------------------------------------

class S3ArchiveWire : public ::testing::Test {
protected:
    std::vector<curlhttp::Request> sent;
    curlhttp::Response answer;
    s3::Controller controller{key(), "vh-archive-bucket"};

    void SetUp() override {
        storage::upstream::guard::setForTesting({});
        curlhttp::setTransportForTesting([this](const curlhttp::Request& r) {
            sent.push_back(r);
            return answer;
        });
    }
    void TearDown() override {
        curlhttp::setTransportForTesting(std::nullopt);
        storage::upstream::guard::clearForTesting();
    }
    void answers(const long status, std::string body = {}) {
        answer = {};
        answer.status = status;
        answer.body = std::move(body);
    }
    static std::string error(const std::string& code) {
        return "<Error><Code>" + code + "</Code><Message>why</Message></Error>";
    }
};

TEST_F(S3ArchiveWire, RestoreObjectPostsDaysAndRetrievalTier) {
    answers(202);
    EXPECT_EQ(controller.restoreObject("tapes/a b.mkv", {.days = 14, .bulk = true}), s3::RestoreAnswer::Requested);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(sent[0].method, "POST");
    EXPECT_TRUE(sent[0].url.ends_with("/tapes/a%20b.mkv?restore=")) << sent[0].url;
    EXPECT_NE(sent[0].body.find("<Days>14</Days>"), std::string::npos) << sent[0].body;
    EXPECT_NE(sent[0].body.find("<GlacierJobParameters><Tier>Bulk</Tier></GlacierJobParameters>"), std::string::npos);
    EXPECT_EQ(controller.requestMetrics().put_requests, 1u) << "metered";

    // An Intelligent-Tiering object moves back for good: AWS refuses a number of days for it.
    (void)controller.restoreObject("tapes/b.mkv", {});
    EXPECT_EQ(sent[1].body.find("<Days>"), std::string::npos) << sent[1].body;
    EXPECT_NE(sent[1].body.find("<Tier>Standard</Tier>"), std::string::npos) << sent[1].body;
}

TEST_F(S3ArchiveWire, RestoreObjectTellsItsAnswersApart) {
    using enum s3::RestoreAnswer;
    const auto ask = [&] { return controller.restoreObject("a", {.days = 1}); };
    answers(200);
    EXPECT_EQ(ask(), Extended);
    answers(409, error("RestoreAlreadyInProgress"));
    EXPECT_EQ(ask(), InProgress);
    answers(403, error("ObjectAlreadyInActiveTierError"));
    EXPECT_EQ(ask(), NotArchived);
    answers(404, error("NoSuchKey"));
    EXPECT_THROW((void)ask(), s3::ObjectNotFound);
    answers(503, error("SlowDown"));
    EXPECT_THROW((void)ask(), std::runtime_error);
    answers(403, error("AccessDenied"));
    try {
        (void)ask();
        FAIL() << "refused";
    } catch (const s3::RestoreRefused& e) {
        EXPECT_EQ(e.code(), "AccessDenied");
        EXPECT_NE(std::string(e.what()).find("s3:RestoreObject"), std::string::npos) << e.what();
    }
    EXPECT_THROW((void)controller.restoreObject("a", {.days = 0}), std::invalid_argument);
}

// Each of the vault's own objects: a write that names a storage class never leaves, whatever the layout.
TEST_F(S3ArchiveWire, TheVaultsOwnObjectsAreNeverSentWithAStorageClass) {
    answers(200);
    s3::RequestOptions cold;
    cold.system_headers = {{"x-amz-storage-class", "DEEP_ARCHIVE"}};
    const std::vector<uint8_t> body{'x'};
    for (const std::string own : {".vaulthalla/index-v1.json", ".vaulthalla/layout.json", ".vaulthalla/root",
                                  ".vaulthalla/seg/0198c0de00007000800000000000000a", ".vaulthalla/key/1",
                                  ".vaulthalla/anything-else"}) {
        SCOPED_TRACE(own);
        EXPECT_THROW(controller.uploadBufferWithMetadataConditional(own, body, cold, std::nullopt, std::nullopt),
                     s3::BookkeepingClassRefused);
        EXPECT_THROW((void)controller.initiateMultipartUpload(own, cold), s3::BookkeepingClassRefused);
        EXPECT_THROW((void)controller.copyObjectVersion("a", "v1", own, 1, cold), s3::BookkeepingClassRefused);
        EXPECT_THROW(controller.setObjectContentHash(own, "h", cold), s3::BookkeepingClassRefused);
    }
    EXPECT_TRUE(sent.empty()) << "nothing reached the wire";
    EXPECT_EQ(controller.requestMetrics().put_requests, 0u);
}

// ---- surfaces -----------------------------------------------------------------------------------------------------------

TEST(S3ArchiveSurfaces, HttpAnswersConflictWithoutThePathOrARetry) {
    protocols::http::handler::request req{boost::beast::http::verb::get, "/x", 11};
    const auto answered = [&](const archive::Status& status) {
        auto res = protocols::http::handler::errorFor(req, archive::blocked(status, "/secret/tape.mkv"));
        auto* text = std::get_if<boost::beast::http::response<boost::beast::http::string_body>>(&res);
        EXPECT_TRUE(text);
        return text ? *text : boost::beast::http::response<boost::beast::http::string_body>{};
    };
    const auto archived = answered({.state = State::Archived, .storage_class = "DEEP_ARCHIVE", .restored_until = {}});
    EXPECT_EQ(archived.result_int(), 409u);
    EXPECT_EQ(archived.count(boost::beast::http::field::retry_after), 0u);
    const auto body = nlohmann::json::parse(archived.body());
    EXPECT_EQ(body.at("code"), "content_archived");
    EXPECT_EQ(archived.body().find("secret"), std::string::npos) << archived.body();
    EXPECT_NE(archived.body().find("DEEP_ARCHIVE"), std::string::npos);

    const auto pending = answered({.state = State::Restoring, .storage_class = "GLACIER", .restored_until = {}});
    EXPECT_NE(pending.body().find("not finished"), std::string::npos) << pending.body();
}

TEST(S3ArchiveSurfaces, TheGatewayAnswersInvalidObjectStateLikeS3) {
    const auto e = protocols::s3::archivedObject(
        archive::blocked({.state = State::Archived, .storage_class = "GLACIER", .restored_until = {}}, "k"), "tapes/1");
    EXPECT_EQ(e.code, "InvalidObjectState");
    EXPECT_EQ(static_cast<unsigned>(e.status), 403u);
    EXPECT_NE(std::string(e.what()).find("GLACIER"), std::string::npos);
}

// A reader that catches the general "not available" refusal still catches this one.
TEST(S3ArchiveSurfaces, AnArchivedRefusalIsAnUnavailableContent) {
    try {
        throw archive::refused("DEEP_ARCHIVE", "/tape.mkv");
    } catch (const storage::ContentUnavailable& e) {
        EXPECT_EQ(std::string(e.what()), "archived in DEEP_ARCHIVE: request a restore first (vh fs restore), or wait for "
                                         "the one already requested: /tape.mkv");
    }
}

}
