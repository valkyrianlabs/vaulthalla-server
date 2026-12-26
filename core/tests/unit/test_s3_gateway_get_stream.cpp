// The S3 gateway's GetObject sends an object as it reads it: the router answers with the headers and a reader, and the
// session writes the body a chunk at a time. Before, the whole object (or the whole range) was read into memory, twice,
// before the first byte left, so one GET of a large film could exhaust the server.
//
// The first tests need no database: Session::sendStream with a reader that makes its bytes up and counts what it is
// asked for. The S3GatewayGetDbTest ones go through the router, the object store and a vault's sealed files.

#include "../helpers/db_suite.hpp"
#include "../helpers/s3_gateway.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/s3/Gateway.hpp"
#include "fs/model/File.hpp"
#include "identities/Manager.hpp"
#include "protocols/s3/CredentialManager.hpp"
#include "protocols/s3/Error.hpp"
#include "protocols/s3/ObjectStore.hpp"
#include "protocols/s3/Router.hpp"
#include "protocols/s3/Session.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <gtest/gtest.h>
#include <pqxx/pqxx>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace s3get {

namespace bhttp = boost::beast::http;
using btcp = boost::asio::ip::tcp;
using vh::protocols::s3::ObjectContent;
using vh::protocols::s3::Router;
using vh::protocols::s3::Session;

constexpr uint64_t kMiB = 1024u * 1024u;

uint8_t byteAt(const uint64_t i) { return static_cast<uint8_t>((i * 131u + (i >> 16) * 7u + 3u) & 0xffu); }

std::vector<uint8_t> pattern(const uint64_t from, const uint64_t length) {
    std::vector<uint8_t> out(static_cast<std::size_t>(length));
    for (uint64_t i = 0; i < length; ++i) out[static_cast<std::size_t>(i)] = byteAt(from + i);
    return out;
}

// `size` bytes made up as they are read (byte i is byteAt(i)), with what it was asked for.
class CountingReader final : public vh::storage::PlaintextReader {
public:
    explicit CountingReader(const uint64_t size) : size_(size) { generation_.size = size; }

    std::optional<uint64_t> failFrom;   // reading a byte at or past this offset fails
    bool refuseWhole{false};            // requireAuthenticated() fails: the object as a whole is not what was stored
    std::atomic<uint64_t> bytesRead{0};
    std::atomic<std::size_t> largestRead{0};

    [[nodiscard]] uint64_t size() const override { return size_; }

    std::size_t read(const uint64_t offset, const std::span<uint8_t> out) override {
        if (offset >= size_) return 0;
        const auto n = static_cast<std::size_t>(std::min<uint64_t>(out.size(), size_ - offset));
        if (failFrom && offset + n > *failFrom) throw vh::storage::IntegrityError("chunk_auth_failed (test)");
        for (std::size_t i = 0; i < n; ++i) out[i] = byteAt(offset + i);
        bytesRead += n;
        if (n > largestRead) largestRead = n;
        return n;
    }

    [[nodiscard]] const vh::storage::Generation& generation() const override { return generation_; }

    void requireAuthenticated() override {
        if (refuseWhole) throw vh::storage::IntegrityError("whole-object authentication failed (test)");
    }

private:
    uint64_t size_;
    vh::storage::Generation generation_;
};

// The content as the object store hands it out: the reader plus its leading bytes, already read.
ObjectContent contentOf(const std::shared_ptr<CountingReader>& reader, const uint64_t offset, const uint64_t length) {
    ObjectContent content;
    content.reader = reader;
    content.offset = offset;
    content.length = length;
    content.first.resize(static_cast<std::size_t>(std::min<uint64_t>(length, ObjectContent::kFirstBytes)));
    EXPECT_EQ(reader->read(offset, content.first), content.first.size());
    return content;
}

bhttp::response_header<> headerFor(const uint64_t length) {
    bhttp::response<bhttp::empty_body> message{bhttp::status::ok, 11};
    message.set(bhttp::field::server, "VaulthallaS3Gateway");
    message.content_length(length);
    return bhttp::response_header<>{std::move(message.base())};
}

// A connected loopback pair: `server` is what the session writes to.
struct Pair {
    boost::asio::io_context ioc;
    btcp::socket server{ioc};
    btcp::socket client{ioc};

    Pair() {
        btcp::acceptor acceptor(ioc, btcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        client.connect(acceptor.local_endpoint());
        acceptor.accept(server);
    }
};

// Runs sendStream on its own thread, as a session does, and closes the connection after it unless every byte went out.
std::future<Session::StreamOutcome> serve(Pair& pair, ObjectContent& content, const std::atomic<bool>& stop,
                                          const std::chrono::milliseconds stallAfter = Session::kIdleTimeout) {
    return std::async(std::launch::async, [&pair, &content, &stop, stallAfter] {
        auto outcome = Session::sendStream(pair.server, headerFor(content.length), content, stop, stallAfter);
        boost::system::error_code ignored;
        pair.server.shutdown(btcp::socket::shutdown_both, ignored);
        pair.server.close(ignored);
        return outcome;
    });
}

}  // namespace s3get

}  // namespace

TEST(S3GatewayGetStream, SendsARangeAChunkAtATime) {
    const uint64_t size = 3 * s3get::kMiB + 123;
    const uint64_t offset = 70'001;
    const uint64_t length = size - offset - 17;
    const auto reader = std::make_shared<s3get::CountingReader>(size);
    auto content = s3get::contentOf(reader, offset, length);
    ASSERT_EQ(content.first.size(), s3get::ObjectContent::kFirstBytes);

    s3get::Pair pair;
    const std::atomic<bool> stop{false};
    auto served = s3get::serve(pair, content, stop);

    boost::beast::flat_buffer buffer;
    s3get::bhttp::response_parser<s3get::bhttp::vector_body<uint8_t>> parser;
    parser.body_limit(boost::none);
    boost::system::error_code ec;
    s3get::bhttp::read(pair.client, buffer, parser, ec);
    ASSERT_FALSE(ec) << ec.message();

    const auto outcome = served.get();
    EXPECT_TRUE(outcome.complete);
    EXPECT_FALSE(outcome.failed);
    EXPECT_EQ(outcome.sent, length);
    EXPECT_EQ(parser.get()[s3get::bhttp::field::content_length], std::to_string(length));
    EXPECT_TRUE(parser.get().body() == s3get::pattern(offset, length));
    // One chunk at a time, each byte read once, and the reader let go.
    EXPECT_LE(reader->largestRead.load(), s3get::ObjectContent::kFirstBytes);
    EXPECT_EQ(reader->bytesRead.load(), length);
    EXPECT_EQ(content.reader, nullptr);
    EXPECT_EQ(reader.use_count(), 1);
}

// An object far larger than memory, to a client that reads a little and goes away (rclone does at every seek): the
// reading stops with the connection, long before the object's end, and nothing is kept.
TEST(S3GatewayGetStream, AClientThatLeavesStopsTheReading) {
    const uint64_t size = uint64_t{1} << 40;   // 1 TiB
    const auto reader = std::make_shared<s3get::CountingReader>(size);
    auto content = s3get::contentOf(reader, 0, size);

    s3get::Pair pair;
    const std::atomic<bool> stop{false};
    auto served = s3get::serve(pair, content, stop);

    const uint64_t wanted = 8 * s3get::kMiB;
    std::vector<uint8_t> got(static_cast<std::size_t>(wanted + 4096));
    std::size_t have = 0;
    boost::system::error_code ec;
    while (have < wanted && !ec) have += pair.client.read_some(boost::asio::buffer(got.data() + have, got.size() - have), ec);
    ASSERT_FALSE(ec) << ec.message();
    pair.client.close();

    ASSERT_EQ(served.wait_for(std::chrono::seconds(20)), std::future_status::ready) << "the session kept reading";
    const auto outcome = served.get();
    EXPECT_FALSE(outcome.complete);
    EXPECT_FALSE(outcome.failed);
    EXPECT_LT(outcome.sent, size);
    // What the client took, plus what the two socket buffers held, plus the chunk in hand.
    EXPECT_LT(reader->bytesRead.load(), wanted + 120 * s3get::kMiB);
    EXPECT_LE(reader->largestRead.load(), s3get::ObjectContent::kFirstBytes);
    EXPECT_EQ(content.reader, nullptr);
    EXPECT_EQ(reader.use_count(), 1);

    // The bytes that did arrive are the object's: the header, then byte 0 on.
    const std::string_view text(reinterpret_cast<const char*>(got.data()), have);
    const auto bodyAt = text.find("\r\n\r\n");
    ASSERT_NE(bodyAt, std::string_view::npos);
    EXPECT_NE(text.substr(0, bodyAt).find("Content-Length: " + std::to_string(size)), std::string_view::npos);
    const auto body = std::span<const uint8_t>(got).subspan(bodyAt + 4, have - bodyAt - 4);
    EXPECT_TRUE(std::equal(body.begin(), body.end(), s3get::pattern(0, body.size()).begin()));
}

// The status line is out when a chunk deep in the object fails to authenticate. The answer then stops short of its
// Content-Length and the connection closes: a failure to the client, never a short file that looks complete.
// A client that keeps its connection but takes nothing more (a paused player behind a mount, a stuck program) used to
// hold the session's worker for as long as it liked: the socket's send timeout never ended a blocking write.
TEST(S3GatewayGetStream, AClientThatStopsReadingLosesItsConnection) {
    const uint64_t size = uint64_t{1} << 40;   // 1 TiB
    const auto reader = std::make_shared<s3get::CountingReader>(size);
    auto content = s3get::contentOf(reader, 0, size);

    s3get::Pair pair;
    const std::atomic<bool> stop{false};
    auto served = s3get::serve(pair, content, stop, std::chrono::milliseconds(300));

    std::vector<uint8_t> got(s3get::kMiB);
    std::size_t have = 0;
    boost::system::error_code ec;
    while (have < got.size() && !ec) have += pair.client.read_some(boost::asio::buffer(got.data() + have, got.size() - have), ec);
    ASSERT_FALSE(ec) << ec.message();
    // ... and from here on the client reads nothing, with the connection open.

    ASSERT_EQ(served.wait_for(std::chrono::seconds(20)), std::future_status::ready) << "the session waited on a stalled client";
    const auto outcome = served.get();
    EXPECT_FALSE(outcome.complete);
    EXPECT_FALSE(outcome.failed) << outcome.error;
    EXPECT_LT(outcome.sent, size);
    EXPECT_LT(reader->bytesRead.load(), 120 * s3get::kMiB) << "what the two socket buffers held, plus the chunk in hand";
    EXPECT_EQ(content.reader, nullptr);
    EXPECT_EQ(reader.use_count(), 1);
}

TEST(S3GatewayGetStream, AnErrorWhileReadingCutsTheAnswerShort) {
    const uint64_t size = 4 * s3get::kMiB;
    const auto reader = std::make_shared<s3get::CountingReader>(size);
    auto content = s3get::contentOf(reader, 0, size);
    reader->failFrom = s3get::kMiB + 5;

    s3get::Pair pair;
    const std::atomic<bool> stop{false};
    auto served = s3get::serve(pair, content, stop);

    boost::beast::flat_buffer buffer;
    s3get::bhttp::response_parser<s3get::bhttp::vector_body<uint8_t>> parser;
    parser.body_limit(boost::none);
    boost::system::error_code ec;
    s3get::bhttp::read(pair.client, buffer, parser, ec);
    EXPECT_EQ(ec, s3get::bhttp::error::partial_message) << ec.message();
    EXPECT_FALSE(parser.is_done());
    EXPECT_EQ(parser.get()[s3get::bhttp::field::content_length], std::to_string(size));
    EXPECT_LE(parser.get().body().size(), *reader->failFrom);
    EXPECT_TRUE(parser.get().body() == s3get::pattern(0, parser.get().body().size()));

    const auto outcome = served.get();
    EXPECT_TRUE(outcome.failed);
    EXPECT_FALSE(outcome.complete);
    EXPECT_LT(outcome.sent, size);
    EXPECT_NE(outcome.error.find("chunk_auth_failed"), std::string::npos) << outcome.error;
    EXPECT_EQ(reader.use_count(), 1);
}

// A format that can only vouch for a file as a whole (the one older versions stored): the last bytes of a whole object
// wait for that verdict, so a client never holds every byte of an object that failed it. A range of it is served as
// the reader's own policy has it.
TEST(S3GatewayGetStream, AWholeObjectsLastBytesWaitForItsAuthentication) {
    const uint64_t size = s3get::kMiB + 777;
    const auto reader = std::make_shared<s3get::CountingReader>(size);
    reader->refuseWhole = true;

    auto ranged = s3get::contentOf(reader, 10, size - 20);
    EXPECT_EQ(ranged.bytes(), s3get::pattern(10, size - 20));

    const auto whole = s3get::contentOf(reader, 0, size);
    EXPECT_THROW((void)whole.bytes(), vh::storage::IntegrityError);

    auto content = s3get::contentOf(reader, 0, size);
    s3get::Pair pair;
    const std::atomic<bool> stop{false};
    auto served = s3get::serve(pair, content, stop);
    boost::beast::flat_buffer buffer;
    s3get::bhttp::response_parser<s3get::bhttp::vector_body<uint8_t>> parser;
    parser.body_limit(boost::none);
    boost::system::error_code ec;
    s3get::bhttp::read(pair.client, buffer, parser, ec);
    EXPECT_EQ(ec, s3get::bhttp::error::partial_message) << ec.message();
    EXPECT_LT(parser.get().body().size(), size);
    EXPECT_TRUE(served.get().failed);
}

TEST(S3GatewayGetStream, AStoppingSessionSendsNothingMore) {
    const uint64_t size = 64 * s3get::kMiB;
    const auto reader = std::make_shared<s3get::CountingReader>(size);
    auto content = s3get::contentOf(reader, 0, size);
    s3get::Pair pair;
    const std::atomic<bool> stop{true};
    const auto outcome = vh::protocols::s3::Session::sendStream(pair.server, s3get::headerFor(size), content, stop);
    EXPECT_FALSE(outcome.complete);
    EXPECT_EQ(outcome.sent, 0u);
    EXPECT_EQ(reader->bytesRead.load(), s3get::ObjectContent::kFirstBytes);   // what opening it read, no more
}

// A worker serves one connection for as long as it is open, and a viewer holds one through a whole ranged GET. With
// the two workers a small host's share gave the gateway, two viewers shut out every other request.
TEST(S3GatewayWorkers, TheGatewaysPoolHasAFloorOfItsOwn) {
    using M = vh::concurrency::ThreadPoolManager;
    EXPECT_EQ(M::s3WorkersFor(2), 16u) << "a host of up to five cores";
    EXPECT_EQ(M::s3WorkersFor(9), 16u) << "18 cores";
    EXPECT_EQ(M::s3WorkersFor(16), 16u);
    EXPECT_EQ(M::s3WorkersFor(40), 40u) << "a larger share is kept";
}

class S3GatewayGetDbTest : public vh::test::db::Suite {
protected:
    inline static uint32_t userId = 0;
    inline static uint32_t vaultId = 0;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_s3_gateway_get")) return;
        userId = vh::db::Transactions::exec("S3GatewayGetDbTest::seed", [](pqxx::work& txn) {
            return vh::test::s3gw::insertUser(txn, "s3_gateway_get_user", "s3-gateway-get@vaulthalla.test");
        });
        vaultId = vh::db::Transactions::exec("S3GatewayGetDbTest::vault", [](pqxx::work& txn) {
            const auto id = txn.exec("INSERT INTO vault (type, name, owner_id, mount_point, description, uid) "
                                     "VALUES ('local', 'S3 Gateway Films', $1, 's3_gateway_get', '', gen_random_uuid()) "
                                     "RETURNING id", pqxx::params{userId}).one_field_ref().as<uint32_t>();
            txn.exec("WITH ins AS (INSERT INTO sync (vault_id, interval) VALUES ($1, 300) RETURNING id) "
                     "INSERT INTO fsync (sync_id, conflict_policy) SELECT id, 'keep_both' FROM ins", pqxx::params{id});
            return id;
        });
        vh::runtime::Deps::get().storageManager->initStorageEngines();
    }

    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        vh::db::Transactions::exec("S3GatewayGetDbTest::clear", [](pqxx::work& txn) {
            txn.exec("DELETE FROM s3_gateway_bucket");
            txn.exec("DELETE FROM s3_gateway_credentials");
            txn.exec("DELETE FROM s3_gateway_object");
        });
        vh::runtime::Deps::get().storageManager->initStorageEngines();
        admin = vh::identities::manager().userByName("admin");
        ASSERT_TRUE(admin);
        bucketName = "films-" + std::to_string(vaultId);
        vh::db::query::s3::Gateway::bindBucket({.vault_id = vaultId, .bucket_name = bucketName, .api_exclusive = true,
                                                .mode = "local", .created_by = admin->id});
        secret = vh::protocols::s3::CredentialManager{}.createCredential({
            .created_by = admin->id,
            .principal_user_id = admin->id,
            .name = "films-" + vh::test::s3gw::uniqueSuffix("reader"),
            .scope_mode = "vault_allowlist",
            .description = std::nullopt,
            .expires_at = std::nullopt,
            .vault_scopes = {{.credential_id = 0, .vault_id = vaultId, .can_list = true, .can_read = true,
                              .can_write = false, .can_delete = false, .can_admin = false}}
        });
    }

    // A signed GET of `key`, as a client sends it.
    [[nodiscard]] s3get::Router::Request get(const std::string& key, const std::string& range = {},
                                             const std::string& ifNoneMatch = {}, const std::string& ifMatch = {}) const {
        s3get::Router::Request request{s3get::bhttp::verb::get, "/" + bucketName + "/" + key, 11};
        request.set(s3get::bhttp::field::host, "127.0.0.1:39000");
        if (!range.empty()) request.set(s3get::bhttp::field::range, range);
        if (!ifNoneMatch.empty()) request.set(s3get::bhttp::field::if_none_match, ifNoneMatch);
        if (!ifMatch.empty()) request.set(s3get::bhttp::field::if_match, ifMatch);
        vh::test::s3gw::signRequest(request, secret.credential.access_key, secret.secret_access_key);
        return request;
    }

    // Stores `bytes` as `key` (as the vault's admin) and returns the object's state.
    [[nodiscard]] vh::db::query::s3::ObjectState store(const std::string& key, const std::vector<uint8_t>& bytes) const {
        const vh::protocols::s3::ObjectStore objects;
        vh::protocols::s3::PutObjectOptions options;
        options.content_type = "video/x-matroska";
        options.content_type_explicit = true;
        options.metadata = {{"mtime", "1766500000.5"}};
        return objects.putObject(objects.resolveBucket(bucketName, admin), key, bytes, options);
    }

    std::shared_ptr<vh::rbac::identities::User> admin;
    std::string bucketName;
    vh::protocols::s3::GatewaySecret secret;
};

// Whole, closed, open-ended and suffix ranges: the headers a client had before, and a body that is not in the answer
// but behind a reader, of which only the leading chunk has been read.
TEST_F(S3GatewayGetDbTest, AnswersWithAReaderForWholeObjectsAndRanges) {
    const uint64_t size = 700'001;
    const auto whole = s3get::pattern(5, size);
    const auto state = store("films/long.mkv", whole);
    const s3get::Router router;

    auto answer = router.answer(get("films/long.mkv"));
    EXPECT_EQ(answer.response.result(), s3get::bhttp::status::ok) << answer.response.body();
    EXPECT_TRUE(answer.response.body().empty());
    EXPECT_EQ(answer.response[s3get::bhttp::field::content_length], std::to_string(size));
    EXPECT_EQ(answer.response[s3get::bhttp::field::etag], state.etag);
    EXPECT_EQ(answer.response[s3get::bhttp::field::content_type], "video/x-matroska");
    EXPECT_EQ(answer.response["x-amz-meta-mtime"], "1766500000.5");
    EXPECT_FALSE(answer.response[s3get::bhttp::field::last_modified].empty());
    EXPECT_FALSE(answer.response["x-amz-request-id"].empty());
    EXPECT_TRUE(answer.response[s3get::bhttp::field::content_range].empty());
    ASSERT_TRUE(answer.stream);
    EXPECT_FALSE(answer.stream->finish) << "nothing is read from a bucket here, so the budget is settled already";
    EXPECT_EQ(answer.stream->content.length, size);
    EXPECT_EQ(answer.stream->content.first.size(), s3get::ObjectContent::kFirstBytes);
    EXPECT_FALSE(answer.stream->content.reads_upstream);
    EXPECT_EQ(answer.stream->content.bytes(), whole);

    struct Case {
        std::string range;
        uint64_t first;
        uint64_t last;
    };
    for (const auto& c : {Case{"bytes=0-0", 0, 0}, Case{"bytes=100-299999", 100, 299'999},
                          Case{"bytes=300000-", 300'000, size - 1}, Case{"bytes=-1000", size - 1000, size - 1},
                          Case{"bytes=699000-99999999", 699'000, size - 1}, Case{"bytes=0-", 0, size - 1}}) {
        SCOPED_TRACE(c.range);
        auto ranged = router.answer(get("films/long.mkv", c.range));
        EXPECT_EQ(ranged.response.result(), s3get::bhttp::status::partial_content) << ranged.response.body();
        EXPECT_EQ(ranged.response[s3get::bhttp::field::content_range],
                  "bytes " + std::to_string(c.first) + "-" + std::to_string(c.last) + "/" + std::to_string(size));
        EXPECT_EQ(ranged.response[s3get::bhttp::field::content_length], std::to_string(c.last - c.first + 1));
        EXPECT_EQ(ranged.response[s3get::bhttp::field::etag], state.etag);
        EXPECT_TRUE(ranged.response.body().empty());
        ASSERT_TRUE(ranged.stream);
        EXPECT_LE(ranged.stream->content.first.size(), s3get::ObjectContent::kFirstBytes);
        const auto bytes = ranged.stream->content.bytes();
        ASSERT_EQ(bytes.size(), c.last - c.first + 1);
        EXPECT_TRUE(std::equal(bytes.begin(), bytes.end(), whole.begin() + static_cast<std::ptrdiff_t>(c.first)));

        // route() is the same answer with the body read into it.
        const auto buffered = router.route(get("films/long.mkv", c.range));
        EXPECT_EQ(buffered.result(), s3get::bhttp::status::partial_content);
        EXPECT_EQ(buffered.body().size(), bytes.size());
        EXPECT_TRUE(std::equal(bytes.begin(), bytes.end(), buffered.body().begin(),
                               [](const uint8_t a, const char b) { return a == static_cast<uint8_t>(b); }));
    }

    const auto unsatisfiable = router.answer(get("films/long.mkv", "bytes=800000-"));
    EXPECT_EQ(unsatisfiable.response.result(), s3get::bhttp::status::range_not_satisfiable);
    EXPECT_NE(unsatisfiable.response.body().find("<Code>InvalidRange</Code>"), std::string::npos);
    EXPECT_FALSE(unsatisfiable.stream);

    const auto several = router.answer(get("films/long.mkv", "bytes=0-9,20-29"));
    EXPECT_EQ(several.response.result(), s3get::bhttp::status::not_implemented);
    EXPECT_FALSE(several.stream);

    const auto unchanged = router.answer(get("films/long.mkv", {}, state.etag));
    EXPECT_EQ(unchanged.response.result(), s3get::bhttp::status::not_modified);
    EXPECT_FALSE(unchanged.stream);

    const auto otherVersion = router.answer(get("films/long.mkv", "bytes=0-9", {}, "\"another-etag\""));
    EXPECT_EQ(otherVersion.response.result(), s3get::bhttp::status::precondition_failed);
    EXPECT_FALSE(otherVersion.stream);

    // A key that is not there: what a scoped credential was told before (AccessDenied; an unscoped caller NoSuchKey).
    const auto missing = router.answer(get("films/none.mkv"));
    EXPECT_EQ(missing.response.result(), s3get::bhttp::status::forbidden);
    EXPECT_NE(missing.response.body().find("<Code>AccessDenied</Code>"), std::string::npos);
    EXPECT_FALSE(missing.stream);
    const vh::protocols::s3::ObjectStore objects;
    try {
        (void)objects.getObject(objects.resolveBucket(bucketName, admin), "films/none.mkv");
        ADD_FAILURE() << "a missing key was read";
    } catch (const vh::protocols::s3::S3Error& e) {
        EXPECT_EQ(e.code, "NoSuchKey");
    }
}

TEST_F(S3GatewayGetDbTest, AnObjectOfNoBytesHasNoStream) {
    (void)store("films/empty.nfo", {});
    const s3get::Router router;

    const auto empty = router.answer(get("films/empty.nfo"));
    EXPECT_EQ(empty.response.result(), s3get::bhttp::status::ok) << empty.response.body();
    EXPECT_EQ(empty.response[s3get::bhttp::field::content_length], "0");
    EXPECT_FALSE(empty.stream);

    const auto ranged = router.answer(get("films/empty.nfo", "bytes=0-9"));
    EXPECT_EQ(ranged.response.result(), s3get::bhttp::status::range_not_satisfiable);

    // A small object is all in its leading bytes: read and checked before the answer is decided.
    const auto small = s3get::pattern(9, 1234);
    (void)store("films/poster.jpg", small);
    auto poster = router.answer(get("films/poster.jpg"));
    ASSERT_TRUE(poster.stream);
    EXPECT_EQ(poster.stream->content.first, small);
    EXPECT_EQ(poster.response[s3get::bhttp::field::content_length], "1234");
}

// A sealed file is authenticated chunk by chunk. Damage inside the leading bytes is found before the answer starts and
// is an error status; damage further in is found when the stream gets there, and cuts it short.
TEST_F(S3GatewayGetDbTest, ADamagedObjectIsRefusedOrCutShortNeverServed) {
    const uint64_t size = 700'001;
    const auto whole = s3get::pattern(77, size);
    (void)store("films/deep.mkv", whole);
    (void)store("films/early.mkv", whole);
    const s3get::Router router;

    const auto flip = [&](const std::string& key, const std::streamoff at) {
        const auto file = vh::db::query::fs::File::getFileByPath(vaultId, std::filesystem::path("/") / key);
        ASSERT_TRUE(file);
        ASSERT_GT(std::filesystem::file_size(file->backing_path), static_cast<uintmax_t>(at));
        std::fstream io(file->backing_path, std::ios::in | std::ios::out | std::ios::binary);
        io.seekg(at);
        char byte = 0;
        io.read(&byte, 1);
        byte = static_cast<char>(byte ^ 0x40);
        io.seekp(at);
        io.write(&byte, 1);
        ASSERT_TRUE(io.good());
    };
    // The sealed file: a 120-byte header, then chunks of 64 KiB each followed by a 16-byte tag.
    constexpr std::streamoff kHeader = 120, kSealedChunk = 65'536 + 16;

    flip("films/deep.mkv", kHeader + 6 * kSealedChunk + 1000);   // plaintext near 394 KiB, past the leading bytes
    auto before = router.answer(get("films/deep.mkv", "bytes=0-199999"));
    ASSERT_TRUE(before.stream) << before.response.body();
    EXPECT_EQ(before.stream->content.bytes(), s3get::pattern(77, 200'000));

    auto deep = router.answer(get("films/deep.mkv"));
    EXPECT_EQ(deep.response.result(), s3get::bhttp::status::ok) << deep.response.body();
    ASSERT_TRUE(deep.stream);
    EXPECT_THROW((void)deep.stream->content.bytes(), vh::storage::IntegrityError);
    // Read whole before it is answered, the same failure is still an error status.
    const auto buffered = router.route(get("films/deep.mkv"));
    EXPECT_EQ(buffered.result(), s3get::bhttp::status::internal_server_error);
    EXPECT_NE(buffered.body().find("<Code>InternalError</Code>"), std::string::npos);

    flip("films/early.mkv", kHeader + 1000);
    const auto early = router.answer(get("films/early.mkv"));
    EXPECT_EQ(early.response.result(), s3get::bhttp::status::internal_server_error) << early.response.body();
    EXPECT_FALSE(early.stream);
}

// The same checks as before for a caller without the right: nothing of the object, not even that it exists.
TEST_F(S3GatewayGetDbTest, ACredentialWithoutReadGetsNoStream) {
    (void)store("films/private.mkv", s3get::pattern(1, 300'000));
    const auto listOnly = vh::protocols::s3::CredentialManager{}.createCredential({
        .created_by = admin->id,
        .principal_user_id = admin->id,
        .name = "films-" + vh::test::s3gw::uniqueSuffix("list-only"),
        .scope_mode = "vault_allowlist",
        .description = std::nullopt,
        .expires_at = std::nullopt,
        .vault_scopes = {{.credential_id = 0, .vault_id = vaultId, .can_list = true, .can_read = false,
                          .can_write = false, .can_delete = false, .can_admin = false}}
    });
    for (const std::string key : {"films/private.mkv", "films/none.mkv"}) {
        s3get::Router::Request request{s3get::bhttp::verb::get, "/" + bucketName + "/" + key, 11};
        request.set(s3get::bhttp::field::host, "127.0.0.1:39000");
        vh::test::s3gw::signRequest(request, listOnly.credential.access_key, listOnly.secret_access_key);
        const auto answer = s3get::Router{}.answer(std::move(request));
        EXPECT_EQ(answer.response.result(), s3get::bhttp::status::forbidden) << key << ": " << answer.response.body();
        EXPECT_FALSE(answer.stream);
    }
}

// A player asks every few megabytes. The key's "last used" is written once a minute, not once a request.
// A whole session over its socket, as the gateway runs one: two requests on one kept connection, each answered with
// the object's bytes, then nothing from the client, and the session ends by itself and gives its worker back.
TEST_F(S3GatewayGetDbTest, ASessionStreamsOverAKeptConnectionAndEndsAnIdleOne) {
    const uint64_t size = 900'000;
    const auto whole = s3get::pattern(11, size);
    (void)store("films/session.mkv", whole);

    s3get::Pair pair;
    const auto session = std::make_shared<vh::protocols::s3::Session>(std::move(pair.server), std::chrono::milliseconds(500));
    auto ran = std::async(std::launch::async, [session] { session->run(); });

    boost::beast::flat_buffer buffer;
    const auto ask = [&](const std::string& range) {
        auto request = get("films/session.mkv", range);
        request.keep_alive(true);
        s3get::bhttp::write(pair.client, request);
        s3get::bhttp::response_parser<s3get::bhttp::string_body> parser;
        parser.body_limit(boost::none);
        s3get::bhttp::read(pair.client, buffer, parser);
        return parser.release();
    };

    const auto all = ask({});
    EXPECT_EQ(all.result(), s3get::bhttp::status::ok) << all.body().substr(0, 300);
    ASSERT_EQ(all.body().size(), size);
    EXPECT_TRUE(std::equal(all.body().begin(), all.body().end(), whole.begin(),
                           [](const char a, const uint8_t b) { return static_cast<uint8_t>(a) == b; }));

    const auto part = ask("bytes=300000-799999");
    EXPECT_EQ(part.result(), s3get::bhttp::status::partial_content) << part.body().substr(0, 300);
    EXPECT_EQ(part[s3get::bhttp::field::content_range], "bytes 300000-799999/900000");
    ASSERT_EQ(part.body().size(), 500'000u);
    EXPECT_TRUE(std::equal(part.body().begin(), part.body().end(), whole.begin() + 300'000,
                           [](const char a, const uint8_t b) { return static_cast<uint8_t>(a) == b; }));

    // The client now keeps the connection and says nothing.
    ASSERT_EQ(ran.wait_for(std::chrono::seconds(20)), std::future_status::ready) << "an idle connection held its worker";
    std::array<char, 8> in{};
    boost::system::error_code ec;
    EXPECT_EQ(pair.client.read_some(boost::asio::buffer(in), ec), 0u);
    EXPECT_EQ(ec, boost::asio::error::eof) << ec.message();
}

// Refused by its announced length, before a byte of it takes what stays free for the database.
TEST_F(S3GatewayGetDbTest, ABodyTheDiskHasNoRoomForIsRefusedBeforeItIsStored) {
    const auto before = vh::storage::disk::setSpaceForTesting([] {
        return std::filesystem::space_info{.capacity = 1000ULL << 30, .free = 6ULL << 30, .available = 6ULL << 30};
    });
    EXPECT_TRUE(vh::storage::disk::fitsStaged(1ULL << 30));
    EXPECT_FALSE(vh::storage::disk::fitsStaged(4ULL << 30));
    s3get::Pair pair;
    const auto session = std::make_shared<vh::protocols::s3::Session>(std::move(pair.server), std::chrono::milliseconds(500));
    auto ran = std::async(std::launch::async, [session] { session->run(); });
    const std::string head = "PUT /" + bucketName + "/huge.bin HTTP/1.1\r\nHost: 127.0.0.1:39000\r\nContent-Length: 4294967296\r\n\r\n";
    boost::asio::write(pair.client, boost::asio::buffer(head));
    boost::beast::flat_buffer buffer;
    s3get::bhttp::response<s3get::bhttp::string_body> answer;
    s3get::bhttp::read(pair.client, buffer, answer);
    EXPECT_EQ(answer.result(), s3get::bhttp::status::insufficient_storage) << answer.body();
    EXPECT_NE(answer.body().find("InsufficientStorage"), std::string::npos) << answer.body();
    ASSERT_EQ(ran.wait_for(std::chrono::seconds(20)), std::future_status::ready);
    vh::storage::disk::setSpaceForTesting(before);
}

TEST_F(S3GatewayGetDbTest, AKeysLastUseIsWrittenOnceAMinuteNotOnceARequest) {
    (void)store("films/short.mkv", s3get::pattern(3, 2000));
    const s3get::Router router;
    const auto row = [&] {
        return vh::db::Transactions::exec("S3GatewayGetDbTest::credentialRow", [&](pqxx::work& txn) {
            const auto r = txn.exec("SELECT xmin::text, (last_used_at IS NOT NULL) FROM s3_gateway_credentials WHERE id = $1",
                                    pqxx::params{secret.credential.id}).one_row();
            return std::pair{r[0].as<std::string>(), r[1].as<bool>()};
        });
    };
    EXPECT_FALSE(row().second);

    EXPECT_EQ(router.route(get("films/short.mkv", "bytes=0-9")).result(), s3get::bhttp::status::partial_content);
    const auto first = row();
    EXPECT_TRUE(first.second);
    for (int i = 0; i < 5; ++i)
        EXPECT_EQ(router.route(get("films/short.mkv", "bytes=10-19")).result(), s3get::bhttp::status::partial_content);
    EXPECT_EQ(row().first, first.first) << "the row was rewritten within the minute";

    // Older than a minute: written again.
    vh::db::Transactions::exec("S3GatewayGetDbTest::age", [&](pqxx::work& txn) {
        txn.exec("UPDATE s3_gateway_credentials SET last_used_at = NOW() - INTERVAL '2 minutes' WHERE id = $1",
                 pqxx::params{secret.credential.id});
    });
    const auto aged = row();
    EXPECT_EQ(router.route(get("films/short.mkv", "bytes=0-9")).result(), s3get::bhttp::status::partial_content);
    EXPECT_NE(row().first, aged.first);
}
