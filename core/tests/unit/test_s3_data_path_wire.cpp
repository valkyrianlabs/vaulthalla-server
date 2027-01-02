// What the vault data path actually puts on the wire, DB-free: the real storage::s3::Controller and real libcurl
// against a capture server on 127.0.0.1, one request per operation that signs through curl::buildAuthorizationHeader
// (object PUT from a buffer and from a file, conditional PUT, GET to a buffer and to a file, streamed GET with a range,
// HEAD, both copy-in-place metadata updates, DELETE, ListObjectsV2 pages, multipart initiate/part/complete/abort, the
// ListBuckets credential probe, the bucket-empty check).
//
// For every captured request:
//  - vl-sigv4's verifier accepts it at its own x-amz-date (signature, payload hash for the operations that sign the
//    body, signed headers present, the credential-scope date equal to x-amz-date's date);
//  - the retired data-path signer (curl::buildAuthorizationTrace) given the same headers, path, query and date
//    computes the same Authorization: what the old code would have sent at that instant.
//
// VH_S3_WIRE_DUMP=<file> also writes every captured request (request line, header lines in order, body) with the
// time-dependent parts masked (x-amz-date, the scope date, the signature, the capture port), so two builds can be
// compared byte for byte (the vl-sigv4 data-path migration was checked that way against the code before it).

#include "../helpers/aws_sessions.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/remote_of.hpp"
#include "ops/Vaults.hpp"
#include "recovery/usage/Ledger.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "storage/s3/TransferObserver.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "storage/upstream/Guard.hpp"
#include "vault/model/APIKey.hpp"

#include <gtest/gtest.h>
#include <vl/sigv4/canonical.hpp>
#include <vl/sigv4/verifier.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace s3wire {

namespace s3 = vh::storage::s3;
namespace legacy = vh::storage::s3::curl;
namespace vlsig = vl::sigv4;

struct Captured {
    std::string method;
    std::string target;
    std::vector<std::pair<std::string, std::string>> headers;   // as sent: name case kept, value after ": " verbatim
    std::string body;

    [[nodiscard]] std::optional<std::string> header(const std::string& name) const {
        for (const auto& [k, v] : headers)
            if (vlsig::toLower(k) == name) return v;
        return std::nullopt;
    }
};

// An HTTP/1.1 server that records what it receives and answers like S3 would. A connection serves requests until an
// answer says "Connection: close"; hangUpOn(n) closes the next n connections as soon as they are made.
class CaptureServer {
public:
    using Responder = std::function<std::string(const Captured&)>;

    explicit CaptureServer(Responder responder) : responder_(std::move(responder)) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) throw std::runtime_error("capture server: socket failed");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || ::listen(fd_, 8) != 0) {
            ::close(fd_);
            throw std::runtime_error("capture server: bind/listen failed");
        }
        socklen_t len = sizeof addr;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        thread_ = std::thread([this] { run(); });
    }

    ~CaptureServer() {
        stop_ = true;
        thread_.join();
        for (auto& connection : connections_) connection.join();
        ::close(fd_);
    }

    CaptureServer(const CaptureServer&) = delete;
    CaptureServer& operator=(const CaptureServer&) = delete;

    [[nodiscard]] unsigned short port() const { return port_; }

    [[nodiscard]] std::vector<Captured> take() {
        std::scoped_lock lock(mutex_);
        return std::exchange(requests_, {});
    }

    void hangUpOn(const int connections) { hangUps_ = connections; }
    [[nodiscard]] int accepted() const { return accepted_; }   // connections, the ones hung up on included

private:
    void run() {
        while (!stop_) {
            pollfd p{.fd = fd_, .events = POLLIN, .revents = 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            const int conn = ::accept(fd_, nullptr, nullptr);
            if (conn < 0) continue;
            ++accepted_;
            if (hangUps_ > 0) {
                --hangUps_;
                ::close(conn);
                continue;
            }
            timeval timeout{.tv_sec = 5, .tv_usec = 0};
            ::setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
#ifdef SO_NOSIGPIPE
            const int one = 1;
            ::setsockopt(conn, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
            connections_.emplace_back([this, conn] {
                while (serve(conn)) {}
                ::close(conn);
            });
        }
    }

    static void sendAll(const int conn, const std::string& data) {
#ifdef MSG_NOSIGNAL
        constexpr int flags = MSG_NOSIGNAL;
#else
        constexpr int flags = 0;
#endif
        std::size_t off = 0;
        while (off < data.size()) {
            const auto n = ::send(conn, data.data() + off, data.size() - off, flags);
            if (n <= 0) return;
            off += static_cast<std::size_t>(n);
        }
    }

    // One request; false when the connection is over.
    bool serve(const int conn) {
        std::string in;
        char buf[4096];
        std::size_t headEnd = std::string::npos;
        while ((headEnd = in.find("\r\n\r\n")) == std::string::npos) {
            const auto n = ::recv(conn, buf, sizeof buf, 0);
            if (n <= 0) return false;
            in.append(buf, static_cast<std::size_t>(n));
        }
        Captured req;
        const auto head = in.substr(0, headEnd);
        std::size_t lineStart = 0;
        bool first = true;
        while (lineStart <= head.size()) {
            const auto lineEnd = std::min(head.find("\r\n", lineStart), head.size());
            const auto line = head.substr(lineStart, lineEnd - lineStart);
            if (first) {
                const auto sp1 = line.find(' ');
                const auto sp2 = line.find(' ', sp1 + 1);
                req.method = line.substr(0, sp1);
                req.target = line.substr(sp1 + 1, sp2 - sp1 - 1);
                first = false;
            } else if (const auto colon = line.find(':'); colon != std::string::npos) {
                auto value = line.substr(colon + 1);
                if (value.starts_with(' ')) value.erase(0, 1);   // curl writes "name: value"
                req.headers.emplace_back(line.substr(0, colon), std::move(value));
            }
            lineStart = lineEnd + 2;
        }
        if (const auto expect = req.header("expect"); expect && vlsig::toLower(*expect) == "100-continue")
            sendAll(conn, "HTTP/1.1 100 Continue\r\n\r\n");
        std::size_t length = 0;
        if (const auto cl = req.header("content-length")) length = std::stoull(*cl);
        req.body = in.substr(headEnd + 4);
        while (req.body.size() < length) {
            const auto n = ::recv(conn, buf, sizeof buf, 0);
            if (n <= 0) break;
            req.body.append(buf, static_cast<std::size_t>(n));
        }
        const auto response = responder_(req);
        {
            std::scoped_lock lock(mutex_);
            requests_.push_back(std::move(req));
        }
        sendAll(conn, response);
        return response.find("\r\nConnection: close\r\n") == std::string::npos;
    }

    Responder responder_;
    int fd_ = -1;
    unsigned short port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> hangUps_{0};
    std::atomic<int> accepted_{0};
    std::vector<std::thread> connections_;   // only the accept thread adds to it
    std::thread thread_;
    std::mutex mutex_;
    std::vector<Captured> requests_;
};

std::string httpResponse(const int status, const std::string& reason, const std::string& body,
                         const std::vector<std::string>& extraHeaders = {}, const bool head = false) {
    std::string out = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\n";
    for (const auto& h : extraHeaders) out += h + "\r\n";
    out += "Content-Length: " + std::to_string(head ? 0 : body.size()) + "\r\nConnection: close\r\n\r\n";
    if (!head) out += body;
    return out;
}

// What S3 answers, by request shape.
std::string answerLikeS3(const Captured& r) {
    const auto& t = r.target;
    if (r.method == "HEAD")
        return httpResponse(200, "OK", "", {"ETag: \"head-etag\"", "x-amz-meta-vh-iv: aXY="}, true);
    if (r.method == "POST" && t.ends_with("?uploads"))
        return httpResponse(200, "OK", "<InitiateMultipartUploadResult><UploadId>up%2Bload</UploadId>"
                                       "</InitiateMultipartUploadResult>");
    if (r.method == "POST")
        return httpResponse(200, "OK",
                            "<CompleteMultipartUploadResult><ETag>\"mp-3\"</ETag></CompleteMultipartUploadResult>",
                            {"ETag: \"mp-3\""});
    if (r.method == "PUT") return httpResponse(200, "OK", "", {"ETag: \"put-etag\""});
    if (r.method == "DELETE") return httpResponse(204, "No Content", "");
    if (t.find("list-type=2") != std::string::npos)
        return httpResponse(200, "OK", "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>");
    if (t == "/") return httpResponse(200, "OK", "<ListAllMyBucketsResult></ListAllMyBucketsResult>");
    if (r.header("range")) return httpResponse(206, "Partial Content", "bcd", {"Content-Range: bytes 1-3/5"});
    return httpResponse(200, "OK", "abcde");
}

std::vector<uint8_t> bytesOf(const std::string& s) { return {s.begin(), s.end()}; }

class S3DataPathWire : public ::testing::Test {
protected:
    CaptureServer server{answerLikeS3};
    std::shared_ptr<vh::vault::model::APIKey> key = std::make_shared<vh::vault::model::APIKey>(
        7, "wire-unit", vh::vault::model::S3Provider::AWS, "AKIAWIREUNIT00000000",
        "wire/unit+secret=0000000000000000000000", "us-east-2", "http://127.0.0.1:" + std::to_string(server.port()));
    s3::Controller controller{key, "vh-wire-bucket"};
    std::filesystem::path scratch;

    void SetUp() override {
        vh::storage::upstream::guard::setForTesting({});
        scratch = std::filesystem::temp_directory_path() / ("vh-s3-wire-" + std::to_string(::getpid()));
        std::filesystem::create_directories(scratch);
    }

    void TearDown() override {
        std::filesystem::remove_all(scratch);
        // setForTesting overrides the protection set for the whole process, and reload() then keeps the override:
        // a later suite in the same shard (UpstreamValidationTest) could not protect a bucket any more.
        vh::storage::upstream::guard::clearForTesting();
    }

    [[nodiscard]] std::string port() const { return std::to_string(server.port()); }

    // The request one operation sent, after checking it is exactly one.
    Captured only(const char* op) {
        auto got = server.take();
        EXPECT_EQ(got.size(), 1u) << op;
        if (got.empty()) return {};
        return got.front();
    }

    // Every data-path operation once, with the requests each one sent.
    std::vector<std::pair<std::string, std::vector<Captured>>> everyOperation(const s3::Controller& controller) {
        std::vector<std::pair<std::string, std::vector<Captured>>> sent;
        const auto record = [&](const std::string& op, const std::function<void()>& call) {
            call();
            sent.emplace_back(op, server.take());
        };

        s3::RequestOptions options;
        options.metadata = {{"vh-encrypted", "true"}, {"vh-iv", "aXYtYmFzZTY0Kz0="}, {"vh-key-version", "3"},
                            {"content-hash", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}};
        options.system_headers = {{"X-Amz-Storage-Class", "STANDARD_IA"}};
        const std::string object = "dir/a b+c=d.txt";

        record("PutObject (buffer, conditional)", [&] {
            controller.uploadBufferWithMetadataConditional(object, bytesOf("ciphertext"), options,
                                                           std::string("\"put-etag\""), std::nullopt);
        });
        record("PutObject (buffer, if-none-match)", [&] {
            controller.uploadBufferWithMetadataConditional(".vaulthalla/index-v1.json", bytesOf("{}"), s3::RequestOptions{},
                                                           std::nullopt, std::string("*"));
        });
        const auto file = scratch / "upload.bin";
        std::ofstream(file, std::ios::binary) << "file body";
        record("PutObject (file)", [&] { controller.uploadObjectWithMetadata(object, file, options); });
        record("GetObject (buffer)", [&] {
            std::vector<uint8_t> out;
            controller.downloadToBuffer(object, out);
            EXPECT_EQ(out, bytesOf("abcde"));
        });
        record("GetObject (file)", [&] { controller.downloadObject(object, scratch / "download.bin"); });
        record("GetObject (stream, range, if-match)", [&] {
            s3::GetObjectOptions get;
            get.range = std::make_pair<uint64_t, uint64_t>(1, 3);
            get.if_match = "\"put-etag\"";
            std::string body;
            (void)controller.streamObject(object, get,
                                          [&](const std::span<const uint8_t> b) { body.append(b.begin(), b.end()); });
            EXPECT_EQ(body, "bcd");
        });
        record("HeadObject", [&] { EXPECT_TRUE(controller.getHeadObject(object)); });
        record("CopyObject (content hash)", [&] { controller.setObjectContentHash(object, "abc123", options); });
        record("CopyObject (encryption metadata)", [&] {
            controller.setObjectEncryptionMetadata(object, "aXY=", 4, options);
        });
        record("DeleteObject", [&] { controller.deleteObject(object); });
        record("ListObjectsV2 page", [&] {
            (void)controller.listObjectKeysPage("1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J+wm36Hy4vbOwM=", 1000);
        });
        record("CreateMultipartUpload",
               [&] { EXPECT_EQ(controller.initiateMultipartUpload(object, options), "up%2Bload"); });
        record("UploadPart", [&] {
            std::string etag;
            controller.uploadPart(object, "up%2Bload", 2, "part two", etag);
            EXPECT_EQ(etag, "\"put-etag\"");
        });
        record("CompleteMultipartUpload", [&] {
            controller.completeMultipartUpload(object, "up%2Bload", {"\"e1\"", "\"e2\""});
        });
        record("AbortMultipartUpload", [&] { controller.abortMultipartUpload(object, "up%2Bload"); });
        record("Multipart driver (buffer)", [&] {
            controller.uploadLargeObject("big.bin", bytesOf("0123456789"), 4, options);
        });
        record("ListBuckets probe", [&] { EXPECT_TRUE(controller.validateAPICredentials().ok); });
        record("Bucket empty check", [&] { EXPECT_TRUE(controller.isBucketEmpty()); });
        return sent;
    }
};

std::string maskPort(std::string text, const std::string& port) {
    const auto replaceAll = [&](const std::string& from, const std::string& to) {
        for (std::size_t at = 0; (at = text.find(from, at)) != std::string::npos; at += to.size())
            text.replace(at, from.size(), to);
    };
    replaceAll(port, "<PORT>");
    return text;
}

// The masked form of a request (time-dependent parts and the capture port replaced) for VH_S3_WIRE_DUMP.
std::string masked(const std::string& op, const Captured& r, const std::string& port) {
    std::string out = "### " + op + "\n" + r.method + " " + maskPort(r.target, port) + "\n";
    for (const auto& [name, value] : r.headers) {
        std::string v = value;
        if (vlsig::toLower(name) == "x-amz-date") v = "<AMZDATE>";
        if (vlsig::toLower(name) == "authorization") {
            const auto cred = v.find("Credential=");
            const auto slash = v.find('/', cred);
            if (slash != std::string::npos) v.replace(slash + 1, 8, "<DATE>");
            if (const auto sig = v.find("Signature="); sig != std::string::npos) v = v.substr(0, sig + 10) + "<SIG>";
        }
        out += name + ": " + maskPort(v, port) + "\n";
    }
    out += "<body " + std::to_string(r.body.size()) + " bytes>\n" + r.body + "\n";
    return out;
}

void dump(const std::string& text) {
    const char* target = std::getenv("VH_S3_WIRE_DUMP");
    if (!target || !*target) return;
    std::ofstream(target, std::ios::binary | std::ios::app) << text;
}

// The checks every captured data-path request must pass (file comment).
void expectSignedLikeBefore(const std::string& op, const Captured& r, const vh::vault::model::APIKey& key) {
    SCOPED_TRACE(op + ": " + r.method + " " + r.target);
    const auto amzDate = r.header("x-amz-date");
    const auto authorization = r.header("authorization");
    const auto payloadHash = r.header("x-amz-content-sha256");
    ASSERT_TRUE(amzDate && authorization && payloadHash);
    const auto signedAt = vlsig::parseAmzDate(*amzDate);
    ASSERT_TRUE(signedAt) << *amzDate;

    vlsig::VerificationInput input{.method = r.method, .target = r.target, .host = {},
                                   .headers = vlsig::HeaderList(r.headers.begin(), r.headers.end()), .body = r.body};
    const auto verified = vlsig::verify(input, key.secret_access_key, *signedAt);
    EXPECT_TRUE(verified.ok()) << vlsig::errorCodeName(verified.code) << ": " << verified.message;
    const auto scope = "/" + amzDate->substr(0, 8) + "/" + key.region + "/s3/aws4_request";
    EXPECT_NE(authorization->find(scope), std::string::npos) << *authorization;

    // The retired signer over the same signed headers (values verbatim), path, query and date.
    const auto signedPos = authorization->find("SignedHeaders=") + 14;
    const auto signedNames = authorization->substr(signedPos, authorization->find(',', signedPos) - signedPos);
    std::map<std::string, std::string> signedHeaders;
    std::size_t start = 0;
    while (start <= signedNames.size()) {
        const auto end = std::min(signedNames.find(';', start), signedNames.size());
        const auto name = signedNames.substr(start, end - start);
        const auto value = r.header(name);
        EXPECT_TRUE(value) << "signed header " << name << " was not sent";
        signedHeaders[name] = value.value_or("");
        start = end + 1;
    }
    const auto apiKey = std::make_shared<vh::vault::model::APIKey>(key);
    const auto old = legacy::buildAuthorizationTrace(apiKey, r.method, r.target, signedHeaders, *payloadHash, "",
                                                     amzDate->substr(0, 8));
    EXPECT_EQ(*authorization, old.authorization);
}

}

using s3wire::S3DataPathWire;

TEST_F(S3DataPathWire, EveryDataPathRequestIsSignedAsBeforeAndVerifies) {
    using namespace s3wire;
    const auto sent = everyOperation(controller);

    std::size_t requests = 0;
    for (const auto& [op, captured] : sent) {
        EXPECT_FALSE(captured.empty()) << op << " sent nothing";
        for (const auto& r : captured) {
            ++requests;
            expectSignedLikeBefore(op, r, *key);
            dump(masked(op, r, port()));
        }
    }
    EXPECT_EQ(requests, 22u);   // 17 single requests + the driver's initiate, 3 parts and complete
}

// A Roles Anywhere key signs every one of the same requests with the session's own key and sends the session token as a
// signed header.
TEST_F(S3DataPathWire, EveryDataPathRequestOfARolesAnywhereKeyCarriesItsSignedSessionToken) {
    using namespace s3wire;
    using vh::test::aws_sessions::Fake;
    const Fake aws;
    const s3::Controller roles{vh::test::aws_sessions::rolesAnywhereKey("http://127.0.0.1:" + port()), "vh-wire-bucket"};
    std::size_t requests = 0;
    for (const auto& [op, captured] : everyOperation(roles)) {
        for (const auto& r : captured) {
            SCOPED_TRACE(op + ": " + r.method + " " + r.target);
            ++requests;
            EXPECT_EQ(r.header("x-amz-security-token").value_or(""), Fake::token(1));
            const auto authorization = r.header("authorization").value_or("");
            EXPECT_NE(authorization.find("Credential=" + Fake::accessKey(1) + "/"), std::string::npos) << authorization;
            EXPECT_NE(authorization.find("x-amz-security-token"), std::string::npos) << "the token is not signed";
            const auto signedAt = vlsig::parseAmzDate(r.header("x-amz-date").value_or(""));
            ASSERT_TRUE(signedAt);
            const auto verified = vlsig::verify({.method = r.method, .target = r.target, .host = {},
                                                 .headers = vlsig::HeaderList(r.headers.begin(), r.headers.end()),
                                                 .body = r.body},
                                                Fake::secretKey(1), *signedAt);
            EXPECT_TRUE(verified.ok()) << verified.message;
        }
    }
    EXPECT_EQ(requests, 22u);
    EXPECT_EQ(aws.issued.load(), 1) << "one session serves them all";
}

// An abort is done when the provider says so, or knows no such upload. Anything else is a failure with its reason: the parts are still
// there and billed.
TEST_F(S3DataPathWire, AnAbortCountsOnlyWhenTheUploadIsGone) {
    using namespace s3wire;
    std::string answer;
    CaptureServer refusing([&](const Captured&) { return answer; });
    const auto at = std::make_shared<vh::vault::model::APIKey>(*key);
    at->endpoint = "http://127.0.0.1:" + std::to_string(refusing.port());
    const s3::Controller bucket{at, "vh-wire-bucket"};

    answer = httpResponse(404, "Not Found", "<Error><Code>NoSuchUpload</Code></Error>");
    EXPECT_NO_THROW(bucket.abortMultipartUpload("tape.mov", "gone"));
    for (const auto& [status, name, code] : {std::tuple{403, "AccessDenied", vh::diag::Code::S3AccessDenied},
                                             std::tuple{404, "NoSuchBucket", vh::diag::Code::S3NoSuchBucket},
                                             std::tuple{503, "SlowDown", vh::diag::Code::S3SlowDown}}) {
        SCOPED_TRACE(name);
        answer = httpResponse(status, "Refused", std::string("<Error><Code>") + name + "</Code></Error>");
        try {
            bucket.abortMultipartUpload("tape.mov", "open");
            ADD_FAILURE() << "taken for done";
        } catch (const std::exception& e) {
            EXPECT_EQ(vh::diag::reasonOf(e).code, code) << e.what();
        }
    }
}

// A multipart upload that outlives a session: the parts after the renewal, and the completion, are signed with the new
// session's key and carry its token.
TEST_F(S3DataPathWire, AMultipartUploadGoesOnAcrossASessionRenewal) {
    using namespace s3wire;
    using vh::test::aws_sessions::Fake;
    Fake aws;
    const s3::Controller roles{vh::test::aws_sessions::rolesAnywhereKey("http://127.0.0.1:" + port()), "vh-wire-bucket"};
    const auto id = roles.initiateMultipartUpload("tape.mov", s3::RequestOptions{});
    std::string first, second;
    roles.uploadPart("tape.mov", id, 1, "part one", first);
    aws.now = aws.now.load() + std::chrono::minutes(50);   // less than a fifth of the hour is left
    roles.uploadPart("tape.mov", id, 2, "part two", second);
    roles.completeMultipartUpload("tape.mov", id, {first, second});
    std::vector<std::string> tokens;
    for (const auto& r : server.take()) tokens.push_back(r.header("x-amz-security-token").value_or(""));
    EXPECT_EQ(tokens, (std::vector{Fake::token(1), Fake::token(1), Fake::token(2), Fake::token(2)}));
}

// Without a session nothing is sent: no unsigned request, no request with an empty key.
TEST_F(S3DataPathWire, ARolesAnywhereKeyWithoutASessionSendsNothing) {
    using namespace s3wire;
    vh::test::aws_sessions::Fake aws;
    aws.handler = [](const auto&) {
        return vh::test::aws_sessions::Fake::refuse(403, "AccessDeniedException", "Untrusted certificate. Insufficient "
                                                                                  "certificate");
    };
    const s3::Controller roles{vh::test::aws_sessions::rolesAnywhereKey("http://127.0.0.1:" + port()), "vh-wire-bucket"};
    std::vector<uint8_t> out;
    try {
        roles.downloadToBuffer("a.txt", out);
        ADD_FAILURE() << "the download went ahead";
    } catch (const vh::storage::ContentUnavailable& e) {
        EXPECT_NE(std::string(e.what()).find("Untrusted certificate"), std::string::npos) << e.what();
    }
    EXPECT_THROW(roles.uploadBufferWithMetadata("a.txt", bytesOf("x"), s3::RequestOptions{}), vh::storage::ContentUnavailable);
    EXPECT_TRUE(server.take().empty());
}

// S3 answers a bad signature with the request it computed, session token included. No download error may carry it on.
TEST(S3DownloadErrors, NeverCarryTheSessionTokenS3Echoes) {
    using namespace s3wire;
    using vh::test::aws_sessions::Fake;
    const Fake aws;
    CaptureServer refusing([](const Captured& r) {
        const auto body = "<Error><Code>SignatureDoesNotMatch</Code><CanonicalRequest>GET\nx-amz-security-token:" +
                          r.header("x-amz-security-token").value_or("") + "\n</CanonicalRequest></Error>";
        return httpResponse(403, "Forbidden", body);
    });
    const s3::Controller roles{
        vh::test::aws_sessions::rolesAnywhereKey("http://127.0.0.1:" + std::to_string(refusing.port())), "vh-wire-bucket"};
    const auto errorOf = [](const auto& download) {
        try {
            download();
        } catch (const std::exception& e) {
            return std::string(e.what());
        }
        return std::string("no error");
    };
    std::vector<uint8_t> out;
    for (const auto& what : {errorOf([&] { roles.downloadToBuffer("a.txt", out); }),
                             errorOf([&] { (void)roles.streamObject("a.txt", {}, [](auto) {}); })}) {
        EXPECT_NE(what.find("SignatureDoesNotMatch"), std::string::npos) << what;
        EXPECT_EQ(what.find(Fake::token(1)), std::string::npos) << what;
    }
}

// A redirect names the bucket's region in a header alone, and a provider's support asks for the request id: neither may be lost on the
// way from any of the downloads (a sync's first request is one).
TEST(S3DownloadErrors, KeepWhatOnlyTheHeadersSay) {
    using namespace s3wire;
    CaptureServer elsewhere([](const Captured&) {
        return httpResponse(301, "Moved Permanently", "<Error><Code>PermanentRedirect</Code></Error>",
                            {"x-amz-bucket-region: eu-west-1", "x-amz-request-id: R1"});
    });
    const vh::test::aws_sessions::Fake aws;
    const s3::Controller bucket{
        vh::test::aws_sessions::rolesAnywhereKey("http://127.0.0.1:" + std::to_string(elsewhere.port())), "vh-wire-bucket"};
    const auto dir = std::filesystem::temp_directory_path() / ("vh-wire-headers-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    std::vector<uint8_t> out;
    const std::pair<const char*, std::function<void()>> downloads[] = {
        {"stream", [&] { (void)bucket.streamObject("a.txt", {}, [](auto) {}); }},
        {"buffer", [&] { bucket.downloadToBuffer("a.txt", out); }},
        {"file", [&] { bucket.downloadObject("a.txt", dir / "a.txt"); }}};
    for (const auto& [name, download] : downloads) {
        vh::diag::Reason why;
        try {
            download();
        } catch (const std::exception& e) {
            why = vh::diag::reasonOf(e);
        }
        EXPECT_EQ(why.code, vh::diag::Code::S3WrongRegion) << name;
        ASSERT_TRUE(why.upstream) << name;
        EXPECT_EQ(why.upstream->region, "eu-west-1") << name;
        EXPECT_EQ(why.upstream->request_id, "R1") << name;
    }
    std::filesystem::remove_all(dir);
}

// A provider that takes the connection and never answers (the kernel completes the handshake; nobody accepts): every kind of request
// ends, and says net.timeout. One without a bound would hold its sync until the server is restarted.
TEST_F(S3DataPathWire, NoRequestWaitsForeverForAnAnswer) {
    using namespace s3wire;
    const int silent = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(silent, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    ASSERT_EQ(::listen(silent, 64), 0);
    socklen_t len = sizeof addr;
    ::getsockname(silent, reinterpret_cast<sockaddr*>(&addr), &len);
    auto other = std::make_shared<vh::vault::model::APIKey>(*key);
    other->endpoint = "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port));
    const s3::Controller c{other, "vh-wire-bucket"};
    const auto file = scratch / "upload.bin";
    std::ofstream(file, std::ios::binary) << "file body";

    legacy::setWaitForTesting(std::chrono::milliseconds(20));
    std::vector<uint8_t> out;
    std::string etag;
    const std::pair<const char*, std::function<void()>> requests[] = {
        {"put from a buffer", [&] { c.uploadBufferWithMetadata("k", bytesOf("x"), s3::RequestOptions{}); }},
        {"put from a file", [&] { c.uploadObjectWithMetadata("k", file, s3::RequestOptions{}); }},
        {"get to a buffer", [&] { c.downloadToBuffer("k", out); }},
        {"get to a file", [&] { c.downloadObject("k", scratch / "down.bin"); }},
        {"get as a stream", [&] { (void)c.streamObject("k", {}, [](auto) {}); }},
        {"copy (hash)", [&] { c.setObjectContentHash("k", "abc", s3::RequestOptions{}); }},
        {"copy (encryption)", [&] { c.setObjectEncryptionMetadata("k", "aXY=", 1, s3::RequestOptions{}); }},
        {"delete", [&] { c.deleteObject("k"); }},
        {"list", [&] { (void)c.listObjectKeysPage(); }},
        {"begin parts", [&] { (void)c.initiateMultipartUpload("k", s3::RequestOptions{}); }},
        {"part", [&] { c.uploadPart("k", "u", 1, "part", etag); }},
        {"join parts", [&] { c.completeMultipartUpload("k", "u", {"\"e\""}); }},
        {"take parts back", [&] { c.abortMultipartUpload("k", "u"); }}};
    for (const auto& [name, request] : requests) {
        auto code = vh::diag::Code::Unknown;
        try {
            request();
        } catch (const std::exception& e) {
            code = vh::diag::reasonOf(e).code;
        }
        EXPECT_EQ(code, vh::diag::Code::NetTimeout) << name;
    }
    EXPECT_FALSE(c.getHeadObject("k"));
    EXPECT_EQ(s3::Controller::lastHeadOutcome().why.code, vh::diag::Code::NetTimeout);
    legacy::setWaitForTesting(std::nullopt);
    ::close(silent);
}

// Header values are signed the way S3 reads them: trimmed, inner whitespace collapsed (SigV4). The old signer signed
// them verbatim, so a value like this one never verified; no data-path caller sends one (test_sigv4_goldens.cpp,
// legacySignerDeviations), and the request still goes out with the value as the caller wrote it.
TEST_F(S3DataPathWire, UntrimmedHeaderValuesAreSignedAsS3ReadsThem) {
    using namespace s3wire;
    s3::RequestOptions options;
    options.metadata = {{"owner", "  Cooper   Larson "}};
    controller.uploadBufferWithMetadata("k", bytesOf("x"), options);
    const auto r = only("PutObject");
    EXPECT_EQ(r.header("x-amz-meta-owner").value_or(""), "  Cooper   Larson ");
    const auto signedAt = vlsig::parseAmzDate(r.header("x-amz-date").value_or(""));
    ASSERT_TRUE(signedAt);
    vlsig::VerificationInput input{.method = r.method, .target = r.target, .host = {},
                                   .headers = vlsig::HeaderList(r.headers.begin(), r.headers.end()), .body = r.body};
    const auto verified = vlsig::verify(input, key->secret_access_key, *signedAt);
    EXPECT_TRUE(verified.ok()) << verified.message;
}

// A buffer PUT with a deadline (the manifest root's: storage::s3::kManifestRootPutDeadline, 60 s) fails once it passes,
// against a provider that takes the connection and never answers: curl aborts the transfer and closes the connection
// instead of holding the pass forever, and the caller treats the outcome as unknown (spec 06 §5.2 step 2). Here with a
// 2 s deadline against a listener that never accepts (the kernel completes the handshake and buffers the request).
TEST(S3BufferPutDeadline, APutThatGetsNoAnswerFailsAtItsDeadline) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ASSERT_EQ(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    ASSERT_EQ(::listen(fd, 4), 0);
    socklen_t len = sizeof addr;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    vh::storage::upstream::guard::setForTesting({});
    const auto key = std::make_shared<vh::vault::model::APIKey>(
        7, "deadline-unit", vh::vault::model::S3Provider::AWS, "AKIADEADLINEUNIT0000", "deadline+secret=000000000000000000",
        "us-east-2", "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port)));
    const vh::storage::s3::Controller controller{key, "vh-deadline-bucket"};
    vh::storage::s3::RequestOptions options;
    options.timeout = std::chrono::seconds(2);
    const auto started = std::chrono::steady_clock::now();
    EXPECT_THROW(controller.uploadBufferWithMetadataConditional(".vaulthalla/root", std::vector<uint8_t>(64, 7), options,
                                                                std::nullopt, std::nullopt),
                 std::runtime_error);
    const auto took = std::chrono::steady_clock::now() - started;
    EXPECT_GE(took, std::chrono::milliseconds(1900));
    EXPECT_LT(took, std::chrono::seconds(20)) << "bounded by the deadline, not by the stall bound (60 s)";
    ::close(fd);
    vh::storage::upstream::guard::clearForTesting();   // the override is process-wide (see S3DataPathWire::TearDown)
    static_assert(vh::storage::s3::kManifestRootPutDeadline == std::chrono::seconds(60));
}

// A provider that cancelled an upload (the bucket's unfinished-upload cleanup, #537) answers NoSuchUpload (404) to the
// next part or to the completion. Sync uploads are one in-process attempt: that attempt fails and is aborted (the abort
// may 404 too), and the next one starts a new upload ID from the first byte, never reusing the cancelled one.
TEST(S3MultipartCancelledByProvider, ANoSuchUploadFailsTheAttemptAndTheNextStartsOver) {
    using namespace s3wire;
    for (const bool onComplete : {false, true}) {
        SCOPED_TRACE(onComplete ? "NoSuchUpload on complete" : "NoSuchUpload on a part");
        std::atomic<int> initiated{0};
        const std::string noSuchUpload = "<Error><Code>NoSuchUpload</Code><Message>The specified upload does not exist."
                                         "</Message></Error>";
        CaptureServer server([&](const Captured& r) {
            const auto& t = r.target;
            if (r.method == "POST" && t.ends_with("?uploads"))
                return httpResponse(200, "OK", "<InitiateMultipartUploadResult><UploadId>upload-" +
                                                   std::to_string(++initiated) + "</UploadId></InitiateMultipartUploadResult>");
            const bool cancelled = t.find("uploadId=upload-1") != std::string::npos;
            if (cancelled && r.method == "DELETE") return httpResponse(404, "Not Found", noSuchUpload);
            if (cancelled && !onComplete && r.method == "PUT" && t.find("partNumber=2") != std::string::npos)
                return httpResponse(404, "Not Found", noSuchUpload);
            if (cancelled && onComplete && r.method == "POST") return httpResponse(404, "Not Found", noSuchUpload);
            return answerLikeS3(r);
        });
        vh::storage::upstream::guard::setForTesting({});
        const auto key = std::make_shared<vh::vault::model::APIKey>(
            7, "cancel-unit", vh::vault::model::S3Provider::AWS, "AKIACANCELUNIT000000", "cancel+secret=00000000000000000000",
            "us-east-2", "http://127.0.0.1:" + std::to_string(server.port()));
        const s3::Controller controller{key, "vh-cancel-bucket"};
        s3::RequestOptions options;

        EXPECT_THROW(controller.uploadLargeObject("big.bin", bytesOf("0123456789"), 4, options), std::runtime_error);
        const auto first = server.take();
        EXPECT_TRUE(std::ranges::any_of(first, [](const Captured& r) {
            return r.method == "DELETE" && r.target.find("uploadId=upload-1") != std::string::npos;
        })) << "the failed attempt is aborted";

        ASSERT_NO_THROW(controller.uploadLargeObject("big.bin", bytesOf("0123456789"), 4, options));
        const auto second = server.take();
        EXPECT_EQ(initiated.load(), 2);
        EXPECT_TRUE(std::ranges::none_of(second, [](const Captured& r) {
            return r.target.find("upload-1") != std::string::npos;
        })) << "the cancelled upload ID is never reused";
        const auto parts = std::ranges::count_if(second, [](const Captured& r) {
            return r.method == "PUT" && r.target.find("uploadId=upload-2") != std::string::npos;
        });
        EXPECT_EQ(parts, 3) << "every part is sent again";
        EXPECT_TRUE(std::ranges::any_of(second, [](const Captured& r) {
            return r.method == "POST" && r.target.ends_with("?uploadId=upload-2");
        }));
        vh::storage::upstream::guard::clearForTesting();
    }
}

// Pausing a remote (or closing its access) stops an upload at its next part, and the parts already sent are taken back:
// left in the bucket, the provider would go on billing them.
// With a database: the upload of a vault's bucket is recorded before its first part (storage/OpenUploads.hpp).
class S3MultipartPausedDb : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() { (void)setUpDbSuite("s3_multipart_paused"); }
    static void TearDownTestSuite() { tearDownDbSuite(); }
};

TEST_F(S3MultipartPausedDb, NoFurtherPartIsSentAndTheSentOnesAreTakenBack) {
    using namespace s3wire;
    namespace access = vh::storage::remote_access;
    const auto remote = vh::giveRemote(vh::ops::vaults::create(superUser, {.name = "pause_unit", .type = vh::vault::model::VaultType::Local, .owner_id = superUser->id})->id);
    CaptureServer server([&](const Captured& r) {
        if (r.method == "PUT") access::follow(remote, vh::vault::model::RemoteState::Paused);   // while the first part is on its way
        return answerLikeS3(r);
    });
    vh::storage::upstream::guard::setForTesting({});
    const auto key = std::make_shared<vh::vault::model::APIKey>(
        7, "pause-unit", vh::vault::model::S3Provider::AWS, "AKIAPAUSEUNIT0000000", "pause+secret=000000000000000000000",
        "us-east-2", "http://127.0.0.1:" + std::to_string(server.port()));
    s3::Controller controller{key, "vh-pause-bucket"};
    controller.setUsageRemote(remote);
    const s3::RequestOptions options;

    EXPECT_THROW(controller.uploadLargeObject("big.bin", bytesOf("0123456789"), 4, options), std::runtime_error);
    std::vector<std::string> methods;
    for (const auto& r : server.take()) methods.push_back(r.method);
    EXPECT_EQ(methods, (std::vector<std::string>{"POST", "PUT", "DELETE"})) << "begun, one part, taken back";
    EXPECT_THROW(controller.deleteObject("big.bin"), access::Restricted);
    EXPECT_TRUE(server.take().empty());

    access::follow(remote, vh::vault::model::RemoteState::Active);
    EXPECT_NO_THROW(controller.deleteObject("big.bin"));
    EXPECT_EQ(server.take().size(), 1u);
    vh::recovery::usage::resetForTesting();
    vh::storage::upstream::guard::clearForTesting();
}

// Parts over real connections: what a lost one does to the upload. Pauses are recorded, not slept.
class S3MultipartConnections : public ::testing::Test {
protected:
    using CaptureServer = s3wire::CaptureServer;
    using Captured = s3wire::Captured;

    std::function<std::string(const Captured&)> partAnswer;   // empty = the usual answer
    // Keeps the connections of the parts open, as S3 does.
    CaptureServer server{[this](const Captured& r) {
        if (r.method == "PUT" && partAnswer)
            if (auto answer = partAnswer(r); !answer.empty()) return answer;
        auto answer = s3wire::answerLikeS3(r);
        static constexpr std::string_view close = "Connection: close\r\n";
        if (r.method == "PUT") answer.erase(answer.find(close), close.size());
        return answer;
    }};
    std::shared_ptr<vh::vault::model::APIKey> key = std::make_shared<vh::vault::model::APIKey>(
        7, "parts-unit", vh::vault::model::S3Provider::AWS, "AKIAPARTSUNIT0000000", "parts+secret=000000000000000000000",
        "us-east-2", "http://127.0.0.1:" + std::to_string(server.port()));

    class Uploader : public s3wire::s3::Controller {
    public:
        Uploader(std::shared_ptr<vh::vault::model::APIKey> apiKey, CaptureServer& server)
            : Controller(apiKey, "vh-parts-bucket"), key_(std::move(apiKey)), server_(server) {}

        // The server hangs up on the TLS handshake of this many tries of `part`: the real CURL=35.
        void cutHandshakes(const int part, const int times) {
            part_ = part;
            times_ = times;
        }

        void uploadPart(const std::filesystem::path& object, const std::string& uploadId, const int partNumber,
                        const std::string& bytes, std::string& etag) const override {
            if (partNumber != part_ || times_ == 0) return Controller::uploadPart(object, uploadId, partNumber, bytes, etag);
            --times_;
            const auto endpoint = key_->endpoint;
            key_->endpoint = "https" + endpoint.substr(4);
            server_.hangUpOn(1);
            try {
                Controller::uploadPart(object, uploadId, partNumber, bytes, etag);
            } catch (const std::exception& e) {
                key_->endpoint = endpoint;
                errors.emplace_back(e.what());
                throw;
            }
            key_->endpoint = endpoint;
            ADD_FAILURE() << "the handshake was meant to fail";
        }

        void pauseBeforePartRetry(const std::chrono::milliseconds pause) const override { pauses.push_back(pause); }

        mutable std::vector<std::string> errors;
        mutable std::vector<std::chrono::milliseconds> pauses;

    private:
        std::shared_ptr<vh::vault::model::APIKey> key_;
        CaptureServer& server_;
        int part_ = 0;
        mutable int times_ = 0;
    };
    Uploader uploader{key, server};

    void SetUp() override { vh::storage::upstream::guard::setForTesting({}); }
    void TearDown() override { vh::storage::upstream::guard::clearForTesting(); }

    void upload() { uploader.uploadLargeObject("big.bin", s3wire::bytesOf("0123456789"), 3, s3wire::s3::RequestOptions{}); }

    std::string uploadError() {
        try {
            upload();
        } catch (const std::exception& e) {
            return e.what();
        }
        return "no error";
    }

    // "initiate", the part bodies in the order they arrived, "complete" or "abort".
    std::vector<std::string> received() {
        std::vector<std::string> out;
        for (const auto& r : server.take())
            out.push_back(r.method == "PUT" ? r.body : r.method == "DELETE" ? "abort"
                          : r.target.ends_with("?uploads") ? "initiate" : "complete");
        return out;
    }
};

TEST_F(S3MultipartConnections, ThePartsOfAnUploadShareOneConnection) {
    upload();
    EXPECT_EQ(received(), (std::vector<std::string>{"initiate", "012", "345", "678", "9", "complete"}));
    EXPECT_EQ(server.accepted(), 3) << "initiate, all four parts, complete";
    EXPECT_TRUE(uploader.pauses.empty());

    // Not from one upload to the next, and a part sent outside an upload has a connection of its own.
    upload();
    EXPECT_EQ(server.accepted(), 6);
    std::string etag;
    uploader.uploadPart("big.bin", "up%2Bload", 1, "one", etag);
    uploader.uploadPart("big.bin", "up%2Bload", 2, "two", etag);
    EXPECT_EQ(server.accepted(), 8);
}

// The failure seen in the field: one TLS handshake out of tens of thousands was cut off (CURL=35), which ended the upload.
TEST_F(S3MultipartConnections, APartWhoseTlsHandshakeIsCutOffIsSentAgain) {
    uploader.cutHandshakes(2, 1);
    ASSERT_NO_THROW(upload());
    ASSERT_EQ(uploader.errors.size(), 1u);
    EXPECT_NE(uploader.errors[0].find("CURL=35 HTTP=0"), std::string::npos) << uploader.errors[0];
    EXPECT_EQ(received(), (std::vector<std::string>{"initiate", "012", "345", "678", "9", "complete"}));
    EXPECT_EQ(uploader.pauses.size(), 1u);
    EXPECT_EQ(uploader.requestMetrics().put_requests, 7u) << "the failed try is counted";
    EXPECT_EQ(server.accepted(), 5) << "initiate, part 1, the failed one, parts 2 to 4, complete";
}

TEST_F(S3MultipartConnections, APartIsGivenUpAfterItsRetries) {
    constexpr int tries = 1 + static_cast<int>(s3wire::s3::Controller::MULTIPART_PART_RETRIES);
    uploader.cutHandshakes(2, tries);
    const auto error = uploadError();
    EXPECT_NE(error.find("failed at part 2"), std::string::npos) << error;
    EXPECT_EQ(uploader.errors.size(), static_cast<std::size_t>(tries));
    EXPECT_EQ(uploader.pauses.size(), static_cast<std::size_t>(tries - 1));
    EXPECT_EQ(received(), (std::vector<std::string>{"initiate", "012", "abort"}));
    EXPECT_EQ(uploader.requestMetrics().put_requests, 2u + tries);
}

// Nothing a retry could change: a refusal ends the upload at once.
TEST_F(S3MultipartConnections, ARefusedPartIsNotSentAgain) {
    partAnswer = [](const Captured& r) {
        return r.body == "345" ? s3wire::httpResponse(403, "Forbidden", "<Error><Code>AccessDenied</Code></Error>") : "";
    };
    const auto error = uploadError();
    EXPECT_NE(error.find("Failed to upload part 2: CURL=0 HTTP=403"), std::string::npos) << error;
    EXPECT_TRUE(uploader.pauses.empty());
    EXPECT_EQ(received(), (std::vector<std::string>{"initiate", "012", "345", "abort"}));
}

// S3 answers 400 RequestTimeout when it gave up on a connection that went quiet; other 400s are the request's fault.
TEST_F(S3MultipartConnections, APartS3TimedOutOnIsSentAgain) {
    bool answered = false;
    partAnswer = [&](const Captured& r) {
        if (r.body != "345" || std::exchange(answered, true)) return std::string{};
        return s3wire::httpResponse(400, "Bad Request", "<Error><Code>RequestTimeout</Code></Error>");
    };
    ASSERT_NO_THROW(upload());
    EXPECT_EQ(uploader.pauses.size(), 1u);
    EXPECT_EQ(received(), (std::vector<std::string>{"initiate", "012", "345", "345", "678", "9", "complete"}));
}

// Whoever shows the upload hears of every confirmed part and of a part that has to go again, from the upload itself.
TEST_F(S3MultipartConnections, AnUploadTellsItsObserverHowFarItIs) {
    struct Heard final : s3wire::s3::TransferObserver {
        std::vector<std::uint64_t> bytes;
        std::vector<s3wire::s3::PartRetry> retries;
        void sent(const std::uint64_t now) noexcept override { bytes.push_back(now); }
        void received(std::uint64_t) noexcept override { ADD_FAILURE() << "nothing is downloaded"; }
        void retrying(const s3wire::s3::PartRetry& retry) noexcept override { retries.push_back(retry); }
    } heard;

    uploader.cutHandshakes(2, 1);
    bool answered = false;
    partAnswer = [&](const Captured& r) {
        if (r.body != "678" || std::exchange(answered, true)) return std::string{};
        return s3wire::httpResponse(503, "Slow Down", "<Error><Code>SlowDown</Code></Error>");
    };
    {
        const s3wire::s3::ScopedTransferObserver watching(heard);
        ASSERT_NO_THROW(upload());
    }
    // Each part counts once the provider has it. What libcurl reports in between depends on timing.
    for (const std::uint64_t confirmed : {3U, 6U, 9U, 10U})
        EXPECT_NE(std::ranges::find(heard.bytes, confirmed), heard.bytes.end()) << confirmed;
    ASSERT_FALSE(heard.bytes.empty());
    EXPECT_EQ(heard.bytes.back(), 10u);
    EXPECT_LE(std::ranges::max(heard.bytes), 10u);

    ASSERT_EQ(heard.retries.size(), 2u);
    EXPECT_EQ(heard.retries[0].part, 2u);
    EXPECT_EQ(heard.retries[0].parts, 4u);
    EXPECT_EQ(heard.retries[0].attempt, 1u);
    EXPECT_EQ(heard.retries[0].attempts, s3wire::s3::Controller::MULTIPART_PART_RETRIES);
    EXPECT_EQ(heard.retries[0].pause, uploader.pauses.at(0));
    EXPECT_TRUE(heard.retries[0].connection);
    EXPECT_EQ(heard.retries[1].part, 3u);
    EXPECT_FALSE(heard.retries[1].connection) << "the provider answered that it is busy";

    const auto before = heard.bytes.size();
    upload();
    EXPECT_EQ(heard.bytes.size(), before) << "nobody watches this one";
}

TEST(S3RetryableUploadFailure, OnlyWhatMayPassByItself) {
    const auto retryable = [](const CURLcode status, const long http = 0, const std::string_view body = {}) {
        return s3wire::legacy::retryableUploadFailure(status, http, body);
    };
    for (const auto code : {CURLE_COULDNT_RESOLVE_PROXY, CURLE_COULDNT_RESOLVE_HOST, CURLE_COULDNT_CONNECT,
                            CURLE_SSL_CONNECT_ERROR, CURLE_SEND_ERROR, CURLE_RECV_ERROR, CURLE_GOT_NOTHING,
                            CURLE_PARTIAL_FILE, CURLE_OPERATION_TIMEDOUT, CURLE_HTTP2, CURLE_HTTP2_STREAM})
        EXPECT_TRUE(retryable(code)) << curl_easy_strerror(code);
    for (const auto code : {CURLE_PEER_FAILED_VERIFICATION, CURLE_SSL_CACERT_BADFILE, CURLE_SSL_CERTPROBLEM,
                            CURLE_SSL_ISSUER_ERROR, CURLE_SSL_INVALIDCERTSTATUS, CURLE_SSL_PINNEDPUBKEYNOTMATCH,
                            CURLE_SSL_CIPHER, CURLE_URL_MALFORMAT, CURLE_UNSUPPORTED_PROTOCOL, CURLE_ABORTED_BY_CALLBACK,
                            CURLE_OUT_OF_MEMORY})
        EXPECT_FALSE(retryable(code)) << curl_easy_strerror(code);
    for (const long http : {408L, 429L, 500L, 502L, 503L, 504L}) EXPECT_TRUE(retryable(CURLE_OK, http)) << http;
    for (const long http : {400L, 401L, 403L, 404L, 409L, 412L, 501L}) EXPECT_FALSE(retryable(CURLE_OK, http)) << http;
    EXPECT_TRUE(retryable(CURLE_OK, 400, "<Error><Code>RequestTimeout</Code></Error>"));
    EXPECT_FALSE(retryable(CURLE_OK, 400, "<Error><Code>InvalidRequest</Code></Error>"));
    EXPECT_FALSE(retryable(CURLE_OK, 403, "<Error><Code>RequestTimeTooSkewed</Code></Error>"));
}
