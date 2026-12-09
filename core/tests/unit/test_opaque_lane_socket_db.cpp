// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The object lane's one real boundary, opt-in (#554 slice D; .claude/context/opaque-mirror.md "The object lane"): the
// device listener over TLS 1.3, the linked server's HTTP session (Session::handle_peer_opaque[_put], its 100 Continue
// and BodyStream pulling from the socket) and the real client (peer::opaque::HttpTransport over peer::object::exchange,
// pinned to this server's key), and lane reuse: requests sharing one kept connection, each checked again on it, a
// kept connection the host closed sent again once on a new one. Everything else about the lane runs socket-free in
// OpaqueLaneDbTest. Skipped unless the live-test switch is on (live_bucket.hpp optedIn, the one reader of it;
// bin/tests/run_unit.sh hands it through; no credential is needed). The command is in .claude/context/opaque-mirror.md "The object lane".

#include "../helpers/db_suite.hpp"
#include "../helpers/device_client.hpp"
#include "../helpers/live_bucket.hpp"

#include "db/query/peer/Peer.hpp"
#include "device/ServerIdentity.hpp"
#include "mirror/opaque/Offer.hpp"
#include "peer/OpaqueClient.hpp"
#include "protocols/device/Listener.hpp"
#include "protocols/device/PeerObject.hpp"
#include "protocols/device/PeerOpaque.hpp"
#include "protocols/device/Service.hpp"
#include "protocols/device/Tls.hpp"
#include "protocols/http/Session.hpp"
#include "protocols/ws/Handler.hpp"
#include "protocols/ws/Router.hpp"
#include "runtime/Deps.hpp"
#include "vault/opaque/Store.hpp"

#include <boost/asio/io_context.hpp>
#include <fmt/format.h>
#include <gtest/gtest.h>
#include <sodium.h>
#include <vl/keykit/uid.hpp>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace vh::test_opaque_lane_socket {

namespace lane = vh::peer::opaque;
namespace object = vh::peer::object;
using lane::Outcome;
using vh::test::device::ClientIdentity;
using namespace std::chrono_literals;

bool enabled() { return vh::test_support::live::optedIn(); }

std::string blake(const std::string& bytes) {
    std::array<unsigned char, crypto_generichash_BYTES> out{};
    crypto_generichash(out.data(), out.size(), reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(),
                       nullptr, 0);
    std::string hex;
    for (const auto b : out) hex += fmt::format("{:02x}", b);
    return hex;
}

lane::Source sourceOf(const std::string& s) {
    auto offset = std::make_shared<std::size_t>(0);
    return [&s, offset](const std::span<uint8_t> out) {
        const auto n = std::min(out.size(), s.size() - *offset);
        std::memcpy(out.data(), s.data() + *offset, n);
        *offset += n;
        return n;
    };
}

class OpaqueLaneRealBoundaryDbTest : public vh::test::db::Suite {
protected:
    inline static bool started = false;
    inline static std::shared_ptr<boost::asio::io_context> ioc;
    inline static std::vector<std::thread> threads;
    inline static std::shared_ptr<protocols::device::Listener> listener;
    inline static std::shared_ptr<const vh::device::ServerIdentity> server;
    inline static uint16_t port = 0;
    inline static std::unique_ptr<ClientIdentity> coreKey;   // the vault's key owner, a linked server
    inline static vh::peer::Record core;

    static void SetUpTestSuite() {
        if (!enabled() || !setUpDbSuite("opaque_lane_socket")) return;
        server = vh::device::ServerIdentity::generate();
        vh::device::setCurrentServerIdentity(server);
        ioc = std::make_shared<boost::asio::io_context>();
        auto router = std::make_shared<protocols::ws::Router>();
        protocols::ws::Handler::registerAllHandlers(router);
        listener = std::make_shared<protocols::device::Listener>(*ioc, protocols::device::makeServerContext(*server),
                                                                 router, 64);
        listener->listen({boost::asio::ip::make_address("127.0.0.1"), 0});
        port = listener->localEndpoint().port();
        auto guard = std::make_shared<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>>(
            boost::asio::make_work_guard(*ioc));
        for (int i = 0; i < 2; ++i) threads.emplace_back([guard] { ioc->run(); });

        coreKey = std::make_unique<ClientIdentity>();
        db::query::peer::NewPeer p;
        p.node_id = "node-core-socket";
        p.name = "the core";
        p.spki_sha256 = coreKey->deviceId();
        vh::peer::Key32 k{};
        k.fill(0x41);
        p.attest_public_keys = {k};
        k.fill(0x42);
        p.wrap_public_key = k;
        p.product_version = "1.37.0";
        core = db::query::peer::Peers::insert(p);
        started = true;
    }

    static void TearDownTestSuite() {
        if (!started) return;
        listener->close();
        protocols::device::closeAllDeviceListenerSessions();
        (void)protocols::device::peer_object::closeAllConnections();
        EXPECT_TRUE(protocols::http::Session::waitUntilNoDeviceSessionsAlive(5s));
        ioc->stop();
        for (auto& t : threads) t.join();
        threads.clear();
        listener.reset();
        (void)runtime::Deps::releaseSessions();
        ioc.reset();
        vh::device::setCurrentServerIdentity(nullptr);
        coreKey.reset();
        started = false;
        tearDownDbSuite();
    }

    void SetUp() override {
        if (!enabled()) GTEST_SKIP() << "opt-in: the live-test switch runs the object lane over a real TLS socket";
        Suite::SetUp();
        if (IsSkipped()) return;
        ASSERT_TRUE(started);
    }

    // The core's view of this server: its key and where it listens.
    static vh::peer::Record thisServerAsSeen() {
        vh::peer::Record r;
        r.name = "the host";
        r.spki_sha256 = server->spkiHex();
        r.endpoints = {{.host = "127.0.0.1", .port = port, .kind = "loopback"}};
        return r;
    }
};

TEST_F(OpaqueLaneRealBoundaryDbTest, TheCoresClientPutsAndReadsThroughTheListener) {
    const auto record = vh::vault::opaque::create(
        {.display_name = "socket lane", .vault_uid = vl::keykit::newUid(),
         .owner = {.node_id = core.node_id,
                   .key_fingerprint = vh::mirror::opaque::fingerprintOf(core.attest_public_keys.at(0))},
         .retention = 5});
    object::FetchOptions options;
    options.tls = protocols::device::makeClientContext(*coreKey->id);
    options.deadline = std::chrono::steady_clock::now() + 60s;
    lane::HttpTransport t(thisServerAsSeen(), options);

    std::string big(3 * 1024 * 1024 + 7, '\0');
    std::mt19937 rng(5);
    for (auto& c : big) c = static_cast<char>(rng());
    const auto id = vl::keykit::newUid();
    const lane::ObjectFacts facts{.id = id, .seq = 1, .size = big.size(), .hash = blake(big)};

    auto r = lane::putObject(t, record.vault_uid, facts, sourceOf(big));
    EXPECT_EQ(r.outcome, Outcome::Stored) << r.code << " " << r.error;
    // Answered before the body (no 100 Continue): heard, not cut off mid-body.
    r = lane::putObject(t, record.vault_uid, facts, sourceOf(big));
    EXPECT_EQ(r.outcome, Outcome::AlreadyHeld) << r.code << " " << r.error;
    r = lane::putObject(t, record.vault_uid, {.id = id, .seq = 2, .size = big.size(), .hash = blake(big)}, sourceOf(big));
    EXPECT_EQ(r.outcome, Outcome::Conflict) << r.code << " " << r.error;
    r = lane::putObject(t, record.vault_uid, {.id = vl::keykit::newUid(), .seq = 3, .size = big.size(), .hash = blake("x")},
                        sourceOf(big));
    EXPECT_EQ(r.outcome, Outcome::Mismatch) << r.code << " " << r.error;
    const std::string empty;
    const auto e = vl::keykit::newUid();
    r = lane::putObject(t, record.vault_uid, {.id = e, .seq = 4, .size = 0, .hash = blake(empty)}, sourceOf(empty));
    EXPECT_EQ(r.outcome, Outcome::Stored) << r.code << " " << r.error;

    std::string got;
    r = lane::get(t, lane::objectAddress(record.vault_uid, id), {},
                  [&](std::span<const uint8_t> b) { got.append(b.begin(), b.end()); });
    EXPECT_EQ(r.outcome, Outcome::Complete) << r.code << " " << r.error;
    EXPECT_TRUE(got == big);
    std::string tail;
    r = lane::get(t, lane::objectAddress(record.vault_uid, id),
                  {.offset = 1000000, .expected_hash = blake(big), .expected_size = big.size()},
                  [&](std::span<const uint8_t> b) { tail.append(b.begin(), b.end()); });
    EXPECT_EQ(r.outcome, Outcome::Complete) << r.code << " " << r.error;
    EXPECT_EQ(r.http_status, 206u);
    EXPECT_TRUE(tail == big.substr(1000000));
    r = lane::head(t, lane::objectAddress(record.vault_uid, e));
    EXPECT_EQ(r.outcome, Outcome::Complete) << r.code;
    EXPECT_EQ(r.total, 0u);
    EXPECT_EQ(lane::head(t, lane::objectAddress(record.vault_uid, vl::keykit::newUid())).outcome, Outcome::NotHeld);

    const std::string manifest(200000, 'm');
    const lane::GenerationFacts g{.generation = 1, .size = manifest.size(), .hash = blake(manifest), .introduces = {id, e}};
    r = lane::putGeneration(t, record.vault_uid, g, sourceOf(manifest));
    EXPECT_EQ(r.outcome, Outcome::Committed) << r.code << " " << r.error;
    r = lane::putGeneration(t, record.vault_uid, g, sourceOf(manifest));
    EXPECT_EQ(r.outcome, Outcome::GenerationRefused) << r.code << " " << r.error;
    ASSERT_TRUE(r.refusal);
    EXPECT_EQ(r.refusal->reason, "replay");
    std::string m;
    r = lane::get(t, lane::generationAddress(record.vault_uid, 1), {},
                  [&](std::span<const uint8_t> b) { m.append(b.begin(), b.end()); });
    EXPECT_EQ(r.outcome, Outcome::Complete) << r.code;
    EXPECT_EQ(m, manifest);

    EXPECT_EQ(lane::head(t, lane::objectAddress(vl::keykit::newUid(), id)).code, "not_found");
}


// Lane reuse over the real socket: several requests on one connection at both ends, an answer given before its body
// closing it, the copy closed between two requests on a kept connection, the host closing an idle one (as unlinking
// does) and the next request sent once more on a new connection, the link revoked between two requests (403, closed),
// and after unlinking no lane at all for the key.
TEST_F(OpaqueLaneRealBoundaryDbTest, OneConnectionCarriesManyRequestsEachCheckedAgain) {
    namespace po = protocols::device::peer_opaque;
    const ClientIdentity key;
    db::query::peer::NewPeer p;
    p.node_id = "node-core-reuse";
    p.name = "the reusing core";
    p.spki_sha256 = key.deviceId();
    vh::peer::Key32 k{};
    k.fill(0x43);
    p.attest_public_keys = {k};
    k.fill(0x44);
    p.wrap_public_key = k;
    p.product_version = "1.37.0";
    const auto row = db::query::peer::Peers::insert(p);
    const auto copyOf = [&](const std::string& name) {
        return vh::vault::opaque::create(
            {.display_name = name, .vault_uid = vl::keykit::newUid(),
             .owner = {.node_id = row.node_id,
                       .key_fingerprint = vh::mirror::opaque::fingerprintOf(row.attest_public_keys.at(0))},
             .retention = 5});
    };
    const auto record = copyOf("reused lane");
    const auto other = copyOf("reused lane, closed later");
    object::FetchOptions options;
    options.tls = protocols::device::makeClientContext(*key.id);
    lane::HttpTransport t(thisServerAsSeen(), options, 60s);
    const auto& kept = t.connection();
    const auto hostBefore = po::counters();

    std::string big(200000, '\0');
    std::mt19937 rng(9);
    for (auto& c : big) c = static_cast<char>(rng());
    const std::string small = "small";
    const std::string empty;
    const auto a = vl::keykit::newUid();
    const auto b = vl::keykit::newUid();
    const auto e = vl::keykit::newUid();
    ASSERT_EQ(lane::putObject(t, record.vault_uid, {.id = a, .seq = 1, .size = big.size(), .hash = blake(big)},
                              sourceOf(big)).outcome, Outcome::Stored);
    ASSERT_EQ(lane::putObject(t, record.vault_uid, {.id = b, .seq = 1, .size = small.size(), .hash = blake(small)},
                              sourceOf(small)).outcome, Outcome::Stored);
    ASSERT_EQ(lane::putObject(t, record.vault_uid, {.id = e, .seq = 1, .size = 0, .hash = blake(empty)},
                              sourceOf(empty)).outcome, Outcome::Stored);
    const std::string manifest(5000, 'm');
    ASSERT_EQ(lane::putGeneration(t, record.vault_uid, {.generation = 1, .size = manifest.size(), .hash = blake(manifest),
                                                        .introduces = {a, b, e}},
                                  sourceOf(manifest)).outcome, Outcome::Committed);
    std::string got;
    const lane::Sink sink = [&](std::span<const uint8_t> bytes) { got.append(bytes.begin(), bytes.end()); };
    ASSERT_EQ(lane::get(t, lane::objectAddress(record.vault_uid, a), {}, sink).outcome, Outcome::Complete);
    EXPECT_TRUE(got == big);
    ASSERT_EQ(lane::head(t, lane::generationAddress(record.vault_uid, 1)).outcome, Outcome::Complete);
    EXPECT_EQ(kept.requests(), 6u);
    EXPECT_EQ(kept.connections(), 1u) << "six requests, one TLS handshake";
    EXPECT_TRUE(kept.open());
    EXPECT_EQ(po::counters().connections - hostBefore.connections, 1u);
    EXPECT_EQ(po::counters().requests - hostBefore.requests, 6u);

    // Answered before its body (held already): the body was never sent, both ends close, the next request dials.
    EXPECT_EQ(lane::putObject(t, record.vault_uid, {.id = a, .seq = 1, .size = big.size(), .hash = blake(big)},
                              sourceOf(big)).outcome, Outcome::AlreadyHeld);
    EXPECT_FALSE(kept.open());
    const auto otherObject = vl::keykit::newUid();
    ASSERT_EQ(lane::putObject(t, other.vault_uid, {.id = otherObject, .seq = 1, .size = small.size(),
                                                   .hash = blake(small)}, sourceOf(small)).outcome, Outcome::Stored);
    EXPECT_EQ(kept.connections(), 2u);

    // The copy closed between two requests on the kept connection: not_found, as for any vault not served.
    vh::vault::opaque::close(other.vault_id);
    const auto closed = lane::head(t, lane::objectAddress(other.vault_uid, otherObject));
    EXPECT_EQ(closed.code, "not_found");
    EXPECT_EQ(closed.http_status, 404u);
    EXPECT_EQ(kept.connections(), 2u) << "the same connection, refused per request";
    EXPECT_TRUE(kept.open());

    // The host closes the idle connection (unlinking's own call, the link itself kept): the next request finds it
    // closed before any byte of its answer and is sent once more, on a new connection.
    EXPECT_GE(protocols::device::peer_object::closeConnections(row.id), 1u);
    got.clear();
    const auto again = lane::get(t, lane::objectAddress(record.vault_uid, b), {}, sink);
    EXPECT_EQ(again.outcome, Outcome::Complete) << again.code << " " << again.error;
    EXPECT_EQ(got, small);
    EXPECT_EQ(kept.resent(), 1u);
    EXPECT_EQ(kept.connections(), 3u);

    // Revoked between two requests on the kept connection: 403 peer_revoked, and the host closes it.
    ASSERT_TRUE(db::query::peer::Peers::revoke(row.id));
    got.clear();
    const auto revoked = lane::get(t, lane::objectAddress(record.vault_uid, b), {}, sink);
    EXPECT_EQ(revoked.code, "peer_revoked");
    EXPECT_EQ(revoked.http_status, 403u);
    EXPECT_TRUE(got.empty());
    EXPECT_FALSE(kept.open());
    // Unlinked (revoked, its connections closed): a new connection with the key is pairing-only, no lane at all.
    (void)protocols::device::peer_object::closeConnections(row.id);
    const auto gone = lane::head(t, lane::objectAddress(record.vault_uid, b));
    EXPECT_EQ(gone.outcome, Outcome::Refused);
    EXPECT_EQ(gone.http_status, 404u);
    EXPECT_EQ(kept.connections(), 4u);
    EXPECT_EQ(kept.resent(), 1u);
    EXPECT_EQ(po::counters().connections - hostBefore.connections, 3u) << "the lane served three connections";
}

}
