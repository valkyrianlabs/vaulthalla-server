// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The object lane's one real boundary, opt-in (#554 slice D; .claude/context/opaque-mirror.md "The object lane"): the
// device listener over TLS 1.3, the linked server's HTTP session (Session::handle_peer_opaque[_put], its 100 Continue
// and BodyStream pulling from the socket) and the real client (peer::opaque::HttpTransport over peer::object::exchange,
// pinned to this server's key). Everything else about the lane runs socket-free in OpaqueLaneDbTest. Skipped unless
// the live-test switch is on (live_bucket.hpp optedIn, the one reader of it; bin/tests/run_unit.sh hands it through;
// no credential is needed). The command is in .claude/context/opaque-mirror.md "The object lane".

#include "../helpers/db_suite.hpp"
#include "../helpers/device_client.hpp"
#include "../helpers/live_bucket.hpp"

#include "db/query/peer/Peer.hpp"
#include "device/ServerIdentity.hpp"
#include "mirror/opaque/Offer.hpp"
#include "peer/OpaqueClient.hpp"
#include "protocols/device/Listener.hpp"
#include "protocols/device/PeerObject.hpp"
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

}
