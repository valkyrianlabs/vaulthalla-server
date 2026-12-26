// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The encrypted mirror's object lane end to end without a socket (#554 slice D; protocols::device::peer_opaque,
// peer/OpaqueClient.hpp): the key owner's client, through a transport that hands each request to the host's handler
// functions as the HTTP session would (the body pulled only when the store asks for it, as the 100 Continue does),
// against the real store. Round trips byte for byte (an empty object, a multi-megabyte one in chunks, a generation),
// wrong size or hash refused with nothing published, the same object again held without a byte sent, a conflicting
// one, generations that follow the head and ones that don't (replay, gap, wrong parent, a first one past 1), ranged
// reads and resume, damaged and missing bytes, busy during a dump, a revoked link; one identical refusal for another
// caller, an unknown vault and a vault that is not opaque; and a capture of every target and header the client sent.
// Kept connections (HandlerTransport models one with the session's own rule, peer_opaque::keepsConnection): many
// requests on one, closed after a body left unread or half read, a failed body, an answer the client stops reading,
// and on one connection the copy closed, the copy removed, the key replaced and the link revoked between requests.

#include "../helpers/db_suite.hpp"
#include "../helpers/opaque_lane.hpp"

#include "db/Transactions.hpp"
#include "db/query/peer/Peer.hpp"
#include "mirror/opaque/Offer.hpp"
#include "ops/Vaults.hpp"
#include "peer/OpaqueClient.hpp"
#include "peer/Peer.hpp"
#include "protocols/device/PeerOpaque.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Store.hpp"

#include <fmt/format.h>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <map>
#include <regex>
#include <set>
#include <string>
#include <vector>

namespace vh::test_opaque_lane_db {

namespace lane = vh::peer::opaque;
namespace object = vh::peer::object;
namespace opq = vh::vault::opaque;
namespace po = vh::protocols::device::peer_opaque;
namespace bhttp = boost::beast::http;
using vh::test::opaque_lane::Captured;
using vh::test::opaque_lane::HandlerTransport;
using lane::Outcome;
using json = nlohmann::json;

std::string olTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "l" +
           std::to_string(n.fetch_add(1));
}

std::string cipher(const std::size_t size, const unsigned seed) {
    std::string out(size, '\0');
    uint32_t x = seed * 2654435761u + 1;
    for (auto& c : out) {
        x = x * 1664525u + 1013904223u;
        c = static_cast<char>(x >> 24);
    }
    return out;
}

std::string blake(const std::string& bytes) {
    std::array<unsigned char, crypto_generichash_BYTES> out{};
    crypto_generichash(out.data(), out.size(), reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(),
                       nullptr, 0);
    std::string hex;
    for (const auto b : out) hex += fmt::format("{:02x}", b);
    return hex;
}

// A source over `bytes`, counting how often it is pulled.
struct Source {
    std::string bytes;
    std::size_t offset{0};
    std::size_t pulls{0};
    lane::Source fn() {
        return [this](const std::span<uint8_t> out) {
            ++pulls;
            const auto n = std::min(out.size(), bytes.size() - offset);
            std::memcpy(out.data(), bytes.data() + offset, n);
            offset += n;
            return n;
        };
    }
};

// A response flattened for comparison: status, every header, body.
std::string flatten(vh::protocols::http::model::preview::Response response) {
    return std::visit(
        [](auto& res) {
            std::string out = std::to_string(res.result_int());
            std::vector<std::string> fields;
            for (const auto& f : res) fields.push_back(std::string(f.name_string()) + ": " + std::string(f.value()));
            std::ranges::sort(fields);
            for (const auto& f : fields) out += "\n" + f;
            using T = std::decay_t<decltype(res)>;
            if constexpr (std::is_same_v<T, vh::protocols::http::string_response>) out += "\n\n" + res.body();
            return out;
        },
        response);
}

class OpaqueLaneDbTest : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() { (void)setUpDbSuite("opaque_lane"); }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    struct Linked {
        vh::peer::Record row;
        vh::peer::Principal principal;
    };

    // A linked server's row: a fresh key, attestation key bytes `attest`, and `nodeId` (a fresh one when empty).
    static Linked linkPeer(const std::string& nodeId = {}, const uint8_t attest = 0x41) {
        const auto t = olTag();
        db::query::peer::NewPeer p;
        p.node_id = nodeId.empty() ? "node-core-" + t : nodeId;
        p.name = "core " + t;
        std::array<unsigned char, 32> spki{};
        randombytes_buf(spki.data(), spki.size());
        for (const auto b : spki) p.spki_sha256 += fmt::format("{:02x}", b);
        vh::peer::Key32 k{};
        k.fill(attest);
        p.attest_public_keys = {k};
        k.fill(0x42);
        p.wrap_public_key = k;
        p.product_version = "1.37.0";
        const auto row = db::query::peer::Peers::insert(p);
        return {row, vh::peer::Principal{.peer_id = row.id, .node_id = row.node_id, .name = row.name,
                                         .spki_hex = row.spki_sha256}};
    }

    struct Hosted {
        opq::Record record;
        Linked owner;
    };

    static Hosted host(const uint32_t retention = 5) {
        auto owner = linkPeer();
        const auto record = opq::create({.display_name = "Lane " + olTag(), .vault_uid = vl::keykit::newUid(),
                                         .owner = {.node_id = owner.row.node_id,
                                                   .key_fingerprint = vh::mirror::opaque::fingerprintOf(
                                                       owner.row.attest_public_keys.at(0))},
                                         .retention = retention});
        return {record, owner};
    }

    static lane::Result put(HandlerTransport& t, const Hosted& v, const opq::ObjectId& id, const std::string& bytes,
                            const uint64_t seq, const std::optional<std::string>& hash = std::nullopt,
                            const std::optional<uint64_t> size = std::nullopt) {
        Source s{.bytes = bytes};
        return lane::putObject(t, v.record.vault_uid,
                               {.id = id, .seq = seq, .size = size.value_or(bytes.size()),
                                .hash = hash.value_or(blake(bytes))},
                               s.fn());
    }

    static lane::Result commit(HandlerTransport& t, const Hosted& v, const uint64_t generation,
                               const std::optional<std::string>& parent, const std::string& manifest,
                               const std::vector<opq::ObjectId>& introduces = {}) {
        Source s{.bytes = manifest};
        return lane::putGeneration(t, v.record.vault_uid,
                                   {.generation = generation, .parent_hash = parent, .size = manifest.size(),
                                    .hash = blake(manifest), .introduces = introduces},
                                   s.fn());
    }

    struct Read {
        lane::Result result;
        std::string bytes;
    };
    static Read read(HandlerTransport& t, const lane::Address& what, const lane::GetOptions& options = {}) {
        Read r;
        r.result = lane::get(t, what, options, [&](std::span<const uint8_t> b) { r.bytes.append(b.begin(), b.end()); });
        return r;
    }

    static std::size_t stagedFiles(const opq::Record& record) {
        const auto dir = opq::vaultDirectory(record) / ".staging";
        if (!std::filesystem::exists(dir)) return 0;
        return static_cast<std::size_t>(std::distance(std::filesystem::directory_iterator(dir), {}));
    }
};

TEST_F(OpaqueLaneDbTest, ObjectsAndGenerationsRoundTripByteForByte) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto empty = vl::keykit::newUid();
    const auto small = vl::keykit::newUid();
    const auto big = vl::keykit::newUid();
    const std::string smallBytes = cipher(4321, 1);
    const std::string bigBytes = cipher(5 * 1024 * 1024 + 123, 2);

    EXPECT_EQ(put(t, v, empty, "", 1).outcome, Outcome::Stored);
    EXPECT_EQ(put(t, v, small, smallBytes, 2).outcome, Outcome::Stored);
    Source bigSource{.bytes = bigBytes};
    const auto stored = lane::putObject(t, v.record.vault_uid,
                                        {.id = big, .seq = 3, .size = bigBytes.size(), .hash = blake(bigBytes)},
                                        bigSource.fn());
    EXPECT_EQ(stored.outcome, Outcome::Stored) << stored.code << ": " << stored.error;
    EXPECT_GT(bigSource.pulls, 50u);   // pulled a chunk at a time, never as a whole
    EXPECT_EQ(t.lastPulled, bigBytes.size());

    for (const auto& [id, bytes, seq] : {std::tuple{empty, std::string(), 1u}, std::tuple{small, smallBytes, 2u},
                                         std::tuple{big, bigBytes, 3u}}) {
        const auto what = lane::objectAddress(v.record.vault_uid, id);
        const auto got = read(t, what);
        EXPECT_EQ(got.result.outcome, Outcome::Complete) << got.result.code;
        EXPECT_TRUE(got.bytes == bytes);
        EXPECT_EQ(got.result.hash, blake(bytes));
        EXPECT_EQ(got.result.total, bytes.size());
        EXPECT_EQ(got.result.seq, seq);
        const auto h = lane::head(t, what);
        EXPECT_EQ(h.outcome, Outcome::Complete);
        EXPECT_EQ(h.total, bytes.size());
        EXPECT_EQ(h.hash, blake(bytes));
        EXPECT_EQ(h.seq, seq);
    }

    const std::string manifest = cipher(777, 3);
    const auto committed = commit(t, v, 1, std::nullopt, manifest, {empty, small, big});
    ASSERT_EQ(committed.outcome, Outcome::Committed) << committed.code << ": " << committed.error;
    EXPECT_EQ(committed.generation, 1u);
    EXPECT_EQ(committed.hash, blake(manifest));
    const auto g = read(t, lane::generationAddress(v.record.vault_uid, 1));
    EXPECT_EQ(g.result.outcome, Outcome::Complete);
    EXPECT_EQ(g.bytes, manifest);
    EXPECT_FALSE(g.result.parent_hash);
    for (const auto& o : opq::objects(v.record.vault_id)) EXPECT_EQ(o.generation, 1u);

    const std::string next = cipher(55, 4);
    ASSERT_EQ(commit(t, v, 2, blake(manifest), next).outcome, Outcome::Committed);
    const auto h2 = lane::head(t, lane::generationAddress(v.record.vault_uid, 2));
    EXPECT_EQ(h2.parent_hash, blake(manifest));
    EXPECT_EQ(h2.total, next.size());
    EXPECT_EQ(stagedFiles(v.record), 0u);
}

TEST_F(OpaqueLaneDbTest, WrongSizeOrHashIsRefusedAndNothingIsPublished) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto id = vl::keykit::newUid();
    const std::string bytes = cipher(100000, 5);

    auto r = put(t, v, id, bytes, 1, blake("other bytes"));
    EXPECT_EQ(r.outcome, Outcome::Mismatch);
    EXPECT_EQ(r.code, opq::kHashMismatch);
    EXPECT_EQ(r.http_status, 422u);
    // The body ends before the stated size.
    r = put(t, v, id, bytes, 1, blake(bytes), bytes.size() + 10);
    EXPECT_EQ(r.outcome, Outcome::Mismatch);
    EXPECT_EQ(r.code, opq::kSizeMismatch);
    // The connection fails mid-body: the session drops it, the owner sees an interruption.
    t.failBodyAfter = 70000;
    r = put(t, v, id, bytes, 1);
    EXPECT_EQ(r.outcome, Outcome::Interrupted);
    t.failBodyAfter.reset();
    // A manifest with the wrong hash.
    Source s{.bytes = "manifest"};
    r = lane::putGeneration(t, v.record.vault_uid, {.generation = 1, .size = 8, .hash = blake("x")}, s.fn());
    EXPECT_EQ(r.outcome, Outcome::Mismatch);

    EXPECT_TRUE(opq::objects(v.record.vault_id).empty());
    EXPECT_TRUE(opq::generations(v.record.vault_id).empty());
    EXPECT_FALSE(std::filesystem::exists(opq::objectPath(v.record, id)));
    EXPECT_EQ(stagedFiles(v.record), 0u);
    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, id)).result.outcome, Outcome::NotHeld);

    // Then the right bytes go in.
    EXPECT_EQ(put(t, v, id, bytes, 1).outcome, Outcome::Stored);
}

TEST_F(OpaqueLaneDbTest, TheSameObjectIsHeldWithoutAByteAndAnotherIsAConflict) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto id = vl::keykit::newUid();
    const std::string bytes = cipher(300000, 6);
    ASSERT_EQ(put(t, v, id, bytes, 4).outcome, Outcome::Stored);

    auto r = put(t, v, id, bytes, 4);
    EXPECT_EQ(r.outcome, Outcome::AlreadyHeld);
    EXPECT_EQ(r.http_status, 200u);
    EXPECT_EQ(t.lastPulled, 0u);   // answered before the body: no byte was sent

    const std::string other = cipher(300000, 7);
    r = put(t, v, id, other, 4);
    EXPECT_EQ(r.outcome, Outcome::Conflict);
    EXPECT_EQ(r.code, opq::kObjectConflict);
    EXPECT_EQ(t.lastPulled, 0u);
    EXPECT_EQ(put(t, v, id, bytes, 5).outcome, Outcome::Conflict);   // another seq is other facts too

    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, id)).bytes, bytes);
}

TEST_F(OpaqueLaneDbTest, GenerationsFollowTheHeadOrAreRefusedWithIt) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto a = vl::keykit::newUid();
    ASSERT_EQ(put(t, v, a, cipher(10, 8), 1).outcome, Outcome::Stored);
    const std::string m1 = cipher(64, 9);
    ASSERT_EQ(commit(t, v, 1, std::nullopt, m1, {a}).outcome, Outcome::Committed);

    // Replay: answered from the header, the head and its hash named, no byte read.
    auto r = commit(t, v, 1, std::nullopt, m1, {a});
    EXPECT_EQ(r.outcome, Outcome::GenerationRefused);
    ASSERT_TRUE(r.refusal);
    EXPECT_EQ(r.refusal->reason, "replay");
    EXPECT_EQ(r.refusal->head, 1u);
    EXPECT_EQ(r.refusal->head_hash, blake(m1));
    EXPECT_EQ(t.lastPulled, 0u);

    r = commit(t, v, 3, blake(m1), cipher(5, 10));
    EXPECT_EQ(r.outcome, Outcome::GenerationRefused);
    EXPECT_EQ(r.refusal->reason, "out_of_order");
    r = commit(t, v, 2, blake("not the head"), cipher(5, 10));
    EXPECT_EQ(r.refusal->reason, "conflict");
    r = commit(t, v, 1, std::nullopt, cipher(64, 11));
    EXPECT_EQ(r.refusal->reason, "conflict");

    // An object it introduces is not staged here (unknown, or already in generation 1).
    r = commit(t, v, 2, blake(m1), cipher(5, 12), {vl::keykit::newUid()});
    EXPECT_EQ(r.outcome, Outcome::NotStaged);
    r = commit(t, v, 2, blake(m1), cipher(5, 12), {a});
    EXPECT_EQ(r.outcome, Outcome::NotStaged);

    const std::string m2 = cipher(5, 12);
    r = commit(t, v, 2, blake(m1), m2);
    EXPECT_EQ(r.outcome, Outcome::Committed);
    EXPECT_EQ(r.generation, 2u);

    // A first generation past 1 on a vault with none yet (the owner's numbering goes on).
    const auto w = host();
    HandlerTransport tw(w.owner.principal);
    const auto b = vl::keykit::newUid();
    ASSERT_EQ(put(tw, w, b, cipher(20, 13), 9).outcome, Outcome::Stored);
    const std::string m7 = cipher(30, 14);
    r = commit(tw, w, 7, blake("the generation before"), m7, {b});
    EXPECT_EQ(r.outcome, Outcome::Committed) << r.code;
    const auto gens = opq::generations(w.record.vault_id);
    ASSERT_EQ(gens.size(), 1u);
    EXPECT_EQ(gens[0].generation, 7u);
    EXPECT_EQ(read(tw, lane::generationAddress(w.record.vault_uid, 7)).bytes, m7);
}

TEST_F(OpaqueLaneDbTest, RangedReadsResume) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto id = vl::keykit::newUid();
    const std::string bytes = cipher(200000, 15);
    ASSERT_EQ(put(t, v, id, bytes, 1).outcome, Outcome::Stored);
    const auto what = lane::objectAddress(v.record.vault_uid, id);

    t.cutAfter = 70000;
    const auto first = read(t, what);
    EXPECT_EQ(first.result.outcome, Outcome::Interrupted);
    EXPECT_EQ(first.result.received, 70000u);
    EXPECT_EQ(first.result.hash, blake(bytes));
    t.cutAfter.reset();

    const auto rest = read(t, what, {.offset = first.result.received, .expected_hash = first.result.hash,
                                     .expected_size = bytes.size()});
    EXPECT_EQ(rest.result.outcome, Outcome::Complete) << rest.result.code;
    EXPECT_EQ(rest.result.http_status, 206u);
    EXPECT_TRUE(first.bytes + rest.bytes == bytes);

    // A resume on a hash that is not the object's gets the whole representation, which the client refuses.
    EXPECT_EQ(read(t, what, {.offset = 10, .expected_hash = blake("other")}).result.code, "etag_mismatch");
    // Past the end.
    const auto past = read(t, what, {.offset = bytes.size() + 1, .expected_hash = blake(bytes)});
    EXPECT_EQ(past.result.outcome, Outcome::RangeNotSatisfiable);
    EXPECT_EQ(past.result.http_status, 416u);
    EXPECT_TRUE(past.bytes.empty());
}

TEST_F(OpaqueLaneDbTest, MissingAndDamagedBytesAreTyped) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, vl::keykit::newUid())).result.outcome, Outcome::NotHeld);
    EXPECT_EQ(read(t, lane::generationAddress(v.record.vault_uid, 99)).result.outcome, Outcome::NotHeld);
    EXPECT_EQ(lane::head(t, lane::generationAddress(v.record.vault_uid, 99)).outcome, Outcome::NotHeld);

    const auto id = vl::keykit::newUid();
    ASSERT_EQ(put(t, v, id, cipher(5000, 16), 1).outcome, Outcome::Stored);
    std::filesystem::resize_file(opq::objectPath(v.record, id), 4000);
    const auto damaged = read(t, lane::objectAddress(v.record.vault_uid, id));
    EXPECT_EQ(damaged.result.outcome, Outcome::Damaged);
    EXPECT_EQ(damaged.result.code, opq::kBytesDamaged);
    EXPECT_TRUE(damaged.bytes.empty());
    EXPECT_EQ(lane::head(t, lane::objectAddress(v.record.vault_uid, id)).outcome, Outcome::Damaged);
}

TEST_F(OpaqueLaneDbTest, WritesDuringADumpAreToldToRetry) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto held = vl::keykit::newUid();
    ASSERT_EQ(put(t, v, held, cipher(100, 17), 1).outcome, Outcome::Stored);

    std::optional<lane::Result> object;
    std::optional<lane::Result> generation;
    std::optional<Read> reading;
    (void)opq::dump(v.record.vault_id, {.begin =
                                            [&](uint64_t) {
                                                object = put(t, v, vl::keykit::newUid(), cipher(100, 18), 2);
                                                generation = commit(t, v, 1, std::nullopt, cipher(10, 19), {held});
                                                reading = read(t, lane::objectAddress(v.record.vault_uid, held));
                                            },
                                        .write = [](std::span<const uint8_t>) {}});
    ASSERT_TRUE(object && generation && reading);
    EXPECT_EQ(object->outcome, Outcome::Busy);
    EXPECT_EQ(object->http_status, 503u);
    EXPECT_EQ(object->retry_after, std::chrono::seconds(lane::kRetryAfterSeconds));
    EXPECT_EQ(generation->outcome, Outcome::Busy);
    EXPECT_EQ(reading->result.outcome, Outcome::Complete);   // reads never wait on a dump
    // Afterwards the same writes go through.
    EXPECT_EQ(commit(t, v, 1, std::nullopt, cipher(10, 19), {held}).outcome, Outcome::Committed);
}

// The key owner tries again later, as while the vault is dumped: an older one knows that answer too.
TEST_F(OpaqueLaneDbTest, WritesWithoutDiskSpaceAreToldToRetry) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto id = vl::keykit::newUid();
    const auto disk = [](const uint64_t gigabytes) {
        vh::storage::disk::setSpaceForTesting([gigabytes] {
            return std::filesystem::space_info{.capacity = 1000ULL << 30, .free = gigabytes << 30, .available = gigabytes << 30};
        });
    };
    disk(4);
    const auto refused = put(t, v, id, cipher(100, 17), 1);
    disk(500);
    EXPECT_EQ(refused.outcome, Outcome::Busy);
    EXPECT_EQ(refused.retry_after, std::chrono::seconds(lane::kRetryAfterSeconds));
    EXPECT_EQ(put(t, v, id, cipher(100, 17), 1).outcome, Outcome::Stored);
}

TEST_F(OpaqueLaneDbTest, NotYoursUnknownAndNotOpaqueGetTheSameAnswer) {
    const auto v = host();
    const auto other = linkPeer();
    const auto unknown = vl::keykit::newUid();
    const auto local = ops::vaults::create(superUser, {.name = "ol_local_" + olTag(),
                                                       .type = vault::model::VaultType::Local,
                                                       .owner_id = superUser->id});
    const auto localUid = db::Transactions::exec("ol uid", [&](pqxx::work& txn) {
        return vh::crypto::id::fromUuid(
            txn.exec("SELECT uid::text FROM vault WHERE id = $1", pqxx::params{local->id}).one_field().as<std::string>());
    });
    const auto id = vl::keykit::newUid();
    const std::string bytes = cipher(10, 20);
    {
        HandlerTransport t(v.owner.principal);
        ASSERT_EQ(put(t, v, id, bytes, 1).outcome, Outcome::Stored);
    }

    // The same request bytes from each (vault uid, caller) pair; the answers must be identical.
    const auto requestFor = [&](const std::string& method, const lane::Address& a, const bool generation) {
        bhttp::request<bhttp::string_body> req{bhttp::string_to_verb(method), lane::target(a), 11};
        req.keep_alive(true);
        if (method == "PUT") {
            req.set(lane::kSizeHeader, std::to_string(bytes.size()));
            req.set(lane::kHashHeader, blake(bytes));
            if (generation) req.set(lane::kIntroducesHeader, "0");
            else req.set(lane::kSeqHeader, "1");
        }
        return req;
    };
    const auto answer = [&](const vh::peer::Principal& who, const opq::ObjectId& vaultUid, const std::string& method,
                            const bool generation) {
        const auto a = generation ? lane::generationAddress(vaultUid, 1) : lane::objectAddress(vaultUid, id);
        const auto req = requestFor(method, a, generation);
        if (method != "PUT") return flatten(po::serve(req, who));
        uint64_t pulled = 0;
        po::BodyStream body([&](std::span<char>) -> std::size_t {
            ++pulled;
            return 0;
        });
        auto out = flatten(po::put(req, who, bytes.size(), body));
        EXPECT_EQ(pulled, 0u) << method << " read a body before refusing";
        return out;
    };
    for (const auto& method : {std::string("GET"), std::string("HEAD"), std::string("PUT")}) {
        for (const bool generation : {false, true}) {
            const auto notYours = answer(other.principal, v.record.vault_uid, method, generation);
            const auto none = answer(v.owner.principal, unknown, method, generation);
            const auto notOpaque = answer(v.owner.principal, localUid, method, generation);
            EXPECT_EQ(notYours, none) << method << generation;
            EXPECT_EQ(notYours, notOpaque) << method << generation;
            EXPECT_TRUE(notYours.starts_with("404\n")) << notYours;
            EXPECT_NE(notYours.find("not_found"), std::string::npos);
        }
    }
    // The owner itself is served; the other caller's view of it never changed a thing.
    HandlerTransport mine(v.owner.principal);
    EXPECT_EQ(read(mine, lane::objectAddress(v.record.vault_uid, id)).bytes, bytes);

    // A revoked link: 403 peer_revoked, whatever it asks.
    ASSERT_TRUE(db::query::peer::Peers::revoke(v.owner.row.id));
    EXPECT_EQ(read(mine, lane::objectAddress(v.record.vault_uid, id)).result.code, "peer_revoked");
    const auto revoked = put(mine, v, vl::keykit::newUid(), bytes, 2);
    EXPECT_EQ(revoked.outcome, Outcome::Refused);
    EXPECT_EQ(revoked.code, "peer_revoked");
    EXPECT_EQ(revoked.http_status, 403u);
    EXPECT_EQ(mine.lastPulled, 0u);
}

TEST_F(OpaqueLaneDbTest, TheOwnersNodeIdFromAnotherKeyGetsTheSameAnswer) {
    const auto v = host();
    const auto id = vl::keykit::newUid();
    const std::string bytes = cipher(10, 24);
    {
        HandlerTransport t(v.owner.principal);
        ASSERT_EQ(put(t, v, id, bytes, 1).outcome, Outcome::Stored);
        ASSERT_EQ(commit(t, v, 1, std::nullopt, cipher(8, 25), {id}).outcome, Outcome::Committed);
    }
    const auto unknown = vl::keykit::newUid();
    // The owner re-linked with another attestation key: the same node id, a row whose pinned keys are not the one the
    // copy was accepted for.
    ASSERT_TRUE(db::query::peer::Peers::revoke(v.owner.row.id));
    const auto impostor = linkPeer(v.owner.row.node_id, 0x77);
    ASSERT_EQ(impostor.row.node_id, v.record.owner.node_id);

    const auto answer = [&](const vh::peer::Principal& who, const opq::ObjectId& vaultUid, const std::string& method,
                            const bool generation) {
        const auto a = generation ? lane::generationAddress(vaultUid, 1) : lane::objectAddress(vaultUid, id);
        bhttp::request<bhttp::string_body> req{bhttp::string_to_verb(method), lane::target(a), 11};
        req.keep_alive(true);
        if (method == "PUT") {
            req.set(lane::kSizeHeader, std::to_string(bytes.size()));
            req.set(lane::kHashHeader, blake(bytes));
            if (generation) req.set(lane::kIntroducesHeader, "0");
            else req.set(lane::kSeqHeader, "1");
            uint64_t pulled = 0;
            po::BodyStream body([&](std::span<char>) -> std::size_t {
                ++pulled;
                return 0;
            });
            auto out = flatten(po::put(req, who, bytes.size(), body));
            EXPECT_EQ(pulled, 0u);
            return out;
        }
        return flatten(po::serve(req, who));
    };
    for (const auto& method : {std::string("GET"), std::string("HEAD"), std::string("PUT")}) {
        for (const bool generation : {false, true}) {
            const auto refused = answer(impostor.principal, v.record.vault_uid, method, generation);
            EXPECT_EQ(refused, answer(impostor.principal, unknown, method, generation)) << method << generation;
            EXPECT_TRUE(refused.starts_with("404\n")) << refused;
            EXPECT_NE(refused.find("not_found"), std::string::npos);
        }
    }

    // Re-linked with the key the copy was accepted for: served again.
    ASSERT_TRUE(db::query::peer::Peers::revoke(impostor.row.id));
    const auto same = linkPeer(v.owner.row.node_id, 0x41);
    HandlerTransport t(same.principal);
    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, id)).bytes, bytes);
    EXPECT_EQ(lane::head(t, lane::generationAddress(v.record.vault_uid, 1)).outcome, Outcome::Complete);
}

TEST_F(OpaqueLaneDbTest, OnlyUidsIdsSizesHashesAndNumbersCrossTheLane) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto a = vl::keykit::newUid();
    const auto b = vl::keykit::newUid();
    const std::string m1 = cipher(40, 21);
    ASSERT_EQ(put(t, v, a, cipher(1000, 22), 1).outcome, Outcome::Stored);
    ASSERT_EQ(put(t, v, b, "", 2).outcome, Outcome::Stored);
    ASSERT_EQ(put(t, v, b, "", 2).outcome, Outcome::AlreadyHeld);
    ASSERT_EQ(commit(t, v, 1, std::nullopt, m1, {a, b}).outcome, Outcome::Committed);
    ASSERT_EQ(commit(t, v, 2, blake(m1), cipher(5, 23)).outcome, Outcome::Committed);
    ASSERT_EQ(commit(t, v, 2, blake(m1), cipher(5, 23)).outcome, Outcome::GenerationRefused);
    (void)lane::head(t, lane::objectAddress(v.record.vault_uid, a));
    (void)lane::head(t, lane::generationAddress(v.record.vault_uid, 1));
    t.cutAfter = 100;
    const auto part = read(t, lane::objectAddress(v.record.vault_uid, a));
    t.cutAfter.reset();
    (void)read(t, lane::objectAddress(v.record.vault_uid, a),
               {.offset = part.result.received, .expected_hash = part.result.hash});
    (void)read(t, lane::generationAddress(v.record.vault_uid, 2));
    ASSERT_GE(t.captured.size(), 11u);

    const std::regex target("^/peer/opaque/[0-9a-z]{26}/(o/[0-9a-z]{26}|m/[1-9][0-9]*)$");
    const std::regex digits("^[0-9]+$");
    const std::regex hash("^[0-9a-f]{64}$");
    const std::regex quotedHash("^\"[0-9a-f]{64}\"$");
    const std::regex range("^bytes=[0-9]+-$");
    const std::set<std::string> fixed{"application/octet-stream"};
    for (const auto& c : t.captured) {
        EXPECT_TRUE(std::regex_match(c.target, target)) << c.target;
        EXPECT_TRUE(c.method == "GET" || c.method == "HEAD" || c.method == "PUT") << c.method;
        for (const auto& [name, value] : c.headers) {
            const bool ok = std::regex_match(value, digits) || std::regex_match(value, hash) ||
                            std::regex_match(value, quotedHash) || std::regex_match(value, range) ||
                            fixed.contains(value);
            EXPECT_TRUE(ok) << name << ": " << value;
        }
        if (c.introduces.empty()) continue;
        const auto list = json::parse(c.introduces);
        ASSERT_TRUE(list.is_array());
        for (const auto& id : list) {
            ASSERT_TRUE(id.is_string());
            EXPECT_TRUE(std::regex_match(id.get<std::string>(), std::regex("^[0-9a-z]{26}$"))) << id;
        }
    }
    // Every target names this vault's uid.
    for (const auto& c : t.captured)
        EXPECT_NE(c.target.find(vl::keykit::toBase32(v.record.vault_uid)), std::string::npos);
}


// ===================================================================================================== kept connections

TEST_F(OpaqueLaneDbTest, AKeptConnectionCarriesRequestsUntilABodyIsLeftUnread) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto a = vl::keykit::newUid();
    const auto b = vl::keykit::newUid();
    const auto c = vl::keykit::newUid();
    const std::string bytesA = cipher(300000, 30);
    ASSERT_EQ(put(t, v, a, bytesA, 1).outcome, Outcome::Stored);
    ASSERT_EQ(put(t, v, b, cipher(10, 31), 1).outcome, Outcome::Stored);
    ASSERT_EQ(put(t, v, c, "", 1).outcome, Outcome::Stored);
    const std::string manifest = cipher(70, 32);
    ASSERT_EQ(commit(t, v, 1, std::nullopt, manifest, {a, b, c}).outcome, Outcome::Committed);
    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, a)).bytes, bytesA);
    EXPECT_EQ(lane::head(t, lane::generationAddress(v.record.vault_uid, 1)).outcome, Outcome::Complete);
    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, vl::keykit::newUid())).result.outcome, Outcome::NotHeld);
    // Bodies read whole, refusals with their small bodies: one connection for all seven.
    EXPECT_EQ(t.connections->requests, 7u);
    EXPECT_EQ(t.connections->opened, 1u);
    EXPECT_TRUE(t.connectionOpen());

    // A body read to its end and then refused (the hash): the connection is still clean.
    EXPECT_EQ(put(t, v, vl::keykit::newUid(), cipher(500, 33), 2, blake("other")).outcome, Outcome::Mismatch);
    EXPECT_EQ(t.lastPulled, 500u);
    EXPECT_TRUE(t.connectionOpen());
    EXPECT_EQ(t.connections->opened, 1u);

    // Answered before its body (held already): the body was never sent, so the host closes rather than resynchronise.
    EXPECT_EQ(put(t, v, a, bytesA, 1).outcome, Outcome::AlreadyHeld);
    EXPECT_EQ(t.lastPulled, 0u);
    EXPECT_FALSE(t.connectionOpen());
    // A generation refused before its body (a replay) likewise; the next request goes on a new connection.
    EXPECT_EQ(commit(t, v, 1, std::nullopt, manifest, {a, b, c}).outcome, Outcome::GenerationRefused);
    EXPECT_FALSE(t.connectionOpen());
    EXPECT_EQ(t.connections->opened, 2u);
    // Part of a body read, then refused (the introduced list names nothing staged; the manifest behind it, larger than
    // one pull, unread): closed too.
    EXPECT_EQ(commit(t, v, 2, blake(manifest), cipher(200000, 34), {vl::keykit::newUid()}).outcome, Outcome::NotStaged);
    EXPECT_LT(t.lastPulled, 200000u);
    EXPECT_FALSE(t.connectionOpen());
    // A body whose connection fails while the host reads it: dropped unanswered.
    t.failBodyAfter = 100;
    EXPECT_EQ(put(t, v, vl::keykit::newUid(), cipher(1000, 35), 3).outcome, Outcome::Interrupted);
    t.failBodyAfter.reset();
    EXPECT_FALSE(t.connectionOpen());
    // An answer the client stops reading (a resume on other bytes, refused before the body): the client closes it.
    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, a), {.offset = 10, .expected_hash = std::string(64, 'e')})
                  .result.code,
              "etag_mismatch");
    EXPECT_FALSE(t.connectionOpen());
    EXPECT_EQ(t.connections->opened, 5u);
    EXPECT_EQ(t.connections->requests, 13u);
}

TEST_F(OpaqueLaneDbTest, EveryRequestOnAKeptConnectionIsResolvedAgain) {
    const auto v = host();
    HandlerTransport t(v.owner.principal);
    const auto id = vl::keykit::newUid();
    const std::string bytes = cipher(4000, 40);
    ASSERT_EQ(put(t, v, id, bytes, 1).outcome, Outcome::Stored);
    ASSERT_EQ(read(t, lane::objectAddress(v.record.vault_uid, id)).bytes, bytes);

    // The copy closed between two requests (its link ended, slice G1): not_found on the same connection.
    const auto w = host();
    HandlerTransport u(w.owner.principal);
    ASSERT_EQ(put(u, w, id, bytes, 1).outcome, Outcome::Stored);
    ASSERT_EQ(read(u, lane::objectAddress(w.record.vault_uid, id)).bytes, bytes);
    opq::close(w.record.vault_id);
    const auto closed = read(u, lane::objectAddress(w.record.vault_uid, id));
    EXPECT_EQ(closed.result.code, "not_found");
    EXPECT_TRUE(closed.bytes.empty());
    EXPECT_EQ(put(u, w, vl::keykit::newUid(), bytes, 2).code, "not_found");
    EXPECT_EQ(u.connections->opened, 1u) << "the same connection, refused per request";

    // The copy removed between two requests: not_found, the same bytes as for a vault never held.
    const auto x = host();
    HandlerTransport r(x.owner.principal);
    ASSERT_EQ(put(r, x, id, bytes, 1).outcome, Outcome::Stored);
    (void)opq::remove(x.record.vault_id);
    EXPECT_EQ(read(r, lane::objectAddress(x.record.vault_uid, id)).result.code, "not_found");
    EXPECT_EQ(lane::head(r, lane::objectAddress(x.record.vault_uid, id)).code, "not_found");
    EXPECT_EQ(r.connections->opened, 1u);

    // The link's key replaced between two requests, then the link revoked: peer_revoked, and the host closes.
    db::Transactions::exec("replace key", [&](pqxx::work& txn) {
        txn.exec("UPDATE peer SET spki_sha256 = $1 WHERE id = $2", pqxx::params{std::string(64, 'c'), v.owner.row.id});
    });
    const auto replaced = read(t, lane::objectAddress(v.record.vault_uid, id));
    EXPECT_EQ(replaced.result.code, "peer_revoked");
    EXPECT_EQ(replaced.result.http_status, 403u);
    EXPECT_TRUE(replaced.bytes.empty());
    EXPECT_FALSE(t.connectionOpen()) << "a revoked link gets its answer and nothing more on that connection";
    db::Transactions::exec("restore key", [&](pqxx::work& txn) {
        txn.exec("UPDATE peer SET spki_sha256 = $1 WHERE id = $2", pqxx::params{v.owner.row.spki_sha256, v.owner.row.id});
    });
    ASSERT_EQ(read(t, lane::objectAddress(v.record.vault_uid, id)).bytes, bytes);
    ASSERT_TRUE(t.connectionOpen());
    const auto opened = t.connections->opened;
    ASSERT_TRUE(db::query::peer::Peers::revoke(v.owner.row.id));
    EXPECT_EQ(read(t, lane::objectAddress(v.record.vault_uid, id)).result.code, "peer_revoked");
    EXPECT_EQ(put(t, v, vl::keykit::newUid(), bytes, 2).code, "peer_revoked");
    EXPECT_EQ(t.lastPulled, 0u);
    EXPECT_EQ(t.connections->opened, opened + 1) << "the revoked answer closed the kept one";
    EXPECT_FALSE(t.connectionOpen());
}

}
