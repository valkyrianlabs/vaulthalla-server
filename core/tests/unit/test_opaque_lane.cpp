// The encrypted mirror's object lane, DB-free (#554 slice D; peer/OpaqueClient.hpp): the addresses (one spelling each,
// nothing but uid, id and number), the status mapping both halves use, and the client's reading of answers through a
// scripted transport: refusals become typed results (busy with its Retry-After, a refused generation with the head,
// HEAD's code from X-VH-Code, 416 without a body), a resume asks for its range on the hash it continues and refuses
// an answer for other bytes before any body, a body longer than announced is cut, an interruption keeps what arrived.
// Kept connections: which requests may be sent again after a kept connection turned out closed, and the host's rule
// for keeping one (the cap, a request or answer that closes, peer_revoked, a PUT body not read to its end).
// The host half and the round trips run against the store in OpaqueLaneDbTest.

#include "peer/OpaqueClient.hpp"
#include "protocols/device/PeerOpaque.hpp"
#include "vault/opaque/Store.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <vl/keykit/uid.hpp>

#include <cctype>
#include <cstring>
#include <map>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace vh::test_opaque_lane {

namespace lane = vh::peer::opaque;
namespace object = vh::peer::object;
namespace po = vh::protocols::device::peer_opaque;
namespace http = vh::protocols::http;
namespace bhttp = boost::beast::http;
using lane::Outcome;

// Answers every request with one scripted answer and records what was asked.
class ScriptedTransport final : public lane::Transport {
public:
    lane::Header header{};
    std::string body{};
    object::FetchStatus status{object::FetchStatus::Complete};
    std::optional<std::size_t> cutAfter{};   // deliver this many body bytes, then report Interrupted
    bool pullBody{false};                    // the host asks for the request's body (100 Continue)

    std::vector<lane::Request> requests{};
    std::string pulled{};

    lane::Exchange exchange(const lane::Request& request, const object::HeaderSink& onHeader,
                            const object::BodySink& onBody) override {
        requests.push_back(request);
        if (pullBody && request.bodyLength) {
            std::vector<uint8_t> chunk(1000);
            while (pulled.size() < *request.bodyLength) {
                const auto n = request.body(std::span<uint8_t>(chunk.data(), chunk.size()));
                if (n == 0) break;
                pulled.append(reinterpret_cast<const char*>(chunk.data()), n);
            }
        }
        lane::Exchange ex{.status = status, .http_status = header.status, .address = "host:1"};
        if (status != object::FetchStatus::Complete && !cutAfter) return ex;
        ex.status = object::FetchStatus::Complete;
        if (!onHeader(header) || request.method == "HEAD") return ex;
        const auto deliver = cutAfter ? std::min(*cutAfter, body.size()) : body.size();
        for (std::size_t at = 0; at < deliver; at += 7) {
            const auto n = std::min<std::size_t>(7, deliver - at);
            ex.received += n;
            if (!onBody(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()) + at, n))) return ex;
        }
        if (cutAfter) ex.status = object::FetchStatus::Interrupted;
        return ex;
    }
};

lane::Header answer(const unsigned status, std::vector<std::pair<std::string, std::string>> fields = {},
                    std::optional<uint64_t> length = std::nullopt) {
    return {.status = status, .fields = std::move(fields), .contentLength = length};
}

std::string refusalBody(const std::string& code, nlohmann::json extra = nlohmann::json::object()) {
    extra["code"] = code;
    extra["error"] = "x";
    return extra.dump();
}

const std::string kHash(64, 'a');
const std::string kOther(64, 'b');

TEST(OpaqueLaneAddress, RoundTripsInOneSpellingOnly) {
    const auto vault = vl::keykit::newUid();
    const auto id = vl::keykit::newUid();
    const auto o = lane::target(lane::objectAddress(vault, id));
    EXPECT_EQ(o, "/peer/opaque/" + vl::keykit::toBase32(vault) + "/o/" + vl::keykit::toBase32(id));
    const auto parsed = lane::parseTarget(o);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->kind, lane::Address::Kind::Object);
    EXPECT_EQ(parsed->vault, vault);
    EXPECT_EQ(parsed->object, id);

    const auto m = lane::target(lane::generationAddress(vault, 42));
    EXPECT_EQ(m, "/peer/opaque/" + vl::keykit::toBase32(vault) + "/m/42");
    ASSERT_TRUE(lane::parseTarget(m));
    EXPECT_EQ(lane::parseTarget(m)->generation, 42u);
    EXPECT_TRUE(lane::parseTarget("/peer/opaque/" + vl::keykit::toBase32(vault) + "/m/9223372036854775807"));

    std::string upper = vl::keykit::toBase32(id);
    for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    const auto base = "/peer/opaque/" + vl::keykit::toBase32(vault);
    for (const std::string& bad : std::vector<std::string>{base + "/m/0", base + "/m/042", base + "/m/-1", base + "/m/9223372036854775808",
                                  base + "/m/", base + "/o/", base + "/x/1", base + "/o/" + upper,
                                  base + "/o/" + vl::keykit::toBase32(id) + "/", base + "/m/1?x=1", base + "/m/1%30",
                                  base, std::string("/peer/opaque/"), std::string("/peer/object/a/b/c"),
                                  "/peer/opaque/nope/o/" + vl::keykit::toBase32(id)})
        EXPECT_FALSE(lane::parseTarget(bad)) << bad;
    EXPECT_THROW((void)lane::target(lane::generationAddress(vault, 0)), std::invalid_argument);
    EXPECT_EQ(lane::etagOf(kHash), "\"" + kHash + "\"");
}

TEST(OpaqueLaneMapping, EveryCodeHasOneStatusAndOneOutcome) {
    std::set<std::string_view> codes;
    for (const auto& m : lane::mappings()) {
        EXPECT_TRUE(codes.insert(m.code).second) << m.code;
        EXPECT_EQ(lane::statusFor(m.code), m.status) << m.code;
        EXPECT_EQ(lane::outcomeFor(m.status, m.code), m.outcome) << m.code;
    }
    // Every refusal the store raises on an owner instruction or read has a row (the owner mismatch never crosses: it
    // is answered as not_found).
    for (const auto code : {vault::opaque::kSizeMismatch, vault::opaque::kHashMismatch, vault::opaque::kObjectConflict,
                            vault::opaque::kGenerationRefused, vault::opaque::kObjectsNotStaged, vault::opaque::kBusy,
                            vault::opaque::kRangeNotSatisfiable, vault::opaque::kBytesDamaged, lane::kNotFound,
                            lane::kNotHeld})
        EXPECT_TRUE(codes.contains(code)) << code;
    EXPECT_FALSE(codes.contains(vault::opaque::kOwnerMismatch));
    EXPECT_EQ(lane::statusFor(vault::opaque::kBusy), 503u);
    EXPECT_EQ(lane::statusFor(lane::kNotFound), 404u);
    EXPECT_EQ(lane::statusFor("something_else"), 500u);
    EXPECT_EQ(lane::outcomeFor(416, ""), Outcome::RangeNotSatisfiable);
    EXPECT_EQ(lane::outcomeFor(418, "teapot"), Outcome::Refused);
}

TEST(OpaqueLaneClient, PutsStateTheirFactsAndReadTheAnswer) {
    const auto vault = vl::keykit::newUid();
    const auto id = vl::keykit::newUid();
    const std::string bytes = "ciphertext!";
    std::size_t offset = 0;
    const lane::Source source = [&](std::span<uint8_t> out) {
        const auto n = std::min(out.size(), bytes.size() - offset);
        std::memcpy(out.data(), bytes.data() + offset, n);
        offset += n;
        return n;
    };

    ScriptedTransport t;
    t.pullBody = true;
    t.header = answer(201);
    auto r = lane::putObject(t, vault, {.id = id, .seq = 3, .size = bytes.size(), .hash = kHash}, source);
    EXPECT_EQ(r.outcome, Outcome::Stored);
    ASSERT_EQ(t.requests.size(), 1u);
    const auto& req = t.requests[0];
    EXPECT_EQ(req.method, "PUT");
    EXPECT_EQ(req.target, lane::target(lane::objectAddress(vault, id)));
    EXPECT_EQ(req.bodyLength, bytes.size());
    EXPECT_EQ(t.pulled, bytes);
    std::map<std::string, std::string> h(req.headers.begin(), req.headers.end());
    EXPECT_EQ(h["X-VH-Size"], std::to_string(bytes.size()));
    EXPECT_EQ(h["X-VH-Content-Hash"], kHash);
    EXPECT_EQ(h["X-VH-Seq"], "3");

    ScriptedTransport held;
    held.header = answer(200);
    EXPECT_EQ(lane::putObject(held, vault, {.id = id, .seq = 3, .size = 1, .hash = kHash}, source).outcome,
              Outcome::AlreadyHeld);

    // A generation: the introduced ids first, as a JSON array whose length is stated, then the manifest.
    const auto a = vl::keykit::newUid();
    const auto b = vl::keykit::newUid();
    ScriptedTransport g;
    g.pullBody = true;
    g.header = answer(201);
    g.body = nlohmann::json{{"generation", 2}, {"hash", kHash}, {"size", 11}}.dump();
    offset = 0;
    r = lane::putGeneration(
        g, vault, {.generation = 2, .parent_hash = kOther, .size = bytes.size(), .hash = kHash, .introduces = {a, b}},
        source);
    EXPECT_EQ(r.outcome, Outcome::Committed);
    EXPECT_EQ(r.generation, 2u);
    const auto preamble = nlohmann::json::array({vl::keykit::toBase32(a), vl::keykit::toBase32(b)}).dump();
    EXPECT_EQ(g.pulled, preamble + bytes);
    std::map<std::string, std::string> gh(g.requests[0].headers.begin(), g.requests[0].headers.end());
    EXPECT_EQ(gh["X-VH-Introduces-Length"], std::to_string(preamble.size()));
    EXPECT_EQ(gh["X-VH-Parent-Hash"], kOther);
    EXPECT_EQ(g.requests[0].bodyLength, preamble.size() + bytes.size());
    EXPECT_EQ(g.requests[0].target, lane::target(lane::generationAddress(vault, 2)));
}

TEST(OpaqueLaneClient, RefusalsBecomeTypedResults) {
    const auto vault = vl::keykit::newUid();
    const lane::Source none = [](std::span<uint8_t>) { return std::size_t{0}; };
    const lane::ObjectFacts facts{.id = vl::keykit::newUid(), .seq = 1, .size = 0, .hash = kHash};

    const auto put = [&](const unsigned status, const std::string& body, std::vector<std::pair<std::string, std::string>> f = {}) {
        ScriptedTransport t;
        t.header = answer(status, std::move(f));
        t.body = body;
        return lane::putObject(t, vault, facts, none);
    };
    auto r = put(503, refusalBody("opaque_vault_busy"), {{"Retry-After", "7"}});
    EXPECT_EQ(r.outcome, Outcome::Busy);
    EXPECT_EQ(r.retry_after, std::chrono::seconds(7));
    EXPECT_EQ(put(503, refusalBody("opaque_vault_busy")).retry_after, std::chrono::seconds(lane::kRetryAfterSeconds));
    EXPECT_EQ(put(409, refusalBody("opaque_object_conflict")).outcome, Outcome::Conflict);
    EXPECT_EQ(put(422, refusalBody("opaque_hash_mismatch")).outcome, Outcome::Mismatch);
    EXPECT_EQ(put(422, refusalBody("opaque_size_mismatch")).outcome, Outcome::Mismatch);
    r = put(404, refusalBody("not_found"));
    EXPECT_EQ(r.outcome, Outcome::Refused);
    EXPECT_EQ(r.code, "not_found");
    EXPECT_EQ(put(403, refusalBody("peer_revoked")).outcome, Outcome::Refused);
    r = put(502, "<html>proxy</html>");
    EXPECT_EQ(r.outcome, Outcome::Refused);
    EXPECT_EQ(r.code, "http_502");

    ScriptedTransport g;
    g.header = answer(409);
    g.body = refusalBody("opaque_generation_refused", {{"reason", "replay"}, {"head", 5}, {"head_hash", kOther}});
    r = lane::putGeneration(g, vault, {.generation = 5, .size = 0, .hash = kHash}, none);
    EXPECT_EQ(r.outcome, Outcome::GenerationRefused);
    ASSERT_TRUE(r.refusal);
    EXPECT_EQ(r.refusal->reason, "replay");
    EXPECT_EQ(r.refusal->head, 5u);
    EXPECT_EQ(r.refusal->head_hash, kOther);
    g.body = refusalBody("opaque_objects_not_staged");
    EXPECT_EQ(lane::putGeneration(g, vault, {.generation = 5, .size = 0, .hash = kHash}, none).outcome,
              Outcome::NotStaged);

    // HEAD has no body: the code comes from X-VH-Code.
    const auto what = lane::objectAddress(vault, facts.id);
    ScriptedTransport h;
    h.header = answer(404, {{"X-VH-Code", "opaque_not_held"}});
    EXPECT_EQ(lane::head(h, what).outcome, Outcome::NotHeld);
    h.header = answer(404, {{"X-VH-Code", "not_found"}});
    EXPECT_EQ(lane::head(h, what).outcome, Outcome::Refused);
    h.header = answer(500, {{"X-VH-Code", "opaque_bytes_damaged"}});
    EXPECT_EQ(lane::head(h, what).outcome, Outcome::Damaged);
    h.header = answer(200, {{"ETag", lane::etagOf(kHash)}, {"X-VH-Seq", "9"}}, 1234);
    r = lane::head(h, what);
    EXPECT_EQ(r.outcome, Outcome::Complete);
    EXPECT_EQ(r.total, 1234u);
    EXPECT_EQ(r.hash, kHash);
    EXPECT_EQ(r.seq, 9u);

    ScriptedTransport range;
    range.header = answer(416, {{"Content-Range", "bytes */10"}});
    std::string got;
    const lane::Sink sink = [&](std::span<const uint8_t> b) { got.append(b.begin(), b.end()); };
    EXPECT_EQ(lane::get(range, what, {.offset = 50, .expected_hash = kHash}, sink).outcome,
              Outcome::RangeNotSatisfiable);

    ScriptedTransport down;
    down.status = object::FetchStatus::Unreachable;
    EXPECT_EQ(lane::get(down, what, {}, sink).outcome, Outcome::Unreachable);
    EXPECT_TRUE(got.empty());
}

TEST(OpaqueLaneClient, ReadsResumeOnTheHashTheyContinue) {
    const auto vault = vl::keykit::newUid();
    const auto what = lane::generationAddress(vault, 3);
    const std::string bytes = "0123456789abcdefghij";
    std::string got;
    const lane::Sink sink = [&](std::span<const uint8_t> b) { got.append(b.begin(), b.end()); };

    // The first attempt breaks off after 9 bytes: they are kept, with the hash the answer named.
    ScriptedTransport first;
    first.header = answer(200, {{"ETag", lane::etagOf(kHash)}, {"X-VH-Parent-Hash", kOther}}, bytes.size());
    first.body = bytes;
    first.cutAfter = 9;
    auto r = lane::get(first, what, {}, sink);
    EXPECT_EQ(r.outcome, Outcome::Interrupted);
    EXPECT_EQ(r.received, 9u);
    EXPECT_EQ(r.hash, kHash);
    EXPECT_EQ(r.parent_hash, kOther);
    EXPECT_EQ(got, bytes.substr(0, 9));

    ScriptedTransport rest;
    rest.header = answer(206, {{"ETag", lane::etagOf(kHash)}, {"Content-Range", "bytes 9-19/20"}}, 11);
    rest.body = bytes.substr(9);
    r = lane::get(rest, what, {.offset = 9, .expected_hash = kHash, .expected_size = bytes.size()}, sink);
    EXPECT_EQ(r.outcome, Outcome::Complete);
    EXPECT_EQ(r.received, 11u);
    EXPECT_EQ(r.total, 20u);
    EXPECT_EQ(got, bytes);
    std::map<std::string, std::string> h(rest.requests[0].headers.begin(), rest.requests[0].headers.end());
    EXPECT_EQ(h["Range"], "bytes=9-");
    EXPECT_EQ(h["If-Range"], lane::etagOf(kHash));

    // Nothing left: complete without asking. A resume without the hash it continues is not sent.
    ScriptedTransport idle;
    EXPECT_EQ(lane::get(idle, what, {.offset = 20, .expected_hash = kHash, .expected_size = 20}, sink).outcome,
              Outcome::Complete);
    EXPECT_EQ(lane::get(idle, what, {.offset = 4}, sink).code, "no_validator");
    EXPECT_TRUE(idle.requests.empty());

    // Other bytes than the ones resumed (the whole representation, or another hash): refused before any body.
    got.clear();
    ScriptedTransport whole;
    whole.header = answer(200, {{"ETag", lane::etagOf(kHash)}}, 20);
    whole.body = bytes;
    EXPECT_EQ(lane::get(whole, what, {.offset = 9, .expected_hash = kHash}, sink).code, "range_ignored");
    ScriptedTransport other;
    other.header = answer(200, {{"ETag", lane::etagOf(kOther)}}, 20);
    other.body = bytes;
    EXPECT_EQ(lane::get(other, what, {.expected_hash = kHash}, sink).code, "etag_mismatch");
    ScriptedTransport sized;
    sized.header = answer(200, {{"ETag", lane::etagOf(kHash)}}, 20);
    sized.body = bytes;
    EXPECT_EQ(lane::get(sized, what, {.expected_size = 21}, sink).code, "size_mismatch");
    EXPECT_TRUE(got.empty());

    // Longer than announced: cut where it says it ends.
    ScriptedTransport longer;
    longer.header = answer(200, {{"ETag", lane::etagOf(kHash)}}, 5);
    longer.body = bytes;
    r = lane::get(longer, what, {}, sink);
    EXPECT_EQ(r.code, "too_long");
    EXPECT_LE(got.size(), 5u);
}

// ===================================================================================================== kept connections

TEST(OpaqueLaneKeptConnection, OnlyARequestNoHostCanHaveActedOnIsSentAgain) {
    EXPECT_TRUE(object::resendable("GET", false));
    EXPECT_TRUE(object::resendable("HEAD", false));
    EXPECT_TRUE(object::resendable("PUT", false)) << "nothing of its body sent: it waits for 100 Continue";
    EXPECT_FALSE(object::resendable("PUT", true));
    EXPECT_FALSE(object::resendable("POST", false));
    EXPECT_FALSE(object::resendable("DELETE", false));
}

TEST(OpaqueLaneKeptConnection, TheHostKeepsAConnectionOnlyWhileEveryRuleHolds) {
    const auto requestOf = [](const bhttp::verb method, const bool keepAlive = true) {
        http::request req{method, "/peer/opaque/x", 11};
        req.keep_alive(keepAlive);
        return req;
    };
    const auto respond = [](const http::request& req, const std::string& code = {}) -> http::model::preview::Response {
        http::string_response res{code.empty() ? bhttp::status::ok : bhttp::status::forbidden, 11};
        if (!code.empty()) res.set("X-VH-Code", code);
        res.keep_alive(req.keep_alive());
        return res;
    };
    const auto getReq = requestOf(bhttp::verb::get);
    EXPECT_TRUE(po::keepsConnection(getReq, respond(getReq), 1));
    EXPECT_TRUE(po::keepsConnection(getReq, respond(getReq), po::kMaxRequestsPerConnection - 1));
    EXPECT_FALSE(po::keepsConnection(getReq, respond(getReq), po::kMaxRequestsPerConnection)) << "the cap's last one";
    const auto closing = requestOf(bhttp::verb::get, false);
    EXPECT_FALSE(po::keepsConnection(closing, respond(closing), 1)) << "the client asked to close";
    EXPECT_FALSE(po::keepsConnection(getReq, respond(getReq, std::string(lane::kPeerRevoked)), 1)) << "revoked: nothing more";
    EXPECT_TRUE(po::keepsConnection(getReq, respond(getReq, std::string(lane::kNotFound)), 1));

    const auto putReq = requestOf(bhttp::verb::put);
    const std::string bytes(1000, 'x');
    std::size_t at = 0;
    po::BodyStream whole([&](const std::span<char> out) {
        const auto n = std::min(out.size(), bytes.size() - at);
        std::memcpy(out.data(), bytes.data() + at, n);
        at += n;
        return n;
    });
    std::string sink(1000, '\0');
    whole.read(sink.data(), 1000);
    EXPECT_TRUE(po::keepsConnection(putReq, respond(putReq), 1, &whole, 1000u));
    EXPECT_FALSE(po::keepsConnection(putReq, respond(putReq), 1, &whole, 1001u)) << "a byte left unread";
    EXPECT_FALSE(po::keepsConnection(putReq, respond(putReq), 1, nullptr, 1000u));
    EXPECT_FALSE(po::keepsConnection(putReq, respond(putReq), 1, &whole, std::nullopt)) << "no length: body unread";
    po::BodyStream untouched([](std::span<char>) -> std::size_t { return 0; });
    EXPECT_FALSE(po::keepsConnection(putReq, respond(putReq), 1, &untouched, 10u));
    EXPECT_TRUE(po::keepsConnection(putReq, respond(putReq), 1, &untouched, 0u)) << "an empty body is read by its header";
    po::BodyStream broken([](std::span<char>) -> std::size_t { throw std::runtime_error("reset"); });
    (void)broken.get();
    EXPECT_FALSE(po::keepsConnection(putReq, respond(putReq), 1, &broken, 0u));
}

}
