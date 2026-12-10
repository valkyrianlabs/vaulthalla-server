// Opaque copies, the wire's choke point (#554 slice B+C; mirror/opaque/Wire.hpp, .claude/context/opaque-mirror.md).
// DB-free: every peer.opaque.* message is built and parsed against its member allowlist, so nothing but ids, numbers,
// codes, the display name and a key fingerprint can cross; the router admits exactly these commands on a linked
// server's session; a peer.hello names what the sender can do (opaque_copy); the fingerprint is SHA-256 of the key.

#include "crypto/id/ObjectUid.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "protocols/ws/Router.hpp"

#include <gtest/gtest.h>
#include <vl/keykit/uid.hpp>
#include <nlohmann/json.hpp>

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace vh::test_opaque_mirror_wire {

namespace wire = vh::mirror::opaque::wire;
using json = nlohmann::json;

json goodOffer() {
    return {{"link_uid", "0b6f5e1c-3d2a-4c8b-9e7f-1a2b3c4d5e6f"},
            {"vault_uid", vl::keykit::toBase32(vh::crypto::id::newObjectUid())},
            {"display_name", "Photos"},
            {"size_bytes", 12345},
            {"retention", 5},
            {"key_fingerprint", std::string(64, 'a')},
            {"boundary", std::string(wire::kBoundary)}};
}

TEST(OpaqueMirrorWire, EveryCommandIsAPeerWireCommand) {
    ASSERT_EQ(wire::commands().size(), 16u);
    for (const auto c : wire::commands()) {
        EXPECT_TRUE(protocols::ws::Router::isPeerWireCommand(c)) << c;
        EXPECT_NE(wire::allowlist(c), nullptr) << c;
        EXPECT_NE(wire::replyAllowlist(c), nullptr) << c;
    }
    EXPECT_EQ(wire::allowlist("peer.mirror.offer"), nullptr) << "the keyed mirror's offer is not an opaque message";
    EXPECT_FALSE(protocols::ws::Router::isPeerWireCommand("peer.opaque.manifest")) << "fail closed";
    EXPECT_FALSE(protocols::ws::Router::isPeerWireCommand("peer.opaque.keys")) << "fail closed";
}

TEST(OpaqueMirrorWire, AMemberOutsideTheAllowlistIsNeverBuiltAndRefusedOnArrival) {
    EXPECT_NO_THROW((void)wire::build(wire::kOffer, goodOffer()));
    EXPECT_NO_THROW((void)wire::parse(wire::kOffer, goodOffer()));
    // What the keyed mirror's offer carries, or what a host must never take from a payload.
    for (const auto* extra : {"description", "name", "path", "owner", "owner_node_id", "owner_user", "root_uid",
                              "quota", "file_count", "role", "key", "envelope", "versions"}) {
        auto p = goodOffer();
        p[extra] = "x";
        EXPECT_THROW((void)wire::build(wire::kOffer, p), std::logic_error) << extra;
        EXPECT_THROW((void)wire::parse(wire::kOffer, p), ops::Invalid) << extra;
    }
    auto answer = json{{"link_uid", "0b6f5e1c-3d2a-4c8b-9e7f-1a2b3c4d5e6f"}, {"decision", "declined"},
                       {"reason", "declined"}};
    EXPECT_NO_THROW((void)wire::build(wire::kAnswer, answer));
    answer["detail"] = "free text";
    EXPECT_THROW((void)wire::build(wire::kAnswer, answer), std::logic_error) << "no free text in an answer";
    EXPECT_THROW((void)wire::build("peer.opaque.manifest", json::object()), std::logic_error);
    EXPECT_THROW((void)wire::parse("peer.mirror.offer", goodOffer()), ops::Invalid);
}

TEST(OpaqueMirrorWire, EveryMemberHasItsKind) {
    const auto refused = [](const char* key, const json& value) {
        auto p = goodOffer();
        p[key] = value;
        try {
            (void)wire::parse(wire::kOffer, p);
        } catch (const ops::Invalid&) {
            return true;
        }
        return false;
    };
    EXPECT_TRUE(refused("link_uid", "not-a-uuid"));
    EXPECT_TRUE(refused("link_uid", "0B6F5E1C-3D2A-4C8B-9E7F-1A2B3C4D5E6F")) << "lower case only";
    EXPECT_TRUE(refused("vault_uid", "short"));
    EXPECT_TRUE(refused("display_name", ""));
    EXPECT_TRUE(refused("display_name", std::string(101, 'x')));
    EXPECT_TRUE(refused("display_name", "two\nlines"));
    EXPECT_FALSE(refused("display_name", std::string(100, 'x')));
    EXPECT_TRUE(refused("key_fingerprint", std::string(64, 'A')));
    EXPECT_TRUE(refused("key_fingerprint", std::string(63, 'a')));
    EXPECT_TRUE(refused("size_bytes", -1));
    EXPECT_TRUE(refused("size_bytes", "12"));
    EXPECT_TRUE(refused("retention", 0));
    EXPECT_TRUE(refused("retention", 1001));
    EXPECT_FALSE(refused("retention", 1000));
    EXPECT_TRUE(refused("boundary", "has space"));
    EXPECT_TRUE(refused("boundary", 7));
    for (const auto* required : {"link_uid", "vault_uid", "display_name", "size_bytes", "retention", "key_fingerprint",
                                 "boundary"}) {
        auto p = goodOffer();
        p.erase(required);
        EXPECT_THROW((void)wire::parse(wire::kOffer, p), ops::Invalid) << required;
    }
    EXPECT_THROW((void)wire::reply(wire::kOffer, {{"link_uid", "0b6f5e1c-3d2a-4c8b-9e7f-1a2b3c4d5e6f"},
                                                  {"state", "pending"}, {"vault_id", 3}}),
                 std::logic_error)
        << "an answer carries only its allowlist too";
}

// The publisher's instructions (#554 slice E): ids, numbers and hashes in bounded lists, nothing else.
TEST(OpaqueMirrorWire, ThePublishersInstructionsCarryOnlyIdsNumbersAndHashes) {
    const auto uid = vl::keykit::toBase32(vh::crypto::id::newObjectUid());
    const auto id = vl::keykit::toBase32(vh::crypto::id::newObjectUid());
    const std::string hash(64, 'b');
    EXPECT_NO_THROW((void)wire::build(wire::kObjects, {{"vault_uid", uid}}));
    EXPECT_NO_THROW((void)wire::build(wire::kObjects, {{"vault_uid", uid}, {"after_seq", 3}, {"after_id", id},
                                                       {"limit", 1000}}));
    EXPECT_NO_THROW((void)wire::build(wire::kGenerations, {{"vault_uid", uid}}));
    EXPECT_NO_THROW((void)wire::build(wire::kDelete, {{"vault_uid", uid}, {"ids", {id}}}));
    EXPECT_NO_THROW((void)wire::build(wire::kRetention, {{"vault_uid", uid}, {"retention", 7}}));
    EXPECT_THROW((void)wire::build(wire::kDelete, {{"vault_uid", uid}, {"ids", json::array()}}), std::logic_error);
    EXPECT_THROW((void)wire::build(wire::kDelete, {{"vault_uid", uid}, {"ids", {"/docs/a.txt"}}}), std::logic_error);
    EXPECT_THROW((void)wire::build(wire::kDelete, {{"vault_uid", uid}, {"ids", json(std::vector<std::string>(1001, id))}}),
                 std::logic_error);
    EXPECT_THROW((void)wire::build(wire::kRetention, {{"vault_uid", uid}, {"retention", 0}}), std::logic_error);
    EXPECT_THROW((void)wire::build(wire::kGenerations, {{"vault_uid", uid}, {"path", "/"}}), std::logic_error);

    // The answers' lists: records of exactly their members.
    const json object{{"id", id}, {"seq", 1}, {"size", 10}, {"hash", hash}};
    EXPECT_NO_THROW((void)wire::reply(wire::kObjects, {{"objects", {object}}}));
    auto committed = object;
    committed["generation"] = 4;
    EXPECT_NO_THROW((void)wire::reply(wire::kObjects, {{"objects", {committed}}, {"next_seq", 1}, {"next_id", id}}));
    auto named = object;
    named["name"] = "a.txt";
    EXPECT_THROW((void)wire::reply(wire::kObjects, {{"objects", {named}}}), std::logic_error);
    auto badHash = object;
    badHash["hash"] = "XYZ";
    EXPECT_THROW((void)wire::reply(wire::kObjects, {{"objects", {badHash}}}), std::logic_error);
    const json gen{{"generation", 2}, {"hash", hash}, {"size", 99}, {"parent_hash", hash}};
    EXPECT_NO_THROW((void)wire::reply(wire::kGenerations, {{"generations", {gen}}, {"retention", 5}, {"effective", 5}}));
    auto genNoSize = gen;
    genNoSize.erase("size");
    EXPECT_THROW((void)wire::reply(wire::kGenerations, {{"generations", {genNoSize}}, {"retention", 5}, {"effective", 5}}),
                 std::logic_error);
    EXPECT_NO_THROW((void)wire::parseReply(wire::kDelete, {{"deleted", 2}, {"unknown", 0}}));
    EXPECT_THROW((void)wire::parseReply(wire::kDelete, {{"deleted", 2}, {"unknown", 0}, {"ids", {id}}}), ops::Invalid);
}

TEST(OpaqueMirrorWire, TheCaptureSeamSeesWhatArrivesAndWhatIsAnswered) {
    std::vector<std::pair<wire::Direction, std::string>> seen;
    wire::setCaptureForTesting([&](const wire::Direction d, const std::string_view c, const json&) {
        seen.emplace_back(d, std::string(c));
    });
    (void)wire::parse(wire::kOffer, goodOffer());
    (void)wire::reply(wire::kCancel, {{"cancelled", false}, {"state", "linked"}});
    wire::setCaptureForTesting({});
    ASSERT_EQ(seen.size(), 2u);
    EXPECT_EQ(seen[0].first, wire::Direction::Received);
    EXPECT_EQ(seen[0].second, wire::kOffer);
    EXPECT_EQ(seen[1].first, wire::Direction::Replied);
}

TEST(OpaqueMirrorWire, AHelloNamesTheFeaturesItsSenderHas) {
    const auto own = vh::peer::ownFeatures();
    EXPECT_NE(std::ranges::find(own, std::string(vh::peer::kFeatureOpaqueCopy)), own.end());
    EXPECT_TRUE(vh::peer::featuresFrom(json{{"node_id", "x"}}).empty()) << "an older server names none";
    EXPECT_TRUE(vh::peer::featuresFrom(json{{"features", "opaque_copy"}}).empty()) << "not a list";
    const auto got = vh::peer::featuresFrom(
        json{{"features", {"opaque_copy", "Bad Name", 7, "opaque_copy", std::string(33, 'a'), "later.feature"}}});
    EXPECT_EQ(got, (std::vector<std::string>{"opaque_copy", "later.feature"}));
    json many = json::array();
    for (int i = 0; i < 40; ++i) many.push_back("f" + std::to_string(i));
    EXPECT_EQ(vh::peer::featuresFrom(json{{"features", many}}).size(), vh::peer::kMaxPeerFeatures);
}

TEST(OpaqueMirrorWire, TheKeyFingerprintIsSha256OfThePublicKey) {
    const std::array<uint8_t, 32> zeros{};
    EXPECT_EQ(vh::mirror::opaque::fingerprintOf(zeros),
              "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925");
}

// #554 retention (mirror/opaque/Retention.hpp): the owner's ask and the holder's report cross only as days, flags and
// codes, bounded; the orphan listing's discard date is a number.
TEST(OpaqueMirrorWire, RetentionCrossesOnlyAsDaysFlagsAndCodes) {
    const auto uid = vl::keykit::toBase32(vh::crypto::id::newObjectUid());
    auto offer = goodOffer();
    offer["retain_days"] = 30;
    EXPECT_NO_THROW((void)wire::parse(wire::kOffer, offer));
    offer["retain_days"] = wire::kMaxRetainDays + 1;
    EXPECT_THROW((void)wire::parse(wire::kOffer, offer), ops::Invalid);
    offer["retain_days"] = "30 days";
    EXPECT_THROW((void)wire::parse(wire::kOffer, offer), ops::Invalid);
    EXPECT_NO_THROW((void)wire::build(wire::kRetention, {{"vault_uid", uid}, {"retain_days", 0}}))
        << "the ask alone (0: off)";
    EXPECT_NO_THROW((void)wire::build(wire::kRetention, {{"vault_uid", uid}, {"retention", 5}, {"retain_days", 9}}));
    EXPECT_THROW((void)wire::build(wire::kRetention, {{"vault_uid", uid}, {"retain_days", -1}}), std::logic_error);
    EXPECT_NO_THROW((void)wire::build(wire::kEnd, {{"link_uid", "0b6f5e1c-3d2a-4c8b-9e7f-1a2b3c4d5e6f"},
                                                   {"vault_uid", uid}, {"remove_copy", true}, {"retain_days", 7}}));
    const json report{{"retention", 5}, {"effective", 5}, {"keep_removed", true}, {"retain_days", 90},
                      {"at_end", "discard"}};
    EXPECT_NO_THROW((void)wire::reply(wire::kRetention, report));
    EXPECT_NO_THROW((void)wire::reply(wire::kGenerations, [&] {
        auto r = report;
        r["generations"] = json::array();
        return r;
    }()));
    EXPECT_NO_THROW((void)wire::reply(wire::kEnd, {{"state", "ended"}, {"copy", "kept"}, {"keep_removed", true},
                                                   {"at_end", "discard"}, {"retain_days", 10},
                                                   {"discard_at", 1'900'000'000}}));
    EXPECT_THROW((void)wire::reply(wire::kEnd, {{"state", "ended"}, {"copy", "kept"}, {"at_end", "Delete Now"}}),
                 std::logic_error);
    EXPECT_THROW((void)wire::reply(wire::kEnd, {{"state", "ended"}, {"copy", "kept"}, {"path", "/x"}}),
                 std::logic_error);
    const json orphan{{"copy", 3},         {"display_name", "Photos"}, {"size_bytes", 1},        {"objects", 1},
                      {"generations", 1},  {"owner_node_id", "node-a"}, {"claimable", true}, {"discard_at", 1'900'000'000}};
    EXPECT_NO_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {orphan}}}));
    auto bad = orphan;
    bad["discard_at"] = "tomorrow";
    EXPECT_THROW((void)wire::reply(wire::kOrphans, {{"orphans", {bad}}}), std::logic_error);
    EXPECT_TRUE(vh::mirror::opaque::retention::reportFrom(report));
    EXPECT_FALSE(vh::mirror::opaque::retention::reportFrom(json{{"retention", 5}})) << "no report from an older server";
    EXPECT_FALSE(vh::mirror::opaque::retention::reportFrom(json{{"at_end", "explode"}}));
}

// The policy (pure): the longer period applies, a date only for a closed copy with a period that ends in discard, the
// copy's own setting before its linked server's before the default.
TEST(OpaqueRetentionPolicy, TheLongerPeriodAppliesAndOnlyAClosedCopyThatEndsInDiscardHasADate) {
    namespace rt = vh::mirror::opaque::retention;
    using vh::db::query::mirror::OpaqueCopyRetention;
    using vh::db::query::mirror::OpaquePeerRetention;
    const std::time_t closed = 1'800'000'000;

    // Nothing set: no period, held once closed, removals followed.
    auto p = rt::resolve(OpaqueCopyRetention{.vault_id = 1, .closed_at = closed}, OpaquePeerRetention{});
    EXPECT_FALSE(p.days);
    EXPECT_FALSE(p.discard_at);
    EXPECT_TRUE(p.held());
    EXPECT_FALSE(p.keep_removed);
    EXPECT_EQ(p.at_end, "hold");

    // The owner asks 30, the holder's server says 10 and discard: 30 days from the close.
    const OpaquePeerRetention server{.peer_id = 2, .own_days = 10, .at_end = "discard", .set = true};
    p = rt::resolve(OpaqueCopyRetention{.vault_id = 1, .owner_ask = 30, .closed_at = closed}, server);
    EXPECT_EQ(p.days, std::optional<uint32_t>(30));
    EXPECT_EQ(p.discard_at, std::optional<std::time_t>(closed + 30 * rt::kDay));
    EXPECT_EQ(p.own_days_source, "server");
    // The holder enforces more than asked.
    p = rt::resolve(OpaqueCopyRetention{.vault_id = 1, .owner_ask = 5, .closed_at = closed}, server);
    EXPECT_EQ(p.days, std::optional<uint32_t>(10));
    // Open (linked, or re-bound): no date whatever the period.
    p = rt::resolve(OpaqueCopyRetention{.vault_id = 1, .owner_ask = 30}, server);
    EXPECT_FALSE(p.discard_at);
    EXPECT_FALSE(p.held());
    // The copy's own: none (the owner's ask decides), hold, keep.
    p = rt::resolve(OpaqueCopyRetention{.vault_id = 1, .owner_ask = 3, .keep_removed = true, .own_days_override = true,
                                        .own_days = std::nullopt, .at_end = "hold", .closed_at = closed},
                    server);
    EXPECT_EQ(p.days, std::optional<uint32_t>(3));
    EXPECT_FALSE(p.discard_at);
    EXPECT_TRUE(p.keep_removed);
    EXPECT_EQ(p.keep_removed_source, "copy");
    EXPECT_EQ(p.own_days_source, "copy");
    EXPECT_EQ(p.at_end_source, "copy");
    // A zero-length period ends at the close.
    p = rt::resolve(OpaqueCopyRetention{.vault_id = 1, .own_days_override = true, .own_days = 0, .closed_at = closed},
                    server);
    EXPECT_EQ(p.discard_at, std::optional<std::time_t>(closed));
    // Discard with no period: no date (kept until someone removes it).
    p = rt::resolve(OpaqueCopyRetention{.vault_id = 1, .closed_at = closed},
                    OpaquePeerRetention{.peer_id = 2, .at_end = "discard", .set = true});
    EXPECT_FALSE(p.discard_at);
    EXPECT_TRUE(p.held());
    // The report the owner gets.
    const auto r = rt::reportOf(rt::resolve(OpaqueCopyRetention{.vault_id = 1, .owner_ask = 30}, server));
    EXPECT_EQ(r, (json{{"keep_removed", false}, {"at_end", "discard"}, {"retain_days", 30}}));
    const auto parsed = rt::daysFrom("default", "--days", true);
    EXPECT_TRUE(parsed.inherit);
    EXPECT_FALSE(rt::daysFrom("none", "--days", true).days);
    EXPECT_EQ(rt::daysFrom("0", "--days", true).days, std::optional<uint32_t>(0));
}

}
