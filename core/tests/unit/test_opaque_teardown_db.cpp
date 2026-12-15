// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Ending and removing an opaque copy (#554 slice G1; mirror/opaque/Teardown.hpp, migration 190;
// .claude/context/opaque-mirror.md "Ending a copy"). One database holds both servers, as in the offer and publisher
// suites: what the core sends to its host's peer row reaches the host's handlers as coming from a peer row for the core
// (whose pinned attestation key is this server's own), and what the host sends back reaches the core's as coming from
// the host's row; the link's messages through the wire seam, the bytes through the publisher's lane seam to the object
// lane's handler functions. The vault's uid is mapped on the way (one vault table can't hold a vault and its copy under
// one uid). No sockets, waits or child processes: the offer service is ticked by hand, clocks are numbers.
//
// Covered: the owner ends a copy with --remove-copy (the host's opaque vault and everything of it go) and the same vault
// is offered to the same server again, accepted and published from scratch; --keep-copy (the copy closed: neither the
// object lane nor any peer.opaque.* command serves it; still listed, dumped and removed by its operator) and a new offer
// refused opaque_vault_exists until then; ending a failed copy, a host that is down (ending, then told), a host with no
// such copy; idempotence; the host's operator removing a linked copy (the owner told, publishing stopped, the health
// finding raised and cleared) and the vault deletion refused on the host naming the command; a cancel that crosses an
// acceptance; unlinking at either end; deleting a vault with copies (the choice required, recorded, restored, acted on at
// the purge); a delivery under way writing nothing after an end; who may (and the console's step-up); the CLI and the
// ws commands' shapes.

#include "../helpers/contract_model_check.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/opaque_lane.hpp"
#include "../helpers/parity.hpp"

#include "audit/Trail.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/stepup/StepUp.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "db/Transactions.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/vault/Deletion.hpp"
#include "device/Peer.hpp"
#include "fs/Filesystem.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/Hosted.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/Teardown.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/OpaqueMirrors.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/Retention.hpp"
#include "vault/opaque/Gate.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <sstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace vh::test_opaque_teardown_db {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
namespace lane = vh::peer::opaque;
namespace om = vh::ops::opaque_mirrors;
namespace oq = vh::mirror::opaque;
namespace opq = vh::vault::opaque;
namespace pub = vh::mirror::opaque::publisher;
namespace wire = vh::mirror::opaque::wire;
using db::query::mirror::OpaqueLink;
using L = db::query::mirror::OpaqueLinks;
using P = db::query::mirror::OpaqueLinkPublish;
using C = db::query::mirror::OpaqueChain;
using vh::test::opaque_lane::HandlerTransport;

std::string otTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "t" +
           std::to_string(n.fetch_add(1));
}

std::string hexOf(const std::span<const uint8_t> bytes) {
    std::string out(bytes.size() * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), bytes.data(), bytes.size());
    out.pop_back();
    return out;
}

json served(const std::function<json()>& serve) {
    try {
        return {{"status", "OK"}, {"data", serve()}};
    } catch (const ops::Refused& e) {
        return {{"status", "ERROR"}, {"data", {{"code", e.code}}}, {"error", e.what()}};
    } catch (const ops::NotFound& e) {
        return {{"status", "ERROR"}, {"data", {{"code", "not_found"}}}, {"error", e.what()}};
    } catch (const ops::Invalid& e) {
        return {{"status", "ERROR"}, {"data", {{"code", "invalid"}}}, {"error", e.what()}};
    } catch (const ops::Error& e) {
        return {{"status", "ERROR"}, {"data", {{"code", "conflict"}}}, {"error", e.what()}};
    }
}

class OpaqueTeardownDbTest : public vh::test::db::Suite {
protected:
    // The two servers' rows: the host as the core sees it, the core as the host sees it.
    inline static vh::peer::Record host, selfCore;
    inline static std::map<std::string, std::string> toHost, toCore;   // base32 vault uids, both ways
    inline static bool hostUp = true;
    // Every message sent over the link and every lane request, as text.
    inline static std::vector<std::string> sent;
    inline static std::vector<std::string> laneRequests;
    inline static std::function<void(const lane::Request&)> beforeLaneRequest;
    inline static std::mutex mutex;

    static void SetUpTestSuite() { (void)setUpDbSuite("opaque_teardown"); }
    static void TearDownTestSuite() {
        if (skipTests) return;
        wire::setTransportForTesting({});
        pub::setLaneForTesting({});
        pub::setInlineForTesting(false);
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        toHost.clear();
        toCore.clear();
        sent.clear();
        laneRequests.clear();
        beforeLaneRequest = {};
        hostUp = true;
        host = newPeerWithKeys("host", {vh::peer::Key32{0x17}, ownAttestKey()});
        {
            vh::peer::Key32 k{};
            const auto key = vh::vault::attestation::currentPublicKey();
            std::copy_n(key.begin(), std::min(key.size(), k.size()), k.begin());
            selfCore = newPeer("self-core", k);
        }
        wire::setTransportForTesting(
            {.request = [](const uint32_t peerId, const std::string& command, const json& payload,
                           std::chrono::milliseconds) -> std::optional<json> {
                 {
                     std::scoped_lock lock(mutex);
                     sent.push_back(command + " " + payload.dump());
                 }
                 if (!hostUp) return std::nullopt;
                 const bool toTheHost = peerId == host.id;
                 json p = payload;
                 if (p.contains("vault_uid")) {
                     const auto uid = p["vault_uid"].get<std::string>();
                     auto& map = toTheHost ? toHost : toCore;
                     auto& back = toTheHost ? toCore : toHost;
                     if (!map.contains(uid)) {
                         const auto mapped = vl::keykit::toBase32(crypto::id::newObjectUid());
                         map[uid] = mapped;
                         back[mapped] = uid;
                     }
                     p["vault_uid"] = map[uid];
                 }
                 const auto from = toTheHost ? selfCore : host;
                 if (command == wire::kOffer) return served([&] { return oq::offerReceived(from, p); });
                 if (command == wire::kAnswer) return served([&] { return oq::answerReceived(from, p); });
                 if (command == wire::kCancel) return served([&] { return oq::cancelReceived(from, p); });
                 if (command == wire::kObjects) return served([&] { return oq::objectsReceived(from, p); });
                 if (command == wire::kGenerations) return served([&] { return oq::generationsReceived(from, p); });
                 if (command == wire::kDelete) return served([&] { return oq::deleteReceived(from, p); });
                 if (command == wire::kRetention) return served([&] { return oq::retentionReceived(from, p); });
                 if (command == wire::kVerifier) return served([&] { return oq::verifierReceived(from, p); });
                 if (command == wire::kEnd) return served([&] { return oq::endReceived(from, p); });
                 if (command == wire::kRemoved) return served([&] { return oq::removedReceived(from, p); });
                 return json{{"status", "ERROR"}, {"data", {{"code", "denied"}}}, {"error", "not a wire command"}};
             },
             .upSince = [](uint32_t) -> std::optional<std::time_t> {
                 if (!hostUp) return std::nullopt;
                 return 1000;
             },
             .supports = [](uint32_t, std::string_view) { return hostUp; }});
        pub::setLaneForTesting([](const vh::peer::Record&) -> std::unique_ptr<lane::Transport> {
            auto t = std::make_unique<HandlerTransport>(principalOf(selfCore));
            t->rewriteTarget = [](const std::string& target) {
                const auto coreUid = target.substr(lane::kPrefix.size(), 26);
                return std::string(lane::kPrefix) + toHost.at(coreUid) + target.substr(lane::kPrefix.size() + 26);
            };
            t->beforeRequest = [](const lane::Request& r) {
                {
                    std::scoped_lock lock(mutex);
                    laneRequests.push_back(r.method + " " + r.target);
                }
                if (beforeLaneRequest) beforeLaneRequest(r);
            };
            return t;
        });
        pub::setInlineForTesting(true);
        oq::Offers::instance().resetForTesting();
    }

    void TearDown() override {
        wire::setTransportForTesting({});
        pub::setLaneForTesting({});
        oq::PublishService::setActiveForTesting(nullptr);
    }

    static vh::peer::Principal principalOf(const vh::peer::Record& row) {
        return vh::peer::Principal{.peer_id = row.id, .node_id = row.node_id, .name = row.name,
                                   .spki_hex = row.spki_sha256};
    }

    static vh::peer::Record newPeer(const std::string& prefix, const vh::peer::Key32& attest) {
        return newPeerWithKeys(prefix, {attest});
    }
    static vh::peer::Record newPeerWithKeys(const std::string& prefix, const std::vector<vh::peer::Key32>& attest) {
        db::query::peer::NewPeer p;
        p.node_id = prefix + "-" + otTag();
        p.name = p.node_id;
        std::array<uint8_t, 32> spki{};
        randombytes_buf(spki.data(), spki.size());
        p.spki_sha256 = hexOf(spki);
        p.attest_public_keys = attest;
        p.wrap_public_key.fill(0x42);
        return db::query::peer::Peers::insert(p);
    }
    // This node's current attestation public key: in this one database the holder's own, so a host row pinning it last
    // (a card lists a server's keys oldest first) is what the key owner binds the claim verifier to (ClaimToken.hpp).
    static vh::peer::Key32 ownAttestKey() {
        vh::peer::Key32 k{};
        const auto pk = vh::vault::attestation::currentPublicKey();
        std::copy_n(pk.begin(), std::min(pk.size(), k.size()), k.begin());
        return k;
    }

    static void sql(const std::string& statement) {
        db::Transactions::exec("opaque teardown test", [&](pqxx::work& txn) { txn.exec(statement); });
    }

    static std::string refusalCode(const std::function<void()>& f) {
        try {
            f();
        } catch (const ops::Refused& e) {
            return e.code;
        } catch (const ops::NotFound&) {
            return "not_found";
        } catch (const ops::Denied&) {
            return "denied";
        } catch (const ops::Conflict&) {
            return "conflict";
        } catch (const ops::Invalid&) {
            return "invalid";
        }
        return "";
    }

    static void tick(const int times = 3) {
        for (int i = 0; i < times; ++i) {
            oq::Offers::instance().resetForTesting();
            oq::Offers::instance().tick();
        }
    }

    inline static const std::string kSecretName = "teardown-secret-file-name";

    // A local vault with one file.
    static uint32_t coreVault(const UserPtr& owner = nullptr) {
        const auto o = owner ? owner : superUser;
        const auto id = ops::vaults::create(superUser, {.name = "ot_" + otTag(), .type = vault::model::VaultType::Local,
                                                        .owner_id = o->id})
                            ->id;
        const auto engine = runtime::Deps::get().storageManager->getEngine(id);
        const std::string text = "opaque teardown words, long enough to be one object";
        (void)fs::Filesystem::createFile({.path = "/" + kSecretName, .fuse_path = engine->vaultPathToFusePath("/" + kSecretName),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
        return id;
    }

    struct Copy {
        OpaqueLink core, host;
        uint32_t hostVault{};
        opq::ObjectId hostUid{};
    };

    // Offered, accepted on the host and told back: an empty copy, linked on both sides.
    static Copy accepted(const uint32_t vaultId) {
        const auto core = om::offer(superUser, {.vault_id = vaultId, .peer = std::to_string(host.id)});
        tick();
        const auto pending = L::byUid(core.link_uid, "host");
        EXPECT_TRUE(pending);
        if (!pending) return {};
        EXPECT_EQ(pending->state, "pending");
        const auto hostRow = om::accept(superUser, std::to_string(pending->id));
        tick();
        Copy c{.core = *L::byId(core.id), .host = *L::byId(hostRow.id), .hostVault = hostRow.vault_id.value_or(0)};
        EXPECT_EQ(c.core.state, "linked");
        EXPECT_EQ(c.host.state, "linked");
        c.hostUid = *vl::keykit::fromBase32(toHost.at(vl::keykit::toBase32(c.core.vault_uid)));
        return c;
    }

    static pub::Report publish(const Copy& c, const std::time_t now = 10'000) {
        return pub::publish(*L::byId(c.core.id), now);
    }

    static bool hostHolds(const uint32_t hostVault) {
        try {
            (void)opq::record(hostVault);
            return true;
        } catch (const ops::NotFound&) {
            return false;
        }
    }

    // What the object lane answers the key owner for the copy's first generation (not_found once it is closed or gone).
    static lane::Result laneHead(const Copy& c) {
        HandlerTransport t(principalOf(selfCore));
        return lane::head(t, lane::generationAddress(c.hostUid, 1));
    }

    // What a peer.opaque.* instruction answers the key owner for the copy.
    static std::string generationsCode(const Copy& c) {
        const auto a = served([&] {
            return oq::generationsReceived(selfCore, {{"vault_uid", vl::keykit::toBase32(c.hostUid)}});
        });
        return a.at("status") == "OK" ? std::string("ok") : a.at("data").value("code", std::string());
    }

    static std::shared_ptr<protocols::ws::Session> webSession() {
        auto web = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        web->user = superUser;
        web->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
        web->tokens->refreshToken->jti = "opaque-teardown-jti-" + otTag();
        web->tokens->refreshToken->aal = 1;
        web->tokens->refreshToken->amr = {"pwd"};
        web->tokens->refreshToken->authTime = std::chrono::system_clock::now() - std::chrono::hours(1);
        return web;
    }

    static std::optional<std::pair<std::string, std::string>> stepUpAsked(const std::function<void()>& f) {
        try {
            f();
        } catch (const ops::StepUpRequired& e) {
            return std::make_pair(e.family, e.target.value_or(""));
        }
        return std::nullopt;
    }
};

// ============================================================================================ item 1: the owner ends it

TEST_F(OpaqueTeardownDbTest, EndingWithRemoveDeletesTheHostsCopyAndTheVaultCanBeOfferedAgainAndPublishedFromScratch) {
    const auto v = coreVault();
    auto c = accepted(v);
    ASSERT_EQ(publish(c).state.state, "current");
    ASSERT_TRUE(C::head(v));
    ASSERT_FALSE(opq::objects(c.hostVault).empty());
    const auto backing = opq::vaultDirectory(opq::record(c.hostVault));
    ASSERT_TRUE(std::filesystem::exists(backing));

    const auto ending = om::end(superUser, std::to_string(c.core.id), true);
    EXPECT_EQ(ending.state, "ending");
    EXPECT_EQ(ending.remove_copy, true);
    EXPECT_TRUE(ending.notify) << "told once the host answers";
    // Publishing stops at once: its record and the vault's chain (its last copy) went with the change.
    EXPECT_EQ(P::get(c.core.id).state, "never");
    EXPECT_FALSE(C::head(v)) << "the last copy ended: the chain is dropped";
    EXPECT_EQ(pub::deliver(*L::byId(c.core.id), 10'010).state.reason, std::string(pub::kNotLinked));
    EXPECT_EQ(P::get(c.core.id).state, "never") << "a delivery of an ended link records nothing";
    EXPECT_TRUE(om::toJson(*L::byId(c.core.id))["publish"].is_null());

    tick();
    const auto ended = *L::byId(c.core.id);
    EXPECT_EQ(ended.state, "ended");
    EXPECT_EQ(ended.copy_outcome, std::string("removed"));
    const auto hostRow = *L::byId(c.host.id);
    EXPECT_EQ(hostRow.state, "removed");
    EXPECT_EQ(hostRow.copy_outcome, std::string("removed"));
    EXPECT_FALSE(hostHolds(c.hostVault)) << "the opaque vault and its rows are gone";
    EXPECT_FALSE(opq::isOpaque(c.hostVault));
    EXPECT_FALSE(std::filesystem::exists(backing)) << "and its bytes";

    // Idempotent: the same choice answers the settled row; another choice is refused with its code.
    EXPECT_EQ(om::end(superUser, std::to_string(c.core.id), true).state, "ended");
    EXPECT_EQ(refusalCode([&] { (void)om::end(superUser, std::to_string(c.core.id), false); }), "opaque_copy_ended");
    // A peer.opaque.end repeated on the host answers its settled state.
    const auto again = served([&] {
        return oq::endReceived(selfCore, {{"link_uid", c.host.link_uid},
                                          {"vault_uid", vl::keykit::toBase32(c.host.vault_uid)},
                                          {"remove_copy", true}});
    });
    EXPECT_EQ(again.at("data").value("state", ""), "removed") << again.dump();
    EXPECT_EQ(again.at("data").value("copy", ""), "removed");

    // The same vault, the same server, offered again: accepted, then published from scratch (a new chain at 1).
    const auto second = accepted(v);
    ASSERT_NE(second.hostVault, 0u);
    const auto r = publish(second, 20'000);
    EXPECT_EQ(r.state.state, "current") << r.state.reason.value_or("");
    EXPECT_EQ(r.state.head_generation, std::optional<uint64_t>(1));
    EXPECT_EQ(opq::record(second.hostVault).head, std::optional<uint64_t>(1));
    EXPECT_FALSE(opq::objects(second.hostVault).empty());

    // Nothing the core sent named the vault's file.
    std::scoped_lock lock(mutex);
    for (const auto& s : sent) EXPECT_EQ(s.find(kSecretName), std::string::npos) << s;
}

TEST_F(OpaqueTeardownDbTest, EndingWithKeepClosesTheCopyWhichNothingServesAndANewOfferWaitsForItsOperator) {
    const auto v = coreVault();
    const auto c = accepted(v);
    ASSERT_EQ(publish(c).state.state, "current");
    ASSERT_EQ(laneHead(c).outcome, lane::Outcome::Complete) << "served while linked";
    ASSERT_EQ(generationsCode(c), "ok");

    EXPECT_EQ(om::end(superUser, std::to_string(c.core.id), false).state, "ending");
    tick();
    EXPECT_EQ(L::byId(c.core.id)->state, "ended");
    EXPECT_EQ(L::byId(c.core.id)->copy_outcome, std::string("kept"));
    const auto hostRow = *L::byId(c.host.id);
    EXPECT_EQ(hostRow.state, "ended");
    EXPECT_EQ(hostRow.copy_outcome, std::string("kept"));
    ASSERT_TRUE(hostHolds(c.hostVault)) << "the ciphertext is kept";
    EXPECT_TRUE(opq::record(c.hostVault).closed());
    EXPECT_TRUE(opq::readout(c.hostVault).closed_at);

    // Closed: neither the object lane nor any peer.opaque.* instruction serves it, its key owner included.
    const auto head = laneHead(c);
    EXPECT_EQ(head.code, "not_found") << head.error;
    EXPECT_EQ(generationsCode(c), "not_found");
    EXPECT_EQ(served([&] {
                  return oq::objectsReceived(selfCore, {{"vault_uid", vl::keykit::toBase32(c.hostUid)}});
              }).at("data").value("code", ""),
              "not_found");
    EXPECT_EQ(refusalCode([&] { (void)opq::listGenerations(c.hostVault, selfCore.node_id); }),
              std::string(opq::kClosed)) << "the store itself refuses it";
    EXPECT_EQ(pub::deliver(*L::byId(c.core.id), 10'100).state.reason, std::string(pub::kNotLinked));

    // Still the operator's: listed with its state and why, dumped, and removed.
    bool listed = false;
    for (const auto& l : om::list(superUser))
        if (l.id == c.host.id) listed = l.state == "ended" && l.reason == std::string(oq::kEndedByOwner);
    EXPECT_TRUE(listed);
    test::contract_models::Checker check;
    check.check(json(opq::readout(c.hostVault)), "OpaqueVaultReadout", "a closed copy's readout");
    check.check(om::toJson(hostRow), "OpaqueMirrorLink", "an ended host row");
    EXPECT_TRUE(check.problems().empty()) << ::testing::PrintToString(check.problems());
    uint64_t dumped = 0;
    const auto dump = opq::dump(c.hostVault, {.begin = [](uint64_t) {},
                                              .write = [&](std::span<const uint8_t> b) { dumped += b.size(); }});
    EXPECT_GT(dump.objects, 0u);
    EXPECT_EQ(dumped, dump.archive_bytes);

    // A new offer of the same vault to the same server: refused while the kept copy is there.
    const auto refused = om::offer(superUser, {.vault_id = v, .peer = std::to_string(host.id)});
    tick();
    EXPECT_EQ(L::byId(refused.id)->state, "declined");
    EXPECT_EQ(L::byId(refused.id)->reason, std::string("opaque_vault_exists"));

    // Its operator removes it (an ended row: the owner is not told again); then the vault can be held again.
    const auto removed = om::remove(superUser, std::to_string(c.host.id));
    EXPECT_EQ(removed.state, "removed");
    EXPECT_FALSE(removed.notify);
    EXPECT_FALSE(hostHolds(c.hostVault));
    EXPECT_EQ(om::remove(superUser, std::to_string(c.host.id)).state, "removed") << "repeated";
    const auto third = accepted(v);
    EXPECT_EQ(publish(third, 30'000).state.state, "current");
}

// A copy publishing stopped on for a person (a rollback, a divergence, a missing copy) is resolved by ending it; a host
// that is down keeps the row ending until it is told; a host with no such copy is success.
TEST_F(OpaqueTeardownDbTest, AFailedCopyEndsAndAHostThatIsDownIsToldLaterAndNoSuchCopyThereIsSuccess) {
    const auto v = coreVault();
    const auto c = accepted(v);
    ASSERT_EQ(publish(c).state.state, "current");
    sql("UPDATE opaque_link_publish SET state = 'failed', reason = 'host_chain_rolled_back' WHERE link_id = " +
        std::to_string(c.core.id));

    hostUp = false;
    EXPECT_EQ(om::end(superUser, std::to_string(c.core.id), true).state, "ending");
    tick();
    EXPECT_EQ(L::byId(c.core.id)->state, "ending") << "the host is down: still to be told";
    EXPECT_TRUE(L::byId(c.core.id)->notify);
    EXPECT_EQ(L::byId(c.host.id)->state, "linked");
    EXPECT_EQ(om::end(superUser, std::to_string(c.core.id), true).state, "ending") << "repeated while ending";
    EXPECT_EQ(refusalCode([&] { (void)om::end(superUser, std::to_string(c.core.id), false); }), "opaque_copy_ending");
    hostUp = true;
    tick();
    EXPECT_EQ(L::byId(c.core.id)->state, "ended");
    EXPECT_EQ(L::byId(c.host.id)->state, "removed");

    // A host that holds no such copy (its row gone) answers not_found: the end is done, the copy missing.
    const auto d = accepted(coreVault());
    sql("DELETE FROM opaque_link WHERE id = " + std::to_string(d.host.id));
    (void)om::end(superUser, std::to_string(d.core.id), false);
    tick();
    EXPECT_EQ(L::byId(d.core.id)->state, "ended");
    EXPECT_EQ(L::byId(d.core.id)->copy_outcome, std::string("missing"));

    // An offer not accepted is cancelled, not ended; an end on the host's row is refused.
    const auto offered = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(host.id)});
    EXPECT_EQ(refusalCode([&] { (void)om::end(superUser, std::to_string(offered.id), true); }), "opaque_offer_open");
    EXPECT_EQ(refusalCode([&] { (void)om::end(superUser, std::to_string(d.host.id), true); }), "not_found");
}

// The publisher's record is never written after the end, even by a delivery that was under way when it came.
TEST_F(OpaqueTeardownDbTest, ADeliveryUnderWayStopsAtTheEndAndWritesNothingAfterIt) {
    const auto v = coreVault();
    const auto c = accepted(v);
    (void)oq::chain::publish(v);
    std::size_t puts = 0;
    bool ended = false;
    beforeLaneRequest = [&](const lane::Request& r) {
        if (r.method != "PUT") return;
        ++puts;
        if (!ended) {
            ended = true;
            (void)om::end(superUser, std::to_string(c.core.id), false);
        }
    };
    const auto report = pub::deliver(*L::byId(c.core.id), 10'000);
    beforeLaneRequest = {};
    EXPECT_TRUE(ended);
    EXPECT_EQ(puts, 1u) << "nothing more is sent after the end";
    EXPECT_EQ(report.state.reason, std::string(pub::kNotLinked));
    EXPECT_EQ(db::Transactions::exec("count", [&](pqxx::work& txn) {
                  return txn.exec("SELECT count(*) FROM opaque_link_publish WHERE link_id = " + std::to_string(c.core.id))
                      .one_field()
                      .as<int>();
              }),
              0)
        << "the ended link's record was not written back";
    EXPECT_EQ(db::Transactions::exec("count", [&](pqxx::work& txn) {
                  return txn.exec("SELECT count(*) FROM opaque_link_object WHERE link_id = " + std::to_string(c.core.id))
                      .one_field()
                      .as<int>();
              }),
              0);
}

// ============================================================================================ item 2: the host removes it

TEST_F(OpaqueTeardownDbTest, TheHostsOperatorRemovesALinkedCopyTheOwnerIsToldAndWarnedAndANewCopyClearsIt) {
    const auto v = coreVault();
    const auto c = accepted(v);
    ASSERT_EQ(publish(c).state.state, "current");

    // Deleting the hosted opaque vault any other way is refused, naming the command.
    try {
        (void)ops::vaults::remove(superUser, {.id = c.hostVault});
        ADD_FAILURE() << "an opaque copy is not deleted as a vault";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(opq::kCode));
        EXPECT_NE(std::string(e.what()).find("vh mirror opaque remove " + std::to_string(c.host.id)), std::string::npos)
            << e.what();
    }
    EXPECT_EQ(refusalCode([&] { (void)ops::vaults::removalPlan(superUser, c.hostVault); }), std::string(opq::kCode));
    ASSERT_TRUE(hostHolds(c.hostVault));

    hostUp = false;   // the owner's link is down: the host never waits
    const auto removed = om::remove(superUser, std::to_string(c.host.id));
    EXPECT_EQ(removed.state, "removed");
    EXPECT_TRUE(removed.notify) << "the owner still publishes to it: to be told";
    EXPECT_FALSE(hostHolds(c.hostVault));
    tick();
    EXPECT_EQ(L::byId(c.core.id)->state, "linked") << "not told while the link is down";
    hostUp = true;
    tick();
    const auto core = *L::byId(c.core.id);
    EXPECT_EQ(core.state, "ended");
    EXPECT_EQ(core.reason, std::string(oq::kHostRemoved));
    EXPECT_FALSE(L::byId(c.host.id)->notify) << "told";
    EXPECT_EQ(pub::deliver(core, 11'000).state.reason, std::string(pub::kNotLinked));

    // The health finding: at once, an error, naming the vault and link; cleared once a new copy is linked there.
    {
        stats::model::DashboardCardSummary card;
        card.severity = "healthy";
        stats::model::addOpaqueCopyRemovedFinding(card, L::removedByHost());
        ASSERT_EQ(card.errors.size(), 1u);
        EXPECT_EQ(card.errors.front().code, "system.storage.opaque_copy_removed");
        EXPECT_NE(card.errors.front().message.find("vault " + std::to_string(v) + " (link " + std::to_string(c.core.id)),
                  std::string::npos)
            << card.errors.front().message;
        EXPECT_EQ(card.severity, "error");
    }
    // The CLI says so.
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto [ic, info] = test::parity::cli(*router, "mirror opaque info " + std::to_string(v), superUser);
    EXPECT_EQ(ic, 0) << info;
    EXPECT_NE(info.find("operator removed the copy"), std::string::npos) << info;

    (void)accepted(v);
    bool stillRaised = false;
    for (const auto& l : L::removedByHost()) stillRaised = stillRaised || l.id == c.core.id;
    EXPECT_FALSE(stillRaised) << "a new copy of the vault linked with that server clears it";
}

// ============================================================================================ item 3: a cancel crossing

TEST_F(OpaqueTeardownDbTest, ACancelThatCrossesAnAcceptanceRemovesTheEmptyCopyOrKeepsOneThatHoldsData) {
    const auto acceptAfterCancel = [&](const bool withData) {
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(host.id)});
        tick();
        const auto pending = *L::byUid(core.link_uid, "host");
        // The core cancels before it hears of the acceptance; the host accepts before it hears of the cancel.
        (void)om::cancel(superUser, std::to_string(core.id));
        const auto linked = om::accept(superUser, std::to_string(pending.id));
        const auto hostVault = *linked.vault_id;
        if (withData) {
            const std::string bytes = "stray ciphertext";
            std::array<unsigned char, 32> h{};
            crypto_generichash(h.data(), h.size(), reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(),
                               nullptr, 0);
            std::istringstream in(bytes);
            (void)opq::putObject(hostVault, selfCore.node_id,
                                 {.id = crypto::id::newObjectUid(), .seq = 1, .size = bytes.size(),
                                  .hash = hexOf(std::span<const uint8_t>(h.data(), h.size()))},
                                 in);
        }
        tick();
        EXPECT_EQ(L::byId(core.id)->state, "cancelled");
        return std::make_pair(*L::byId(pending.id), hostVault);
    };

    const auto [empty, emptyVault] = acceptAfterCancel(false);
    EXPECT_EQ(empty.state, "cancelled");
    EXPECT_EQ(empty.reason, std::string(oq::kCancelCrossedAccept));
    EXPECT_FALSE(hostHolds(emptyVault)) << "the empty copy just created is removed";

    const auto [held, heldVault] = acceptAfterCancel(true);
    EXPECT_EQ(held.state, "ended") << "holding anything, it is kept rather than deleted on an assumption";
    EXPECT_EQ(held.copy_outcome, std::string("kept"));
    ASSERT_TRUE(hostHolds(heldVault));
    EXPECT_TRUE(opq::record(heldVault).closed());
    EXPECT_EQ(om::remove(superUser, std::to_string(held.id)).state, "removed");

    // The core's typed refusal itself: an acceptance of an offer it does not have.
    const auto a = served([&] {
        return oq::answerReceived(host, {{"link_uid", crypto::id::toUuid(crypto::id::newObjectUid())},
                                         {"decision", "accepted"}});
    });
    EXPECT_EQ(a.at("data").value("code", ""), std::string(oq::kOfferWithdrawn));
}

// ============================================================================================ item 4: unlinking

TEST_F(OpaqueTeardownDbTest, UnlinkingThePairEndsTheCoresRowsAndKeepsTheHostsCopiesClosed) {
    const auto linkedCopy = accepted(coreVault());
    const auto endingCopy = accepted(coreVault());
    ASSERT_EQ(publish(linkedCopy).state.state, "current");
    const auto offered = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(host.id)});
    hostUp = false;   // the end can't be told
    (void)om::end(superUser, std::to_string(endingCopy.core.id), true);
    ASSERT_EQ(L::byId(endingCopy.core.id)->state, "ending");

    // The core's end of the pair unlinked (its row for the host revoked).
    ASSERT_TRUE(db::query::peer::Peers::revoke(host.id));
    tick();
    const auto core1 = *L::byId(linkedCopy.core.id);
    EXPECT_EQ(core1.state, "ended");
    EXPECT_EQ(core1.reason, std::string(oq::kUnlinked));
    EXPECT_EQ(P::get(core1.id).state, "never") << "no longer published to";
    const auto core2 = *L::byId(endingCopy.core.id);
    EXPECT_EQ(core2.state, "ended");
    EXPECT_EQ(core2.reason, std::string(oq::kUnlinkedBeforeTold));
    EXPECT_NE(core2.detail.value_or("").find("before the other server was told"), std::string::npos)
        << "the host was never told";
    EXPECT_FALSE(core2.notify);
    EXPECT_EQ(L::byId(offered.id)->state, "cancelled");
    // The host's side: its copies untouched until its own row for the core is unlinked.
    EXPECT_EQ(L::byId(linkedCopy.host.id)->state, "linked");

    // The host's end of the pair unlinked: its copies are kept, closed, ended; nothing is deleted.
    ASSERT_TRUE(db::query::peer::Peers::revoke(selfCore.id));
    tick();
    for (const auto& c : {linkedCopy, endingCopy}) {
        const auto h = *L::byId(c.host.id);
        EXPECT_EQ(h.state, "ended");
        EXPECT_EQ(h.reason, std::string(oq::kUnlinked));
        EXPECT_EQ(h.copy_outcome, std::string("kept"));
        ASSERT_TRUE(hostHolds(c.hostVault)) << "nothing is deleted implicitly";
        EXPECT_TRUE(opq::record(c.hostVault).closed());
    }
    EXPECT_FALSE(opq::objects(linkedCopy.hostVault).empty());
    // Removable by its operator; there is nobody to tell.
    const auto removed = om::remove(superUser, std::to_string(linkedCopy.host.id));
    EXPECT_EQ(removed.state, "removed");
    EXPECT_FALSE(removed.notify);
    EXPECT_FALSE(hostHolds(linkedCopy.hostVault));
}

// ============================================================================================ item 5: deleting the vault

TEST_F(OpaqueTeardownDbTest, DeletingAVaultWithCopiesNeedsAChoiceThatThePurgeCarriesOutAndARestoreUndoes) {
    const auto v = coreVault();
    const auto c = accepted(v);
    ASSERT_EQ(publish(c).state.state, "current");

    // No choice: refused, naming the link.
    try {
        (void)ops::vaults::remove(superUser, {.id = v});
        ADD_FAILURE() << "a vault with copies needs a choice";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "opaque_copy_choice_required");
        EXPECT_NE(std::string(e.what()).find(std::to_string(c.core.id)), std::string::npos) << e.what();
    }
    EXPECT_EQ(refusalCode([&] { (void)ops::vaults::remove(superUser, {.id = v, .opaque_copies = "maybe"}); }),
              "invalid");
    {   // never an agent's decision
        const auth::stepup::Scope agent(auth::stepup::Channel::Agent);
        EXPECT_EQ(refusalCode([&] { (void)ops::vaults::remove(superUser, {.id = v, .opaque_copies = "keep"}); }),
                  "peer_forbidden");
    }

    // Scheduled with keep: recorded, not acted on; publishing pauses; a restore leaves the copy as it was.
    ASSERT_TRUE(ops::vaults::remove(superUser, {.id = v, .opaque_copies = "keep"}));
    EXPECT_EQ(L::byId(c.core.id)->state, "linked");
    EXPECT_EQ(L::byId(c.core.id)->purge_copy, std::string("keep"));
    bool publishable = false;
    for (const auto& l : L::publishable()) publishable = publishable || l.id == c.core.id;
    EXPECT_FALSE(publishable) << "not published to while the vault is pending deletion";
    // The choice changes during the window.
    (void)ops::vaults::remove(superUser, {.id = v, .opaque_copies = "remove"});
    EXPECT_EQ(L::byId(c.core.id)->purge_copy, std::string("remove"));
    (void)ops::vaults::restore(superUser, v);
    EXPECT_EQ(L::byId(c.core.id)->state, "linked");
    EXPECT_FALSE(L::byId(c.core.id)->purge_copy);
    publishable = false;
    for (const auto& l : L::publishable()) publishable = publishable || l.id == c.core.id;
    EXPECT_TRUE(publishable) << "published to again";
    EXPECT_TRUE(hostHolds(c.hostVault));

    // Purged with keep: the link stays, without its vault, and can still be ended later (either choice).
    ASSERT_TRUE(ops::vaults::remove(superUser, {.id = v, .now = true, .confirm_now = true, .opaque_copies = "keep"}));
    (void)vault::retention::runPass(std::chrono::system_clock::now() + std::chrono::seconds(1));
    const auto kept = *L::byId(c.core.id);
    EXPECT_EQ(kept.state, "linked");
    EXPECT_FALSE(kept.vault_id) << "the vault is gone";
    EXPECT_FALSE(kept.purge_copy);
    EXPECT_TRUE(P::get(kept.id).head_hash) << "the record recovery relies on stays";
    EXPECT_TRUE(hostHolds(c.hostVault));
    EXPECT_EQ(refusalCode([&] { (void)om::end(test::identities::createUser("ot_nobody_" + otTag(),
                                                                            db::query::rbac::role::Admin::get("unprivileged")),
                                              std::to_string(kept.id), false); }),
              "denied")
        << "with the vault gone, a super admin decides";
    EXPECT_EQ(om::end(superUser, std::to_string(kept.id), false).state, "ending");
    tick();
    EXPECT_EQ(L::byId(kept.id)->state, "ended");
    EXPECT_TRUE(opq::record(c.hostVault).closed());

    // Purged with remove: the copy is ended with its removal there.
    const auto w = coreVault();
    const auto d = accepted(w);
    ASSERT_EQ(publish(d, 40'000).state.state, "current");
    ASSERT_TRUE(ops::vaults::remove(superUser, {.id = w, .now = true, .confirm_now = true, .opaque_copies = "remove"}));
    EXPECT_EQ(L::byId(d.core.id)->state, "linked") << "nothing happens before the purge";
    (void)vault::retention::runPass(std::chrono::system_clock::now() + std::chrono::seconds(1));
    EXPECT_EQ(L::byId(d.core.id)->state, "ending");
    EXPECT_EQ(L::byId(d.core.id)->reason, std::string(oq::kVaultDeleted));
    tick();
    EXPECT_EQ(L::byId(d.core.id)->state, "ended");
    EXPECT_FALSE(hostHolds(d.hostVault));
}

// ============================================================================================ who may, the surfaces

TEST_F(OpaqueTeardownDbTest, OnlyTheOffersPeopleEndOnlySuperAdminsRemoveNeverAnAgentAndTheConsoleStepsUp) {
    const auto owner = test::identities::createUser("ot_owner_" + otTag(), db::query::rbac::role::Admin::get("unprivileged"));
    const auto stranger =
        test::identities::createUser("ot_stranger_" + otTag(), db::query::rbac::role::Admin::get("unprivileged"));
    const auto c = accepted(coreVault(owner));

    EXPECT_EQ(refusalCode([&] { (void)om::end(stranger, std::to_string(c.core.id), true); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)om::remove(owner, std::to_string(c.host.id)); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)om::remove(superUser, std::to_string(c.core.id)); }), "invalid")
        << "the key owner ends it";
    EXPECT_EQ(refusalCode([&] { (void)om::end(superUser, std::to_string(c.host.id), true); }), "invalid")
        << "the host removes it";
    {
        const auth::stepup::Scope agent(auth::stepup::Channel::Agent);
        EXPECT_EQ(refusalCode([&] { (void)om::end(owner, std::to_string(c.core.id), true); }), "peer_forbidden");
        EXPECT_EQ(refusalCode([&] { (void)om::remove(superUser, std::to_string(c.host.id)); }), "peer_forbidden");
    }

    // The console: removing the other server's copy is a data-destroy step-up bound to the link; keeping it asks none.
    const auto web = webSession();
    {
        const auth::stepup::Scope scope(web);
        const auto asked = stepUpAsked([&] { (void)om::end(superUser, std::to_string(c.core.id), true); });
        ASSERT_TRUE(asked);
        EXPECT_EQ(asked->first, "data.destroy");
        EXPECT_EQ(asked->second, "mirror.opaque.end:" + std::to_string(c.core.id));
        EXPECT_EQ(L::byId(c.core.id)->state, "linked") << "nothing ended without it";
        const auto removeAsked = stepUpAsked([&] { (void)om::remove(superUser, std::to_string(c.host.id)); });
        ASSERT_TRUE(removeAsked);
        EXPECT_EQ(removeAsked->second, "mirror.opaque.remove:" + std::to_string(c.host.id));
        EXPECT_TRUE(hostHolds(c.hostVault));
        EXPECT_FALSE(stepUpAsked([&] { EXPECT_EQ(om::end(owner, std::to_string(c.core.id), false).state, "ending"); }));
    }
}

// A paired Desktop ends a copy with its removal and removes a copy held here without a console approval (Cooper,
// 2026-12-09): the full-access device's own session confirms the data-destroy step-up bound to the link, audited
// auth.stepup.grant method device_session. The console still asks it; keeping the copy asks none; a scoped device and
// one connected through the relay never do either.
TEST_F(OpaqueTeardownDbTest, APairedDesktopEndsWithRemovalAndRemovesWithoutAConsoleApproval) {
    const auto owner = test::identities::createUser("ot_desk_" + otTag(), db::query::rbac::role::Admin::get("unprivileged"));
    const auto device = [](const UserPtr& user, const std::string& scope, const bool relayed) {
        auto peer = std::make_shared<vh::device::Peer>();
        peer->spki.fill(relayed ? 0x6B : scope == "destructive" ? 0x6A : 0x6C);
        peer->address = "127.0.0.1";
        peer->deviceRowId = 1;
        peer->scope = scope;
        peer->relayed = relayed;
        return protocols::ws::Session::devicePrincipal(std::move(peer), user, [] {});
    };
    const auto lastGrant = [](const UserPtr& user) {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        return db::Transactions::exec("opaque teardown stepup audit", [&](pqxx::work& txn) {
            return json::parse(txn.exec("SELECT details FROM audit_event WHERE actor_id = $1 AND action = "
                                        "'auth.stepup.grant' ORDER BY seq DESC LIMIT 1",
                                        pqxx::params{user->id})
                                   .one_field_ref()
                                   .as<std::string>());
        });
    };
    const auto ended = accepted(coreVault(owner));  // ended with its removal from the owner's Desktop
    const auto kept = accepted(coreVault(owner));   // ended and kept from it
    const auto held = accepted(coreVault());        // removed on the holding side from a super admin's Desktop

    for (const auto& [scopeName, relayed] : {std::pair{std::string("write"), false}, std::pair{std::string("destructive"), true}}) {
        const auto other = device(superUser, scopeName, relayed);
        {
            const auth::stepup::Scope scope(other);
            EXPECT_EQ(refusalCode([&] { (void)om::end(superUser, std::to_string(ended.core.id), true); }), "peer_forbidden")
                << scopeName << (relayed ? " over the relay" : "");
            EXPECT_EQ(refusalCode([&] { (void)om::remove(superUser, std::to_string(held.host.id)); }), "peer_forbidden")
                << scopeName << (relayed ? " over the relay" : "");
        }
        other->close();
    }
    {   // the console still asks for both
        const auth::stepup::Scope scope(webSession());
        const auto endAsked = stepUpAsked([&] { (void)om::end(superUser, std::to_string(ended.core.id), true); });
        ASSERT_TRUE(endAsked);
        EXPECT_EQ(endAsked->second, "mirror.opaque.end:" + std::to_string(ended.core.id));
        const auto removeAsked = stepUpAsked([&] { (void)om::remove(superUser, std::to_string(held.host.id)); });
        ASSERT_TRUE(removeAsked);
        EXPECT_EQ(removeAsked->second, "mirror.opaque.remove:" + std::to_string(held.host.id));
    }
    EXPECT_EQ(L::byId(ended.core.id)->state, "linked");
    EXPECT_TRUE(hostHolds(held.hostVault));

    // The owner's Desktop: ends with removal, no approval asked; keeping asks none either (unchanged).
    const auto ownersDesktop = device(owner, "destructive", false);
    {
        const auth::stepup::Scope scope(ownersDesktop);
        ASSERT_EQ(scope.channel(), auth::stepup::Channel::Device);
        EXPECT_FALSE(stepUpAsked([&] {
            EXPECT_EQ(om::end(owner, std::to_string(ended.core.id), true).state, "ending");
        }));
        EXPECT_FALSE(stepUpAsked([&] { EXPECT_EQ(om::end(owner, std::to_string(kept.core.id), false).state, "ending"); }));
    }
    const auto endGrant = lastGrant(owner);
    EXPECT_EQ(endGrant.at("method"), "device_session");
    EXPECT_EQ(endGrant.at("channel"), "device");
    EXPECT_EQ(endGrant.at("family"), "data.destroy");
    EXPECT_EQ(endGrant.at("target"), "mirror.opaque.end:" + std::to_string(ended.core.id));
    EXPECT_TRUE(ownersDesktop->stepUp().grants().empty());
    ownersDesktop->close();
    tick();
    EXPECT_EQ(L::byId(ended.core.id)->state, "ended");
    EXPECT_FALSE(hostHolds(ended.hostVault)) << "the other server deleted its copy";
    EXPECT_TRUE(hostHolds(kept.hostVault)) << "kept, closed";

    // A super admin's Desktop on the server that holds a copy: removes it, no approval asked.
    const auto adminsDesktop = device(superUser, "destructive", false);
    {
        const auth::stepup::Scope scope(adminsDesktop);
        EXPECT_FALSE(stepUpAsked([&] { (void)om::remove(superUser, std::to_string(held.host.id)); }));
    }
    const auto removeGrant = lastGrant(superUser);
    EXPECT_EQ(removeGrant.at("method"), "device_session");
    EXPECT_EQ(removeGrant.at("family"), "data.destroy");
    EXPECT_EQ(removeGrant.at("target"), "mirror.opaque.remove:" + std::to_string(held.host.id));
    adminsDesktop->close();
    EXPECT_FALSE(hostHolds(held.hostVault));
}

TEST_F(OpaqueTeardownDbTest, TheCliAndTheWsCommandsEndAndRemoveAndAnswerTheModelsShapes) {
    const auto c = accepted(coreVault());
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto end = "mirror opaque end " + std::to_string(c.core.id);
    {
        const auto [code, out] = test::parity::cli(*router, end, superUser);
        EXPECT_NE(code, 0);
        EXPECT_NE(out.find("exactly one of --remove-copy or --keep-copy"), std::string::npos) << out;
    }
    {
        const auto [code, out] = test::parity::cli(*router, end + " --remove-copy --keep-copy", superUser);
        EXPECT_NE(code, 0) << out;
    }
    {
        const auto [code, out] = test::parity::cli(*router, end + " --keep-copy", superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("keeps (closed)"), std::string::npos) << out;
    }
    tick();
    {
        const auto [code, out] = test::parity::cli(*router, "mirror opaque list", superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("vh mirror opaque remove " + std::to_string(c.host.id) + " deletes it"), std::string::npos)
            << out;
    }
    {
        const auto [code, out] = test::parity::cli(*router, "mirror opaque remove " + std::to_string(c.host.id), superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("Removed opaque copy"), std::string::npos) << out;
    }

    using protocols::ws::handler::OpaqueMirrors;
    const auto session = test::parity::ws(superUser);
    const auto d = accepted(coreVault());
    EXPECT_EQ(refusalCode([&] { (void)OpaqueMirrors::end(json{{"link", d.core.id}}, session); }), "invalid")
        << "remove_copy is required";
    test::contract_models::Checker check;
    const auto ending = OpaqueMirrors::end(json{{"link", d.core.id}, {"remove_copy", true}}, session).at("link");
    check.check(ending, "OpaqueMirrorLink", "mirror.opaque.end link");
    EXPECT_EQ(ending.at("state"), "ending");
    EXPECT_EQ(ending.at("remove_copy"), true);
    tick();
    const auto listed = OpaqueMirrors::list(session);
    for (const auto& l : listed.at("links")) check.check(l, "OpaqueMirrorLink", "list links[]");
    const auto e = accepted(coreVault());
    const auto removed = OpaqueMirrors::remove(json{{"link", e.host.id}}, session).at("link");
    check.check(removed, "OpaqueMirrorLink", "mirror.opaque.remove link");
    EXPECT_TRUE(check.problems().empty()) << ::testing::PrintToString(check.problems());
    EXPECT_EQ(removed.at("state"), "removed");
    EXPECT_EQ(removed.at("copy"), "removed");

    // What crosses for an end is exactly the allowlisted members: ids, a flag, and to a host whose hello names
    // opaque_retention (every feature here) the owner's retention ask in days (#554; 0: off).
    const auto payload = oq::endPayload(*L::byId(d.core.id));
    EXPECT_EQ(payload.size(), 4u);
    EXPECT_TRUE(payload.contains("link_uid") && payload.contains("vault_uid") && payload.contains("remove_copy"));
    EXPECT_EQ(payload.value("retain_days", 99u), 0u);
}

}
