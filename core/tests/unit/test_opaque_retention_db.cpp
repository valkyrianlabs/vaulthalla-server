// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// How long a copy whose link has ended is kept (#554, migration 196; mirror/opaque/Retention.hpp;
// .claude/context/opaque-mirror.md "How long a copy is kept"). One database holds both servers, as in the teardown
// suite: what the core sends to its host's peer row reaches the host's handlers as coming from a peer row for the core
// (whose pinned attestation key is this server's own), and back; the link's messages through the wire seam, the bytes
// through the publisher's lane seam. Vault uids are mapped on the way. No sockets, waits or child processes: the offer
// service is ticked by hand and the sweeper is given its clock.
//
// Covered: every setting at its default changes nothing (a removal removes, a kept copy is held with no date, nothing
// extra is sent, the sweeper discards nothing); the owner's ask travels with the offer, with a change (per linked
// server, per copy, back to the default) and with the end, and the holder records it; the holder reports what it will
// do (each delivery, each ask, the end) and the owner shows it; a holder that keeps removed copies closes a copy the
// owner asked to remove with its clock and the owner is told the date; the sweeper discards an orphan past its date
// (a zero-length period, the clock moved past a period) and audits it, never a held copy, a linked one or one a claim
// in place holds; the orphan listing and the holder's read-outs show the date or that it is held; who may set it and
// the console's step-up for discard; the CLI and ws commands with the contract's shapes.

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
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/mirror/OpaqueRetention.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "fs/Filesystem.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/opaque/Hosted.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Teardown.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "ops/OpaqueVaults.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/OpaqueMirrors.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace vh::test_opaque_retention_db {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
namespace lane = vh::peer::opaque;
namespace om = vh::ops::opaque_mirrors;
namespace oq = vh::mirror::opaque;
namespace opq = vh::vault::opaque;
namespace pub = vh::mirror::opaque::publisher;
namespace rt = vh::mirror::opaque::retention;
namespace wire = vh::mirror::opaque::wire;
using db::query::mirror::OpaqueLink;
using L = db::query::mirror::OpaqueLinks;
using R = db::query::mirror::OpaqueRetention;
using vh::test::opaque_lane::HandlerTransport;

std::string orTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "r" +
           std::to_string(n.fetch_add(1));
}

std::string orHex(const std::span<const uint8_t> bytes) {
    std::string out(bytes.size() * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), bytes.data(), bytes.size());
    out.pop_back();
    return out;
}

json orServed(const std::function<json()>& serve) {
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

class OpaqueRetentionDbTest : public vh::test::db::Suite {
protected:
    inline static vh::peer::Record host, selfCore;
    inline static std::map<std::string, std::string> toHost, toCore;   // base32 vault uids, both ways
    inline static bool hostUp = true;
    inline static std::vector<std::pair<std::string, json>> sent;      // every message sent over the link
    inline static std::mutex mutex;

    static void SetUpTestSuite() { (void)setUpDbSuite("opaque_retention"); }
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
        hostUp = true;
        host = newPeer("host", vh::peer::Key32{0x19});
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
                     sent.emplace_back(command, payload);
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
                 if (command == wire::kOffer) return orServed([&] { return oq::offerReceived(from, p); });
                 if (command == wire::kAnswer) return orServed([&] { return oq::answerReceived(from, p); });
                 if (command == wire::kCancel) return orServed([&] { return oq::cancelReceived(from, p); });
                 if (command == wire::kObjects) return orServed([&] { return oq::objectsReceived(from, p); });
                 if (command == wire::kGenerations) return orServed([&] { return oq::generationsReceived(from, p); });
                 if (command == wire::kDelete) return orServed([&] { return oq::deleteReceived(from, p); });
                 if (command == wire::kRetention) return orServed([&] { return oq::retentionReceived(from, p); });
                 if (command == wire::kVerifier) return orServed([&] { return oq::verifierReceived(from, p); });
                 if (command == wire::kEnd) return orServed([&] { return oq::endReceived(from, p); });
                 if (command == wire::kRemoved) return orServed([&] { return oq::removedReceived(from, p); });
                 if (command == wire::kOrphans)
                     return orServed([&] { return oq::orphans::orphansReceived(from, p); });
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
            return t;
        });
        pub::setInlineForTesting(true);
        oq::Offers::instance().resetForTesting();
        rt::resetAsksForTesting();
        rt::resetSweepForTesting();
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
        db::query::peer::NewPeer p;
        p.node_id = prefix + "-" + orTag();
        p.name = p.node_id;
        std::array<uint8_t, 32> spki{};
        randombytes_buf(spki.data(), spki.size());
        p.spki_sha256 = orHex(spki);
        p.attest_public_keys = {attest};
        p.wrap_public_key.fill(0x42);
        return db::query::peer::Peers::insert(p);
    }

    static void sql(const std::string& statement) {
        db::Transactions::exec("opaque retention test", [&](pqxx::work& txn) { txn.exec(statement); });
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
            rt::resetAsksForTesting();
            oq::Offers::instance().tick();
        }
    }

    // The messages of one command sent since `from` (an index into `sent`).
    static std::vector<json> sentOf(const std::string_view command, const std::size_t from = 0) {
        std::scoped_lock lock(mutex);
        std::vector<json> out;
        for (std::size_t i = from; i < sent.size(); ++i)
            if (sent[i].first == command) out.push_back(sent[i].second);
        return out;
    }
    static std::size_t mark() {
        std::scoped_lock lock(mutex);
        return sent.size();
    }

    static uint32_t coreVault() {
        const auto id = ops::vaults::create(superUser, {.name = "or_" + orTag(), .type = vault::model::VaultType::Local,
                                                        .owner_id = superUser->id})
                            ->id;
        const auto engine = runtime::Deps::get().storageManager->getEngine(id);
        const std::string text = "opaque retention words, long enough to be one object";
        (void)fs::Filesystem::createFile({.path = "/retained.txt", .fuse_path = engine->vaultPathToFusePath("/retained.txt"),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
        return id;
    }

    struct Copy {
        OpaqueLink core, host;
        uint32_t hostVault{};
    };

    static Copy accepted(const uint32_t vaultId) {
        const auto core = om::offer(superUser, {.vault_id = vaultId, .peer = std::to_string(host.id)});
        tick();
        const auto pending = L::byUid(core.link_uid, "host");
        EXPECT_TRUE(pending);
        if (!pending) return {};
        const auto hostRow = om::accept(superUser, std::to_string(pending->id));
        tick();
        Copy c{.core = *L::byId(core.id), .host = *L::byId(hostRow.id), .hostVault = hostRow.vault_id.value_or(0)};
        EXPECT_EQ(c.core.state, "linked");
        EXPECT_EQ(c.host.state, "linked");
        return c;
    }

    // Ended by its owner with that choice, the host told.
    static void endIt(const Copy& c, const bool removeCopy) {
        (void)om::end(superUser, std::to_string(c.core.id), removeCopy);
        tick();
    }

    static bool hostHolds(const uint32_t hostVault) {
        try {
            (void)opq::record(hostVault);
            return true;
        } catch (const ops::NotFound&) {
            return false;
        }
    }

    // The holder's per-linked-server settings for the core (its peer row here), set directly.
    static void holderPolicy(const std::optional<bool> keep, const std::optional<rt::DaysChoice> days,
                             const std::optional<std::string> atEnd) {
        rt::Change c;
        if (keep) c.keep_removed = std::optional<bool>(*keep);
        if (days) c.own_days = *days;
        if (atEnd) c.at_end = std::optional<std::string>(*atEnd);
        (void)om::setRetainDefault(superUser, std::to_string(selfCore.id), c);
    }

    static std::optional<std::time_t> closedAt(const uint32_t hostVault) { return opq::record(hostVault).closed_at; }

    static int64_t auditCount(const std::string& action, const uint32_t vaultId) {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        return db::Transactions::exec("opaque retention audit", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM audit_event WHERE action = $1 AND vault_id = $2",
                            pqxx::params{action, vaultId})
                .one_field_ref()
                .as<int64_t>();
        });
    }

    static std::shared_ptr<protocols::ws::Session> webSession() {
        auto web = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        web->user = superUser;
        web->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
        web->tokens->refreshToken->jti = "opaque-retention-jti-" + orTag();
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

// ======================================================================================= every setting at its default

TEST_F(OpaqueRetentionDbTest, WithEverySettingAtItsDefaultNothingChanges) {
    const auto from = mark();
    const auto removed = accepted(coreVault());
    const auto kept = accepted(coreVault());
    ASSERT_EQ(pub::publish(*L::byId(kept.core.id), 10'000).state.state, "current");

    // The offer said "off" and the holder recorded nothing; with nothing changed, no ask follows.
    const auto offers = sentOf(wire::kOffer, from);
    ASSERT_FALSE(offers.empty());
    for (const auto& o : offers) EXPECT_EQ(o.value("retain_days", 99u), 0u) << o.dump();
    EXPECT_EQ(L::byId(kept.core.id)->retain_days_told, std::optional<uint32_t>(0));
    EXPECT_FALSE(L::byId(kept.host.id)->retain_days);
    for (const auto& r : sentOf(wire::kRetention, from)) EXPECT_FALSE(r.contains("retain_days")) << r.dump();
    // The holder's report came back with the delivery: removals followed, no period, hold.
    const auto reported = *L::byId(kept.core.id);
    EXPECT_EQ(reported.holder_keep_removed, std::optional<bool>(false));
    EXPECT_FALSE(reported.holder_days);
    EXPECT_EQ(reported.holder_at_end, std::optional<std::string>("hold"));

    // A removal removes; a kept copy is held with no date.
    endIt(removed, true);
    EXPECT_FALSE(hostHolds(removed.hostVault));
    EXPECT_EQ(L::byId(removed.host.id)->state, "removed");
    endIt(kept, false);
    ASSERT_TRUE(hostHolds(kept.hostVault));
    const auto policy = rt::policyOf(kept.hostVault);
    EXPECT_TRUE(policy.closed_at);
    EXPECT_FALSE(policy.days);
    EXPECT_FALSE(policy.discard_at);
    EXPECT_TRUE(policy.held());
    EXPECT_EQ(policy.keep_removed_source, "default");
    const auto coreRow = *L::byId(kept.core.id);
    EXPECT_EQ(coreRow.copy_outcome, std::optional<std::string>("kept"));
    EXPECT_FALSE(coreRow.copy_discard_at);
    EXPECT_EQ(om::toJson(coreRow).at("retain").at("held"), true);

    // The sweeper, a century later, discards nothing.
    const auto swept = rt::sweep(std::time(nullptr) + 100LL * 365 * rt::kDay);
    for (const auto copy : swept.discarded) EXPECT_NE(copy, kept.hostVault);
    EXPECT_TRUE(hostHolds(kept.hostVault));
}

// ======================================================================================= the owner's ask, the report

TEST_F(OpaqueRetentionDbTest, TheOwnersAskTravelsWithTheOfferItsChangesAndTheEndAndTheHolderReportsBack) {
    rt::Change ask;
    ask.ask = rt::DaysChoice{.days = 30};
    (void)om::setRetainDefault(superUser, std::to_string(host.id), ask);
    const auto from = mark();
    const auto c = accepted(coreVault());
    const auto offers = sentOf(wire::kOffer, from);
    ASSERT_FALSE(offers.empty());
    EXPECT_EQ(offers.back().value("retain_days", 0u), 30u) << "the linked server's ask goes with the offer";
    EXPECT_EQ(L::byId(c.host.id)->retain_days, std::optional<uint32_t>(30)) << "recorded on the host's row";
    EXPECT_EQ(rt::policyOf(c.hostVault).owner_ask, std::optional<uint32_t>(30)) << "and on the copy once accepted";
    EXPECT_EQ(L::byId(c.core.id)->retain_days_told, std::optional<uint32_t>(30));

    // This copy's own ask overrides it and reaches the holder at the next tick, with its report back.
    rt::Change own;
    own.ask = rt::DaysChoice{.days = 45};
    const auto set = om::retain(superUser, std::to_string(c.core.id), own);
    EXPECT_EQ(rt::askOf(set), std::optional<uint32_t>(45));
    EXPECT_EQ(om::toJson(set).at("retain").at("ask_source"), "copy");
    EXPECT_EQ(om::toJson(set).at("retain").at("told"), false);
    const auto before = mark();
    tick();
    const auto asks = sentOf(wire::kRetention, before);
    ASSERT_EQ(asks.size(), 1u);
    EXPECT_EQ(asks[0].at("retain_days"), 45);
    EXPECT_FALSE(asks[0].contains("retention")) << "the ask alone";
    EXPECT_EQ(rt::policyOf(c.hostVault).owner_ask, std::optional<uint32_t>(45));
    auto row = *L::byId(c.core.id);
    EXPECT_EQ(row.retain_days_told, std::optional<uint32_t>(45));
    EXPECT_EQ(row.holder_days, std::optional<uint32_t>(45)) << "the holder applies the owner's ask";
    EXPECT_EQ(row.holder_at_end, std::optional<std::string>("hold"));
    EXPECT_EQ(om::toJson(row).at("retain").at("told"), true);
    tick();
    EXPECT_EQ(sentOf(wire::kRetention, before).size(), 1u) << "told once";

    // The holder enforces more than asked, then discards: the next delivery's report says so.
    holderPolicy(true, rt::DaysChoice{.days = 90}, std::string("discard"));
    ASSERT_EQ(pub::publish(*L::byId(c.core.id), 10'000).state.state, "current");
    row = *L::byId(c.core.id);
    EXPECT_EQ(row.holder_keep_removed, std::optional<bool>(true));
    EXPECT_EQ(row.holder_days, std::optional<uint32_t>(90)) << "the longer of the two";
    EXPECT_EQ(row.holder_at_end, std::optional<std::string>("discard"));
    const auto hostView = om::toJson(*L::byId(c.host.id)).at("retain");
    EXPECT_EQ(hostView.at("owner_ask_days"), 45);
    EXPECT_EQ(hostView.at("policy").at("days"), 90);
    EXPECT_EQ(hostView.at("policy").at("sources").at("own_days"), "server");

    // Back to the default: the linked server's ask again, told.
    rt::Change back;
    back.ask = rt::DaysChoice{.inherit = true};
    (void)om::retain(superUser, std::to_string(c.core.id), back);
    tick();
    EXPECT_EQ(rt::policyOf(c.hostVault).owner_ask, std::optional<uint32_t>(30));

    // The end carries the ask as it stands.
    const auto endMark = mark();
    endIt(c, false);
    const auto ends = sentOf(wire::kEnd, endMark);
    ASSERT_FALSE(ends.empty());
    EXPECT_EQ(ends.back().value("retain_days", 0u), 30u);
}

// ==================================================================== a holder that keeps the copies it is asked to remove

TEST_F(OpaqueRetentionDbTest, AHolderThatKeepsRemovedCopiesClosesThemWithTheClockAndTheOwnerSeesTheDate) {
    holderPolicy(true, rt::DaysChoice{.days = 10}, std::string("discard"));
    const auto c = accepted(coreVault());
    ASSERT_EQ(pub::publish(*L::byId(c.core.id), 10'000).state.state, "current");
    endIt(c, true);

    ASSERT_TRUE(hostHolds(c.hostVault)) << "kept, not removed";
    const auto hostRow = *L::byId(c.host.id);
    EXPECT_EQ(hostRow.state, "ended");
    EXPECT_EQ(hostRow.copy_outcome, std::optional<std::string>("kept"));
    EXPECT_EQ(hostRow.remove_copy, std::optional<bool>(true)) << "the owner's choice is recorded";
    const auto closed = closedAt(c.hostVault);
    ASSERT_TRUE(closed);
    const auto policy = rt::policyOf(c.hostVault);
    ASSERT_TRUE(policy.discard_at);
    EXPECT_EQ(*policy.discard_at, *closed + 10 * rt::kDay);

    const auto coreRow = *L::byId(c.core.id);
    EXPECT_EQ(coreRow.state, "ended");
    EXPECT_EQ(coreRow.copy_outcome, std::optional<std::string>("kept"));
    EXPECT_EQ(coreRow.copy_discard_at, policy.discard_at) << "the owner is told the date";
    EXPECT_EQ(om::toJson(coreRow).at("retain").at("discard_at"), static_cast<int64_t>(*policy.discard_at));

    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto [code, out] = test::parity::cli(*router, "mirror opaque retain " + std::to_string(c.core.id), superUser);
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find("the holder discards the copy at"), std::string::npos) << out;
    EXPECT_NE(out.find("it keeps copies it is asked to remove"), std::string::npos) << out;
    const auto [hostCode, hostOut] =
        test::parity::cli(*router, "mirror opaque retain " + std::to_string(c.host.id), superUser);
    EXPECT_EQ(hostCode, 0) << hostOut;
    EXPECT_NE(hostOut.find("closed: the retention sweeper discards it at"), std::string::npos) << hostOut;

    // The per-copy override wins over the linked server's: this copy is held instead, and has no date.
    rt::Change hold;
    hold.at_end = std::optional<std::string>("hold");
    (void)om::retain(superUser, std::to_string(c.host.id), hold);
    EXPECT_FALSE(rt::policyOf(c.hostVault).discard_at);
    EXPECT_TRUE(rt::policyOf(c.hostVault).held());
    EXPECT_EQ(rt::policyOf(c.hostVault).at_end_source, "copy");
}

// ======================================================================================================== the sweeper

TEST_F(OpaqueRetentionDbTest, TheSweeperDiscardsOnlyOrphansPastTheirDateAndAuditsIt) {
    holderPolicy(std::nullopt, rt::DaysChoice{.days = 30}, std::string("discard"));
    const auto zero = accepted(coreVault());     // a zero-length period of its own
    const auto later = accepted(coreVault());    // 30 days, the linked server's
    const auto held = accepted(coreVault());     // held
    const auto linked = accepted(coreVault());   // never ended
    const auto busy = accepted(coreVault());     // a claim in place holds it
    for (const auto* c : {&zero, &later, &held, &linked, &busy})
        ASSERT_EQ(pub::publish(*L::byId(c->core.id), 10'000).state.state, "current");
    rt::Change zeroDays;
    zeroDays.own_days = rt::DaysChoice{.days = 0};
    (void)om::retain(superUser, std::to_string(zero.host.id), zeroDays);
    rt::Change holdIt;
    holdIt.at_end = std::optional<std::string>("hold");
    (void)om::retain(superUser, std::to_string(held.host.id), holdIt);
    (void)om::retain(superUser, std::to_string(busy.host.id), zeroDays);
    for (const auto* c : {&zero, &later, &held, &busy}) endIt(*c, false);

    const auto now = std::time(nullptr) + 2;   // past the close, whatever the second's rounding
    {
        const opq::ClaimTurn turn(busy.hostVault);
        const auto first = rt::sweep(now);
        EXPECT_EQ(std::ranges::count(first.discarded, zero.hostVault), 1) << "a zero-length period ends at the close";
        EXPECT_EQ(std::ranges::count(first.waiting, busy.hostVault), 1) << "never under a claim in place";
        EXPECT_EQ(std::ranges::count(first.discarded, later.hostVault), 0) << "30 days to go";
    }
    EXPECT_FALSE(hostHolds(zero.hostVault));
    const auto settled = *L::byId(zero.host.id);
    EXPECT_EQ(settled.state, "removed");
    EXPECT_EQ(settled.reason, std::optional<std::string>(std::string(rt::kExpired)));
    EXPECT_EQ(settled.copy_outcome, std::optional<std::string>("removed"));
    EXPECT_FALSE(settled.notify) << "nobody to tell: the link is over";
    EXPECT_EQ(auditCount("opaque.copy.discard", zero.hostVault), 1);
    EXPECT_TRUE(hostHolds(later.hostVault));
    EXPECT_TRUE(hostHolds(busy.hostVault));

    // The clock moved past the period: discarded; the held and the linked copy never are.
    const auto month = rt::sweep(now + 31 * rt::kDay);
    EXPECT_EQ(std::ranges::count(month.discarded, later.hostVault), 1);
    EXPECT_EQ(std::ranges::count(month.discarded, busy.hostVault), 1) << "once nothing holds it";
    EXPECT_FALSE(hostHolds(later.hostVault));
    EXPECT_FALSE(hostHolds(busy.hostVault));
    const auto century = rt::sweep(now + 100LL * 365 * rt::kDay);
    EXPECT_EQ(std::ranges::count(century.discarded, held.hostVault), 0);
    EXPECT_EQ(std::ranges::count(century.discarded, linked.hostVault), 0);
    EXPECT_TRUE(hostHolds(held.hostVault));
    EXPECT_TRUE(hostHolds(linked.hostVault));
    EXPECT_EQ(L::byId(linked.host.id)->state, "linked");
    EXPECT_EQ(auditCount("opaque.copy.discard", held.hostVault), 0);

    // A sweep again is a no-op.
    EXPECT_TRUE(rt::sweep(now + 100LL * 365 * rt::kDay).discarded.empty());
}

// ================================================================================================== what each side sees

TEST_F(OpaqueRetentionDbTest, TheOrphanListingAndTheHoldersReadoutsShowTheDateOrThatItIsHeld) {
    holderPolicy(std::nullopt, rt::DaysChoice{.days = 7}, std::string("discard"));
    const auto dated = accepted(coreVault());
    const auto held = accepted(coreVault());
    for (const auto* c : {&dated, &held}) ASSERT_EQ(pub::publish(*L::byId(c->core.id), 10'000).state.state, "current");
    rt::Change holdIt;
    holdIt.at_end = std::optional<std::string>("hold");
    (void)om::retain(superUser, std::to_string(held.host.id), holdIt);
    endIt(dated, false);
    endIt(held, false);
    const auto date = rt::policyOf(dated.hostVault).discard_at;
    ASSERT_TRUE(date);

    // On the holder: its orphans, its read-outs.
    std::optional<oq::orphans::Orphan> d, h;
    for (const auto& o : oq::orphans::list()) {
        if (o.copy == dated.hostVault) d = o;
        if (o.copy == held.hostVault) h = o;
    }
    ASSERT_TRUE(d && h);
    EXPECT_EQ(d->discard_at, date);
    EXPECT_FALSE(h->discard_at);
    EXPECT_EQ(ops::opaque_vaults::get(superUser, dated.hostVault).discard_at, date);
    EXPECT_FALSE(ops::opaque_vaults::get(superUser, held.hostVault).discard_at);

    // A linked server allowed to see them gets the date over the link (and none for the held one).
    sql("UPDATE peer SET accept_vaults = TRUE WHERE id = " + std::to_string(selfCore.id));
    const auto seen = om::orphans(superUser, std::to_string(host.id));
    bool sawDated = false, sawHeld = false;
    for (const auto& o : seen) {
        if (o.copy == dated.hostVault) {
            sawDated = true;
            EXPECT_EQ(o.discard_at, date);
        }
        if (o.copy == held.hostVault) {
            sawHeld = true;
            EXPECT_FALSE(o.discard_at);
        }
    }
    EXPECT_TRUE(sawDated && sawHeld);
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto [code, out] = test::parity::cli(*router, "mirror opaque orphans " + std::to_string(host.id), superUser);
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find("that server discards it at"), std::string::npos) << out;
    EXPECT_NE(out.find("held there with no deadline"), std::string::npos) << out;

    test::contract_models::Checker check;
    check.check(json(ops::opaque_vaults::get(superUser, dated.hostVault)), "OpaqueVaultReadout", "a dated readout");
    check.check(om::toJson(*L::byId(dated.host.id)), "OpaqueMirrorLink", "an ended host row with a date");
    check.check(om::toJson(*L::byId(dated.core.id)), "OpaqueMirrorLink", "an ended core row with a date");
    EXPECT_TRUE(check.problems().empty()) << ::testing::PrintToString(check.problems());
}

// ===================================================================================== who may, and the console's step-up

TEST_F(OpaqueRetentionDbTest, OnlySuperAdminsSetItEachSideOnlyItsOwnPartAndDiscardStepsUpInTheConsole) {
    const auto c = accepted(coreVault());
    const auto admin =
        test::identities::createUser("or_admin_" + orTag(), db::query::rbac::role::Admin::get("unprivileged"));
    rt::Change ask;
    ask.ask = rt::DaysChoice{.days = 5};
    rt::Change discard;
    discard.at_end = std::optional<std::string>("discard");
    EXPECT_EQ(refusalCode([&] { (void)om::retain(admin, std::to_string(c.core.id), ask); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)om::setRetainDefault(admin, std::to_string(host.id), ask); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)om::retainDefault(admin, std::to_string(host.id)); }), "denied");
    {
        const auth::stepup::Scope agent(auth::stepup::Channel::Agent);
        EXPECT_EQ(refusalCode([&] { (void)om::retain(superUser, std::to_string(c.core.id), ask); }), "peer_forbidden");
    }
    EXPECT_EQ(refusalCode([&] { (void)om::retain(superUser, std::to_string(c.core.id), discard); }), "invalid")
        << "the key owner sets only its ask";
    EXPECT_EQ(refusalCode([&] { (void)om::retain(superUser, std::to_string(c.host.id), ask); }), "invalid")
        << "the holder sets only its own policy";
    EXPECT_EQ(refusalCode([] { (void)rt::daysFrom("40000", "--days", true); }), "invalid");
    EXPECT_EQ(refusalCode([] { (void)rt::daysFrom("0", "--ask", false); }), "invalid");
    EXPECT_EQ(refusalCode([] { (void)rt::atEndFrom("delete"); }), "invalid");

    const auto web = webSession();
    {
        const auth::stepup::Scope scope(web);
        const auto asked = stepUpAsked([&] { (void)om::retain(superUser, std::to_string(c.host.id), discard); });
        ASSERT_TRUE(asked);
        EXPECT_EQ(asked->first, "data.destroy");
        EXPECT_EQ(asked->second, "mirror.opaque.retain:" + std::to_string(c.host.id));
        EXPECT_FALSE(R::copy(c.hostVault)->at_end) << "nothing set without it";
        const auto serverAsked =
            stepUpAsked([&] { (void)om::setRetainDefault(superUser, std::to_string(selfCore.id), discard); });
        ASSERT_TRUE(serverAsked);
        EXPECT_EQ(serverAsked->second, "mirror.opaque.retain_default:" + std::to_string(selfCore.id));
        EXPECT_EQ(R::peer(selfCore.id).at_end, "hold");
        // Holding, an ask, or keeping removed copies asks none.
        rt::Change keep;
        keep.keep_removed = std::optional<bool>(true);
        keep.at_end = std::optional<std::string>("hold");
        EXPECT_FALSE(stepUpAsked([&] { (void)om::retain(superUser, std::to_string(c.host.id), keep); }));
        EXPECT_FALSE(stepUpAsked([&] { (void)om::retain(superUser, std::to_string(c.core.id), ask); }));
    }
    EXPECT_EQ(rt::policyOf(c.hostVault).keep_removed, true);
    EXPECT_EQ(rt::policyOf(c.hostVault).keep_removed_source, "copy");
}

// ============================================================================================ the CLI and the ws commands

TEST_F(OpaqueRetentionDbTest, TheCliAndTheWsCommandsSetAndShowItInTheContractsShapes) {
    const auto c = accepted(coreVault());
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    {
        const auto [code, out] =
            test::parity::cli(*router, "mirror opaque retain-default " + std::to_string(host.id) + " --ask 14", superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("asks it to keep this server's copies 14 day(s)"), std::string::npos) << out;
    }
    {
        const auto [code, out] = test::parity::cli(
            *router, "mirror opaque retain-default " + std::to_string(selfCore.id) + " --keep-removed on --days 60 --at-end discard",
            superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("keep a copy it asks to remove; own retention 60 day(s)"), std::string::npos) << out;
    }
    {
        const auto [code, out] =
            test::parity::cli(*router, "mirror opaque retain " + std::to_string(c.core.id) + " --days 3", superUser);
        EXPECT_NE(code, 0) << out;
    }
    {
        const auto [code, out] =
            test::parity::cli(*router, "mirror opaque retain " + std::to_string(c.core.id) + " --ask nonsense", superUser);
        EXPECT_NE(code, 0) << out;
    }
    {
        const auto [code, out] =
            test::parity::cli(*router, "mirror opaque retain " + std::to_string(c.core.id) + " --ask off", superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("for no set time (no ask) (this copy's ask)"), std::string::npos) << out;
    }
    {
        const auto [code, out] =
            test::parity::cli(*router, "mirror opaque retain " + std::to_string(c.host.id), superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("this server keeps it if its owner asks to remove it (server)"), std::string::npos) << out;
    }

    using protocols::ws::handler::OpaqueMirrors;
    const auto session = test::parity::ws(superUser);
    test::contract_models::Checker check;
    const auto settings = OpaqueMirrors::retainDefault(json{{"peer", std::to_string(selfCore.id)}}, session).at("settings");
    check.check(settings, "OpaqueServerRetention", "mirror.opaque.retain_default settings");
    EXPECT_EQ(settings.at("own_days"), 60);
    EXPECT_EQ(settings.at("at_end"), "discard");
    const auto reset = OpaqueMirrors::retainDefaultSet(json{{"peer", std::to_string(selfCore.id)}, {"days", "default"},
                                                            {"at_end", "default"}, {"keep_removed", "default"}},
                                                       session)
                           .at("settings");
    check.check(reset, "OpaqueServerRetention", "mirror.opaque.retain_default.set settings");
    EXPECT_TRUE(reset.at("own_days").is_null());
    EXPECT_EQ(reset.at("at_end"), "hold");
    EXPECT_EQ(reset.at("keep_removed"), false);
    const auto core = OpaqueMirrors::retain(json{{"link", c.core.id}, {"ask_days", 21}}, session).at("link");
    check.check(core, "OpaqueMirrorLink", "mirror.opaque.retain core link");
    EXPECT_EQ(core.at("retain").at("ask_days"), 21);
    const auto hostLink = OpaqueMirrors::retain(json{{"link", c.host.id}, {"days", 0}, {"keep_removed", true}}, session)
                              .at("link");
    check.check(hostLink, "OpaqueMirrorLink", "mirror.opaque.retain host link");
    EXPECT_EQ(hostLink.at("retain").at("policy").at("own_days"), 0);
    EXPECT_EQ(refusalCode([&] { (void)OpaqueMirrors::retain(json{{"link", c.host.id}, {"at_end", 3}}, session); }),
              "invalid");
    EXPECT_EQ(refusalCode([&] { (void)OpaqueMirrors::retain(json{{"link", c.host.id}, {"days", -1}}, session); }),
              "invalid");
    EXPECT_TRUE(check.problems().empty()) << ::testing::PrintToString(check.problems());
}

}
