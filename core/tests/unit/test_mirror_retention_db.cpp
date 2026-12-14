// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// How long an orphaned keyed mirror is kept (#554, migration 198; mirror/retention/Retention.hpp;
// .claude/context/architecture.md "Keyed mirror retention"). One database holds one server, as in the start suite: the
// core's side runs against a scripted mirror node and the mirror's side against a scripted core
// (mirror::start::setTransportForTesting, whose `supports` says whether the other server's hello names
// mirror_retention). No sockets, waits or child processes: the start service is ticked by hand and the sweeper is given
// its clock.
//
// Covered: every setting at its default changes nothing (nothing extra is sent, a removal removes, a kept copy is held
// with no date, the sweeper removes nothing), and a server without the feature is sent nothing; the core's ask travels
// with the offer, with a change (the grant, re-sent only when it changed) and with the cancel, and the core records and
// shows what the mirror node reports (the date at the end); the mirror node records the ask, applies its own policy
// (per linked server, per mirror, which wins) and keeps a mirror its core asks to remove when its own keep_removed says
// so; the sweeper removes only orphans past their date (a zero-length period, the clock moved), never a held or live
// one or one a copy job reads, and audits it; who may set it and the console's step-up; the CLI and ws commands with
// the contract's shapes; vh mirror keep-removed and retain-default --keep-removed are one setting.

#include "../helpers/contract_model_check.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"

#include "audit/Trail.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/stepup/StepUp.hpp"
#include "crypto/SecretKey.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "db/Transactions.hpp"
#include "db/query/mirror/MirrorRetention.hpp"
#include "db/query/mirror/MirrorVault.hpp"
#include "db/query/mirror/Start.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/RetentionRule.hpp"
#include "mirror/retention/Retention.hpp"
#include "mirror/start/Start.hpp"
#include "ops/Error.hpp"
#include "ops/Mirrors.hpp"
#include "ops/Vaults.hpp"
#include "peer/Keys.hpp"
#include "peer/Links.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/Mirrors.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/KeyCheck.hpp"
#include "vault/model/Vault.hpp"

#include <vl/keykit/kev1.hpp>
#include <vl/keykit/uid.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_mirror_retention_db {

using json = nlohmann::json;
namespace start = vh::mirror::start;
namespace rt = vh::mirror::retention;
namespace mq = db::query::mirror;
using mq::MirrorStart;
using mq::MirrorVaults;
using R = mq::MirrorRetention;

std::string mrTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "k" +
           std::to_string(n.fetch_add(1));
}

std::string mrB64(const std::span<const uint8_t> bytes) {
    std::string out(sodium_base64_encoded_len(bytes.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
    sodium_bin2base64(out.data(), out.size(), bytes.data(), bytes.size(), sodium_base64_VARIANT_ORIGINAL);
    out.resize(std::strlen(out.c_str()));
    return out;
}

json mrOk(json data = json::object()) { return {{"status", "OK"}, {"data", std::move(data)}}; }

// The other server, as this one sees it over its link.
struct Wire {
    std::mutex mutex;
    std::vector<std::pair<std::string, json>> sent;
    std::function<std::optional<json>(const std::string&, const json&)> answer;
    bool retains{true};   // its hello names mirror_retention

    std::vector<json> of(const std::string& command, const std::string& about = {}) {
        std::scoped_lock lock(mutex);
        std::vector<json> out;
        for (const auto& [c, p] : sent)
            if (c == command && (about.empty() || p.value("offer_uid", "") == about || p.value("vault_uid", "") == about))
                out.push_back(p);
        return out;
    }
};

class MirrorRetentionDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<Wire> wire;
    inline static std::array<uint8_t, 32> mirrorWrapSecret{};
    inline static vh::peer::Key32 mirrorWrapPublic{};
    inline static std::array<uint8_t, 32> coreSeed{};

    static void SetUpTestSuite() {
        if (!setUpDbSuite("mirror_retention")) return;
        randombytes_buf(mirrorWrapSecret.data(), mirrorWrapSecret.size());
        crypto_scalarmult_base(mirrorWrapPublic.data(), mirrorWrapSecret.data());
        randombytes_buf(coreSeed.data(), coreSeed.size());
        (void)vh::peer::keys::wrapPublicKey();
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        start::setTransportForTesting({});
        rt::setSupportedForTesting({});
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        wire = std::make_shared<Wire>();
        const auto w = wire;
        start::setTransportForTesting(
            {.request = [w](uint32_t, const std::string& command, const json& payload,
                            std::chrono::milliseconds) -> std::optional<json> {
                 std::function<std::optional<json>(const std::string&, const json&)> answer;
                 {
                     std::scoped_lock lock(w->mutex);
                     w->sent.emplace_back(command, payload);
                     answer = w->answer;
                 }
                 return answer ? answer(command, payload) : std::optional<json>(mrOk());
             },
             .upSince = [](uint32_t) { return std::optional<std::time_t>(1000); }});
        rt::setSupportedForTesting([w](uint32_t) {
            std::scoped_lock lock(w->mutex);
            return w->retains;
        });
        start::Service::instance()->resetForTesting();
        rt::resetSweepForTesting();
    }

    void TearDown() override {
        start::setTransportForTesting({});
        rt::setSupportedForTesting({});
    }

    static void sql(const std::string& statement) {
        db::Transactions::exec("mirror retention test", [&](pqxx::work& txn) { txn.exec(statement); });
    }

    static std::string scalar(const std::string& query) {
        return db::Transactions::exec("mirror retention test", [&](pqxx::work& txn) {
            const auto r = txn.exec(query);
            return r.empty() || r[0][0].is_null() ? std::string() : r[0][0].as<std::string>();
        });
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

    static int64_t audits(const std::string& action, const uint32_t vaultId) {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        return db::Transactions::exec("mirror retention audit", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM audit_event WHERE action = $1 AND vault_id = $2",
                            pqxx::params{action, vaultId})
                .one_field_ref()
                .as<int64_t>();
        });
    }

    static void tick() {
        for (int i = 0; i < 6; ++i) start::Service::instance()->tick();
    }

    static vh::peer::Key32 coreAttestPublic() {
        const auto pub = vh::vault::attestation::publicKeyFromSeed(coreSeed);
        vh::peer::Key32 k{};
        std::ranges::copy(pub, k.begin());
        return k;
    }

    // A linked server as the core sees its mirror node, or as a mirror node sees its core.
    static vh::peer::Record newPeer(const bool asCore) {
        const auto t = mrTag();
        db::query::peer::NewPeer p;
        p.node_id = (asCore ? "rcore-" : "rmirror-") + t;
        p.name = p.node_id;
        p.spki_sha256 = std::string(48, asCore ? 'c' : 'd') + std::string(16 - std::min<std::size_t>(16, t.size()), '0') +
                        t.substr(0, std::min<std::size_t>(16, t.size()));
        for (auto& ch : p.spki_sha256)
            if (!std::isxdigit(static_cast<unsigned char>(ch))) ch = 'e';
        if (asCore) {
            p.attest_public_keys = {coreAttestPublic()};
            p.wrap_public_key = vh::peer::keys::wrapPublicKey();
        } else {
            vh::peer::Key32 any{};
            any.fill(0x42);
            p.attest_public_keys = {any};
            p.wrap_public_key = mirrorWrapPublic;
        }
        return db::query::peer::Peers::insert(p);
    }

    static uint32_t coreVault() {
        const auto id = ops::vaults::create(superUser, {.name = "mr_" + mrTag(), .type = vault::model::VaultType::Local,
                                                        .owner_id = superUser->id})
                            ->id;
        const auto engine = runtime::Deps::get().storageManager->getEngine(id);
        const std::string text = "mirror retention";
        (void)fs::Filesystem::createFile({.path = "/doc.txt", .fuse_path = engine->vaultPathToFusePath("/doc.txt"),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
        return id;
    }

    // ---- the core's side: a vault mirrored to a scripted node, its start complete
    struct Core {
        vh::peer::Record peer;
        uint32_t vault{};
        mq::Offer offer;
        std::string vaultUid;
    };

    static Core startedCore(const json& report = json::object()) {
        Core c;
        c.peer = newPeer(false);
        c.vault = coreVault();
        {
            std::scoped_lock lock(wire->mutex);
            wire->answer = [report](const std::string& command, const json& payload) -> std::optional<json> {
                if (command == "peer.mirror.offer") {
                    json data{{"offer_uid", payload.at("offer_uid")}, {"state", "pending"}};
                    for (const auto& [k, v] : report.items()) data[k] = v;
                    return mrOk(data);
                }
                if (command == "peer.mirror.keys") return mrOk({{"vault_uid", payload.at("vault_uid")}, {"installed", true}});
                if (command == "peer.mirror.begin") return mrOk({{"started", true}});
                return mrOk();
            };
        }
        c.offer = start::offerVault(c.vault, c.peer, superUser->id, superUser->name());
        tick();
        (void)start::answerReceived(c.peer, {{"offer_uid", c.offer.offer_uid}, {"decision", "accepted"}});
        tick();
        c.offer = *MirrorStart::offer(c.offer.id);
        EXPECT_EQ(c.offer.state, "started");
        c.vaultUid = vl::keykit::toBase32(c.offer.vault_uid);
        return c;
    }

    // ---- the mirror's side: a scripted core offers a vault (with its ask when given) and the start completes
    struct Held {
        vh::peer::Record core;
        std::string offerUid;
        vl::keykit::Uid vaultUid{};
        uint32_t vault{};
        json offerAnswer;
    };

    static Held heldCopy(const std::optional<uint32_t> ask = std::nullopt, const bool finished = true) {
        static std::atomic<uint32_t> owner{300};
        Held h;
        h.core = newPeer(true);
        h.offerUid = crypto::id::toUuid(crypto::id::newObjectUid());
        h.vaultUid = crypto::id::newObjectUid();
        const auto rootUid = crypto::id::newObjectUid();
        json offer{{"offer_uid", h.offerUid}, {"vault_uid", vl::keykit::toBase32(h.vaultUid)}, {"core_vault_id", 77},
                   {"root_uid", vl::keykit::toBase32(rootUid)}, {"term", 1}, {"name", "kept_" + mrTag()},
                   {"description", ""}, {"quota", 0}, {"size_bytes", 1000}, {"file_count", 1}, {"history", false},
                   {"owner", {{"node", "core-owner-node"}, {"id", owner.fetch_add(1)}, {"name", "alice"}}},
                   {"role", nullptr}};
        if (ask) offer["retain_days"] = *ask;
        h.offerAnswer = start::offerReceived(h.core, offer);
        const auto stored = *MirrorStart::offerByUid(h.offerUid, "mirror");
        (void)ops::mirrors::accept(superUser, std::to_string(stored.id));
        // One key version, proven against the scripted core's attestation key.
        const auto key = crypto::SecretKey::random();
        const auto ownWrap = vh::peer::keys::wrapPublicKey();
        const auto envelope = vl::keykit::kev1::wrap(key->bytes(), vl::keykit::kev1::Suite::X25519, 1, h.vaultUid,
                                                     std::span<const uint8_t>(ownWrap));
        const auto check = vh::vault::keyCheck(key->bytes(), 77u, 1);
        const auto signature = vh::vault::attestation::signWithSeed(
            std::span<const uint8_t>(coreSeed), vh::vault::attestation::message(h.core.node_id, 77, 1, check));
        (void)start::keysReceived(h.core, {{"offer_uid", h.offerUid}, {"vault_uid", vl::keykit::toBase32(h.vaultUid)},
                                           {"core_vault_id", 77},
                                           {"versions", {{{"version", 1}, {"current", true}, {"envelope", mrB64(envelope)},
                                                          {"key_check", check},
                                                          {"attestation", {{"key_id", 3}, {"signature", mrB64(signature)}}}}}}});
        (void)start::beginReceived(h.core, {{"offer_uid", h.offerUid}, {"vault_uid", vl::keykit::toBase32(h.vaultUid)},
                                            {"term", 1}, {"grant", nullptr}});
        h.vault = *MirrorStart::vaultWithUid(h.vaultUid);
        if (finished) sql("UPDATE mirror_vault SET copy_finished = TRUE WHERE vault_id = " + std::to_string(h.vault));
        return h;
    }

    static json coreEnds(const Held& h, const bool removeCopy, const std::optional<uint32_t> ask = std::nullopt) {
        json p{{"offer_uid", h.offerUid}, {"vault_uid", vl::keykit::toBase32(h.vaultUid)}, {"reason", "cancelled_by_core"},
               {"remove_copy", removeCopy}};
        if (ask) p["retain_days"] = *ask;
        return start::cancelReceived(h.core, p);
    }

    static std::optional<std::time_t> orphanedAt(const uint32_t vaultId) {
        const auto c = R::copy(vaultId);
        return c ? c->orphaned_at : std::nullopt;
    }

    static void serverPolicy(const uint32_t peerId, const std::optional<bool> keep, const std::optional<rt::DaysChoice>& days,
                             const std::optional<std::string>& atEnd) {
        rt::Change c;
        if (keep) c.keep_removed = std::optional<bool>(*keep);
        if (days) c.own_days = *days;
        if (atEnd) c.at_end = std::optional<std::string>(*atEnd);
        (void)ops::mirrors::setRetainDefault(superUser, std::to_string(peerId), c);
    }

    static std::shared_ptr<protocols::ws::Session> webSession() {
        auto web = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        web->user = superUser;
        web->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
        web->tokens->refreshToken->jti = "mirror-retention-jti-" + mrTag();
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

TEST_F(MirrorRetentionDbTest, WithEverySettingAtItsDefaultNothingChangesAndAServerWithoutTheFeatureIsSentNothing) {
    // The core: the offer carries "off", the node's answer is recorded, and no grant follows the begin for it.
    const auto c = startedCore({{"keep_removed", false}, {"at_end", "hold"}});
    const auto offers = wire->of("peer.mirror.offer", c.offer.offer_uid);
    ASSERT_EQ(offers.size(), 1u);
    EXPECT_EQ(offers[0].value("retain_days", -1), 0);
    EXPECT_TRUE(wire->of("peer.mirror.grant", c.vaultUid).empty()) << "nothing extra: the offer told it already";
    const auto view = rt::mirroredJson(c.vault, "core", c.offer);
    EXPECT_EQ(view.at("ask_source"), "default");
    EXPECT_EQ(view.at("told"), true);
    EXPECT_EQ(view.at("holder").at("at_end"), "hold");

    // The mirror node: a removal removes, a copy kept is held with no date, and nothing is ever swept.
    const auto removed = heldCopy(0);
    EXPECT_EQ(coreEnds(removed, true).value("copy", ""), "removed");
    const auto kept = heldCopy(0);
    const auto answer = coreEnds(kept, false);
    EXPECT_EQ(answer.value("copy", ""), "kept");
    EXPECT_EQ(answer.value("at_end", ""), "hold");
    EXPECT_FALSE(answer.contains("retain_days")) << "no period: none";
    EXPECT_FALSE(answer.contains("discard_at")) << "held";
    const auto policy = rt::policyOf(kept.vault);
    ASSERT_TRUE(policy);
    EXPECT_TRUE(policy->held());
    EXPECT_TRUE(orphanedAt(kept.vault));
    const auto swept = rt::sweep(std::time(nullptr) + 100 * 365 * vh::mirror::retention_rule::kDay);
    EXPECT_EQ(std::ranges::count(swept.discarded, kept.vault), 0);
    EXPECT_TRUE(MirrorVaults::get(kept.vault));

    // A server without the feature: no retain_days sent, no report answered.
    {
        std::scoped_lock lock(wire->mutex);
        wire->retains = false;
    }
    const auto old = startedCore();
    for (const auto& p : wire->of("peer.mirror.offer", old.offer.offer_uid)) EXPECT_FALSE(p.contains("retain_days"));
    EXPECT_TRUE(rt::mirroredJson(old.vault, "core", old.offer).at("told").is_null());
    const auto oldCopy = heldCopy();
    EXPECT_FALSE(oldCopy.offerAnswer.contains("at_end"));
    const auto oldEnd = coreEnds(oldCopy, false);
    EXPECT_EQ(oldEnd.value("copy", ""), "kept");
    EXPECT_FALSE(oldEnd.contains("at_end"));
}

// ====================================================================== the core's ask travels; the node's report is shown

TEST_F(MirrorRetentionDbTest, TheCoresAskTravelsWithTheOfferItsChangesAndTheCancelAndTheNodeReportsBack) {
    const auto peer = newPeer(false);
    rt::Change server;
    server.ask = rt::DaysChoice{.days = 30};
    (void)ops::mirrors::setRetainDefault(superUser, std::to_string(peer.id), server);
    // A core whose node answers the offer with its report.
    Core c;
    c.peer = peer;
    c.vault = coreVault();
    {
        std::scoped_lock lock(wire->mutex);
        wire->answer = [](const std::string& command, const json& payload) -> std::optional<json> {
            if (command == "peer.mirror.offer")
                return mrOk({{"offer_uid", payload.at("offer_uid")}, {"state", "pending"}, {"keep_removed", true},
                             {"retain_days", 30}, {"at_end", "discard"}});
            if (command == "peer.mirror.keys") return mrOk({{"vault_uid", payload.at("vault_uid")}, {"installed", true}});
            if (command == "peer.mirror.begin") return mrOk({{"started", true}});
            if (command == "peer.mirror.grant")
                return mrOk({{"recorded", true}, {"keep_removed", true},
                             {"retain_days", payload.value("retain_days", 0) > 45 ? payload.value("retain_days", 0) : 45},
                             {"at_end", "discard"}});
            if (command == "peer.mirror.cancel")
                return mrOk({{"cancelled", true}, {"copy", "kept"}, {"keep_removed", true}, {"retain_days", 60},
                             {"at_end", "discard"}, {"discard_at", 1900000000}});
            return mrOk();
        };
    }
    c.offer = start::offerVault(c.vault, c.peer, superUser->id, superUser->name());
    tick();
    const auto offers = wire->of("peer.mirror.offer", c.offer.offer_uid);
    ASSERT_EQ(offers.size(), 1u);
    EXPECT_EQ(offers[0].value("retain_days", 0), 30) << "the linked server's ask";
    EXPECT_EQ(R::offer(c.offer.id).retain_days, std::optional<uint32_t>(30));
    ASSERT_TRUE(R::offer(c.offer.id).holder);
    EXPECT_EQ(R::offer(c.offer.id).holder->days, std::optional<uint32_t>(30));
    EXPECT_EQ(rt::mirroredJson(c.vault, "starting", *MirrorStart::offer(c.offer.id)).at("holder").at("at_end"),
              "discard");
    (void)start::answerReceived(c.peer, {{"offer_uid", c.offer.offer_uid}, {"decision", "accepted"}});
    tick();
    c.offer = *MirrorStart::offer(c.offer.id);
    ASSERT_EQ(c.offer.state, "started");
    c.vaultUid = vl::keykit::toBase32(c.offer.vault_uid);
    EXPECT_TRUE(wire->of("peer.mirror.grant", c.vaultUid).empty()) << "unchanged since the offer";
    EXPECT_EQ(R::core(c.vault)->ask_told, std::optional<uint32_t>(30));

    // This mirror's own ask beats the server's; the grant carries it once, and the node's answer is recorded.
    const auto m = ops::mirrors::retain(superUser, c.vault, [] {
        rt::Change own;
        own.ask = rt::DaysChoice{.days = 50};
        return own;
    }());
    EXPECT_EQ(ops::mirrors::toJson(m).at("retain").at("ask_source"), "mirror");
    tick();
    auto grants = wire->of("peer.mirror.grant", c.vaultUid);
    ASSERT_EQ(grants.size(), 1u);
    EXPECT_EQ(grants[0].value("retain_days", 0), 50);
    tick();
    EXPECT_EQ(wire->of("peer.mirror.grant", c.vaultUid).size(), 1u) << "re-sent only when it changes";
    const auto view = rt::mirroredJson(c.vault, "core", c.offer);
    EXPECT_EQ(view.at("ask_days"), 50);
    EXPECT_EQ(view.at("told"), true);
    EXPECT_EQ(view.at("holder").at("days"), 50);

    // Back to the server's (default), then the server's own changes: each reaches the node.
    (void)ops::mirrors::retain(superUser, c.vault, [] {
        rt::Change back;
        back.ask = rt::DaysChoice{.inherit = true};
        return back;
    }());
    tick();
    grants = wire->of("peer.mirror.grant", c.vaultUid);
    ASSERT_EQ(grants.size(), 2u);
    EXPECT_EQ(grants[1].value("retain_days", 0), 30);
    server.ask = rt::DaysChoice{.days = 40};
    (void)ops::mirrors::setRetainDefault(superUser, std::to_string(peer.id), server);
    tick();
    grants = wire->of("peer.mirror.grant", c.vaultUid);
    ASSERT_EQ(grants.size(), 3u);
    EXPECT_EQ(grants[2].value("retain_days", 0), 40);
    EXPECT_EQ(rt::mirroredJson(c.vault, "core", c.offer).at("ask_source"), "server");

    // The cancel carries the ask as it stood; the node's date is recorded and shown on the ended mirror.
    (void)ops::mirrors::cancel(superUser, {.vault_id = c.vault, .remove_copy = true});
    tick();
    const auto cancels = wire->of("peer.mirror.cancel", c.offer.offer_uid);
    ASSERT_EQ(cancels.size(), 1u);
    EXPECT_EQ(cancels[0].value("retain_days", 0), 40);
    const auto ended = ops::mirrors::get(superUser, c.vault);
    const auto retain = ops::mirrors::toJson(ended).at("retain");
    EXPECT_EQ(retain.at("ask_source"), "at_end");
    EXPECT_EQ(retain.at("ask_days"), 40);
    EXPECT_EQ(retain.at("discard_at"), 1900000000);
    EXPECT_EQ(retain.at("holder").at("days"), 60);

    test::contract_models::Checker check;
    check.check(retain, "MirrorRetention", "an ended core mirror with the node's date");
    check.check(view, "MirrorRetention", "a core mirror with its ask told");
    EXPECT_TRUE(check.problems().empty()) << ::testing::PrintToString(check.problems());
}

// ======================================================================================== the mirror node's own policy

TEST_F(MirrorRetentionDbTest, TheNodeRecordsTheAskAppliesItsOwnPolicyAndKeepsWhatItsOwnKeepRemovedSays) {
    const auto h = heldCopy(20);
    EXPECT_EQ(h.offerAnswer.value("retain_days", 0), 20) << "the offer's answer: the ask, no own period";
    EXPECT_EQ(h.offerAnswer.value("at_end", ""), "hold");
    EXPECT_EQ(R::copy(h.vault)->core_ask, std::optional<uint32_t>(20)) << "the offer's ask is the row's";

    // A grant with a new ask, answered with the report.
    const auto grant = start::grantReceived(h.core, {{"vault_uid", vl::keykit::toBase32(h.vaultUid)}, {"grant", nullptr},
                                                     {"retain_days", 25}});
    EXPECT_EQ(R::copy(h.vault)->core_ask, std::optional<uint32_t>(25));
    EXPECT_EQ(grant.value("retain_days", 0), 25);
    EXPECT_FALSE(grant.contains("discard_at"));
    EXPECT_EQ(refusalCode([&] {
                  (void)start::grantReceived(h.core, {{"vault_uid", vl::keykit::toBase32(h.vaultUid)},
                                                      {"grant", nullptr}, {"retain_days", -3}});
              }),
              "invalid");

    // The linked server's policy, then this mirror's overrides, which win.
    serverPolicy(h.core.id, false, rt::DaysChoice{.days = 10}, std::string("discard"));
    auto p = *rt::policyOf(h.vault);
    EXPECT_EQ(p.days, std::optional<uint32_t>(25)) << "the longer of the ask and its own";
    EXPECT_EQ(p.at_end_source, "server");
    EXPECT_FALSE(p.discard_at) << "not orphaned: no date";
    rt::Change own;
    own.keep_removed = std::optional<bool>(true);
    own.own_days = rt::DaysChoice{.days = 40};
    (void)ops::mirrors::retain(superUser, h.vault, own);
    p = *rt::policyOf(h.vault);
    EXPECT_EQ(p.days, std::optional<uint32_t>(40));
    EXPECT_EQ(p.own_days_source, "mirror");
    EXPECT_EQ(p.keep_removed_source, "mirror");
    EXPECT_FALSE(MirrorStart::keepVaults(h.core.id).enabled) << "the link's switch is off";

    // The core asks removal; this mirror keeps it, orphaned, with the clock and the date.
    const auto answer = coreEnds(h, true, 30);
    EXPECT_EQ(answer.value("copy", ""), "kept");
    const auto at = orphanedAt(h.vault);
    ASSERT_TRUE(at);
    EXPECT_EQ(R::copy(h.vault)->core_ask, std::optional<uint32_t>(30)) << "the ask at the end, recorded first";
    p = *rt::policyOf(h.vault);
    ASSERT_TRUE(p.discard_at);
    EXPECT_EQ(*p.discard_at, *at + 40 * vh::mirror::retention_rule::kDay);
    EXPECT_EQ(answer.value("discard_at", int64_t{0}), static_cast<int64_t>(*p.discard_at));
    EXPECT_EQ(answer.value("retain_days", 0), 40);

    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto [code, out] = test::parity::cli(*router, "mirror retain " + std::to_string(h.vault), superUser);
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find("its core asks to keep it 30 day(s) once orphaned"), std::string::npos) << out;
    EXPECT_NE(out.find("orphaned: the retention sweeper removes it at"), std::string::npos) << out;
    const auto [infoCode, info] = test::parity::cli(*router, "mirror info " + std::to_string(h.vault), superUser);
    EXPECT_EQ(infoCode, 0) << info;
    EXPECT_NE(info.find("the retention sweeper removes it at"), std::string::npos) << info;

    // Hold on this mirror: no date.
    rt::Change hold;
    hold.at_end = std::optional<std::string>("hold");
    (void)ops::mirrors::retain(superUser, h.vault, hold);
    EXPECT_TRUE(rt::policyOf(h.vault)->held());

    // A deletion notice says what happens here by the same rule.
    const auto deleting = heldCopy();
    rt::Change keepIt;
    keepIt.keep_removed = std::optional<bool>(true);
    (void)ops::mirrors::retain(superUser, deleting.vault, keepIt);
    EXPECT_TRUE(rt::keepsRemoved(deleting.vault, deleting.core.id));
    EXPECT_FALSE(rt::keepsRemoved(h.vault + 100000, deleting.core.id)) << "no row: the link's (off)";
}

// ======================================================================================================== the sweeper

TEST_F(MirrorRetentionDbTest, TheSweeperRemovesOnlyOrphansPastTheirDateAndAuditsIt) {
    const auto zero = heldCopy();     // a zero-length period of its own
    const auto later = heldCopy(30);  // the core's 30 days
    const auto held = heldCopy(30);   // held at the end
    const auto live = heldCopy();     // never orphaned
    const auto busy = heldCopy();     // a copy job reads it
    rt::Change zeroDays;
    zeroDays.own_days = rt::DaysChoice{.days = 0};
    zeroDays.at_end = std::optional<std::string>("discard");
    for (const auto* h : {&zero, &live, &busy}) (void)ops::mirrors::retain(superUser, h->vault, zeroDays);
    rt::Change discard;
    discard.at_end = std::optional<std::string>("discard");
    (void)ops::mirrors::retain(superUser, later.vault, discard);
    for (const auto* h : {&zero, &later, &held, &busy}) EXPECT_EQ(coreEnds(*h, false).value("copy", ""), "kept");
    sql("INSERT INTO mirror_copy (source_vault_id, name, owner_id) VALUES (" + std::to_string(busy.vault) + ", 'mr copy " +
        mrTag() + "', " + std::to_string(superUser->id) + ")");

    const auto now = std::time(nullptr) + 5;
    auto swept = rt::sweep(now);
    EXPECT_EQ(std::ranges::count(swept.discarded, zero.vault), 1);
    EXPECT_FALSE(MirrorVaults::get(zero.vault)) << "removed with its keys";
    EXPECT_FALSE(db::query::vault::Vault::getVault(zero.vault));
    EXPECT_EQ(std::ranges::count(swept.waiting, busy.vault), 1) << "a copy job reads it";
    EXPECT_TRUE(MirrorVaults::get(busy.vault));
    EXPECT_TRUE(MirrorVaults::get(later.vault)) << "30 days to go";
    EXPECT_TRUE(MirrorVaults::get(live.vault)) << "never a live mirror";
    EXPECT_EQ(audits("mirror.copy.discard", zero.vault), 1);
    EXPECT_EQ(scalar("SELECT details::jsonb->>'reason' FROM audit_event WHERE action = 'mirror.copy.discard' AND "
                     "vault_id = " + std::to_string(zero.vault)),
              "retention_expired");

    // The clock moved past the period: the 30-day one goes; the held one never does; the job ended, the busy one goes.
    sql("UPDATE mirror_copy SET state = 'cancelled', finished_at = now() WHERE source_vault_id = " +
        std::to_string(busy.vault));
    const auto laterDate = *rt::policyOf(later.vault)->discard_at;
    swept = rt::sweep(laterDate - 1);
    EXPECT_EQ(std::ranges::count(swept.discarded, later.vault), 0) << "not before its date";
    EXPECT_EQ(std::ranges::count(swept.discarded, busy.vault), 1) << "the copy job ended";
    swept = rt::sweep(laterDate + 100 * vh::mirror::retention_rule::kDay);
    EXPECT_EQ(std::ranges::count(swept.discarded, later.vault), 1);
    EXPECT_TRUE(MirrorVaults::get(held.vault)) << "held, with no deadline";
    EXPECT_TRUE(MirrorVaults::get(live.vault));
    swept = rt::sweep(laterDate + 200 * vh::mirror::retention_rule::kDay);
    EXPECT_EQ(std::ranges::count(swept.discarded, later.vault) + std::ranges::count(swept.discarded, held.vault), 0)
        << "idempotent";

    // From the start service's tick, at most once a minute (the first tick included).
    const auto again = heldCopy();
    (void)ops::mirrors::retain(superUser, again.vault, zeroDays);
    (void)coreEnds(again, false);
    // Its clock an hour back, so "now" is past the zero-length period whatever the rounding to seconds.
    sql("UPDATE mirror_vault SET orphaned_at = now() - interval '1 hour' WHERE vault_id = " + std::to_string(again.vault));
    start::Service::instance()->tick();
    EXPECT_FALSE(MirrorVaults::get(again.vault)) << "the first tick after start-up sweeps";
}

// ===================================================================================== who may, and the console's step-up

TEST_F(MirrorRetentionDbTest, OnlySuperAdminsSetItEachSideOnlyItsOwnPartAndDiscardStepsUpInTheConsole) {
    const auto c = startedCore();
    const auto h = heldCopy();
    const auto admin =
        test::identities::createUser("mr_admin_" + mrTag(), db::query::rbac::role::Admin::get("unprivileged"));
    rt::Change ask;
    ask.ask = rt::DaysChoice{.days = 5};
    rt::Change discard;
    discard.at_end = std::optional<std::string>("discard");
    EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::retain(admin, c.vault, ask); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::setRetainDefault(admin, std::to_string(c.peer.id), ask); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::retainDefault(admin, std::to_string(c.peer.id)); }), "denied");
    {
        const auth::stepup::Scope agent(auth::stepup::Channel::Agent);
        EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::retain(superUser, c.vault, ask); }), "peer_forbidden");
    }
    EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::retain(superUser, c.vault, discard); }), "invalid")
        << "the core sets only its ask";
    EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::retain(superUser, h.vault, ask); }), "invalid")
        << "the mirror node sets only its own policy";
    const auto plain = coreVault();
    EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::retain(superUser, plain, ask); }), "not_found");
    (void)start::offerVault(plain, c.peer, superUser->id, superUser->name());
    EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::retain(superUser, plain, ask); }), "invalid")
        << "before the mirror begins, the linked server's ask applies";

    const auto web = webSession();
    {
        const auth::stepup::Scope scope(web);
        const auto asked = stepUpAsked([&] { (void)ops::mirrors::retain(superUser, h.vault, discard); });
        ASSERT_TRUE(asked);
        EXPECT_EQ(asked->first, "data.destroy");
        EXPECT_EQ(asked->second, "mirror.retain:" + std::to_string(h.vault));
        EXPECT_FALSE(R::copy(h.vault)->at_end) << "nothing set without it";
        const auto serverAsked =
            stepUpAsked([&] { (void)ops::mirrors::setRetainDefault(superUser, std::to_string(h.core.id), discard); });
        ASSERT_TRUE(serverAsked);
        EXPECT_EQ(serverAsked->second, "mirror.retain_default:" + std::to_string(h.core.id));
        EXPECT_EQ(R::peer(h.core.id).at_end, "hold");
        // Holding, an ask, or keeping removed mirrors asks none.
        rt::Change keep;
        keep.keep_removed = std::optional<bool>(true);
        keep.at_end = std::optional<std::string>("hold");
        EXPECT_FALSE(stepUpAsked([&] { (void)ops::mirrors::retain(superUser, h.vault, keep); }));
        EXPECT_FALSE(stepUpAsked([&] { (void)ops::mirrors::retain(superUser, c.vault, ask); }));
    }
    EXPECT_TRUE(rt::policyOf(h.vault)->keep_removed);
}

// ============================================================================================ the CLI and the ws commands

TEST_F(MirrorRetentionDbTest, TheCliAndTheWsCommandsSetAndShowItAndKeepRemovedIsOneSetting) {
    const auto c = startedCore();
    const auto h = heldCopy();
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    {
        const auto [code, out] =
            test::parity::cli(*router, "mirror retain-default " + std::to_string(c.peer.id) + " --ask 14", superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("asks it to keep this server's mirrors 14 day(s) once orphaned"), std::string::npos) << out;
    }
    {
        const auto [code, out] = test::parity::cli(
            *router, "mirror retain-default " + std::to_string(h.core.id) + " --keep-removed on --days 60 --at-end discard",
            superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("keep a mirror it asks to remove; own retention 60 day(s)"), std::string::npos) << out;
    }
    EXPECT_TRUE(MirrorStart::keepVaults(h.core.id).enabled) << "--keep-removed is vh mirror keep-removed's setting";
    {
        const auto [code, out] = test::parity::cli(*router, "mirror keep-removed " + std::to_string(h.core.id) + " off",
                                                   superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_FALSE(R::peer(h.core.id).keep_removed) << "and the other way round";
    }
    {
        const auto [code, out] = test::parity::cli(*router, "mirror retain " + std::to_string(c.vault) + " --days 3",
                                                   superUser);
        EXPECT_NE(code, 0) << out;
    }
    {
        const auto [code, out] = test::parity::cli(*router, "mirror retain " + std::to_string(c.vault) + " --ask nonsense",
                                                   superUser);
        EXPECT_NE(code, 0) << out;
    }
    {
        const auto [code, out] =
            test::parity::cli(*router, "mirror retain " + std::to_string(c.vault) + " --ask off", superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("for no set time (no ask) (this mirror's ask)"), std::string::npos) << out;
    }
    {
        const auto [code, out] = test::parity::cli(*router, "mirror retain " + std::to_string(h.vault), superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("this server removes it if its core asks to remove it (server)"), std::string::npos) << out;
    }

    using protocols::ws::handler::Mirrors;
    const auto session = test::parity::ws(superUser);
    test::contract_models::Checker check;
    const auto settings = Mirrors::retainDefault(json{{"peer", std::to_string(h.core.id)}}, session).at("settings");
    check.check(settings, "MirrorServerRetention", "mirror.retain_default settings");
    EXPECT_EQ(settings.at("own_days"), 60);
    EXPECT_EQ(settings.at("at_end"), "discard");
    const auto reset = Mirrors::retainDefaultSet(json{{"peer", std::to_string(h.core.id)}, {"days", "default"},
                                                      {"at_end", "default"}, {"keep_removed", "default"}},
                                                 session)
                           .at("settings");
    check.check(reset, "MirrorServerRetention", "mirror.retain_default.set settings");
    EXPECT_TRUE(reset.at("own_days").is_null());
    EXPECT_EQ(reset.at("at_end"), "hold");
    EXPECT_EQ(reset.at("keep_removed"), false);
    const auto core = Mirrors::retain(json{{"vault_id", c.vault}, {"ask_days", 21}}, session).at("vault");
    check.check(core.at("retain"), "MirrorRetention", "mirror.retain on the core");
    EXPECT_EQ(core.at("retain").at("ask_days"), 21);
    const auto copy = Mirrors::retain(json{{"vault_id", h.vault}, {"days", 0}, {"keep_removed", true}}, session).at("vault");
    check.check(copy.at("retain"), "MirrorRetention", "mirror.retain on the mirror node");
    check.check(copy.at("retain").at("policy"), "MirrorCopyPolicy", "mirror.retain's policy");
    EXPECT_EQ(copy.at("retain").at("policy").at("own_days"), 0);
    EXPECT_EQ(refusalCode([&] { (void)Mirrors::retain(json{{"vault_id", h.vault}, {"at_end", 3}}, session); }),
              "invalid");
    EXPECT_EQ(refusalCode([&] { (void)Mirrors::retain(json{{"vault_id", h.vault}, {"days", -1}}, session); }),
              "invalid");
    EXPECT_TRUE(check.problems().empty()) << ::testing::PrintToString(check.problems());
}

}
