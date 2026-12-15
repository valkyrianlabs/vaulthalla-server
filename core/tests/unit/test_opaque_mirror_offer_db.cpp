// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Opaque copies, the permission and the offer handshake (#554 slice B+C; mirror/opaque/Offer.hpp, ops/OpaqueMirrors.hpp,
// migration 186; .claude/context/opaque-mirror.md). One database holds one server, so each end runs against a
// scripted other server (mirror::opaque::wire::setTransportForTesting). The round trip drives both ends in this one
// database: what the core sends to its peer row for the host is delivered to the host's handlers as coming from a
// second peer row for the core (whose pinned attestation key is this server's own), and back; the vault's uid is
// mapped on the way, since one vault table can't hold the core's vault and the host's opaque copy of it under the same
// uid. No real sockets, waits or child processes: expiry is a past expires_at, retries are reset.
//
// Covered: who may offer (owner, super admin, the admin bit with the vault's rights, the bit or the rights alone, an
// agent); every precondition's typed refusal; offer -> accept -> an empty opaque vault whose key owner is the peer
// row's node id and checked fingerprint; a forged owner or fingerprint; no auto-accept; decline, cancel, expiry and an
// unlinked server; a switch or a take over refused while a link exists; the ws commands' contract shapes and the CLI;
// and a capture of every message: only allowlisted members, none of the vault's names, paths, keys, owner or
// description.

#include "../helpers/contract_model_check.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"

#include "audit/Trail.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/Router.hpp"
#include "auth/stepup/StepUp.hpp"
#include "config/Registry.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "db/Transactions.hpp"
#include "db/query/mirror/MirrorVault.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/mirror/Start.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/vault/Vault.hpp"
#include "device/Peer.hpp"
#include "fs/Filesystem.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/follow/Follower.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Wire.hpp"
#include "mirror/start/Start.hpp"
#include "mirror/switching/Switch.hpp"
#include "mirror/takeover/Takeover.hpp"
#include "ops/Error.hpp"
#include "ops/Mirrors.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "ops/Vaults.hpp"
#include "peer/Keys.hpp"
#include "peer/Links.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/handler/OpaqueMirrors.hpp"
#include "rbac/permission/admin/Mirror.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/permission/vault/Roles.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "rbac/role/Admin.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace vh::test_opaque_mirror_offer_db {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
namespace om = vh::ops::opaque_mirrors;
namespace oq = vh::mirror::opaque;
namespace wire = vh::mirror::opaque::wire;
using L = db::query::mirror::OpaqueLinks;
using db::query::mirror::OpaqueLink;

std::string omTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "o" +
           std::to_string(n.fetch_add(1));
}

std::string hexOf(const std::span<const uint8_t> bytes) {
    std::string out(bytes.size() * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), bytes.data(), bytes.size());
    out.pop_back();
    return out;
}

std::string b64Of(const std::span<const uint8_t> bytes) {
    std::string out(sodium_base64_encoded_len(bytes.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
    sodium_bin2base64(out.data(), out.size(), bytes.data(), bytes.size(), sodium_base64_VARIANT_ORIGINAL);
    out.resize(std::strlen(out.c_str()));
    return out;
}

json okAnswer(json data = json::object()) { return {{"status", "OK"}, {"data", std::move(data)}}; }

json errorAnswer(const std::string& code, const std::string& text) {
    return {{"status", "ERROR"}, {"data", {{"code", code}}}, {"error", text}};
}

// What a handler throws, as the ws router answers it.
json served(const std::function<json()>& serve) {
    try {
        return okAnswer(serve());
    } catch (const ops::Refused& e) {
        return errorAnswer(e.code, e.what());
    } catch (const ops::NotFound& e) {
        return errorAnswer("not_found", e.what());
    } catch (const ops::Invalid& e) {
        return errorAnswer("invalid", e.what());
    } catch (const ops::Error& e) {
        return errorAnswer("conflict", e.what());
    }
}

// The other server, as this one sees it over its link.
struct Link {
    std::mutex mutex;
    std::vector<std::pair<std::string, json>> sent;
    std::function<std::optional<json>(uint32_t, const std::string&, const json&)> answer;
    std::optional<std::time_t> up{1000};
    bool supports{true};

    std::vector<json> of(const std::string& command, const std::string& linkUid = {}) {
        std::scoped_lock lock(mutex);
        std::vector<json> out;
        for (const auto& [c, p] : sent)
            if (c == command && (linkUid.empty() || p.value("link_uid", "") == linkUid)) out.push_back(p);
        return out;
    }
};

class OpaqueMirrorOfferDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<Link> link;
    // The fake core's attestation seed (pinned on the peer row, as pairing pins the card's keys).
    inline static std::array<uint8_t, 32> coreSeed{};

    static void SetUpTestSuite() {
        if (!setUpDbSuite("opaque_mirror_offer")) return;
        randombytes_buf(coreSeed.data(), coreSeed.size());
        (void)vh::peer::keys::wrapPublicKey();
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        wire::setTransportForTesting({});
        wire::setCaptureForTesting({});
        vh::mirror::start::setTransportForTesting({});
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        link = std::make_shared<Link>();
        const auto l = link;
        wire::setTransportForTesting(
            {.request = [l](const uint32_t peerId, const std::string& command, const json& payload,
                            std::chrono::milliseconds) -> std::optional<json> {
                 std::function<std::optional<json>(uint32_t, const std::string&, const json&)> answer;
                 {
                     std::scoped_lock lock(l->mutex);
                     l->sent.emplace_back(command, payload);
                     answer = l->answer;
                     if (!l->up) return std::nullopt;
                 }
                 return answer ? answer(peerId, command, payload) : std::optional<json>(okAnswer());
             },
             .upSince = [l](uint32_t) {
                 std::scoped_lock lock(l->mutex);
                 return l->up;
             },
             .supports = [l](uint32_t, const std::string_view feature) {
                 std::scoped_lock lock(l->mutex);
                 return l->up && l->supports && feature == vh::peer::kFeatureOpaqueCopy;
             }});
        oq::Offers::instance().resetForTesting();
    }

    void TearDown() override {
        wire::setTransportForTesting({});
        wire::setCaptureForTesting({});
        vh::mirror::start::setTransportForTesting({});
    }

    static vh::peer::Key32 key32(const std::span<const uint8_t> bytes) {
        vh::peer::Key32 k{};
        std::copy_n(bytes.begin(), std::min(bytes.size(), k.size()), k.begin());
        return k;
    }

    static vh::peer::Key32 coreAttestPublic() { return key32(vh::vault::attestation::publicKeyFromSeed(coreSeed)); }

    // A linked server with these pinned attestation keys.
    static vh::peer::Record newPeer(const std::string& prefix, const std::vector<vh::peer::Key32>& attest) {
        db::query::peer::NewPeer p;
        p.node_id = prefix + "-" + omTag();
        p.name = p.node_id;
        std::array<uint8_t, 32> spki{};
        randombytes_buf(spki.data(), spki.size());
        p.spki_sha256 = hexOf(spki);
        p.attest_public_keys = attest;
        p.wrap_public_key.fill(0x42);
        return db::query::peer::Peers::insert(p);
    }

    // As the core sees its host (any keys), and as a host sees a fake core (the test's seed pinned).
    static vh::peer::Record hostPeer() {
        vh::peer::Key32 any{};
        any.fill(0x17);
        return newPeer("host", {any});
    }
    static vh::peer::Record fakeCorePeer() { return newPeer("core", {coreAttestPublic()}); }
    // This very server as a core, pinned by the host end of a round trip.
    static vh::peer::Record selfAsCorePeer() {
        return newPeer("self-core", {key32(vh::vault::attestation::currentPublicKey())});
    }

    static inline const std::string kDescription = "quarterly-plans-do-not-share";

    // A local vault with /doc.txt and /dir, and a description.
    static uint32_t coreVault(const UserPtr& owner = nullptr) {
        const auto o = owner ? owner : superUser;
        const auto id = ops::vaults::create(superUser, {.name = "om_" + omTag(), .type = vault::model::VaultType::Local,
                                                        .owner_id = o->id})
                            ->id;
        const auto engine = runtime::Deps::get().storageManager->getEngine(id);
        (void)fs::Filesystem::mkdir({.path = engine->vaultPathToFusePath("/dir"), .engine = engine, .user = superUser});
        const std::string text = "opaque offer";
        (void)fs::Filesystem::createFile({.path = "/doc.txt", .fuse_path = engine->vaultPathToFusePath("/doc.txt"),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
        sql("UPDATE vault SET description = '" + kDescription + "' WHERE id = " + std::to_string(id));
        return id;
    }

    static void sql(const std::string& statement) {
        db::Transactions::exec("opaque mirror test", [&](pqxx::work& txn) { txn.exec(statement); });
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
            oq::Offers::instance().resetForTesting();   // retries at once: no waits
            oq::Offers::instance().tick();
        }
    }

    // An offer a fake core makes to this server (as the host).
    static json offerFrom(const std::string& linkUid, const vl::keykit::Uid& vaultUid, const std::string& fingerprint,
                          const std::string& name = "Holiday photos") {
        return {{"link_uid", linkUid},       {"vault_uid", vl::keykit::toBase32(vaultUid)},
                {"display_name", name},      {"size_bytes", 1000},
                {"retention", 7},            {"key_fingerprint", fingerprint},
                {"boundary", std::string(wire::kBoundary)}};
    }

    static std::string newLinkUid() { return crypto::id::toUuid(crypto::id::newObjectUid()); }

    // A role that holds `mirror` bits on top of `base`, given to a new account; `fullVaultPolicy`: the account's global
    // vault policy is the organization admin's (every vault right, role assignment included), as the built-in admin
    // role seeds it.
    static UserPtr userWith(rbac::role::Admin base, const bool offerBit, const std::string& prefix,
                            const bool fullVaultPolicy) {
        auto role = std::make_shared<rbac::role::Admin>(std::move(base));
        role->name = prefix + "_" + omTag();
        role->description = "opaque mirror test role";
        if (offerBit) role->mirror.grant(rbac::permission::admin::MirrorPermissions::OfferOpaque);
        (void)db::query::rbac::role::Admin::insert(role);
        const auto user = test::identities::createUser(role->name, db::query::rbac::role::Admin::get(role->name),
                                                       role->name + "@vaulthalla.test");
        if (fullVaultPolicy)
            (void)identities::manager().updateUser(user->id, [&](rbac::identities::UserState& st) {
                auto r = std::make_shared<rbac::role::Admin>(*st.roles.admin);
                r->vGlobals = rbac::permission::admin::VaultGlobals::Full(user->id);
                st.roles.admin = r;
            });
        return identities::manager().user(user->id);
    }

    // Both ends in this database: the core's requests to `host` reach the host's handlers as `selfCore`, and the host's
    // to `selfCore` reach the core's as `host`. vault uids are mapped (core uid <-> host uid) on the way.
    struct RoundTrip {
        vh::peer::Record host, selfCore;
        std::map<std::string, std::string> toHost, toCore;   // base32 uid maps
    };

    static void routeBothEnds(const std::shared_ptr<RoundTrip>& rt) {
        link->answer = [rt](const uint32_t peerId, const std::string& command, const json& payload) -> std::optional<json> {
            json p = payload;
            if (p.contains("vault_uid")) {
                const auto uid = p["vault_uid"].get<std::string>();
                auto& map = peerId == rt->host.id ? rt->toHost : rt->toCore;
                auto& back = peerId == rt->host.id ? rt->toCore : rt->toHost;
                if (!map.contains(uid)) {
                    const auto mapped = vl::keykit::toBase32(crypto::id::newObjectUid());
                    map[uid] = mapped;
                    back[mapped] = uid;
                }
                p["vault_uid"] = map[uid];
            }
            const auto from = peerId == rt->host.id ? rt->selfCore : rt->host;
            if (command == wire::kOffer) return served([&] { return oq::offerReceived(from, p); });
            if (command == wire::kAnswer) return served([&] { return oq::answerReceived(from, p); });
            if (command == wire::kCancel) return served([&] { return oq::cancelReceived(from, p); });
            return errorAnswer("denied", "not a peer wire command");
        };
    }

    static std::shared_ptr<RoundTrip> roundTrip() {
        auto rt = std::make_shared<RoundTrip>();
        rt->host = hostPeer();
        rt->selfCore = selfAsCorePeer();
        routeBothEnds(rt);
        return rt;
    }

    static OpaqueLink hostRowOf(const OpaqueLink& core) { return *L::byUid(core.link_uid, "host"); }
};

// ============================================================================================ who may offer

TEST_F(OpaqueMirrorOfferDbTest, TheOwnerASuperAdminOrTheAdminBitWithTheVaultsRightsMayOfferNobodyElse) {
    const auto host = hostPeer();
    const auto owner = test::identities::createUser("om_owner_" + omTag(),
                                                    db::query::rbac::role::Admin::get("unprivileged"));
    const auto stranger = test::identities::createUser("om_stranger_" + omTag(),
                                                       db::query::rbac::role::Admin::get("unprivileged"));
    const auto vaultId = coreVault(owner);
    const auto peerRef = std::to_string(host.id);
    const auto offerAs = [&](const UserPtr& who) {
        return refusalCode([&] {
            const auto l = om::offer(who, {.vault_id = vaultId, .peer = peerRef});
            (void)om::cancel(superUser, std::to_string(l.id));
        });
    };

    EXPECT_EQ(offerAs(owner), "") << "the vault's owner";
    EXPECT_EQ(offerAs(superUser), "") << "a super admin";
    EXPECT_EQ(offerAs(stranger), "denied");

    // The organization's admin role manages the vault and assigns its roles, but lacks the bit: refused.
    const auto adminNoBit = userWith(rbac::role::Admin::OrgAdmin(), false, "om_admin", true);
    const auto adminBit = userWith(rbac::role::Admin::OrgAdmin(), true, "om_adminbit", true);
    const auto bitOnly = userWith(rbac::role::Admin::None(), true, "om_bitonly", false);
    ASSERT_TRUE(adminBit->mirrorPerms().canOfferOpaque());
    {   // the vault's rights the bit composes with, as ops::mirrors asks them for mirror.add
        const auto vault = db::query::vault::Vault::getVault(vaultId);
        using VaultPerm = rbac::permission::admin::VaultPermissions;
        using RolePerm = rbac::permission::vault::RolePermissions;
        for (const auto& who : {adminBit, adminNoBit}) {
            ASSERT_TRUE(rbac::resolver::Admin::has<VaultPerm>({.user = who, .permission = VaultPerm::Edit, .vault = vault}));
            ASSERT_TRUE(rbac::resolver::Vault::has<RolePerm>({.user = who, .permission = RolePerm::Assign,
                                                              .target_subject_type = "peer",
                                                              .target_subject_id = host.id, .vault_id = vaultId}));
        }
        EXPECT_FALSE(rbac::resolver::Vault::has<RolePerm>({.user = bitOnly, .permission = RolePerm::Assign,
                                                           .target_subject_type = "peer", .target_subject_id = host.id,
                                                           .vault_id = vaultId}));
    }
    EXPECT_FALSE(adminNoBit->mirrorPerms().canOfferOpaque());
    EXPECT_EQ(offerAs(adminNoBit), "denied") << "the vault's rights without admin.mirror.offer_opaque";
    EXPECT_EQ(offerAs(bitOnly), "denied") << "admin.mirror.offer_opaque without the vault's rights";
    EXPECT_EQ(offerAs(adminBit), "") << "the bit with the vault's edit and role-assignment rights";
    EXPECT_TRUE(om::mayOffer(adminBit, vaultId, host.id));
    EXPECT_FALSE(om::mayOffer(bitOnly, vaultId, host.id));

    // Status follows the same rule; the full list and the host's side are for super admins.
    EXPECT_EQ(refusalCode([&] { (void)om::status(owner, vaultId); }), "");
    EXPECT_EQ(refusalCode([&] { (void)om::status(stranger, vaultId); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)om::list(owner); }), "denied");
    EXPECT_EQ(refusalCode([&] { (void)om::pending(adminBit); }), "denied");

    // Never an agent, whoever it acts for (the MCP catalog leaves `vh mirror` out too).
    {
        const auth::stepup::Scope agent(auth::stepup::Channel::Agent);
        EXPECT_EQ(offerAs(superUser), "peer_forbidden");
        EXPECT_EQ(offerAs(owner), "peer_forbidden");
        EXPECT_EQ(refusalCode([&] { (void)om::pending(superUser); }), "peer_forbidden");
        EXPECT_EQ(refusalCode([&] { (void)om::accept(superUser, "1"); }), "peer_forbidden");
    }
}

// ============================================================================================ step-up

// The vault's ciphertext leaves this node, as when an encrypted upstream is attached to it (vault.remote.attach): the
// console asks the same keys step-up, bound to the vault, after the preconditions; the CLI (host channel) asks none.
TEST_F(OpaqueMirrorOfferDbTest, TheConsoleStepsUpToOfferAnOpaqueCopyBoundToTheVault) {
    namespace stepup = auth::stepup;
    const auto host = hostPeer();
    auto web = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    web->user = superUser;
    web->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
    web->tokens->refreshToken->jti = "opaque-stepup-jti-" + omTag();
    web->tokens->refreshToken->aal = 1;
    web->tokens->refreshToken->amr = {"pwd"};
    web->tokens->refreshToken->authTime = std::chrono::system_clock::now() - std::chrono::hours(1);
    const auto asked = [](auto&& f) -> std::optional<std::pair<std::string, std::string>> {
        try {
            f();
        } catch (const ops::StepUpRequired& e) {
            return std::make_pair(e.family, e.target.value_or(""));
        }
        return std::nullopt;
    };
    const auto v = coreVault();
    const auto target = "mirror.opaque.offer:" + std::to_string(v);
    {
        const stepup::Scope scope(web);
        const auto a = asked([&] { (void)om::offer(superUser, {.vault_id = v, .peer = std::to_string(host.id)}); });
        ASSERT_TRUE(a);
        EXPECT_EQ(a->first, "keys");
        EXPECT_EQ(a->second, target);
        EXPECT_TRUE(L::forVault(v, "core").empty()) << "nothing offered without the step-up";
        // A refused precondition is said first, without asking for anything.
        link->supports = false;
        EXPECT_EQ(refusalCode([&] { (void)om::offer(superUser, {.vault_id = v, .peer = std::to_string(host.id)}); }),
                  "opaque_not_supported");
        link->supports = true;
        web->stepUp().addGrant({.user_id = superUser->id, .refresh_jti = web->tokens->refreshToken->jti,
                                .family = stepup::Family::Keys, .target = target, .method = "test",
                                .expires_at = std::chrono::system_clock::now() + std::chrono::minutes(5)});
        EXPECT_FALSE(asked([&] {
            EXPECT_EQ(om::offer(superUser, {.vault_id = v, .peer = std::to_string(host.id)}).state, "offered");
        }));
    }
    {   // the CLI on the host socket: no step-up (peer credentials are the anchor)
        const stepup::Scope scope(stepup::Channel::Host);
        EXPECT_FALSE(asked([&] { (void)om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(host.id)}); }));
    }

    // A paired Desktop (a full-access device connected directly) offers without a console approval (Cooper,
    // 2026-12-09): the device's own session confirms it, audited auth.stepup.grant method device_session with the
    // target naming the action. A scoped device or one connected through the relay never offers at all.
    const auto device = [&](const std::string& scope, const bool relayed) {
        auto peer = std::make_shared<vh::device::Peer>();
        peer->spki.fill(relayed ? 0x5B : scope == "destructive" ? 0x5A : 0x5C);
        peer->address = "127.0.0.1";
        peer->deviceRowId = 1;
        peer->scope = scope;
        peer->relayed = relayed;
        return protocols::ws::Session::devicePrincipal(std::move(peer), superUser, [] {});
    };
    {
        const auto desktop = device("destructive", false);
        const auto w = coreVault();
        {
            const stepup::Scope scope(desktop);
            ASSERT_EQ(scope.channel(), stepup::Channel::Device);
            EXPECT_FALSE(asked([&] {
                EXPECT_EQ(om::offer(superUser, {.vault_id = w, .peer = std::to_string(host.id)}).state, "offered");
            }));
        }
        EXPECT_TRUE(desktop->stepUp().grants().empty()) << "no grant: the session itself confirmed it";
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        const auto grant = db::Transactions::exec("opaque offer stepup audit", [&](pqxx::work& txn) {
            return json::parse(txn.exec("SELECT details FROM audit_event WHERE actor_id = $1 AND action = "
                                        "'auth.stepup.grant' ORDER BY seq DESC LIMIT 1",
                                        pqxx::params{superUser->id})
                                   .one_field_ref()
                                   .as<std::string>());
        });
        EXPECT_EQ(grant.at("method"), "device_session");
        EXPECT_EQ(grant.at("channel"), "device");
        EXPECT_EQ(grant.at("family"), "keys");
        EXPECT_EQ(grant.at("target"), "mirror.opaque.offer:" + std::to_string(w));
        desktop->close();
    }
    for (const auto& [scopeName, relayed] : {std::pair{std::string("write"), false}, std::pair{std::string("destructive"), true}}) {
        const auto other = device(scopeName, relayed);
        const auto w = coreVault();
        {
            const stepup::Scope scope(other);
            EXPECT_EQ(refusalCode([&] { (void)om::offer(superUser, {.vault_id = w, .peer = std::to_string(host.id)}); }),
                      "peer_forbidden")
                << scopeName << (relayed ? " over the relay" : "");
        }
        EXPECT_TRUE(L::forVault(w, "core").empty());
        other->close();
    }
}

// ============================================================================================ preconditions

TEST_F(OpaqueMirrorOfferDbTest, EveryPreconditionRefusesWithItsOwnCode) {
    const auto host = hostPeer();
    const auto other = hostPeer();
    const auto offer = [&](const uint32_t v, const std::optional<uint32_t> retention = std::nullopt) {
        return refusalCode([&] { (void)om::offer(superUser, {.vault_id = v, .peer = std::to_string(host.id),
                                                             .retention = retention}); });
    };
    const auto check = [&](const uint32_t v) { return refusalCode([&] { oq::checkVault(v, host); }); };

    EXPECT_EQ(check(coreVault()), "") << "a plain local vault";
    EXPECT_EQ(offer(999999), "not_found");
    EXPECT_EQ(offer(coreVault(), 0), "invalid") << "retention is 1 to 1000";
    EXPECT_EQ(offer(coreVault(), 1001), "invalid");

    {   // an opaque vault held here for its key owner: the gate's refusal, and never this server's to offer
        const auto held = vh::vault::opaque::create(
            {.display_name = "held", .vault_uid = crypto::id::newObjectUid(),
             .owner = {.node_id = "elsewhere", .key_fingerprint = std::string(64, 'b')}, .retention = 5});
        EXPECT_EQ(offer(held.vault_id), "opaque_vault");
    }
    {   // pending deletion
        const auto v = coreVault();
        sql("UPDATE vault SET deleted_at = now() WHERE id = " + std::to_string(v));
        EXPECT_EQ(check(v), "vault_pending_deletion");
        sql("UPDATE vault SET deleted_at = NULL WHERE id = " + std::to_string(v));
    }
    {   // a copy held here for another server: its keys are its core's
        const auto v = coreVault();
        (void)db::query::mirror::MirrorVaults::startMirror(v, other.id);
        EXPECT_EQ(check(v), "opaque_not_key_owner");
        (void)db::query::mirror::MirrorVaults::remove(v);
    }
    {   // mirrored with that server already, with keys; mirrored with another server is fine
        const auto v = coreVault();
        (void)db::query::mirror::MirrorVaults::startCore(v, host.id);
        EXPECT_EQ(check(v), "opaque_already_held");
        (void)db::query::mirror::MirrorVaults::remove(v);
        (void)db::query::mirror::MirrorVaults::startCore(v, other.id);
        EXPECT_EQ(check(v), "");
        (void)db::query::mirror::MirrorVaults::remove(v);
    }
    {   // a keyed start to that server running, and the other way round: a keyed start where an opaque offer is open
        vh::mirror::start::setTransportForTesting(
            {.request = [](uint32_t, const std::string&, const json&, std::chrono::milliseconds) {
                 return std::optional<json>(okAnswer());
             },
             .upSince = [](uint32_t) { return std::optional<std::time_t>(1000); }});
        const auto v = coreVault();
        (void)vh::mirror::start::offerVault(v, host, superUser->id, superUser->name());
        EXPECT_EQ(check(v), "opaque_already_held");
        EXPECT_TRUE(vh::mirror::start::cancelOnCore(v, "test", false, false, superUser->id, superUser->name()));

        const auto w = coreVault();
        const auto l = om::offer(superUser, {.vault_id = w, .peer = std::to_string(host.id)});
        EXPECT_EQ(refusalCode([&] { (void)vh::mirror::start::offerVault(w, host, superUser->id, superUser->name()); }),
                  "opaque_already_held")
            << "a server holds a vault once: not keyed where an opaque copy is offered";
        EXPECT_EQ(refusalCode([&] { (void)ops::mirrors::add(superUser, {.vault_id = w, .peer = std::to_string(host.id)}); }),
                  "opaque_already_held")
            << "mirror.add says so before it asks for anything";
        EXPECT_EQ(offer(w), "opaque_already_held") << "one open opaque offer per vault and server";
        EXPECT_EQ(refusalCode([&] { (void)om::offer(superUser, {.vault_id = w, .peer = std::to_string(other.id)}); }),
                  "")
            << "another server may hold another copy";
        (void)om::cancel(superUser, std::to_string(l.id));
        vh::mirror::start::setTransportForTesting({});
    }
    {   // legacy content: gcm0 or non-empty plain files
        const auto v = coreVault();
        sql("UPDATE files SET encryption_iv = 'AAAAAAAAAAAAAAAA' FROM fs_entry e WHERE e.id = files.fs_entry_id AND "
            "e.vault_id = " + std::to_string(v));
        EXPECT_EQ(check(v), "legacy_content") << "gcm0";
        sql("UPDATE files SET encryption_iv = '' FROM fs_entry e WHERE e.id = files.fs_entry_id AND e.vault_id = " +
            std::to_string(v));
        EXPECT_EQ(check(v), "legacy_content") << "a plaintext file with bytes";
    }
    {   // the link: unlinked, down, an older server
        const auto v = coreVault();
        link->supports = false;
        EXPECT_EQ(check(v), "opaque_not_supported") << "its hello does not name opaque_copy: no fallback";
        link->supports = true;
        link->up.reset();
        EXPECT_EQ(check(v), "peer_link_down");
        link->up = 1000;
        const auto gone = hostPeer();
        (void)db::query::peer::Peers::revoke(gone.id);
        EXPECT_EQ(refusalCode([&] { oq::checkVault(v, *db::query::peer::Peers::byId(gone.id)); }), "peer_not_linked");
    }
}

// ============================================================================================ the handshake

TEST_F(OpaqueMirrorOfferDbTest, OfferThenAcceptLeavesAnEmptyOpaqueVaultOwnedByThePeerRowAndALinkOnBothSides) {
    const auto rt = roundTrip();
    // The keyed mirror's "accept every vault" on that link changes nothing for an opaque copy.
    db::query::mirror::MirrorStart::setAcceptVaults(rt->selfCore.id, true, superUser->id);
    const auto vaultId = coreVault();
    const auto core = om::offer(superUser, {.vault_id = vaultId, .peer = std::to_string(rt->host.id), .retention = 9});
    EXPECT_EQ(core.state, "offered");
    EXPECT_EQ(core.retention, 9u);
    EXPECT_TRUE(core.retention_override);
    EXPECT_EQ(core.owner_key_fingerprint, oq::ownFingerprint());

    tick();
    auto host = hostRowOf(core);
    EXPECT_EQ(host.state, "pending") << "no auto-accept, whatever the keyed mirror's settings say";
    EXPECT_EQ(host.owner_node_id, rt->selfCore.node_id) << "the peer row's node id";
    EXPECT_EQ(host.retention, 9u) << "the owner's number, recorded on the host's row";
    EXPECT_EQ(L::byId(core.id)->state, "offered");
    const auto pending = om::pending(superUser);
    EXPECT_TRUE(std::ranges::any_of(pending, [&](const OpaqueLink& l) { return l.id == host.id; }));

    const auto accepted = om::accept(superUser, std::to_string(host.id));
    EXPECT_EQ(accepted.state, "linked");
    ASSERT_TRUE(accepted.vault_id);
    const auto record = vh::vault::opaque::record(*accepted.vault_id);
    EXPECT_EQ(record.owner.node_id, rt->selfCore.node_id);
    EXPECT_EQ(record.owner.key_fingerprint, oq::fingerprintOf(rt->selfCore.attest_public_keys.front()));
    EXPECT_FALSE(record.head) << "empty: no data flows yet";
    EXPECT_TRUE(vh::vault::opaque::objects(*accepted.vault_id).empty());
    EXPECT_EQ(record.display_name, core.display_name);
    // The owner's number reaches the host's store; it keeps the smaller of that and its own ceiling.
    EXPECT_EQ(record.retention.owner, 9u);
    EXPECT_EQ(record.retention.effective, std::min<uint32_t>(9u, vh::vault::opaque::retentionCeiling()));
    {   // a host ceiling below the owner's number: the read-out shows both, the effective one the ceiling
        const auto saved = config::Registry::get();
        auto lower = saved;
        lower.vaults.opaque.max_retained_generations = 4;
        config::Registry::set(lower);
        const auto readout = vh::vault::opaque::readout(*accepted.vault_id);
        config::Registry::set(saved);
        EXPECT_EQ(readout.retention.owner, 9u);
        EXPECT_EQ(readout.retention.effective, 4u);
    }
    EXPECT_EQ(L::byId(core.id)->retention, 9u) << "the core's row keeps the number too";

    tick();
    const auto linked = *L::byId(core.id);
    EXPECT_EQ(linked.state, "linked");
    EXPECT_TRUE(linked.linked_at);
    EXPECT_FALSE(hostRowOf(core).notify) << "the core was told";
    EXPECT_EQ(refusalCode([&] { (void)om::cancel(superUser, std::to_string(core.id)); }), "opaque_copy_held")
        << "removing an accepted copy is not built";
    EXPECT_EQ(refusalCode([&] { (void)om::accept(superUser, std::to_string(host.id)); }), "opaque_offer_not_pending");
    EXPECT_EQ(refusalCode([&] { (void)om::offer(superUser, {.vault_id = vaultId, .peer = std::to_string(rt->host.id)}); }),
              "opaque_already_held");
    // The core's default retention when the offer names none.
    const auto plain = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
    EXPECT_EQ(plain.retention, oq::defaultRetention());
    EXPECT_FALSE(plain.retention_override);
}

TEST_F(OpaqueMirrorOfferDbTest, AForgedOwnerOrFingerprintIsRefusedAndTheOwnerIsAlwaysThePeerRow) {
    const auto core = fakeCorePeer();
    const auto goodFingerprint = oq::fingerprintOf(coreAttestPublic());

    // A payload naming an owner: not a member of the message, refused, nothing stored.
    {
        auto p = offerFrom(newLinkUid(), crypto::id::newObjectUid(), goodFingerprint);
        p["owner_node_id"] = "someone-else";
        EXPECT_THROW((void)oq::offerReceived(core, p), ops::Invalid);
        EXPECT_FALSE(L::byUid(p["link_uid"], "host"));
    }
    // A fingerprint of a key not pinned for that server: declined at once, the core told why; never acceptable.
    {
        std::array<uint8_t, 32> otherSeed{};
        randombytes_buf(otherSeed.data(), otherSeed.size());
        const auto forged = oq::fingerprintOf(vh::vault::attestation::publicKeyFromSeed(otherSeed));
        const auto uid = newLinkUid();
        const auto answer = oq::offerReceived(core, offerFrom(uid, crypto::id::newObjectUid(), forged));
        EXPECT_EQ(answer.value("state", ""), "declined");
        const auto row = *L::byUid(uid, "host");
        EXPECT_EQ(row.reason.value_or(""), "opaque_fingerprint_mismatch");
        EXPECT_EQ(refusalCode([&] { (void)om::accept(superUser, std::to_string(row.id)); }), "opaque_offer_not_pending");
        tick();
        const auto told = link->of(std::string(wire::kAnswer), uid);
        ASSERT_FALSE(told.empty());
        EXPECT_EQ(told.back().value("decision", ""), "declined");
        EXPECT_EQ(told.back().value("reason", ""), "opaque_fingerprint_mismatch");
    }
    // An unknown boundary: declined.
    {
        auto p = offerFrom(newLinkUid(), crypto::id::newObjectUid(), goodFingerprint);
        p["boundary"] = "opaque.v9";
        EXPECT_EQ(oq::offerReceived(core, p).value("state", ""), "declined");
        EXPECT_EQ(L::byUid(p["link_uid"], "host")->reason.value_or(""), "opaque_boundary_unknown");
    }
    // The pinned key: pending, owner from the row; the key unpinned before the answer: refused at accept.
    {
        const auto uid = newLinkUid();
        EXPECT_EQ(oq::offerReceived(core, offerFrom(uid, crypto::id::newObjectUid(), goodFingerprint)).value("state", ""),
                  "pending");
        const auto row = *L::byUid(uid, "host");
        EXPECT_EQ(row.owner_node_id, core.node_id);
        // The link's pinned keys now (a rotation re-pinned them): the offer's fingerprint is of none of them.
        sql("UPDATE peer SET attest_public_keys = jsonb_build_array(encode(decode(repeat('ab', 32), 'hex'), 'base64')) "
            "WHERE id = " + std::to_string(core.id));
        EXPECT_EQ(refusalCode([&] { (void)om::accept(superUser, std::to_string(row.id)); }),
                  "opaque_fingerprint_mismatch");
        EXPECT_EQ(L::byId(row.id)->state, "pending") << "a refused accept changes nothing";
    }
    // A vault uid this server has already: declined.
    {
        const auto own = coreVault();
        const auto ownUid = *db::query::mirror::MirrorStart::facts(own);
        const auto core2 = fakeCorePeer();
        const auto uid = newLinkUid();
        EXPECT_EQ(oq::offerReceived(core2, offerFrom(uid, ownUid.vault_uid, goodFingerprint)).value("state", ""),
                  "declined");
        EXPECT_EQ(L::byUid(uid, "host")->reason.value_or(""), "opaque_vault_exists");
    }
}

TEST_F(OpaqueMirrorOfferDbTest, DeclineCancelExpiryAndAnUnlinkedServerEndAnOfferOnBothSides) {
    const auto rt = roundTrip();

    {   // declined on the host: the core learns it
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
        tick();
        const auto declined = om::decline(superUser, std::to_string(hostRowOf(core).id));
        EXPECT_EQ(declined.state, "declined");
        tick();
        EXPECT_EQ(L::byId(core.id)->state, "declined");
        EXPECT_EQ(L::byId(core.id)->reason.value_or(""), "declined");
    }
    {   // cancelled on the core before acceptance: the pending offer goes on the host too
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
        tick();
        ASSERT_EQ(hostRowOf(core).state, "pending");
        const auto cancelled = om::cancel(superUser, std::to_string(core.id));
        EXPECT_EQ(cancelled.state, "cancelled");
        tick();
        EXPECT_EQ(hostRowOf(core).state, "cancelled");
        EXPECT_FALSE(L::byId(core.id)->notify) << "told";
        EXPECT_TRUE(std::ranges::none_of(om::pending(superUser),
                                         [&](const OpaqueLink& l) { return l.link_uid == core.link_uid; }));
        EXPECT_EQ(refusalCode([&] { (void)om::cancel(superUser, std::to_string(core.id)); }), "opaque_offer_finished");
        EXPECT_EQ(refusalCode([&] { (void)om::cancel(superUser, std::to_string(hostRowOf(core).id)); }), "invalid")
            << "the host declines; it does not cancel";
    }
    {   // cancelled while the link is down: told once it is up
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
        tick();
        link->up.reset();
        (void)om::cancel(superUser, std::to_string(core.id));
        tick();
        EXPECT_TRUE(L::byId(core.id)->notify);
        EXPECT_EQ(hostRowOf(core).state, "pending");
        link->up = 1000;
        tick();
        EXPECT_EQ(hostRowOf(core).state, "cancelled");
    }
    {   // expiry on the core: offer_expired, the host's row expires too
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
        tick();
        sql("UPDATE opaque_link SET expires_at = now() - interval '1 second' WHERE id = " + std::to_string(core.id));
        tick();
        EXPECT_EQ(L::byId(core.id)->state, "expired");
        EXPECT_EQ(hostRowOf(core).state, "expired");
    }
    {   // expiry on the host: the core's offer expires too
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
        tick();
        sql("UPDATE opaque_link SET expires_at = now() - interval '1 second' WHERE id = " +
            std::to_string(hostRowOf(core).id));
        tick();
        EXPECT_EQ(hostRowOf(core).state, "expired");
        EXPECT_EQ(L::byId(core.id)->state, "expired");
    }
    {   // the host refuses the offer message itself: the offer fails, no retry forever
        const auto host = hostPeer();
        link->answer = [](uint32_t, const std::string&, const json&) {
            return std::optional<json>(errorAnswer("invalid", "peer.opaque.offer: unknown member"));
        };
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(host.id)});
        tick();
        EXPECT_EQ(L::byId(core.id)->state, "failed");
        EXPECT_EQ(L::byId(core.id)->reason.value_or(""), "invalid");
        routeBothEnds(rt);
    }
    {   // unlinked meanwhile: open offers end, nothing more is told
        const auto host = hostPeer();
        link->answer = [](uint32_t, const std::string&, const json&) { return std::optional<json>(); };   // no answer
        const auto core = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(host.id)});
        tick(1);
        ASSERT_EQ(L::byId(core.id)->state, "offered");
        ASSERT_TRUE(L::byId(core.id)->notify) << "not told: it got no answer";
        (void)db::query::peer::Peers::revoke(host.id);
        tick();
        const auto after = *L::byId(core.id);
        EXPECT_EQ(after.state, "cancelled");
        EXPECT_EQ(after.reason.value_or(""), "unlinked");
        EXPECT_FALSE(after.notify);
        routeBothEnds(rt);
    }
}

TEST_F(OpaqueMirrorOfferDbTest, ASwitchOrATakeOverIsRefusedWhileAnOpaqueLinkExists) {
    struct Connected final : vh::mirror::follow::Transport {
        bool connected(uint32_t) override { return true; }
        std::optional<Answer> request(uint32_t, const std::string&, const json&) override { return std::nullopt; }
        bool notify(uint32_t, const std::string&, const json&) override { return false; }
    } transport;
    const auto host = hostPeer();
    const auto keyed = hostPeer();
    const auto vaultId = coreVault();
    (void)db::query::mirror::MirrorVaults::startCore(vaultId, keyed.id);
    EXPECT_EQ(refusalCode([&] { oq::refuseIfLinked(vaultId, "a test"); }), "");
    const auto l = om::offer(superUser, {.vault_id = vaultId, .peer = std::to_string(host.id)});
    EXPECT_EQ(refusalCode([&] { oq::refuseIfLinked(vaultId, "a test"); }), "opaque_link_exists");
    EXPECT_EQ(refusalCode([&] {
                  (void)vh::mirror::switching::begin(vaultId, {.on = "core", .by = std::nullopt, .name = "test"},
                                                     transport, false);
              }),
              "opaque_link_exists");
    EXPECT_EQ(refusalCode([&] { (void)vh::mirror::takeover::take(vaultId, "x", superUser->id, "test", transport); }),
              "opaque_link_exists");
    (void)om::cancel(superUser, std::to_string(l.id));
    EXPECT_EQ(refusalCode([&] { oq::refuseIfLinked(vaultId, "a test"); }), "") << "a finished offer holds nothing";
    (void)db::query::mirror::MirrorVaults::remove(vaultId);
}

// ============================================================================================ what crosses the link

TEST_F(OpaqueMirrorOfferDbTest, EveryMessageCarriesOnlyAllowlistedMembersAndNothingOfTheVaultsNamesPathsKeysOrOwner) {
    std::mutex m;
    std::vector<std::tuple<wire::Direction, std::string, json>> captured;
    wire::setCaptureForTesting([&](const wire::Direction d, const std::string_view c, const json& p) {
        std::scoped_lock lock(m);
        captured.emplace_back(d, std::string(c), p);
    });
    const auto rt = roundTrip();
    const auto vaultId = coreVault();
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    // offer, accept, answer
    const auto core = om::offer(superUser, {.vault_id = vaultId, .peer = std::to_string(rt->host.id)});
    tick();
    (void)om::accept(superUser, std::to_string(hostRowOf(core).id));
    tick();
    // offer, decline, answer
    const auto declinedCore = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
    tick();
    (void)om::decline(superUser, std::to_string(hostRowOf(declinedCore).id));
    tick();
    // offer, cancel
    const auto cancelledCore = om::offer(superUser, {.vault_id = coreVault(), .peer = std::to_string(rt->host.id)});
    tick();
    (void)om::cancel(superUser, std::to_string(cancelledCore.id));
    tick();
    wire::setCaptureForTesting({});

    // What must never cross: the vault's names and paths, its keys, its owner, its description, where it is stored.
    std::vector<std::string> secrets{"doc.txt", "/dir", kDescription, superUser->name(), vault->mount_point,
                                     runtime::Deps::get().storageManager->getEngine(vaultId)->vaultPathToFusePath("/")};
    const auto engine = runtime::Deps::get().storageManager->getEngine(vaultId);
    const auto em = engine->encryptionManager;
    if (const auto key = em->historicalKeySnapshot(em->get_key_version())) {
        secrets.push_back(hexOf(key->bytes()));
        secrets.push_back(b64Of(key->bytes()));
    }

    std::set<std::string> commands;
    for (const auto& [direction, command, payload] : captured) {
        commands.insert(command);
        const auto* list = direction == wire::Direction::Replied ? wire::replyAllowlist(command) : wire::allowlist(command);
        ASSERT_NE(list, nullptr) << command;
        ASSERT_TRUE(payload.is_object()) << command;
        for (const auto& [key, value] : payload.items()) {
            EXPECT_TRUE(std::ranges::any_of(*list, [&](const wire::Member& mem) { return mem.name == key; }))
                << command << " carried '" << key << "'";
            EXPECT_FALSE(value.is_object() || value.is_array()) << command << "." << key << " is flat";
        }
        const auto text = payload.dump();
        for (const auto& s : secrets) {
            if (s.empty()) continue;
            EXPECT_EQ(text.find(s), std::string::npos) << command << " carried '" << s << "': " << text;
        }
        for (const auto* banned : {"description", "path", "\"name\"", "\"owner\"", "\"key\"", "user", "root_uid",
                                   "envelope"})
            EXPECT_EQ(text.find(banned), std::string::npos) << command << ": " << text;
    }
    EXPECT_EQ(commands, (std::set<std::string>{"peer.opaque.offer", "peer.opaque.answer", "peer.opaque.cancel"}));
    const auto sentAndReceived = std::ranges::count_if(captured, [](const auto& c) {
        return std::get<0>(c) == wire::Direction::Sent;
    });
    EXPECT_GE(sentAndReceived, 7) << "three offers, two answers, one cancel at least";
}

// ============================================================================================ ws and CLI

TEST_F(OpaqueMirrorOfferDbTest, TheWsCommandsAnswerTheContractsShapes) {
    using protocols::ws::handler::OpaqueMirrors;
    const auto rt = roundTrip();
    const auto session = test::parity::ws(superUser);
    const auto vaultId = coreVault();
    test::contract_models::Checker c;

    const auto offered = OpaqueMirrors::offer(json{{"vault_id", vaultId}, {"peer", std::to_string(rt->host.id)},
                                                   {"retention", 3}},
                                              session)
                             .at("link");
    c.check(offered, "OpaqueMirrorLink", "mirror.opaque.offer link");
    EXPECT_EQ(offered.at("retention"), 3);
    EXPECT_EQ(offered.at("boundary").at("never"), json({"keys", "names", "paths"}));
    tick();
    const auto pending = OpaqueMirrors::pending(session).at("offers");
    ASSERT_FALSE(pending.empty());
    for (const auto& p : pending) c.check(p, "OpaqueMirrorLink", "mirror.opaque.pending offers[]");
    const auto hostId = hostRowOf(*L::byId(offered.at("id").get<uint32_t>())).id;
    c.check(OpaqueMirrors::accept(json{{"link", hostId}}, session).at("link"), "OpaqueMirrorLink",
            "mirror.opaque.accept link");
    // Named first: a range-for over .at() of a temporary would read it after it is destroyed (no P2718 here).
    const auto listedLinks = OpaqueMirrors::list(session);
    for (const auto& l : listedLinks.at("links")) c.check(l, "OpaqueMirrorLink", "mirror.opaque.list");
    const auto gotLinks = OpaqueMirrors::get(json{{"vault_id", vaultId}}, session);
    for (const auto& l : gotLinks.at("links")) c.check(l, "OpaqueMirrorLink", "mirror.opaque.get links[]");
    EXPECT_TRUE(c.problems().empty()) << ::testing::PrintToString(c.problems());
    EXPECT_THROW((void)OpaqueMirrors::offer(json{{"vault_id", vaultId}}, session), ops::Invalid);
    EXPECT_THROW((void)OpaqueMirrors::offer(json{{"vault_id", vaultId}, {"peer", "x"}, {"retention", 1001}}, session),
                 ops::Invalid);
    EXPECT_THROW((void)OpaqueMirrors::accept(json::object(), session), ops::Invalid);
}

TEST_F(OpaqueMirrorOfferDbTest, TheCliOffersListsAcceptsAndPointsAtSync) {
    const auto rt = roundTrip();
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto vaultId = coreVault();
    const auto [code, out] = test::parity::cli(
        *router, "mirror opaque offer " + std::to_string(vaultId) + " --to " + std::to_string(rt->host.id) +
                     " --retention 4", superUser);
    ASSERT_EQ(code, 0) << out;
    EXPECT_NE(out.find("vh mirror opaque sync"), std::string::npos) << out;
    tick();
    const auto [pc, pending] = test::parity::cli(*router, "mirror opaque pending --json", superUser);
    ASSERT_EQ(pc, 0) << pending;
    const auto offers = json::parse(pending).at("offers");
    ASSERT_FALSE(offers.empty());
    const auto hostId = offers.front().at("id").get<uint32_t>();
    const auto [ac, accepted] = test::parity::cli(*router, "mirror opaque accept " + std::to_string(hostId), superUser);
    ASSERT_EQ(ac, 0) << accepted;
    const auto [ic, info] = test::parity::cli(*router, "mirror opaque info " + std::to_string(vaultId), superUser);
    ASSERT_EQ(ic, 0) << info;
    EXPECT_NE(info.find("offered to"), std::string::npos) << info;
    const auto [rc, refused] = test::parity::cli(*router, "mirror opaque offer " + std::to_string(vaultId) + " --to " +
                                                              std::to_string(rt->host.id), superUser);
    EXPECT_NE(rc, 0);
    EXPECT_NE(refused.find("opaque_already_held"), std::string::npos) << refused;
    const auto [lc, listed] = test::parity::cli(*router, "mirror opaque list", superUser);
    EXPECT_EQ(lc, 0) << listed;
}

}
