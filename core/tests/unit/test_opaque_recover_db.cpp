// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Recovering a vault from its opaque copy, telling a copy that replays an old generation, and claiming a kept copy on
// the server that holds it (#554 slice F and the claim at the end of this file;
// mirror/opaque/Recover.hpp, Replay.hpp, ops::vault_recover Request::opaque, migration 189;
// .claude/context/opaque-mirror.md "Recovery" and "Replay detection"). One database holds both servers, as in the
// publisher's suite: what the core sends to the host's peer row reaches the host's handlers in process (the wire seam to
// Hosted.hpp, the publisher's lane seam to the object lane's handler functions), the vault uid mapped on the way. No
// sockets but one socketpair for the CLI's dump transfer, no waits, timers or child processes.
//
// Acceptance 2: a vault with nested folders, an empty file, a large file in chunks, renamed and overwritten files is
// published, the vault is lost, and it comes back from the link (this server still the copy's key owner: its own
// attestation can't prove a key, so the keys are salvaged under a fresh one, as for a bucket) and from a dump after
// total loss (another node: canonical), matching the original by every file's content and by the tree. Acceptance 3: a
// copy serving an older head, another hash, a broken parent, tampered bytes, a missing object, a truncated archive:
// each refused with its code, nothing written. Acceptance 1 (the recovery's half): after every test, nothing the core
// sent (ws messages, lane targets, headers, bodies) holds a name, a path, plaintext, the user's name or key bytes.

#include "../helpers/contract_model_check.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/opaque_lane.hpp"
#include "../helpers/parity.hpp"

#include "auth/stepup/StepUp.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "crypto/secrets/KeyProvider.hpp"
#include "crypto/util/encrypt.hpp"
#include "crypto/util/hash.hpp"
#include "db/Transactions.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/ClaimEnvelope.hpp"
#include "mirror/opaque/Hosted.hpp"
#include "mirror/opaque/ClaimToken.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/Rebind.hpp"
#include "mirror/opaque/Recover.hpp"
#include "mirror/opaque/Replay.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/VaultKeys.hpp"
#include "ops/VaultRecover.hpp"
#include "ops/Vaults.hpp"
#include "peer/Links.hpp"
#include "protocols/shell/ClientInput.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/Transfer.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/types.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Gate.hpp"
#include "vault/opaque/Store.hpp"

#include <paths.h>
#include <vl/keykit/kit.hpp>
#include <vl/keykit/seed.hpp>
#include <vl/keykit/uid.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace vh::test_opaque_recover_db {

using json = nlohmann::json;
namespace lane = vh::peer::opaque;
namespace opq = vh::vault::opaque;
namespace pub = vh::mirror::opaque::publisher;
namespace oc = vh::mirror::opaque::recover;
namespace wire = vh::mirror::opaque::wire;
namespace keys = vh::ops::vault_keys;
using db::query::mirror::OpaqueLink;
using L = db::query::mirror::OpaqueLinks;
using vh::test::opaque_lane::HandlerTransport;

std::string opTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "r" +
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
    }
}

struct Capture {
    std::mutex mutex;
    // The lane's connections and requests, over every lane (one per delivery or recovery) the factory made.
    std::shared_ptr<vh::test::opaque_lane::Connections> lane = std::make_shared<vh::test::opaque_lane::Connections>();
    std::vector<std::string> sent;
    std::vector<std::string> targets;
    void add(std::string s) {
        std::scoped_lock lock(mutex);
        sent.push_back(std::move(s));
    }
};

// The lane as the core sees it: the host's handlers behind a uid rewrite, every request and body captured.
class CoreLane final : public lane::Transport {
public:
    CoreLane(std::unique_ptr<HandlerTransport> inner, std::shared_ptr<Capture> capture)
        : inner_(std::move(inner)), capture_(std::move(capture)) {}

    lane::Exchange exchange(const lane::Request& request, const vh::peer::object::HeaderSink& onHeader,
                            const vh::peer::object::BodySink& onBody) override {
        std::string line = request.method + " " + request.target;
        for (const auto& [k, v] : request.headers) line += "\n" + k + ": " + v;
        capture_->add(line);
        {
            std::scoped_lock lock(capture_->mutex);
            capture_->targets.push_back(request.method + " " + request.target);
        }
        auto r = request;
        const auto capture = capture_;
        if (request.body)
            r.body = [orig = request.body, capture](const std::span<uint8_t> out) {
                const auto n = orig(out);
                std::scoped_lock lock(capture->mutex);
                capture->sent.emplace_back(reinterpret_cast<const char*>(out.data()), n);
                return n;
            };
        return inner_->exchange(r, onHeader, onBody);
    }

private:
    std::unique_ptr<HandlerTransport> inner_;
    std::shared_ptr<Capture> capture_;
};

class OpaqueRecoverDbTest : public vh::test::db::Suite {
protected:
    struct Host {
        vh::peer::Record peer;
        opq::Record copy;
        OpaqueLink link;
    };

    // The vault as it was: its uid, kit, every file's plaintext and the tree.
    struct Origin {
        uint32_t id{};
        crypto::id::ObjectUid uid{};
        std::string name;
        json kit;
        std::map<std::string, std::string> files;   // path -> plaintext
        std::vector<std::string> tree;               // "path|kind|size"
        Host host;
    };

    inline static std::shared_ptr<Capture> capture;
    inline static std::shared_ptr<bool> up;
    inline static std::map<uint32_t, std::string> hostUidOf;
    // #554, claiming over the link: the vault's own uid by the holder's peer row (what the holder's database would say)
    // and the claimant's row as the holder sees it (requests and lane reads come from it while it is set).
    inline static std::map<uint32_t, std::string> realUidOf;
    inline static std::optional<vh::peer::Record> claimant;
    // The holder's hello lacks opaque_claim_kit (a server without kit claims), or opaque_keep_copy.
    inline static bool noKitFeature{false};
    inline static bool noKeepFeature{false};
    inline static vh::peer::Record selfCore;
    inline static std::vector<std::string> secrets;
    inline static std::vector<std::vector<uint8_t>> keyBytes;

    static void SetUpTestSuite() { (void)setUpDbSuite("opaque_recover"); }
    static void TearDownTestSuite() {
        if (skipTests) return;
        wire::setTransportForTesting({});
        wire::setCaptureForTesting({});
        pub::setLaneForTesting({});
        pub::setInlineForTesting(false);
        oc::setBeforeLaneRequestForTesting({});
        vh::mirror::opaque::orphans::resetForTesting();
        vh::mirror::opaque::orphans::setClockForTesting({});
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        capture = std::make_shared<Capture>();
        up = std::make_shared<bool>(true);
        hostUidOf.clear();
        realUidOf.clear();
        claimant.reset();
        noKitFeature = false;
        noKeepFeature = false;
        vh::mirror::opaque::rebind::resetForTesting();
        vh::mirror::opaque::rebind::setFaultForTesting({});
        vh::mirror::opaque::orphans::resetForTesting();
        vh::mirror::opaque::orphans::setClockForTesting({});
        secrets = {superUser->name()};
        keyBytes.clear();
        {
            vh::peer::Key32 k{};
            const auto pk = vh::vault::attestation::currentPublicKey();
            std::copy_n(pk.begin(), std::min(pk.size(), k.size()), k.begin());
            selfCore = newPeer("self-core", k);
        }
        const auto c = capture;
        const auto u = up;
        wire::setTransportForTesting(
            {.request = [c, u](const uint32_t peerId, const std::string& command, const json& payload,
                               std::chrono::milliseconds) -> std::optional<json> {
                 c->add(command + " " + payload.dump());
                 if (!*u) return std::nullopt;
                 json p = payload;
                 if (p.contains("vault_uid")) p["vault_uid"] = hostUidOf.at(peerId);
                 // A claimant (another linked server) asks when one is set; the key owner otherwise.
                 const auto from = claimant ? *claimant : selfCore;
                 if (command == wire::kObjects) return served([&] { return vh::mirror::opaque::objectsReceived(from, p); });
                 if (command == wire::kGenerations)
                     return served([&] { return vh::mirror::opaque::generationsReceived(from, p); });
                 if (command == wire::kDelete) return served([&] { return vh::mirror::opaque::deleteReceived(from, p); });
                 if (command == wire::kRetention)
                     return served([&] { return vh::mirror::opaque::retentionReceived(from, p); });
                 if (command == wire::kVerifier)
                     return served([&] { return vh::mirror::opaque::verifierReceived(from, p); });
                 if (command == wire::kOrphans)
                     return served([&] { return vh::mirror::opaque::orphans::orphansReceived(from, p); });
                 if (command == wire::kClaim) {
                     auto a = served([&] { return vh::mirror::opaque::orphans::claimReceived(from, p); });
                     // The copy's uid as the holder's own database has it: the owner's (mapped here, see hostUidOf).
                     if (a.at("status") == "OK" && realUidOf.contains(peerId))
                         a["data"]["vault_uid"] = realUidOf.at(peerId);
                     return a;
                 }
                 if (command == wire::kClaimEnd)
                     return served([&] { return vh::mirror::opaque::orphans::claimEndReceived(from, p); });
                 if (command == wire::kClaimEnvelopes)
                     return served([&] { return vh::mirror::opaque::orphans::claimEnvelopesReceived(from, p); });
                 if (command == wire::kRebind)
                     return served([&] { return vh::mirror::opaque::rebind::rebindReceived(from, p); });
                 if (command == wire::kRebindState)
                     return served([&] { return vh::mirror::opaque::rebind::rebindStateReceived(from, p); });
                 return json{{"status", "ERROR"}, {"data", {{"code", "denied"}}}, {"error", "not here"}};
             },
             .upSince = [u](uint32_t) -> std::optional<std::time_t> {
                 if (!*u) return std::nullopt;
                 return 1000;
             },
             .supports = [u](uint32_t, std::string_view feature) {
                 return *u && !(noKitFeature && feature == vh::peer::kFeatureOpaqueClaimKit) &&
                        !(noKeepFeature && feature == vh::peer::kFeatureOpaqueKeepCopy);
             }});
        pub::setLaneForTesting([c](const vh::peer::Record& peer) -> std::unique_ptr<lane::Transport> {
            const auto& as = claimant ? *claimant : selfCore;
            auto inner = std::make_unique<HandlerTransport>(vh::peer::Principal{
                .peer_id = as.id, .node_id = as.node_id, .name = as.name, .spki_hex = as.spki_sha256});
            const auto hostUid = hostUidOf.at(peer.id);
            inner->connections = c->lane;
            inner->rewriteTarget = [hostUid](const std::string& target) {
                return std::string(lane::kPrefix) + hostUid + target.substr(lane::kPrefix.size() + 26);
            };
            return std::make_unique<CoreLane>(std::move(inner), c);
        });
        pub::setInlineForTesting(true);
    }

    void TearDown() override {
        if (!IsSkipped()) expectNothingSecretWasSent();
        vh::mirror::opaque::rebind::setFaultForTesting({});
        wire::setTransportForTesting({});
        pub::setLaneForTesting({});
        oc::setBeforeLaneRequestForTesting({});
    }

    // ---- acceptance 1: the capture check (the publisher's, over what the recovery sent too)
    static std::optional<std::string> leakIn(const std::string& blob) {
        for (const auto& s : secrets)
            if (blob.find(s) != std::string::npos) return s;
        for (const auto& k : keyBytes) {
            if (blob.find(std::string(k.begin(), k.end())) != std::string::npos) return "the vault key's bytes";
            if (blob.find(hexOf(k)) != std::string::npos) return "the vault key in hex";
        }
        return std::nullopt;
    }

    static void expectNothingSecretWasSent() {
        std::scoped_lock lock(capture->mutex);
        EXPECT_FALSE(capture->sent.empty()) << "the test sent nothing";
        for (const auto& blob : capture->sent)
            if (const auto leak = leakIn(blob)) ADD_FAILURE() << "'" << *leak << "' left the core in: " << blob.substr(0, 200);
    }

    static void sql(const std::string& statement) {
        db::Transactions::exec("opaque recover test", [&](pqxx::work& txn) { txn.exec(statement); });
    }

    static vh::peer::Record newPeer(const std::string& prefix, const vh::peer::Key32& attest) {
        return newPeerWithKeys(prefix, {attest});
    }
    static vh::peer::Record newPeerWithKeys(const std::string& prefix, const std::vector<vh::peer::Key32>& attest) {
        db::query::peer::NewPeer p;
        p.node_id = prefix + "-" + opTag();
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

    static std::shared_ptr<storage::Engine> engineOf(const uint32_t vaultId) {
        return runtime::Deps::get().storageManager->getEngine(vaultId);
    }

    static void mkdir(Origin& o, const std::string& path) {
        secrets.push_back(path.substr(path.find_last_of('/') + 1));
        const auto engine = engineOf(o.id);
        ASSERT_EQ(fs::Filesystem::mkdir({.path = engine->vaultPathToFusePath(path), .engine = engine, .user = superUser}),
                  0);
    }

    static void write(Origin& o, const std::string& path, const std::string& text) {
        secrets.push_back(path.substr(path.find_last_of('/') + 1));
        if (text.size() >= 16) secrets.push_back(text.substr(0, 64));
        const auto engine = engineOf(o.id);
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
        o.files[path] = text;
    }

    static void rename(Origin& o, const std::string& from, const std::string& to) {
        secrets.push_back(to.substr(to.find_last_of('/') + 1));
        const auto engine = engineOf(o.id);
        ASSERT_EQ(fs::Filesystem::rename(engine->vaultPathToFusePath(from), engine->vaultPathToFusePath(to), superUser,
                                         engine),
                  0);
        o.files[to] = o.files.at(from);
        o.files.erase(from);
    }

    static Host host(const uint32_t vaultId, const uint32_t retention = 5) {
        Host h;
        h.peer = newPeerWithKeys("host", {vh::peer::Key32{0x17}, ownAttestKey()});
        const auto vault = db::query::vault::Vault::getVault(vaultId);
        const auto hostUid = vl::keykit::newUid();
        hostUidOf[h.peer.id] = vl::keykit::toBase32(hostUid);
        realUidOf[h.peer.id] = vl::keykit::toBase32(*vault->uid);
        const auto display = "Copy " + opTag();
        h.copy = opq::create({.display_name = display, .vault_uid = hostUid,
                              .owner = {.node_id = selfCore.node_id,
                                        .key_fingerprint = vh::mirror::opaque::ownFingerprint()},
                              .retention = retention});
        OpaqueLink l;
        l.link_uid = crypto::id::toUuid(crypto::id::newObjectUid());
        l.side = "core";
        l.peer_id = h.peer.id;
        l.vault_uid = *vault->uid;
        l.vault_id = vaultId;
        l.display_name = display;
        l.retention = retention;
        l.retention_override = true;
        l.owner_node_id = db::query::device::Devices::nodeId();
        l.owner_key_fingerprint = vh::mirror::opaque::ownFingerprint();
        l.state = "offered";
        l.expires_at = std::time(nullptr) + 3600;
        h.link = *L::transition(L::insert(l).id, {"offered"}, {.to = "linked"});
        return h;
    }

    static pub::Report sync(const Host& h, const std::time_t now = 10'000) {
        return pub::publish(*L::byId(h.link.id), now);
    }

    // The tree as the catalog holds it: every entry's vault path, kind and size (the root left out).
    static std::vector<std::string> treeOf(const uint32_t vaultId) {
        return db::Transactions::exec("opaque recover tree", [&](pqxx::work& txn) {
            std::vector<std::string> out;
            for (const auto r : txn.exec("SELECT e.path, CASE WHEN f.fs_entry_id IS NOT NULL THEN 'file' WHEN "
                                         "d.fs_entry_id IS NOT NULL THEN 'dir' ELSE 'other' END, COALESCE(f.size_bytes, "
                                         "0) FROM fs_entry e LEFT JOIN files f ON f.fs_entry_id = e.id LEFT JOIN "
                                         "directories d ON d.fs_entry_id = e.id WHERE e.vault_id = $1 AND e.parent_id "
                                         "IS NOT NULL AND e.path <> '/' ORDER BY e.path",
                                         pqxx::params{vaultId}))
                out.push_back(r[0].as<std::string>() + "|" + r[1].as<std::string>() + "|" + r[2].as<std::string>());
            return out;
        });
    }

    static std::string readFile(const uint32_t vaultId, const std::string& path) {
        const auto engine = engineOf(vaultId);
        const auto f = db::query::fs::File::getFileByPath(vaultId, path);
        if (!engine || !f) return "<no file " + path + ">";
        if (f->size_bytes == 0) return std::filesystem::exists(f->backing_path) ? "" : "<no backing file>";
        const auto reader = engine->openPlaintextReader(f);
        const auto bytes = storage::readAll(*reader, 64 << 20);
        return {bytes.begin(), bytes.end()};
    }

    static std::string sha(const std::string& s) {
        std::array<uint8_t, crypto_hash_sha256_BYTES> d{};
        crypto_hash_sha256(d.data(), reinterpret_cast<const uint8_t*>(s.data()), s.size());
        return hexOf(d);
    }

    // A vault with nested folders, an empty file, a large file in chunks, renamed and overwritten files, a recovery
    // recipient (the kit's seed), published to a copy over two generations.
    static Origin origin() {
        Origin o;
        o.name = "op-recover-vault-" + opTag();
        secrets.push_back(o.name);
        o.id = ops::vaults::create(superUser, {.name = o.name, .type = vault::model::VaultType::Local})->id;
        o.uid = *db::query::vault::Vault::getVault(o.id)->uid;
        const auto engine = engineOf(o.id);
        keyBytes.emplace_back(engine->encryptionManager->currentKey().key->bytes().begin(),
                              engine->encryptionManager->currentKey().key->bytes().end());
        auto seed = vl::keykit::RecoverySeed::generate();
        (void)ops::recovery_recipients::add(
            superUser, {.vault_id = o.id, .public_key = crypto::util::b64_encode(seed.x25519PublicKey()),
                        .label = std::string("op-recover-kit-label")},
            keys::Channel::Cli);
        secrets.push_back("op-recover-kit-label");

        mkdir(o, "/op-alpha");
        mkdir(o, "/op-alpha/op-beta");
        mkdir(o, "/op-alpha/op-beta/op-gamma");
        write(o, "/op-alpha/op-beta/op-gamma/op-deep.txt", "OP-RECOVER-MARKER-DEEP three folders down");
        write(o, "/op-alpha/op-one.txt", "OP-RECOVER-MARKER-ONE the first file's words");
        write(o, "/op-two.txt", "OP-RECOVER-MARKER-TWO the second file's words");
        write(o, "/op-empty.txt", "");
        std::string big(3 * 1024 * 1024 + 77, '\0');
        for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + (i * 7) % 26);
        big.replace(0, 24, "OP-RECOVER-MARKER-BIG-1:");
        write(o, "/op-alpha/op-big.bin", big);
        secrets.push_back(big.substr(100, 64));
        o.host = host(o.id);
        EXPECT_EQ(sync(o.host).state.state, "current");

        write(o, "/op-two.txt", "OP-RECOVER-MARKER-TWO-B the second file, overwritten");
        rename(o, "/op-alpha/op-one.txt", "/op-alpha/op-beta/op-moved.txt");
        const auto second = sync(o.host);
        EXPECT_EQ(second.state.state, "current") << second.state.detail.value_or("");
        EXPECT_EQ(second.state.head_generation, 2u);
        EXPECT_TRUE(second.state.head_hash) << "migration 189: the committed head's hash is recorded";

        const auto status = keys::status(superUser, o.id).front();
        vl::keykit::KitVault v;
        v.vault_uid = o.uid;
        v.origin_node_id = status.node_id;
        v.origin_vault_id = o.id;
        for (const auto& k : status.attestation_public_keys)
            v.attestation_public_keys.push_back({k.key_id, crypto::util::b64_decode(k.public_key)});
        o.kit = vl::keykit::toJson(vl::keykit::Kit{std::move(seed), {v}});
        o.tree = treeOf(o.id);
        return o;
    }

    // Loses the vault (rows, engine, backing files) but not this server: its link rows and publish records stay.
    static void loseVault(const Origin& o) { runtime::Deps::get().storageManager->removeVault(o.id); }

    // Total loss: the vault and this node's identity (attestation keys, node id) are gone; this process is another node.
    static void becomeAnotherNode(const Origin& o) {
        loseVault(o);
        db::Transactions::exec("OpaqueRecoverDb::becomeAnotherNode", [](pqxx::work& txn) {
            for (const auto* t : {"vault_keys", "vault_keys_trashed", "vault_deletion_key"})
                txn.exec(std::string("UPDATE ") + t + " SET attestation_key_id = NULL, attestation = NULL");
            txn.exec("DELETE FROM key_attestation_keys");
            txn.exec("UPDATE device_node SET node_id = gen_random_uuid()::text");
        });
        crypto::secrets::KeyProvider provider(paths::testMode ? "test_key_attest" : "key_attest");
        const auto fresh = vl::keykit::SecretBytes::random(32);
        provider.updateMasterKey(fresh.bytes());
        vault::attestation::resetForTesting();
        // In this one database the holder is this process too, and its attestation key just changed: every host row
        // pins its new key as well (newest last, as a card lists them), keeping the old one the copies' verifiers are
        // bound to, as a server that paired after the change would.
        for (const auto& kv : hostUidOf) {
            auto keys = db::query::peer::Peers::byId(kv.first)->attest_public_keys;
            keys.push_back(ownAttestKey());
            pinKeys(kv.first, keys);
        }
    }

    static void pinKeys(const uint32_t peerId, const std::vector<vh::peer::Key32>& keys) {
        json arr = json::array();
        for (const auto& k : keys) arr.push_back(crypto::util::b64_encode(std::vector<uint8_t>(k.begin(), k.end())));
        db::Transactions::exec("opaque recover pins", [&](pqxx::work& txn) {
            txn.exec("UPDATE peer SET attest_public_keys = $2::jsonb WHERE id = $1", pqxx::params{peerId, arr.dump()});
        });
    }

    // The archive the hosting node makes, as it would make it on its own database: the copy under the owner's vault
    // uid (this one database holds it under a mapped uid while the owner's vault exists), then the copy gone from here,
    // as if the archive was carried to another node. The owner's vault must be gone already.
    static std::string dumpAsTheHost(const Origin& o) {
        auto archive = dumpOf(o.host);
        retarget(archive, hostUidOf.at(o.host.peer.id), vl::keykit::toBase32(o.uid));
        sql("DELETE FROM vault WHERE id = " + std::to_string(o.host.copy.vault_id));
        return archive;
    }

    // Every member name and the index name the vault by `to` instead of `from` (both 26 symbols: no length changes);
    // each changed header's checksum is computed again, as the archive's writer computes it (vault/opaque/Ustar.cpp).
    static void retarget(std::string& archive, const std::string& from, const std::string& to) {
        ASSERT_EQ(from.size(), to.size());
        const auto replaceIn = [&](const std::size_t begin, const std::size_t end) {
            for (auto at = archive.find(from, begin); at != std::string::npos && at + from.size() <= end;
                 at = archive.find(from, at + 1))
                archive.replace(at, from.size(), to);
        };
        std::size_t pos = 0;
        while (pos + 512 <= archive.size() && archive[pos] != '\0') {
            replaceIn(pos, pos + 100);
            std::fill_n(archive.begin() + static_cast<std::ptrdiff_t>(pos + 148), 8, ' ');
            unsigned sum = 0;
            for (std::size_t i = pos; i < pos + 512; ++i) sum += static_cast<unsigned char>(archive[i]);
            char field[8];
            std::snprintf(field, sizeof(field), "%06o", sum);
            std::copy_n(field, 7, archive.begin() + static_cast<std::ptrdiff_t>(pos + 148));
            const auto size = std::stoull(archive.substr(pos + 124, 11), nullptr, 8);
            const auto name = archive.substr(pos, 100);
            if (name.find(std::string(opq::kDumpIndexName)) != std::string::npos) replaceIn(pos + 512, pos + 512 + size);
            pos += 512 + (size + 511) / 512 * 512;
        }
    }

    static std::string dumpOf(const Host& h) {
        std::string archive;
        (void)opq::dump(h.copy.vault_id, {.begin = [](uint64_t) {},
                                          .write = [&](std::span<const uint8_t> b) { archive.append(b.begin(), b.end()); }});
        return archive;
    }

    static std::shared_ptr<oc::Source> readDump(const std::string& archive, const std::size_t piece = 7919) {
        oc::DumpReader reader(nullptr);
        for (std::size_t i = 0; i < archive.size(); i += piece)
            reader.write(std::span(reinterpret_cast<const uint8_t*>(archive.data()) + i,
                                   std::min(piece, archive.size() - i)));
        return std::shared_ptr<oc::Source>(reader.finish());
    }

    static ops::vault_recover::Result recoverFrom(const json& kit, ops::vault_recover::Request::Opaque source,
                                                  ops::vault_recover::Request req = {}) {
        req.kit = &kit;
        req.opaque = std::move(source);
        return ops::vault_recover::recover(superUser, req, keys::Channel::Cli);
    }

    template <typename F>
    static std::string codeOf(F&& f) {
        try {
            f();
        } catch (const ops::Refused& e) {
            return e.code;
        } catch (const ops::NeedsConfirmation& e) {
            return "needs_confirmation";
        } catch (const ops::Conflict&) {
            return "conflict";
        } catch (const ops::NotFound&) {
            return "not_found";
        } catch (const ops::Invalid& e) {
            return std::string("invalid: ") + e.what();
        } catch (const ops::Denied&) {
            return "denied";
        }
        return "ok";
    }

    static std::size_t vaultsWithUid(const crypto::id::ObjectUid& uid) {
        return db::Transactions::exec("opaque recover uid count", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM vault WHERE uid = $1::uuid", pqxx::params{crypto::id::toUuid(uid)})
                .one_field_ref()
                .as<std::size_t>();
        });
    }

    // Nothing a recovery staged or placed is left in the backing root.
    static void expectNoStagingLeft() {
        for (const auto& e : std::filesystem::directory_iterator(vh::paths::getBackingPath()))
            EXPECT_FALSE(e.path().filename().string().starts_with(".opaque-recover-")) << e.path();
    }

    static void expectMatches(const Origin& o, const uint32_t restored) {
        EXPECT_EQ(treeOf(restored), o.tree) << "the tree: names, paths, kinds and sizes";
        for (const auto& [path, text] : o.files) {
            const auto got = readFile(restored, path);
            EXPECT_EQ(got.size(), text.size()) << path;
            EXPECT_EQ(sha(got), sha(text)) << path << ": its content, by hash";
        }
    }

    // ---- claiming a kept copy (#554)

    // The copy as the holding server's own database has it once its link ended: under the owner's vault uid (this one
    // database holds it under a mapped uid while the owner's vault exists, so that vault must be gone), closed, with a
    // host row `ended` (unlinked, kept), or `linked` and open, or no row at all.
    enum class HostRow { Ended, Linked, None };
    static std::optional<OpaqueLink> keepOnHost(const Origin& o, const HostRow row = HostRow::Ended) {
        const auto copy = o.host.copy.vault_id;
        // vault.uid is immutable (migration 122's trigger): set aside for this one statement, as the host's own
        // database would have had the owner's uid from the start.
        db::Transactions::exec("opaque claim test uid", [&](pqxx::work& txn) {
            txn.exec("ALTER TABLE vault DISABLE TRIGGER vh_uid_immutable");
            txn.exec("UPDATE vault SET uid = $1::uuid WHERE id = $2", pqxx::params{crypto::id::toUuid(o.uid), copy});
            txn.exec("ALTER TABLE vault ENABLE TRIGGER vh_uid_immutable");
        });
        if (row != HostRow::Linked) opq::close(copy);
        if (row == HostRow::None) return std::nullopt;
        OpaqueLink l;
        l.link_uid = crypto::id::toUuid(crypto::id::newObjectUid());
        l.side = "host";
        l.peer_id = selfCore.id;
        l.vault_uid = o.uid;
        l.vault_id = copy;
        l.display_name = o.host.link.display_name;
        l.retention = 5;
        l.owner_node_id = selfCore.node_id;
        l.owner_key_fingerprint = o.host.link.owner_key_fingerprint;
        l.state = "pending";
        l.expires_at = std::time(nullptr) + 3600;
        auto h = *L::transition(L::insert(l).id, {"pending"}, {.to = "linked"});
        if (row == HostRow::Ended)
            h = *L::transition(h.id, {"linked"}, {.to = "ended", .reason = std::string("unlinked"),
                                                  .copy_outcome = std::string("kept")});
        return h;
    }

    static std::string fileHash(const std::filesystem::path& path) {
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return "missing";
        const auto h = crypto::hash::blake2bFd(fd);
        ::close(fd);
        return h;
    }

    // Everything of a held copy: its record, objects, generations, every held file's bytes by hash and every file in
    // its directory. Equal before and after a failed claim: the copy is exactly as it was.
    static std::string copyState(const uint32_t copy) {
        const auto r = opq::record(copy);
        std::string out = std::string(r.closed() ? "closed" : "open") + " head " +
                          (r.head ? std::to_string(*r.head) : std::string("-"));
        for (const auto& o : opq::objects(copy))
            out += "|o " + vl::keykit::toBase32(o.id) + " " + std::to_string(o.size) + " " + o.hash + " " +
                   fileHash(opq::objectPath(r, o.id));
        for (const auto& g : opq::generations(copy))
            out += "|g " + std::to_string(g.generation) + " " + g.hash + " " +
                   fileHash(opq::manifestPath(r, g.generation));
        std::vector<std::string> files;
        for (const auto& e : std::filesystem::recursive_directory_iterator(opq::vaultDirectory(r)))
            files.push_back(std::filesystem::relative(e.path(), opq::vaultDirectory(r)).string());
        std::ranges::sort(files);
        for (const auto& f : files) out += "|f " + f;
        return out;
    }

    // The backing root's entries (a placed tree, a marker or a staging left behind shows here).
    static std::set<std::string> backingEntries() {
        std::set<std::string> out;
        for (const auto& e : std::filesystem::directory_iterator(vh::paths::getBackingPath()))
            out.insert(e.path().filename().string());
        return out;
    }

    static std::size_t claimMarkers() {
        std::size_t n = 0;
        for (const auto& name : backingEntries()) n += name.starts_with(".opaque-claim-") ? 1 : 0;
        return n;
    }

    static ops::vault_recover::Result claim(const Origin& o, const uint32_t copy, ops::vault_recover::Request req = {},
                                            const std::optional<uint64_t> generation = std::nullopt) {
        return recoverFrom(o.kit, {.held = copy, .generation = generation}, std::move(req));
    }

    // ---- claiming an orphaned copy over the link (#554)

    // The holder's row for another linked server (the claimant), allowed to share vaults with it (accept_vaults) or not.
    static vh::peer::Record claimantRow(const bool shares = true) {
        auto r = newPeer("claimant", vh::peer::Key32{0x23});
        if (shares) sql("UPDATE peer SET accept_vaults = TRUE WHERE id = " + std::to_string(r.id));
        return r;
    }

    static json exportOf(const Origin& o) {
        return keys::toJson(keys::exportVault(superUser, o.id, keys::Channel::Cli), "op-recover-test");
    }

    static ops::vault_recover::Request::Opaque orphanOf(const Origin& o) {
        return {.orphan = ops::vault_recover::Request::Opaque::Orphan{.peer = std::to_string(o.host.peer.id),
                                                                     .copy = o.host.copy.vault_id}};
    }

    // The claim token of the origin's current key version for its holder, as a holder of its key derives it: bound to
    // the key fingerprint the holder's verifier is bound to (`holder`, when given: another holder's).
    static std::string tokenOf(const Origin& o, const std::optional<std::string>& holder = std::nullopt) {
        const auto current = engineOf(o.id)->encryptionManager->currentKey();
        const auto fp =
            holder ? *holder : opq::claimHolderFingerprint(o.host.copy.vault_id).value_or(std::string(64, '0'));
        return vh::mirror::opaque::claim::derive(current.key->bytes(), o.uid, current.version,
                                                 *vh::mirror::opaque::claim::fingerprintBytes(fp))
            .hex();
    }

    // What the claimant asked of the holder since `from` (requests only: "command payload" and lane lines).
    static std::vector<std::string> sentSince(const std::size_t from) {
        std::scoped_lock lock(capture->mutex);
        return {capture->sent.begin() + static_cast<std::ptrdiff_t>(std::min(from, capture->sent.size())),
                capture->sent.end()};
    }
    static std::size_t sentCount() {
        std::scoped_lock lock(capture->mutex);
        return capture->sent.size();
    }

    // ---- keeping the holder as the claimant's copy (#554, mirror/opaque/Rebind.hpp)

    // The claimant as the holder sees it: allowed to share vaults, its pinned attestation key this node's current one
    // (what it presents as its key fingerprint), so a re-bind pins it.
    static vh::peer::Record keepClaimantRow() {
        vh::peer::Key32 k{};
        const auto pk = vh::vault::attestation::currentPublicKey();
        std::copy_n(pk.begin(), std::min(pk.size(), k.size()), k.begin());
        auto r = newPeer("keeper", k);
        sql("UPDATE peer SET accept_vaults = TRUE WHERE id = " + std::to_string(r.id));
        return r;
    }

    // The old link's host row as the holder's database has it once the link ended (kept), under the copy's own uid
    // there.
    static OpaqueLink endedHostRow(const Origin& o) {
        OpaqueLink l;
        l.link_uid = crypto::id::toUuid(crypto::id::newObjectUid());
        l.side = "host";
        l.peer_id = selfCore.id;
        l.vault_uid = *vl::keykit::fromBase32(hostUidOf.at(o.host.peer.id));
        l.vault_id = o.host.copy.vault_id;
        l.display_name = o.host.link.display_name;
        l.retention = 5;
        l.owner_node_id = selfCore.node_id;
        l.owner_key_fingerprint = o.host.link.owner_key_fingerprint;
        l.state = "pending";
        l.expires_at = std::time(nullptr) + 3600;
        auto h = *L::transition(L::insert(l).id, {"pending"}, {.to = "linked"});
        return *L::transition(h.id, {"linked"}, {.to = "ended", .reason = std::string("unlinked"),
                                                 .copy_outcome = std::string("kept")});
    }

    static ops::vault_recover::Request::Opaque keepOf(const Origin& o) {
        auto s = orphanOf(o);
        s.keep_copy = true;
        return s;
    }

    // Exactly one of the two consistent states, never a copy bound to nobody or to two owners: the orphan as it was
    // (closed, the old owner, no open host row) with no link here, or the copy linked to the claimant on both sides.
    // A re-bind still unsettled here (`pendingOk`) may sit beside either.
    static void expectConsistent(const Origin& o, const std::string& linkUid, const bool pendingOk = false) {
        const auto copy = o.host.copy.vault_id;
        const auto rec = opq::record(copy);
        std::vector<OpaqueLink> open;
        for (const auto& row : L::forVault(copy, "host"))
            if (row.state == "linked" || row.state == "pending") open.push_back(row);
        const bool orphan = rec.closed() && rec.owner.node_id == selfCore.node_id && open.empty();
        const bool linked = !rec.closed() && rec.owner.node_id == claimant->node_id && open.size() == 1 &&
                            open[0].link_uid == linkUid && open[0].peer_id == claimant->id;
        EXPECT_TRUE(orphan != linked) << "the copy is " << (orphan ? "both" : "neither") << " an orphan and linked";
        const auto core = L::byUid(linkUid, "core");
        const auto pending = db::query::mirror::OpaqueRebinds::byUid(linkUid);
        if (pending) {
            EXPECT_TRUE(pendingOk) << "a re-bind is left unsettled";
            EXPECT_FALSE(core) << "an unsettled re-bind has no link yet";
            return;
        }
        if (linked) {
            ASSERT_TRUE(core) << "linked on the holder, so linked here";
            EXPECT_EQ(core->state, "linked");
            EXPECT_EQ(core->peer_id, o.host.peer.id);
        } else {
            EXPECT_FALSE(core) << "an orphan there, and no link here";
        }
    }

    // The object ids the lane PUT since `from` (targets "PUT /peer/opaque/<uid>/o/<id>").
    static std::set<std::string> putObjectsSince(const std::size_t from) {
        std::scoped_lock lock(capture->mutex);
        std::set<std::string> out;
        for (std::size_t i = from; i < capture->targets.size(); ++i)
            if (capture->targets[i].starts_with("PUT ")) {
                const auto at = capture->targets[i].find("/o/");
                if (at != std::string::npos) out.insert(capture->targets[i].substr(at + 3));
            }
        return out;
    }
    static std::size_t targetCount() {
        std::scoped_lock lock(capture->mutex);
        return capture->targets.size();
    }
};

// ===================================================================================================== acceptance 2

TEST_F(OpaqueRecoverDbTest, AVaultComesBackFromADumpAfterTotalLossByContentAndTree) {
    auto o = origin();
    becomeAnotherNode(o);
    const auto archive = dumpAsTheHost(o);
    ASSERT_EQ(vaultsWithUid(o.uid), 0u);

    // A dry run reads and reports, writing nothing.
    const auto dry = recoverFrom(o.kit, {.source = readDump(archive)}, {.dry_run = true});
    EXPECT_FALSE(dry.written);
    EXPECT_EQ(dry.report.at("opaque").at("source"), "dump");
    EXPECT_EQ(dry.report.at("opaque").at("generation"), 2);
    EXPECT_EQ(dry.report.at("opaque").at("missing").at("count"), 0);
    EXPECT_EQ(dry.report.at("mode"), "canonical") << dry.report.dump(2);
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);

    const auto r = recoverFrom(o.kit, {.source = readDump(archive, 4096)});
    ASSERT_TRUE(r.written) << r.report.dump(2);
    ASSERT_TRUE(r.vault_id);
    EXPECT_EQ(r.mode, "canonical") << "another node: the kit's pinned keys prove the versions";
    EXPECT_TRUE(r.key_available) << r.note.value_or("");
    EXPECT_EQ(r.vault_name, o.name);
    EXPECT_EQ(r.report.at("freshness"), "unverified");
    EXPECT_NE(r.report.at("freshness_report").get<std::string>().find("no record of what was committed"),
              std::string::npos);
    EXPECT_EQ(db::query::vault::Vault::getVault(*r.vault_id)->type, vault::model::VaultType::Local);
    EXPECT_EQ(*db::query::vault::Vault::getVault(*r.vault_id)->uid, o.uid);
    expectMatches(o, *r.vault_id);
    EXPECT_EQ(r.report.at("restored").at("empty_files"), 1);
    expectNoStagingLeft();
    test::contract_models::Checker c;
    c.check(ops::vault_recover::toJson(r), "VaultRecoverResult", "vault.recover (opaque dump)");
    c.check(ops::vault_recover::toJson(dry), "VaultRecoverResult", "vault.recover (opaque dump, dry run)");
    EXPECT_TRUE(c.problems().empty()) << ::testing::PrintToString(c.problems());
    capture->add("-");   // the dump was read with no link
}

TEST_F(OpaqueRecoverDbTest, AVaultComesBackOverTheLinkWhileThisServerIsStillItsKeyOwner) {
    auto o = origin();
    loseVault(o);
    ASSERT_FALSE(L::byId(o.host.link.id)->vault_id) << "the link row outlives the vault";
    const auto linkRef = o.host.link.link_uid;

    // This server's own attestation proves nothing (D1, as for a bucket): salvage, confirmed by the vault's name.
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = linkRef}); }), "salvage_required");
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = linkRef}, {.salvage = true}); }), "needs_confirmation");
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);

    const auto getsSoFar = [&] {
        std::scoped_lock lock(capture->mutex);
        return static_cast<uint64_t>(
            std::ranges::count_if(capture->targets, [](const std::string& t) { return t.starts_with("GET "); }));
    };
    const auto getsBefore = getsSoFar();
    const auto lanesBefore = *capture->lane;
    const auto r = recoverFrom(o.kit, {.link = linkRef}, {.salvage = true, .confirm_name = o.name});
    ASSERT_TRUE(r.written) << r.report.dump(2);
    // Every manifest and object of the recovery read over one kept connection.
    EXPECT_EQ(capture->lane->requests - lanesBefore.requests, getsSoFar() - getsBefore);
    EXPECT_GT(capture->lane->requests - lanesBefore.requests, 4u);
    EXPECT_EQ(capture->lane->opened - lanesBefore.opened, 1u);
    EXPECT_EQ(r.mode, "salvage");
    EXPECT_EQ(r.report.at("opaque").at("source"), "link");
    EXPECT_EQ(r.report.at("opaque").at("recorded_generation"), 2);
    EXPECT_EQ(r.report.at("freshness"), "verified") << "the head this server committed there";
    ASSERT_TRUE(r.salvage) << r.note.value_or("");
    expectMatches(o, *r.vault_id);
    expectNoStagingLeft();
    // The lane carried GETs only: nothing was written to the copy.
    std::scoped_lock lock(capture->mutex);
    const auto gets = std::ranges::count_if(capture->targets, [](const std::string& t) { return t.starts_with("GET "); });
    EXPECT_GT(gets, 4);
}

// ===================================================================================================== acceptance 3

TEST_F(OpaqueRecoverDbTest, ACopyServingAnOlderHeadIsARollbackForThePublisherOnLinkUpAndForARecovery) {
    auto o = origin();
    write(o, "/op-two.txt", "OP-RECOVER-MARKER-TWO-C a third generation");
    ASSERT_EQ(sync(o.host).state.state, "current");
    // The host serves generation 2 as its head again.
    const auto copy = std::to_string(o.host.copy.vault_id);
    sql("DELETE FROM opaque_manifest_generation WHERE vault_id = " + copy + " AND generation = 3");
    sql("UPDATE opaque_vault SET head_generation = 2 WHERE vault_id = " + copy);

    const auto checked = pub::check(*L::byId(o.host.link.id), 10'000);
    EXPECT_EQ(checked.state.state, "failed");
    EXPECT_EQ(checked.state.reason, std::string(pub::kHostRolledBack));
    EXPECT_EQ(checked.state.head_generation, 3u) << "the record is kept";

    write(o, "/op-two.txt", "OP-RECOVER-MARKER-TWO-D a fourth");
    const auto puts = [] {
        std::scoped_lock lock(capture->mutex);
        return std::ranges::count_if(capture->targets, [](const std::string& t) { return t.starts_with("PUT "); });
    };
    const auto before = puts();
    const auto published = sync(o.host);
    EXPECT_EQ(published.state.state, "failed");
    EXPECT_EQ(published.state.reason, std::string(pub::kHostRolledBack)) << published.state.detail.value_or("");
    EXPECT_EQ(puts(), before) << "nothing sent to a copy that rolled back";
    EXPECT_EQ(opq::record(o.host.copy.vault_id).head, 2u) << "nothing overwritten there";
    EXPECT_EQ(pub::statusJson(*L::byId(o.host.link.id)).at("reason"), std::string(pub::kHostRolledBack));

    loseVault(o);
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = o.host.link.link_uid}); }),
              std::string(pub::kHostRolledBack));
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    expectNoStagingLeft();
}

TEST_F(OpaqueRecoverDbTest, ACopyWithAnotherHashOrABrokenParentHasDivergedAndNothingIsWritten) {
    auto o = origin();
    const auto copy = std::to_string(o.host.copy.vault_id);
    // Another hash at the generation this server committed there.
    sql("UPDATE opaque_manifest_generation SET ciphertext_hash = repeat('e', 64) WHERE vault_id = " + copy +
        " AND generation = 2");
    const auto checked = pub::check(*L::byId(o.host.link.id), 10'000);
    EXPECT_EQ(checked.state.reason, std::string(pub::kHostDiverged));
    loseVault(o);
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = o.host.link.link_uid}); }), std::string(pub::kHostDiverged));

    // A broken parent chain (the head's hash as recorded, its parent not the generation before).
    auto p = origin();
    const auto pcopy = std::to_string(p.host.copy.vault_id);
    sql("UPDATE opaque_manifest_generation SET parent_hash = repeat('d', 64) WHERE vault_id = " + pcopy +
        " AND generation = 2");
    const auto published = sync(p.host);
    EXPECT_EQ(published.state.reason, std::string(pub::kHostDiverged)) << published.state.detail.value_or("");
    loseVault(p);
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(p.kit, {.link = p.host.link.link_uid}); }), std::string(pub::kHostDiverged));
    EXPECT_EQ(vaultsWithUid(o.uid) + vaultsWithUid(p.uid), 0u);
}

TEST_F(OpaqueRecoverDbTest, TamperedContentIsRefusedByItsHashAndThenByItsAuthentication) {
    auto o = origin();
    const auto f = db::query::fs::File::getFileByPath(o.id, "/op-alpha/op-beta/op-moved.txt");
    const auto id = vh::mirror::opaque::chain::contentId(hexOf(crypto::util::b64_decode(f->encryption_iv)));
    loseVault(o);
    // One byte of the copy's ciphertext flipped (same size): its hash no longer matches what the copy lists.
    const auto path = opq::objectPath(o.host.copy, id);
    {
        std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
        file.seekp(130);   // past the 120-byte VHF1 header, inside the first chunk's ciphertext
        file.put('\x5a');
    }
    const auto link = o.host.link.link_uid;
    const ops::vault_recover::Request salvage{.salvage = true, .confirm_name = o.name};
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = link}, salvage); }), std::string(oc::kObjectDamaged));
    // The copy's records rewritten to match the altered bytes: VHF1 authentication against the manifest refuses them.
    {
        crypto::hash::Blake2bStream h;
        std::ifstream in(path, std::ios::binary);
        const std::vector<uint8_t> bytes{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
        h.update(bytes);
        sql("UPDATE opaque_object SET ciphertext_hash = '" + h.hexDigest() + "' WHERE vault_id = " +
            std::to_string(o.host.copy.vault_id) + " AND object_id = '" + crypto::id::toUuid(id) + "'");
    }
    std::string message;
    try {
        (void)recoverFrom(o.kit, {.link = link}, salvage);
        ADD_FAILURE() << "altered content is never restored";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(oc::kObjectDamaged));
        message = e.what();
    }
    EXPECT_NE(message.find("does not authenticate"), std::string::npos) << message;
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    expectNoStagingLeft();
}

TEST_F(OpaqueRecoverDbTest, AMissingObjectRefusesTheGenerationWithTheFilesItLacks) {
    auto o = origin();
    const auto f = db::query::fs::File::getFileByPath(o.id, "/op-alpha/op-big.bin");
    const auto bigId = vh::mirror::opaque::chain::contentId(hexOf(crypto::util::b64_decode(f->encryption_iv)));
    loseVault(o);
    // The copy lost one object (as only its owner's deletion could do).
    (void)opq::applyDeletion(o.host.copy.vault_id, selfCore.node_id, {bigId});
    std::string message;
    try {
        (void)recoverFrom(o.kit, {.link = o.host.link.link_uid});
        ADD_FAILURE() << "a generation the copy can't restore in full is refused";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(oc::kGenerationIncomplete));
        message = e.what();
    }
    EXPECT_NE(message.find("1 file(s)"), std::string::npos) << message;
    EXPECT_NE(message.find("/op-alpha/op-big.bin"), std::string::npos) << "the path, readable on the key owner's node";
    // The dry run reports the same, before any content is downloaded.
    const auto dry = recoverFrom(o.kit, {.link = o.host.link.link_uid}, {.dry_run = true});
    EXPECT_EQ(dry.report.at("opaque").at("missing").at("count"), 1);
    EXPECT_EQ(dry.report.at("opaque").at("missing").at("paths").at(0), "/op-alpha/op-big.bin");
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);

    // An older generation names the overwritten content too: chosen explicitly, it is checked the same way.
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = o.host.link.link_uid, .generation = 1}); }),
              std::string(oc::kGenerationIncomplete));
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = o.host.link.link_uid, .generation = 9}); }),
              std::string(oc::kGenerationNotHeld));

    // This server's record of a generation sent incomplete is honoured even when the copy happens to hold it all.
    auto p = origin();
    sql("UPDATE opaque_link_publish SET incomplete_through = 2 WHERE link_id = " + std::to_string(p.host.link.id));
    loseVault(p);
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(p.kit, {.link = p.host.link.link_uid}); }),
              std::string(oc::kGenerationIncomplete));
    expectNoStagingLeft();
}

TEST_F(OpaqueRecoverDbTest, ATruncatedOrMalformedDumpIsRefused) {
    auto o = origin();
    const auto f = db::query::fs::File::getFileByPath(o.id, "/op-alpha/op-big.bin");
    const auto bigId = vh::mirror::opaque::chain::contentId(hexOf(crypto::util::b64_decode(f->encryption_iv)));
    becomeAnotherNode(o);
    const auto archive = dumpAsTheHost(o);
    EXPECT_EQ(codeOf([&] { (void)readDump(archive.substr(0, archive.size() - 1500)); }), std::string(oc::kDumpMalformed));
    EXPECT_EQ(codeOf([&] { (void)readDump(archive.substr(0, archive.size() / 2)); }), std::string(oc::kDumpMalformed));
    auto badHeader = archive;
    badHeader[600] ^= 0x01;   // the second member's header: its checksum no longer holds
    EXPECT_EQ(codeOf([&] { (void)readDump(badHeader); }), std::string(oc::kDumpMalformed));
    auto trailing = archive + std::string(1024, '\0') + "x";
    EXPECT_EQ(codeOf([&] { (void)readDump(trailing); }), std::string(oc::kDumpMalformed));
    EXPECT_EQ(codeOf([&] { (void)readDump(std::string(2048, 'x')); }), std::string(oc::kDumpMalformed));

    // A member's bytes altered in the archive: that object is damaged; the generation that names it is refused.
    auto altered = archive;
    const auto at = altered.find("/objects/" + vl::keykit::toBase32(bigId));   // the big file's member header
    ASSERT_NE(at, std::string::npos);
    altered[at - (at % 512) + 512 + 4096] ^= 0x01;   // inside its data
    auto source = readDump(altered);
    EXPECT_EQ(source->held().damaged, std::set<oc::ObjectId>{bigId});
    std::string message;
    try {
        (void)recoverFrom(o.kit, {.source = source});
        ADD_FAILURE() << "a generation whose content the dump holds damaged is refused";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(oc::kObjectDamaged));
        message = e.what();
    }
    EXPECT_NE(message.find("/op-alpha/op-big.bin"), std::string::npos) << message;
    source.reset();
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    expectNoStagingLeft();
    capture->add("-");
}

// ===================================================================================================== failures

TEST_F(OpaqueRecoverDbTest, AnInterruptedRecoveryLeavesNothing) {
    auto o = origin();
    loseVault(o);
    std::atomic<int> requests{0};
    oc::setBeforeLaneRequestForTesting([&] {
        if (++requests == 6) throw std::runtime_error("the daemon stopped mid-recovery");
    });
    const ops::vault_recover::Request salvage{.salvage = true, .confirm_name = o.name};
    EXPECT_THROW((void)recoverFrom(o.kit, {.link = o.host.link.link_uid}, salvage), std::runtime_error)
        << requests.load() << " lane request(s)";
    oc::setBeforeLaneRequestForTesting({});
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    EXPECT_FALSE(db::query::vault::Vault::vaultExists(o.name, superUser->id));
    expectNoStagingLeft();
    // And it runs again from the start.
    const auto r = recoverFrom(o.kit, {.link = o.host.link.link_uid}, salvage);
    EXPECT_TRUE(r.written);
}

TEST_F(OpaqueRecoverDbTest, AVaultOrNameThatExistsAWrongSeedAndAnUnacceptedCopyAreRefused) {
    auto o = origin();
    const auto link = o.host.link.link_uid;
    // The vault is still here: a second copy of its uid is refused before anything is read.
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = link}); }), "vault_uid_exists");
    loseVault(o);
    // A name the owner already has.
    const auto taken = "op-recover-taken-" + opTag();
    secrets.push_back(taken);
    (void)ops::vaults::create(superUser, {.name = taken, .type = vault::model::VaultType::Local});
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = link}, {.into = taken}); }), "conflict");
    // Another seed: none of the copy's envelopes opens.
    vl::keykit::Kit other = vl::keykit::parseKit(o.kit);
    other.seed = vl::keykit::RecoverySeed::generate();
    const auto wrong = vl::keykit::toJson(other);
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(wrong, {.link = link}); }), "recovery_material_mismatch");
    // Bucket fields, a join, accept-rollback: not for a copy.
    EXPECT_TRUE(codeOf([&] { (void)recoverFrom(o.kit, {.link = link}, {.api_key_id = 3, .bucket = "b"}); })
                    .starts_with("invalid"));
    EXPECT_TRUE(codeOf([&] { (void)recoverFrom(o.kit, {.link = link}, {.accept_rollback = true}); })
                    .starts_with("invalid"));
    // A copy not accepted, an unknown one.
    sql("UPDATE opaque_link SET state = 'failed', finished_at = now() WHERE id = " + std::to_string(o.host.link.id));
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = link}); }), std::string(oc::kNotLinked));
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = "no-such-link"}); }), "not_found");
    // The link down.
    sql("UPDATE opaque_link SET state = 'linked', finished_at = NULL WHERE id = " + std::to_string(o.host.link.id));
    *up = false;
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.link = link}); }), std::string(oc::kLinkDown));
    *up = true;
    // An agent never handles key material.
    ops::vault_recover::Request req;
    req.kit = &o.kit;
    req.opaque = ops::vault_recover::Request::Opaque{.link = link};
    EXPECT_NE(codeOf([&] { (void)ops::vault_recover::recover(superUser, req, keys::Channel::Agent); }), "ok");
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    expectNoStagingLeft();
}

// ===================================================================================================== surfaces

TEST_F(OpaqueRecoverDbTest, TheCliRecoversFromTheLinkAndFromAStreamedDump) {
    namespace shell = vh::protocols::shell;
    namespace tx = vh::protocols::shell::transfer;
    auto o = origin();
    loseVault(o);
    const json bundle{{"type", std::string(shell::client_input::kBundleType)}, {"kit", o.kit.dump()}};

    shell::CommandCall dry;
    dry.name = "recover";
    dry.user = superUser;
    dry.input = bundle.dump();
    dry.options = {{"from-copy", std::to_string(o.host.link.id)}, {"dry-run", std::nullopt}};
    const auto d = shell::commands::vault::handle_vault_recover(dry);
    EXPECT_EQ(d.exit_code, 0) << d.stderr_text;
    EXPECT_NE(d.stdout_text.find("Dry run: vault"), std::string::npos) << d.stdout_text;
    EXPECT_NE(d.stdout_text.find("manifest generation 2"), std::string::npos) << d.stdout_text;
    EXPECT_NE(d.stdout_text.find("version history is not included"), std::string::npos) << d.stdout_text;

    // --from-dump: the archive streamed over the CLI socket's transfer frames, read piece by piece.
    const auto archive = dumpAsTheHost(o);
    int fds[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    std::thread client([&] {
        const auto ready = shell::SocketIO::recv_json(fds[1], tx::kMaxTransferFrameBytes);
        if (ready.value("type", "") != "transfer-ready") return;
        uint64_t seq = 0;
        for (std::size_t i = 0; i < archive.size(); i += tx::kChunkBytes) {
            const auto n = std::min(tx::kChunkBytes, archive.size() - i);
            (void)shell::SocketIO::send_json(
                fds[1], {{"type", "data"}, {"seq", seq++},
                         {"b64", tx::encode(std::span(reinterpret_cast<const uint8_t*>(archive.data()) + i, n))}});
        }
        (void)shell::SocketIO::send_json(fds[1], {{"type", "transfer-end"}, {"bytes", archive.size()}});
    });
    shell::CommandCall put;
    put.name = "recover";
    put.user = superUser;
    put.input = bundle.dump();
    put.options = {{"from-dump", "opaque-vault.tar"}, {"salvage", std::nullopt}, {"confirm-name", o.name}};
    put.transfer = shell::TransferPeer{.fd = fds[0], .putSize = archive.size()};
    const auto r = shell::commands::vault::handle_vault_recover(put);
    client.join();
    ::close(fds[0]);
    ::close(fds[1]);
    EXPECT_EQ(r.exit_code, 0) << r.stderr_text;
    EXPECT_NE(r.stdout_text.find("restored from its opaque copy"), std::string::npos) << r.stdout_text;
    EXPECT_NE(r.stdout_text.find("a dump of the opaque copy"), std::string::npos) << r.stdout_text;
    const auto restored = db::query::vault::Vault::getVault(o.name, superUser->id);
    ASSERT_TRUE(restored);
    expectMatches(o, restored->id);
    expectNoStagingLeft();
}


// ===================================================================================================== the claim

// A kept copy (its link ended, closed) claimed in place on the server that holds it: the vault comes back as a local
// vault here, equal to the original by every file's content and by the tree, and the opaque copy is gone (its rows, its
// directory, the gate's entry), its host row settled `removed` with reason `claimed`. This server is another node than
// the one that published (becomeAnotherNode): the kit proves every key version canonically.
TEST_F(OpaqueRecoverDbTest, AKeptCopyIsClaimedInPlaceByContentAndTreeAndTheCopyIsGone) {
    auto o = origin();
    becomeAnotherNode(o);
    const auto row = keepOnHost(o);
    const auto copy = o.host.copy.vault_id;
    const auto dir = opq::vaultDirectory(opq::record(copy));
    const auto state = copyState(copy);
    const auto entries = backingEntries();

    // A dry run reads and reports, writing nothing; the copy is as it was.
    const auto dry = claim(o, copy, {.dry_run = true});
    EXPECT_FALSE(dry.written);
    EXPECT_EQ(dry.report.at("opaque").at("source"), "held");
    EXPECT_EQ(dry.report.at("opaque").at("opaque_vault"), copy);
    EXPECT_EQ(dry.report.at("opaque").at("generation"), 2);
    EXPECT_EQ(dry.report.at("opaque").at("missing").at("count"), 0);
    EXPECT_EQ(dry.report.at("mode"), "canonical") << dry.report.dump(2);
    EXPECT_EQ(dry.report.at("freshness"), "unverified");
    EXPECT_FALSE(dry.report.at("opaque").contains("claimed"));
    EXPECT_EQ(copyState(copy), state);
    EXPECT_EQ(backingEntries(), entries);
    EXPECT_EQ(vaultsWithUid(o.uid), 1u) << "the copy alone";

    const auto r = claim(o, copy);
    ASSERT_TRUE(r.written) << r.report.dump(2);
    ASSERT_TRUE(r.vault_id);
    EXPECT_EQ(r.mode, "canonical");
    EXPECT_TRUE(r.key_available) << r.note.value_or("");
    EXPECT_EQ(r.vault_name, o.name);
    EXPECT_EQ(r.report.at("freshness"), "unverified");
    EXPECT_NE(r.report.at("freshness_report").get<std::string>().find("no record of what was committed"),
              std::string::npos)
        << "the same words as for a dump";
    EXPECT_EQ(db::query::vault::Vault::getVault(*r.vault_id)->type, vault::model::VaultType::Local);
    EXPECT_EQ(*db::query::vault::Vault::getVault(*r.vault_id)->uid, o.uid);
    EXPECT_EQ(vaultsWithUid(o.uid), 1u) << "the restored vault alone";
    expectMatches(o, *r.vault_id);
    EXPECT_EQ(r.report.at("restored").at("empty_files"), 1);
    EXPECT_GT(r.report.at("opaque").at("claimed").at("objects").get<uint64_t>(), 3u);
    EXPECT_EQ(r.report.at("opaque").at("claimed").at("links_settled"), 1);
    EXPECT_NE(r.report.at("opaque").at("key_holder").get<std::string>().find("holds the vault's keys"),
              std::string::npos);

    // The opaque copy is gone: rows, directory, the gate.
    EXPECT_THROW((void)opq::record(copy), ops::NotFound);
    EXPECT_FALSE(opq::find(o.uid));
    EXPECT_FALSE(std::filesystem::exists(dir));
    EXPECT_FALSE(vh::vault::opaque::isOpaque(copy));
    EXPECT_TRUE(std::ranges::none_of(opq::readouts(), [&](const auto& x) { return x.vault_id == copy; }));
    const auto settled = L::byId(row->id);
    ASSERT_TRUE(settled);
    EXPECT_EQ(settled->state, "removed");
    EXPECT_EQ(settled->reason, std::string(oc::kClaimed));
    EXPECT_EQ(settled->copy_outcome, std::string("removed"));
    EXPECT_FALSE(settled->notify) << "nobody to tell: the link had ended";
    EXPECT_FALSE(settled->vault_id);
    EXPECT_EQ(claimMarkers(), 0u);
    expectNoStagingLeft();
    // A second claim finds nothing to claim.
    EXPECT_EQ(codeOf([&] { (void)claim(o, copy); }), "not_found");

    test::contract_models::Checker c;
    c.check(ops::vault_recover::toJson(r), "VaultRecoverResult", "vault.recover opaque_vault (claimed)");
    c.check(ops::vault_recover::toJson(dry), "VaultRecoverResult", "vault.recover opaque_vault (dry run)");
    EXPECT_TRUE(c.problems().empty()) << ::testing::PrintToString(c.problems());
}

TEST_F(OpaqueRecoverDbTest, AnOlderGenerationIsClaimedAndACopyLeftWithNoRowIsClaimable) {
    auto o = origin();
    becomeAnotherNode(o);
    (void)keepOnHost(o, HostRow::None);
    const auto copy = o.host.copy.vault_id;
    const auto r = claim(o, copy, {}, 1);
    ASSERT_TRUE(r.written) << r.report.dump(2);
    EXPECT_EQ(r.report.at("opaque").at("generation"), 1);
    EXPECT_EQ(r.report.at("opaque").at("head"), 2);
    EXPECT_EQ(r.report.at("opaque").at("claimed").at("links_settled"), 0);
    // Generation 1: before the overwrite and the rename.
    EXPECT_EQ(readFile(*r.vault_id, "/op-two.txt"), "OP-RECOVER-MARKER-TWO the second file's words");
    EXPECT_EQ(readFile(*r.vault_id, "/op-alpha/op-one.txt"), "OP-RECOVER-MARKER-ONE the first file's words");
    EXPECT_FALSE(db::query::fs::File::getFileByPath(*r.vault_id, "/op-alpha/op-beta/op-moved.txt"));
    EXPECT_EQ(readFile(*r.vault_id, "/op-alpha/op-big.bin"), o.files.at("/op-alpha/op-big.bin"));
    EXPECT_THROW((void)opq::record(copy), ops::NotFound);
    EXPECT_EQ(claimMarkers(), 0u);
}

TEST_F(OpaqueRecoverDbTest, ACopyStillLinkedIsRefusedAsInUseAndNamesWhatEndsIt) {
    auto o = origin();
    becomeAnotherNode(o);
    const auto row = keepOnHost(o, HostRow::Linked);
    const auto copy = o.host.copy.vault_id;
    std::string message;
    try {
        (void)claim(o, copy, {.dry_run = true});
        ADD_FAILURE() << "a copy its owner still publishes to is never claimed";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(oc::kCopyInUse));
        message = e.what();
    }
    EXPECT_NE(message.find("still in use by its key owner"), std::string::npos) << message;
    EXPECT_NE(message.find("--keep-copy"), std::string::npos) << message;
    EXPECT_NE(message.find("unlinking"), std::string::npos) << message;
    EXPECT_EQ(codeOf([&] { (void)claim(o, copy); }), std::string(oc::kCopyInUse));
    // Closed but its row still linked (the host has not settled it): refused the same.
    opq::close(copy);
    const auto state = copyState(copy);
    EXPECT_EQ(codeOf([&] { (void)claim(o, copy); }), std::string(oc::kCopyInUse));
    EXPECT_EQ(L::byId(row->id)->state, "linked");
    // Not an opaque vault here.
    const auto plain = ops::vaults::create(superUser, {.name = "op-claim-plain-" + opTag(),
                                                       .type = vault::model::VaultType::Local})->id;
    EXPECT_EQ(codeOf([&] { (void)claim(o, plain); }), "not_found");
    EXPECT_EQ(codeOf([&] { (void)claim(o, 999'999); }), "not_found");
    EXPECT_EQ(copyState(copy), state);
    EXPECT_EQ(vaultsWithUid(o.uid), 1u);
    EXPECT_EQ(claimMarkers(), 0u);
    expectNoStagingLeft();
}

TEST_F(OpaqueRecoverDbTest, AGenerationTheCopyLacksContentForIsRefusedAndTheCopyStays) {
    auto o = origin();
    const auto f = db::query::fs::File::getFileByPath(o.id, "/op-alpha/op-big.bin");
    const auto bigId = vh::mirror::opaque::chain::contentId(hexOf(crypto::util::b64_decode(f->encryption_iv)));
    becomeAnotherNode(o);
    // The copy lost one object while its owner still published to it (only the owner's deletion could do that).
    (void)opq::applyDeletion(o.host.copy.vault_id, selfCore.node_id, {bigId});
    (void)keepOnHost(o);
    const auto copy = o.host.copy.vault_id;
    const auto state = copyState(copy);
    std::string message;
    try {
        (void)claim(o, copy);
        ADD_FAILURE() << "a generation the copy can't restore in full is refused";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(oc::kGenerationIncomplete));
        message = e.what();
    }
    EXPECT_NE(message.find("1 file(s)"), std::string::npos) << message;
    EXPECT_NE(message.find("/op-alpha/op-big.bin"), std::string::npos) << message;
    const auto dry = claim(o, copy, {.dry_run = true});
    EXPECT_EQ(dry.report.at("opaque").at("missing").at("count"), 1);
    EXPECT_EQ(dry.report.at("opaque").at("missing").at("paths").at(0), "/op-alpha/op-big.bin");
    // A held file gone from disk behind the store's back: damaged, refused the same way.
    std::filesystem::remove(opq::manifestPath(opq::record(copy), 2));
    EXPECT_EQ(codeOf([&] { (void)claim(o, copy); }), std::string(oc::kManifestDamaged));
    EXPECT_EQ(vaultsWithUid(o.uid), 1u);
    EXPECT_FALSE(db::query::vault::Vault::vaultExists(o.name, superUser->id));
    EXPECT_NE(copyState(copy), state) << "only the file this test removed";
    EXPECT_EQ(claimMarkers(), 0u);
    expectNoStagingLeft();
}

TEST_F(OpaqueRecoverDbTest, OnlyASuperAdminPersonClaimsAndNothingCrossesAClaim) {
    auto o = origin();
    becomeAnotherNode(o);
    (void)keepOnHost(o);
    const auto copy = o.host.copy.vault_id;
    const auto state = copyState(copy);

    // An admin who is not a super admin.
    const auto admin = test::identities::createUser("op_claim_admin_" + opTag(), db::query::rbac::role::Admin::get("admin"));
    ops::vault_recover::Request req;
    req.kit = &o.kit;
    req.opaque = ops::vault_recover::Request::Opaque{.held = copy};
    EXPECT_EQ(codeOf([&] { (void)ops::vault_recover::recover(admin, req, keys::Channel::Cli); }), "denied");
    // Never an agent: not on the agent channel, and not as a super admin's agent call.
    EXPECT_NE(codeOf([&] { (void)ops::vault_recover::recover(superUser, req, keys::Channel::Agent); }), "ok");
    {
        const auth::stepup::Scope agent(auth::stepup::Channel::Agent);
        EXPECT_NE(codeOf([&] { (void)ops::vault_recover::recover(superUser, req, keys::Channel::Cli); }), "ok");
    }
    // Two copies named at once.
    EXPECT_TRUE(codeOf([&] { (void)recoverFrom(o.kit, {.link = o.host.link.link_uid, .held = copy}); })
                    .starts_with("invalid"));
    EXPECT_EQ(copyState(copy), state);

    // A dump running refuses the claim (opaque_vault_busy): the claim asked from inside the dump's sink.
    std::string duringDump;
    (void)opq::dump(copy, {.begin = [&](uint64_t) { duringDump = codeOf([&] { (void)claim(o, copy); }); },
                           .write = [](std::span<const uint8_t>) {}});
    EXPECT_EQ(duringDump, std::string(opq::kBusy));

    // While a claim runs, the operator's removal and a dump are refused (they never wait behind it), and the claim
    // then completes.
    std::string removeDuring, dumpDuring;
    oc::setClaimFaultForTesting([&](const std::string_view point) {
        if (point != "after_staging") return;
        removeDuring = codeOf([&] { (void)opq::remove(copy); });
        dumpDuring = codeOf([&] {
            (void)opq::dump(copy, {.begin = [](uint64_t) {}, .write = [](std::span<const uint8_t>) {}});
        });
    });
    const auto r = claim(o, copy);
    oc::setClaimFaultForTesting({});
    EXPECT_EQ(removeDuring, std::string(opq::kBusy));
    EXPECT_EQ(dumpDuring, std::string(opq::kBusy));
    ASSERT_TRUE(r.written);
    expectMatches(o, *r.vault_id);
}

// The rule that matters most: a claim that fails at any point before its commit leaves the kept copy exactly as it was
// (rows, held files, its host row), nothing placed or staged behind, and a retry succeeds.
TEST_F(OpaqueRecoverDbTest, EachFailurePointLeavesTheCopyAsItWasAndARetrySucceeds) {
    auto o = origin();
    becomeAnotherNode(o);
    const auto row = keepOnHost(o);
    const auto copy = o.host.copy.vault_id;
    const auto state = copyState(copy);
    const auto entries = backingEntries();
    for (const auto* point : {"after_staging", "after_rename", "database"}) {
        SCOPED_TRACE(point);
        std::vector<std::string> seen;
        oc::setClaimFaultForTesting([&](const std::string_view p) {
            seen.emplace_back(p);
            if (p == point) throw std::runtime_error(std::string("the daemon stopped ") + point);
        });
        EXPECT_THROW((void)claim(o, copy), std::runtime_error);
        oc::setClaimFaultForTesting({});
        EXPECT_EQ(seen.back(), point);
        EXPECT_EQ(copyState(copy), state) << "the copy exactly as it was";
        EXPECT_TRUE(vh::vault::opaque::isOpaque(copy));
        EXPECT_EQ(L::byId(row->id)->state, "ended");
        EXPECT_EQ(L::byId(row->id)->vault_id, copy);
        EXPECT_EQ(vaultsWithUid(o.uid), 1u) << "the copy alone holds the uid";
        EXPECT_FALSE(db::query::vault::Vault::vaultExists(o.name, superUser->id));
        EXPECT_EQ(backingEntries(), entries) << "no tree placed, no marker, no staging left";
    }
    const auto r = claim(o, copy);
    ASSERT_TRUE(r.written) << r.report.dump(2);
    expectMatches(o, *r.vault_id);
    EXPECT_THROW((void)opq::record(copy), ops::NotFound);
    EXPECT_EQ(L::byId(row->id)->state, "removed");
}

// A stop between the commit and the cleanup leaves a complete vault and the copy's directory with the claim's marker:
// the next sweep (start-up, or any recovery's staging) removes the directory. A marker whose claim never committed
// keeps the copy and removes the tree it had placed.
TEST_F(OpaqueRecoverDbTest, AClaimInterruptedAfterItsCommitIsSettledByTheNextSweep) {
    auto o = origin();
    becomeAnotherNode(o);
    const auto row = keepOnHost(o);
    const auto copy = o.host.copy.vault_id;
    const auto dir = opq::vaultDirectory(opq::record(copy));
    oc::setClaimFaultForTesting([](const std::string_view p) {
        if (p == "after_commit") throw std::runtime_error("the daemon stopped after the commit");
    });
    EXPECT_THROW((void)claim(o, copy), std::runtime_error);
    oc::setClaimFaultForTesting({});
    const auto restored = db::query::vault::Vault::getVault(o.name, superUser->id);
    ASSERT_TRUE(restored) << "committed: the vault exists";
    EXPECT_THROW((void)opq::record(copy), ops::NotFound) << "the copy's rows went in that commit";
    EXPECT_EQ(L::byId(row->id)->state, "removed");
    EXPECT_TRUE(std::filesystem::exists(dir)) << "its directory waits for the sweep";
    EXPECT_EQ(claimMarkers(), 1u);
    EXPECT_EQ(oc::sweepClaims(), 1u);
    EXPECT_FALSE(std::filesystem::exists(dir));
    EXPECT_EQ(claimMarkers(), 0u);
    EXPECT_FALSE(vh::vault::opaque::isOpaque(copy));
    (void)runtime::Deps::get().storageManager->reinstateVault(restored->id);
    expectMatches(o, restored->id);

    // A marker whose claim never committed (a stop after the tree was placed): the tree goes, a copy stays.
    const auto pcopy = opq::create({.display_name = "Copy " + opTag(), .vault_uid = vl::keykit::newUid(),
                                    .owner = {.node_id = selfCore.node_id, .key_fingerprint = std::string(64, 'a')},
                                    .retention = 5})
                           .vault_id;
    opq::close(pcopy);
    const auto pstate = copyState(pcopy);
    const auto alias = opq::record(pcopy).backing_alias;
    const std::string mount = "opclaimtree" + opTag();
    std::filesystem::create_directories(vh::paths::getBackingPath() / mount / "x");
    (void)oc::ClaimMarker::write(pcopy, alias, 999'998, mount);
    EXPECT_EQ(oc::sweepClaims(), 1u);
    EXPECT_FALSE(std::filesystem::exists(vh::paths::getBackingPath() / mount));
    EXPECT_EQ(copyState(pcopy), pstate);
    EXPECT_EQ(claimMarkers(), 0u);
}

TEST_F(OpaqueRecoverDbTest, TheCliClaimsAKeptCopyAndSaysThisServerHoldsItsKeys) {
    namespace shell = vh::protocols::shell;
    auto o = origin();
    becomeAnotherNode(o);
    (void)keepOnHost(o);
    const auto copy = o.host.copy.vault_id;
    const json bundle{{"type", std::string(shell::client_input::kBundleType)}, {"kit", o.kit.dump()}};
    const auto run = [&](std::vector<std::pair<std::string, std::optional<std::string>>> options) {
        shell::CommandCall call;
        call.name = "recover";
        call.user = superUser;
        call.input = bundle.dump();
        for (auto& [k, v] : options) call.options.push_back({k, v});
        return shell::commands::vault::handle_vault_recover(call);
    };
    const auto bad = run({{"from-held", "twelve"}});
    EXPECT_NE(bad.exit_code, 0);
    EXPECT_NE(bad.stderr_text.find("--from-held is the opaque vault's number"), std::string::npos) << bad.stderr_text;
    const auto both = run({{"from-held", std::to_string(copy)}, {"from-copy", "7"}});
    EXPECT_NE(both.exit_code, 0);

    const auto d = run({{"from-held", std::to_string(copy)}, {"dry-run", std::nullopt}});
    EXPECT_EQ(d.exit_code, 0) << d.stderr_text;
    EXPECT_NE(d.stdout_text.find("Dry run: vault"), std::string::npos) << d.stdout_text;
    EXPECT_NE(d.stdout_text.find("source: the opaque copy held here (opaque vault " + std::to_string(copy) + ")"),
              std::string::npos)
        << d.stdout_text;

    const auto r = run({{"from-held", std::to_string(copy)}});
    EXPECT_EQ(r.exit_code, 0) << r.stderr_text;
    EXPECT_NE(r.stdout_text.find("restored from its opaque copy"), std::string::npos) << r.stdout_text;
    EXPECT_NE(r.stdout_text.find("is no longer held as an opaque copy"), std::string::npos) << r.stdout_text;
    EXPECT_NE(r.stdout_text.find("This server now holds the vault's keys: you gave them to it with this claim."),
              std::string::npos)
        << r.stdout_text;
    const auto restored = db::query::vault::Vault::getVault(o.name, superUser->id);
    ASSERT_TRUE(restored);
    expectMatches(o, restored->id);
}

// ====================================================================== orphaned copies, claimed over the link (#554)

// An orphan (its link ended, the copy kept closed on the holder) is listed only to a linked server the holder lets
// share vaults with it, and only as facts; a kit alone can't prove the key, so nothing is asked; with the vault's key
// export the claimant proves it, the copy is served for the claim and the vault comes back on the claimant (another
// node: canonical) by content and tree, freshness unverified; the holder's copy stays exactly as it was.
TEST_F(OpaqueRecoverDbTest, AnOrphanIsListedToAServerAllowedToShareAndClaimedOverTheLinkByContentAndTree) {
    auto o = origin();
    const auto exported = exportOf(o);
    const auto copy = o.host.copy.vault_id;
    ASSERT_TRUE(opq::claimVerifier(copy)) << "the verifier arrived with the first delivery";
    opq::close(copy);   // the link ended; the holder keeps the ciphertext
    const auto before = copyState(copy);
    becomeAnotherNode(o);
    const auto holder = std::to_string(o.host.peer.id);

    claimant = claimantRow(false);
    EXPECT_EQ(codeOf([&] { (void)ops::opaque_mirrors::orphans(superUser, holder); }), "opaque_orphans_not_shared");
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, orphanOf(o), {.exported = &exported}); }),
              "opaque_orphans_not_shared");

    claimant = claimantRow(true);
    const auto list = ops::opaque_mirrors::orphans(superUser, holder);
    const auto it = std::ranges::find(list, copy, &vh::mirror::opaque::orphans::Orphan::copy);
    ASSERT_NE(it, list.end());
    EXPECT_TRUE(it->claimable);
    EXPECT_EQ(it->display_name, o.host.link.display_name);
    EXPECT_EQ(it->generations, 2u);
    EXPECT_EQ(it->objects, opq::objects(copy).size());
    EXPECT_EQ(it->owner_node_id, selfCore.node_id);
    EXPECT_TRUE(it->kit_claimable) << "the copy holds claim envelopes (the vault has a recovery recipient)";
    // Facts only: no uid, hash or fingerprint (#554 retention added discard_at, a date or null).
    EXPECT_EQ(vh::mirror::opaque::orphans::toJson(*it).size(), 9u) << "facts only: no uid, hash or fingerprint";

    const auto mark = sentCount();

    const auto dry = recoverFrom(o.kit, orphanOf(o), {.exported = &exported, .dry_run = true});
    EXPECT_FALSE(dry.written);
    EXPECT_EQ(dry.report.at("opaque").at("source"), "orphan");
    EXPECT_EQ(dry.report.at("opaque").at("orphan").at("copy"), copy);
    EXPECT_FALSE(vh::mirror::opaque::orphans::claimedOverTheLink(copy)) << "the claim ended with the dry run";
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);

    const auto r = recoverFrom(o.kit, orphanOf(o), {.exported = &exported});
    ASSERT_TRUE(r.written) << r.report.dump(2);
    EXPECT_EQ(r.mode, "canonical") << r.report.dump(2);
    EXPECT_EQ(r.report.at("freshness"), "unverified");
    EXPECT_EQ(r.report.at("opaque").at("orphan").at("peer_id"), o.host.peer.id);
    expectMatches(o, *r.vault_id);
    expectNoStagingLeft();
    EXPECT_EQ(copyState(copy), before) << "the holder's copy stays an orphan, unchanged";
    EXPECT_TRUE(vh::mirror::opaque::orphans::isOrphan(copy));
    EXPECT_FALSE(vh::mirror::opaque::orphans::claimedOverTheLink(copy)) << "the claim was ended there";
    // The claim's reads were GETs and listings only, and the tokens crossed once per presentation.
    for (const auto& m : sentSince(mark)) {
        EXPECT_FALSE(m.starts_with("PUT ")) << m.substr(0, 120);
        EXPECT_FALSE(m.starts_with(std::string(wire::kDelete))) << m.substr(0, 120);
        EXPECT_FALSE(m.starts_with(std::string(wire::kRetention))) << m.substr(0, 120);
    }
    test::contract_models::Checker c;
    c.check(ops::vault_recover::toJson(r), "VaultRecoverResult", "vault.recover (orphan)");
    c.check(ops::vault_recover::toJson(dry), "VaultRecoverResult", "vault.recover (orphan, dry run)");
    EXPECT_TRUE(c.problems().empty()) << ::testing::PrintToString(c.problems());
}

// A key that is not the vault's is refused and nothing of the copy is released; wrong attempts are bounded per copy and
// per linked server, then refused without comparing until the cool-down has passed (injected clock).
TEST_F(OpaqueRecoverDbTest, AWrongKeyReleasesNothingAndWrongAttemptsCoolDownPerCopyAndPerServer) {
    auto o = origin();
    auto other = origin();
    const auto wrong = exportOf(other);   // another vault's key
    const auto right = tokenOf(o);
    opq::close(o.host.copy.vault_id);
    opq::close(other.host.copy.vault_id);
    claimant = claimantRow(true);
    auto now = std::make_shared<std::time_t>(50'000);
    vh::mirror::opaque::orphans::setClockForTesting([now] { return *now; });
    vh::mirror::opaque::orphans::setLimitsForTesting(
        {.per_copy = 2, .per_peer = 3, .window = std::chrono::seconds(3600), .cool_down = std::chrono::seconds(900),
         .idle = std::chrono::seconds(600)});

    const auto mark = sentCount();
    ops::vault_recover::Request req{.exported = &wrong};
    req.opaque = orphanOf(o);
    EXPECT_EQ(codeOf([&] { (void)ops::vault_recover::recover(superUser, req, keys::Channel::Cli); }),
              "opaque_claim_refused");
    for (const auto& m : sentSince(mark)) {
        EXPECT_FALSE(m.starts_with("GET ")) << "nothing released: " << m.substr(0, 120);
        EXPECT_FALSE(m.starts_with(std::string(wire::kObjects))) << m.substr(0, 120);
        EXPECT_FALSE(m.starts_with(std::string(wire::kGenerations))) << m.substr(0, 120);
    }
    const auto present = [&](const uint32_t copy, const std::string& token) {
        return codeOf([&] {
            (void)vh::mirror::opaque::orphans::claimReceived(*claimant, {{"copy", copy}, {"tokens", {token}}});
        });
    };
    const auto bogus = std::string(64, 'e');
    EXPECT_EQ(present(o.host.copy.vault_id, bogus), "opaque_claim_refused") << "the second wrong one for that copy";
    EXPECT_EQ(present(o.host.copy.vault_id, right), "opaque_claim_cooling_down") << "refused without comparing";
    *now += 899;
    EXPECT_EQ(present(o.host.copy.vault_id, right), "opaque_claim_cooling_down");
    *now += 2;
    EXPECT_EQ(present(o.host.copy.vault_id, right), "ok") << "the cool-down passed: the right key is taken";

    // Per server: its third wrong presentation within the window (over any copy) cools every copy down for it.
    EXPECT_EQ(present(other.host.copy.vault_id, bogus), "opaque_claim_refused") << "the server's third wrong one";
    EXPECT_EQ(present(other.host.copy.vault_id, tokenOf(other)), "opaque_claim_cooling_down")
        << "every copy cools down for that server, the right key included";
}

// A granted claim reads that one copy, read-only, until it ends or idles out; meanwhile the copy is not an orphan (not
// listed, not claimable by another server, not claimable in place).
TEST_F(OpaqueRecoverDbTest, AClaimReadsOnlyItsCopyReadOnlyUntilItEndsOrIdlesOut) {
    auto o = origin();
    auto other = origin();   // another orphan, not this claim's
    const auto copy = o.host.copy.vault_id;
    opq::close(copy);
    opq::close(other.host.copy.vault_id);
    claimant = claimantRow(true);
    auto now = std::make_shared<std::time_t>(60'000);
    vh::mirror::opaque::orphans::setClockForTesting([now] { return *now; });
    const auto hostUid = hostUidOf.at(o.host.peer.id);
    const auto granted = vh::mirror::opaque::orphans::claimReceived(*claimant, {{"copy", copy}, {"tokens", {tokenOf(o)}}});
    EXPECT_EQ(granted.at("vault_uid"), hostUid);
    const auto claimUid = granted.at("claim").get<std::string>();

    EXPECT_FALSE(vh::mirror::opaque::orphans::isOrphan(copy));
    const auto listed = vh::mirror::opaque::orphans::list();
    EXPECT_EQ(std::ranges::find(listed, copy, &vh::mirror::opaque::orphans::Orphan::copy), listed.end())
        << "a copy being claimed is not listed";
    const auto another = claimantRow(true);
    EXPECT_EQ(codeOf([&] {
                  (void)vh::mirror::opaque::orphans::claimReceived(another, {{"copy", copy}, {"tokens", {tokenOf(o)}}});
              }),
              "opaque_copy_being_claimed");
    EXPECT_EQ(codeOf([&] { oc::requireClaimable(copy); }), std::string(opq::kBusy)) << "no claim in place meanwhile";

    // Reads: the listings and the lane's GET; never a write, a deletion, a retention or a verifier.
    const json uid{{"vault_uid", hostUid}};
    EXPECT_FALSE(vh::mirror::opaque::objectsReceived(*claimant, uid).at("objects").empty());
    EXPECT_EQ(vh::mirror::opaque::generationsReceived(*claimant, uid).at("generations").size(), 2u);
    const auto firstId = vl::keykit::toBase32(opq::objects(copy).front().id);
    EXPECT_EQ(codeOf([&] { (void)vh::mirror::opaque::deleteReceived(*claimant, {{"vault_uid", hostUid}, {"ids", {firstId}}}); }),
              "not_found");
    EXPECT_EQ(codeOf([&] { (void)vh::mirror::opaque::retentionReceived(*claimant, {{"vault_uid", hostUid}, {"retention", 2}}); }),
              "not_found");
    EXPECT_EQ(codeOf([&] {
                  (void)vh::mirror::opaque::verifierReceived(
                      *claimant, {{"vault_uid", hostUid},
                                  {"verifier", std::string(64, 'a')},
                                  {"holder_key_fingerprint", vh::mirror::opaque::ownFingerprint()}});
              }),
              "not_found");
    {
        HandlerTransport t(vh::peer::Principal{.peer_id = claimant->id, .node_id = claimant->node_id,
                                               .name = claimant->name, .spki_hex = claimant->spki_sha256});
        const auto genAddr = lane::generationAddress(*vl::keykit::fromBase32(hostUid), 2);
        std::string body;
        const auto got = lane::get(t, genAddr, {}, [&](const std::span<const uint8_t> b) { body.append(b.begin(), b.end()); });
        EXPECT_EQ(got.outcome, lane::Outcome::Complete);
        EXPECT_FALSE(body.empty());
        const std::string bytes = "not allowed";
        std::size_t at = 0;
        const auto put = lane::putObject(
            t, *vl::keykit::fromBase32(hostUid),
            {.id = vl::keykit::newUid(), .seq = 1, .size = bytes.size(), .hash = std::string(64, '0')},
            [&](const std::span<uint8_t> out) {
                const auto n = std::min(out.size(), bytes.size() - at);
                std::copy_n(bytes.data() + at, n, out.data());
                at += n;
                return n;
            });
        EXPECT_EQ(put.outcome, lane::Outcome::Refused) << "a claim never writes";
        EXPECT_EQ(put.code, lane::kNotFound);
    }
    // Another copy is not this claim's.
    EXPECT_EQ(codeOf([&] {
                  (void)vh::mirror::opaque::objectsReceived(*claimant, {{"vault_uid", hostUidOf.at(other.host.peer.id)}});
              }),
              "not_found");

    // Idle past the limit: the claim is over and the copy an orphan again.
    *now += static_cast<std::time_t>(vh::mirror::opaque::orphans::limits().idle.count());
    EXPECT_FALSE(vh::mirror::opaque::orphans::claimReader(claimant->id, *vl::keykit::fromBase32(hostUid)));
    EXPECT_TRUE(vh::mirror::opaque::orphans::isOrphan(copy));
    EXPECT_EQ(vh::mirror::opaque::orphans::claimEndReceived(*claimant, {{"claim", claimUid}}).at("state"), "unknown");
    // Granted again and ended by the claimant.
    const auto again = vh::mirror::opaque::orphans::claimReceived(*claimant, {{"copy", copy}, {"tokens", {tokenOf(o)}}});
    EXPECT_EQ(vh::mirror::opaque::orphans::claimEndReceived(*claimant, {{"claim", again.at("claim")}}).at("state"),
              "ended");
    EXPECT_TRUE(vh::mirror::opaque::orphans::isOrphan(copy));
    capture->add("-");
}

// A copy published before verifiers (none recorded) is listed as not claimable and refused with the two routes left; a
// copy whose link has not ended is no orphan at all.
TEST_F(OpaqueRecoverDbTest, ACopyWithoutAVerifierOrStillLinkedCanNotBeClaimedOverTheLink) {
    auto o = origin();
    const auto copy = o.host.copy.vault_id;
    claimant = claimantRow(true);
    EXPECT_EQ(codeOf([&] {
                  (void)vh::mirror::opaque::orphans::claimReceived(*claimant, {{"copy", copy}, {"tokens", {tokenOf(o)}}});
              }),
              "not_found")
        << "still linked (open): no orphan";
    opq::close(copy);
    sql("UPDATE opaque_vault SET claim_verifier = NULL, claim_holder_fingerprint = NULL WHERE vault_id = " +
        std::to_string(copy));
    const auto list = vh::mirror::opaque::orphans::list();
    const auto it = std::ranges::find(list, copy, &vh::mirror::opaque::orphans::Orphan::copy);
    ASSERT_NE(it, list.end());
    EXPECT_FALSE(it->claimable);
    try {
        (void)vh::mirror::opaque::orphans::claimReceived(*claimant, {{"copy", copy}, {"tokens", {tokenOf(o)}}});
        ADD_FAILURE() << "claimed without a verifier";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, vh::mirror::opaque::orphans::kUnverifiable);
        EXPECT_NE(std::string(e.what()).find("--from-held"), std::string::npos) << e.what();
        EXPECT_NE(std::string(e.what()).find("vh vault opaque dump"), std::string::npos) << e.what();
    }
    // A malformed presentation is refused at the choke point.
    EXPECT_EQ(codeOf([&] {
                  (void)vh::mirror::opaque::orphans::claimReceived(*claimant, {{"copy", copy}, {"tokens", json::array()}});
              }).rfind("invalid", 0),
              0u);
    capture->add("-");
}

// ======================================================= a recovery kit alone claims over the link (#554, spec 03 §5.10)

// The holder hands the copy's claim envelopes (and nothing else) before any proof; the kit opens the one addressed to
// its seed, presents the token, and the vault comes back on the claimant canonically by content and tree; the
// holder's copy stays as it was.
TEST_F(OpaqueRecoverDbTest, AKitAloneClaimsAnOrphanFromItsClaimEnvelopeByContentAndTree) {
    auto o = origin();
    const auto copy = o.host.copy.vault_id;
    EXPECT_EQ(opq::claimEnvelopes(copy).size(), 1u) << "one recovery recipient: one claim envelope";
    opq::close(copy);
    const auto before = copyState(copy);
    becomeAnotherNode(o);
    claimant = claimantRow(true);
    const auto list = vh::mirror::opaque::orphans::list();
    const auto it = std::ranges::find(list, copy, &vh::mirror::opaque::orphans::Orphan::copy);
    ASSERT_NE(it, list.end());
    EXPECT_TRUE(it->kit_claimable);

    const auto mark = sentCount();
    const auto r = recoverFrom(o.kit, orphanOf(o));
    ASSERT_TRUE(r.written) << r.report.dump(2);
    EXPECT_EQ(r.mode, "canonical") << r.report.dump(2);
    EXPECT_EQ(r.report.at("opaque").at("source"), "orphan");
    expectMatches(o, *r.vault_id);
    expectNoStagingLeft();
    EXPECT_EQ(copyState(copy), before) << "the holder's copy stays an orphan, unchanged";
    EXPECT_FALSE(vh::mirror::opaque::orphans::claimedOverTheLink(copy));
    const auto sent = sentSince(mark);
    ASSERT_GE(sent.size(), 3u);
    EXPECT_TRUE(sent[0].starts_with(std::string(wire::kClaimEnvelopes) + " ")) << "the envelopes first: " << sent[0];
    EXPECT_TRUE(sent[1].starts_with(std::string(wire::kOrphans) + " ")) << "the key they are bound to: " << sent[1];
    EXPECT_TRUE(sent[2].starts_with(std::string(wire::kClaim) + " ")) << "then one presentation: " << sent[2];
    EXPECT_EQ(std::ranges::count_if(sent, [](const std::string& m) {
                  return m.starts_with(std::string(wire::kClaimEnvelopes) + " ");
              }),
              1);
}

// A kit none of the envelopes is addressed to is refused before anything is presented: the holder released the
// envelopes and its orphan listing (the key they are bound to) and nothing else (no claim, no byte of the copy), and no
// wrong attempt was charged.
TEST_F(OpaqueRecoverDbTest, AWrongKitIsRefusedAndNothingButTheClaimEnvelopesWasReleased) {
    auto o = origin();
    auto other = origin();   // another vault, its kit a recipient of that vault only
    const auto copy = o.host.copy.vault_id;
    opq::close(copy);
    becomeAnotherNode(o);
    claimant = claimantRow(true);
    auto parsed = vl::keykit::parseKit(o.kit);
    const auto wrongKit = vl::keykit::toJson(vl::keykit::Kit{vl::keykit::RecoverySeed::generate(), parsed.vaults});

    const auto mark = sentCount();
    try {
        (void)recoverFrom(wrongKit, orphanOf(o));
        ADD_FAILURE() << "a wrong kit claimed";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "opaque_claim_kit_mismatch");
        EXPECT_NE(std::string(e.what()).find("--export"), std::string::npos) << e.what();
    }
    const auto sent = sentSince(mark);
    ASSERT_EQ(sent.size(), 2u) << ::testing::PrintToString(sent);
    EXPECT_TRUE(sent[0].starts_with(std::string(wire::kClaimEnvelopes) + " ")) << sent[0];
    EXPECT_TRUE(sent[1].starts_with(std::string(wire::kOrphans) + " ")) << "the key the envelopes are bound to";
    EXPECT_FALSE(vh::mirror::opaque::orphans::claimedOverTheLink(copy));
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    EXPECT_TRUE(vh::mirror::opaque::orphans::isOrphan(copy));
    // Another vault's kit (its seed a recipient of another vault only) is refused alike.
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(other.kit, orphanOf(o)); }), "opaque_claim_kit_mismatch");
    // Nothing was presented, so nothing was charged: the right kit claims at once.
    vh::mirror::opaque::orphans::setLimitsForTesting({.per_copy = 1, .per_peer = 1});
    const auto r = recoverFrom(o.kit, orphanOf(o));
    EXPECT_TRUE(r.written) << r.report.dump(2);
}

// #554, the proof bound to the holder (spec 03 §5.9): a token a claimant derived for another server holding a copy of
// the same vault (here: bound to that server's key) proves nothing at this one, so a holder can't relay what it was
// given to another holder; the token bound to this holder is taken.
TEST_F(OpaqueRecoverDbTest, ATokenDerivedForAnotherHolderIsRefusedByThisOne) {
    auto o = origin();
    const auto copy = o.host.copy.vault_id;
    opq::close(copy);
    claimant = claimantRow(true);
    const auto present = [&](const std::string& token) {
        return codeOf([&] {
            (void)vh::mirror::opaque::orphans::claimReceived(*claimant, {{"copy", copy}, {"tokens", {token}}});
        });
    };
    const auto otherHolder = vh::mirror::opaque::fingerprintOf(vh::peer::Key32{0x31});
    ASSERT_NE(otherHolder, opq::claimHolderFingerprint(copy).value_or(""));
    EXPECT_EQ(present(tokenOf(o, otherHolder)), "opaque_claim_refused") << "another holder's token (a relay)";
    EXPECT_FALSE(vh::mirror::opaque::orphans::claimedOverTheLink(copy));
    EXPECT_EQ(present(tokenOf(o)), "ok") << "the same vault and version, bound to this holder";
}

// An envelope another holder was given, handed out by this one as its own, does not open for the claimant: it opens
// envelopes only with the fingerprint this holder's listing states and the claimant pinned for it, and the wrap
// authenticates the fingerprint it was made with. Refused before anything is presented.
TEST_F(OpaqueRecoverDbTest, AClaimEnvelopeCopiedFromAnotherHolderDoesNotOpenAndNothingIsPresented) {
    namespace claim = vh::mirror::opaque::claim;
    auto o = origin();
    const auto copy = o.host.copy.vault_id;
    const auto current = engineOf(o.id)->encryptionManager->currentKey();
    const auto otherHolder = *claim::fingerprintBytes(vh::mirror::opaque::fingerprintOf(vh::peer::Key32{0x31}));
    const auto token = claim::derive(current.key->bytes(), o.uid, current.version, otherHolder);
    const auto seed = vl::keykit::parseKit(o.kit).seed.x25519PublicKey();
    const auto forOther = claim::wrapToken(token, o.uid, current.version, otherHolder, seed);
    sql("DELETE FROM opaque_claim_envelope WHERE vault_id = " + std::to_string(copy));
    sql("INSERT INTO opaque_claim_envelope (vault_id, position, envelope) VALUES (" + std::to_string(copy) +
        ", 0, decode('" + claim::envelopeHex(forOther) + "', 'hex'))");
    opq::close(copy);
    claimant = claimantRow(true);

    const auto mark = sentCount();
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, orphanOf(o)); }), "opaque_claim_kit_mismatch");
    for (const auto& m : sentSince(mark)) {
        EXPECT_FALSE(m.starts_with(std::string(wire::kClaim) + " ")) << "nothing presented: " << m.substr(0, 120);
        EXPECT_FALSE(m.starts_with("GET ")) << m.substr(0, 120);
    }
    EXPECT_TRUE(vh::mirror::opaque::orphans::isOrphan(copy));
}

// A copy whose proof is bound to a key this server has not pinned for the holder is refused before anything is
// presented (no wrong attempt charged; the holder released its listing, nothing else): with a key export and with a
// kit alone. With the key pinned the same claim succeeds at once.
TEST_F(OpaqueRecoverDbTest, ABoundKeyThisServerHasNotPinnedForTheHolderIsRefusedBeforeAnythingIsPresented) {
    auto o = origin();
    const auto exported = exportOf(o);
    const auto copy = o.host.copy.vault_id;
    const auto pinned = db::query::peer::Peers::byId(o.host.peer.id)->attest_public_keys;
    opq::close(copy);
    becomeAnotherNode(o);
    claimant = claimantRow(true);
    pinKeys(o.host.peer.id, {vh::peer::Key32{0x17}});   // this server pins another key of the holder only

    for (const auto* with : {"export", "kit"}) {
        const auto mark = sentCount();
        try {
            if (std::string(with) == "export") (void)recoverFrom(o.kit, orphanOf(o), {.exported = &exported});
            else (void)recoverFrom(o.kit, orphanOf(o));
            ADD_FAILURE() << with << ": claimed with a bound key this server has not pinned";
        } catch (const ops::Refused& e) {
            EXPECT_EQ(e.code, vh::mirror::opaque::orphans::kKeyUnpinned) << with;
            EXPECT_NE(std::string(e.what()).find("has not pinned for that server"), std::string::npos) << e.what();
        }
        // The holder's listing (and, for a kit, the envelopes); never a claim.
        const auto sent = sentSince(mark);
        EXPECT_EQ(std::ranges::count_if(sent, [](const std::string& m) {
                      return m.starts_with(std::string(wire::kOrphans) + " ");
                  }),
                  1)
            << with;
        for (const auto& m : sent) {
            EXPECT_FALSE(m.starts_with(std::string(wire::kClaim) + " ")) << with << ": " << m.substr(0, 120);
            EXPECT_FALSE(m.starts_with("GET ")) << with << ": " << m.substr(0, 120);
        }
    }
    EXPECT_TRUE(vh::mirror::opaque::orphans::isOrphan(copy));

    pinKeys(o.host.peer.id, pinned);
    vh::mirror::opaque::orphans::setLimitsForTesting({.per_copy = 1, .per_peer = 1});
    const auto r = recoverFrom(o.kit, orphanOf(o), {.exported = &exported});
    EXPECT_TRUE(r.written) << r.report.dump(2);
}

// A copy with a verifier but no claim envelope (published by a server without kit claims) keeps refusing a kit alone,
// saying a key export still works, and the export does; a holder without kit claims is refused before it is asked.
TEST_F(OpaqueRecoverDbTest, ACopyWithoutClaimEnvelopesRefusesAKitAloneAndAKeyExportStillClaimsIt) {
    auto o = origin();
    const auto exported = exportOf(o);
    const auto copy = o.host.copy.vault_id;
    sql("DELETE FROM opaque_claim_envelope WHERE vault_id = " + std::to_string(copy));
    opq::close(copy);
    becomeAnotherNode(o);
    claimant = claimantRow(true);
    const auto list = vh::mirror::opaque::orphans::list();
    const auto it = std::ranges::find(list, copy, &vh::mirror::opaque::orphans::Orphan::copy);
    ASSERT_NE(it, list.end());
    EXPECT_TRUE(it->claimable);
    EXPECT_FALSE(it->kit_claimable);

    auto mark = sentCount();
    try {
        (void)recoverFrom(o.kit, orphanOf(o));
        ADD_FAILURE() << "a kit alone claimed a copy without claim envelopes";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, vh::mirror::opaque::orphans::kKeyMissing);
        EXPECT_NE(std::string(e.what()).find("a key export of the vault still works"), std::string::npos) << e.what();
    }
    auto sent = sentSince(mark);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_TRUE(sent[0].starts_with(std::string(wire::kClaimEnvelopes) + " "));

    noKitFeature = true;
    mark = sentCount();
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, orphanOf(o)); }), vh::mirror::opaque::orphans::kKeyMissing);
    EXPECT_EQ(sentCount(), mark) << "a holder without kit claims is asked nothing";
    noKitFeature = false;

    const auto r = recoverFrom(o.kit, orphanOf(o), {.exported = &exported});
    ASSERT_TRUE(r.written) << r.report.dump(2);
    expectMatches(o, *r.vault_id);
}

// ============================================ keeping the holder as the claimant's copy (#554, mirror/opaque/Rebind.hpp)

// With --keep-copy the claim restores the vault and then re-binds the orphan to the claimant: the holder pins the
// claimant as the copy's owner, opens it, settles the old link's ended row (rebound) and links the new one; the
// claimant links it from the head it verified (its chain seeded, its replay record that head). A change then reaches
// the copy as one new generation whose objects are only the new ones: nothing the copy held is sent again.
TEST_F(OpaqueRecoverDbTest, AKeptCopyIsReboundToTheClaimantAndTheNextDeliverySendsOnlyWhatChanged) {
    namespace rb = vh::mirror::opaque::rebind;
    auto o = origin();
    const auto copy = o.host.copy.vault_id;
    const auto oldRow = endedHostRow(o);
    opq::close(copy);
    const auto headBefore = *opq::record(copy).head;
    const auto headHash = opq::generations(copy).back().hash;
    std::set<std::string> heldBefore;
    for (const auto& x : opq::objects(copy)) heldBefore.insert(vl::keykit::toBase32(x.id));
    becomeAnotherNode(o);
    sql("DELETE FROM opaque_link WHERE id = " + std::to_string(o.host.link.id));   // A's row: another server's
    claimant = keepClaimantRow();

    // The offer service's settle() runs on its own thread: while the recovery is finishing its intent it is left alone
    // (asked early, the holder would answer unknown, and that answer is final).
    auto settledEarly = std::make_shared<std::optional<std::size_t>>();
    rb::setFaultForTesting([settledEarly](const std::string_view at) {
        if (at == "before_rebind") *settledEarly = rb::settle();
    });
    const auto r = recoverFrom(o.kit, keepOf(o));
    rb::setFaultForTesting({});
    ASSERT_TRUE(r.written) << r.report.dump(2);
    EXPECT_EQ(settledEarly->value_or(99), 0u) << "the intent in flight was left alone";
    EXPECT_EQ(r.mode, "canonical");
    expectMatches(o, *r.vault_id);
    const auto kept = r.report.at("opaque").at("kept");
    ASSERT_EQ(kept.at("state"), "linked") << kept.dump();
    const auto linkUid = kept.at("link_uid").get<std::string>();
    expectConsistent(o, linkUid);

    // The holder: owned by the claimant, open, one linked row; the old link's row settled; no claim left.
    const auto rec = opq::record(copy);
    EXPECT_FALSE(rec.closed());
    EXPECT_EQ(rec.owner.node_id, claimant->node_id);
    EXPECT_EQ(rec.owner.key_fingerprint, vh::mirror::opaque::ownFingerprint());
    const auto old = L::byId(oldRow.id);
    EXPECT_EQ(old->state, "removed");
    EXPECT_EQ(old->reason.value_or(""), rb::kRebound);
    EXPECT_EQ(old->copy_outcome.value_or(""), "kept");
    EXPECT_FALSE(vh::mirror::opaque::orphans::isOrphan(copy));
    EXPECT_FALSE(vh::mirror::opaque::orphans::claimedOverTheLink(copy)) << "the claim ended with the re-bind";

    // The claimant: linked from the head it verified; its chain seeded there; nothing left to settle.
    const auto core = L::byUid(linkUid, "core");
    ASSERT_TRUE(core);
    EXPECT_EQ(core->vault_id, r.vault_id);
    EXPECT_EQ(core->owner_key_fingerprint, vh::mirror::opaque::ownFingerprint());
    const auto record = db::query::mirror::OpaqueLinkPublish::get(core->id);
    EXPECT_EQ(record.head_generation, headBefore);
    EXPECT_EQ(record.head_hash, headHash) << "the replay record starts from the head it verified";
    EXPECT_FALSE(record.reconciled);
    EXPECT_EQ(db::query::mirror::OpaqueChain::head(*r.vault_id), headBefore);
    EXPECT_FALSE(db::query::mirror::OpaqueRebinds::pending(o.uid, o.host.peer.id));
    EXPECT_EQ(rb::settle(), 0u) << "nothing to settle";

    // The next change: one generation, and only objects the copy never held.
    Origin restored = o;
    restored.id = *r.vault_id;
    keyBytes.emplace_back(engineOf(restored.id)->encryptionManager->currentKey().key->bytes().begin(),
                          engineOf(restored.id)->encryptionManager->currentKey().key->bytes().end());
    write(restored, "/op-two.txt", "OP-RECOVER-MARKER-TWO-C changed after the copy was kept");
    const auto mark = targetCount();
    const auto delivered = pub::publish(*core, 30'000);
    ASSERT_EQ(delivered.state.state, "current") << delivered.state.detail.value_or("");
    EXPECT_EQ(delivered.generations_sent, 1u);
    const auto puts = putObjectsSince(mark);
    EXPECT_GE(puts.size(), 1u);
    EXPECT_EQ(delivered.objects_sent, puts.size());
    for (const auto& id : puts) EXPECT_FALSE(heldBefore.contains(id)) << id << " was held already: sent again";
    EXPECT_LT(puts.size(), heldBefore.size()) << "not a full upload";
    EXPECT_EQ(opq::record(copy).head, headBefore + 1);
    EXPECT_EQ(db::query::mirror::OpaqueLinkPublish::get(core->id).head_generation, headBefore + 1);
    EXPECT_TRUE(opq::claimVerifier(copy)) << "the new owner sent its verifier";
    EXPECT_FALSE(opq::claimEnvelopes(copy).empty()) << "and its claim envelopes";
    // The copy restores what the claimant has now (its own recovery over the link would be a salvage here: same node).
    test::contract_models::Checker c;
    c.check(ops::vault_recover::toJson(r), "VaultRecoverResult", "vault.recover (orphan, kept)");
    EXPECT_TRUE(c.problems().empty()) << ::testing::PrintToString(c.problems());
}

// Refused before anything is written: a salvage (the vault re-keyed: the held objects are not under its keys), a
// generation other than the head, an open opaque row of the vault with that server here, a holder without the
// feature, and keeping anything but an orphan claimed over the link. The orphan stays exactly as it was.
TEST_F(OpaqueRecoverDbTest, KeepingACopyIsRefusedBeforeAnythingIsWrittenForASalvageAnOlderGenerationAnOpenRowOrAnOlderHolder) {
    namespace rb = vh::mirror::opaque::rebind;
    auto o = origin();
    const auto copy = o.host.copy.vault_id;
    opq::close(copy);
    const auto before = copyState(copy);
    loseVault(o);   // this node still: its own attestation proves no key, so the restore is a salvage
    const auto aRow = *L::byId(o.host.link.id);
    sql("DELETE FROM opaque_link WHERE id = " + std::to_string(o.host.link.id));
    claimant = keepClaimantRow();

    try {
        (void)recoverFrom(o.kit, keepOf(o));
        ADD_FAILURE() << "a salvage kept the copy";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, rb::kSalvage);
        EXPECT_NE(std::string(e.what()).find("afresh"), std::string::npos) << e.what();
    }
    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    auto older = keepOf(o);
    older.generation = 1;
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, older); }), rb::kNotHead);
    auto openRow = aRow;
    openRow.link_uid = crypto::id::toUuid(crypto::id::newObjectUid());
    openRow.state = "offered";
    const auto inserted = L::insert(openRow);
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, keepOf(o)); }), "opaque_already_held");
    sql("DELETE FROM opaque_link WHERE id = " + std::to_string(inserted.id));
    noKeepFeature = true;
    const auto mark = sentCount();
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, keepOf(o)); }), "opaque_not_supported");
    EXPECT_EQ(sentCount(), mark) << "a holder without it is asked nothing";
    noKeepFeature = false;
    EXPECT_EQ(codeOf([&] { (void)recoverFrom(o.kit, {.held = copy, .keep_copy = true}); }).rfind("invalid", 0), 0u);

    EXPECT_EQ(vaultsWithUid(o.uid), 0u);
    EXPECT_TRUE(db::query::mirror::OpaqueRebinds::all().empty());
    EXPECT_EQ(copyState(copy), before);
    EXPECT_TRUE(vh::mirror::opaque::orphans::isOrphan(copy));
}

// Each failure point of the re-bind leaves either the orphan as it was or a linked copy on both sides, never a copy
// bound to nobody or to two owners; what the claimant could not settle at once (no answer) is settled once the link is
// up, and a link uid the holder answered unknown for is never taken afterwards.
TEST_F(OpaqueRecoverDbTest, EachFailurePointOfTheReBindLeavesTheOrphanOrALinkedCopyAndIsSettled) {
    namespace rb = vh::mirror::opaque::rebind;
    const std::vector<std::string> points{"database",            "holder_database", "before_rebind",
                                          "holder_after_commit", "after_rebind",    "complete"};
    std::vector<Origin> origins;
    for (std::size_t i = 0; i < points.size(); ++i) origins.push_back(origin());
    for (auto& o : origins) {
        opq::close(o.host.copy.vault_id);
        sql("DELETE FROM opaque_link WHERE id = " + std::to_string(o.host.link.id));
    }
    for (std::size_t i = 0; i + 1 < origins.size(); ++i) loseVault(origins[i]);
    becomeAnotherNode(origins.back());
    claimant = keepClaimantRow();

    for (std::size_t i = 0; i < points.size(); ++i) {
        const auto& point = points[i];
        const auto& o = origins[i];
        SCOPED_TRACE(point);
        const auto copy = o.host.copy.vault_id;
        const auto before = copyState(copy);
        // The fault fires once; without an answer to be had afterwards for the points that model a crash here.
        const bool cutLink = point == "before_rebind" || point == "after_rebind" || point == "complete";
        auto fired = std::make_shared<bool>(false);
        rb::setFaultForTesting([point, fired, cutLink](const std::string_view at) {
            if (at != point || *fired) return;
            *fired = true;
            if (cutLink) *up = false;
            throw std::runtime_error("injected fault at " + std::string(at));
        });
        std::optional<ops::vault_recover::Result> r;
        std::string code = "ok";
        try {
            r = recoverFrom(o.kit, keepOf(o));
        } catch (const ops::Error& e) {
            code = e.what();
        } catch (const std::exception& e) {
            code = e.what();
        }
        rb::setFaultForTesting({});
        *up = true;
        EXPECT_TRUE(*fired);

        if (point == "database") {
            EXPECT_FALSE(r) << "rolled back with the vault";
            EXPECT_EQ(vaultsWithUid(o.uid), 0u);
            EXPECT_TRUE(db::query::mirror::OpaqueRebinds::all().empty());
            EXPECT_EQ(copyState(copy), before);
            // A retry succeeds.
            const auto again = recoverFrom(o.kit, keepOf(o));
            ASSERT_TRUE(again.written);
            const auto k = again.report.at("opaque").at("kept");
            EXPECT_EQ(k.at("state"), "linked");
            expectConsistent(o, k.at("link_uid").get<std::string>());
            continue;
        }
        ASSERT_TRUE(r) << code;
        ASSERT_TRUE(r->written);
        expectMatches(o, *r->vault_id);
        const auto k = r->report.at("opaque").at("kept");
        const auto linkUid = k.at("link_uid").get<std::string>();
        if (point == "holder_database") {
            EXPECT_EQ(k.at("state"), "not_kept") << k.dump();
            expectConsistent(o, linkUid);
            EXPECT_EQ(copyState(copy), before) << "the orphan exactly as it was";
            EXPECT_FALSE(db::query::mirror::OpaqueChain::head(*r->vault_id)) << "the seeded chain went";
            // Answered unknown: never taken afterwards.
            EXPECT_EQ(codeOf([&] {
                          (void)rb::rebindReceived(*claimant, {{"claim", crypto::id::toUuid(crypto::id::newObjectUid())},
                                                               {"link_uid", linkUid},
                                                               {"tokens", {std::string(64, 'a')}},
                                                               {"key_fingerprint", vh::mirror::opaque::ownFingerprint()},
                                                               {"retention", 5}});
                      }),
                      rb::kAbandoned);
        } else if (point == "holder_after_commit") {
            EXPECT_EQ(k.at("state"), "linked") << "the lost answer was asked for: " << k.dump();
            expectConsistent(o, linkUid);
        } else if (point == "before_rebind") {
            EXPECT_EQ(k.at("state"), "pending") << k.dump();
            expectConsistent(o, linkUid, true);
            EXPECT_EQ(rb::settle(), 1u) << "settled once the link is up";
            expectConsistent(o, linkUid);
            EXPECT_FALSE(L::byUid(linkUid, "core")) << "never asked: not taken";
            EXPECT_TRUE(opq::record(copy).closed());
        } else {   // after_rebind, complete: the holder took it, the claimant settles once it can ask
            EXPECT_EQ(k.at("state"), "pending") << k.dump();
            expectConsistent(o, linkUid, true);
            EXPECT_FALSE(opq::record(copy).closed()) << "the holder linked it";
            EXPECT_EQ(rb::settle(), 1u);
            expectConsistent(o, linkUid);
            ASSERT_TRUE(L::byUid(linkUid, "core"));
            EXPECT_EQ(L::byUid(linkUid, "core")->state, "linked");
        }
    }
    EXPECT_TRUE(db::query::mirror::OpaqueRebinds::all().empty());
}

// A re-bind left unsettled when the holder is unlinked is settled as not taken (the holder closes a linked copy of an
// unlinked server itself), its seeded chain gone with it.
TEST_F(OpaqueRecoverDbTest, AReBindLeftUnsettledIsAbandonedWhenTheHolderIsUnlinked) {
    namespace rb = vh::mirror::opaque::rebind;
    auto o = origin();
    opq::close(o.host.copy.vault_id);
    sql("DELETE FROM opaque_link WHERE id = " + std::to_string(o.host.link.id));
    becomeAnotherNode(o);
    claimant = keepClaimantRow();
    rb::setFaultForTesting([](const std::string_view at) {
        if (at != "before_rebind") return;
        *up = false;
        throw std::runtime_error("injected");
    });
    const auto r = recoverFrom(o.kit, keepOf(o));
    rb::setFaultForTesting({});
    *up = true;
    ASSERT_TRUE(r.written);
    EXPECT_EQ(r.report.at("opaque").at("kept").at("state"), "pending");
    EXPECT_TRUE(db::query::mirror::OpaqueChain::head(*r.vault_id));
    (void)db::query::peer::Peers::revoke(o.host.peer.id);
    EXPECT_EQ(rb::settle(), 1u);
    EXPECT_TRUE(db::query::mirror::OpaqueRebinds::all().empty());
    EXPECT_FALSE(db::query::mirror::OpaqueChain::head(*r.vault_id));
    EXPECT_TRUE(db::query::vault::Vault::getVault(*r.vault_id)) << "the vault stays here";
}

TEST_F(OpaqueRecoverDbTest, TheCliListsOrphansAndClaimsOneOverTheLink) {
    namespace shell = vh::protocols::shell;
    auto o = origin();
    const auto exported = exportOf(o);
    const auto copy = o.host.copy.vault_id;
    opq::close(copy);
    becomeAnotherNode(o);
    claimant = claimantRow(true);
    const auto holder = std::to_string(o.host.peer.id);
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    {
        const auto [code, out] = test::parity::cli(*router, "mirror opaque orphans " + holder, superUser);
        EXPECT_EQ(code, 0) << out;
        EXPECT_NE(out.find("copy " + std::to_string(copy)), std::string::npos) << out;
        EXPECT_NE(out.find("vh vault recover --from-orphan " + holder + ":" + std::to_string(copy)), std::string::npos)
            << out;
    }
    {
        const auto [code, out] = test::parity::cli(*router, "mirror opaque orphans " + holder + " --json", superUser);
        EXPECT_EQ(code, 0) << out;
        const auto orphans = json::parse(out).at("orphans");
        EXPECT_TRUE(std::ranges::any_of(orphans, [&](const json& x) { return x.at("copy") == copy; })) << out;
    }
    const json bundle{{"type", std::string(shell::client_input::kBundleType)},
                      {"kit", o.kit.dump()},
                      {"export", exported.dump()}};
    const auto run = [&](std::vector<std::pair<std::string, std::optional<std::string>>> options) {
        shell::CommandCall call;
        call.name = "recover";
        call.user = superUser;
        call.input = bundle.dump();
        for (auto& [k, v] : options) call.options.push_back({k, v});
        return shell::commands::vault::handle_vault_recover(call);
    };
    const auto bad = run({{"from-orphan", holder}});
    EXPECT_NE(bad.exit_code, 0);
    EXPECT_NE(bad.stderr_text.find("--from-orphan is <server>:<copy>"), std::string::npos) << bad.stderr_text;
    const auto r = run({{"from-orphan", holder + ":" + std::to_string(copy)}});
    EXPECT_EQ(r.exit_code, 0) << r.stderr_text;
    EXPECT_NE(r.stdout_text.find("source: orphaned opaque copy " + std::to_string(copy)), std::string::npos)
        << r.stdout_text;
    EXPECT_NE(r.stdout_text.find("the copy stays there as it was"), std::string::npos) << r.stdout_text;
    const auto restored = db::query::vault::Vault::getVault(o.name, superUser->id);
    ASSERT_TRUE(restored);
    expectMatches(o, restored->id);
}

}
