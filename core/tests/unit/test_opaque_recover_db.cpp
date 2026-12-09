// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Recovering a vault from its opaque copy, and telling a copy that replays an old generation (#554 slice F;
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
#include "../helpers/opaque_lane.hpp"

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
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "identities/User.hpp"
#include "mirror/opaque/Hosted.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/Recover.hpp"
#include "mirror/opaque/Replay.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/VaultKeys.hpp"
#include "ops/VaultRecover.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/ClientInput.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/Transfer.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/types.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Store.hpp"

#include <paths.h>
#include <vl/keykit/kit.hpp>
#include <vl/keykit/seed.hpp>
#include <vl/keykit/uid.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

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
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        capture = std::make_shared<Capture>();
        up = std::make_shared<bool>(true);
        hostUidOf.clear();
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
                 const auto from = selfCore;
                 if (command == wire::kObjects) return served([&] { return vh::mirror::opaque::objectsReceived(from, p); });
                 if (command == wire::kGenerations)
                     return served([&] { return vh::mirror::opaque::generationsReceived(from, p); });
                 if (command == wire::kDelete) return served([&] { return vh::mirror::opaque::deleteReceived(from, p); });
                 if (command == wire::kRetention)
                     return served([&] { return vh::mirror::opaque::retentionReceived(from, p); });
                 return json{{"status", "ERROR"}, {"data", {{"code", "denied"}}}, {"error", "not here"}};
             },
             .upSince = [u](uint32_t) -> std::optional<std::time_t> {
                 if (!*u) return std::nullopt;
                 return 1000;
             },
             .supports = [u](uint32_t, std::string_view) { return *u; }});
        pub::setLaneForTesting([c](const vh::peer::Record& peer) -> std::unique_ptr<lane::Transport> {
            auto inner = std::make_unique<HandlerTransport>(vh::peer::Principal{
                .peer_id = selfCore.id, .node_id = selfCore.node_id, .name = selfCore.name,
                .spki_hex = selfCore.spki_sha256});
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
        db::query::peer::NewPeer p;
        p.node_id = prefix + "-" + opTag();
        p.name = p.node_id;
        std::array<uint8_t, 32> spki{};
        randombytes_buf(spki.data(), spki.size());
        p.spki_sha256 = hexOf(spki);
        p.attest_public_keys = {attest};
        p.wrap_public_key.fill(0x42);
        return db::query::peer::Peers::insert(p);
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
        h.peer = newPeer("host", vh::peer::Key32{0x17});
        const auto vault = db::query::vault::Vault::getVault(vaultId);
        const auto hostUid = vl::keykit::newUid();
        hostUidOf[h.peer.id] = vl::keykit::toBase32(hostUid);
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

}
