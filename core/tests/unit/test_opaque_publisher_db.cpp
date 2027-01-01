// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The opaque publisher (#554 slice E; mirror/opaque/Chain.hpp, Publisher.hpp, Hosted.hpp, migration 187;
// .claude/context/opaque-mirror.md "The publisher"). One database holds both servers: the core's vault with its
// opaque chain and links, and the hosts' opaque vaults. What the core sends to a host's peer row reaches the host's
// handlers in process as coming from a peer row for the core (whose pinned attestation key is this server's own): the
// link's instructions through the wire seam (mirror::opaque::wire::setTransportForTesting) to Hosted.hpp, the bytes
// through the publisher's lane seam to the object lane's handler functions (tests/helpers/opaque_lane.hpp) and the
// real store. The vault's uid is mapped on the way (one vault table can't hold a vault and its copy under one uid).
// No sockets, waits, timers or child processes: the clock is a number the test passes.
//
// Covered: create, upload, overwrite, rename, delete, an empty file and one streamed in chunks, byte for byte on the
// host; an unchanged vault publishes nothing; a second link behind the first catching up in order; a refused generation
// re-read and retried; a busy host left until its Retry-After; a link that is down; deletion only once no retained
// generation names an object; retention reaching the host; the legacy-content refusal; the CLI, the ws command and
// the models. After every test the capture check (acceptance 1): nothing the core sent (ws messages, lane targets,
// headers, bodies) holds a file or folder name, a path, the plaintext, the user's or the vault's name, or the vault's
// key bytes.

#include "../helpers/contract_model_check.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/opaque_lane.hpp"
#include "../helpers/parity.hpp"

#include "config/Registry.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "crypto/util/encrypt.hpp"
#include "db/Transactions.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/fs/ChangeLog.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/peer/Peer.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/ClaimEnvelope.hpp"
#include "mirror/opaque/ClaimToken.hpp"
#include "mirror/opaque/Hosted.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/VaultKeys.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "db/query/vault/Vault.hpp"
#include "ops/Vaults.hpp"
#include "peer/Links.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/ChangeNotifier.hpp"
#include "protocols/ws/SyncNotifier.hpp"
#include "protocols/ws/handler/OpaqueMirrors.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "sync/rotation/Runtime.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/kev1.hpp>
#include <vl/keykit/seed.hpp>
#include <vl/keykit/uid.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace vh::test_opaque_publisher_db {

using json = nlohmann::json;
namespace lane = vh::peer::opaque;
namespace opq = vh::vault::opaque;
namespace pub = vh::mirror::opaque::publisher;
namespace wire = vh::mirror::opaque::wire;
using db::query::mirror::OpaqueLink;
using L = db::query::mirror::OpaqueLinks;
using vh::test::opaque_lane::HandlerTransport;

std::string opTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "p" +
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

// Everything the core sent, as bytes (ws messages, lane targets, headers and bodies).
struct Capture {
    std::mutex mutex;
    // The lane's connections and requests, over every lane (one per delivery or recovery) the factory made.
    std::shared_ptr<vh::test::opaque_lane::Connections> lane = std::make_shared<vh::test::opaque_lane::Connections>();
    std::vector<std::string> sent;
    std::vector<std::string> targets;   // "<METHOD> <target as the core sent it>"
    std::map<std::string, std::size_t> pulls;   // lane target -> body pulls
    void add(std::string s) {
        std::scoped_lock lock(mutex);
        sent.push_back(std::move(s));
    }
};

// The lane as the core sees it: the host's handlers behind a uid rewrite, with every request and body captured, and a
// switch that answers busy.
class CoreLane final : public lane::Transport {
public:
    CoreLane(std::unique_ptr<HandlerTransport> inner, std::shared_ptr<Capture> capture, std::shared_ptr<bool> busy)
        : inner_(std::move(inner)), capture_(std::move(capture)), busy_(std::move(busy)) {}

    lane::Exchange exchange(const lane::Request& request, const vh::peer::object::HeaderSink& onHeader,
                            const vh::peer::object::BodySink& onBody) override {
        std::string line = request.method + " " + request.target;
        for (const auto& [k, v] : request.headers) line += "\n" + k + ": " + v;
        capture_->add(line);
        {
            std::scoped_lock lock(capture_->mutex);
            capture_->targets.push_back(request.method + " " + request.target);
        }
        if (*busy_ && request.method == "PUT") {
            const std::string body = R"({"error":"busy","code":"opaque_vault_busy"})";
            lane::Header h{.status = 503};
            h.fields = {{"Retry-After", "30"}, {"X-VH-Code", "opaque_vault_busy"}, {"Content-Type", "application/json"}};
            h.contentLength = body.size();
            lane::Exchange ex{.status = vh::peer::object::FetchStatus::Complete, .address = "handler"};
            ex.http_status = 503;
            if (onHeader(h)) (void)onBody(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()), body.size()));
            return ex;
        }
        auto r = request;
        const auto capture = capture_;
        const auto target = request.target;
        if (request.body)
            r.body = [orig = request.body, capture, target](const std::span<uint8_t> out) {
                const auto n = orig(out);
                std::scoped_lock lock(capture->mutex);
                capture->sent.emplace_back(reinterpret_cast<const char*>(out.data()), n);
                ++capture->pulls[target];
                return n;
            };
        return inner_->exchange(r, onHeader, onBody);
    }

private:
    std::unique_ptr<HandlerTransport> inner_;
    std::shared_ptr<Capture> capture_;
    std::shared_ptr<bool> busy_;
};

class OpaquePublisherDbTest : public vh::test::db::Suite {
protected:
    struct Host {
        vh::peer::Record peer;   // as the core sees the host
        opq::Record copy;        // the host's opaque vault
        OpaqueLink link;         // the core's row
    };

    inline static std::shared_ptr<Capture> capture;
    inline static std::shared_ptr<bool> busy;
    inline static std::shared_ptr<bool> up;
    inline static std::set<uint32_t> downPeers;                 // links that are down (the rest follow `up`)
    inline static bool noClaimFeature{false};                   // the host's hello lacks opaque_claim (an older one)
    inline static bool noKitFeature{false};                     // ... or only opaque_claim_kit
    inline static std::map<std::string, std::string> toHost;   // core uid (base32) -> host uid, by host peer id
    inline static std::map<uint32_t, std::string> hostUidOf;  // host peer id -> host uid (base32)
    inline static vh::peer::Record selfCore;                   // the core, as the host sees it
    // What the capture check looks for in this test's traffic.
    inline static std::vector<std::string> secrets;
    inline static std::vector<std::vector<uint8_t>> keyBytes;

    static void SetUpTestSuite() { (void)setUpDbSuite("opaque_publisher"); }
    static void TearDownTestSuite() {
        if (skipTests) return;
        wire::setTransportForTesting({});
        wire::setCaptureForTesting({});
        pub::setLaneForTesting({});
        pub::setIntroducesLimitForTesting(0);
        pub::setInlineForTesting(false);
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        capture = std::make_shared<Capture>();
        busy = std::make_shared<bool>(false);
        up = std::make_shared<bool>(true);
        hostUidOf.clear();
        downPeers.clear();
        noClaimFeature = false;
        noKitFeature = false;
        secrets = {superUser->name()};
        keyBytes.clear();
        {
            vh::peer::Key32 k{};
            const auto pub = vh::vault::attestation::currentPublicKey();
            std::copy_n(pub.begin(), std::min(pub.size(), k.size()), k.begin());
            selfCore = newPeer("self-core", k);
        }
        const auto c = capture;
        const auto u = up;
        wire::setTransportForTesting(
            {.request = [c, u](const uint32_t peerId, const std::string& command, const json& payload,
                               std::chrono::milliseconds) -> std::optional<json> {
                 c->add(command + " " + payload.dump());
                 if (!*u || downPeers.contains(peerId)) return std::nullopt;
                 json p = payload;
                 if (p.contains("vault_uid")) p["vault_uid"] = hostUidOf.at(peerId);
                 const auto from = selfCore;
                 if (command == wire::kObjects) return served([&] { return vh::mirror::opaque::objectsReceived(from, p); });
                 if (command == wire::kGenerations)
                     return served([&] { return vh::mirror::opaque::generationsReceived(from, p); });
                 if (command == wire::kDelete) return served([&] { return vh::mirror::opaque::deleteReceived(from, p); });
                 if (command == wire::kRetention)
                     return served([&] { return vh::mirror::opaque::retentionReceived(from, p); });
                 if (command == wire::kVerifier)
                     return served([&] { return vh::mirror::opaque::verifierReceived(from, p); });
                 return json{{"status", "ERROR"}, {"data", {{"code", "denied"}}}, {"error", "not here"}};
             },
             .upSince = [u](const uint32_t peerId) -> std::optional<std::time_t> {
                 if (!*u || downPeers.contains(peerId)) return std::nullopt;
                 return 1000;
             },
             .supports = [u](uint32_t, const std::string_view feature) {
                 return *u && !(noClaimFeature && feature == vh::peer::kFeatureOpaqueClaim) &&
                        !(noKitFeature && feature == vh::peer::kFeatureOpaqueClaimKit);
             }});
        const auto b = busy;
        pub::setLaneForTesting([c, b](const vh::peer::Record& peer) -> std::unique_ptr<lane::Transport> {
            auto inner = std::make_unique<HandlerTransport>(vh::peer::Principal{
                .peer_id = selfCore.id, .node_id = selfCore.node_id, .name = selfCore.name,
                .spki_hex = selfCore.spki_sha256});
            const auto hostUid = hostUidOf.at(peer.id);
            inner->connections = c->lane;
            inner->rewriteTarget = [hostUid](const std::string& target) {
                // /peer/opaque/<26>/...: the core's vault uid becomes the copy's
                return std::string(lane::kPrefix) + hostUid + target.substr(lane::kPrefix.size() + 26);
            };
            return std::make_unique<CoreLane>(std::move(inner), c, b);
        });
        pub::setIntroducesLimitForTesting(0);
        pub::setInlineForTesting(true);   // the ws command's background run, here on the test's thread
    }

    void TearDown() override {
        if (!IsSkipped()) expectNothingSecretWasSent();
        db::query::fs::ChangeLog::setObserver({});
        vh::mirror::opaque::PublishService::setActiveForTesting(nullptr);
        wire::setTransportForTesting({});
        pub::setLaneForTesting({});
        pub::setIntroducesLimitForTesting(0);
    }

    // ---- acceptance 1: the capture check
    // The first secret (name, path piece, plaintext, key bytes or their hex) `blob` holds, or nullopt.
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
        db::Transactions::exec("opaque publisher test", [&](pqxx::work& txn) { txn.exec(statement); });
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
    // Its fingerprint's bytes: what the claim verifier of a copy held here is bound to.
    static vh::mirror::opaque::claim::Fingerprint holderFp() {
        return *vh::mirror::opaque::claim::fingerprintBytes(vh::mirror::opaque::fingerprintOf(ownAttestKey()));
    }
    static void pinHostKeys(const vh::peer::Record& peer, const std::vector<vh::peer::Key32>& keys) {
        json arr = json::array();
        for (const auto& k : keys) arr.push_back(crypto::util::b64_encode(std::vector<uint8_t>(k.begin(), k.end())));
        db::Transactions::exec("opaque publisher pins", [&](pqxx::work& txn) {
            txn.exec("UPDATE peer SET attest_public_keys = $2::jsonb WHERE id = $1", pqxx::params{peer.id, arr.dump()});
        });
    }

    // A local vault whose names are all secrets the capture check looks for.
    static uint32_t coreVault() {
        const auto name = "op-vault-name-" + opTag();
        secrets.push_back(name);
        const auto id = ops::vaults::create(superUser, {.name = name, .type = vault::model::VaultType::Local})->id;
        const auto engine = runtime::Deps::get().storageManager->getEngine(id);
        keyBytes.emplace_back(engine->encryptionManager->currentKey().key->bytes().begin(),
                              engine->encryptionManager->currentKey().key->bytes().end());
        return id;
    }

    static std::shared_ptr<storage::Engine> engineOf(const uint32_t vaultId) {
        return runtime::Deps::get().storageManager->getEngine(vaultId);
    }

    static void mkdir(const uint32_t vaultId, const std::string& path) {
        secrets.push_back(path.substr(path.find_last_of('/') + 1));
        const auto engine = engineOf(vaultId);
        ASSERT_EQ(fs::Filesystem::mkdir({.path = engine->vaultPathToFusePath(path), .engine = engine, .user = superUser}),
                  0);
    }

    static void write(const uint32_t vaultId, const std::string& path, const std::string& text) {
        secrets.push_back(path.substr(path.find_last_of('/') + 1));
        if (text.size() >= 16) secrets.push_back(text.substr(0, 64));
        const auto engine = engineOf(vaultId);
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
    }

    static void rename(const uint32_t vaultId, const std::string& from, const std::string& to) {
        secrets.push_back(to.substr(to.find_last_of('/') + 1));
        const auto engine = engineOf(vaultId);
        ASSERT_EQ(fs::Filesystem::rename(engine->vaultPathToFusePath(from), engine->vaultPathToFusePath(to), superUser,
                                         engine),
                  0);
    }

    static void remove(const uint32_t vaultId, const std::string& path) {
        fs::Filesystem::remove(engineOf(vaultId)->vaultPathToFusePath(path), superUser->id);
    }

    // A linked server holding an accepted (empty) copy of the vault: its opaque vault and the core's linked row.
    static Host host(const uint32_t vaultId, const uint32_t retention = 3) {
        Host h;
        h.peer = newPeerWithKeys("host", {vh::peer::Key32{0x17}, ownAttestKey()});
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

    // The bytes of the file's backing file, which the copy must hold as one object.
    static std::string backing(const uint32_t vaultId, const std::string& path) {
        const auto f = db::query::fs::File::getFileByPath(vaultId, path);
        EXPECT_TRUE(f) << path;
        if (!f) return {};
        std::ifstream in(f->backing_path, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }

    static opq::ObjectId objectIdOf(const uint32_t vaultId, const std::string& path) {
        const auto f = db::query::fs::File::getFileByPath(vaultId, path);
        const auto salt = crypto::util::b64_decode(f->encryption_iv);
        return vh::mirror::opaque::chain::contentId(hexOf(salt));
    }

    static std::string held(const Host& h, const opq::ObjectId& id) {
        std::string out;
        try {
            (void)opq::readObject(h.copy.vault_id, selfCore.node_id, id, std::nullopt,
                                  {.begin = {}, .write = [&](std::span<const uint8_t> b) { out.append(b.begin(), b.end()); }});
        } catch (const ops::NotFound&) {
            return "<not held>";
        }
        return out;
    }

    static std::set<std::string> heldIds(const Host& h) {
        std::set<std::string> out;
        for (const auto& o : opq::objects(h.copy.vault_id)) out.insert(vl::keykit::toBase32(o.id));
        return out;
    }

    static std::vector<uint64_t> generationsOf(const Host& h) {
        std::vector<uint64_t> out;
        for (const auto& g : opq::generations(h.copy.vault_id)) out.push_back(g.generation);
        return out;
    }

    static std::vector<std::string> generationPuts() {
        std::scoped_lock lock(capture->mutex);
        std::vector<std::string> out;
        for (const auto& t : capture->targets)
            if (t.starts_with("PUT ") && t.find("/m/") != std::string::npos) out.push_back(t.substr(t.rfind('/') + 1));
        return out;
    }

    // ---- the publisher service (#554 slice E2), driven by hand: the database backend narrowed to this test's copies
    // (the suite's schema keeps earlier tests' links), the clock a number, no jitter, jobs run inline.
    class TheseLinks final : public vh::mirror::opaque::PublishBackend {
    public:
        explicit TheseLinks(std::set<uint32_t> ids) : inner_(vh::mirror::opaque::databaseBackend()), ids_(std::move(ids)) {}
        std::vector<vh::mirror::opaque::PublishLink> links() override {
            auto all = inner_->links();
            std::erase_if(all, [&](const auto& l) { return !ids_.contains(l.link_id); });
            return all;
        }
        vh::mirror::opaque::PublishChain publishChain(const uint32_t vaultId, const std::time_t now) override {
            ++chains;
            return inner_->publishChain(vaultId, now);
        }
        vh::mirror::opaque::PublishDelivered deliver(const uint32_t linkId, const std::time_t now) override {
            ++deliveries[linkId];
            return inner_->deliver(linkId, now);
        }
        vh::mirror::opaque::PublishDelivered check(const uint32_t linkId, const std::time_t now) override {
            ++checks[linkId];
            return inner_->check(linkId, now);
        }
        void schedule(const uint32_t linkId, const uint32_t attempts, const std::optional<std::time_t> next) override {
            inner_->schedule(linkId, attempts, next);
        }
        void markPublishing(const uint32_t linkId, const std::time_t now) override { inner_->markPublishing(linkId, now); }
        std::size_t chains{0};
        std::map<uint32_t, std::size_t> deliveries;
        std::map<uint32_t, std::size_t> checks;

    private:
        std::shared_ptr<vh::mirror::opaque::PublishBackend> inner_;
        std::set<uint32_t> ids_;
    };

    struct Service {
        std::shared_ptr<std::time_t> now = std::make_shared<std::time_t>(20'000);
        std::shared_ptr<TheseLinks> backend;
        std::shared_ptr<vh::mirror::opaque::PublishService> service;
        explicit Service(std::set<uint32_t> ids) : backend(std::make_shared<TheseLinks>(std::move(ids))) {
            service = std::make_shared<vh::mirror::opaque::PublishService>(
                backend, [n = now] { return *n; }, [] { return 0.0; },
                [](std::function<void()> job) {
                    job();
                    return true;
                });
        }
        // Ticks at `t` until nothing more starts.
        void at(const std::time_t t) {
            *now = t;
            for (int i = 0; i < 20 && service->tick() > 0; ++i) {
            }
        }
    };
};

// ===================================================================================================== publishing

TEST_F(OpaquePublisherDbTest, CreateUploadOverwriteRenameAndDeleteReachTheCopyByteForByte) {
    const auto vaultId = coreVault();
    mkdir(vaultId, "/op-folder-alpha");
    write(vaultId, "/op-folder-alpha/op-file-one.txt", "OP-PLAINTEXT-MARKER-ONE the first file's words");
    write(vaultId, "/op-file-two.txt", "OP-PLAINTEXT-MARKER-TWO the second file's words");
    write(vaultId, "/op-file-empty.txt", "");
    std::string big(3 * 1024 * 1024 + 77, '\0');
    for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + (i * 7) % 26);
    big.replace(0, 24, "OP-PLAINTEXT-MARKER-BIG:");
    write(vaultId, "/op-file-big.bin", big);
    secrets.push_back(big.substr(100, 64));
    const auto h = host(vaultId, 3);

    // Never published until the first sync.
    EXPECT_EQ(pub::statusJson(*L::byId(h.link.id)).at("state"), "never");
    const auto first = sync(h);
    EXPECT_TRUE(first.chain_published);
    EXPECT_EQ(first.state.state, "current") << first.state.reason.value_or("") << ": " << first.state.detail.value_or("");
    EXPECT_EQ(first.state.head_generation, 1u);
    {
        // One delivery, one connection: three contents, the segments and the generation, each answered keep-alive.
        std::scoped_lock lock(capture->mutex);
        EXPECT_EQ(capture->lane->requests, capture->targets.size());
        EXPECT_GE(capture->lane->requests, 5u);
        EXPECT_EQ(capture->lane->opened, 1u);
    }
    EXPECT_EQ(generationsOf(h), std::vector<uint64_t>{1});
    for (const auto* path : {"/op-folder-alpha/op-file-one.txt", "/op-file-two.txt", "/op-file-big.bin"}) {
        const auto bytes = backing(vaultId, path);
        EXPECT_FALSE(bytes.empty()) << path;
        EXPECT_TRUE(held(h, objectIdOf(vaultId, path)) == bytes) << path << ": the copy holds its VHF1 file as at rest";
    }
    // The empty file names no object (Plain, no generation); the big one was streamed in pieces.
    EXPECT_TRUE(db::query::fs::File::getFileByPath(vaultId, "/op-file-empty.txt")->encryption_iv.empty());
    {
        std::scoped_lock lock(capture->mutex);
        const auto bigTarget = lane::target(lane::objectAddress(*db::query::vault::Vault::getVault(vaultId)->uid,
                                                                objectIdOf(vaultId, "/op-file-big.bin")));
        EXPECT_GT(capture->pulls[bigTarget], 10u) << "the big file went in chunks, never whole";
    }
    // Every committed object was introduced by the generation; three contents, segments, no envelope (no grant).
    for (const auto& o : opq::objects(h.copy.vault_id)) EXPECT_EQ(o.generation, 1u);
    const auto firstIds = heldIds(h);
    EXPECT_GE(firstIds.size(), 4u);
    // The check itself catches what it looks for (a planted name, the key's bytes).
    EXPECT_TRUE(leakIn("PUT x\n" + secrets.back()));
    EXPECT_TRUE(leakIn(std::string(keyBytes.at(0).begin(), keyBytes.at(0).end())));

    // Nothing changed: no new generation, nothing sent.
    const auto again = sync(h);
    EXPECT_FALSE(again.chain_published);
    EXPECT_EQ(again.objects_sent, 0u);
    EXPECT_EQ(again.state.state, "current");

    // Overwrite, rename, delete.
    const auto oldTwo = objectIdOf(vaultId, "/op-file-two.txt");
    write(vaultId, "/op-file-two.txt", "OP-PLAINTEXT-MARKER-TWO-B the second file, rewritten");
    const auto movedId = objectIdOf(vaultId, "/op-folder-alpha/op-file-one.txt");
    rename(vaultId, "/op-folder-alpha/op-file-one.txt", "/op-file-renamed.txt");
    const auto bigId = objectIdOf(vaultId, "/op-file-big.bin");
    remove(vaultId, "/op-file-big.bin");
    const auto second = sync(h);
    EXPECT_TRUE(second.chain_published);
    EXPECT_EQ(second.state.state, "current");
    EXPECT_EQ(generationsOf(h), (std::vector<uint64_t>{1, 2}));
    EXPECT_TRUE(held(h, objectIdOf(vaultId, "/op-file-two.txt")) == backing(vaultId, "/op-file-two.txt"));
    EXPECT_EQ(objectIdOf(vaultId, "/op-file-renamed.txt"), movedId) << "a rename keeps the content generation";
    EXPECT_TRUE(held(h, movedId) == backing(vaultId, "/op-file-renamed.txt"));
    // Generation 1 is retained there and names the old content and the deleted file: both stay.
    EXPECT_NE(held(h, oldTwo), "<not held>");
    EXPECT_NE(held(h, bigId), "<not held>");

    const auto status = pub::statusJson(*L::byId(h.link.id));
    EXPECT_EQ(status.at("state"), "current");
    EXPECT_EQ(status.at("generation"), 2);
    EXPECT_EQ(status.at("chain_generation"), 2);
    EXPECT_EQ(status.at("history"), "not_included");
    EXPECT_GT(status.at("bytes_sent").get<uint64_t>(), big.size());
}

TEST_F(OpaquePublisherDbTest, AnObjectIsDeletedOnlyOnceNoRetainedGenerationNamesIt) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-keep-a.txt", "OP-PLAINTEXT-MARKER-KEEP version one of it");
    const auto h = host(vaultId, 2);
    ASSERT_EQ(sync(h).state.state, "current");
    const auto v1 = objectIdOf(vaultId, "/op-keep-a.txt");

    write(vaultId, "/op-keep-a.txt", "OP-PLAINTEXT-MARKER-KEEP version two of it");
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_NE(held(h, v1), "<not held>") << "generation 1 is still retained there";

    write(vaultId, "/op-keep-a.txt", "OP-PLAINTEXT-MARKER-KEEP version three of it");
    const auto third = sync(h);
    ASSERT_EQ(third.state.state, "current");
    EXPECT_EQ(generationsOf(h), (std::vector<uint64_t>{2, 3}));
    EXPECT_EQ(held(h, v1), "<not held>") << "no retained generation names version one: deleted";
    EXPECT_GE(third.objects_deleted, 1u);
    EXPECT_NE(held(h, objectIdOf(vaultId, "/op-keep-a.txt")), "<not held>");
    // The instruction named ids only.
    std::scoped_lock lock(capture->mutex);
    const auto deletions = std::ranges::count_if(capture->sent, [](const std::string& s) {
        return s.starts_with(std::string(wire::kDelete) + " ");
    });
    EXPECT_GE(deletions, 1);
}

TEST_F(OpaquePublisherDbTest, ASecondLinkBehindTheFirstCatchesUpInOrder) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-cu-a.txt", "OP-PLAINTEXT-MARKER-CATCHUP generation one");
    const auto a = host(vaultId, 5);
    const auto b = host(vaultId, 5);
    ASSERT_EQ(sync(a).state.state, "current");
    ASSERT_EQ(sync(b).state.state, "current");
    for (int i = 2; i <= 4; ++i) {
        write(vaultId, "/op-cu-a.txt", "OP-PLAINTEXT-MARKER-CATCHUP generation " + std::to_string(i));
        ASSERT_EQ(sync(a).state.state, "current");
    }
    EXPECT_EQ(generationsOf(a), (std::vector<uint64_t>{1, 2, 3, 4}));
    EXPECT_EQ(generationsOf(b), std::vector<uint64_t>{1});
    EXPECT_EQ(pub::statusJson(*L::byId(b.link.id)).at("generation"), 1);
    // The chain kept the roots back to b's head.
    EXPECT_TRUE(db::query::mirror::OpaqueChain::generation(vaultId, 2, false).has_value());

    {
        std::scoped_lock lock(capture->mutex);
        capture->targets.clear();
    }
    const auto r = pub::deliver(*L::byId(b.link.id), 10'000);
    EXPECT_EQ(r.state.state, "current") << r.state.detail.value_or("");
    EXPECT_EQ(r.generations_sent, 3u);
    EXPECT_EQ(generationPuts(), (std::vector<std::string>{"2", "3", "4"})) << "the intermediate roots, in order";
    EXPECT_EQ(generationsOf(b), (std::vector<uint64_t>{1, 2, 3, 4}));
    EXPECT_TRUE(held(b, objectIdOf(vaultId, "/op-cu-a.txt")) == backing(vaultId, "/op-cu-a.txt"));
    // Generations 2 and 3 name content this server overwrote since: b holds them without it, and they are recorded
    // and shown as not restorable in full; a, which got each generation in its turn, has every one whole.
    EXPECT_EQ(r.state.incomplete_through, 3u);
    const auto bStatus = pub::statusJson(*L::byId(b.link.id));
    EXPECT_EQ(bStatus.at("incomplete_through"), 3);
    EXPECT_TRUE(pub::statusJson(*L::byId(a.link.id)).at("incomplete_through").is_null());
    EXPECT_EQ(heldIds(a).size(), heldIds(b).size() + 2) << "b lacks exactly the two overwritten generations";
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto [ic, info] = test::parity::cli(*router, "mirror opaque info " + std::to_string(vaultId), superUser);
    ASSERT_EQ(ic, 0) << info;
    EXPECT_NE(info.find("only generation 4 and later are restorable in full"), std::string::npos) << info;
    // Both copies hold the same roots, byte for byte.
    const auto bGenerations = opq::generations(b.copy.vault_id);
    for (const auto& g : opq::generations(a.copy.vault_id)) {
        const auto other = std::ranges::find_if(bGenerations,
                                                [&](const opq::Generation& x) { return x.generation == g.generation; });
        ASSERT_NE(other, bGenerations.end());
        EXPECT_EQ(other->hash, g.hash);
    }
}

TEST_F(OpaquePublisherDbTest, ARefusedGenerationIsReReadAndRetriedFromTheHostsHead) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-rr.txt", "OP-PLAINTEXT-MARKER-REREAD one");
    const auto h = host(vaultId, 5);
    ASSERT_EQ(sync(h).state.state, "current");
    for (int i = 2; i <= 3; ++i) {
        write(vaultId, "/op-rr.txt", "OP-PLAINTEXT-MARKER-REREAD " + std::to_string(i));
        (void)vh::mirror::opaque::chain::publish(vaultId);
    }
    // This server forgot where the copy is (a restored database): it offers the head as a first generation.
    sql("UPDATE opaque_link_publish SET head_generation = NULL WHERE link_id = " + std::to_string(h.link.id));
    {
        std::scoped_lock lock(capture->mutex);
        capture->targets.clear();
    }
    const auto r = pub::deliver(*L::byId(h.link.id), 10'000);
    EXPECT_EQ(r.state.state, "current") << r.state.detail.value_or("");
    EXPECT_EQ(generationPuts(), (std::vector<std::string>{"3", "2", "3"}))
        << "3 refused out of order, the head re-read (1), then 2 and 3";
    EXPECT_EQ(generationsOf(h), (std::vector<uint64_t>{1, 2, 3}));

    // A copy whose head is not this chain's: failed, with the typed reason.
    sql("UPDATE opaque_chain_generation SET hash = repeat('0', 64) WHERE vault_id = " + std::to_string(vaultId) +
        " AND generation = 3");
    write(vaultId, "/op-rr.txt", "OP-PLAINTEXT-MARKER-REREAD 4");
    sql("UPDATE opaque_link_publish SET reconciled = FALSE WHERE link_id = " + std::to_string(h.link.id));
    const auto diverged = sync(h);
    EXPECT_EQ(diverged.state.state, "failed");
    EXPECT_EQ(diverged.state.reason, std::string(pub::kHostDiverged));
}

TEST_F(OpaquePublisherDbTest, ABusyHostIsLeftUntilItsRetryAfterAndNothingSpins) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-busy.txt", "OP-PLAINTEXT-MARKER-BUSY its words");
    const auto h = host(vaultId);
    *busy = true;
    const auto r = sync(h, 10'000);
    EXPECT_EQ(r.state.state, "behind");
    EXPECT_EQ(r.state.reason, std::string(pub::kHostBusy));
    ASSERT_TRUE(r.state.not_before);
    EXPECT_EQ(*r.state.not_before, 10'030);
    const auto requests = [] {
        std::scoped_lock lock(capture->mutex);
        return capture->targets.size();
    };
    const auto before = requests();
    *busy = false;
    const auto early = pub::deliver(*L::byId(h.link.id), 10'010);
    EXPECT_EQ(early.state.reason, std::string(pub::kHostBusy));
    EXPECT_EQ(requests(), before) << "not asked again before its Retry-After";
    const auto later = pub::deliver(*L::byId(h.link.id), 10'031);
    EXPECT_EQ(later.state.state, "current") << later.state.detail.value_or("");
    EXPECT_FALSE(later.state.not_before);
}

TEST_F(OpaquePublisherDbTest, ALinkThatIsDownLeavesTheCopyBehindAndTheNextSyncResumes) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-down.txt", "OP-PLAINTEXT-MARKER-DOWN its words");
    const auto h = host(vaultId);
    *up = false;
    const auto down = sync(h);
    EXPECT_EQ(down.state.state, "behind");
    EXPECT_EQ(down.state.reason, std::string(pub::kLinkDown));
    EXPECT_TRUE(generationsOf(h).empty());
    *up = true;
    EXPECT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(generationsOf(h), std::vector<uint64_t>{1});
}

TEST_F(OpaquePublisherDbTest, AFirstUploadIntroducesItsObjectsOverSeveralGenerations) {
    const auto vaultId = coreVault();
    for (int i = 0; i < 5; ++i)
        write(vaultId, "/op-many-" + std::to_string(i) + ".txt", "OP-PLAINTEXT-MARKER-MANY number " + std::to_string(i));
    const auto h = host(vaultId, 5);
    pub::setIntroducesLimitForTesting(3);   // each later generation names two new objects: three drain the rest
    ASSERT_EQ(sync(h).state.state, "current");
    std::size_t staged = 0;
    for (const auto& o : opq::objects(h.copy.vault_id)) staged += o.generation ? 0 : 1;
    EXPECT_GT(staged, 0u) << "more than one generation's worth: the rest stay staged";
    for (int round = 0; round < 6 && staged; ++round) {
        write(vaultId, "/op-many-0.txt", "OP-PLAINTEXT-MARKER-MANY again " + std::to_string(round));
        ASSERT_EQ(sync(h).state.state, "current");
        staged = 0;
        for (const auto& o : opq::objects(h.copy.vault_id)) staged += o.generation ? 0 : 1;
    }
    EXPECT_EQ(staged, 0u) << "each later generation introduced the next ones";
}

TEST_F(OpaquePublisherDbTest, TheOwnersRetentionReachesTheHost) {
    const auto saved = config::Registry::get();
    auto cfg = saved;
    cfg.vaults.opaque.retained_generations = 4;
    config::Registry::set(cfg);
    const auto vaultId = coreVault();
    write(vaultId, "/op-ret.txt", "OP-PLAINTEXT-MARKER-RETENTION its words");
    auto h = host(vaultId, 4);
    sql("UPDATE opaque_link SET retention_override = FALSE WHERE id = " + std::to_string(h.link.id));
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(opq::record(h.copy.vault_id).retention.owner, 4u);
    cfg.vaults.opaque.retained_generations = 2;
    config::Registry::set(cfg);
    ASSERT_EQ(sync(h).state.state, "current");
    config::Registry::set(saved);
    EXPECT_EQ(opq::record(h.copy.vault_id).retention.owner, 2u);
    EXPECT_EQ(pub::statusJson(*L::byId(h.link.id)).at("retention"), 2);
}

TEST_F(OpaquePublisherDbTest, LegacyContentIsRefusedWithItsCode) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-legacy.txt", "OP-PLAINTEXT-MARKER-LEGACY its words");
    const auto h = host(vaultId);
    ASSERT_EQ(sync(h).state.state, "current");
    sql("UPDATE files SET encryption_iv = NULL FROM fs_entry e WHERE e.id = files.fs_entry_id AND e.vault_id = " +
        std::to_string(vaultId));
    write(vaultId, "/op-legacy-2.txt", "OP-PLAINTEXT-MARKER-LEGACY two");
    const auto r = sync(h);
    EXPECT_EQ(r.state.state, "failed");
    EXPECT_EQ(r.state.reason, std::string(vh::mirror::opaque::chain::kLegacyContent));
    capture->add("-");
}

TEST_F(OpaquePublisherDbTest, TheRecoveryEnvelopesTravelAsObjectsByteForByte) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-env.txt", "OP-PLAINTEXT-MARKER-ENVELOPE its words");
    const auto seed = vl::keykit::RecoverySeed::generate();
    const auto added = ops::recovery_recipients::add(
        superUser, {.vault_id = vaultId, .public_key = crypto::util::b64_encode(seed.x25519PublicKey()),
                    .label = std::string("op-recovery-kit-label")},
        ops::vault_keys::Channel::Cli);
    secrets.push_back("op-recovery-kit-label");
    ASSERT_EQ(added.envelopes_written, 1u);
    const auto envelopes = db::query::vault::RemoteAttach::envelopes(vaultId);
    ASSERT_EQ(envelopes.size(), 1u);
    const auto h = host(vaultId);
    ASSERT_EQ(sync(h).state.state, "current");
    const auto kid = *vl::keykit::fromBase32(envelopes[0].kid);
    const auto bytes = held(h, kid);
    ASSERT_NE(bytes, "<not held>") << "the envelope is an object named by its kid";
    EXPECT_TRUE(std::vector<uint8_t>(bytes.begin(), bytes.end()) == envelopes[0].bytes)
        << "exactly as an encrypted bucket holds it";
    const auto unwrapped = vl::keykit::kev1::unwrap(std::vector<uint8_t>(bytes.begin(), bytes.end()),
                                                    seed.x25519SecretKey().bytes(), vl::keykit::kev1::Suite::X25519,
                                                    *db::query::vault::Vault::getVault(vaultId)->uid);
    EXPECT_GE(unwrapped.key_version, 1u);
}

TEST_F(OpaquePublisherDbTest, TheHeadIsNeverCommittedIncomplete) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-head.txt", "OP-PLAINTEXT-MARKER-HEAD version one");
    const auto h = host(vaultId);
    // The chain takes the vault as it is, then the file changes before the copy gets it.
    ASSERT_TRUE(vh::mirror::opaque::chain::publish(vaultId).fresh);
    const auto named = objectIdOf(vaultId, "/op-head.txt");
    write(vaultId, "/op-head.txt", "OP-PLAINTEXT-MARKER-HEAD version two");
    const auto r = pub::deliver(*L::byId(h.link.id), 10'000);
    EXPECT_EQ(r.state.state, "behind");
    EXPECT_EQ(r.state.reason, std::string(pub::kContentChanged));
    EXPECT_TRUE(generationsOf(h).empty()) << "nothing committed that the copy can't restore in full";
    EXPECT_EQ(held(h, named), "<not held>");
    const auto next = sync(h);
    EXPECT_EQ(next.state.state, "current") << next.state.detail.value_or("");
    EXPECT_EQ(generationsOf(h), std::vector<uint64_t>{2});
    EXPECT_FALSE(next.state.incomplete_through);
    EXPECT_TRUE(held(h, objectIdOf(vaultId, "/op-head.txt")) == backing(vaultId, "/op-head.txt"));
}

TEST_F(OpaquePublisherDbTest, AVaultWhoseFilesLiveOnlyInItsBucketIsRefusedAndNothingIsSent) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-cache.txt", "OP-PLAINTEXT-MARKER-CACHE its words");
    const auto h = host(vaultId);
    // What an S3 vault with the cache strategy looks like to the catalog (the engine is not consulted first).
    const auto id = std::to_string(vaultId);
    sql("UPDATE vault SET type = 's3' WHERE id = " + id);
    sql("INSERT INTO rsync (sync_id, strategy) SELECT id, 'cache' FROM sync WHERE vault_id = " + id);
    const auto r = sync(h);
    EXPECT_EQ(r.state.state, "failed");
    EXPECT_EQ(r.state.reason, std::string(vh::mirror::opaque::chain::kBucketOnlyFiles));
    EXPECT_FALSE(db::query::mirror::OpaqueChain::head(vaultId)) << "no chain generation";
    {
        std::scoped_lock lock(capture->mutex);
        EXPECT_TRUE(capture->sent.empty()) << "nothing sent: " << capture->sent.front().substr(0, 200);
    }
    capture->add("-");
    try {
        vh::mirror::opaque::checkVault(vaultId, newPeer("cache-host", vh::peer::Key32{0x31}));
        ADD_FAILURE() << "an offer of it is refused too";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(vh::mirror::opaque::chain::kBucketOnlyFiles));
    }
    // The sync and mirror strategies keep the files here: publishable.
    sql("UPDATE rsync SET strategy = 'mirror' WHERE sync_id IN (SELECT id FROM sync WHERE vault_id = " + id + ")");
    EXPECT_EQ(sync(h).state.state, "current");
    sql("DELETE FROM rsync WHERE sync_id IN (SELECT id FROM sync WHERE vault_id = " + id + ")");
    sql("UPDATE vault SET type = 'local' WHERE id = " + id);
}

// ===================================================================================================== surfaces

TEST_F(OpaquePublisherDbTest, TheCliAndTheWsCommandSyncAndShowThePublishStatus) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-cli.txt", "OP-PLAINTEXT-MARKER-CLI its words");
    const auto h = host(vaultId);
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerMirrorCommands(router);
    const auto [code, out] = test::parity::cli(*router, "mirror opaque sync " + std::to_string(h.link.id), superUser);
    ASSERT_EQ(code, 0) << out;
    EXPECT_NE(out.find("publish: current"), std::string::npos) << out;
    EXPECT_NE(out.find("history are not included"), std::string::npos) << out;
    const auto [ic, info] = test::parity::cli(*router, "mirror opaque info " + std::to_string(vaultId) + " --json",
                                              superUser);
    ASSERT_EQ(ic, 0) << info;
    EXPECT_EQ(json::parse(info).at("links").at(0).at("publish").at("state"), "current");

    using protocols::ws::handler::OpaqueMirrors;
    const auto session = test::parity::ws(superUser);
    write(vaultId, "/op-cli.txt", "OP-PLAINTEXT-MARKER-CLI rewritten");
    const auto synced = OpaqueMirrors::sync(json{{"link", h.link.id}}, session).at("link");
    test::contract_models::Checker c;
    c.check(synced, "OpaqueMirrorLink", "mirror.opaque.sync link");
    // Named first: a range-for over .at() of a temporary would read it after it is destroyed (no P2718 here).
    const auto got = OpaqueMirrors::get(json{{"vault_id", vaultId}}, session);
    for (const auto& l : got.at("links")) c.check(l, "OpaqueMirrorLink", "mirror.opaque.get links[]");
    EXPECT_TRUE(c.problems().empty()) << ::testing::PrintToString(c.problems());
    EXPECT_EQ(synced.at("publish").at("generation"), 2);

    // Not an accepted copy: refused with its code; an agent never.
    sql("UPDATE opaque_link SET state = 'offered' WHERE id = " + std::to_string(h.link.id));
    try {
        (void)ops::opaque_mirrors::sync(superUser, std::to_string(h.link.id));
        ADD_FAILURE() << "an offer not accepted is not synced";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, std::string(pub::kNotLinked));
    }
}


// ========================================================================================== the publisher service (E2)

// A change reaches the copy without anyone syncing: the journal's sequencing pass wakes the service, and a burst of
// writes is one new generation after the quiet period.
TEST_F(OpaquePublisherDbTest, TheServicePublishesABurstOfChangesOnceWokenByTheJournal) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-svc.txt", "OP-PLAINTEXT-MARKER-SERVICE first words");
    const auto h = host(vaultId);
    Service s({h.link.id});
    s.at(20'000);   // start: the vault resumes with no change needed
    ASSERT_EQ(L::byId(h.link.id) ? pub::statusJson(*L::byId(h.link.id)).at("state") : json(), "current");
    EXPECT_EQ(generationsOf(h), std::vector<uint64_t>{1});

    (void)db::query::fs::ChangeLog::sequence();   // what the setup wrote, before the service listens
    db::query::fs::ChangeLog::setObserver([svc = s.service](const db::query::fs::Sequenced& q) { svc->noteSequenced(q); });
    *s.now = 20'100;
    write(vaultId, "/op-svc.txt", "OP-PLAINTEXT-MARKER-SERVICE second words");
    write(vaultId, "/op-svc-two.txt", "OP-PLAINTEXT-MARKER-SERVICE another file");
    mkdir(vaultId, "/op-svc-folder");
    // The ws change push sequences while an observer is set, with no session subscribed.
    protocols::ws::ChangeNotifier notifier;
    notifier.tick();
    EXPECT_EQ(s.service->vaultDue(vaultId), 20'102);
    s.at(20'101);
    EXPECT_EQ(generationsOf(h), std::vector<uint64_t>{1}) << "not before the quiet period";
    s.at(20'102);
    EXPECT_EQ(generationsOf(h), (std::vector<uint64_t>{1, 2})) << "one generation for the burst";
    EXPECT_EQ(pub::statusJson(*L::byId(h.link.id)).at("state"), "current");
    EXPECT_EQ(backing(vaultId, "/op-svc.txt"), held(h, objectIdOf(vaultId, "/op-svc.txt")));
    EXPECT_EQ(s.backend->chains, 2u);
    EXPECT_EQ(s.backend->deliveries[h.link.id], 2u);
}

// Two copies, one link down: the other is current; the down one is behind with its next attempt on the row, and a
// restarted service resumes it without a change.
TEST_F(OpaquePublisherDbTest, TheServiceKeepsOneCopyCurrentWhileAnotherIsDownAndResumesItOnStart) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-two.txt", "OP-PLAINTEXT-MARKER-TWO-COPIES words");
    const auto down = host(vaultId);
    const auto upHost = host(vaultId);
    downPeers.insert(down.peer.id);
    {
        Service s({down.link.id, upHost.link.id});
        s.at(20'000);
        EXPECT_EQ(generationsOf(upHost), std::vector<uint64_t>{1});
        EXPECT_TRUE(generationsOf(down).empty());
        const auto st = pub::statusJson(*L::byId(down.link.id));
        EXPECT_EQ(st.at("state"), "behind");
        EXPECT_EQ(st.at("reason"), std::string(pub::kLinkDown));
        EXPECT_EQ(st.at("attempts"), 1);
        EXPECT_EQ(st.at("next_attempt_at"), 20'023);
        EXPECT_EQ(st.at("behind_since"), 20'000);
        EXPECT_EQ(pub::statusJson(*L::byId(upHost.link.id)).at("state"), "current");
        s.at(20'022);
        EXPECT_EQ(s.backend->deliveries[down.link.id], 1u) << "not before its backoff";
    }
    downPeers.clear();
    Service restarted({down.link.id, upHost.link.id});
    restarted.at(20'010);   // before the old backoff: a start resumes at once
    EXPECT_EQ(generationsOf(down), std::vector<uint64_t>{1});
    const auto st = pub::statusJson(*L::byId(down.link.id));
    EXPECT_EQ(st.at("state"), "current");
    EXPECT_EQ(st.at("attempts"), 0);
    EXPECT_TRUE(st.at("next_attempt_at").is_null());
    EXPECT_TRUE(st.at("behind_since").is_null());
    EXPECT_EQ(restarted.backend->deliveries[upHost.link.id], 0u) << "the current copy is not asked anything";
}

// A copy behind for more than a day raises system.storage.opaque_copy_behind as a warning while it is retried; one that
// failed (needs a person) raises it at once, as an error; current again, it clears.
TEST_F(OpaquePublisherDbTest, ACopyBehindForADayRaisesTheHealthFindingAndCurrentClearsIt) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-health.txt", "OP-PLAINTEXT-MARKER-HEALTH words");
    const auto h = host(vaultId);
    downPeers.insert(h.peer.id);
    Service s({h.link.id});
    s.at(20'000);
    const auto ours = [&](const std::time_t now) {
        auto all = db::query::mirror::OpaqueLinkPublish::behindSince(
            now - std::chrono::duration_cast<std::chrono::seconds>(stats::model::kOpaqueCopyBehindAfter).count());
        std::erase_if(all, [&](const auto& b) { return b.link_id != h.link.id; });
        return all;
    };
    const auto finding = [&](const std::time_t now) {
        stats::model::DashboardCardSummary card;
        card.severity = "healthy";
        stats::model::addOpaqueCopyBehindFinding(card, ours(now));
        return card;
    };
    EXPECT_TRUE(ours(20'000 + 86'399).empty()) << "not before a day";
    auto card = finding(20'000 + 86'400);
    ASSERT_EQ(card.warnings.size(), 1u);
    EXPECT_EQ(card.warnings.front().code, "system.storage.opaque_copy_behind");
    EXPECT_NE(card.warnings.front().message.find("vault " + std::to_string(vaultId) + " (link " +
                                                 std::to_string(h.link.id) + ")"),
              std::string::npos)
        << card.warnings.front().message;

    // Retried for a day (the behind_since stays the first one), then a typed failure that needs a person: an error.
    s.at(20'000 + 86'400);
    const auto copyUid = hostUidOf.at(h.peer.id);
    hostUidOf[h.peer.id] = vl::keykit::toBase32(vl::keykit::newUid());   // the host no longer holds the copy
    downPeers.clear();
    sql("UPDATE opaque_link_publish SET reconciled = FALSE WHERE link_id = " + std::to_string(h.link.id));
    s.at(*s.service->link(h.link.id)->due);
    auto st = pub::statusJson(*L::byId(h.link.id));
    EXPECT_EQ(st.at("state"), "failed");
    EXPECT_EQ(st.at("reason"), std::string(pub::kCopyMissing));
    EXPECT_EQ(st.at("behind_since"), 20'000);
    EXPECT_TRUE(st.at("next_attempt_at").is_null());
    EXPECT_TRUE(s.service->link(h.link.id)->needs_person);
    card = finding(*s.now);
    ASSERT_EQ(card.errors.size(), 1u);
    EXPECT_NE(card.errors.front().message.find(", host_copy_missing) has failed"), std::string::npos)
        << card.errors.front().message;
    // A failed copy is raised at once, whatever the day threshold says.
    auto atOnce = db::query::mirror::OpaqueLinkPublish::behindSince(0);
    std::erase_if(atOnce, [&](const auto& b) { return b.link_id != h.link.id; });
    ASSERT_EQ(atOnce.size(), 1u);
    EXPECT_EQ(atOnce.front().state, "failed");

    // Fixed there, a manual sync through the service (the console's background sync) brings it back: cleared.
    hostUidOf[h.peer.id] = copyUid;
    vh::mirror::opaque::PublishService::setActiveForTesting(s.service);
    const auto row = ops::opaque_mirrors::sync(superUser, std::to_string(h.link.id), true);
    EXPECT_EQ(ops::opaque_mirrors::toJson(row).at("publish").at("state"), "publishing");
    EXPECT_FALSE(s.service->link(h.link.id)->needs_person);
    s.at(*s.now + 1);
    st = pub::statusJson(*L::byId(h.link.id));
    EXPECT_EQ(st.at("state"), "current") << st.dump();
    EXPECT_TRUE(ours(*s.now + 86'400 * 3).empty());
    EXPECT_TRUE(finding(*s.now + 86'400 * 3).warnings.empty());
}

// #554 slice F through the service: a link coming up runs the replay check (the one link-up hook) before anything is
// delivered. A host that rolled back is failed with its typed reason (needs a person): the recorded head is kept,
// nothing is sent, and system.storage.opaque_copy_behind is raised at once. A manual sync checks again and stays failed
// while the host's chain is still wrong.
TEST_F(OpaquePublisherDbTest, TheServiceChecksACopyForReplayWhenItsLinkComesUpAndStopsOneThatRolledBack) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-replay.txt", "OP-PLAINTEXT-MARKER-REPLAY first words");
    const auto h = host(vaultId, 3);
    ASSERT_EQ(sync(h).state.state, "current");
    write(vaultId, "/op-replay.txt", "OP-PLAINTEXT-MARKER-REPLAY second words");
    ASSERT_EQ(sync(h).state.state, "current");
    ASSERT_EQ(pub::statusJson(*L::byId(h.link.id)).at("generation"), 2);
    Service s({h.link.id});
    s.at(20'000);   // start: current at the head, nothing asked
    EXPECT_EQ(s.backend->deliveries[h.link.id], 0u);

    // The host serves generation 1 as its head again.
    const auto copy = std::to_string(h.copy.vault_id);
    sql("DELETE FROM opaque_manifest_generation WHERE vault_id = " + copy + " AND generation = 2");
    sql("UPDATE opaque_vault SET head_generation = 1 WHERE vault_id = " + copy);
    const auto puts = [] {
        std::scoped_lock lock(capture->mutex);
        return std::ranges::count_if(capture->targets, [](const std::string& t) { return t.starts_with("PUT "); });
    };
    const auto before = puts();

    *s.now = 20'010;
    s.service->linkUp(h.peer.id);
    s.at(20'010);
    EXPECT_EQ(s.backend->checks[h.link.id], 1u);
    EXPECT_EQ(s.backend->deliveries[h.link.id], 0u) << "nothing delivered to a copy that rolled back";
    auto st = pub::statusJson(*L::byId(h.link.id));
    EXPECT_EQ(st.at("state"), "failed");
    EXPECT_EQ(st.at("reason"), std::string(pub::kHostRolledBack)) << st.dump();
    EXPECT_EQ(st.at("generation"), 2) << "the record is kept";
    EXPECT_TRUE(st.at("next_attempt_at").is_null());
    EXPECT_TRUE(s.service->link(h.link.id)->needs_person);
    EXPECT_FALSE(s.service->link(h.link.id)->due);
    EXPECT_EQ(puts(), before);

    // Raised at once, as an error.
    auto atOnce = db::query::mirror::OpaqueLinkPublish::behindSince(0);
    std::erase_if(atOnce, [&](const auto& b) { return b.link_id != h.link.id; });
    ASSERT_EQ(atOnce.size(), 1u);
    EXPECT_EQ(atOnce.front().state, "failed");
    stats::model::DashboardCardSummary card;
    card.severity = "healthy";
    stats::model::addOpaqueCopyBehindFinding(card, atOnce);
    ASSERT_EQ(card.errors.size(), 1u);
    EXPECT_EQ(card.errors.front().code, "system.storage.opaque_copy_behind");
    EXPECT_NE(card.errors.front().message.find(", host_chain_rolled_back) has failed"), std::string::npos)
        << card.errors.front().message;

    // Not retried on its own (a change, another link-up), and a manual sync checks again: still failed, nothing sent.
    write(vaultId, "/op-replay.txt", "OP-PLAINTEXT-MARKER-REPLAY third words");
    *s.now = 20'100;
    s.service->noteChanged(vaultId);
    s.service->linkUp(h.peer.id);
    s.at(20'200);
    EXPECT_EQ(s.backend->checks[h.link.id], 1u);
    EXPECT_EQ(s.backend->deliveries[h.link.id], 0u);
    vh::mirror::opaque::PublishService::setActiveForTesting(s.service);
    (void)ops::opaque_mirrors::sync(superUser, std::to_string(h.link.id), true);
    s.at(20'201);
    EXPECT_EQ(s.backend->deliveries[h.link.id], 1u) << "the manual sync's delivery checked the chain first";
    st = pub::statusJson(*L::byId(h.link.id));
    EXPECT_EQ(st.at("state"), "failed");
    EXPECT_EQ(st.at("reason"), std::string(pub::kHostRolledBack));
    EXPECT_EQ(st.at("generation"), 2);
    EXPECT_TRUE(s.service->link(h.link.id)->needs_person);
    EXPECT_EQ(puts(), before);
    EXPECT_EQ(opq::record(h.copy.vault_id).head, 1u) << "nothing overwritten there";
}

// Key rotation re-seals every file without a journal entry: its pass tells the service (ChangeLog::notifyResealed), the
// vault publishes once after the quiet period and the copy gets the new ciphertext.
TEST_F(OpaquePublisherDbTest, AKeyRotationIsPublishedOnceThoughNothingIsJournaled) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-rot-one.txt", "OP-PLAINTEXT-MARKER-ROTATION one");
    write(vaultId, "/op-rot-two.txt", "OP-PLAINTEXT-MARKER-ROTATION two");
    const auto h = host(vaultId);
    Service s({h.link.id});
    s.at(20'000);
    ASSERT_EQ(generationsOf(h), std::vector<uint64_t>{1});
    const auto before = objectIdOf(vaultId, "/op-rot-one.txt");

    (void)db::query::fs::ChangeLog::sequence();
    db::query::fs::ChangeLog::setObserver([svc = s.service](const db::query::fs::Sequenced& q) { svc->noteSequenced(q); });
    const auto engine = engineOf(vaultId);
    engine->encryptionManager->prepare_key_rotation();
    keyBytes.emplace_back(engine->encryptionManager->currentKey().key->bytes().begin(),
                          engine->encryptionManager->currentKey().key->bytes().end());
    const auto deps = std::make_shared<const sync::rotation::Deps>(sync::rotation::runtimeDeps(engine));
    const auto pass = sync::rotation::passDeps(engine, deps, [deps](const std::vector<std::shared_ptr<fs::model::File>>& f) {
        return sync::rotation::rotateRange(f, 0, f.size(), *deps);
    });
    *s.now = 20'100;
    const auto result = sync::rotation::runPass(pass);
    ASSERT_EQ(result.status, sync::rotation::PassStatus::Finished);
    EXPECT_EQ(result.batch.rotated, 2u);
    EXPECT_EQ(s.service->vaultDue(vaultId), 20'102) << "one publish after the rotation, through the debounce";
    const auto sequenced = db::query::fs::ChangeLog::sequence();
    for (const auto& v : sequenced.vaults) EXPECT_NE(v.vault_id, vaultId) << "rotation is not journaled";

    s.at(20'102);
    EXPECT_EQ(generationsOf(h), (std::vector<uint64_t>{1, 2}));
    EXPECT_EQ(s.backend->chains, 2u);
    const auto after = objectIdOf(vaultId, "/op-rot-one.txt");
    EXPECT_NE(after, before) << "re-sealed: a new generation of the file";
    EXPECT_EQ(backing(vaultId, "/op-rot-one.txt"), held(h, after));
    EXPECT_EQ(pub::statusJson(*L::byId(h.link.id)).at("state"), "current");
    // #554: the rotation made a new claim verifier, sent before the generation that carries the new ciphertext.
    const auto current = engine->encryptionManager->currentKey();
    EXPECT_EQ(opq::claimVerifier(h.copy.vault_id),
              vh::mirror::opaque::claim::verifierFor(current.key->bytes(), *db::query::vault::Vault::getVault(vaultId)->uid,
                                                     current.version, holderFp()));
    EXPECT_EQ(db::query::mirror::OpaqueLinkPublish::get(h.link.id).claim_key_version_sent, current.version);
}

// #554: the claim verifier reaches a copy before its first generation, derived from the vault's current key version
// (never the key, never logged); repeated deliveries send it again only when the key version changed; a host whose
// hello does not name opaque_claim (an older server) gets none, and publishing to it goes on.
TEST_F(OpaquePublisherDbTest, TheClaimVerifierIsSentBeforeTheFirstGenerationAndOnlyToAHostThatTakesIt) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-verifier.txt", "OP-PLAINTEXT-MARKER-VERIFIER first");
    const auto h = host(vaultId);
    const auto verifiers = [&] {
        std::scoped_lock lock(capture->mutex);
        return std::ranges::count_if(capture->sent, [](const std::string& m) {
            return m.starts_with(std::string(wire::kVerifier) + " ");
        });
    };
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 1);
    const auto engine = engineOf(vaultId);
    const auto current = engine->encryptionManager->currentKey();
    const auto uid = *db::query::vault::Vault::getVault(vaultId)->uid;
    EXPECT_EQ(opq::claimVerifier(h.copy.vault_id),
              vh::mirror::opaque::claim::verifierFor(current.key->bytes(), uid, current.version, holderFp()));
    EXPECT_EQ(db::query::mirror::OpaqueLinkPublish::get(h.link.id).claim_key_version_sent, current.version);
    EXPECT_EQ(opq::claimHolderFingerprint(h.copy.vault_id), vh::mirror::opaque::ownFingerprint())
        << "bound to the holder's key as the owner pinned it (the newest of its pinned keys)";
    EXPECT_EQ(db::query::mirror::OpaqueLinkPublish::get(h.link.id).claim_holder_fingerprint_sent,
              vh::mirror::opaque::ownFingerprint());
    {
        // Before any generation: the first lane PUT comes after the verifier.
        std::scoped_lock lock(capture->mutex);
        const auto v = std::ranges::find_if(capture->sent, [](const std::string& m) {
            return m.starts_with(std::string(wire::kVerifier) + " ");
        });
        const auto put = std::ranges::find_if(capture->sent, [](const std::string& m) { return m.starts_with("PUT "); });
        EXPECT_LT(v - capture->sent.begin(), put - capture->sent.begin());
    }
    write(vaultId, "/op-verifier.txt", "OP-PLAINTEXT-MARKER-VERIFIER second");
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 1) << "the same key version: not sent again";

    noClaimFeature = true;
    const auto vault2 = coreVault();
    write(vault2, "/op-verifier-old.txt", "OP-PLAINTEXT-MARKER-VERIFIER older host");
    const auto old = host(vault2);
    ASSERT_EQ(sync(old).state.state, "current") << "an older host is still published to";
    EXPECT_FALSE(opq::claimVerifier(old.copy.vault_id)) << "and holds no verifier: no claim over the link";
    EXPECT_EQ(verifiers(), 1);
}

// #554, the verifier bound to the holder (spec 03 §5.9): the owner binds it to the newest attestation key it pinned for
// the host and sends it again when that pinned key changes. A host whose current key is not the one stated refuses it
// (opaque_claim_key_stale) and drops the verifier and envelopes it held; the delivery still goes on, and the refusal
// is not repeated until something changes. Pinned back to the host's current key, the next delivery binds to it again.
TEST_F(OpaquePublisherDbTest, TheVerifierIsBoundToTheHostsPinnedKeyAndSentAgainWhenThatPinChanges) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-pin.txt", "OP-PLAINTEXT-MARKER-PIN first");
    const auto h = host(vaultId);
    const auto verifiers = [&] {
        std::scoped_lock lock(capture->mutex);
        return std::ranges::count_if(capture->sent, [](const std::string& m) {
            return m.starts_with(std::string(wire::kVerifier) + " ");
        });
    };
    ASSERT_EQ(sync(h).state.state, "current");
    ASSERT_EQ(verifiers(), 1);
    ASSERT_TRUE(opq::claimVerifier(h.copy.vault_id));

    // The owner's pin goes stale: the newest key pinned for the host is not the host's current one.
    const vh::peer::Key32 stale{0x55};
    pinHostKeys(h.peer, {ownAttestKey(), stale});
    write(vaultId, "/op-pin.txt", "OP-PLAINTEXT-MARKER-PIN second");
    const auto r = sync(h);
    EXPECT_EQ(r.state.state, "current") << "the copy is still published to";
    EXPECT_EQ(verifiers(), 2) << "another pinned key: sent again";
    EXPECT_FALSE(opq::claimVerifier(h.copy.vault_id)) << "refused, and the verifier it held is dropped";
    EXPECT_FALSE(opq::claimHolderFingerprint(h.copy.vault_id));
    EXPECT_EQ(db::query::mirror::OpaqueLinkPublish::get(h.link.id).claim_holder_fingerprint_sent,
              vh::mirror::opaque::fingerprintOf(stale));
    write(vaultId, "/op-pin.txt", "OP-PLAINTEXT-MARKER-PIN third");
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 2) << "nothing changed: the refusal is not repeated";

    pinHostKeys(h.peer, {stale, ownAttestKey()});
    write(vaultId, "/op-pin.txt", "OP-PLAINTEXT-MARKER-PIN fourth");
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 3) << "the host's current key pinned again: sent again";
    const auto current = engineOf(vaultId)->encryptionManager->currentKey();
    EXPECT_EQ(opq::claimVerifier(h.copy.vault_id),
              vh::mirror::opaque::claim::verifierFor(current.key->bytes(), *db::query::vault::Vault::getVault(vaultId)->uid,
                                                     current.version, holderFp()));
    EXPECT_EQ(opq::claimHolderFingerprint(h.copy.vault_id), vh::mirror::opaque::ownFingerprint());

    // The host itself: a verifier stating another key is refused with the typed code, whatever its verifier.
    const json p{{"vault_uid", hostUidOf.at(h.peer.id)},
                 {"verifier", std::string(64, 'a')},
                 {"holder_key_fingerprint", vh::mirror::opaque::fingerprintOf(stale)}};
    try {
        (void)vh::mirror::opaque::verifierReceived(selfCore, p);
        ADD_FAILURE() << "a verifier bound to another key was recorded";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "opaque_claim_key_stale");
    }
    EXPECT_FALSE(opq::claimVerifier(h.copy.vault_id));
}

// #554, a kit alone claims (spec 03 §5.10): with the verifier the copy gets the claim token wrapped to each usable
// recovery recipient of the vault, and each opens with that recipient's seed to the token whose hash is the verifier.
// A recipient added or revoked sends the verifier and its envelopes again (the revoked one's envelope is not among
// them); a key rotation replaces them with the new version's; a host whose hello lacks opaque_claim_kit gets the
// verifier alone. The envelopes hold no key byte (the capture check).
TEST_F(OpaquePublisherDbTest, TheClaimEnvelopesGoWithTheVerifierToEachRecoveryRecipientAndAreReplacedAsAWhole) {
    namespace claim = vh::mirror::opaque::claim;
    const auto vaultId = coreVault();
    write(vaultId, "/op-envelope.txt", "OP-PLAINTEXT-MARKER-ENVELOPE first");
    const auto uid = *db::query::vault::Vault::getVault(vaultId)->uid;
    const auto engine = engineOf(vaultId);
    const auto enroll = [&](const vl::keykit::RecoverySeed& seed, const std::string& label) {
        secrets.push_back(label);
        return ops::recovery_recipients::add(superUser, {.vault_id = vaultId,
                                                         .public_key = crypto::util::b64_encode(seed.x25519PublicKey()),
                                                         .label = label},
                                             ops::vault_keys::Channel::Cli);
    };
    const auto seedA = vl::keykit::RecoverySeed::generate();
    const auto seedB = vl::keykit::RecoverySeed::generate();
    (void)enroll(seedA, "op-envelope-kit-a");
    const auto h = host(vaultId);
    const auto verifiers = [&] {
        std::scoped_lock lock(capture->mutex);
        return std::ranges::count_if(capture->sent, [](const std::string& m) {
            return m.starts_with(std::string(wire::kVerifier) + " ");
        });
    };
    // Which seeds open the copy's envelopes, each to the token whose hash is the verifier, of the current version.
    const auto opens = [&](const vl::keykit::RecoverySeed& seed) {
        const auto current = engine->encryptionManager->currentKey();
        const auto verifier = opq::claimVerifier(h.copy.vault_id);
        int n = 0;
        for (const auto& e : opq::claimEnvelopes(h.copy.vault_id)) {
            try {
                const auto t = claim::unwrapToken(e, holderFp(), seed.x25519SecretKey().bytes());
                EXPECT_EQ(t.key_version, current.version);
                EXPECT_EQ(t.vault_uid, uid);
                EXPECT_EQ(claim::verifierOf(t.token), verifier.value_or(""));
                ++n;
            } catch (const vl::keykit::kev1::Error& x) {
                EXPECT_EQ(x.code(), vl::keykit::kev1::ErrorCode::RecipientMismatch);
            }
        }
        return n;
    };
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 1);
    EXPECT_EQ(opq::claimEnvelopes(h.copy.vault_id).size(), 1u);
    EXPECT_EQ(opens(seedA), 1);
    EXPECT_EQ(opens(seedB), 0);
    EXPECT_TRUE(db::query::mirror::OpaqueLinkPublish::get(h.link.id).claim_recipients_sent);

    write(vaultId, "/op-envelope.txt", "OP-PLAINTEXT-MARKER-ENVELOPE second");
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 1) << "the same version and recipients: nothing sent again";

    const auto grantB = enroll(seedB, "op-envelope-kit-b");
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 2) << "a recipient added: the verifier and its envelopes again";
    EXPECT_EQ(opq::claimEnvelopes(h.copy.vault_id).size(), 2u);
    EXPECT_EQ(opens(seedA), 1);
    EXPECT_EQ(opens(seedB), 1);

    (void)ops::recovery_recipients::revoke(superUser, vaultId, grantB.recipient.grant_id, ops::vault_keys::Channel::Cli);
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 3) << "a recipient revoked: sent again without its envelope";
    EXPECT_EQ(opq::claimEnvelopes(h.copy.vault_id).size(), 1u);
    EXPECT_EQ(opens(seedB), 0) << "the revoked recipient's envelope is not kept";

    const auto before = engine->encryptionManager->currentKey().version;
    engine->encryptionManager->prepare_key_rotation();
    keyBytes.emplace_back(engine->encryptionManager->currentKey().key->bytes().begin(),
                          engine->encryptionManager->currentKey().key->bytes().end());
    ASSERT_GT(engine->encryptionManager->currentKey().version, before);
    ASSERT_EQ(sync(h).state.state, "current");
    EXPECT_EQ(verifiers(), 4) << "a new key version: the new token's verifier and envelopes";
    EXPECT_EQ(opens(seedA), 1) << "of the new version only: the retired version's envelope was replaced";

    noKitFeature = true;
    const auto vault2 = coreVault();
    write(vault2, "/op-envelope-old.txt", "OP-PLAINTEXT-MARKER-ENVELOPE older host");
    const auto old = host(vault2);
    ASSERT_EQ(sync(old).state.state, "current");
    EXPECT_TRUE(opq::claimVerifier(old.copy.vault_id)) << "a host without kit claims holds the verifier";
    EXPECT_TRUE(opq::claimEnvelopes(old.copy.vault_id).empty()) << "and no envelope: a kit alone can't claim its copy";
    EXPECT_FALSE(db::query::mirror::OpaqueLinkPublish::get(old.link.id).claim_recipients_sent);
}

// The journal's observer is set only while this server has accepted copies; once the last goes the ws change push
// with no subscriber returns early again and leaves the journal unsequenced.
TEST_F(OpaquePublisherDbTest, TheJournalIsSequencedForTheServiceOnlyWhileThereAreCopies) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-watch.txt", "OP-PLAINTEXT-MARKER-WATCH words");
    const auto h = host(vaultId);
    Service s({h.link.id});
    s.service->watchWithoutRunningForTesting();
    s.at(20'000);
    ASSERT_TRUE(db::query::fs::ChangeLog::hasObserver());
    protocols::ws::ChangeNotifier notifier;

    *s.now = 20'050;
    write(vaultId, "/op-watch.txt", "OP-PLAINTEXT-MARKER-WATCH again");
    notifier.tick();
    EXPECT_EQ(s.service->vaultDue(vaultId), 20'052) << "sequenced with no subscriber, for the service";

    sql("UPDATE opaque_link SET state = 'cancelled', finished_at = now() WHERE id = " + std::to_string(h.link.id));
    s.service->linksChanged();
    s.at(20'060);
    EXPECT_FALSE(db::query::fs::ChangeLog::hasObserver()) << "the last copy went";
    ASSERT_FALSE(protocols::ws::SyncNotifier::instance()->followed())
        << "a suite before this one left a session following sync progress: the journal is sequenced for it too";
    write(vaultId, "/op-watch-two.txt", "OP-PLAINTEXT-MARKER-WATCH another");
    const auto revision = db::query::fs::ChangeLog::revision();
    notifier.tick();
    EXPECT_EQ(db::query::fs::ChangeLog::revision(), revision) << "nobody subscribed, no observer: nothing sequenced";
    EXPECT_GT(db::query::fs::ChangeLog::sequence().numbered, 0u) << "the change waits for the next sequencer";
    sql("UPDATE opaque_link SET state = 'linked', finished_at = NULL WHERE id = " + std::to_string(h.link.id));
}

// ===================================================================================================== the host side

TEST_F(OpaquePublisherDbTest, TheHostAnswersOnlyTheCopysKeyOwner) {
    const auto vaultId = coreVault();
    write(vaultId, "/op-owner.txt", "OP-PLAINTEXT-MARKER-OWNER its words");
    const auto h = host(vaultId);
    ASSERT_EQ(sync(h).state.state, "current");
    const json p{{"vault_uid", hostUidOf.at(h.peer.id)}};
    EXPECT_NO_THROW((void)vh::mirror::opaque::generationsReceived(selfCore, p));
    // Another linked server, and the owner's node id from a row whose pinned keys are not the copy's: not_found alike.
    const auto stranger = newPeer("stranger", vh::peer::Key32{0x23});
    auto impostor = stranger;
    impostor.node_id = selfCore.node_id;
    for (const auto& who : {stranger, impostor}) {
        EXPECT_THROW((void)vh::mirror::opaque::generationsReceived(who, p), ops::NotFound);
        EXPECT_THROW((void)vh::mirror::opaque::deleteReceived(
                         who, {{"vault_uid", p.at("vault_uid")}, {"ids", {*heldIds(h).begin()}}}),
                     ops::NotFound);
    }
    EXPECT_THROW((void)vh::mirror::opaque::generationsReceived(
                     selfCore, {{"vault_uid", vl::keykit::toBase32(vl::keykit::newUid())}}),
                 ops::NotFound);
    EXPECT_THROW((void)vh::mirror::opaque::objectsReceived(selfCore, {{"vault_uid", p.at("vault_uid")}, {"path", "/"}}),
                 ops::Invalid);
    EXPECT_EQ(heldIds(h).size(), opq::objects(h.copy.vault_id).size());
}

}
