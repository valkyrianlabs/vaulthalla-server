// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Opaque vaults (#553, part of #552; .claude/context/opaque-vaults.md, migration 184): a vault this node hosts as
// ciphertext only, for a key owner elsewhere. The store (vault/opaque/Store.hpp): creation without keys, a tree or an
// engine; objects checked byte for byte; manifest generations accepted only when they follow the head (replay, gap,
// conflict refused with a typed error); deletion only on the owner's instruction; the read-outs; a dump readable
// without this node that gives back every object and generation byte for byte. The gate (vault/opaque/Gate.hpp): every
// surface answers with the one typed refusal, mapped the same way by ws, the CLI, HTTP and FUSE; the database backstop
// refuses what a surface missed. And a scan: no name, path or key in any row or log line of the vault.

#include "../helpers/db_suite.hpp"
#include "../helpers/parity.hpp"
#include "../helpers/share_fakes.hpp"
#include "../helpers/ustar.hpp"

#include "audit/Trail.hpp"
#include "db/Transactions.hpp"
#include "db/query/cloud/Storage.hpp"
#include "db/query/mirror/Start.hpp"
#include "db/query/vault/Opaque.hpp"
#include "db/query/vault/Vault.hpp"
#include "identities/Manager.hpp"
#include "identities/User.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "ops/OpaqueVaults.hpp"
#include "ops/S3Gateway.hpp"
#include "ops/Users.hpp"
#include "ops/VaultKeys.hpp"
#include "ops/VaultRemote.hpp"
#include "ops/Vaults.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/handler/Common.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/ws/core/Refusal.hpp"
#include "protocols/ws/handler/fs/Storage.hpp"
#include "protocols/ws/handler/vault/Vaults.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "share/Manager.hpp"
#include "share/Token.hpp"
#include "share/Types.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Gate.hpp"
#include "vault/opaque/Store.hpp"

#include <fmt/format.h>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>
#include <spdlog/sinks/ringbuffer_sink.h>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <vector>

namespace vh::test_opaque_vault_db {

namespace opq = vh::vault::opaque;
namespace stdfs = std::filesystem;
using json = nlohmann::json;
using UserPtr = std::shared_ptr<identities::User>;
using Reason = opq::GenerationRefused::Reason;

std::string ovTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "o" +
           std::to_string(n.fetch_add(1));
}

// Bytes that stand for ciphertext: this node never interprets them.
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

std::string fileBytes(const stdfs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

class OpaqueVaultDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("opaque_vault")) return;
        router = test::parity::shellRouter();
        protocols::shell::commands::vault::registerCommands(router);
        protocols::shell::commands::registerFsCommands(router);
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    struct Hosted {
        opq::Record record;
        std::string owner;   // the key owner's node id
    };

    static Hosted host(const std::string& name = "Finance") {
        const auto t = ovTag();
        const auto record = opq::create({.display_name = name + " " + t, .vault_uid = vl::keykit::newUid(),
                                         .owner = {.node_id = "node-owner-" + t, .key_fingerprint = "fp-" + t}});
        return {record, record.owner.node_id};
    }

    static opq::PutOutcome put(const Hosted& v, const opq::ObjectId& id, const std::string& bytes, const uint64_t seq,
                               const std::optional<std::string>& statedHash = std::nullopt,
                               const std::optional<uint64_t> statedSize = std::nullopt) {
        std::istringstream in(bytes);
        return opq::putObject(v.record.vault_id, v.owner,
                              {.id = id, .seq = seq, .size = statedSize.value_or(bytes.size()),
                               .hash = statedHash.value_or(blake(bytes))},
                              in);
    }

    static opq::Generation commit(const Hosted& v, const uint64_t generation, const std::optional<std::string>& parent,
                                  const std::string& manifest, const std::vector<opq::ObjectId>& introduces = {},
                                  const std::optional<std::string>& statedHash = std::nullopt) {
        std::istringstream in(manifest);
        return opq::commitGeneration(v.record.vault_id, v.owner,
                                     {.generation = generation, .parent_hash = parent, .size = manifest.size(),
                                      .hash = statedHash.value_or(blake(manifest)), .introduces = introduces},
                                     in);
    }

    template <class F>
    static std::string refusalCode(F&& f) {
        try {
            f();
        } catch (const ops::Refused& e) {
            return e.code;
        } catch (const std::exception& e) {
            return std::string("other: ") + e.what();
        }
        return "none";
    }

    template <class F>
    static std::optional<Reason> generationRefusal(F&& f) {
        try {
            f();
        } catch (const opq::GenerationRefused& e) {
            EXPECT_EQ(e.code, opq::kGenerationRefused);
            return e.reason;
        }
        return std::nullopt;
    }

    template <class F>
    static void expectOpaque(F&& f, const uint32_t vaultId, const std::string& what) {
        try {
            f();
            ADD_FAILURE() << what << ": not refused";
        } catch (const opq::Refused& e) {
            EXPECT_EQ(e.code, opq::kCode) << what;
            EXPECT_EQ(e.vault_id, vaultId) << what;
        } catch (const std::exception& e) {
            ADD_FAILURE() << what << ": refused with something else: " << e.what();
        }
    }

    static uint64_t count(const std::string& statement) {
        return db::Transactions::exec("ov count", [&](pqxx::work& txn) {
            return txn.exec(statement).one_field().as<uint64_t>();
        });
    }

    static void sql(const std::string& statement) {
        db::Transactions::exec("ov sql", [&](pqxx::work& txn) { txn.exec(statement); });
    }

    static bool refusedBySql(const std::string& statement) {
        try {
            sql(statement);
            return false;
        } catch (const std::exception& e) {
            return std::string(e.what()).find("opaque_vault") != std::string::npos;
        }
    }

    static UserPtr ordinaryUser() {
        const auto created = ops::users::create(superUser, {.name = "ov_user_" + ovTag(), .role = "unprivileged",
                                                            .password = std::string("Opaque-Vault-Pass-123")});
        return identities::manager().user(created.user->id);
    }

    static std::pair<int, std::string> cli(const std::string& line) { return test::parity::cli(*router, line, superUser); }

    // A dump's archive in memory, as the sink received it; `announced` is what begin said.
    struct Dumped {
        opq::DumpResult result;
        std::vector<uint8_t> archive;
        uint64_t announced{};
    };
    template <class Dump>
    static Dumped collect(Dump&& run) {
        Dumped d;
        const opq::DumpSink sink{.begin = [&](const uint64_t n) { d.announced = n; },
                                 .write = [&](std::span<const uint8_t> b) { d.archive.insert(d.archive.end(), b.begin(), b.end()); }};
        d.result = run(sink);
        return d;
    }
    static Dumped dumpOf(const uint32_t vaultId) {
        return collect([&](const opq::DumpSink& sink) { return opq::dump(vaultId, sink); });
    }
    // The archive extracted as `tar -xf` would; returns its top directory (what readDump reads).
    static stdfs::path extracted(const Dumped& d) {
        const auto into = root / ("dump-" + ovTag());
        stdfs::create_directories(into);
        (void)test::ustar::extract(d.archive, into);
        return into / d.result.root;
    }
};

// ---- creation ----------------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, AnOpaqueVaultHasNoKeysTreeEngineOrSync) {
    const auto v = host();
    const auto id = v.record.vault_id;
    const auto ids = std::to_string(id);
    EXPECT_TRUE(opq::isOpaque(id));
    EXPECT_EQ(count("SELECT count(*) FROM vault WHERE id = " + ids + " AND type = 'opaque' AND owner_id IS NULL"), 1u);
    for (const auto* table : {"vault_keys", "vault_keys_trashed", "fs_entry", "files_trashed", "sync", "s3",
                              "s3_gateway_bucket", "share_link"})
        EXPECT_EQ(count(std::string("SELECT count(*) FROM ") + table + " WHERE vault_id = " + ids), 0u) << table;
    EXPECT_TRUE(stdfs::is_directory(opq::vaultDirectory(v.record) / "objects"));

    const auto& storage = runtime::Deps::get().storageManager;
    expectOpaque([&] { (void)storage->getEngine(id); }, id, "getEngine");
    storage->initStorageEngines();
    expectOpaque([&] { (void)storage->getEngine(id); }, id, "getEngine after a reload");
    for (const auto& engine : storage->getEngines()) EXPECT_NE(engine->vault->id, id);
    for (const auto& vault : db::query::vault::Vault::listLiveVaults()) EXPECT_NE(vault->id, id);
    expectOpaque([&] { (void)db::query::vault::Vault::getVault(id); }, id, "getVault");

    // The gate is published from the table at startup (wireStorage) too.
    opq::resetForTesting();
    EXPECT_FALSE(opq::isOpaque(id));
    opq::reload();
    EXPECT_TRUE(opq::isOpaque(id));

    // The same vault uid twice, and bad fields.
    EXPECT_EQ(refusalCode([&] {
                  (void)opq::create({.display_name = "again", .vault_uid = v.record.vault_uid, .owner = v.record.owner});
              }),
              opq::kVaultUidTaken);
    EXPECT_THROW((void)opq::create({.display_name = "", .vault_uid = vl::keykit::newUid(), .owner = v.record.owner}),
                 ops::Invalid);
    EXPECT_THROW((void)opq::create({.display_name = "x", .vault_uid = vl::keykit::newUid(),
                                    .owner = {.node_id = "has space", .key_fingerprint = "fp"}}),
                 ops::Invalid);
    EXPECT_THROW((void)opq::readout(v.record.vault_id + 1000), ops::NotFound);
}

// ---- objects -----------------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, ObjectsAreCheckedByteForByteAndNeverChange) {
    const auto v = host();
    const auto a = vl::keykit::newUid();
    const auto bytes = cipher(70000, 1);
    EXPECT_EQ(put(v, a, bytes, 1), opq::PutOutcome::Stored);
    EXPECT_EQ(fileBytes(opq::objectPath(v.record, a)), bytes);
    const auto held = db::query::vault::Opaque::object(v.record.vault_id, a);
    ASSERT_TRUE(held);
    EXPECT_FALSE(held->generation) << "staged until a generation names it";
    EXPECT_EQ(held->hash, blake(bytes));

    EXPECT_EQ(put(v, a, bytes, 1), opq::PutOutcome::AlreadyHeld) << "a retry";
    EXPECT_EQ(refusalCode([&] { (void)put(v, a, cipher(70000, 2), 1); }), opq::kObjectConflict);
    EXPECT_EQ(refusalCode([&] { (void)put(v, a, bytes, 2); }), opq::kObjectConflict);
    EXPECT_EQ(fileBytes(opq::objectPath(v.record, a)), bytes) << "an object never changes";

    const auto b = vl::keykit::newUid();
    const auto other = cipher(4096, 3);
    EXPECT_EQ(refusalCode([&] { (void)put(v, b, other, 2, blake(other), other.size() + 1); }), opq::kSizeMismatch)
        << "short";
    EXPECT_EQ(refusalCode([&] { (void)put(v, b, other, 2, blake(other), other.size() - 1); }), opq::kSizeMismatch)
        << "long";
    EXPECT_EQ(refusalCode([&] { (void)put(v, b, other, 2, blake(bytes)); }), opq::kHashMismatch);
    EXPECT_THROW((void)put(v, b, other, 2, std::string("NOT-A-HASH")), ops::Invalid);
    EXPECT_THROW((void)put(v, b, other, 0), ops::Invalid);
    EXPECT_FALSE(db::query::vault::Opaque::object(v.record.vault_id, b)) << "nothing recorded";
    EXPECT_FALSE(stdfs::exists(opq::objectPath(v.record, b)));
    EXPECT_TRUE(stdfs::is_empty(opq::vaultDirectory(v.record) / ".staging")) << "nothing left in staging";

    std::istringstream in(other);
    EXPECT_EQ(refusalCode([&] {
                  (void)opq::putObject(v.record.vault_id, "node-someone-else",
                                       {.id = b, .seq = 2, .size = other.size(), .hash = blake(other)}, in);
              }),
              opq::kOwnerMismatch);
    EXPECT_EQ(put(v, b, other, 2), opq::PutOutcome::Stored);
    EXPECT_EQ(put(v, vl::keykit::newUid(), "", 3), opq::PutOutcome::Stored) << "an empty object is an object";
}

// ---- manifest generations ---------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, AGenerationIsAcceptedOnlyWhenItFollowsTheHead) {
    const auto v = host();
    const auto a = vl::keykit::newUid(), b = vl::keykit::newUid(), c = vl::keykit::newUid();
    ASSERT_EQ(put(v, a, cipher(100, 10), 1), opq::PutOutcome::Stored);
    ASSERT_EQ(put(v, b, cipher(200, 11), 2), opq::PutOutcome::Stored);
    ASSERT_EQ(put(v, c, cipher(300, 12), 3), opq::PutOutcome::Stored);
    const auto m1 = cipher(5000, 20), m1b = cipher(5000, 21), m2 = cipher(6000, 22), m3 = cipher(10, 23);

    // An empty vault takes generation 1 only.
    EXPECT_EQ(generationRefusal([&] { (void)commit(v, 2, blake(m1), m2); }), Reason::OutOfOrder);
    EXPECT_THROW((void)commit(v, 1, blake(m1), m1), ops::Invalid) << "generation 1 follows nothing";
    EXPECT_THROW((void)commit(v, 2, std::nullopt, m2), ops::Invalid) << "a later one states its parent";
    EXPECT_THROW((void)commit(v, 1, std::nullopt, m1, {a, a}), ops::Invalid);
    EXPECT_EQ(refusalCode([&] { (void)commit(v, 1, std::nullopt, m1, {vl::keykit::newUid()}); }),
              opq::kObjectsNotStaged);
    EXPECT_EQ(refusalCode([&] { (void)commit(v, 1, std::nullopt, m1, {a}, blake(m2)); }), opq::kHashMismatch);
    {
        std::istringstream in(m1);
        EXPECT_EQ(refusalCode([&] {
                      (void)opq::commitGeneration(v.record.vault_id, "node-someone-else",
                                                  {.generation = 1, .size = m1.size(), .hash = blake(m1)}, in);
                  }),
                  opq::kOwnerMismatch);
    }
    EXPECT_FALSE(opq::record(v.record.vault_id).head) << "nothing accepted yet";

    const auto g1 = commit(v, 1, std::nullopt, m1, {a, b});
    EXPECT_EQ(g1.generation, 1u);
    EXPECT_EQ(g1.hash, blake(m1));
    EXPECT_GT(g1.received_at, 0);
    EXPECT_EQ(opq::record(v.record.vault_id).head, 1u);
    EXPECT_EQ(fileBytes(opq::manifestPath(v.record, 1)), m1);
    EXPECT_EQ(db::query::vault::Opaque::object(v.record.vault_id, a)->generation, 1u);
    EXPECT_EQ(db::query::vault::Opaque::object(v.record.vault_id, b)->generation, 1u);
    EXPECT_FALSE(db::query::vault::Opaque::object(v.record.vault_id, c)->generation);

    // Replay (the same bytes again), conflict (other bytes at that number, or the next number on another parent), gap.
    try {
        (void)commit(v, 1, std::nullopt, m1);
        ADD_FAILURE() << "a replay was accepted";
    } catch (const opq::GenerationRefused& e) {
        EXPECT_EQ(e.reason, Reason::Replay);
        EXPECT_EQ(e.head, 1u) << "the sender re-reads from here";
        EXPECT_EQ(e.head_hash, blake(m1));
    }
    EXPECT_EQ(generationRefusal([&] { (void)commit(v, 1, std::nullopt, m1b); }), Reason::Conflict);
    EXPECT_EQ(generationRefusal([&] { (void)commit(v, 2, blake(m1b), m2); }), Reason::Conflict) << "another parent";
    EXPECT_EQ(generationRefusal([&] { (void)commit(v, 3, blake(m2), m3); }), Reason::OutOfOrder) << "a gap";
    EXPECT_EQ(fileBytes(opq::manifestPath(v.record, 1)), m1) << "the head's bytes untouched";
    EXPECT_FALSE(stdfs::exists(opq::manifestPath(v.record, 2)));
    EXPECT_FALSE(stdfs::exists(opq::manifestPath(v.record, 3)));

    // An object already in a generation can't be introduced again.
    EXPECT_EQ(refusalCode([&] { (void)commit(v, 2, blake(m1), m2, {a}); }), opq::kObjectsNotStaged);
    const auto g2 = commit(v, 2, blake(m1), m2, {c});
    EXPECT_EQ(g2.parent_hash, blake(m1));
    EXPECT_EQ(opq::record(v.record.vault_id).head, 2u);
    EXPECT_EQ(generationRefusal([&] { (void)commit(v, 2, blake(m1), m2, {}); }), Reason::Replay);
    EXPECT_EQ(generationRefusal([&] { (void)commit(v, 1, std::nullopt, m1); }), Reason::Replay) << "an older one";
    const auto g3 = commit(v, 3, blake(m2), m3);
    EXPECT_EQ(g3.generation, 3u);
    EXPECT_EQ(opq::generations(v.record.vault_id).size(), 3u) << "every generation kept";
}

// ---- deletion and retention ---------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, ObjectsGoOnlyOnTheOwnersInstruction) {
    const auto v = host();
    const auto a = vl::keykit::newUid(), b = vl::keykit::newUid(), c = vl::keykit::newUid();
    ASSERT_EQ(put(v, a, cipher(100, 30), 1), opq::PutOutcome::Stored);
    ASSERT_EQ(put(v, b, cipher(100, 31), 2), opq::PutOutcome::Stored);
    (void)commit(v, 1, std::nullopt, cipher(64, 32), {a});
    (void)commit(v, 2, blake(cipher(64, 32)), cipher(64, 33), {b});
    ASSERT_EQ(put(v, c, cipher(100, 34), 3), opq::PutOutcome::Stored);
    EXPECT_EQ(opq::objects(v.record.vault_id).size(), 3u) << "a new generation drops nothing: retention is the owner's";

    EXPECT_EQ(refusalCode([&] { (void)opq::applyDeletion(v.record.vault_id, "node-someone-else", {a}); }),
              opq::kOwnerMismatch);
    EXPECT_EQ(opq::objects(v.record.vault_id).size(), 3u);

    const auto unknown = vl::keykit::newUid();
    const auto result = opq::applyDeletion(v.record.vault_id, v.owner, {a, unknown, a, c});
    EXPECT_EQ(std::set<opq::ObjectId>(result.deleted.begin(), result.deleted.end()), (std::set<opq::ObjectId>{a, c}));
    EXPECT_EQ(result.unknown, std::vector<opq::ObjectId>{unknown});
    EXPECT_FALSE(stdfs::exists(opq::objectPath(v.record, a)));
    EXPECT_FALSE(stdfs::exists(opq::objectPath(v.record, c)));
    EXPECT_TRUE(stdfs::exists(opq::objectPath(v.record, b)));
    const auto left = opq::objects(v.record.vault_id);
    ASSERT_EQ(left.size(), 1u);
    EXPECT_EQ(left.front().id, b);
    EXPECT_EQ(opq::generations(v.record.vault_id).size(), 2u) << "the generations stay";
    EXPECT_TRUE(opq::applyDeletion(v.record.vault_id, v.owner, {}).deleted.empty());
}

// ---- read-outs -------------------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, TheReadOutsSayEverythingThisNodeKnowsAndOnlyToSuperAdmins) {
    const auto v = host("Readouts");
    auto r = opq::readout(v.record.vault_id);
    EXPECT_EQ(r.display_name, v.record.display_name);
    EXPECT_EQ(r.owner.node_id, v.owner);
    EXPECT_EQ(r.owner.key_fingerprint, v.record.owner.key_fingerprint);
    EXPECT_EQ(r.vault_uid, v.record.vault_uid);
    EXPECT_EQ(r.storage_bytes, 0u);
    EXPECT_EQ(r.object_count, 0u);
    EXPECT_FALSE(r.last_generation);

    const auto a = vl::keykit::newUid(), b = vl::keykit::newUid();
    ASSERT_EQ(put(v, a, cipher(1000, 40), 1), opq::PutOutcome::Stored);
    ASSERT_EQ(put(v, b, cipher(500, 41), 2), opq::PutOutcome::Stored);
    (void)commit(v, 1, std::nullopt, cipher(250, 42), {a});
    r = opq::readout(v.record.vault_id);
    EXPECT_EQ(r.storage_bytes, 1750u);
    EXPECT_EQ(r.object_count, 2u);
    EXPECT_EQ(r.staged_count, 1u);
    ASSERT_TRUE(r.last_generation);
    EXPECT_EQ(r.last_generation->generation, 1u);
    EXPECT_GT(r.last_generation->received_at, 0);
    const json j = r;
    EXPECT_EQ(j.at("key_owner").at("node_id"), v.owner);
    EXPECT_EQ(j.at("last_generation").at("generation"), 1);

    const auto listed = ops::opaque_vaults::list(superUser);
    EXPECT_TRUE(std::ranges::any_of(listed, [&](const auto& x) { return x.vault_id == v.record.vault_id; }));
    EXPECT_EQ(ops::opaque_vaults::get(superUser, v.record.vault_id).object_count, 2u);
    const auto user = ordinaryUser();
    EXPECT_THROW((void)ops::opaque_vaults::list(user), ops::Denied);
    EXPECT_THROW((void)ops::opaque_vaults::get(user, v.record.vault_id), ops::Denied);
    bool began = false;
    EXPECT_THROW((void)ops::opaque_vaults::dump(user, v.record.vault_id,
                                                {.begin = [&](uint64_t) { began = true; },
                                                 .write = [](std::span<const uint8_t>) {}}),
                 ops::Denied);
    EXPECT_FALSE(began) << "nothing of a refused dump leaves";
}

// ---- the dump ----------------------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, TheDumpGivesBackEveryObjectAndGenerationByteForByteWithoutThisNode) {
    const auto v = host("Dumped");
    std::map<opq::ObjectId, std::string> sent;
    for (unsigned i = 0; i < 5; ++i) {
        const auto id = vl::keykit::newUid();
        sent[id] = cipher(1000 + 333 * i, 50 + i);
        ASSERT_EQ(put(v, id, sent[id], i + 1), opq::PutOutcome::Stored);
    }
    std::vector<opq::ObjectId> ids;
    for (const auto& [id, _] : sent) ids.push_back(id);
    const auto m1 = cipher(4000, 60), m2 = cipher(4100, 61);
    (void)commit(v, 1, std::nullopt, m1, {ids[0], ids[1], ids[2]});
    (void)commit(v, 2, blake(m1), m2, {ids[3]});

    const auto dumped = collect([&](const opq::DumpSink& sink) {
        return ops::opaque_vaults::dump(superUser, v.record.vault_id, sink);
    });
    const auto& result = dumped.result;
    EXPECT_EQ(result.objects, 5u);
    EXPECT_EQ(result.generations, 2u);
    EXPECT_TRUE(result.damaged_objects.empty());
    EXPECT_EQ(result.root, opq::dumpRootName(v.record.vault_uid));
    EXPECT_EQ(dumped.announced, dumped.archive.size()) << "the size announced first is the size delivered";
    EXPECT_EQ(result.archive_bytes, dumped.archive.size());
    EXPECT_EQ(dumped.archive.size() % 512, 0u);

    // One top directory; the index is the last member.
    const auto entries = test::ustar::extract(dumped.archive);
    ASSERT_FALSE(entries.empty());
    for (const auto& e : entries) EXPECT_EQ(e.name.rfind(result.root + "/", 0), 0u) << e.name;
    EXPECT_EQ(entries.back().name, result.root + "/" + std::string(opq::kDumpIndexName));

    // Read back with nothing of this node: the extracted files and the index alone.
    const auto dir = extracted(dumped);
    const auto index = opq::readDump(dir);
    EXPECT_EQ(index.vault_uid, v.record.vault_uid);
    EXPECT_EQ(index.display_name, v.record.display_name);
    EXPECT_EQ(index.owner.node_id, v.owner);
    EXPECT_EQ(index.head, 2u);
    ASSERT_EQ(index.objects.size(), 5u);
    for (const auto& o : index.objects) {
        EXPECT_EQ(fileBytes(dir / "objects" / vl::keykit::toBase32(o.id)), sent.at(o.id));
        EXPECT_EQ(o.hash, blake(sent.at(o.id)));
    }
    ASSERT_EQ(index.generations.size(), 2u);
    EXPECT_EQ(fileBytes(dir / "manifests" / "1"), m1);
    EXPECT_EQ(fileBytes(dir / "manifests" / "2"), m2);
    EXPECT_EQ(index.generations[1].parent_hash, blake(m1));
    const auto staged = std::ranges::find_if(index.objects, [&](const auto& o) { return o.id == ids[4]; });
    ASSERT_NE(staged, index.objects.end());
    EXPECT_FALSE(staged->generation) << "a staged object is dumped as staged";
    EXPECT_TRUE(json::parse(fileBytes(dir / std::string(opq::kDumpIndexName))).is_object());

    // A copy altered after the dump is caught by the reader.
    {
        const auto victim = dir / "objects" / vl::keykit::toBase32(ids[1]);
        stdfs::remove(victim);
        std::ofstream(victim, std::ios::binary) << "tampered";
    }
    EXPECT_THROW((void)opq::readDump(dir), std::runtime_error);

    // Held bytes that rotted on this node are dumped as they are, and said to be damaged; one that is gone is left out
    // and said to be damaged too. The archive is still whole.
    {
        const auto held = opq::objectPath(v.record, ids[2]);
        stdfs::remove(held);
        std::ofstream(held, std::ios::binary) << "rotted";
        stdfs::remove(opq::manifestPath(v.record, 1));
    }
    const auto damaged = dumpOf(v.record.vault_id);
    EXPECT_EQ(damaged.result.damaged_objects, std::vector<opq::ObjectId>{ids[2]});
    EXPECT_EQ(damaged.result.damaged_generations, std::vector<uint64_t>{1});
    EXPECT_EQ(damaged.announced, damaged.archive.size());
    const auto second = extracted(damaged);
    const auto again = opq::readDump(second);
    EXPECT_EQ(again.damaged_objects, std::vector<opq::ObjectId>{ids[2]});
    EXPECT_EQ(again.damaged_generations, std::vector<uint64_t>{1});
    EXPECT_EQ(fileBytes(second / "objects" / vl::keykit::toBase32(ids[2])), "rotted");
    EXPECT_FALSE(stdfs::exists(second / "manifests" / "1"));
    EXPECT_EQ(fileBytes(second / "objects" / vl::keykit::toBase32(ids[0])), sent.at(ids[0]));
    EXPECT_EQ(fileBytes(second / "manifests" / "2"), m2);

    // A receiver that goes away abandons the dump; the next one is whole.
    int writes = 0;
    EXPECT_THROW((void)opq::dump(v.record.vault_id,
                                 {.begin = [](uint64_t) {},
                                  .write = [&](std::span<const uint8_t>) {
                                      if (++writes == 3) throw std::runtime_error("receiver gone");
                                  }}),
                 std::runtime_error);
    EXPECT_EQ(dumpOf(v.record.vault_id).result.objects, 5u);
    EXPECT_THROW((void)dumpOf(987654), ops::NotFound);
}

// ---- every refused surface -------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, EveryOtherSurfaceAnswersWithTheOneTypedRefusal) {
    using FsAction = rbac::permission::vault::FilesystemAction;
    const auto v = host("Refused");
    const auto id = v.record.vault_id;
    const auto ids = std::to_string(id);

    // File listing and reads, file changes (ws fs.*, `vh fs`, the console's content).
    expectOpaque([&] { (void)ops::fs::check(superUser, id, "/", FsAction::List); }, id, "fs check (listing)");
    expectOpaque([&] { ops::fs::mkdir(superUser, id, "/new"); }, id, "fs.dir.create");
    expectOpaque([&] { ops::fs::remove(superUser, id, "/x"); }, id, "fs.entry.delete");
    expectOpaque([&] { (void)ops::fs::authorizeUpload(superUser, id, "/up.bin"); }, id, "fs.upload.start");
    try {
        (void)protocols::ws::handler::fs::Storage::listDir(json{{"vault_id", id}, {"path", "/"}},
                                                          test::parity::ws(superUser));
        ADD_FAILURE() << "ws fs.dir.list was not refused";
    } catch (...) {
        const auto reply = protocols::ws::core::describeCurrentError();
        EXPECT_EQ(reply.data.value("code", ""), opq::kCode) << "ws fs.dir.list";
    }
    try {
        (void)protocols::ws::handler::Vaults::get(json{{"id", id}}, test::parity::ws(superUser));
        ADD_FAILURE() << "ws storage.vault.get was not refused";
    } catch (...) {
        EXPECT_EQ(protocols::ws::core::describeCurrentError().data.value("code", ""), opq::kCode) << "ws vault.get";
    }

    // Downloads and previews (the HTTP lanes resolve through http::access); the HTTP answer.
    expectOpaque([&] {
        (void)protocols::http::access::resolveUserPath(superUser, id, "/a.pdf", protocols::http::access::Need::Preview);
    }, id, "preview lane");
    expectOpaque([&] {
        (void)protocols::http::access::resolveUserPath(superUser, id, "/a.pdf", protocols::http::access::Need::Download);
    }, id, "download lane");
    protocols::http::request req{protocols::http::verb::get, "/preview", 11};
    const auto res = protocols::http::handler::errorFor(req, opq::Refused(id, "preview"));
    const auto& r = std::get<protocols::http::string_response>(res);
    EXPECT_EQ(static_cast<int>(r.result()), opq::kHttpStatus);
    EXPECT_EQ(json::parse(r.body()).value("code", ""), opq::kCode);

    // RBAC itself, super admins included.
    expectOpaque([&] {
        (void)rbac::resolver::Vault::has<FsAction>({.user = superUser, .permission = FsAction::Read, .vault_id = id,
                                                    .path = std::filesystem::path("/")});
    }, id, "rbac resolver");

    // Vault settings, removal, sync and upstream.
    expectOpaque([&] { (void)ops::vaults::get(superUser, id); }, id, "vault.get");
    expectOpaque([&] { (void)ops::vaults::update(superUser, {.id = id, .description = std::string("mine")}); }, id,
                 "vault.update");
    expectOpaque([&] { (void)ops::vaults::remove(superUser, {.id = id}); }, id, "vault.remove");
    expectOpaque([&] { (void)ops::vaults::triggerSync(superUser, id); }, id, "sync now");
    expectOpaque([&] { (void)ops::vaults::updateSync(superUser, id, {}); }, id, "sync settings");
    expectOpaque([&] {
        (void)ops::vault_remote::attach(superUser, {.vault_id = id, .api_key_id = 1, .bucket = "ov-bucket",
                                                    .storage_tier = std::nullopt});
    }, id, "sync to an upstream");
    for (const auto& vault : ops::vaults::list(superUser, {})) EXPECT_NE(vault->id, id) << "the console's list";
    for (const auto& row : ops::vaults::listAccessible(superUser)) EXPECT_NE(row.vault->id, id) << "accessible list";
    for (const auto& c : db::query::cloud::CloudStorage::candidates()) EXPECT_NE(c.vault_id, id) << "managed storage";
    for (const auto other : db::query::mirror::MirrorStart::mirrorEveryVaultCandidates(1))
        EXPECT_NE(other, id) << "offered to a linked server by 'mirror every vault'";

    // Keys: export and server-run rotation.
    expectOpaque([&] { (void)ops::vault_keys::exportVault(superUser, id, ops::vault_keys::Channel::Cli); }, id,
                 "vault.keys.export");
    expectOpaque([&] { (void)ops::vault_keys::status(superUser, id); }, id, "vault.keys.status");

    // The S3 gateway.
    expectOpaque([&] { (void)ops::s3_gateway::bindBucket(superUser, {.vault_id = id}); }, id, "gateway bucket");

    // Shares.
    {
        namespace shares = vh::test::shares;
        share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x61));
        const auto store = std::make_shared<shares::FakeStore>();
        const auto manager = std::make_shared<share::Manager>(
            store, std::make_shared<shares::FakeAuthorizer>(),
            share::ManagerOptions{.session_ttl_seconds = 600, .clock = [] { return shares::kNow; }});
        auto link = shares::makeLink(share::bit(share::Operation::Download));
        link.vault_id = id;
        EXPECT_EQ(refusalCode([&] {
                      (void)manager->createLink(rbac::Actor::human(superUser),
                                                shares::linkRequest(link, rbac::role::Vault::Reader().name));
                  }),
                  opq::kCode)
            << "share.link.create";
    }

    // The CLI: one exit code and the token, whatever the command made of it.
    for (const auto& line : {"fs ls " + ids + " /", "vault info " + ids, "vault keys export " + ids,
                             "vault keys rotate " + ids, "vault keys status " + ids}) {
        const auto [code, out] = cli(line);
        EXPECT_EQ(code, opq::kCliExitCode) << line << ": " << out;
        EXPECT_NE(out.find(opq::kCode), std::string::npos) << line << ": " << out;
    }

    // FUSE: no subtree at all (no entry under the mount root, no engine at its name), and the errno.
    EXPECT_EQ(count("SELECT count(*) FROM fs_entry WHERE vault_id = " + ids), 0u);
    const auto slug = db::Transactions::exec("ov slug", [&](pqxx::work& txn) {
        return txn.exec("SELECT slug FROM vault WHERE id = " + ids).one_field().as<std::string>();
    });
    EXPECT_FALSE(runtime::Deps::get().storageManager->resolveStorageEngine(std::filesystem::path("/") / slug));
    EXPECT_EQ(opq::kFuseErrno, EPERM);

    // An ordinary vault next to it is served as always.
    const auto plain = ops::vaults::create(superUser, {.name = "ov_plain_" + ovTag(),
                                                       .type = vault::model::VaultType::Local});
    EXPECT_NO_THROW(ops::fs::mkdir(superUser, plain->id, "/new"));
    EXPECT_TRUE(runtime::Deps::get().storageManager->getEngine(plain->id));
    const auto [code, out] = cli("fs ls " + std::to_string(plain->id) + " /");
    EXPECT_EQ(code, 0) << out;
}

// ---- the database backstop (migration 184) -----------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, TheBackstopRefusesWhatASurfaceMissed) {
    const auto v = host("Backstop");
    const auto ids = std::to_string(v.record.vault_id);
    EXPECT_TRUE(refusedBySql("INSERT INTO vault_keys (vault_id, encrypted_key, iv) VALUES (" + ids +
                             ", '\\x00'::bytea, '\\x00'::bytea)"));
    EXPECT_TRUE(refusedBySql("INSERT INTO fs_entry (vault_id, name, path) VALUES (" + ids + ", 'x', '/x')"));
    EXPECT_TRUE(refusedBySql("INSERT INTO files_trashed (vault_id, path, backing_path, base32_alias) VALUES (" + ids +
                             ", '/x', '/b', 'a')"));
    EXPECT_TRUE(refusedBySql("INSERT INTO sync (vault_id) VALUES (" + ids + ")"));
    EXPECT_TRUE(refusedBySql("INSERT INTO s3_gateway_bucket (vault_id, bucket_name) VALUES (" + ids + ", 'ov-" +
                             ovTag() + "')"));
    EXPECT_TRUE(refusedBySql("UPDATE vault SET type = 'local' WHERE id = " + ids)) << "the kind is fixed";

    // An ordinary vault can't become opaque either, nor carry an opaque_vault row.
    const auto plain = ops::vaults::create(superUser, {.name = "ov_bs_" + ovTag(), .type = vault::model::VaultType::Local});
    const auto ps = std::to_string(plain->id);
    EXPECT_TRUE(refusedBySql("UPDATE vault SET type = 'opaque' WHERE id = " + ps));
    EXPECT_TRUE(refusedBySql("INSERT INTO opaque_vault (vault_id, owner_node_id, owner_key_fingerprint) VALUES (" + ps +
                             ", 'n', 'f')"));
    EXPECT_NO_THROW(sql("UPDATE vault SET description = 'still mine' WHERE id = " + ps));
}

// ---- no name, path or key ------------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultDbTest, NoNamePathOrKeyAppearsInAnyRowOrLogLineOfTheVault) {
    // What the key owner knows and this node must never hold. The owner sends ciphertext only; this node's every row and
    // log line about the vault is scanned for these.
    const std::vector<std::string> secrets = {"Q3 board pack.pdf", "/Finance/Reports", "Reports", "draft.pdf",
                                              blake("the vault key: 0123456789abcdef0123456789abcdef")};

    auto sink = std::make_shared<spdlog::sinks::ringbuffer_sink_mt>(4096);
    sink->set_pattern("%v");
    std::vector<std::pair<std::shared_ptr<spdlog::logger>, spdlog::level::level_enum>> loggers;
    spdlog::apply_all([&](const std::shared_ptr<spdlog::logger>& l) {
        loggers.emplace_back(l, l->level());
        l->set_level(spdlog::level::trace);
        l->sinks().push_back(sink);
    });

    const auto v = host("Finance");
    const auto a = vl::keykit::newUid(), b = vl::keykit::newUid();
    ASSERT_EQ(put(v, a, cipher(2048, 70), 1), opq::PutOutcome::Stored);
    ASSERT_EQ(put(v, b, cipher(1024, 71), 2), opq::PutOutcome::Stored);
    (void)commit(v, 1, std::nullopt, cipher(512, 72), {a, b});
    (void)generationRefusal([&] { (void)commit(v, 3, blake(cipher(1, 1)), cipher(16, 73)); });
    (void)opq::applyDeletion(v.record.vault_id, v.owner, {b});
    (void)collect([&](const opq::DumpSink& sink) { return ops::opaque_vaults::dump(superUser, v.record.vault_id, sink); });
    (void)audit::Trail::instance()->flushNow();

    for (const auto& [l, level] : loggers) {
        std::erase(l->sinks(), std::static_pointer_cast<spdlog::sinks::sink>(sink));
        l->set_level(level);
    }

    // Every table with a vault_id column: rows of this vault only where an opaque vault keeps them.
    const std::set<std::string> allowed = {"opaque_vault", "opaque_object", "opaque_manifest_generation",
                                           "audit_event"};
    const auto vid = std::to_string(v.record.vault_id);
    std::vector<std::string> rows;
    db::Transactions::exec("ov scan", [&](pqxx::work& txn) {
        for (const auto& t : txn.exec("SELECT table_name FROM information_schema.columns WHERE table_schema = "
                                      "current_schema() AND column_name = 'vault_id' ORDER BY table_name")) {
            const auto table = t[0].as<std::string>();
            const auto res = txn.exec("SELECT row_to_json(x)::text FROM " + txn.quote_name(table) +
                                      " x WHERE vault_id = " + vid);
            if (!res.empty()) {
                EXPECT_TRUE(allowed.contains(table)) << table << " holds a row of the opaque vault";
            }
            for (const auto& row : res) rows.push_back(row[0].as<std::string>());
        }
        rows.push_back(txn.exec("SELECT row_to_json(v)::text FROM vault v WHERE id = " + vid).one_field().as<std::string>());
    });
    EXPECT_GE(rows.size(), 4u);
    for (const auto& row : rows)
        for (const auto& secret : secrets) EXPECT_EQ(row.find(secret), std::string::npos) << secret << " in " << row;

    std::string logged;
    for (const auto& line : sink->last_formatted()) logged += line;
    EXPECT_NE(logged.find(vl::keykit::toBase32(a)), std::string::npos) << "objects are named by id";
    for (const auto& secret : secrets) EXPECT_EQ(logged.find(secret), std::string::npos) << secret << " logged";
}

}
