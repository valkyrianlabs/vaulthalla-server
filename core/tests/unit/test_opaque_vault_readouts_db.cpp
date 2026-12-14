// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Opaque vaults, the second slice (#553; .claude/context/opaque-vaults.md): what the CLI and ws show of the opaque
// vaults this node hosts, and nothing else. `vh vault opaque list | info` and ws vault.opaque.list | get give the
// read-outs to super admins only, in the contract's shapes; `vh vault opaque dump` streams the archive to the vh client
// over the transfer frames (a socketpair here, as the CLI server does), never to a path on this host, refuses anyone
// but a super admin and any agent, and what arrives restores with readDump alone; the MCP catalog never offers the
// dump; and the storage totals operators read count the hosted ciphertext instead of hiding it.

#include "../helpers/contract_model_check.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/parity.hpp"
#include "../helpers/ustar.hpp"

#include "auth/stepup/StepUp.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "Mcp.hpp"
#include "ops/Error.hpp"
#include "ops/OpaqueVaults.hpp"
#include "ops/Users.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/Transfer.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/ws/handler/vault/Opaque.hpp"
#include "rbac/permission/admin/Mirror.hpp"
#include "rbac/role/Admin.hpp"
#include "stats/model/StorageBackendStats.hpp"
#include "vault/opaque/Store.hpp"

#include <fmt/format.h>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <sodium.h>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <span>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>

namespace vh::test_opaque_vault_readouts_db {

namespace opq = vh::vault::opaque;
namespace stdfs = std::filesystem;
namespace tx = protocols::shell::transfer;
using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;

std::string orTag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "r" +
           std::to_string(n.fetch_add(1));
}

std::string cipher(const std::size_t size, const unsigned seed) {
    std::string out(size, '\0');
    uint32_t x = seed * 2654435761u + 7;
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

struct SocketPair {
    int daemon{-1}, client{-1};
    SocketPair() {
        int fds[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) throw std::runtime_error("socketpair");
        daemon = fds[0];
        client = fds[1];
        const timeval limit{.tv_sec = 10, .tv_usec = 0};
        ::setsockopt(daemon, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);
        ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    }
    ~SocketPair() {
        if (daemon >= 0) ::close(daemon);
        if (client >= 0) ::close(client);
    }
};

struct Received {
    int exit{-1};
    std::string err;
    std::optional<uint64_t> announced;
    std::vector<uint8_t> bytes;
    uint64_t frames{0};
    std::size_t largestFrame{0};
};

class OpaqueVaultReadoutsDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("opaque_readouts")) return;
        router = test::parity::shellRouter();
        protocols::shell::commands::vault::registerCommands(router);
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    struct Hosted {
        opq::Record record{};
        std::vector<std::pair<opq::ObjectId, std::string>> objects{};
        std::string manifest{};
    };

    // An opaque vault with `objects` objects, all but the last in generation 1. Its key owner asks for 8 generations
    // kept, more than this server's default ceiling (5).
    static Hosted host(const std::string& name, const unsigned objects, const std::size_t size = 3000) {
        const auto t = orTag();
        Hosted h{.record = opq::create({.display_name = name + " " + t, .vault_uid = vl::keykit::newUid(),
                                        .owner = {.node_id = "node-" + t, .key_fingerprint = "fp-" + t},
                                        .retention = 8})};
        std::vector<opq::ObjectId> introduced;
        for (unsigned i = 0; i < objects; ++i) {
            const auto id = vl::keykit::newUid();
            auto bytes = cipher(size + 17 * i, 100 + i);
            std::istringstream in(bytes);
            EXPECT_EQ(opq::putObject(h.record.vault_id, h.record.owner.node_id,
                                     {.id = id, .seq = i + 1, .size = bytes.size(), .hash = blake(bytes)}, in),
                      opq::PutOutcome::Stored);
            if (i + 1 < objects) introduced.push_back(id);
            h.objects.emplace_back(id, std::move(bytes));
        }
        if (!introduced.empty()) {
            h.manifest = cipher(900, 7);
            std::istringstream in(h.manifest);
            (void)opq::commitGeneration(h.record.vault_id, h.record.owner.node_id,
                                        {.generation = 1, .size = h.manifest.size(), .hash = blake(h.manifest),
                                         .introduces = introduced},
                                        in);
        }
        return h;
    }

    static UserPtr user(const std::string& role) {
        const auto created = ops::users::create(superUser, {.name = "or_" + role + "_" + orTag(), .role = role,
                                                            .password = std::string("Opaque-Readout-Pass-123")});
        return identities::manager().user(created.user->id);
    }

    static std::pair<int, std::string> cli(const std::string& line, const UserPtr& who = nullptr) {
        return test::parity::cli(*router, line, who ? who : superUser);
    }

    // `line` as the CLI server runs it (the handler on its own thread, under the request's step-up channel: Agent for
    // `vh mcp`), with the transfer frames of a client that asked for them.
    static Received transfer(const std::string& line, const UserPtr& who, const bool asked = true,
                             const bool agent = false) {
        SocketPair pair;
        auto handler = std::async(std::launch::async, [&] {
            const auth::stepup::Scope scope(agent ? auth::stepup::Channel::Agent : auth::stepup::Channel::Host);
            protocols::shell::CommandResult r;
            try {
                r = router->executeLine(line, who, nullptr,
                                        asked ? std::make_optional(protocols::shell::TransferPeer{.fd = pair.daemon, .putSize = std::nullopt})
                                              : std::nullopt);
            } catch (const std::exception& e) {
                r = {-1, "", e.what()};
            }
            ::shutdown(pair.daemon, SHUT_WR);
            return r;
        });
        Received out;
        try {
            for (;;) {
                const auto frame = protocols::shell::SocketIO::recv_json(pair.client, tx::kMaxTransferFrameBytes);
                if (frame.value("type", "") == "transfer") out.announced = frame.at("size").get<uint64_t>();
                if (frame.value("type", "") == "data") {
                    EXPECT_EQ(frame.at("seq").get<uint64_t>(), out.frames);
                    const auto bytes = tx::decodeChunk(frame.at("b64").get<std::string>());
                    EXPECT_TRUE(bytes && !bytes->empty());
                    if (bytes) {
                        out.largestFrame = std::max(out.largestFrame, bytes->size());
                        out.bytes.insert(out.bytes.end(), bytes->begin(), bytes->end());
                    }
                    ++out.frames;
                }
            }
        } catch (const std::exception&) {}  // EOF once the handler is done
        const auto r = handler.get();
        out.exit = r.exit_code;
        out.err = r.stderr_text;
        return out;
    }

    static stdfs::path extract(const Received& r, const std::string& top) {
        const auto into = root / ("rx-" + orTag());
        stdfs::create_directories(into);
        (void)test::ustar::extract(r.bytes, into);
        return into / top;
    }
};

// ---- the read-outs, CLI ------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultReadoutsDbTest, TheCliListsAndShowsTheReadOutsToSuperAdminsOnly) {
    const auto v = host("Ledger", 3, 1000);
    const auto id = std::to_string(v.record.vault_id);
    const auto expected = opq::readout(v.record.vault_id);

    auto [code, out] = cli("vault opaque list");
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find(v.record.display_name), std::string::npos) << out;
    EXPECT_NE(out.find(v.record.owner.node_id), std::string::npos) << out;

    std::tie(code, out) = cli("vault opaque list --json");
    ASSERT_EQ(code, 0) << out;
    const auto listed = json::parse(out).at("opaque_vaults");
    const auto row = std::ranges::find_if(listed, [&](const json& r) { return r.at("vault_id") == v.record.vault_id; });
    ASSERT_NE(row, listed.end());
    EXPECT_EQ(*row, json(expected)) << "the CLI's JSON is the read-out as the ws answers it";

    std::tie(code, out) = cli("vault opaque info " + id);
    EXPECT_EQ(code, 0) << out;
    for (const auto& want : {v.record.display_name, v.record.owner.node_id, v.record.owner.key_fingerprint,
                             vl::keykit::toBase32(v.record.vault_uid), std::to_string(expected.storage_bytes) + " bytes",
                             std::string("1 not in a manifest generation yet"), std::string("last generation:   1"),
                             std::string("generations kept:  5 (key owner asks for 8;")})
        EXPECT_NE(out.find(want), std::string::npos) << want << " missing from:\n" << out;

    std::tie(code, out) = cli("vault opaque show " + id + " --json");
    ASSERT_EQ(code, 0) << out;
    EXPECT_EQ(json::parse(out).at("opaque_vault"), json(expected));

    // Not an opaque vault, not a number, not a super admin: refused with the CLI's usual refusal.
    std::tie(code, out) = cli("vault opaque info 987654");
    EXPECT_EQ(code, 2) << out;
    std::tie(code, out) = cli("vault opaque info finance");
    EXPECT_EQ(code, 2) << out;
    const auto admin = user("admin");
    for (const auto& line : {std::string("vault opaque list"), "vault opaque info " + id}) {
        std::tie(code, out) = cli(line, admin);
        EXPECT_EQ(code, 2) << line << ": " << out;
        EXPECT_NE(out.find("super admins"), std::string::npos) << out;
        EXPECT_EQ(out.find(v.record.display_name), std::string::npos) << "nothing of the vault for a refused caller";
    }

    // The vault's ordinary commands still refuse it with the one typed refusal.
    std::tie(code, out) = cli("vault info " + id);
    EXPECT_EQ(code, opq::kCliExitCode) << out;
}

// ---- the read-outs, ws -------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultReadoutsDbTest, TheWsReadOutsAreTheContractsShapesForSuperAdminsOnly) {
    using protocols::ws::handler::OpaqueVaults;
    const auto empty = host("Empty", 0);
    const auto full = host("Full", 2);
    const auto session = test::parity::ws(superUser);

    const auto listed = OpaqueVaults::list(session).at("opaque_vaults");
    test::contract_models::Checker c;
    bool sawEmpty = false, sawFull = false;
    for (const auto& r : listed) {
        c.check(r, "OpaqueVaultReadout", "vault.opaque.list opaque_vaults[]");
        sawEmpty = sawEmpty || r.at("vault_id") == empty.record.vault_id;
        sawFull = sawFull || r.at("vault_id") == full.record.vault_id;
    }
    EXPECT_TRUE(sawEmpty && sawFull);

    const auto got = OpaqueVaults::get(json{{"vault_id", full.record.vault_id}}, session).at("opaque_vault");
    c.check(got, "OpaqueVaultReadout", "vault.opaque.get opaque_vault");
    EXPECT_EQ(got.at("display_name"), full.record.display_name);
    EXPECT_EQ(got.at("key_owner").at("key_fingerprint"), full.record.owner.key_fingerprint);
    EXPECT_EQ(got.at("object_count"), 2);
    EXPECT_EQ(got.at("staged_count"), 1);
    EXPECT_EQ(got.at("last_generation").at("generation"), 1);
    EXPECT_EQ(got.at("retention"), (json{{"owner", 8}, {"effective", 5}})) << "the owner's number and the one kept here";
    EXPECT_EQ(got.at("storage_bytes"), full.objects[0].second.size() + full.objects[1].second.size() +
                                           full.manifest.size());
    EXPECT_TRUE(OpaqueVaults::get(json{{"vault_id", empty.record.vault_id}}, session)
                    .at("opaque_vault").at("last_generation").is_null());
    EXPECT_TRUE(c.problems().empty()) << ::testing::PrintToString(c.problems());

    EXPECT_THROW((void)OpaqueVaults::get(json{{"vault_id", 987654}}, session), ops::NotFound);
    EXPECT_THROW((void)OpaqueVaults::get(json::object(), session), ops::Invalid);
    EXPECT_THROW((void)OpaqueVaults::get(json{{"vault_id", "12"}}, session), ops::Invalid);
    EXPECT_THROW((void)OpaqueVaults::get(json{{"vault_id", 0}}, session), ops::Invalid);
    const auto admin = test::parity::ws(user("admin"));
    EXPECT_THROW((void)OpaqueVaults::list(admin), ops::Denied);
    EXPECT_THROW((void)OpaqueVaults::get(json{{"vault_id", full.record.vault_id}}, admin), ops::Denied);
}

// ---- the dump -------------------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultReadoutsDbTest, TheDumpStreamsToTheClientAndRestoresWithoutThisNode) {
    // Past one data frame: the archive arrives in bounded frames, in order.
    const auto v = host("Archive", 4, 200 * 1024);
    const auto id = std::to_string(v.record.vault_id);
    const auto before = std::distance(stdfs::recursive_directory_iterator(root), stdfs::recursive_directory_iterator());

    const auto r = transfer("vault opaque dump " + id + " ./vault.tar", superUser);
    ASSERT_EQ(r.exit, 0) << r.err;
    EXPECT_TRUE(r.err.empty()) << r.err;
    ASSERT_TRUE(r.announced);
    EXPECT_EQ(*r.announced, r.bytes.size()) << "exactly what was announced arrived";
    EXPECT_GT(r.frames, 1u);
    EXPECT_LE(r.largestFrame, tx::kChunkBytes);
    EXPECT_EQ(std::distance(stdfs::recursive_directory_iterator(root), stdfs::recursive_directory_iterator()), before)
        << "nothing was written on this host";

    const auto dir = extract(r, opq::dumpRootName(v.record.vault_uid));
    const auto index = opq::readDump(dir);
    EXPECT_EQ(index.vault_uid, v.record.vault_uid);
    EXPECT_EQ(index.owner.node_id, v.record.owner.node_id);
    EXPECT_EQ(index.head, 1u);
    ASSERT_EQ(index.objects.size(), v.objects.size());
    for (const auto& [oid, bytes] : v.objects) EXPECT_EQ(fileBytes(dir / "objects" / vl::keykit::toBase32(oid)), bytes);
    EXPECT_EQ(fileBytes(dir / "manifests" / "1"), v.manifest);
    EXPECT_TRUE(index.damaged_objects.empty());

    // A damaged held object: the archive is still whole, the person is told, the index marks it.
    {
        const auto held = opq::objectPath(v.record, v.objects[1].first);
        stdfs::remove(held);
        std::ofstream(held, std::ios::binary) << "rotted";
    }
    const auto damaged = transfer("vault opaque dump " + id + " -", superUser);
    ASSERT_EQ(damaged.exit, 0) << damaged.err;
    EXPECT_NE(damaged.err.find("damaged"), std::string::npos) << damaged.err;
    EXPECT_EQ(opq::readDump(extract(damaged, opq::dumpRootName(v.record.vault_uid))).damaged_objects,
              std::vector<opq::ObjectId>{v.objects[1].first});
}

TEST_F(OpaqueVaultReadoutsDbTest, TheDumpRefusesAnyoneButASuperAdminPersonAndOldClients) {
    const auto v = host("Guarded", 1, 100);
    const auto line = "vault opaque dump " + std::to_string(v.record.vault_id) + " ./out.tar";

    const auto denied = transfer(line, user("admin"));
    EXPECT_EQ(denied.exit, tx::exitcode::kNoPerm) << denied.err;
    EXPECT_FALSE(denied.announced) << "nothing of a refused dump leaves";
    EXPECT_TRUE(denied.bytes.empty());

    // A super admin's agent (`vh mcp`) is refused: what leaves the vault is a person's decision.
    const auto byAgent = transfer(line, superUser, true, true);
    EXPECT_EQ(byAgent.exit, tx::exitcode::kNoPerm) << byAgent.err;
    EXPECT_NE(byAgent.err.find("agent"), std::string::npos) << byAgent.err;
    EXPECT_FALSE(byAgent.announced);

    const auto missing = transfer("vault opaque dump 987654 ./out.tar", superUser);
    EXPECT_EQ(missing.exit, tx::exitcode::kNoInput) << missing.err;
    EXPECT_FALSE(missing.announced);

    const auto old = transfer(line, superUser, false);
    EXPECT_EQ(old.exit, tx::exitcode::kUsage) << old.err;
    EXPECT_FALSE(old.announced) << "a client that can't read the frames gets none";

    const auto bad = transfer("vault opaque dump x ./out.tar", superUser);
    EXPECT_EQ(bad.exit, tx::exitcode::kUsage) << bad.err;

    // The MCP catalog never offers the dump; the read-outs stay readable.
    const auto& exclusions = mcp::exclusions();
    EXPECT_TRUE(std::ranges::any_of(exclusions, [](const mcp::Exclusion& e) {
        return e.path == std::vector<std::string>{"vault", "opaque", "dump"};
    }));
    EXPECT_FALSE(std::ranges::any_of(exclusions, [](const mcp::Exclusion& e) {
        return e.path == std::vector<std::string>{"vault", "opaque"} ||
               e.path == std::vector<std::string>{"vault", "opaque", "list"};
    }));
}

// #554: "Dump opaque vaults" (admin.mirror.dump_opaque, bit 3, migration 197) lets an admin who is not a super admin list
// the opaque vaults this node holds and dump one here, through the CLI; an admin without it is refused as before, and
// so is the bit holder's agent. No built-in role but super_admin holds it.
TEST_F(OpaqueVaultReadoutsDbTest, AnAdminWithDumpOpaqueVaultsListsAndDumpsHereAndNoOneElseButASuperAdmin) {
    using MirrorBits = rbac::permission::admin::MirrorPermissions;
    const auto v = host("Orphaned", 2, 100);
    const auto id = std::to_string(v.record.vault_id);
    auto role = std::make_shared<rbac::role::Admin>(rbac::role::Admin::None());
    role->name = "or_dumper_" + orTag();
    role->description = "dump opaque vaults test role";
    role->mirror.grant(MirrorBits::DumpOpaque);
    (void)db::query::rbac::role::Admin::insert(role);
    const auto created = ops::users::create(superUser, {.name = role->name, .role = role->name,
                                                        .password = std::string("Opaque-Readout-Pass-123")});
    const auto dumper = identities::manager().user(created.user->id);
    ASSERT_TRUE(dumper->mirrorPerms().canDumpOpaque());
    ASSERT_FALSE(dumper->isSuperAdmin());
    EXPECT_FALSE(rbac::role::Admin::None().mirror.canDumpOpaque());
    EXPECT_TRUE(rbac::role::Admin::SuperAdmin().mirror.canDumpOpaque());

    auto [code, out] = cli("vault opaque list", dumper);
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find(v.record.display_name), std::string::npos) << out;
    std::tie(code, out) = cli("vault opaque info " + id, dumper);
    EXPECT_EQ(code, 0) << out;
    const auto line = "vault opaque dump " + id + " ./out.tar";
    const auto r = transfer(line, dumper);
    ASSERT_EQ(r.exit, 0) << r.err;
    ASSERT_TRUE(r.announced);
    EXPECT_EQ(*r.announced, r.bytes.size());
    EXPECT_EQ(opq::readDump(extract(r, opq::dumpRootName(v.record.vault_uid))).objects.size(), v.objects.size());

    const auto byAgent = transfer(line, dumper, true, true);
    EXPECT_EQ(byAgent.exit, tx::exitcode::kNoPerm) << byAgent.err;
    EXPECT_FALSE(byAgent.announced) << "the bit holder's agent gets nothing";
    const auto plain = transfer(line, user("admin"));
    EXPECT_EQ(plain.exit, tx::exitcode::kNoPerm) << plain.err;
    EXPECT_NE(plain.err.find("admin.mirror.dump_opaque"), std::string::npos) << plain.err;
    EXPECT_FALSE(plain.announced);
}

// ---- storage totals ------------------------------------------------------------------------------------------------------

TEST_F(OpaqueVaultReadoutsDbTest, StorageTotalsCountTheHostedCiphertext) {
    const auto before = stats::model::StorageBackendStats::snapshot();
    ASSERT_TRUE(before.opaqueVaultCount && before.opaqueStorageBytes);
    const auto v = host("Counted", 3, 4000);
    const auto r = opq::readout(v.record.vault_id);

    const auto after = stats::model::StorageBackendStats::snapshot();
    ASSERT_TRUE(after.opaqueVaultCount && after.opaqueStorageBytes);
    EXPECT_EQ(*after.opaqueVaultCount, *before.opaqueVaultCount + 1);
    EXPECT_EQ(*after.opaqueStorageBytes, *before.opaqueStorageBytes + r.storage_bytes);
    EXPECT_GT(r.storage_bytes, 12000u);
    for (const auto& vault : after.vaults) EXPECT_NE(vault.vaultId, v.record.vault_id) << "no backend row for it";
    const json j = after;
    EXPECT_EQ(j.at("opaque_vault_count"), *after.opaqueVaultCount);
    EXPECT_EQ(j.at("opaque_storage_bytes"), *after.opaqueStorageBytes);

    // One vault's figures say nothing about the hosted ones.
    const json one = stats::model::StorageBackendStats::snapshotForVault(1);
    EXPECT_TRUE(one.at("opaque_vault_count").is_null());
}

}
