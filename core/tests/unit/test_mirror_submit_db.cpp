// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// A change made on the mirror (wave 4 piece B; migration 166; design/peers/mirror.md "As built: a change made on the
// mirror"; mirror::submit, db::query::mirror::Pending, the applier's confirmation). One database holds one vault of a
// given uid, and every entry uid once, so the two servers take turns: the side that is not acting is parked (its vault
// uid and every entry uid replaced, the originals kept in a table, triggers off) and unparked when it acts again. The
// core is this server under another node id (AsCore), so the mirror's people arrive there as remote accounts and the
// core's as remote accounts here. The follower drives everything through a transport that, for peer.mirror.submit,
// turns the core on, serves the request (drained inline), captures the log it wrote and turns the mirror back on; the
// log and the acknowledgements are answered from what was captured.
//
// Covered: each operation applied here at once as pending (the digest and the entry hashes unmoved), submitted,
// executed on the core as the person under the linked server's ceiling with the mirror's uid, logged with the request
// id in origin and the person as actor, audited with the peer, confirmed by the applier without a second apply (same
// entry row, digests equal, nothing left pending or dirty); an unrelated core change to a pending entry arriving first;
// the core's entry taking a name a pending folder holds (set aside, refused for the name, resubmitted under its conflict
// name); a refusal by the ceiling held with the entry back at the core's state, the ceiling asked for every entry a
// folder carries; a repeated submit answered from the first time; pending rows surviving a restart and going in order;
// the gate refusing while the link is down; the wire's refusals.

#include "../helpers/mirror_pair.hpp"
#include "../helpers/identities.hpp"
#include "db/query/peer/VaultPolicy.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/rbac/role/Vault.hpp"
#include "ops/MirrorLeave.hpp"
#include "ops/PeerPolicy.hpp"
#include "ops/Trash.hpp"
#include "ops/Users.hpp"
#include "rbac/Mirrored.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "recovery/local/Versions.hpp"
#include "sync/Local.hpp"
#include "sync/model/Event.hpp"
#include "trash/Purge.hpp"
#include "trash/Room.hpp"

#include <chrono>
#include <cstdio>

namespace vh::test_mirror_submit {

using namespace vh::test_mirror_pair;   // the fixture and its aliases (json, mq, mf, ap, ms)

class MirrorSubmitDbTest : public MirrorPairDb {
protected:
    static void SetUpTestSuite() { setUpPair("test_mirror_submit"); }
};

// ---- each operation, round trip ------------------------------------------------------------------------------------------

TEST_F(MirrorSubmitDbTest, AFolderMadeHereIsSubmittedExecutedAsThePersonAndConfirmedWithoutASecondApply) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    expectSettled(s);
    const auto digestBefore = mirrorRow(s).digest;

    // Applied here at once: the person sees the folder; the digest and the entry hashes are still the core's.
    ops::fs::mkdir(superUser, s.mirrorId, "/docs/new");
    const auto uid = uidOf(s.mirrorId, "/docs/new");
    ASSERT_FALSE(uid.empty()) << "seen at once";
    const auto rowId = entryId(s.mirrorId, "/docs/new");
    auto pending = mq::Pending::list(s.mirrorId);
    ASSERT_EQ(pending.size(), 1u);
    EXPECT_EQ(pending[0].op, "mkdir");
    EXPECT_EQ(pending[0].state, "pending");
    EXPECT_EQ(pending[0].entry_uid, uid);
    EXPECT_EQ(pending[0].actor.node, ownNode);
    EXPECT_EQ(pending[0].actor.id, superUser->id);
    EXPECT_EQ(pending[0].args.value("name", ""), "new");
    EXPECT_EQ(pending[0].args.value("parent_uid", ""), uidOf(s.mirrorId, "/docs"));
    EXPECT_EQ(mirrorRow(s).digest, digestBefore) << "a pending change never moves the digest";
    EXPECT_EQ(mq::Digests::stored(s.mirrorId), digestBefore);
    EXPECT_NE(mq::Digests::recompute(s.mirrorId), digestBefore) << "the tables hold the person's change";
    EXPECT_GE(one<int>("SELECT count(*) FROM fs_change_log WHERE vault_id = " + std::to_string(s.mirrorId) +
                       " AND path = '/docs/new' AND kind = 'create'"),
              1)
        << "the journal fired for this server's clients";

    followAll(wire, s);
    ASSERT_EQ(wire.submits.size(), 1u);
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed") << wire.answersGiven.back().dump();
    EXPECT_TRUE(wire.misses.empty()) << ::testing::PrintToString(wire.misses);
    expectSettled(s);
    EXPECT_EQ(entryId(s.mirrorId, "/docs/new"), rowId) << "confirmed, not applied a second time: the same row";
    EXPECT_EQ(uidOf(s.mirrorId, "/docs/new"), uid);

    // The core made it under the mirror's uid, as the person (a remote account), logged with the request's origin.
    const auto rid = wire.submits[0].at("request_id").get<std::string>();
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM directories d JOIN fs_entry e ON e.id = d.fs_entry_id WHERE e.vault_id = " +
                               std::to_string(s.coreId) + " AND d.uid = '" + uid + "'"),
              1);
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM fs_entry e JOIN users u ON u.id = e.created_by WHERE e.vault_id = " +
                               std::to_string(s.coreId) + " AND e.path = '/docs/new' AND u.remote AND u.home_node = '" +
                               ownNode + "' AND u.home_id = " + std::to_string(superUser->id)),
              1)
        << "the person, as the core names an account of the mirror";
    EXPECT_GE(coreCount(s, "SELECT count(*) FROM vault_replication_log WHERE vault_id = " + std::to_string(s.coreId) +
                               " AND origin = '" + rid + "' AND actor_node = '" + ownNode + "' AND actor_id = " +
                               std::to_string(superUser->id)),
              1);
    ASSERT_TRUE(audit::Trail::instance()->flushNow());
    EXPECT_EQ(one<int>("SELECT count(*) FROM audit_event WHERE action = 'fs.mkdir' AND details::jsonb ->> 'origin' = '" + rid +
                       "' AND (details::jsonb ->> 'peer_id')::int = " + std::to_string(mirrorPeer)),
              1)
        << "the core's audit names the person and the peer";
    EXPECT_EQ(corePaths(s), pathsOf(s.mirrorId));
}

TEST_F(MirrorSubmitDbTest, RenameMoveTrashAndDeleteEachConfirmWithTheCoresDigest) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/a", superUser);
        e->mkdir("/a/sub", superUser);
        e->mkdir("/b", superUser);
        write(e, "/a/one.txt", "one");
        write(e, "/a/sub/two.txt", "two");
        write(e, "/b/three.txt", "three");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);

    ops::fs::rename(superUser, s.mirrorId, "/a/one.txt", "/a/uno.txt");
    ops::fs::move(superUser, s.mirrorId, "/a/sub", "/b/sub");           // a folder with a file in it
    ops::fs::remove(superUser, s.mirrorId, "/b/three.txt");             // a file: the trash
    EXPECT_EQ(mq::Pending::list(s.mirrorId).size(), 3u);
    followAll(wire, s);
    EXPECT_EQ(wire.submits.size(), 3u);
    for (const auto& a : wire.answersGiven) EXPECT_EQ(a.value("status", ""), "executed") << a.dump();
    expectSettled(s);
    EXPECT_EQ(corePaths(s), pathsOf(s.mirrorId));
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/b/sub/two.txt"));

    ops::fs::remove(superUser, s.mirrorId, "/b");                       // a folder with files: trashed, then deleted
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(corePaths(s), pathsOf(s.mirrorId));
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/b"));
}

// ---- the compare-and-set with a pending change in the way ------------------------------------------------------------------

TEST_F(MirrorSubmitDbTest, AnUnrelatedCoreChangeToAPendingEntryArrivesFirst) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/a.txt", "first");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);
    const auto uid = uidOf(s.mirrorId, "/docs/a.txt");

    // Renamed here, not yet submitted.
    ops::fs::rename(superUser, s.mirrorId, "/docs/a.txt", "/docs/b.txt");
    ASSERT_EQ(mq::Pending::list(s.mirrorId).size(), 1u);

    // Meanwhile on the core: the same file's mode changes (an unrelated change), and it reaches the mirror first.
    coreChange(s, [&](const EnginePtr& e) {
        sql("UPDATE fs_entry SET mode = 384 WHERE id = " + std::to_string(entryId(s.coreId, "/docs/a.txt")));
        (void)e;
    });
    // The compare-and-set is against what the core last confirmed, not the pending state: no divergence.
    const json logAt{{"vault_uid", s.vaultUid}, {"term", mirrorRow(s).term}, {"seq", mirrorRow(s).last_seq}};
    const auto page = s.answers.at(key("peer.mirror.log", logAt));
    ASSERT_FALSE(page.at("groups").empty());
    const auto r = ap::applyGroup(s.mirrorId, mf::groupFromJson(page.at("groups")[0]));
    ASSERT_EQ(r.status, ap::Status::Applied) << r.reason << " " << r.detail.dump();
    EXPECT_EQ(mirrorRow(s).digest, r.digest);
    EXPECT_EQ(mirrorRow(s).digest, s.digests.at(r.at)) << "the core's digest at that group";
    EXPECT_EQ(one<int>("SELECT mode FROM fs_entry WHERE vault_id = " + std::to_string(s.mirrorId) + " AND path IN "
                       "('/docs/a.txt', '/docs/b.txt')"),
              384)
        << "the core's change is here";
    EXPECT_EQ(mq::Pending::list(s.mirrorId).size(), 1u) << "the person's change is still pending";

    // Then the person's rename goes to the core, which executes it on top; its confirmation settles everything.
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/docs/b.txt"));
    EXPECT_EQ(uidOf(s.mirrorId, "/docs/b.txt"), uid);
    const auto coreMode = coreCount(s, "SELECT mode FROM fs_entry WHERE vault_id = " + std::to_string(s.coreId) +
                                           " AND path = '/docs/b.txt'");
    EXPECT_EQ(one<int>("SELECT mode FROM fs_entry WHERE vault_id = " + std::to_string(s.mirrorId) +
                       " AND path = '/docs/b.txt'"),
              coreMode)
        << "the core's state, field for field";
}

TEST_F(MirrorSubmitDbTest, TheCoresEntryTakingAPendingFoldersNameSetsItAsideAndItGoesAgainAsItsConflictCopy) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);

    ops::fs::mkdir(superUser, s.mirrorId, "/docs/plans");
    const auto mine = uidOf(s.mirrorId, "/docs/plans");
    ops::fs::mkdir(superUser, s.mirrorId, "/docs/plans/inside");          // and something in it, pending too
    coreChange(s, [](const EnginePtr& e) { e->mkdir("/docs/plans", superUser); });   // the core's own, first
    const auto copy = ms::conflictName("plans", mine, true);

    // The core's folder arrives before the person's is submitted: the pending one steps aside to its conflict name,
    // with what is in it, and the core's takes the name (no divergence).
    const json logAt{{"vault_uid", s.vaultUid}, {"term", mirrorRow(s).term}, {"seq", mirrorRow(s).last_seq}};
    const auto page = s.answers.at(key("peer.mirror.log", logAt));
    ASSERT_FALSE(page.at("groups").empty());
    const auto r = ap::applyGroup(s.mirrorId, mf::groupFromJson(page.at("groups")[0]));
    ASSERT_EQ(r.status, ap::Status::Applied) << r.reason << " " << r.detail.dump();
    EXPECT_EQ(uidOf(s.mirrorId, "/docs/" + copy), mine);
    EXPECT_FALSE(uidOf(s.mirrorId, "/docs/" + copy + "/inside").empty());
    EXPECT_EQ(mirrorRow(s).digest, s.digests.at(r.at));

    followAll(wire, s);
    expectSettled(s);
    EXPECT_FALSE(uidOf(s.mirrorId, "/docs/" + copy + "/inside").empty());
    EXPECT_EQ(uidOf(s.mirrorId, "/docs/" + copy), mine) << "the person's folder is its conflict copy, same entry";
    EXPECT_FALSE(uidOf(s.mirrorId, "/docs/plans").empty());
    EXPECT_NE(uidOf(s.mirrorId, "/docs/plans"), mine) << "the core's folder has the name";
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
    ASSERT_GE(wire.answersGiven.size(), 2u);
    EXPECT_EQ(wire.answersGiven[0].value("code", ""), "conflict");
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed");
    const auto held = mq::Pending::heldChanges(s.mirrorId);
    ASSERT_EQ(held.size(), 1u);
    EXPECT_EQ(held[0].kind, "conflict");
    EXPECT_EQ(held[0].copy_name.value_or(""), copy);
}

TEST_F(MirrorSubmitDbTest, TheCoreRemovingAFolderAPendingFolderWasMadeInTakesItBackAndTheChangeIsHeld) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/gone", superUser); });
    Wire wire(s);
    followAll(wire, s);

    ops::fs::mkdir(superUser, s.mirrorId, "/gone/mine");                       // pending here
    coreChange(s, [](const EnginePtr& e) { e->remove("/gone", superUser->id); });   // the core removes the folder
    // The core's removal arrives first: the pending folder in it goes back to what the core has (nothing), the folder
    // goes, and nothing diverges.
    const json logAt{{"vault_uid", s.vaultUid}, {"term", mirrorRow(s).term}, {"seq", mirrorRow(s).last_seq}};
    for (const auto& g : s.answers.at(key("peer.mirror.log", logAt)).at("groups")) {
        const auto r = ap::applyGroup(s.mirrorId, mf::groupFromJson(g));
        ASSERT_EQ(r.status, ap::Status::Applied) << r.reason << " " << r.detail.dump();
        EXPECT_EQ(r.digest, s.digests.at(r.at));
    }
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/gone"));
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/gone/mine"));
    ASSERT_EQ(mq::Pending::list(s.mirrorId).size(), 1u) << "the person's change is still to be told to the core";

    // The core refuses it (its folder is gone): kept as a held change, never dropped.
    followAll(wire, s);
    expectSettled(s);
    ASSERT_EQ(wire.answersGiven.size(), 1u);
    EXPECT_EQ(wire.answersGiven[0].value("code", ""), "not_found");
    const auto held = mq::Pending::heldChanges(s.mirrorId);
    ASSERT_EQ(held.size(), 1u);
    EXPECT_EQ(held[0].kind, "held");
    EXPECT_EQ(held[0].op, "mkdir");
    EXPECT_EQ(held[0].args.value("name", ""), "mine");
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
}

TEST_F(MirrorSubmitDbTest, TheCoresEntryInAFolderRemovedHereBringsTheFolderBackUntilTheRemovalIsConfirmed) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/box", superUser); });
    Wire wire(s);
    followAll(wire, s);
    const auto box = uidOf(s.mirrorId, "/box");

    ops::fs::remove(superUser, s.mirrorId, "/box");                             // pending here
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/box"));
    coreChange(s, [](const EnginePtr& e) { e->mkdir("/box/theirs", superUser); });   // meanwhile in it, on the core
    const json logAt{{"vault_uid", s.vaultUid}, {"term", mirrorRow(s).term}, {"seq", mirrorRow(s).last_seq}};
    for (const auto& g : s.answers.at(key("peer.mirror.log", logAt)).at("groups")) {
        const auto r = ap::applyGroup(s.mirrorId, mf::groupFromJson(g));
        ASSERT_EQ(r.status, ap::Status::Applied) << r.reason << " " << r.detail.dump();
        EXPECT_EQ(r.digest, s.digests.at(r.at));
    }
    EXPECT_EQ(uidOf(s.mirrorId, "/box"), box) << "the folder came back as the core has it, under its uid";
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/box/theirs"));

    // The person's removal then reaches the core, which removes the folder with what the core put in it.
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed");
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/box"));
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
}

// ---- contents ------------------------------------------------------------------------------------------------------------

TEST_F(MirrorSubmitDbTest, AFileWrittenHereGoesToTheCoreWithItsSealedBytesAndIsConfirmedWithoutAFetch) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);

    // An upload lane's commit, a share upload, the S3 gateway, `vh fs put`: all write through Filesystem::createFile.
    write(s.mirror, "/docs/new.txt", "the person's bytes");
    const auto uid = uidOf(s.mirrorId, "/docs/new.txt");
    ASSERT_FALSE(uid.empty()) << "seen here at once";
    const auto pending = mq::Pending::list(s.mirrorId);
    ASSERT_EQ(pending.size(), 1u);
    EXPECT_EQ(pending[0].op, "write");
    EXPECT_EQ(pending[0].entry_uid, uid);
    EXPECT_FALSE(pending[0].args.contains("base")) << "a create";
    const auto generation = pending[0].args.value("generation", std::string{});
    EXPECT_FALSE(generation.empty());
    EXPECT_EQ(pending[0].new_generation.value_or(""), generation);
    const auto blob = ms::contents::pendingBlob(s.mirrorId, pending[0].id);
    EXPECT_TRUE(std::filesystem::exists(blob)) << "the sealed bytes are kept apart until the core has them";

    followAll(wire, s);
    EXPECT_EQ(wire.contentsSent, 1u) << "the bytes go before the change";
    ASSERT_FALSE(wire.answersGiven.empty());
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed") << wire.answersGiven.back().dump();
    expectSettled(s);
    EXPECT_FALSE(std::filesystem::exists(blob)) << "confirmed: the pending store lets them go";
    EXPECT_EQ(one<int>("SELECT count(*) FROM mirror_content_pending WHERE vault_id = " + std::to_string(s.mirrorId)), 0)
        << "the same generation is here: nothing is fetched";
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE e.vault_id = " +
                               std::to_string(s.coreId) + " AND f.object_uid = '" + uid + "' AND f.encryption_iv = '" +
                               generation + "'"),
              1)
        << "the core holds the same bytes under the same generation and uid";
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));

    // A replacement: based on the generation it replaced, committed as a compare-and-swap.
    write(s.mirror, "/docs/new.txt", "the person's second version, longer");
    const auto again = mq::Pending::list(s.mirrorId);
    ASSERT_EQ(again.size(), 1u);
    EXPECT_EQ(again[0].args.value("base", ""), generation);
    followAll(wire, s);
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed");
    expectSettled(s);
}

TEST_F(MirrorSubmitDbTest, AReplacementTheCoreOutranBecomesAConflictCopyWithThePersonsBytes) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/a.txt", "first");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    const auto uid = uidOf(s.mirrorId, "/docs/a.txt");

    write(s.mirror, "/docs/a.txt", "the person's version");
    const auto mine = mq::Pending::list(s.mirrorId).at(0).args.value("generation", std::string{});
    coreChange(s, [](const EnginePtr& e) { write(e, "/docs/a.txt", "the core's version, first"); });

    followAll(wire, s);
    expectSettled(s);
    ASSERT_FALSE(wire.answersGiven.empty());
    EXPECT_EQ(wire.answersGiven.front().value("code", ""), "content_conflict");
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed");
    EXPECT_EQ(uidOf(s.mirrorId, "/docs/a.txt"), uid);
    const auto held = mq::Pending::heldChanges(s.mirrorId);
    ASSERT_EQ(held.size(), 1u);
    EXPECT_EQ(held[0].kind, "conflict");
    const auto copyName = held[0].copy_name.value_or("");
    ASSERT_FALSE(copyName.empty());
    EXPECT_NE(copyName.find(" (conflict "), std::string::npos);
    EXPECT_TRUE(copyName.ends_with(".txt")) << copyName;
    const auto copy = "/docs/" + copyName;
    EXPECT_FALSE(uidOf(s.mirrorId, copy).empty()) << "the person's version is beside it, never dropped";
    EXPECT_EQ(one<std::string>("SELECT f.encryption_iv FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE "
                               "e.vault_id = " + std::to_string(s.mirrorId) + " AND e.path = '" + copy + "'"),
              mine)
        << "with the person's bytes as they were sealed";
    EXPECT_NE(one<std::string>("SELECT f.encryption_iv FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE "
                               "e.vault_id = " + std::to_string(s.mirrorId) + " AND e.path = '/docs/a.txt'"),
              mine)
        << "the file itself is the core's version";
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
}

TEST_F(MirrorSubmitDbTest, BytesTheCoreRefusesAreHeldWithTheChangeAndNothingIsLost) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    write(s.mirror, "/docs/kept.txt", "keep me");
    wire.contentRefusal = "invalid_contents";
    followAll(wire, s);
    expectSettled(s);
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/docs/kept.txt")) << "back to the core's state";
    const auto held = mq::Pending::heldChanges(s.mirrorId);
    ASSERT_EQ(held.size(), 1u);
    EXPECT_EQ(held[0].kind, "held");
    EXPECT_EQ(held[0].op, "write");
    EXPECT_EQ(held[0].reason_code, "invalid_contents");
    EXPECT_TRUE(std::filesystem::exists(ms::contents::heldBlob(s.mirrorId, held[0].id)))
        << "the person's sealed bytes stay with the held change";
}

TEST_F(MirrorSubmitDbTest, AHeldWriteRetriedGoesWithItsBytesAndADiscardedOneTakesThemAway) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    write(s.mirror, "/docs/again.txt", "sent again once the core takes it");
    write(s.mirror, "/docs/dropped.txt", "let go by a super admin");
    const auto uid = uidOf(s.mirrorId, "/docs/again.txt");
    wire.contentRefusal = "over_quota";
    followAll(wire, s);
    expectSettled(s);
    auto held = ops::mirrors::held(superUser, s.mirrorId, false);
    ASSERT_EQ(held.size(), 2u);
    const auto& again = held[0].args.value("name", "") == "again.txt" ? held[0] : held[1];
    const auto& dropped = held[0].args.value("name", "") == "again.txt" ? held[1] : held[0];
    const auto againBlob = ms::contents::heldBlob(s.mirrorId, again.id);
    const auto droppedBlob = ms::contents::heldBlob(s.mirrorId, dropped.id);
    ASSERT_TRUE(std::filesystem::exists(againBlob));
    ASSERT_TRUE(std::filesystem::exists(droppedBlob));

    // Discarded: the person's bytes go with it.
    EXPECT_EQ(ops::mirrors::discardHeld(superUser, dropped.id).state, "discarded");
    EXPECT_FALSE(std::filesystem::exists(droppedBlob)) << "a discarded change keeps nothing on disk";

    // Retried once the core has room: the bytes move to the new change, are sent, and the write is executed.
    wire.contentRefusal.reset();
    const auto sentBefore = wire.contentsSent;
    EXPECT_EQ(ops::mirrors::retryHeld(superUser, again.id).state, "retried");
    EXPECT_FALSE(std::filesystem::exists(againBlob)) << "moved, not copied";
    const auto row = mq::Pending::list(s.mirrorId);
    ASSERT_EQ(row.size(), 1u);
    EXPECT_TRUE(std::filesystem::exists(ms::contents::pendingBlob(s.mirrorId, row[0].id)));
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(wire.contentsSent, sentBefore + 1) << "the same bytes, sent again";
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed") << wire.answersGiven.back().dump();
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE e.vault_id = " +
                               std::to_string(s.coreId) + " AND f.object_uid = '" + uid + "'"),
              1)
        << "the core holds the person's file";
    EXPECT_FALSE(std::filesystem::exists(ms::contents::pendingBlob(s.mirrorId, row[0].id))) << "confirmed: let go";
    EXPECT_TRUE(ops::mirrors::held(superUser, s.mirrorId, false).empty());
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
}

TEST_F(MirrorSubmitDbTest, WhenACopyEndsItsRowsAndSealedBytesAreHandledAndNothingIsLeftForAVaultThatIsGone) {
    // ---- a copy whose core ended the mirror and kept it (orphaned): what was applied here stays as content; each
    // pending change is kept as a held one with its bytes, listed until discarded; nothing is dirty any more.
    {
        auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
        Wire wire(s);
        followAll(wire, s);
        ops::fs::mkdir(superUser, s.mirrorId, "/docs/sent");   // the core keeps what it did with this one
        followAll(wire, s);
        expectSettled(s);
        write(s.mirror, "/docs/unsent.txt", "made here, never submitted");
        const auto pending = mq::Pending::list(s.mirrorId);
        ASSERT_EQ(pending.size(), 1u);
        const auto blob = ms::contents::pendingBlob(s.mirrorId, pending[0].id);
        ASSERT_TRUE(std::filesystem::exists(blob));
        ASSERT_FALSE(mq::Pending::dirtyUids(s.mirrorId).empty());
        const auto core = db::query::peer::Peers::byId(corePeer);
        ASSERT_TRUE(core);
        const auto answer = vh::mirror::start::cancelReceived(*core, {{"vault_uid", vl::keykit::toBase32(vh::crypto::id::fromUuid(s.vaultUid))}, {"remove_copy", false},
                                                                      {"reason", "cancelled"}});
        EXPECT_EQ(answer.value("copy", ""), "kept") << answer.dump();
        EXPECT_EQ(mirrorRow(s).role, "orphaned");
        EXPECT_TRUE(mq::Pending::list(s.mirrorId).empty());
        EXPECT_TRUE(mq::Pending::dirtyUids(s.mirrorId).empty());
        EXPECT_TRUE(pathsOf(s.mirrorId).contains("/docs/unsent.txt")) << "the applied change stays as content";
        const auto held = ops::mirrors::held(superUser, s.mirrorId, false);
        ASSERT_EQ(held.size(), 1u) << "listed until discarded";
        EXPECT_EQ(held[0].reason_code, "mirror_orphaned");
        EXPECT_FALSE(std::filesystem::exists(blob));
        const auto heldBlob = ms::contents::heldBlob(s.mirrorId, held[0].id);
        EXPECT_TRUE(std::filesystem::exists(heldBlob)) << "with its bytes";
        EXPECT_EQ(ops::mirrors::discardHeld(superUser, held[0].id).state, "discarded");
        EXPECT_FALSE(std::filesystem::exists(heldBlob));

        // ---- the core's side when the mirror ends: what the mirror submitted is forgotten, staged bytes go.
        toCore(s);
        {
            AsCore as;
            const auto stagedDir = ms::contents::stagedPath(s.coreId, "u", "g").parent_path();
            {
                const auto received = ms::contents::receivingPath(s.coreId);
                vh::fs::ops::writeFileExclusive(received, {}, 0600);
                ASSERT_TRUE(ms::contents::keepVerified(s.coreId, "00000000-0000-4000-8000-0000000000b1",
                                                       {.generation = "x", .size = 0}, received).ok);
            }
            ASSERT_GT(one<int>("SELECT count(*) FROM mirror_submission WHERE vault_id = " + std::to_string(s.coreId)), 0);
            EXPECT_TRUE(vh::mirror::start::cancelOnCore(s.coreId, "test", false, false, std::nullopt, ""));
            EXPECT_EQ(one<int>("SELECT count(*) FROM mirror_submission WHERE vault_id = " + std::to_string(s.coreId)), 0);
            EXPECT_FALSE(std::filesystem::exists(stagedDir)) << "what the mirror sent and never committed";
        }
        toMirror(s);
    }

    // ---- a copy removed (the core asked, or its first copy never finished): the vault, its rows and its three
    // directories go.
    {
        auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
        Wire wire(s);
        followAll(wire, s);
        write(s.mirror, "/docs/a.txt", "pending");
        write(s.mirror, "/docs/b.txt", "held");
        wire.contentRefusal = "invalid_contents";
        (void)mf::Follower::instance()->step(s.mirrorId, wire);   // one goes, is refused and held
        wire.contentRefusal.reset();
        const auto v = s.mirrorId;
        const auto pendingDir = ms::contents::pendingBlob(v, 1).parent_path();
        const auto heldDir = ms::contents::heldBlob(v, 1).parent_path();
        std::filesystem::create_directories(heldDir);
        ASSERT_TRUE(std::filesystem::exists(pendingDir));
        vh::mirror::start::removeCopy(v);
        EXPECT_FALSE(std::filesystem::exists(pendingDir));
        EXPECT_FALSE(std::filesystem::exists(heldDir));
        EXPECT_FALSE(std::filesystem::exists(ms::contents::stagedPath(v, "u", "g").parent_path()));
        for (const auto* t : {"mirror_pending", "mirror_dirty", "mirror_held", "mirror_vault"})
            EXPECT_EQ(one<int>(std::string("SELECT count(*) FROM ") + t + " WHERE vault_id = " + std::to_string(v)), 0)
                << t;
    }
}

TEST_F(MirrorSubmitDbTest, AFileWhoseContentsHaveNotArrivedIsRenamedAndTrashedAsMetadata) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/far.txt", "not here yet");
        write(e, "/docs/gone.txt", "not here either");
    });
    Wire wire(s);
    followAll(wire, s);
    ASSERT_GE(one<int>("SELECT count(*) FROM mirror_content_pending WHERE vault_id = " + std::to_string(s.mirrorId)), 2);
    ops::fs::rename(superUser, s.mirrorId, "/docs/far.txt", "/docs/near.txt");
    ops::fs::move(superUser, s.mirrorId, "/docs/near.txt", "/near.txt");
    ops::fs::remove(superUser, s.mirrorId, "/docs/gone.txt");
    followAll(wire, s);
    expectSettled(s);
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/near.txt"));
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
    EXPECT_EQ(one<int>("SELECT count(*) FROM mirror_content_pending WHERE vault_id = " + std::to_string(s.mirrorId)), 1)
        << "the moved file's contents are still expected (fetched to where it is now); the trashed one's are not";
}

TEST_F(MirrorSubmitDbTest, AModeOrTimeChangeIsAPendingChangeAndAnOwnerChangeIsRefused) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/a.txt", "first");
    });
    Wire wire(s);
    followAll(wire, s);
    ops::fs::setAttributes(superUser, s.mirrorId, "/docs/a.txt", {.mode = 0600, .mtime_us = int64_t{1'700'000'000'000'000}});
    const auto pending = mq::Pending::list(s.mirrorId);
    ASSERT_EQ(pending.size(), 1u);
    EXPECT_EQ(pending[0].op, "setattr");
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(coreCount(s, "SELECT mode FROM fs_entry WHERE vault_id = " + std::to_string(s.coreId) +
                               " AND path = '/docs/a.txt'") & 0777,
              0600);
    EXPECT_THROW(ops::fs::setAttributes(superUser, s.mirrorId, "/docs/a.txt", {.owner_uid = 4242}), ops::Denied);
    EXPECT_TRUE(mq::Pending::list(s.mirrorId).empty());
}

TEST_F(MirrorSubmitDbTest, ASealIsKeptAsPendingWhenTheLinkIsDownAndNothingElseIs) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    vh::mirror::access::linkChanged(corePeer, false);
    {
        ms::Local seal(superUser, s.mirrorId, "write", ms::Local::Mode::Seal);
        EXPECT_TRUE(seal.active()) << "a file open for writing when the link dropped is sealed and kept as pending";
    }
    {
        ms::Local change(superUser, s.mirrorId, "write");
        EXPECT_FALSE(change.active()) << "any new change is refused by the gate";
    }
    ASSERT_TRUE(mq::MirrorVaults::setState(s.mirrorId, "paused"));
    {
        ms::Local seal(superUser, s.mirrorId, "write", ms::Local::Mode::Seal);
        EXPECT_FALSE(seal.active()) << "paused: the seal is refused and the copy kept unsaved (the gate's rule)";
    }
    ASSERT_TRUE(mq::MirrorVaults::setState(s.mirrorId, "live"));
    vh::mirror::access::linkChanged(corePeer, true);
}

TEST_F(MirrorSubmitDbTest, LinkedAccountRoleIsRetainedAndTheCoreChecksItsCurrentPermissionsOnReplay) {
    using RoleCatalog = db::query::rbac::role::Vault;
    using Policy = db::query::peer::VaultPolicy;
    using FsAction = rbac::permission::vault::FilesystemAction;
    const auto ordinary = db::query::rbac::role::Admin::get("unprivileged");
    const auto user = test::identities::createUser("linked_" + msTag(), ordinary);
    const auto unrelated = test::identities::createUser("unrelated_" + msTag(), ordinary);
    const auto created = user->state()->meta.created_at;
    auto definition = std::make_shared<rbac::role::Vault>(rbac::role::Vault::PowerUser());
    definition->name = "linked_role_" + msTag();
    definition->id = RoleCatalog::insert(definition);
    auto s = begin([](const EnginePtr& engine) {
        engine->mkdir("/docs", superUser);
        write(engine, "/docs/edited.txt", "original");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    EXPECT_EQ(ops::fs::check(user, s.mirrorId, "/docs/edited.txt", FsAction::Overwrite), ops::fs::Access::Denied);

    ops::peer_policy::setAccountRole(superUser, std::to_string(mirrorPeer), s.coreId, user->id, created, definition->id);
    followAll(wire, s);
    const auto held = rbac::mirrored::find(s.mirrorId);
    ASSERT_TRUE(held);
    const auto* account = held->account(user->id);
    ASSERT_TRUE(account && account->role);
    EXPECT_EQ(account->role->name, definition->name);
    EXPECT_FALSE(RoleCatalog::get(account->role->id)) << "borrowed roles are absent from the local catalog";
    EXPECT_EQ(ops::fs::check(unrelated, s.mirrorId, "/docs/edited.txt", FsAction::Read), ops::fs::Access::Denied);
    EXPECT_FALSE(Policy::accountGrant(mirrorPeer, s.coreId, user->id, created + 1).role);
    EXPECT_FALSE(Policy::accountGrant(corePeer, s.coreId, user->id, created).linked);

    ops::fs::mkdir(user, s.mirrorId, "/docs/linked");
    followAll(wire, s);
    ASSERT_FALSE(wire.answersGiven.empty());
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed") << wire.answersGiven.back().dump();
    const auto attributedId = coreCount(s, "SELECT u.id FROM fs_entry e JOIN users u ON u.id = e.created_by "
                                           "WHERE e.vault_id = " + std::to_string(s.coreId) + " AND e.path = '/docs/linked'");
    const auto attributed = vh::identities::manager().user(attributedId);
    ASSERT_TRUE(attributed && attributed->remote());
    EXPECT_FALSE(attributed->authorizing());
    EXPECT_FALSE(attributed->isSuperAdmin());
    EXPECT_THROW(vh::ops::users::requireMfaManager(superUser, attributedId), ops::Denied);

    vh::mirror::access::linkChanged(corePeer, false);
    rbac::mirrored::resetForTesting();
    rbac::mirrored::reload();
    EXPECT_EQ(ops::fs::check(user, s.mirrorId, "/docs/edited.txt", FsAction::Overwrite), ops::fs::Access::Allowed);
    {
        const auto entry = db::query::fs::Entry::getFSEntryById(entryId(s.mirrorId, "/docs/edited.txt"));
        const auto file = std::dynamic_pointer_cast<fs::model::File>(entry);
        ASSERT_TRUE(file);
        ms::Local seal(user, s.mirrorId, "write", ms::Local::Mode::Seal);
        ASSERT_TRUE(seal.active());
        seal.on("/docs/edited.txt", false);
        seal.base(file->encryption_iv);
        seal.run([&] { seal.content(*file); });
    }
    const auto pending = mq::Pending::list(s.mirrorId);
    ASSERT_EQ(pending.size(), 1u);
    EXPECT_EQ(pending.front().actor.id, user->id);
    EXPECT_TRUE(pending.front().args.value("linked_account", false));
    EXPECT_EQ(pending.front().args.value("account_created", int64_t{}), created);

    const auto epoch = rbac::policyEpoch();
    const auto resets = "SELECT count(*) FROM fs_change_log WHERE kind = 'reset' AND vault_id = " +
                        std::to_string(s.mirrorId) + " AND user_id = " + std::to_string(user->id);
    const auto before = one<int>(resets);
    definition->fs = rbac::role::Vault::Reader().fs;
    EXPECT_EQ(RoleCatalog::upsert(definition), definition->id);
    vh::mirror::access::linkChanged(corePeer, true);
    followAll(wire, s);
    ASSERT_FALSE(wire.answersGiven.empty());
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "refused") << wire.answersGiven.back().dump();
    EXPECT_EQ(wire.answersGiven.back().value("code", ""), "denied");
    EXPECT_EQ(wire.submits.back().at("person").at("id"), user->id);
    EXPECT_GT(rbac::policyEpoch(), epoch);
    EXPECT_GT(one<int>(resets), before);
    EXPECT_EQ(ops::fs::check(user, s.mirrorId, "/docs/edited.txt", FsAction::Overwrite), ops::fs::Access::Denied);
    EXPECT_EQ(one<int>("SELECT count(*) FROM mirror_held WHERE vault_id = " + std::to_string(s.mirrorId)), 1);

    ops::peer_policy::setAccountRole(superUser, std::to_string(mirrorPeer), s.coreId, user->id, created, std::nullopt);
    followAll(wire, s);
    EXPECT_EQ(ops::fs::check(user, s.mirrorId, "/docs/edited.txt", FsAction::Read), ops::fs::Access::Denied);
}

TEST_F(MirrorSubmitDbTest, TheCoreStagesOnlyVerifiedBytes) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/real.txt", "sealed under the core's own key");
    });
    toCore(s);
    const auto entry = db::query::fs::Entry::getFSEntryById(entryId(s.coreId, "/docs/real.txt"));
    ASSERT_TRUE(entry);
    const auto file = std::dynamic_pointer_cast<fs::model::File>(entry);
    ASSERT_TRUE(file);
    const auto uid = uidOf(s.coreId, "/docs/real.txt");
    const ms::contents::Facts facts{.generation = file->encryption_iv, .key_version = file->encrypted_with_key_version,
                                    .size = file->size_bytes, .content_hash = file->content_hash.value_or("")};
    const auto copyIn = [&](const bool tamper) {
        const auto received = ms::contents::receivingPath(s.coreId);
        std::filesystem::copy_file(file->backing_path, received);
        if (tamper) {
            std::fstream f(received, std::ios::in | std::ios::out | std::ios::binary);
            f.seekg(-1, std::ios::end);
            const auto last = static_cast<char>(f.get() ^ 0x01);  // always another byte, whatever the ciphertext ends in
            f.seekp(-1, std::ios::end);
            f.put(last);
        }
        return received;
    };
    auto bad = facts;
    bad.content_hash = std::string(64, '0');
    EXPECT_EQ(ms::contents::stage(s.coreId, uid, bad, copyIn(false)).code, "invalid_contents") << "another hash";
    EXPECT_EQ(ms::contents::stage(s.coreId, uid, facts, copyIn(true)).code, "invalid_contents") << "a changed byte";
    EXPECT_FALSE(ms::contents::staged(s.coreId, uid, facts.generation)) << "nothing refused is kept";
    const auto ok = ms::contents::stage(s.coreId, uid, facts, copyIn(false));
    EXPECT_TRUE(ok.ok) << ok.code << " " << ok.error;
    EXPECT_TRUE(ms::contents::staged(s.coreId, uid, facts.generation));
    EXPECT_GE(ms::contents::sweep(std::chrono::hours(0)), 1u) << "staged and never committed: swept";
    EXPECT_FALSE(ms::contents::staged(s.coreId, uid, facts.generation));
    toMirror(s);
}

TEST_F(MirrorSubmitDbTest, TheCoreCommitsAWriteWithTheFactsItVerifiedAndRefusesAChangeThatClaimsOthers) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    const auto coreFile = [&](const std::string& uid, const std::string& column) {
        toCore(s);
        const auto r = db::Transactions::exec("ms core file", [&](pqxx::work& txn) {
            const auto rows = txn.exec("SELECT f." + column + "::text FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                                       "WHERE e.vault_id = $1 AND f.object_uid = $2::uuid",
                                       pqxx::params{s.coreId, uid});
            return rows.empty() ? std::string("<none>") : rows[0][0].as<std::string>();
        });
        toMirror(s);
        return r;
    };

    // Bytes sent and verified, then a submit that claims another key version for them (or another hash, size): the
    // core never describes bytes with what a submit says of them. Refused for the bytes, held, never sent again.
    write(s.mirror, "/docs/claimed.txt", "the bytes the core verified");
    const auto uid = uidOf(s.mirrorId, "/docs/claimed.txt");
    wire.rewrite = [](json& p) { p["args"]["key_version"] = p["args"].value("key_version", 0u) + 7; };
    followAll(wire, s);
    expectSettled(s);
    ASSERT_EQ(wire.submits.size(), 1u) << "refused for its bytes: not retried";
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "refused") << wire.answersGiven.back().dump();
    EXPECT_EQ(wire.answersGiven.back().value("code", ""), "invalid_contents");
    EXPECT_EQ(coreFile(uid, "encrypted_with_key_version"), "<none>") << "nothing committed on the core";
    auto held = mq::Pending::heldChanges(s.mirrorId);
    ASSERT_EQ(held.size(), 1u);
    EXPECT_EQ(held[0].reason_code, "invalid_contents");
    EXPECT_TRUE(std::filesystem::exists(ms::contents::heldBlob(s.mirrorId, held[0].id)));
    wire.rewrite = [](json& p) { p["args"]["content_hash"] = std::string(64, 'e'); };
    write(s.mirror, "/docs/hashed.txt", "bytes with another hash claimed");
    followAll(wire, s);
    EXPECT_EQ(wire.answersGiven.back().value("code", ""), "invalid_contents");
    EXPECT_EQ(mq::Pending::heldChanges(s.mirrorId).size(), 2u);

    // Told the truth: committed, and the core's row is the verified facts.
    wire.rewrite = nullptr;
    write(s.mirror, "/docs/true.txt", "and these are described as they are");
    const auto args = mq::Pending::list(s.mirrorId).at(0).args;
    const auto trueUid = uidOf(s.mirrorId, "/docs/true.txt");
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed");
    EXPECT_EQ(coreFile(trueUid, "encrypted_with_key_version"), std::to_string(args.value("key_version", 0u)));
    EXPECT_EQ(coreFile(trueUid, "content_hash"), args.value("content_hash", std::string{}));
    EXPECT_EQ(coreFile(trueUid, "size_bytes"), std::to_string(args.value("size", uint64_t{0})));
    EXPECT_EQ(coreFile(trueUid, "encryption_iv"), args.value("generation", std::string{}));

    // A write's generation is a VHF1 salt, and an empty file has none: anything else is not a write.
    toCore(s);
    {
        AsCore as;
        const json base{{"vault_uid", s.vaultUid},
                        {"request_id", ms::newRequestId()},
                        {"person", {{"node", ownNode}, {"id", superUser->id}}},
                        {"at", {{"term", 1}, {"seq", 0}}},
                        {"op", "write"},
                        {"entry_uid", "00000000-0000-4000-8000-0000000000a1"},
                        {"args", {{"parent_uid", s.vaultUid}, {"name", "w.txt"}, {"size", 5}, {"key_version", 1},
                                  {"content_hash", std::string(64, 'a')}, {"generation", "not-a-salt"}}}};
        EXPECT_THROW((void)ms::serveSubmit(mirrorPeer, base), ops::Invalid) << "bytes under no VHF1 generation";
        auto empty = base;
        empty["args"]["size"] = 0;
        empty["args"]["generation"] = args.value("generation", std::string{});
        EXPECT_THROW((void)ms::serveSubmit(mirrorPeer, empty), ops::Invalid) << "an empty file names no generation";
    }
    toMirror(s);
}

TEST_F(MirrorSubmitDbTest, HousekeepingSweepsWhatAStopLeftAndWhatNothingNamesAndRunsFromTheFollowersLoop) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    toCore(s);
    const auto put = [&](const std::string& uid, const std::string& generation) {
        const auto received = ms::contents::receivingPath(s.coreId);
        vh::fs::ops::writeFileExclusive(received, {}, 0600);
        EXPECT_TRUE(ms::contents::keepVerified(s.coreId, uid, {.generation = generation}, received).ok);
        return ms::contents::stagedPath(s.coreId, uid, generation);
    };
    const auto fresh = put("00000000-0000-4000-8000-0000000000c1", "fresh");
    const auto old = put("00000000-0000-4000-8000-0000000000c2", "old");
    const auto twoDaysAgo = std::filesystem::file_time_type::clock::now() - std::chrono::hours(48);
    for (const auto& p : {old, std::filesystem::path(old.string() + ".facts")}) std::filesystem::last_write_time(p, twoDaysAgo);
    // A vault that is not a core here (any more), with bytes still staged.
    const auto notCore = ms::contents::stagedPath(s.mirrorId + 100000, "00000000-0000-4000-8000-0000000000c3", "g");
    std::filesystem::create_directories(notCore.parent_path());
    vh::fs::ops::writeFileExclusive(notCore, {}, 0600);
    // A pending blob of a change that is gone, and a held one of a vault that is gone.
    toMirror(s);
    const auto strayPending = ms::contents::pendingBlob(s.mirrorId, 999'999'999);
    std::filesystem::create_directories(strayPending.parent_path());
    vh::fs::ops::writeFileExclusive(strayPending, {}, 0600);
    const auto goneVault = ms::contents::heldBlob(999'999'000, 1);
    std::filesystem::create_directories(goneVault.parent_path());
    vh::fs::ops::writeFileExclusive(goneVault, {}, 0600);
    write(s.mirror, "/docs/kept.txt", "a pending change's bytes are named: kept");
    const auto named = ms::contents::pendingBlob(s.mirrorId, mq::Pending::list(s.mirrorId).at(0).id);

    // (Its pass also scrubs every vault due one: in one database the parked side's uids are not its own, so neither is
    // due here.)
    sql("UPDATE mirror_vault SET scrubbed_at = CURRENT_TIMESTAMP");
    // The loop runs it at its first pass and every hour after (whatever ran before in this process).
    const auto at = std::chrono::steady_clock::now() + std::chrono::hours(10'000);
    EXPECT_GT(mf::Follower::instance()->housekeep(at), 0u);
    EXPECT_EQ(mf::Follower::instance()->housekeep(at + std::chrono::minutes(59)), 0u) << "not again within the hour";
    EXPECT_FALSE(std::filesystem::exists(old)) << "staged a day ago and never committed";
    EXPECT_FALSE(std::filesystem::exists(old.string() + ".facts"));
    EXPECT_TRUE(std::filesystem::exists(fresh)) << "a change may still name it";
    EXPECT_FALSE(std::filesystem::exists(notCore.parent_path())) << "not this server's core: nothing will commit it";
    EXPECT_FALSE(std::filesystem::exists(strayPending)) << "no change names it";
    EXPECT_FALSE(std::filesystem::exists(goneVault.parent_path())) << "the vault is gone";
    EXPECT_TRUE(std::filesystem::exists(named));
    // A partial reception is swept at startup (nothing resumes one: the mirror sends the bytes again).
    toCore(s);
    const auto interrupted = ms::contents::receivingPath(s.coreId);   // a PUT a stop broke off
    vh::fs::ops::writeFileExclusive(interrupted, {}, 0600);
    toMirror(s);
    EXPECT_GE(ms::contents::housekeeping(true), 1u);
    EXPECT_FALSE(std::filesystem::exists(interrupted));
    EXPECT_TRUE(std::filesystem::exists(fresh));
    followAll(wire, s);
    expectSettled(s);
}

// ---- an HTTP upload's staging file (.upload-http-*.part): never content, in either direction ---------------------------------

TEST_F(MirrorSubmitDbTest, AnUploadOnTheMirrorIsOneWriteAndItsStagingFileIsScratchThatIsNeverSubmittedOrHashed) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    // The upload coordinator stages next to the target (through the mount on Linux), then commits the real file.
    const std::string staging = "/docs/.upload-http-0f1e2d3c-77.part";
    write(s.mirror, staging, "the upload's bytes, staged");
    EXPECT_TRUE(pathsOf(s.mirrorId).contains(staging)) << "written past the backstop";
    EXPECT_TRUE(mq::Pending::list(s.mirrorId).empty()) << "scratch: nothing pending";
    EXPECT_TRUE(mq::Pending::dirtyUids(s.mirrorId).empty()) << "nothing dirty";
    write(s.mirror, "/docs/uploaded.txt", "the upload's bytes, staged");
    ASSERT_EQ(mq::Pending::list(s.mirrorId).size(), 1u) << "the commit is the one change";

    followAll(wire, s);
    EXPECT_EQ(wire.submits.size(), 1u) << "exactly one pending write";
    EXPECT_EQ(wire.contentsSent, 1u) << "and one PUT";
    EXPECT_EQ(wire.submits.at(0).at("args").value("name", ""), "uploaded.txt");
    expectSettled(s);   // the staging file is still here, outside the digest
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM fs_entry WHERE vault_id = " + std::to_string(s.coreId) +
                               " AND name LIKE '.upload-http-%'"),
              0)
        << "never on the core";

    // The coordinator's discard (or a share upload's): scratch again, nothing pending.
    ops::fs::remove(superUser, s.mirrorId, staging);
    EXPECT_FALSE(pathsOf(s.mirrorId).contains(staging));
    EXPECT_TRUE(mq::Pending::list(s.mirrorId).empty());
    followAll(wire, s);
    EXPECT_EQ(wire.submits.size(), 1u);
    expectSettled(s);
}

TEST_F(MirrorSubmitDbTest, AnUploadOnTheCoreLogsOnlyItsFileAndAFileRenamedToAStagingNameLeavesTheTree) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/old.txt", "a file that will take a staging name");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    const std::string staging = "/docs/.upload-http-aa55-1.part";
    const auto logged = [&](const std::string& uid) {
        return coreCount(s, "SELECT count(*) FROM vault_replication_log WHERE vault_id = " + std::to_string(s.coreId) +
                                " AND entry_uid = '" + uid + "'");
    };
    std::string stagingUid;
    coreChange(s, [&](const EnginePtr& e) {
        write(e, staging, "staged on the core");
        stagingUid = uidOf(s.coreId, staging);
        write(e, "/docs/up.txt", "staged on the core");
    });
    ASSERT_FALSE(stagingUid.empty());
    EXPECT_EQ(logged(stagingUid), 0) << "the core never logs its staging file";
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM vh_mirror_tree_states(" + std::to_string(s.coreId) + ") WHERE entry_uid = '" +
                               stagingUid + "'"),
              0)
        << "nor counts it in its tree";
    coreChange(s, [&](const EnginePtr&) { ops::fs::remove(superUser, s.coreId, staging); });
    EXPECT_EQ(logged(stagingUid), 0) << "nor its trash or purge";
    followAll(wire, s);
    expectSettled(s);
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/docs/up.txt"));
    EXPECT_FALSE(pathsOf(s.mirrorId).contains(staging)) << "never fetched";

    // A file renamed to a staging name leaves the replicated tree (a delete); the mirror follows.
    const auto oldUid = uidOf(s.mirrorId, "/docs/old.txt");
    coreChange(s, [&](const EnginePtr&) { ops::fs::rename(superUser, s.coreId, "/docs/old.txt", "/docs/.upload-http-x.part"); });
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM vault_replication_log WHERE vault_id = " + std::to_string(s.coreId) +
                               " AND entry_uid = '" + oldUid + "' AND op = 'delete'"),
              1);
    followAll(wire, s);
    expectSettled(s);
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/docs/old.txt"));
}

// ---- refusals ------------------------------------------------------------------------------------------------------------

TEST_F(MirrorSubmitDbTest, ARefusalByTheCeilingIsHeldAndTheEntryComesBackToTheCoresState) {
    // The core lets the mirror server read only; this server's grant (its own business) allows more.
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/a.txt", "first");
    }, "reader");
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);
    const auto uid = uidOf(s.mirrorId, "/docs/a.txt");

    ops::fs::rename(superUser, s.mirrorId, "/docs/a.txt", "/docs/b.txt");
    ASSERT_TRUE(pathsOf(s.mirrorId).contains("/docs/b.txt")) << "applied here at once";
    followAll(wire, s);
    ASSERT_EQ(wire.answersGiven.size(), 1u);
    EXPECT_EQ(wire.answersGiven[0].value("status", ""), "refused");
    EXPECT_EQ(wire.answersGiven[0].value("code", ""), "denied");
    expectSettled(s);
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/docs/a.txt")) << "back to the core's state";
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/docs/b.txt"));
    EXPECT_EQ(uidOf(s.mirrorId, "/docs/a.txt"), uid);
    const auto held = mq::Pending::heldChanges(s.mirrorId);
    ASSERT_EQ(held.size(), 1u) << "never dropped: kept as a held change";
    EXPECT_EQ(held[0].kind, "held");
    EXPECT_EQ(held[0].op, "rename");
    EXPECT_EQ(held[0].reason_code, "denied");
    EXPECT_EQ(held[0].args.value("name", ""), "b.txt");
    EXPECT_EQ(held[0].actor.id, superUser->id);
    EXPECT_EQ(corePaths(s), pathsOf(s.mirrorId));
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM vault_replication_log WHERE vault_id = " + std::to_string(s.coreId) +
                               " AND origin IS NOT NULL"),
              0)
        << "nothing was executed on the core";

    // A held folder made here (refused for Touch) goes too, and the entry it made is gone again.
    ops::fs::mkdir(superUser, s.mirrorId, "/docs/new");
    followAll(wire, s);
    expectSettled(s);
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/docs/new"));
    EXPECT_EQ(mq::Pending::heldChanges(s.mirrorId).size(), 2u);

    // A super admin here retries one (the core still refuses: held again) and discards the other.
    const auto open = ops::mirrors::held(superUser, s.mirrorId, false);
    ASSERT_EQ(open.size(), 2u);
    EXPECT_EQ(ops::mirrors::retryHeld(superUser, open[0].id).state, "retried");
    EXPECT_THROW((void)ops::mirrors::retryHeld(superUser, open[0].id), ops::Conflict) << "once";
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(wire.answersGiven.back().value("code", ""), "denied");
    EXPECT_EQ(ops::mirrors::held(superUser, s.mirrorId, false).size(), 2u) << "refused again: held again";
    EXPECT_EQ(ops::mirrors::held(superUser, s.mirrorId, true).size(), 3u);
    EXPECT_EQ(ops::mirrors::discardHeld(superUser, open[1].id).state, "discarded");
    EXPECT_THROW((void)ops::mirrors::discardHeld(superUser, open[1].id), ops::Conflict);
    EXPECT_EQ(ops::mirrors::held(superUser, s.mirrorId, false).size(), 1u);
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s)) << "neither touched the vault";
}

// The ceiling judges every entry a folder carries, not the folder alone: a linked server whose role may delete folders
// but not files may not delete a folder that holds a file (before, the folder's own Delete took the file with it).
TEST_F(MirrorSubmitDbTest, TheCeilingIsAskedForEveryEntryAFolderCarries) {
    using RoleCatalog = db::query::rbac::role::Vault;
    auto definition = std::make_shared<rbac::role::Vault>(rbac::role::Vault::Full());
    definition->name = "ms_folders_only_" + msTag();
    definition->fs.files.revoke(rbac::permission::vault::fs::FilePermissions::Delete);
    definition->id = RoleCatalog::insert(definition);
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        e->mkdir("/empty", superUser);
        write(e, "/docs/a.txt", "kept");
    }, definition->name);
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);

    ops::fs::remove(superUser, s.mirrorId, "/docs");
    followAll(wire, s);
    ASSERT_FALSE(wire.answersGiven.empty());
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "refused") << wire.answersGiven.back().dump();
    EXPECT_EQ(wire.answersGiven.back().value("code", ""), "denied");
    expectSettled(s);
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/docs/a.txt")) << "back to the core's state";
    EXPECT_EQ(corePaths(s), pathsOf(s.mirrorId));

    // A folder with nothing in it needs only its own Delete.
    ops::fs::remove(superUser, s.mirrorId, "/empty");
    followAll(wire, s);
    EXPECT_EQ(wire.answersGiven.back().value("status", ""), "executed") << wire.answersGiven.back().dump();
    expectSettled(s);
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/empty"));
    EXPECT_EQ(corePaths(s), pathsOf(s.mirrorId));
}

TEST_F(MirrorSubmitDbTest, ARepeatedSubmitIsAnsweredWithWhatTheCoreDidTheFirstTime) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);

    ops::fs::mkdir(superUser, s.mirrorId, "/docs/once");
    followAll(wire, s);
    expectSettled(s);
    ASSERT_EQ(wire.submits.size(), 1u);
    const auto first = wire.answersGiven[0];
    const auto groupsLogged = coreCount(s, "SELECT count(DISTINCT txid) FROM vault_replication_log WHERE vault_id = " +
                                               std::to_string(s.coreId));

    // The same request again (a lost answer, a restart): answered from the first time, never executed twice.
    const auto repeated = wire.submits[0];
    const auto again = wire.request(corePeer, "peer.mirror.submit", repeated);
    ASSERT_TRUE(again && again->ok);
    EXPECT_EQ(again->data.value("status", ""), "executed");
    EXPECT_EQ(again->data.value("groups", 0u), first.value("groups", 0u));
    EXPECT_EQ(coreCount(s, "SELECT count(DISTINCT txid) FROM vault_replication_log WHERE vault_id = " +
                               std::to_string(s.coreId)),
              groupsLogged);
    EXPECT_EQ(coreCount(s, "SELECT count(*) FROM fs_entry WHERE vault_id = " + std::to_string(s.coreId) +
                               " AND path = '/docs/once'"),
              1);
}

TEST_F(MirrorSubmitDbTest, PendingChangesSurviveARestartAndGoInOrder) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);

    ops::fs::mkdir(superUser, s.mirrorId, "/docs/first");
    ops::fs::mkdir(superUser, s.mirrorId, "/docs/first/second");   // depends on the first
    // A stop while the second was being applied: its row is still local (nothing in memory survives).
    sql("UPDATE mirror_pending SET state = 'local' WHERE vault_id = " + std::to_string(s.mirrorId) +
        " AND op = 'mkdir' AND args ->> 'name' = 'second'");
    // And the first one's answer was lost: submitted, no outcome.
    sql("UPDATE mirror_pending SET state = 'submitted' WHERE vault_id = " + std::to_string(s.mirrorId) +
        " AND args ->> 'name' = 'first'");

    followAll(wire, s);
    expectSettled(s);
    ASSERT_EQ(wire.submits.size(), 2u);
    EXPECT_EQ(wire.submits[0].at("args").value("name", ""), "first") << "in order";
    EXPECT_EQ(wire.submits[1].at("args").value("name", ""), "second");
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
}

// ---- the gate, and the wire ------------------------------------------------------------------------------------------------

TEST_F(MirrorSubmitDbTest, WithTheLinkDownNothingIsAcceptedAndNothingIsPending) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    // An upload on a Live mirror is let through (its commit is a pending write); with the link down it is refused.
    EXPECT_NO_THROW((void)ops::fs::authorizeUpload(superUser, s.mirrorId, "/docs/u.txt"));
    vh::mirror::access::linkChanged(corePeer, false);
    EXPECT_THROW(ops::fs::mkdir(superUser, s.mirrorId, "/docs/no"), vh::mirror::access::MirrorReadOnly);
    EXPECT_THROW((void)ops::fs::authorizeUpload(superUser, s.mirrorId, "/docs/u.txt"), vh::mirror::access::MirrorReadOnly);
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/docs/no"));
    EXPECT_TRUE(mq::Pending::list(s.mirrorId).empty());
    vh::mirror::access::linkChanged(corePeer, true);
}

TEST_F(MirrorSubmitDbTest, TheWireAnswersNotFoundToAnyoneButTheVaultsMirrorAndRefusesAnotherServersPerson) {
    auto s = begin([](const EnginePtr& e) { e->mkdir("/docs", superUser); });
    Wire wire(s);
    followAll(wire, s);
    toCore(s);
    {
        AsCore as;
        const json payload{{"vault_uid", s.vaultUid},
                           {"request_id", ms::newRequestId()},
                           {"person", {{"node", ownNode}, {"id", superUser->id}}},
                           {"at", {{"term", 1}, {"seq", 0}}},
                           {"op", "mkdir"},
                           {"entry_uid", "00000000-0000-4000-8000-000000000001"},
                           {"args", {{"parent_uid", s.vaultUid}, {"name", "x"}}}};
        EXPECT_THROW((void)ms::serveSubmit(corePeer, payload), ops::NotFound) << "not the vault's mirror";
        auto other = payload;
        other["vault_uid"] = "00000000-0000-4000-8000-0000000000ff";
        EXPECT_THROW((void)ms::serveSubmit(mirrorPeer, other), ops::NotFound) << "no such vault";
        auto stranger = payload;
        stranger["person"]["node"] = coreNode;
        EXPECT_THROW((void)ms::serveSubmit(mirrorPeer, stranger), ops::Invalid) << "only the mirror's own accounts";
        auto badOp = payload;
        badOp["op"] = "chmod";
        EXPECT_THROW((void)ms::serveSubmit(mirrorPeer, badOp), ops::Invalid);
    }
    toMirror(s);
}

// ---- versions on the mirror (wave 5 piece A) -------------------------------------------------------------------------

// The trash of a mirror is its core's: a file waits here as long as it waits there, with its content on both, whatever
// time, room or people on this side say, and comes back or goes with the core's restore or delete for good.
TEST_F(MirrorSubmitDbTest, TheTrashOfAMirrorIsItsCoresAndHoldsTheContentHereToo) {
    auto s = begin([](const EnginePtr& e) {
        write(e, "/back.txt", "comes back");
        write(e, "/gone.txt", "goes for good");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);
    const auto rows = [&](const uint32_t vault, const std::string& what) {
        return one<int>("SELECT count(*) FROM files_trashed WHERE vault_id = " + std::to_string(vault) +
                        " AND deleted_at IS NULL AND emptied_at IS NULL" + what);
    };
    coreChange(s, [](const EnginePtr& e) {
        for (const auto* path : {"/back.txt", "/gone.txt"}) ops::fs::remove(superUser, e->vault->id, path);
    });
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(rows(s.mirrorId, " AND blob_id IS NOT NULL"), 2) << "the content waits here too";

    const auto engine = runtime::Deps::get().storageManager->getEngine(s.mirrorId);
    db::Transactions::exec("test_mirror_submit::age", [&](pqxx::work& txn) {
        db::query::mirror::Log::markMirrorLocal(txn);
        txn.exec("UPDATE files_trashed SET held_since = held_since - INTERVAL '2 years' WHERE vault_id = $1", pqxx::params{s.mirrorId});
    });
    trash::expire(*engine);
    (void)trash::makeRoom(*engine, uintmax_t{1} << 60);
    EXPECT_EQ(rows(s.mirrorId, " AND blob_id IS NOT NULL"), 2) << "neither time, nor a need that they don't meet";
    const auto list = ops::trash::list(superUser, s.mirrorId);
    ASSERT_EQ(list.items.size(), 2u);
    EXPECT_TRUE(list.keep.managed_by);
    EXPECT_FALSE(list.items.front().seconds_left) << "how long is the core's to say";
    const auto id = list.items.front().id;
    for (const auto& change : std::vector<std::function<void()>>{
             [&] { (void)ops::trash::restore(superUser, s.mirrorId, {id}); },
             [&] { (void)ops::trash::empty(superUser, s.mirrorId, {.ids = {id}, .confirm = true}); },
             [&] { (void)ops::trash::setKeep(superUser, s.mirrorId, 7200, true); }}) {
        std::string code;
        try { change(); } catch (const ops::Refused& e) { code = e.code; }
        EXPECT_EQ(code, "read_only");
    }
    EXPECT_EQ(rows(s.mirrorId, ""), 2);

    coreChange(s, [](const EnginePtr& e) {
        for (const auto& item : ops::trash::list(superUser, e->vault->id).items)
            if (item.path == "/back.txt") (void)ops::trash::restore(superUser, e->vault->id, {item.id});
            else (void)ops::trash::empty(superUser, e->vault->id, {.ids = {item.id}, .confirm = true});
        (*std::make_shared<sync::Local>(e))();
    });
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);
    EXPECT_EQ(rows(s.mirrorId, ""), 0);
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
    EXPECT_TRUE(pathsOf(s.mirrorId).contains("/back.txt"));
    EXPECT_FALSE(pathsOf(s.mirrorId).contains("/gone.txt"));
}

// A copy here of what the core's trash holds is the first to go when this disk is low, and comes from the core again.
TEST_F(MirrorSubmitDbTest, OnALowDiskTheCopiesOfTheCoresTrashGoFirstAndComeBackFromTheCore) {
    db::Transactions::exec("mirror_submit::over", [](pqxx::work& txn) {   // a disk's trash is that of all vaults, earlier tests' too
        db::query::mirror::Log::markMirrorLocal(txn);
        txn.exec("UPDATE files_trashed SET deleted_at = CURRENT_TIMESTAMP WHERE deleted_at IS NULL");
    });
    auto s = begin([](const EnginePtr& e) {
        write(e, "/back.txt", "comes back");
        write(e, "/stays.txt", "stays");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    coreChange(s, [](const EnginePtr& e) { ops::fs::remove(superUser, e->vault->id, "/back.txt"); });
    followAll(wire, s);
    const auto held = [&](const uint32_t vault) {
        return one<int>("SELECT count(*) FROM files_trashed WHERE vault_id = " + std::to_string(vault) +
                        " AND deleted_at IS NULL AND emptied_at IS NULL AND blob_id IS NOT NULL");
    };
    ASSERT_EQ(held(s.mirrorId), 1);
    const auto core = one<int>("SELECT vault_id FROM files_trashed WHERE path = '/back.txt' AND vault_id <> " +
                               std::to_string(s.mirrorId) + " ORDER BY id DESC LIMIT 1");
    trash::setDiskForTesting([&] {
        const uintmax_t free = (10ULL << 30) - held(s.mirrorId);   // a tenth, or a byte less
        return std::filesystem::space_info{.capacity = 100ULL << 30, .free = free, .available = free};
    });
    // As its pass does: another server ends these files, this one only its copies of them.
    const auto pass = std::make_shared<sync::Local>(runtime::Deps::get().storageManager->getEngine(s.mirrorId));
    pass->event = std::make_shared<sync::model::Event>();
    pass->processSharedOps();
    trash::setDiskForTesting([] {
        return std::filesystem::space_info{.capacity = 1ULL << 40, .free = 1ULL << 39, .available = 1ULL << 39};
    });
    EXPECT_EQ(held(s.mirrorId), 0);
    EXPECT_EQ(held(static_cast<uint32_t>(core)), 1) << "the file itself waits where it did";
    const auto list = ops::trash::list(superUser, s.mirrorId);
    ASSERT_EQ(list.items.size(), 1u);
    EXPECT_EQ(list.items.front().content, "managed");

    coreChange(s, [](const EnginePtr& e) {
        (void)ops::trash::restore(superUser, e->vault->id, {ops::trash::list(superUser, e->vault->id).items.at(0).id});
    });
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);
    EXPECT_EQ(pathsOf(s.mirrorId), corePaths(s));
}

// The applier keeps the prior generation of what the core replaces, trashes or deletes, only while the mirror's setting
// is on, bounded by it; the digest never moves for them and nothing of them is logged or submitted.
TEST_F(MirrorSubmitDbTest, VersionsOnTheMirrorKeepWhatTheCoreReplacesOrDeletesOnlyWhenOnAndNeverMoveTheDigest) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        write(e, "/docs/a.txt", "first");
        write(e, "/docs/b.txt", "bee");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);
    const auto versions = [&](const std::string& reason) {
        return one<int>("SELECT count(*) FROM file_versions WHERE origin = 'version' AND vault_id = " +
                        std::to_string(s.mirrorId) + (reason.empty() ? std::string() : " AND reason = '" + reason + "'"));
    };

    // Off (the default): the core's replacement keeps nothing here.
    coreChange(s, [](const EnginePtr& e) { write(e, "/docs/a.txt", "second"); });
    followAll(wire, s);
    receiveAll(s);
    expectSettled(s);
    EXPECT_EQ(versions(""), 0);

    (void)ops::mirrors::setVersions(superUser, {.vault_id = s.mirrorId, .enabled = true, .keep_last = 2});
    for (const auto* text : {"third", "fourth", "fifth"}) {
        coreChange(s, [text](const EnginePtr& e) { write(e, "/docs/a.txt", text); });
        followAll(wire, s);
        expectSettled(s);   // the digest is the core's: versions are never part of it
        receiveAll(s);
    }
    EXPECT_EQ(versions("overwrite"), 2) << "the prior generations, bounded by keep_last";

    coreChange(s, [](const EnginePtr& e) { ops::fs::remove(superUser, e->vault->id, "/docs/b.txt"); });
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(versions("delete"), 1) << "what the core trashed or deleted is kept here";
    EXPECT_TRUE(mq::Pending::list(s.mirrorId).empty()) << "nothing of them is submitted";
    EXPECT_EQ(one<int>("SELECT count(*) FROM vault_replication_log WHERE vault_id = " + std::to_string(s.mirrorId)), 0);

    // Off again: nothing more is kept.
    (void)ops::mirrors::setVersions(superUser, {.vault_id = s.mirrorId, .enabled = false});
    coreChange(s, [](const EnginePtr& e) { write(e, "/docs/a.txt", "sixth"); });
    followAll(wire, s);
    expectSettled(s);
    EXPECT_EQ(versions(""), 3);
}

// Cost (run by hand: --gtest_also_run_disabled_tests): the applier's time per replacing group with versions off and on.
TEST_F(MirrorSubmitDbTest, DISABLED_VersionsOnTheMirrorCostPerGroup) {
    auto s = begin([](const EnginePtr& e) {
        e->mkdir("/docs", superUser);
        for (int i = 0; i < 20; ++i) write(e, "/docs/f" + std::to_string(i) + ".txt", "zero");
    });
    Wire wire(s);
    followAll(wire, s);
    receiveAll(s);
    const auto measure = [&](const char* label) {
        std::chrono::nanoseconds spent{};
        for (int round = 0; round < 5; ++round) {
            coreChange(s, [round](const EnginePtr& e) {
                for (int i = 0; i < 20; ++i) write(e, "/docs/f" + std::to_string(i) + ".txt", "round " + std::to_string(round));
            });
            const auto t0 = std::chrono::steady_clock::now();
            followAll(wire, s);
            spent += std::chrono::steady_clock::now() - t0;
            receiveAll(s);
        }
        std::printf("[versions cost] %s: %.3f ms per group (100 groups of one replacement)\n", label,
                    std::chrono::duration<double, std::milli>(spent).count() / 100.0);
    };
    measure("off");
    (void)ops::mirrors::setVersions(superUser, {.vault_id = s.mirrorId, .enabled = true, .keep_last = 3});
    measure("on");
}

}
