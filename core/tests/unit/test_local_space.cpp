// What of an S3 vault stays on this server's disk (design/storage/several-buckets.md §5): when a local copy may go, one test
// per rule in which only that rule keeps the file; what runs beside the unlink; the limit; the settings; and what every
// reader and job does with a freed file.

#include "../helpers/vault_buckets.hpp"

#include "db/query/fs/LocalSpace.hpp"
#include "db/query/mirror/MirrorVault.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Policy.hpp"
#include "fs/cache/Registry.hpp"
#include "fuse/WorkingCopies.hpp"
#include "health/Catalog.hpp"
#include "ops/Fs.hpp"
#include "ops/FsLocal.hpp"
#include "ops/FsLocalJobs.hpp"
#include "ops/Recovery.hpp"
#include "ops/Roles.hpp"
#include "preview/derive/Queue.hpp"
#include "protocols/http/handler/Common.hpp"
#include "protocols/ws/handler/fs/Local.hpp"
#include "protocols/ws/handler/fs/Storage.hpp"
#include "recovery/Store.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/RemoteFetch.hpp"
#include "recovery/local/Versions.hpp"
#include "rbac/identities/User.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/LocalSpace.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/RemoteRemoval.hpp"

#include <fmt/format.h>

#include <fcntl.h>
#include <sys/stat.h>

#include <future>
#include <set>
#include <thread>

namespace vh::test_local_space {

using namespace vh::test_buckets;
namespace space = vault::local_space;
namespace local_ops = ops::fs::local;
using space::Why;
using Presence = storage::CloudEngine::Presence;
using WsLocal = protocols::ws::handler::fs::Local;
using Settings = db::query::fs::LocalSpace;
using Strategy = sync::model::RemotePolicy::Strategy;

class LocalSpaceTest : public VaultBucketsRecoveryTest {
protected:
    void SetUp() override {
        VaultBucketsRecoveryTest::SetUp();
        if (IsSkipped()) return;
        md5Etags = true;
        space::resetForTesting();
        space::Decider::setStepForTesting({});
        std::filesystem::create_directories(fuse::WorkingCopies::instance().root());
    }
    void TearDown() override {
        md5Etags = false;
        if (!skipTests) local_ops::Jobs::instance()->resetForTesting();
        space::Decider::setStepForTesting({});
        VaultBucketsRecoveryTest::TearDown();
    }

    static Fixture two(const std::vector<std::string>& files = {"/a.txt"}, const std::string& tierA = "") {
        const auto f = fixture();
        folders(f, files);
        fillTwo(f, files, tierA);
        strategy(f, "cache");
        return f;
    }
    // One bucket, holding every file.
    static Fixture one(const std::vector<std::string>& files = {"/a.txt"}, const std::string& tier = "") {
        const auto f = fixture();
        if (!tier.empty()) {
            EXPECT_EQ(cli("vault update " + f.id() + " --storage-tier " + tier).first, 0);
        }
        folders(f, files);
        for (const auto& path : files) write(f, path, "content of " + path);
        (void)pass(f, "aws");
        strategy(f, "cache");
        forget(f);
        return f;
    }
    static void strategy(const Fixture& f, const std::string& name, const std::string& policy = "") {
        const auto [code, text] = cli("vault sync set " + f.id() + " --sync-strategy " + name +
                                      (policy.empty() ? "" : " --on-sync-conflict " + policy));
        ASSERT_EQ(code, 0) << text;
    }
    // 24 hex digits of its own.
    static std::string digits(const std::string& seed) { return fmt::format("{:016x}{:08x}", std::hash<std::string>{}(seed), 7); }
    // `vh recovery` keeps snapshots of the vault from now on.
    static void snapshots(const Fixture& f) {
        sql("INSERT INTO vault_recovery_policy (vault_id, mode) VALUES ($1, 'local_snapshots') "
            "ON CONFLICT (vault_id) DO UPDATE SET mode = EXCLUDED.mode", {f.vault});
        recovery::local::invalidatePolicy(f.vault);
    }
    static bool here(const Fixture& f, const std::string& path) {
        return std::filesystem::exists(row(f, path)->backing_path);
    }

    // As `vh fs free --yes` asks it: "" when the copy went, else the reason's code.
    static std::string freeOne(const Fixture& f, const std::string& path, const space::Choices choices = {}) {
        space::Decider decider(f.engine(), choices);
        const auto file = row(f, path);
        auto stay = decider.vault();
        if (!stay) stay = decider.file(*file);
        const auto early = stay;
        const auto late = decider.free(*file);   // decides everything itself, whoever calls it
        if (early) {
            EXPECT_TRUE(late) << "said " << space::code(early->why) << " and freed it";
        }
        EXPECT_EQ(std::filesystem::exists(file->backing_path), late.has_value()) << path;
        return late ? std::string(space::code(late->why)) : "";
    }
    // Only this keeps it: with `undo`, the file goes.
    static void keptOnlyBy(const Fixture& f, const std::string& path, const std::string& reason,
                           const std::function<void()>& undo) {
        EXPECT_EQ(freeOne(f, path), reason);
        EXPECT_TRUE(here(f, path));
        undo();
        EXPECT_EQ(freeOne(f, path), "") << "something else was in the way too";
    }

    static void sql(const std::string& text, const pqxx::params& params) {
        db::Transactions::exec("test_local_space::sql", [&](pqxx::work& txn) { txn.exec(text, params); });
    }
    static local_ops::FreeReport freeAt(const Fixture& f, const std::string& path, const local_ops::FreeAsk& ask = {.send = true}) {
        (void)f.engine();   // the fakes behind the engine the operation uses
        return local_ops::free(superUser, f.vault, path, ask);
    }
    static json ask(const Fixture& f, const std::string& path) { return {{"vault_id", f.vault}, {"path", path}}; }
    static std::shared_ptr<protocols::ws::Session> ws(const UserPtr& user = superUser) { return test::parity::ws(user); }
    // fs.keep.set and fs.free with apply, as a console sends them; the job.
    static json keepJob(const Fixture& f, const std::string& path, const UserPtr& user = superUser) {
        (void)f.engine();
        auto payload = ask(f, path);
        payload["apply"] = true;
        return WsLocal::keepSet(payload, ws(user)).at("job");
    }
    static json freeJob(const Fixture& f, const std::string& path, const UserPtr& user = superUser) {
        (void)f.engine();
        auto payload = ask(f, path);
        payload["apply"] = true;
        return WsLocal::free(payload, ws(user)).at("job");
    }
    static json jobOf(const Fixture& f, const UserPtr& user = superUser) {
        return WsLocal::job({{"vault_id", f.vault}}, ws(user)).at("job");
    }
    // Asked for until it is so.
    static json until(const Fixture& f, const std::function<bool(const json&)>& so) {
        json job;
        for (int i = 0; i < 5000; ++i) {
            job = jobOf(f);
            if (so(job)) return job;
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        ADD_FAILURE() << "it never was: " << job.dump();
        return job;
    }
    static json ended(const Fixture& f) {
        return until(f, [](const json& job) { return !job.at("finished_at").is_null(); });
    }
    // "" or the refusal's code.
    static std::string refused(const std::function<void()>& call) {
        try {
            call();
        } catch (const ops::Refused& e) {
            return e.code;
        }
        return "";
    }
    static UserPtr member(const Fixture& f, const std::string& vaultRole) {
        const auto roles = db::query::rbac::role::Admin::list();
        const auto none = std::ranges::find(roles, std::string("unprivileged"), [](const auto& r) { return r->name; });
        const auto user = test::identities::createUser("ls_member_" + tag(), *none, tag() + "@vaulthalla.test");
        if (!vaultRole.empty())
            (void)ops::roles::assignVaultRole(superUser, {.target = {.vault_id = f.vault, .subject = {.type = "user", .id = user->id}},
                                                          .role = vaultRole});
        return identities::manager().user(user->id);
    }
    static int rename(const Fixture& f, const std::string& from, const std::string& to, const bool replace = false) {
        const auto engine = f.engine();
        return fs::Filesystem::rename(engine->vaultPathToFusePath(from), engine->vaultPathToFusePath(to), superUser, nullptr,
                                      replace ? fs::RenameMode::Replace : fs::RenameMode::NoReplace);
    }
    static void mkdir(const Fixture& f, const std::string& path) { ops::fs::mkdir(superUser, f.vault, path); }
    static bool kept(const Fixture& f, const std::string& path) { return space::Pins(f.vault).keeps(path); }
    // Downloads of files (the vault's own index objects lie elsewhere).
    static uint64_t bodies(const Fixture& f) {
        uint64_t out = 0;
        for (const auto& bucket : {f.a, f.b})
            for (const auto& r : bucket->requests()) out += r.op == VersionedBucket::Op::Get && r.key.starts_with("o/");
        return out;
    }
    // The folders above these paths.
    static void folders(const Fixture& f, const std::vector<std::string>& files) {
        std::set<std::string> made;
        for (const auto& file : files)
            for (std::size_t at = file.find('/', 1); at != std::string::npos; at = file.find('/', at + 1))
                if (made.insert(file.substr(0, at)).second) mkdir(f, file.substr(0, at));
    }
};

// ---- it goes, and comes back ----------------------------------------------------------------------------------------

TEST_F(LocalSpaceTest, AProvenCopyGoesAndOpeningTheFileFetchesItAgain) {
    for (const auto& f : {two(), one()}) {
        SCOPED_TRACE(rows(f));
        EXPECT_EQ(freeOne(f, "/a.txt"), "");
        EXPECT_FALSE(here(f, "/a.txt"));
        EXPECT_EQ(bodies(f), 0u) << "an ETag proves it: nothing was downloaded";
        EXPECT_EQ(f.a->counters().put + f.a->counters().del + f.b->counters().put + f.b->counters().del, 0u);
        EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
        EXPECT_TRUE(here(f, "/a.txt"));
        EXPECT_EQ(freeOne(f, "/a.txt"), "") << "and it may go again";
    }
}

// ---- when a local copy may go: one rule violated at a time ----------------------------------------------------------

TEST_F(LocalSpaceTest, OnlyWhereTheStrategyIsCache) {
    for (const std::string other : {"sync", "mirror"}) {
        const auto f = one();
        strategy(f, other);
        EXPECT_EQ(space::Decider(f.engine()).vault(), space::Stay{Why::NotCache}) << other;
        keptOnlyBy(f, "/a.txt", "not_cache", [&] { strategy(f, "cache"); });
    }
}

TEST_F(LocalSpaceTest, OnlyWhereObjectsAreNotNamedAfterFiles) {
    const auto f = one();
    const auto layout = [&](const std::string& to) {
        sql("UPDATE s3 SET storage_layout = $2 WHERE vault_id = $1", {f.vault, to});
        runtime::Deps::get().storageManager->swapEngine(f.vault);
    };
    layout("path_v0");
    EXPECT_EQ(space::Decider(f.engine()).vault(), space::Stay{Why::ReadableNames});
    layout("opaque_v1");
    EXPECT_EQ(freeOne(f, "/a.txt"), "");
}

TEST_F(LocalSpaceTest, NeverWhileAnotherServerIsServedFromTheCopy) {
    const auto f = two();
    const auto peer = db::query::peer::Peers::insert({.node_id = "node-" + tag(), .name = "p-" + tag(),
                                                      .spki_sha256 = std::string(40, 'a') + digits(tag())});
    (void)db::query::mirror::MirrorVaults::startCore(f.vault, peer.id);
    keptOnlyBy(f, "/a.txt", "mirrored", [&] { (void)db::query::mirror::MirrorVaults::remove(f.vault); });
}

TEST_F(LocalSpaceTest, NeverWhereLocalVersioningNeedsTheCopy) {
    const auto f = two();
    const auto versioning = [&](const bool on) {
        sql("INSERT INTO vault_recovery_policy (vault_id, local_versioning) VALUES ($1, $2) "
            "ON CONFLICT (vault_id) DO UPDATE SET local_versioning = EXCLUDED.local_versioning", {f.vault, on});
        recovery::local::invalidatePolicy(f.vault);
    };
    versioning(true);
    keptOnlyBy(f, "/a.txt", "local_versioning", [&] { versioning(false); });
}

TEST_F(LocalSpaceTest, NeverWhileABucketIsBeingTakenAway) {
    const auto f = two();
    ASSERT_EQ(cli("vault remote remove " + f.id() + " b2 --confirm " + f.name).first, 0);
    keptOnlyBy(f, "/a.txt", "buckets_changing", [&] {
        ASSERT_EQ(cli("vault remote abort " + f.id() + " --confirm " + f.name).first, 0);
        (void)vault::remote::detach::runAbort(f.vault);
    });
}

TEST_F(LocalSpaceTest, NeverWhileTheKeyIsRotated) {
    const auto f = two();
    ASSERT_EQ(cli("vault keys rotate " + f.id() + " --yes").first, 0);
    keptOnlyBy(f, "/a.txt", "key_rotation", [&] {
        for (int i = 0; i < 5 && db::query::vault::Key::keyRotationInProgress(f.vault); ++i)
            for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    });
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
}

TEST_F(LocalSpaceTest, NeverAKeptFile) {
    const auto f = two();
    ASSERT_EQ(cli("fs keep set " + f.id() + " /a.txt").first, 0);
    keptOnlyBy(f, "/a.txt", "kept", [&] { ASSERT_EQ(cli("fs keep clear " + f.id() + " /a.txt").first, 0); });
}

TEST_F(LocalSpaceTest, NeverAnUploadThatIsNotFinished) {
    const auto f = two();
    auto staged = *row(f, "/a.txt");
    staged.name = ".upload-http-1.part";
    EXPECT_EQ(space::Decider(f.engine()).file(staged), space::Stay{Why::Unfinished});
    auto unnamed = *row(f, "/a.txt");
    unnamed.object_uid.reset();
    EXPECT_EQ(space::Decider(f.engine()).file(unnamed), space::Stay{Why::Unfinished});
    EXPECT_EQ(freeOne(f, "/a.txt"), "");
}

// A reader through the mount is a stream over the sealed bytes (no working copy): unlinking them would free nothing
// until it closes, and its next open would be a download.
TEST_F(LocalSpaceTest, NeverAFileThatIsBeingRead) {
    const auto f = two();
    const auto file = row(f, "/a.txt");
    ASSERT_TRUE(file->inode);
    auto& copies = fuse::WorkingCopies::instance();
    auto handle = copies.open(*file->inode, file, O_RDONLY);
    ASSERT_TRUE(copies.isStreaming(*file->inode));
    ASSERT_FALSE(copies.isOpen(*file->inode)) << "a reader has no working copy";
    keptOnlyBy(f, "/a.txt", "open", [&] { copies.release(handle); });
}

TEST_F(LocalSpaceTest, NeverAFileOpenForWriting) {
    const auto f = two();
    const auto file = row(f, "/a.txt");
    ASSERT_TRUE(file->inode);
    auto& copies = fuse::WorkingCopies::instance();
    auto handle = copies.open(*file->inode, file, O_RDWR);
    ASSERT_TRUE(copies.isOpen(*file->inode));
    keptOnlyBy(f, "/a.txt", "open", [&] { copies.release(handle); });
}

TEST_F(LocalSpaceTest, NeverAFileInAConflict) {
    const auto f = two();
    sql("INSERT INTO sync_conflicts (vault_id, event_id, file_id, conflict_type) SELECT $1, max(e.id), $2, 'mismatch' FROM sync_event e "
        "WHERE e.vault_id = $1", {f.vault, row(f, "/a.txt")->id});
    ASSERT_EQ(db::query::sync::Conflict::openForVault(f.vault).size(), 1u);
    keptOnlyBy(f, "/a.txt", "conflict", [&] {
        sql("DELETE FROM sync_conflicts WHERE file_id = $1", {row(f, "/a.txt")->id});
    });
}

TEST_F(LocalSpaceTest, NeverAFileWhoseEarlierVersionsWait) {
    const auto f = two();
    sql("INSERT INTO file_versions (vault_id, file_id, version_number, size_bytes, path, rel_path, origin, upstream_state, "
        "upstream_key) VALUES ($1, $2, 99, 5, '/a.txt', 'a.txt', 'version', 'pending', $3)",
        {f.vault, row(f, "/a.txt")->id, keyOf(f, "/a.txt")});
    keptOnlyBy(f, "/a.txt", "version_backlog", [&] {
        sql("DELETE FROM file_versions WHERE vault_id = $1", {f.vault});
    });
}

// Every bucket, not some: the one that lacks it is why the other may be lost.
TEST_F(LocalSpaceTest, NeverBeforeEveryBucketHasTheCurrentContent) {
    const auto f = two();
    write(f, "/a.txt", "changed");
    write(f, "/new.txt", "new");
    EXPECT_EQ(freeOne(f, "/new.txt"), "not_uploaded");
    (void)pass(f, "aws");
    const auto stay = space::Decider(f.engine()).file(*row(f, "/a.txt"));
    EXPECT_EQ(stay, (space::Stay{Why::NotUploaded, "b2"})) << "b2 has the content before it";
    EXPECT_EQ(freeOne(f, "/new.txt"), "not_uploaded");
    keptOnlyBy(f, "/a.txt", "not_uploaded", [&] { (void)pass(f, "b2"); });
    EXPECT_EQ(read(f, "/a.txt"), "changed");
}

TEST_F(LocalSpaceTest, NeverWhileABucketIsFilling) {
    const auto f = two();
    const auto ref = f.engine()->s3Vault()->refOf(f.remote("b2"));
    const auto state = [&](const RemoteState to) {
        db::query::vault::Remote::setState(ref, to);
        runtime::Deps::get().storageManager->swapEngine(f.vault);
    };
    state(RemoteState::Filling);
    keptOnlyBy(f, "/a.txt", "bucket_filling", [&] { state(RemoteState::Active); });
}

TEST_F(LocalSpaceTest, NeverWhileABucketIsPaused) {
    const auto f = two();
    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0);
    keptOnlyBy(f, "/a.txt", "bucket_paused", [&] { ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --resume").first, 0); });
}

TEST_F(LocalSpaceTest, NeverWhileABucketIsRestricted) {
    for (const std::string mode : {"read-only", "none"}) {
        const auto f = two();
        const auto access = [&](const std::string& to) {
            const auto [code, text] = cli("vault remote access " + f.id() + " --set " + to + " --remote b2");
            ASSERT_EQ(code, 0) << text;
        };
        access(mode);
        keptOnlyBy(f, "/a.txt", "bucket_restricted", [&] { access("full"); });
    }
}

// Recovered from this bucket alone the vault wouldn't have the file.
TEST_F(LocalSpaceTest, NeverBeforeTheBucketsManifestNamesIt) {
    const auto f = two();
    const auto remote = f.remote("b2").id;
    sql("UPDATE remote_manifest_state SET applying_epoch = epoch + 1, applying_root_sha256 = repeat('0', 64) WHERE remote_id = $1", {remote});
    keptOnlyBy(f, "/a.txt", "not_published", [&] {
        sql("UPDATE remote_manifest_state SET applying_epoch = NULL, applying_root_sha256 = NULL WHERE remote_id = $1", {remote});
    });
}

TEST_F(LocalSpaceTest, NeverWhenOnlyArchivedCopiesWouldBeLeft) {
    const auto alone = one({"/tapes.mkv"}, "deep_archive");
    ASSERT_TRUE(alone.a->current(keyOf(alone, "/tapes.mkv"))->archived());
    EXPECT_EQ(freeOne(alone, "/tapes.mkv"), "archived");
    EXPECT_EQ(freeOne(alone, "/tapes.mkv", {.archived_ok = true}), "") << "a person's word";

    const auto beside = two({"/tapes.mkv"}, "deep_archive");
    EXPECT_EQ(freeOne(beside, "/tapes.mkv"), "") << "b2 gives it back at once";
    EXPECT_EQ(read(beside, "/tapes.mkv"), "content of /tapes.mkv");
}

// Behind the server's back: the index still says that it is there.
TEST_F(LocalSpaceTest, NeverWhenTheObjectIsGoneOrIsAnother) {
    const auto f = two({"/gone.txt", "/other.txt", "/hidden.txt"});
    const auto gone = keyOf(f, "/gone.txt"), other = keyOf(f, "/other.txt"), hidden = keyOf(f, "/hidden.txt");
    ASSERT_TRUE(f.b->purgeVersion(gone, f.b->current(gone)->version_id));
    (void)f.a->seed(other, std::vector<uint8_t>(f.a->current(other)->body.size(), 'x'));
    (void)f.b->seedDeleteMarker(hidden);
    for (const auto* path : {"/gone.txt", "/other.txt", "/hidden.txt"}) {
        EXPECT_EQ(freeOne(f, path), "changed_in_bucket") << path;
        EXPECT_EQ(read(f, path), std::string("content of ") + path);
    }
}

// The same while the copy here was being compared.
TEST_F(LocalSpaceTest, NeverWhenTheObjectGoesWhileTheCopyIsRead) {
    const auto f = two();
    const auto key = keyOf(f, "/a.txt");
    f.b->failAfter(VersionedBucket::Op::Head, VersionedBucket::Failure::Http503, 1);
    EXPECT_EQ(freeOne(f, "/a.txt"), "unreachable") << "it is asked again after the comparison";
    f.b->clearFailures();
    EXPECT_EQ(freeOne(f, "/a.txt"), "");
    EXPECT_GE(std::ranges::count_if(f.b->requests(), [&](const auto& r) {
                  return r.op == VersionedBucket::Op::Head && r.key == key;
              }), 2);
}

TEST_F(LocalSpaceTest, AnETagThatIsNoChecksumProvesNothingUntilItWasReadBack) {
    md5Etags = false;
    const auto f = two();
    sql("UPDATE remote_object_index SET verified = FALSE WHERE remote_id IN (SELECT id FROM vault_remote WHERE "
        "vault_id = $1)", {f.vault});
    EXPECT_EQ(freeOne(f, "/a.txt"), "unproven");
    EXPECT_EQ(bodies(f), 0u) << "nothing downloads by itself";
    EXPECT_EQ(freeOne(f, "/a.txt", {.read_back = true}), "");
    EXPECT_EQ(bodies(f), 2u) << "once from each";
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
    forget(f);
    EXPECT_EQ(freeOne(f, "/a.txt"), "") << "read back once is proof while the object is the same";
    EXPECT_EQ(bodies(f), 0u);
}

TEST_F(LocalSpaceTest, AReadBackThatIsNotTheFileKeepsIt) {
    md5Etags = false;
    const auto f = two();
    sql("UPDATE remote_object_index SET verified = FALSE WHERE remote_id IN (SELECT id FROM vault_remote WHERE "
        "vault_id = $1)", {f.vault});
    const auto key = keyOf(f, "/a.txt");
    f.b->tamper(key, f.b->current(key)->version_id, f.b->current(key)->body.size() - 1);
    EXPECT_EQ(freeOne(f, "/a.txt", {.read_back = true}), "changed_in_bucket");
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
}

TEST_F(LocalSpaceTest, NeverWhenABucketDoesNotAnswer) {
    const auto f = two();
    for (const auto failure : {VersionedBucket::Failure::Http503, VersionedBucket::Failure::Transport}) {
        f.b->failNext(VersionedBucket::Op::Head, failure, 20);
        EXPECT_EQ(freeOne(f, "/a.txt"), "unreachable");
        f.b->clearFailures();
    }
    EXPECT_EQ(freeOne(f, "/a.txt"), "");
}

// Deleting it would free nothing, and the snapshot's bytes stay as they are either way.
TEST_F(LocalSpaceTest, NeverWhatASnapshotShares) {
    const auto f = two();
    (void)f.engine();
    snapshots(f);
    const auto point = ops::recovery::createSnapshot(superUser, f.vault, {.path = "/a.txt", .name = "s"}).point.id;
    struct stat st{};
    ASSERT_EQ(::stat(row(f, "/a.txt")->backing_path.c_str(), &st), 0);
    ASSERT_GT(st.st_nlink, 1u) << "a snapshot links the bytes";
    EXPECT_EQ(freeOne(f, "/a.txt"), "snapshot");
    EXPECT_TRUE(here(f, "/a.txt"));
    EXPECT_FALSE(point.empty());
}

TEST_F(LocalSpaceTest, NeverACopyThatIsDamaged) {
    const auto f = two();
    const auto backing = row(f, "/a.txt")->backing_path;
    const auto flip = [&] {
        std::fstream file(backing, std::ios::in | std::ios::out | std::ios::binary);
        file.seekg(-1, std::ios::end);
        const char last = static_cast<char>(file.get() ^ 0x5a);
        file.seekp(-1, std::ios::end);
        file.put(last);
    };
    flip();
    keptOnlyBy(f, "/a.txt", "damaged", flip);
}

// ---- beside a free ----------------------------------------------------------------------------------------------------

// Between the proof and the lock anything may happen to the file; it is seen under the lock.
TEST_F(LocalSpaceTest, WhatHappensWhileItIsProvenIsSeenBeforeTheUnlink) {
    struct Case {
        std::string reason;
        std::function<void(const Fixture&)> what;
        std::string content{"content of /a.txt"}, path{"/a.txt"};
    };
    fuse::WorkingCopies::Handle handle{};
    auto& copies = fuse::WorkingCopies::instance();
    const std::vector<Case> cases{
        {"changed", [](const Fixture& f) { write(f, "/a.txt", "written meanwhile"); }, "written meanwhile"},
        {"changed", [](const Fixture& f) { mkdir(f, "/d"); EXPECT_EQ(rename(f, "/a.txt", "/d/b.txt"), 0); },
         "content of /a.txt", "/d/b.txt"},
        {"kept", [](const Fixture& f) { EXPECT_EQ(cli("fs keep set " + f.id() + " /").first, 0); }},
        {"open", [&](const Fixture& f) {
             const auto file = row(f, "/a.txt");
             handle = copies.open(*file->inode, file, O_RDONLY);
         }},
        {"bucket_paused", [](const Fixture& f) { EXPECT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0); }},
        {"not_cache", [](const Fixture& f) { strategy(f, "sync"); }},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.reason);
        const auto f = two();
        const auto before = row(f, "/a.txt");
        space::Decider::setStepForTesting([&](const std::string_view step) {
            if (step == "proven") c.what(f);
        });
        const auto stay = space::Decider(f.engine()).free(*before);
        space::Decider::setStepForTesting({});
        ASSERT_TRUE(stay);
        EXPECT_EQ(space::code(stay->why), c.reason);
        EXPECT_TRUE(here(f, c.path));
        EXPECT_EQ(read(f, c.path), c.content);
        if (c.reason == "open") copies.release(handle);
    }
}

// Started right before the unlink, on other threads: whoever comes first, the file has its content afterwards.
TEST_F(LocalSpaceTest, AWriteARenameAndAnOpenBesideTheUnlinkLoseNothing) {
    for (const std::string what : {"write", "rename", "open"}) {
        SCOPED_TRACE(what);
        const auto f = two();
        const auto file = row(f, "/a.txt");
        const auto engine = f.engine();
        std::future<std::string> beside;
        space::Decider::setStepForTesting([&](const std::string_view step) {
            if (step != "locked") return;
            beside = std::async(std::launch::async, [&]() -> std::string {
                if (what == "write") write(f, "/a.txt", "newer");
                if (what == "rename") {
                    EXPECT_EQ(rename(f, "/a.txt", "/b.txt"), 0);
                }
                if (what == "open") return read(f, "/a.txt");
                return "";
            });
        });
        (void)space::Decider(engine).free(*file);
        space::Decider::setStepForTesting({});
        ASSERT_TRUE(beside.valid());
        const auto seen = beside.get();
        if (what == "open") {
            EXPECT_EQ(seen, "content of /a.txt");
        }
        const std::string path = what == "rename" ? "/b.txt" : "/a.txt";
        EXPECT_EQ(read(f, path), what == "write" ? "newer" : "content of /a.txt");
    }
}

TEST_F(LocalSpaceTest, ACrashOnEitherSideOfTheUnlinkLeavesNothingWrong) {
    for (const std::string at : {"locked", "unlinked"}) {
        SCOPED_TRACE(at);
        const auto f = two();
        space::Decider::setStepForTesting([&](const std::string_view step) {
            if (step == at) throw std::runtime_error("crash");
        });
        EXPECT_THROW((void)space::Decider(f.engine()).free(*row(f, "/a.txt")), std::runtime_error);
        space::Decider::setStepForTesting({});
        runtime::Deps::get().storageManager->swapEngine(f.vault);   // started again
        EXPECT_EQ(here(f, "/a.txt"), at == "locked");
        for (int i = 0; i < 2; ++i)
            for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
        EXPECT_TRUE(f.a->current(keyOf(f, "/a.txt")));
        EXPECT_TRUE(f.b->current(keyOf(f, "/a.txt")));
        EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
    }
}

TEST_F(LocalSpaceTest, NothingIsFreedBesideADetachOrAnotherFree) {
    const auto f = two();
    const auto& controller = runtime::Deps::get().syncController;
    const vault::model::RemoteRef alone{f.vault, 0};
    ASSERT_TRUE(controller->tryAcquirePass(alone));
    EXPECT_EQ(freeOne(f, "/a.txt"), "busy");
    controller->releasePass(alone);
    EXPECT_EQ(freeOne(f, "/a.txt"), "");
}

// ---- afterwards -------------------------------------------------------------------------------------------------------

// Sync takes a freed file for what it is, whatever the vault's strategy becomes and whoever wins its conflicts.
TEST_F(LocalSpaceTest, AFreedFileIsNoDeletionInAnyStrategyOrConflictPolicy) {
    for (const std::string how : {"cache", "sync", "mirror"})
        for (const std::string policy : {"keep_local", "keep_remote", "keep_newest", "ask"}) {
            if (how == "mirror" && policy == "ask") continue;
            SCOPED_TRACE(how + " " + policy);
            const auto f = two({"/a.txt", "/d/b.txt"});
            ASSERT_EQ(freeOne(f, "/a.txt"), "");
            ASSERT_EQ(freeOne(f, "/d/b.txt"), "");
            if (cli("vault sync set " + f.id() + " --sync-strategy " + how + " --on-sync-conflict " + policy).first != 0)
                continue;   // not a policy of that strategy
            for (int i = 0; i < 2; ++i)
                for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
            for (const std::string path : {"/a.txt", "/d/b.txt"}) {
                ASSERT_TRUE(row(f, path));
                EXPECT_TRUE(f.a->current(keyOf(f, path)));
                EXPECT_TRUE(f.b->current(keyOf(f, path)));
                EXPECT_EQ(read(f, path), "content of " + path);
            }
            EXPECT_EQ(count("SELECT count(*) FROM files_trashed WHERE vault_id = $1", pqxx::params{f.vault}), 0u);
        }
}

TEST_F(LocalSpaceTest, PassesDoNotFetchFreedFilesBack) {
    const auto f = two({"/a.txt", "/b.txt"});
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    write(f, "/b.txt", "newer");
    for (int i = 0; i < 3; ++i)
        for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_FALSE(here(f, "/a.txt"));
    EXPECT_EQ(bodies(f), 0u);
    EXPECT_THROW((void)f.engine()->openPlaintextReader(row(f, "/a.txt"), {.remote = storage::RemoteFetchPolicy::Off}),
                 storage::ContentUnavailable) << "how the preview queue asks";
}

// What a folder view asks for is left out; what a person opens is fetched.
TEST_F(LocalSpaceTest, DerivedPreviewsDoNotFetchAFreedFile) {
    using preview::derive::DeriveStatus;
    auto& queue = preview::derive::Queue::instance();
    const auto f = two({"/photo.jpg"});
    ASSERT_EQ(freeOne(f, "/photo.jpg"), "");
    const auto engine = f.engine();
    const auto file = row(f, "/photo.jpg");
    file->mime_type = "image/jpeg";   // its content is none
    auto result = queue.request(engine, file, "image-meta-json");
    for (int i = 0; i < 500 && result.status == DeriveStatus::Queued; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        result = queue.request(engine, file, "image-meta-json");
    }
    EXPECT_EQ(result.reason, "content_unavailable");
    EXPECT_EQ(bodies(f), 0u);
    EXPECT_FALSE(here(f, "/photo.jpg"));
    queue.shutdown();
}

// Before this slice the rename of a file that isn't on disk, or of a folder with one, failed with ENOENT.
TEST_F(LocalSpaceTest, FreedFilesAndTheirFoldersAreRenamedAndMoved) {
    const auto f = two({"/d/a.txt", "/d/b.txt"});
    const auto key = keyOf(f, "/d/a.txt");
    ASSERT_EQ(freeOne(f, "/d/a.txt"), "");
    ASSERT_EQ(rename(f, "/d/a.txt", "/d/c.txt"), 0);
    ASSERT_EQ(rename(f, "/d", "/e"), 0);
    mkdir(f, "/in");
    ASSERT_EQ(rename(f, "/e/c.txt", "/in/c.txt"), 0);
    EXPECT_FALSE(here(f, "/in/c.txt"));
    EXPECT_EQ(keyOf(f, "/in/c.txt"), key) << "the object stays";
    EXPECT_EQ(read(f, "/in/c.txt"), "content of /d/a.txt");
    EXPECT_EQ(read(f, "/e/b.txt"), "content of /d/b.txt");
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_EQ(read(f, "/in/c.txt"), "content of /d/a.txt");
}

// The copy that a download makes lies where the file is when it is done, not where it was when it began.
TEST_F(LocalSpaceTest, ARenameDuringTheDownloadTakesTheCopyAlong) {
    const auto f = two();
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    mkdir(f, "/in");
    const auto engine = f.engine();
    const auto before = row(f, "/a.txt");
    engine->setRemoteFetchGate([&](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
        if (!row(f, "/in/a.txt")) {
            EXPECT_EQ(fs::Filesystem::rename(engine->vaultPathToFusePath("/a.txt"), engine->vaultPathToFusePath("/in/a.txt"),
                                             superUser), 0);
        }
        return std::unique_ptr<storage::RemoteFetchReservation>{};
    });
    const auto reader = engine->openPlaintextReader(before, {.remote = storage::RemoteFetchPolicy::Hydrate});
    const auto bytes = storage::readAll(*reader, 1 << 20);
    EXPECT_EQ(std::string(bytes.begin(), bytes.end()), "content of /a.txt");
    EXPECT_TRUE(here(f, "/in/a.txt"));
    EXPECT_FALSE(std::filesystem::exists(before->backing_path)) << "nothing is left at the old place";
}

TEST_F(LocalSpaceTest, WithoutRoomOpeningAFreedFileFailsClearlyAndLosesNothing) {
    const auto f = two();
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    const auto larger = std::make_shared<fs::model::File>(*row(f, "/a.txt"));
    larger->size_bytes = 1ull << 60;   // than any disk
    try {
        (void)f.engine()->hydrate(larger);
        ADD_FAILURE() << "fetched it";
    } catch (const storage::ContentUnavailable& e) {
        EXPECT_NE(std::string(e.what()).find("fetch_no_space"), std::string::npos) << e.what();
    }
    EXPECT_EQ(bodies(f), 0u);
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
}

TEST_F(LocalSpaceTest, OverwritingAFreedFileWritesTheNewContentAndUploadsIt) {
    const auto f = two();
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    write(f, "/a.txt", "written over it");
    EXPECT_EQ(freeOne(f, "/a.txt"), "not_uploaded");
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_EQ(freeOne(f, "/a.txt"), "");
    EXPECT_EQ(read(f, "/a.txt"), "written over it");
}

TEST_F(LocalSpaceTest, AKeyRotationTakesAFreedFileAlong) {
    const auto f = two();
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    ASSERT_EQ(cli("vault keys rotate " + f.id() + " --yes").first, 0);
    for (int i = 0; i < 5 && db::query::vault::Key::keyRotationInProgress(f.vault); ++i)
        for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_FALSE(db::query::vault::Key::keyRotationInProgress(f.vault));
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt");
}

// A bucket goes only while another has what isn't here; the last one gives everything back first.
TEST_F(LocalSpaceTest, TakingBucketsAwayKeepsFreedFiles) {
    const auto f = two({"/a.txt", "/b.txt"});
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    EXPECT_EQ(take(f, "aws").state, vault::remote::detach::State::Done);
    EXPECT_FALSE(here(f, "/a.txt"));
    EXPECT_EQ(freeOne(f, "/b.txt"), "") << "the rules hold for one bucket as for two";
    (void)f.engine();
    const auto [code, text] = cli("vault remote detach " + f.id() + " --confirm " + f.name);
    ASSERT_EQ(code, 0) << text;
    (void)f.engine();
    const auto done = removal(f);
    ASSERT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
    for (const std::string path : {"/a.txt", "/b.txt"}) EXPECT_TRUE(here(f, path)) << path;
}

TEST_F(LocalSpaceTest, AVaultWithFreedFilesComesBackFromEitherBucket) {
    const auto f = two();
    const auto exported = exportOf(f);
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    (void)pass(f, "aws");
    lose(f.vault);
    const auto got = recover(f.bucketB, f.b, f.keyB, &exported);
    ASSERT_TRUE(got.vault_id);
    const auto engine = std::static_pointer_cast<storage::CloudEngine>(
        runtime::Deps::get().storageManager->getEngine(*got.vault_id));
    const auto file = db::query::fs::File::getFileByPath(*got.vault_id, "/a.txt");
    ASSERT_TRUE(file);
    EXPECT_EQ(space::Decider(engine).vault(), std::nullopt);
}

// ---- the limit --------------------------------------------------------------------------------------------------------

TEST_F(LocalSpaceTest, OverTheLimitTheLeastRecentlyUsedGoFirst) {
    const auto f = two({"/old.txt", "/kept.txt", "/used.txt", "/new.txt"});
    const auto engine = f.engine();
    const auto now = std::time(nullptr);
    // The modification date is the later of the two only for new.txt, which was written over since it was opened.
    sql("UPDATE fs_entry SET updated_at = CURRENT_TIMESTAMP - INTERVAL '9 days' WHERE vault_id = $1", {f.vault});
    sql("UPDATE fs_entry SET updated_at = to_timestamp($2) WHERE id = $1", {row(f, "/new.txt")->id, now - 1000});
    Settings::noteUse(row(f, "/old.txt")->id, now - 5000);
    Settings::noteUse(row(f, "/kept.txt")->id, now - 9000);
    Settings::noteUse(row(f, "/used.txt")->id, now - 100);
    Settings::noteUse(row(f, "/new.txt")->id, now - 9500);
    ASSERT_TRUE(Settings::setPin(f.vault, row(f, "/kept.txt")->id, true));
    EXPECT_FALSE(space::enforceLimit(engine, now)) << "off: nothing is looked at";

    const auto held = space::onDisk(*engine).bytes;
    Settings::setLimit(f.vault, held - 1);
    auto run = space::enforceLimit(engine, now);
    ASSERT_TRUE(run);
    EXPECT_EQ(run->freed.files, 1u) << "no more than it takes";
    EXPECT_FALSE(here(f, "/old.txt"));
    EXPECT_LE(run->after, *Settings::limit(f.vault));
    EXPECT_TRUE(Settings::unmet().empty());

    Settings::setLimit(f.vault, 1);
    run = space::enforceLimit(engine, now);
    EXPECT_EQ(run->freed.files, 2u);
    EXPECT_TRUE(here(f, "/kept.txt")) << "never to meet a limit";
    EXPECT_FALSE(here(f, "/used.txt"));
    const auto unmet = Settings::unmet();
    ASSERT_EQ(unmet.size(), 1u);
    EXPECT_EQ(unmet[0].vault_id, f.vault);
    EXPECT_EQ(unmet[0].stays.at("kept").at("files"), 1);

    stats::model::DashboardCardSummary card;
    const auto severity = card.severity;
    stats::model::addLocalLimitFinding(card, unmet);
    ASSERT_EQ(card.warnings.size(), 1u);
    EXPECT_EQ(card.warnings[0].code, "system.storage.local_limit_unmet");
    EXPECT_EQ(card.severity, severity) << "nothing is wrong with the storage";
    ASSERT_TRUE(health::findClass("system.storage.local_limit_unmet"));
    EXPECT_NE(cli("status").second.find("more on this server's disk than their limit"), std::string::npos);

    ASSERT_EQ(cli("vault update " + f.id() + " --local-limit off").first, 0);
    EXPECT_TRUE(Settings::unmet().empty());
}

// A large upload is over the limit until it is done, and nobody has to do anything about that.
TEST_F(LocalSpaceTest, WhatIsStillBeingSentIsNoFinding) {
    const auto f = two({"/a.txt"});
    write(f, "/new.txt", "not sent yet");
    ASSERT_EQ(cli("vault update " + f.id() + " --local-limit 1").first, 0);
    auto run = space::enforceLimit(f.engine());
    ASSERT_TRUE(run);
    EXPECT_EQ(run->freed.files, 1u);
    EXPECT_EQ(run->stays.at(Why::NotUploaded).files, 1u);
    EXPECT_GT(run->after, run->limit);
    EXPECT_TRUE(Settings::unmet().empty());

    ASSERT_TRUE(Settings::setPin(f.vault, row(f, "/new.txt")->id, true));
    (void)space::enforceLimit(f.engine());
    EXPECT_EQ(Settings::unmet().size(), 1u) << "that lasts";
    Settings::setLimit(f.vault, std::nullopt);
}

// What a run reserves in the price budget is charged: a long list of files it never gets to must not be in it.
TEST_F(LocalSpaceTest, ARunReservesTheRequestsOfAFewFilesAtATime) {
    const auto f = two({"/a.txt", "/b.txt"});
    const auto engine = f.engine();
    std::vector<std::shared_ptr<fs::model::File>> many(5 * space::kReservedFiles, row(f, "/a.txt"));
    many.front() = row(f, "/b.txt");
    space::Decider decider(engine);
    const auto run = space::freeAll(*engine, decider, many, std::nullopt, 0, "test.free", "/");
    EXPECT_EQ(run.looked_at, 1u) << "no time: one file, always";
    EXPECT_EQ(run.freed.files, 1u);
    EXPECT_EQ(run.reserved, space::kReservedFiles);
}

TEST_F(LocalSpaceTest, TheMaintenancePassEnforcesItAndABucketThatDoesNotAnswerIsAskedNextTime) {
    const auto f = two({"/a.txt", "/b.txt"});
    ASSERT_EQ(cli("vault update " + f.id() + " --local-limit 1").first, 0);
    space::resetForTesting();
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");   // the second in a row always has the maintenance in it
    EXPECT_FALSE(here(f, "/a.txt"));
    EXPECT_FALSE(here(f, "/b.txt"));
    EXPECT_TRUE(Settings::unmet().empty());
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt") << "a read over the limit goes ahead";

    f.b->failNext(VersionedBucket::Op::Head, VersionedBucket::Failure::Http503, 20);
    const auto run = space::enforceLimit(f.engine());
    ASSERT_TRUE(run);
    EXPECT_TRUE(run->unfinished);
    EXPECT_TRUE(here(f, "/a.txt"));
    f.b->clearFailures();
    EXPECT_EQ(space::enforceLimit(f.engine())->freed.files, 1u);
}

TEST_F(LocalSpaceTest, AFailedProofIsNotRepeatedOnEveryPass) {
    md5Etags = false;
    const auto f = two();
    sql("UPDATE remote_object_index SET verified = FALSE WHERE remote_id IN (SELECT id FROM vault_remote WHERE "
        "vault_id = $1)", {f.vault});
    Settings::setLimit(f.vault, 1);
    const auto now = std::time(nullptr);
    auto run = space::enforceLimit(f.engine(), now);
    EXPECT_EQ(run->stays.at(Why::Unproven).files, 1u);
    forget(f);
    run = space::enforceLimit(f.engine(), now + 3600);
    EXPECT_EQ(run->stays.at(Why::Unproven).files, 1u);
    EXPECT_TRUE(f.a->requests().empty());
    EXPECT_EQ(Settings::unmet().size(), 1u);
    (void)space::enforceLimit(f.engine(), now + 2 * 86400);
    EXPECT_FALSE(f.a->requests().empty()) << "a day later it is asked again";
    EXPECT_EQ(bodies(f), 0u) << "and nothing is ever downloaded for a limit";
}

TEST_F(LocalSpaceTest, TheRequestBudgetEndsARun) {
    const auto f = two({"/a.txt", "/b.txt", "/c.txt"});
    ASSERT_EQ(cli("vault sync set " + f.id() + " --s3-budget-head 1").first, 0);
    Settings::setLimit(f.vault, 1);
    const auto run = space::enforceLimit(f.engine());
    ASSERT_TRUE(run);
    EXPECT_TRUE(run->unfinished);
    EXPECT_EQ(run->freed.files, 0u);
    EXPECT_EQ(space::onDisk(*f.engine()).files.size(), 3u);
}

TEST_F(LocalSpaceTest, ALimitIsForVaultsThatCanFree) {
    const auto f = two();
    const auto update = [&](const std::string& limit) { return cli("vault update " + f.id() + " --local-limit " + limit); };
    ASSERT_EQ(update("700G").first, 0);
    EXPECT_EQ(Settings::limit(f.vault), 700ull << 30);
    EXPECT_EQ(audited("vault.local_limit.set", f), 1u);
    const auto shown = WsVaults::get({{"id", f.vault}}, test::parity::ws(superUser)).at("vault");
    EXPECT_EQ(shown.at("local_limit_bytes"), 700ull << 30);
    EXPECT_NE(cli("vault info " + f.id()).second.find("Local Limit"), std::string::npos);
    EXPECT_NE(update("0").first, 0);
    EXPECT_NE(update("much").first, 0);
    (void)WsVaults::update({{"id", f.vault}, {"description", "x"}}, test::parity::ws(superUser));
    EXPECT_EQ(Settings::limit(f.vault), 700ull << 30) << "absent changes nothing";
    (void)WsVaults::update({{"id", f.vault}, {"local_limit_bytes", nullptr}}, test::parity::ws(superUser));
    EXPECT_FALSE(Settings::limit(f.vault));
    strategy(f, "sync");
    EXPECT_NE(update("700G").first, 0);
}

// ---- the settings -----------------------------------------------------------------------------------------------------

TEST_F(LocalSpaceTest, TheNearestSettingHoldsAndStaysWithItsEntry) {
    const auto f = two({"/tapes/raw/1.mkv", "/tapes/cut.mkv", "/x.txt"});
    const auto set = [&](const std::string& path, const bool keep) {
        return local_ops::set(superUser, f.vault, path, keep, false).set;
    };
    EXPECT_TRUE(set("/tapes", true));
    EXPECT_TRUE(set("/tapes/raw", false));
    EXPECT_TRUE(kept(f, "/tapes/cut.mkv"));
    EXPECT_FALSE(kept(f, "/tapes/raw/1.mkv"));
    EXPECT_FALSE(kept(f, "/x.txt"));
    write(f, "/tapes/new.mkv", "new");
    EXPECT_TRUE(kept(f, "/tapes/new.mkv")) << "what is added stays";
    EXPECT_FALSE(kept(f, "/tapes-other/a.mkv")) << "a folder, not a prefix";

    ASSERT_EQ(rename(f, "/tapes", "/films"), 0);
    EXPECT_TRUE(kept(f, "/films/cut.mkv"));
    EXPECT_FALSE(kept(f, "/films/raw/1.mkv"));
    EXPECT_FALSE(kept(f, "/tapes/cut.mkv"));
    ASSERT_EQ(rename(f, "/films/raw", "/raw"), 0);
    EXPECT_FALSE(kept(f, "/raw/1.mkv"));

    const auto view = local_ops::show(superUser, f.vault, "/films/cut.mkv");
    EXPECT_TRUE(view.kept);
    EXPECT_EQ(view.from, std::filesystem::path("/films"));
    EXPECT_EQ(view.copies.size(), 2u);
    (void)local_ops::clear(superUser, f.vault, "/films");
    EXPECT_FALSE(kept(f, "/films/cut.mkv"));
    EXPECT_EQ(audited("fs.keep.set", f), 2u);
    EXPECT_EQ(audited("fs.keep.clear", f), 1u);
}

// How editors save: a new file is renamed over the old one, and the person's setting is about the name they see.
TEST_F(LocalSpaceTest, SavingOverAKeptFileKeepsTheNewOne) {
    const auto f = two({"/doc.txt"});
    ASSERT_TRUE(Settings::setPin(f.vault, row(f, "/doc.txt")->id, true));
    write(f, "/doc.tmp", "saved again");
    ASSERT_EQ(rename(f, "/doc.tmp", "/doc.txt", true), 0);
    EXPECT_TRUE(kept(f, "/doc.txt"));
    EXPECT_EQ(read(f, "/doc.txt"), "saved again");
}

TEST_F(LocalSpaceTest, KeepingWhatIsNotHereSaysWhatItTakesFirst) {
    const auto f = two({"/tapes/1.mkv", "/tapes/2.mkv", "/tapes/raw/3.mkv"});
    for (const std::string path : {"/tapes/1.mkv", "/tapes/raw/3.mkv"}) ASSERT_EQ(freeOne(f, path), "");
    ASSERT_TRUE(local_ops::set(superUser, f.vault, "/tapes/raw", false, false).set);
    forget(f);
    (void)f.engine();
    const auto asked = cli("fs keep set " + f.id() + " /tapes");
    EXPECT_EQ(asked.first, 0) << asked.second;
    EXPECT_NE(asked.second.find("1 file ("), std::string::npos) << "not what is let go below: " << asked.second;
    EXPECT_NE(asked.second.find("Nothing was changed"), std::string::npos) << asked.second;
    EXPECT_FALSE(kept(f, "/tapes/2.mkv"));
    EXPECT_TRUE(f.a->requests().empty() && f.b->requests().empty());

    const auto done = cli("fs keep set " + f.id() + " /tapes --yes");
    EXPECT_EQ(done.first, 0) << done.second;
    EXPECT_TRUE(kept(f, "/tapes/1.mkv"));
    EXPECT_TRUE(here(f, "/tapes/1.mkv"));
    EXPECT_FALSE(here(f, "/tapes/raw/3.mkv"));
}

TEST_F(LocalSpaceTest, KeepingIsRefusedWithTheNumbersWhenItDoesNotFit) {
    const auto f = two();
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    f.engine()->vault->quota = 1;
    try {
        (void)local_ops::set(superUser, f.vault, "/", true, true);
        ADD_FAILURE() << "kept it";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "fetch_no_space");
        EXPECT_NE(std::string(e.what()).find("1 file(s)"), std::string::npos) << e.what();
    }
    EXPECT_FALSE(kept(f, "/a.txt"));
    f.engine()->vault->quota = 0;
}

TEST_F(LocalSpaceTest, ArchivedFilesAreNamedAndNeverRestored) {
    const auto f = one({"/tapes.mkv"}, "deep_archive");
    ASSERT_EQ(freeOne(f, "/tapes.mkv", {.archived_ok = true}), "");
    (void)f.engine();
    const auto report = local_ops::set(superUser, f.vault, "/", true, true);
    EXPECT_TRUE(report.set) << "it holds once somebody restores them";
    EXPECT_EQ(report.archived.files, 1u);
    EXPECT_EQ(report.archived_files, std::vector<std::string>{"/tapes.mkv"});
    EXPECT_TRUE(f.a->restores().empty());
    EXPECT_FALSE(here(f, "/tapes.mkv"));
}

TEST_F(LocalSpaceTest, WhereEverythingIsOnDiskAnywayItSaysSo) {
    const auto f = two();
    strategy(f, "sync");
    EXPECT_NE(cli("fs keep show " + f.id() + " /").second.find("strategy is sync"), std::string::npos);
    EXPECT_THROW((void)local_ops::set(superUser, f.vault, "/", true, false), ops::Invalid);
    EXPECT_THROW((void)freeAt(f, "/", {}), ops::Invalid);
    const auto local = ops::vaults::create(superUser, {.name = "ls_local_" + tag(), .type = vault::model::VaultType::Local});
    EXPECT_TRUE(local_ops::show(superUser, local->id, "/").everything_stays);
}

// ---- vh fs free -------------------------------------------------------------------------------------------------------

TEST_F(LocalSpaceTest, FreeingReportsFirstAndNamesWhatStaysAndWhy) {
    const auto f = two({"/d/a.txt", "/d/b.txt", "/d/keep.txt"});
    ASSERT_TRUE(Settings::setPin(f.vault, row(f, "/d/keep.txt")->id, true));
    write(f, "/d/new.txt", "not sent yet");
    forget(f);
    const auto dry = cli("fs free " + f.id() + " /d");
    EXPECT_EQ(dry.first, 0) << dry.second;
    EXPECT_NE(dry.second.find("would be freed:         2 files"), std::string::npos) << dry.second;
    EXPECT_NE(dry.second.find("/d/keep.txt"), std::string::npos) << dry.second;
    EXPECT_NE(dry.second.find("/d/new.txt"), std::string::npos) << dry.second;
    EXPECT_TRUE(f.a->requests().empty() && f.b->requests().empty()) << "a report costs nothing";
    for (const std::string path : {"/d/a.txt", "/d/b.txt"}) EXPECT_TRUE(here(f, path));
    EXPECT_EQ(audited("fs.free", f), 0u);

    const auto report = freeAt(f, "/d");
    EXPECT_EQ(report.freed.files, 2u);
    ASSERT_EQ(report.stays.size(), 2u);
    EXPECT_EQ(audited("fs.free", f), 1u);
    EXPECT_FALSE(here(f, "/d/a.txt"));
    EXPECT_TRUE(here(f, "/d/keep.txt"));
    const auto again = freeAt(f, "/d");
    EXPECT_EQ(again.here.files, 2u);
    EXPECT_EQ(again.freed.files, 0u);
    try {
        (void)freeAt(f, "/d/keep.txt");
        ADD_FAILURE() << "freed it";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "not_releasable");
    }
}

TEST_F(LocalSpaceTest, ArchivedCopiesAreAcceptedForOnePathByTheVaultsName) {
    const auto f = one({"/tapes/1.mkv", "/tapes/2.mkv"}, "deep_archive");
    const auto line = "fs free " + f.id() + " /tapes/1.mkv --archived-ok";
    const auto dry = cli(line);
    EXPECT_NE(dry.second.find("archived copies"), std::string::npos) << dry.second;
    EXPECT_NE(dry.second.find("hours"), std::string::npos) << "the wait: " << dry.second;
    for (const std::string& wrong : {std::string(" --yes"), std::string(" --yes --confirm other")})
        EXPECT_NE(cli(line + wrong).first, 0);
    EXPECT_TRUE(here(f, "/tapes/1.mkv"));
    (void)f.engine();
    const auto done = cli(line + " --yes --confirm " + f.name);
    EXPECT_EQ(done.first, 0) << done.second;
    EXPECT_FALSE(here(f, "/tapes/1.mkv"));
    EXPECT_TRUE(here(f, "/tapes/2.mkv"));
}

TEST_F(LocalSpaceTest, OnlyWhoMayChangeTheVaultSetsOrFrees) {
    const auto f = two();
    EXPECT_THROW((void)local_ops::show(member(f, ""), f.vault, "/a.txt"), ops::Error);
    const auto now = member(f, "power_user");
    EXPECT_NO_THROW((void)local_ops::show(now, f.vault, "/a.txt"));
    EXPECT_THROW((void)local_ops::set(now, f.vault, "/a.txt", true, false), ops::Denied);
    EXPECT_THROW((void)local_ops::clear(now, f.vault, "/a.txt"), ops::Denied);
    EXPECT_THROW((void)local_ops::free(now, f.vault, "/a.txt", {.send = true}), ops::Denied);
    EXPECT_THROW((void)local_ops::free(now, f.vault, "/a.txt", {}), ops::Denied);
    EXPECT_TRUE(here(f, "/a.txt"));
}

TEST_F(LocalSpaceTest, ListingsSayWhereAFileIs) {
    using protocols::ws::handler::fs::Storage;
    const auto f = two({"/a.txt", "/b.txt", "/c.txt"});
    const auto session = test::parity::ws(superUser);
    EXPECT_FALSE(WsLocal::keepSet(ask(f, "/b.txt"), session).at("report").at("set").get<bool>()) << "only asked";
    auto keep = ask(f, "/b.txt");
    keep["apply"] = true;
    const auto kept = WsLocal::keepSet(keep, session);
    EXPECT_TRUE(kept.at("report").at("set").get<bool>());
    EXPECT_TRUE(kept.at("job").is_null()) << "it is here: there is nothing to download";
    ASSERT_TRUE(freeJob(f, "/a.txt").is_object());
    EXPECT_EQ(ended(f).at("free").at("freed").at("files"), 1);
    std::map<std::string, std::pair<bool, bool>> seen;
    const auto listed = Storage::listDir({{"vault_id", f.vault}, {"path", "/"}}, session);
    for (const auto& e : listed.at("files"))
        seen[e.at("name")] = {e.at("on_disk").get<bool>(), e.at("kept").get<bool>()};
    EXPECT_EQ(seen["a.txt"], std::make_pair(false, false));
    EXPECT_EQ(seen["b.txt"], std::make_pair(true, true));
    EXPECT_EQ(seen["c.txt"], std::make_pair(true, false));
    const auto entry = Storage::metadata({{"vault_id", f.vault}, {"path", "/a.txt"}}, session).at("entry");
    EXPECT_FALSE(entry.at("on_disk").get<bool>());
    ASSERT_EQ(entry.at("remotes").size(), 2u);
    EXPECT_EQ(entry.at("remotes").at(0).at("state"), "current");
    EXPECT_TRUE(entry.at("remotes").at(0).at("verified").get<bool>());
    const auto table = cli("fs ls " + f.id() + " /").second;
    EXPECT_NE(table.find("ON DISK"), std::string::npos) << table;
    EXPECT_NE(table.find("kept"), std::string::npos) << table;
    EXPECT_THROW((void)WsLocal::free({{"vault_id", f.vault}, {"path", "/../x"}}, session), ops::Invalid);
    EXPECT_FALSE(WsLocal::keepClear({{"vault_id", f.vault}, {"path", "/b.txt"}}, session).at("view").at("kept").get<bool>());
}

// What somebody reads who opens a freed file that can't be downloaded: which of the two it is, and no path (a share's visitor
// gets the same answer).
TEST_F(LocalSpaceTest, OpeningAFreedFileSaysWhyItCantBeDownloaded) {
    const auto f = one({"/box/a.txt"});
    EXPECT_EQ(f.engine()->presence(row(f, "/box/a.txt")), Presence::Here);
    ASSERT_EQ(freeOne(f, "/box/a.txt"), "");
    EXPECT_EQ(f.engine()->presence(row(f, "/box/a.txt")), Presence::Absent);
    const auto engine = f.engine();
    engine->setRemoteFetchGate([](const auto&, const auto&) -> std::unique_ptr<storage::RemoteFetchReservation> {
        throw storage::FetchRefused("fetch_budget", "S3 price budget refused hydrate of /box/a.txt");
    });
    namespace http = boost::beast::http;
    const auto answer = [](const std::exception& e) {
        const auto res = protocols::http::handler::errorFor(
            protocols::http::request{http::verb::get, "/download/content?vault_id=1", 11}, e);
        const auto& r = std::get<http::response<http::string_body>>(res);
        EXPECT_EQ(r.body().find("/box"), std::string::npos) << r.body();
        return std::pair(r.result(), json::parse(r.body()).at("code").get<std::string>());
    };
    try {
        (void)engine->hydrate(row(f, "/box/a.txt"));
        ADD_FAILURE() << "it was downloaded";
    } catch (const storage::ContentUnavailable& e) {
        EXPECT_EQ(answer(e), std::pair(http::status::service_unavailable, std::string("fetch_budget")));
    }
    EXPECT_EQ(answer(storage::FetchRefused("fetch_no_space", "fetch_no_space: no room to fetch /box/a.txt")),
              std::pair(http::status::insufficient_storage, std::string("fetch_no_space")));
}

// ---- the jobs of the console ------------------------------------------------------------------------------------------

TEST_F(LocalSpaceTest, AJobAnswersAtOnceSaysHowFarItIsAndIsTheVaultsOnlyOne) {
    const auto f = one({"/d/1.bin"});
    const std::string big(40'000, 'x');
    write(f, "/d/2.bin", big);
    (void)pass(f, "aws");
    for (const std::string path : {"/d/1.bin", "/d/2.bin"}) ASSERT_EQ(freeOne(f, path), "");
    EXPECT_TRUE(jobOf(f).is_null());

    f.a->blockBodies = true;
    const auto job = keepJob(f, "/d");
    EXPECT_EQ(job.at("kind"), "keep");
    EXPECT_EQ(job.at("path"), "/d");
    EXPECT_EQ(job.at("started_by"), superUser->name());
    EXPECT_TRUE(job.at("finished_at").is_null() && job.at("keep").is_null());
    EXPECT_EQ(job.at("total").at("files"), 2);
    EXPECT_TRUE(kept(f, "/d/2.bin")) << "set at once";
    // What has arrived of the first file counts before the file is done.
    const auto now = until(f, [](const json& j) { return j.at("done").at("bytes").get<uint64_t>() > 0; });
    EXPECT_EQ(now.at("done").at("files"), 0);
    const auto presence = [&](const std::string& path) { return f.engine()->presence(row(f, path)); };
    EXPECT_TRUE(presence("/d/1.bin") == Presence::Arriving || presence("/d/2.bin") == Presence::Arriving);

    EXPECT_EQ(refused([&] { (void)freeJob(f, "/d"); }), "") << "nothing of it is here: nothing to do";
    write(f, "/new.txt", "x");
    EXPECT_EQ(refused([&] { (void)keepJob(f, "/d"); }), "local_job_running");
    const auto [code, text] = cli("fs keep set " + f.id() + " /d --yes");
    EXPECT_NE(code, 0);
    EXPECT_NE(text.find("downloading files to keep /d"), std::string::npos) << text;
    EXPECT_EQ(local_ops::set(superUser, f.vault, "/new.txt", true, true).set, true) << "a setting alone needs no job";

    f.a->blockBodies = false;
    const auto done = ended(f);
    EXPECT_EQ(presence("/d/1.bin"), Presence::Here);
    EXPECT_EQ(done.at("id"), job.at("id"));
    EXPECT_EQ(done.at("done"), done.at("total"));
    EXPECT_EQ(done.at("keep").at("fetched").at("files"), 2);
    EXPECT_EQ(done.at("keep").at("view").at("on_disk").at("files"), 2);
    EXPECT_TRUE(done.at("keep").at("stopped").is_null());
    EXPECT_EQ(read(f, "/d/2.bin"), big);
    EXPECT_EQ(audited("fs.keep.set", f), 2u);
}

TEST_F(LocalSpaceTest, AStoppedJobEndsAfterTheFileItIsAt) {
    const auto f = two({"/d/1.txt", "/d/2.txt", "/d/3.txt"});
    std::promise<void> atFirst, go;
    int files = 0;
    space::Decider::setStepForTesting([&](const std::string_view step) {
        if (step != "proven" || files++) return;
        atFirst.set_value();
        go.get_future().wait();
    });
    const auto id = freeJob(f, "/d").at("id").get<uint64_t>();
    atFirst.get_future().wait();
    const auto stop = [&](const uint64_t which, const UserPtr& user) {
        return WsLocal::jobStop({{"vault_id", f.vault}, {"id", which}}, ws(user)).at("job");
    };
    EXPECT_EQ(refused([&] { (void)stop(id + 1, superUser); }), "local_job_not_running");
    EXPECT_THROW((void)stop(id, member(f, "power_user")), ops::Denied) << "who may not start one";
    EXPECT_EQ(refused([&] { (void)stop(id, member(f, "")); }), "local_job_not_running") << "who can't see it";
    EXPECT_TRUE(stop(id, superUser).at("stopping").get<bool>());
    EXPECT_TRUE(jobOf(f).at("finished_at").is_null());
    go.set_value();
    const auto done = ended(f);
    EXPECT_EQ(done.at("free").at("freed").at("files"), 1);
    EXPECT_EQ(done.at("free").at("left"), 2);
    EXPECT_NE(done.at("free").at("stopped").get<std::string>().find("stopped it"), std::string::npos);
    EXPECT_EQ(done.at("done").at("files"), 1);
    EXPECT_EQ(refused([&] { (void)stop(id, superUser); }), "local_job_not_running");
    EXPECT_EQ(audited("fs.free", f), 1u);
    EXPECT_EQ(audited("fs.local.stop", f), 1u);

    ASSERT_TRUE(freeJob(f, "/d").is_object()) << "and it can go on";
    EXPECT_EQ(ended(f).at("free").at("freed").at("files"), 2);
}

// `vh` runs its own on its connection, and the console sees it and is refused beside it.
TEST_F(LocalSpaceTest, ARunOfTheShellIsTheVaultsOnlyOneToo) {
    const auto f = two({"/a.txt", "/b.txt"});
    std::string beside;
    json seen;
    space::Decider::setStepForTesting([&](const std::string_view step) {
        if (step != "proven" || !beside.empty()) return;
        beside = refused([&] { (void)freeJob(f, "/b.txt"); });
        seen = jobOf(f);
    });
    ASSERT_EQ(cli("fs free " + f.id() + " /a.txt --yes").first, 0);
    EXPECT_EQ(beside, "local_job_running");
    EXPECT_EQ(seen.at("path"), "/a.txt");
    EXPECT_TRUE(here(f, "/b.txt"));
    EXPECT_FALSE(jobOf(f).at("finished_at").is_null());
}

TEST_F(LocalSpaceTest, WhoCantSeeAPathSeesNeitherItsJobNorItsName) {
    const auto f = two({"/box/a.txt", "/box/secret/s.txt", "/box/secret/t.txt"});
    const auto user = member(f, "power_user");
    ops::roles::PermissionEdit deny;
    for (const auto* permission : {"vault.fs.files.preview", "vault.fs.files.download", "vault.fs.directories.list"})
        deny.changes.emplace_back(permission, false);
    (void)ops::roles::addVaultRoleOverrides(superUser, {.target = {.vault_id = f.vault, .subject = {.type = "user", .id = user->id}},
                                                        .permissions = deny, .pattern = "/box/secret/**"});
    const auto now = identities::manager().user(user->id);

    ASSERT_TRUE(freeJob(f, "/box/secret/t.txt").is_object());
    EXPECT_EQ(ended(f).at("free").at("freed").at("files"), 1);
    EXPECT_TRUE(jobOf(f, now).is_null());
    EXPECT_TRUE(jobOf(f, member(f, "")).is_null());

    // The object is gone behind the server's back, so the file is named among what stayed.
    const auto key = keyOf(f, "/box/secret/s.txt");
    ASSERT_TRUE(f.b->purgeVersion(key, f.b->current(key)->version_id));
    ASSERT_TRUE(freeJob(f, "/box").is_object());
    EXPECT_NE(ended(f).dump().find("s.txt"), std::string::npos) << "to who started it";
    const auto seen = jobOf(f, now);
    ASSERT_TRUE(seen.is_object());
    EXPECT_EQ(seen.at("free").at("freed").at("files"), 1);
    EXPECT_EQ(seen.dump().find("secret"), std::string::npos) << seen.dump();
    EXPECT_NE(seen.dump().find("can't see"), std::string::npos);
}

// Every change of a vault's settings replaces its engine, and a job may run for hours.
TEST_F(LocalSpaceTest, AJobGoesOnWhenTheVaultIsEditedAndEndsWhenItMayNotGoOn) {
    const auto f = two({"/d/1.txt", "/d/2.txt", "/d/3.txt"});
    int files = 0;
    space::Decider::setStepForTesting([&](const std::string_view step) {
        if (step != "proven" || ++files != 1) return;
        (void)ops::vaults::update(superUser, {.id = f.vault, .description = std::string("edited meanwhile")});
        (void)f.engine();
    });
    ASSERT_TRUE(freeJob(f, "/d").is_object());
    const auto done = ended(f);
    EXPECT_EQ(done.at("free").at("freed").at("files"), 3) << done.dump();
    EXPECT_EQ(done.at("free").at("left"), 0);

    // No longer to be kept: the rest isn't downloaded.
    files = 0;
    f.a->blockBodies = f.b->blockBodies = true;
    ASSERT_TRUE(keepJob(f, "/d").is_object());
    (void)until(f, [](const json& j) { return j.at("done").at("bytes").get<uint64_t>() > 0; });
    (void)local_ops::clear(superUser, f.vault, "/d");
    f.a->blockBodies = f.b->blockBodies = false;
    const auto ends = ended(f).at("keep");
    EXPECT_EQ(ends.at("fetched").at("files"), 1);
    EXPECT_EQ(ends.at("left").at("files"), 2);
    EXPECT_NE(ends.at("stopped").get<std::string>().find("setting"), std::string::npos);
}

TEST_F(LocalSpaceTest, AFileWrittenOrDeletedSinceTheJobBeganIsLeftAlone) {
    const auto f = two({"/d/1.txt", "/d/2.txt", "/d/3.txt"});
    std::string first;
    space::Decider::setStepForTesting([&](const std::string_view step) {
        if (step != "unlinked" || !first.empty()) return;
        for (const std::string path : {"/d/1.txt", "/d/2.txt", "/d/3.txt"})
            if (!here(f, path)) first = path;
        forget(f);
        for (const std::string path : {"/d/1.txt", "/d/2.txt", "/d/3.txt"})
            if (path != first) write(f, path, "written meanwhile");
        forget(f);
    });
    ASSERT_TRUE(freeJob(f, "/d").is_object());
    const auto report = ended(f).at("free");
    EXPECT_EQ(report.at("freed").at("files"), 1);
    ASSERT_EQ(report.at("stays").size(), 1u);
    EXPECT_EQ(report.at("stays").at(0).at("reason"), "changed");
    EXPECT_TRUE(f.a->requests().empty()) << "nobody asks the buckets about what isn't there any more";
}

// A stop of the server waits for no download, no bucket and nobody else's download; and nothing is half done.
TEST_F(LocalSpaceTest, ShuttingDownEndsAJobWithinAFile) {
    const auto f = one({"/d/1.txt", "/d/2.txt"});
    const auto& jobs = local_ops::Jobs::instance();
    const auto shutdownEndsIt = [&](const std::string& what) {
        const auto begun = std::chrono::steady_clock::now();
        jobs->stop();
        EXPECT_LT(std::chrono::steady_clock::now() - begun, std::chrono::seconds(5)) << what;
        const auto job = jobOf(f);
        EXPECT_FALSE(job.at("finished_at").is_null()) << what;
        EXPECT_THROW({ (void)freeJob(f, "/d"); (void)keepJob(f, "/d"); }, ops::Conflict) << what;
        jobs->resetForTesting();
        jobs->start();
        return job;
    };
    jobs->start();

    f.a->blockHeads = true;
    f.a->headEntered = false;
    ASSERT_TRUE(freeJob(f, "/d").is_object());
    while (!f.a->headEntered) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    EXPECT_EQ(shutdownEndsIt("a bucket that is being asked").at("free").at("freed").at("files"), 0);
    f.a->blockHeads = false;
    EXPECT_TRUE(here(f, "/d/1.txt") && here(f, "/d/2.txt"));

    for (const std::string path : {"/d/1.txt", "/d/2.txt"}) ASSERT_EQ(freeOne(f, path), "");
    f.a->blockBodies = true;
    ASSERT_TRUE(keepJob(f, "/d").is_object());
    (void)until(f, [](const json& j) { return j.at("done").at("bytes").get<uint64_t>() > 0; });
    const auto cut = shutdownEndsIt("a download").at("keep");
    EXPECT_NE(cut.at("stopped").get<std::string>().find("shutting down"), std::string::npos) << cut.dump();
    EXPECT_EQ(cut.at("failed"), 0);
    EXPECT_EQ(cut.at("left").at("files"), 2);
    EXPECT_FALSE(here(f, "/d/1.txt") || here(f, "/d/2.txt")) << "never half a file";
    EXPECT_TRUE(kept(f, "/d/1.txt"));

    // Somebody opened the file: the job waits for that download, and the shutdown doesn't.
    runtime::Deps::get().storageManager->swapEngine(f.vault);   // what just failed isn't asked for again for a while
    (void)f.engine();
    auto opened = std::async(std::launch::async, [&] { return read(f, "/d/1.txt"); });
    while (!bodies(f)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    ASSERT_TRUE(keepJob(f, "/d/1.txt").is_object());
    (void)shutdownEndsIt("somebody else's download");
    f.a->blockBodies = false;
    EXPECT_EQ(opened.get(), "content of /d/1.txt");
    jobs->stop();
}

TEST_F(LocalSpaceTest, TheVaultSaysWhatItTakesAndWhyNothingMayGo) {
    const auto f = two({"/a.txt", "/b.txt", "/c.txt"});
    ASSERT_EQ(freeOne(f, "/a.txt"), "");
    ASSERT_TRUE(Settings::setPin(f.vault, row(f, "/b.txt")->id, true));
    const auto status = [&] { return WsLocal::status({{"vault_id", f.vault}}, ws()).at("status"); };
    auto now = status();
    EXPECT_TRUE(now.at("cannot").is_null());
    EXPECT_EQ(now.at("files").at("files"), 3);
    EXPECT_EQ(now.at("on_disk").at("files"), 2);
    EXPECT_EQ(now.at("kept").at("files"), 1);
    EXPECT_TRUE(now.at("limit_bytes").is_null() && now.at("checked").is_null());

    Settings::setLimit(f.vault, 1);
    EXPECT_TRUE(status().at("checked").is_null()) << "not checked yet";
    (void)space::enforceLimit(f.engine());
    now = status();
    EXPECT_EQ(now.at("limit_bytes"), 1);
    EXPECT_EQ(now.at("on_disk").at("files"), 1);
    ASSERT_EQ(now.at("checked").at("stays").size(), 1u) << now.dump();
    EXPECT_EQ(now.at("checked").at("stays").at(0).at("reason"), "kept");
    EXPECT_EQ(now.at("checked").at("on_disk_bytes"), now.at("on_disk").at("bytes"));

    strategy(f, "sync");
    EXPECT_EQ(status().at("cannot").at("reason"), "not_cache");
    EXPECT_THROW((void)WsLocal::status({{"vault_id", f.vault}}, ws(member(f, ""))), ops::Error);
}

}
