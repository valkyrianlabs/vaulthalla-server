// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
//
// RestoredServerDb (design/sync/restored-server.md, storage/BucketAhead.hpp): a server restored from an older backup meets a
// bucket that has moved on. What the bucket holds then is a chain of roots this server is named as the producer of and
// doesn't remember; later() publishes exactly that, so the database here is the restored one. The daemon's own pass, the
// operator's command (ops and CLI) and the writes outside a pass, on both kinds of buckets (conditional writes, and
// Backblaze's version log). The rehearsal (`vhh drill upgrade --stages late-restore`) does the same with a real restore.

#include "../helpers/bytes.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/parity.hpp"
#include "../helpers/remote_of.hpp"
#include "../helpers/vault_buckets.hpp"
#include "../helpers/versioned_bucket.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "db/Transactions.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/ManifestApply.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "db/query/vault/RemoteAhead.hpp"
#include "crypto/SecretKey.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fuse/WorkingCopies.hpp"
#include "notifications/OperatorNotificationBus.hpp"
#include "ops/Conflicts.hpp"
#include "ops/Error.hpp"
#include "ops/VaultRemote.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/BucketAhead.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/Remote.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Capability.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "sync/vault_manifest/PublishedRoots.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/vault_manifest/Service.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/LocalSpace.hpp"

#include <vl/vaultfmt/manifest/Publisher.hpp>
#include <vl/vaultfmt/manifest/Reader.hpp>
#include <vl/vaultfmt/vhf1/Format.hpp>
#include <vl/vaultfmt/vhf1/Writer.hpp>

#include <fcntl.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <functional>

namespace vh::test_restored_server {

namespace mf = vl::vaultfmt::manifest;
namespace rac = storage::remote_access;
namespace ahead = storage::bucket_ahead;
namespace vr = ops::vault_remote;
using Ahead = db::query::vault::RemoteAhead;
using test_support::versioned::Versioning;
using test_support::versioned::VersionedBucket;
using vh::test::bin::bytes;
using vh::test::bin::str;

// Two roots in a vault's bucket under this server's name that its database doesn't know. The second one changes the date of
// the file `dated` only.
void publishLater(const storage::CloudEngine& engine, const std::shared_ptr<VersionedBucket>& bucket,
                  const vault::model::RemoteRef remote, const bool versionLog, const std::function<void(mf::Content&)>& change,
                  const std::string& dated, const std::optional<mf::SealingKey>& newer = std::nullopt) {
    static int ticks = 0;
    const auto& uid = *engine.vault->uid;
    const auto store = std::make_shared<storage::s3::ManifestStore>(
        bucket, versionLog ? mf::WriteCapability::VersionLog : mf::WriteCapability::Conditional);
    const auto lookup = [ours = sync::vault_manifest::keyLookupOf(engine.encryptionManager), &newer]
                        (const uint32_t version) { return newer && version == newer->version ? newer->key : ours(version); };
    bucket->setUsageRemote({});   // not this server's requests: its access gate says nothing about them
    for (int round = 0; round < 2; ++round) {
        const auto h = mf::load(*store, uid, lookup);
        auto c = h.content;
        c.producer.node_id = db::query::device::Devices::nodeId();
        c.producer.vault_id = engine.vault->id;
        if (round == 0) change(c);
        else
            for (auto& e : c.entries)
                if (e.uid == dated) e.mtime = "2031-01-02T03:04:0" + std::to_string(++ticks % 10) + "Z";
        const auto k = engine.encryptionManager->currentKey();
        mf::PublisherCache cache;
        mf::PublishOptions o;
        o.now = mf::isoTime(std::time(nullptr));
        (void)mf::publish(*store, uid, lookup, newer ? *newer : mf::SealingKey{k.version, k.key}, c, h.known(), cache, o);
    }
    bucket->setUsageRemote(remote);
}

class RestoredServerDb : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_restored_server")) return;
        if (!runtime::Deps::get().fsCache) runtime::Deps::get().fsCache = std::make_shared<fs::cache::Registry>();
        router = test::parity::shellRouter();
        protocols::shell::commands::vault::registerCommands(router);
        concurrency::ThreadPoolManager::instance().shutdown();   // the daemon's own passes run their transfers there
        concurrency::ThreadPoolManager::instance().init();
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        rac::clear();
        tearDownDbSuite();
    }

    using Strategy = sync::model::RemotePolicy::Strategy;
    test_support::versioned::CloudVault v;
    bool versionLog = false;

    void SetUp() override {
        Suite::SetUp();
        if (!IsSkipped()) fresh();
    }

    // A new vault whose files are in its bucket: the state the backup was made of.
    //   /Docs/report.pdf, /Docs/notes.txt, /gone.txt, /top.txt, and /old.txt, which lies in the trash.
    void fresh(const bool backblaze = false, const Strategy strategy = Strategy::Cache) {
        // Every test is about a server whose other vaults wait for nothing.
        db::Transactions::exec("RestoredServerDb::fresh", [&](pqxx::work& txn) { txn.exec("DELETE FROM remote_ahead"); });
        versionLog = backblaze;
        v = test_support::versioned::makeCloudVault(superUser, "rst", Versioning::Enabled, true, strategy);
        v.engine->remote_policy()->conflict_policy = sync::model::RemotePolicy::ConflictPolicy::KeepLocal;
        if (strategy == Strategy::Hybrid) v.bucket->md5Etags = true;   // a file leaves the disk only once its object is proven
        if (backblaze) {
            v.bucket->backblaze();
            v.bucket->md5Etags = true;
            db::query::vault::BucketCapability::record(remote(), storage::s3::probeBucket(*v.bucket));
            restart();
        }
        v.engine->mkdir("/Docs", superUser);
        write("/Docs/report.pdf", "report v1");
        write("/Docs/notes.txt", "notes");
        write("/gone.txt", "deleted after the backup");
        write("/top.txt", "top");
        write("/old.txt", "in the trash when the backup was made");
        inlinePass();
        old_ = *byName(head().content, "old.txt");
        top_ = byName(head().content, "top.txt")->uid;
        fs::Filesystem::remove(v.engine->vaultPathToFusePath("/old.txt"), superUser->id);
        inlinePass();
        ASSERT_TRUE(byName(head().content, "old.txt")->trashed);
        EXPECT_FALSE(Ahead::get(remote()));
    }
    mf::Entry old_;      // /old.txt as it was live
    std::string top_;    // the uid of /top.txt

    [[nodiscard]] uint32_t id() const { return v.id(); }
    [[nodiscard]] vault::model::RemoteRef remote() const { return remoteOf(id()); }
    [[nodiscard]] const mf::Uid& uid() const { return *v.engine->vault->uid; }

    // The daemon starts: what it asked the bucket before is forgotten, what the database says counts.
    void restart() const { v.engine->setS3ControllerForTesting(v.bucket); }

    void write(const std::string& path, const std::string& content) const {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = v.engine->vaultPathToFusePath(path),
                                          .buffer = bytes(content), .engine = v.engine, .user = superUser, .overwrite = true});
    }
    void inlinePass() const {
        (void)test_support::versioned::runSyncPass(v.engine, {.purgeTrash = false, .downloads = false, .expectOk = true});
    }
    [[nodiscard]] std::shared_ptr<fs::model::File> row(const std::string& path) const {
        return db::query::fs::File::getFileByPath(id(), path);
    }
    [[nodiscard]] std::string read(const std::string& path) const {
        const auto reader = v.engine->openPlaintextReader(row(path));
        return str(storage::readAll(*reader, 1 << 20));
    }
    // Files called `path` that wait in the trash with their content on this server's disk.
    [[nodiscard]] int keptInTrash(const std::string& path) const {
        return db::Transactions::exec("RestoredServerDb::keptInTrash", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND path = $2 AND deleted_at IS NULL AND "
                            "emptied_at IS NULL AND blob_id IS NOT NULL", pqxx::params{id(), path}).one_field_ref().as<int>();
        });
    }
    [[nodiscard]] bool inTrash(const std::string& path) const {
        const auto files = db::query::fs::File::listTrashedFiles(id());
        return std::ranges::any_of(files, [&](const auto& f) { return f && f->path == path; });
    }

    struct PassRecord {
        std::string status, reason;
    };
    // The daemon's own pass (sync::Cloud::operator()).
    PassRecord pass() const {
        auto task = std::make_shared<sync::Cloud>(v.engine);
        (*task)();
        return db::Transactions::exec("RestoredServerDb::event", [&](pqxx::work& txn) {
            const auto res = txn.exec("SELECT status, COALESCE(NULLIF(stall_reason, ''), error_message, '') FROM sync_event "
                                      "WHERE vault_id = $1 ORDER BY id DESC LIMIT 1", pqxx::params{id()});
            return PassRecord{res[0][0].as<std::string>(), res[0][1].as<std::string>()};
        });
    }

    // ---- the time after the backup -----------------------------------------------------------------------------------

    static const mf::Entry* byName(const mf::Content& c, const std::string& name) {
        for (const auto& e : c.entries)
            if (e.name == name && e.kind != mf::EntryKind::Tombstone) return &e;
        return nullptr;
    }
    static mf::Entry& at(mf::Content& c, const std::string& name) {
        for (auto& e : c.entries)
            if (e.name == name && e.kind != mf::EntryKind::Tombstone) return e;
        throw std::out_of_range("no entry " + name);
    }

    [[nodiscard]] std::shared_ptr<storage::s3::ManifestStore> store() const {
        return std::make_shared<storage::s3::ManifestStore>(
            v.bucket, versionLog ? mf::WriteCapability::VersionLog : mf::WriteCapability::Conditional);
    }
    [[nodiscard]] mf::Loaded head() const {
        return mf::load(*store(), uid(), sync::vault_manifest::keyLookupOf(v.engine->encryptionManager));
    }

    // New content for `e`, sealed and stored in the bucket as this server would have; the entry says so.
    void seal(mf::Entry& e, const std::string& text) const {
        static constexpr char kHex[] = "0123456789abcdef";
        const auto k = v.engine->encryptionManager->currentKey();
        vl::vaultfmt::vhf1::HeaderParams hp;
        hp.kind = vl::vaultfmt::vhf1::Kind::FileContent;
        hp.keyVersion = k.version;
        hp.vaultUid = uid();
        hp.objectUid = mf::parseUid(e.uid, "x", "x");
        hp.salt = vl::vaultfmt::vhf1::freshSalt();
        const auto sealed = vl::vaultfmt::vhf1::seal(std::vector<uint8_t>(text.begin(), text.end()), hp, *k.key);
        (void)v.bucket->seed("o/" + e.uid, sealed);
        std::string generation;
        for (const auto b : hp.salt) {
            generation += kHex[b >> 4];
            generation += kHex[b & 0x0f];
        }
        e.generation = generation;
        e.key_version = k.version;
        e.size = text.size();
        e.content_hash.reset();
        e.object = mf::ObjectRef{v.bucket->current("o/" + e.uid)->etag, sealed.size(), std::nullopt, std::nullopt};
    }

    // This server, before it was set back: publishes `change` of what the bucket holds, twice (the second root changes a
    // date only), so the backup's database is two roots behind.
    // `newer`: the key was rotated before that, so both roots are sealed with one the backup doesn't have.
    void later(const std::function<void(mf::Content&)>& change, const std::optional<mf::SealingKey>& newer = std::nullopt) const {
        publishLater(*v.engine, v.bucket, remote(), versionLog, change, top_, newer);
    }

    // A day's work: a new file, new content, a deletion the trash was emptied of, a rename, and /old.txt back from the trash.
    void aDayLater() const {
        later([&](mf::Content& c) {
            auto added = at(c, "notes.txt");
            added.uid = mf::uidText(crypto::id::newObjectUid());
            added.name = "new.txt";
            seal(added, "written after the backup");
            c.entries.push_back(added);
            seal(at(c, "report.pdf"), "report v2");
            at(c, "notes.txt").name = "renamed.txt";
            const auto gone = at(c, "gone.txt").uid;
            std::erase_if(c.entries, [&](const mf::Entry& e) { return e.uid == gone || e.uid == old_.uid; });
            c.entries.push_back(old_);
            v.bucket->deleteObject("o/" + gone);
        });
        restart();
        v.bucket->resetCounters();
    }

    // What this machine's own list holds, had it published the bucket's last two roots itself (vault_manifest/
    // PublishedRoots.hpp): the restore set back the database, not the list.
    void onTheSameMachine() const {
        namespace roots = sync::vault_manifest::published_roots;
        const auto h = head();
        for (const auto& sha : {h.root.prev.value(), h.acceptance.root_sha256}) {
            roots::noteSending(remote(), uid(), sha);
            roots::noteSent(remote(), uid(), sha);
        }
    }

    void expectNothingWritten() const {
        const auto c = v.bucket->counters();
        EXPECT_EQ(c.put + c.copy + c.del, 0u);
    }

    std::pair<int, std::string> cli(const std::string& line) const {
        return test::parity::cli(*router, line, superUser);
    }
};

// The first pass after the restore finds the bucket ahead before it does anything, the trash included: /old.txt lies in the
// backup's trash and is live in the bucket under the same key. It stalls and says why in plain words; nothing is written
// by any later pass or call, reads go on, and a waiting pass costs one HEAD. People are told once.
TEST_F(RestoredServerDb, ARestoredServerStopsBeforeItsFirstWriteAndSaysWhy) {
    for (const bool backblaze : {false, true}) {
        SCOPED_TRACE(backblaze ? "version log" : "conditional writes");
        if (backblaze) fresh(true);
        aDayLater();
        write("/since.txt", "written after the restore");
        (void)notifications::OperatorNotificationBus::instance().drain(512);

        const auto first = pass();
        EXPECT_EQ(first.status, "stalled");
        EXPECT_TRUE(first.reason.starts_with("bucket_ahead: ")) << first.reason;
        EXPECT_NE(first.reason.find("restored from an older backup"), std::string::npos) << first.reason;
        EXPECT_NE(first.reason.find("vh vault remote catch-up " + std::to_string(id())), std::string::npos) << first.reason;
        expectNothingWritten();
        EXPECT_TRUE(v.bucket->current("o/" + old_.uid)) << "the file that came back from the trash";
        EXPECT_EQ(rac::mode(remote()), rac::Mode::ReadOnly);

        v.bucket->resetCounters();
        EXPECT_EQ(pass().status, "stalled");
        const auto c = v.bucket->counters();
        EXPECT_EQ(c.list + c.head + c.get + c.put + c.copy + c.del, 1u) << "one HEAD while it waits";

        // Every other way to write to the bucket.
        const auto& bucket = v.engine->onlyRemote();
        EXPECT_THROW(v.engine->upload(bucket, row("/since.txt")), rac::Restricted);
        EXPECT_THROW(v.engine->purge(std::filesystem::path("/top.txt")), rac::Restricted);
        EXPECT_THROW(bucket.publishRemoteIndexManifest(), rac::Restricted);
        EXPECT_THROW(v.bucket->deleteObject("o/" + old_.uid), rac::Restricted) << "the controller itself";
        expectNothingWritten();
        EXPECT_EQ(read("/since.txt"), "written after the restore");
        EXPECT_EQ(read("/top.txt"), "top");

        const auto waiting = Ahead::get(remote());
        ASSERT_TRUE(waiting);
        EXPECT_TRUE(waiting->waiting());
        EXPECT_FALSE(waiting->moved());
        EXPECT_EQ(waiting->epoch, *waiting->known_epoch + 2);
        EXPECT_EQ(waiting->seen, head().acceptance.root_sha256);
        unsigned told = 0;
        for (const auto& n : notifications::OperatorNotificationBus::instance().drain(512))
            if (n.eventKey == "bucket_ahead") ++told;
        EXPECT_EQ(told, 1u);

        const auto status = db::query::sync::ManifestApply::status(remote());
        ASSERT_TRUE(status["ahead"].is_object());
        EXPECT_FALSE(status["ahead"]["moved"].get<bool>());
        EXPECT_TRUE(status["behind"].get<bool>());
        EXPECT_NE(cli("vault sync info " + std::to_string(id())).second.find("the bucket is newer than this server"),
                  std::string::npos);
        const auto of = Ahead::waiting();
        ASSERT_TRUE(std::ranges::any_of(of, [&](const auto& r) { return r.vault_id == id(); }));
        stats::model::DashboardCardSummary card;
        stats::model::addBucketAheadFinding(card, of);
        ASSERT_EQ(card.errors.size(), 1u);
        EXPECT_EQ(card.errors.front().code, "system.storage.bucket_ahead");
    }
}

// The command first shows what taking the state in would do, and changes nothing. Confirmed, the next pass takes exactly that
// state in: new and changed files come, what was deleted there goes to the trash here with its content, a file back from the
// trash is live and its object untouched, and what was written here since the restore is kept and sent. The server then
// publishes on top of that root, and nothing waits any more.
TEST_F(RestoredServerDb, OnceDecidedTheBucketsStateIsTakenInAndSyncGoesOn) {
    for (const bool backblaze : {false, true}) {
        SCOPED_TRACE(backblaze ? "version log" : "conditional writes");
        if (backblaze) fresh(true);
        aDayLater();
        write("/since.txt", "written after the restore");
        const auto theirs = head();
        EXPECT_EQ(pass().status, "stalled");

        const auto report = vr::catchUp(superUser, {.vault_id = id()});
        EXPECT_FALSE(report.started);
        ASSERT_EQ(report.buckets.size(), 1u);
        EXPECT_TRUE(report.buckets.front().blockers.empty());
        const auto& plan = report.buckets.front().plan;
        EXPECT_FALSE(plan.stop);
        EXPECT_FALSE(plan.union_base);
        EXPECT_EQ(plan.files_new, 2u) << "/Docs/new.txt, and /old.txt from the trash";
        EXPECT_EQ(plan.files_changed, 1u);
        EXPECT_EQ(plan.files_deleted, 1u);
        EXPECT_EQ(plan.moved, 1u);
        EXPECT_EQ(plan.conflicts, 0u);
        const auto text = cli("vault remote catch-up " + std::to_string(id()));
        EXPECT_EQ(text.first, 0) << text.second;
        EXPECT_NE(text.second.find("Nothing was changed."), std::string::npos) << text.second;
        EXPECT_THROW((void)vr::catchUp(superUser, {.vault_id = id(), .confirm = "someone-else"}), ops::Invalid);
        EXPECT_FALSE(Ahead::get(remote())->accepted());
        EXPECT_EQ(pass().status, "stalled");
        expectNothingWritten();
        EXPECT_TRUE(row("/gone.txt"));

        EXPECT_TRUE(vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name}).started);
        const auto done = pass();
        EXPECT_EQ(done.status, "success") << done.reason;
        EXPECT_EQ(rac::mode(remote()), rac::Mode::Full);
        EXPECT_FALSE(Ahead::get(remote())) << "nothing left open";

        EXPECT_EQ(read("/Docs/new.txt"), "written after the backup");
        EXPECT_EQ(read("/Docs/report.pdf"), "report v2");
        EXPECT_EQ(read("/Docs/renamed.txt"), "notes");
        EXPECT_FALSE(row("/Docs/notes.txt"));
        ASSERT_TRUE(row("/old.txt"));
        EXPECT_EQ(read("/old.txt"), "in the trash when the backup was made");
        EXPECT_FALSE(inTrash("/old.txt"));
        EXPECT_FALSE(row("/gone.txt"));
        EXPECT_EQ(keptInTrash("/gone.txt"), 1) << "deleted after the backup: through the trash, for as long as it keeps files";

        const auto now = head();
        EXPECT_EQ(now.acceptance.epoch, theirs.acceptance.epoch + 1) << "published on the root that was taken in";
        EXPECT_EQ(now.root.prev, theirs.acceptance.root_sha256);
        for (const auto* name : {"since.txt", "new.txt", "renamed.txt", "old.txt", "report.pdf", "top.txt"}) {
            const auto* e = byName(now.content, name);
            ASSERT_TRUE(e) << name;
            EXPECT_FALSE(e->trashed) << name;
            EXPECT_TRUE(v.bucket->current("o/" + e->uid)) << name;
        }
        EXPECT_EQ(pass().status, "success");
        EXPECT_TRUE(v.bucket->current("o/" + old_.uid)) << "the next trash purge leaves it alone";
        EXPECT_TRUE(vr::catchUp(superUser, {.vault_id = id()}).buckets.empty());
        EXPECT_THROW((void)vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name}), ops::Refused);
    }
}

// A file changed both in the bucket and here since the restore waits for a person, although the vault's policy keeps the local
// one: neither content is lost. Once it is resolved, the policy decides again.
TEST_F(RestoredServerDb, AFileChangedOnBothSidesWaitsForAPersonWhateverThePolicy) {
    aDayLater();
    write("/Docs/report.pdf", "report, edited after the restore");
    EXPECT_EQ(pass().status, "stalled");
    const auto report = vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name});
    ASSERT_TRUE(report.started);
    EXPECT_EQ(report.buckets.front().plan.conflicts, 1u);
    const auto uidOf = byName(head().content, "report.pdf")->uid;
    const auto theirs = v.bucket->current("o/" + uidOf)->etag;

    for (int i = 0; i < 2; ++i) {
        const auto done = pass();
        EXPECT_EQ(done.status, "success") << done.reason;
        EXPECT_EQ(v.bucket->current("o/" + uidOf)->etag, theirs) << "not overwritten";
        EXPECT_EQ(read("/Docs/report.pdf"), "report, edited after the restore");
        const auto row = Ahead::get(remote());
        ASSERT_TRUE(row) << "still merging";
        EXPECT_FALSE(row->waiting()) << "but nothing waits for a decision about the bucket";
    }
    EXPECT_EQ(rac::mode(remote()), rac::Mode::Full);

    // The server stopped after it recorded the bucket's root and before it noted that it had: still a merge, not decided anew.
    db::Transactions::exec("RestoredServerDb::crash", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_ahead SET taken_at = NULL, seen = (SELECT root_sha256 FROM remote_manifest_state WHERE "
                 "remote_id = $1 AND manifest_key = '.vaulthalla/root') WHERE remote_id = $1", pqxx::params{remote().id});
    });
    ahead::refresh(remote());
    restart();
    EXPECT_EQ(pass().status, "success");
    ASSERT_TRUE(Ahead::get(remote()));
    EXPECT_FALSE(Ahead::get(remote())->waiting());
    EXPECT_EQ(v.bucket->current("o/" + uidOf)->etag, theirs) << "still not overwritten";

    const auto open = db::query::sync::Conflict::listOpen(std::vector<uint32_t>{id()});
    ASSERT_EQ(open.size(), 1u);
    const auto resolved = ops::conflicts::resolve(superUser, ops::conflicts::Decision::KeepRemote, {open.front().id});
    EXPECT_EQ(resolved.resolved, 1u);
    EXPECT_EQ(read("/Docs/report.pdf"), "report v2");
    EXPECT_EQ(pass().status, "success");
    EXPECT_FALSE(Ahead::get(remote()));
}

// A bucket that changes while this server only watches has another writer: a second installation with a copy of the database.
// The message says so, people are told once more, and a decision is refused until the other one is said to be off. A decision
// that was already made is void: it was for the state before.
TEST_F(RestoredServerDb, ASecondServerWithTheSameIdentityIsStillStopped) {
    aDayLater();
    EXPECT_EQ(pass().status, "stalled");
    ASSERT_TRUE(vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name}).started);
    (void)notifications::OperatorNotificationBus::instance().drain(512);
    later([](mf::Content& c) { at(c, "top.txt").name = "still-running.txt"; });
    v.bucket->resetCounters();

    for (int i = 0; i < 2; ++i) {
        const auto stopped = pass();
        EXPECT_EQ(stopped.status, "stalled");
        EXPECT_NE(stopped.reason.find("Another server is running with a copy"), std::string::npos) << stopped.reason;
        if (i == 0) later([](mf::Content& c) { at(c, "still-running.txt").name = "top.txt"; });
        v.bucket->resetCounters();
    }
    expectNothingWritten();
    EXPECT_TRUE(row("/gone.txt")) << "nothing was taken in";
    const auto found = Ahead::get(remote());
    ASSERT_TRUE(found);
    EXPECT_TRUE(found->moved());
    EXPECT_FALSE(found->accepted());
    unsigned told = 0;
    for (const auto& n : notifications::OperatorNotificationBus::instance().drain(512))
        if (n.eventKey == "bucket_ahead") ++told;
    EXPECT_EQ(told, 1u);

    const auto report = vr::catchUp(superUser, {.vault_id = id()});
    ASSERT_EQ(report.buckets.front().blockers.size(), 1u);
    EXPECT_EQ(report.buckets.front().blockers.front().code, "bucket_still_changing");
    try {
        (void)vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name});
        ADD_FAILURE() << "decided over a bucket another server writes to";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "bucket_still_changing");
    }
    EXPECT_TRUE(vr::catchUp(superUser, {.vault_id = id(), .other_server_off = true, .confirm = v.engine->vault->name}).started);
    const auto done = pass();
    EXPECT_EQ(done.status, "success") << done.reason;
    EXPECT_FALSE(row("/gone.txt"));

    // The other one publishes on: this server stops again, with nothing taken in or written.
    later([](mf::Content& c) { at(c, "top.txt").name = "not-off.txt"; });
    v.bucket->resetCounters();
    EXPECT_EQ(pass().status, "stalled");
    expectNothingWritten();
    EXPECT_TRUE(row("/top.txt"));
}

// The first write after a start asks the bucket, also outside a pass; and a bucket that holds a root this server knows again
// (it was put back) needs no decision.
TEST_F(RestoredServerDb, TheFirstWriteOutsideAPassAsksToo) {
    const auto rootKey = std::string(mf::kRootKey);
    const auto before = v.bucket->current(rootKey)->body;
    aDayLater();
    EXPECT_THROW(v.engine->upload(v.engine->onlyRemote(), row("/top.txt")), rac::Restricted);
    expectNothingWritten();
    ASSERT_TRUE(Ahead::get(remote()));

    (void)v.bucket->seed(rootKey, before);
    const auto done = pass();
    EXPECT_EQ(done.status, "success") << done.reason;
    EXPECT_FALSE(Ahead::get(remote()));
    EXPECT_EQ(rac::mode(remote()), rac::Mode::Full);
}

// A state this server can't take in says why instead of being taken in halfway: here a key made after the backup.
TEST_F(RestoredServerDb, AKeyTheBackupDoesNotHaveIsNamedAndNothingIsTakenIn) {
    later([](mf::Content& c) {
        auto k = c.keys.back();
        ++k.version;
        k.key_check = std::string(32, '0');
        c.keys.push_back(k);
    });
    restart();
    v.bucket->resetCounters();
    ASSERT_EQ(head().content.keys.size(), 2u);
    EXPECT_EQ(pass().status, "stalled");
    const auto report = vr::catchUp(superUser, {.vault_id = id()});
    ASSERT_EQ(report.buckets.size(), 1u);
    ASSERT_EQ(report.buckets.front().blockers.size(), 1u);
    EXPECT_EQ(report.buckets.front().blockers.front().code, "manifest_key_missing");
    EXPECT_THROW((void)vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name}), ops::Refused);
    EXPECT_FALSE(Ahead::get(remote())->accepted());
    expectNothingWritten();
}

// A backup from before a key rotation: the bucket's newest root is sealed with a key this server doesn't have. An older root
// that the versions still hold doesn't stand in for it, nothing is written and no root version is deleted, and the reason
// names the key. Once the key is back, the state is judged like any other.
TEST_F(RestoredServerDb, ARootSealedWithAKeyTheBackupLacksHoldsTheBucketUntilTheKeyIsBack) {
    for (const bool backblaze : {false, true}) {
        SCOPED_TRACE(backblaze ? "version log" : "conditional writes");
        if (backblaze) fresh(true);
        const mf::SealingKey rotated{v.engine->encryptionManager->currentKey().version + 1,
                                     std::make_shared<const crypto::SecretKey>(std::vector<uint8_t>(32, 0x5a))};
        later([&](mf::Content& c) {
            auto k = c.keys.back();
            k.version = rotated.version;
            k.key_check = std::string(32, '0');
            c.keys.push_back(k);
            at(c, "top.txt").name = "after-the-rotation.txt";
        }, rotated);
        restart();
        const auto versions = v.bucket->history(std::string(mf::kRootKey)).size();
        const auto newest = v.bucket->current(std::string(mf::kRootKey))->etag;
        v.bucket->resetCounters();

        for (int i = 0; i < 2; ++i) {
            const auto stopped = pass();
            EXPECT_EQ(stopped.status, "stalled");
            EXPECT_NE(stopped.reason.find("sealed with key version " + std::to_string(rotated.version)), std::string::npos)
                << stopped.reason;
        }
        EXPECT_THROW(v.engine->purge(std::filesystem::path("/top.txt")), rac::Restricted);
        expectNothingWritten();
        EXPECT_EQ(v.bucket->history(std::string(mf::kRootKey)).size(), versions);
        EXPECT_EQ(v.bucket->current(std::string(mf::kRootKey))->etag, newest);
        const auto found = Ahead::get(remote());
        ASSERT_TRUE(found);
        EXPECT_FALSE(found->epoch);
        EXPECT_FALSE(found->moved()) << "looked at twice, and it is the same";

        const auto report = vr::catchUp(superUser, {.vault_id = id()});
        ASSERT_EQ(report.buckets.size(), 1u);
        ASSERT_EQ(report.buckets.front().blockers.size(), 1u);
        EXPECT_EQ(report.buckets.front().blockers.front().code, "manifest_key_missing");
        EXPECT_THROW((void)vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name}), ops::Refused);
        EXPECT_TRUE(cli("vault sync info " + std::to_string(id())).second.contains("sealed with a key this server doesn't have"));

        v.engine->encryptionManager->cacheHistoricalKeyForTesting(rotated.version, rotated.key->bytes(),
                                                                  std::chrono::steady_clock::now());
        EXPECT_EQ(pass().status, "stalled") << "it waits for the decision now";
        const auto opened = Ahead::get(remote());
        ASSERT_TRUE(opened);
        EXPECT_TRUE(opened->epoch);
        EXPECT_FALSE(opened->key_version);
        EXPECT_FALSE(opened->moved());
        expectNothingWritten();
    }
}

// A file that was open while the state was taken in keeps the merge open: closed with new content it is a change on both
// sides, which waits for a person like any other.
TEST_F(RestoredServerDb, AChangeThatWaitsForAnOpenFileKeepsTheMergeOpen) {
    aDayLater();
    auto& copies = fuse::WorkingCopies::instance();
    std::filesystem::create_directories(copies.root());   // one per process: an earlier suite may have cleared its folder
    const auto file = row("/Docs/report.pdf");
    auto handle = copies.open(*file->inode, file, O_RDWR);
    EXPECT_EQ(pass().status, "stalled");
    ASSERT_TRUE(vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name}).started);
    const auto uidOf = byName(head().content, "report.pdf")->uid;
    const auto theirs = v.bucket->current("o/" + uidOf)->etag;

    for (int i = 0; i < 2; ++i) {
        const auto done = pass();
        EXPECT_EQ(done.status, "success") << done.reason;
        ASSERT_TRUE(Ahead::get(remote())) << "a change still waits for the open file";
        EXPECT_FALSE(Ahead::get(remote())->waiting());
    }
    const std::string mine = "typed while it was open";
    EXPECT_EQ(copies.write(handle, mine.data(), mine.size(), 0, std::nullopt), static_cast<ssize_t>(mine.size()));
    copies.release(handle);

    const auto done = pass();
    EXPECT_EQ(done.status, "success") << done.reason;
    EXPECT_EQ(db::query::sync::Conflict::listOpen(std::vector<uint32_t>{id()}).size(), 1u);
    EXPECT_EQ(v.bucket->current("o/" + uidOf)->etag, theirs) << "not overwritten";
    EXPECT_EQ(read("/Docs/report.pdf"), mine);
    EXPECT_TRUE(Ahead::get(remote()));
}

// A confirmed decision that no pass would carry out is refused, and says what to do first.
TEST_F(RestoredServerDb, ADecisionNoPassWouldCarryOutIsRefused) {
    aDayLater();
    EXPECT_EQ(pass().status, "stalled");
    const auto refusedWith = [&] {
        try {
            (void)vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name});
        } catch (const ops::Refused& e) {
            return e.code;
        }
        return std::string("nothing");
    };
    for (const auto mode : {rac::Mode::ReadOnly, rac::Mode::None}) {
        (void)rac::set(remote(), mode, "restored from a backup", "test");
        EXPECT_EQ(refusedWith(), "remote_access_limited");
    }
    (void)rac::set(remote(), rac::Mode::Full, std::nullopt, "test");
    v.engine->sync->enabled = false;
    EXPECT_EQ(refusedWith(), "sync_disabled");
    v.engine->sync->enabled = true;
    EXPECT_FALSE(Ahead::get(remote())->accepted());

    // The bucket doesn't answer: an error a person can read, not an internal one.
    v.bucket->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Transport, 4);
    EXPECT_THROW((void)vr::catchUp(superUser, {.vault_id = id()}), ops::Conflict);
    v.bucket->clearFailures();
    EXPECT_TRUE(vr::catchUp(superUser, {.vault_id = id(), .confirm = v.engine->vault->name}).started);
}

// The backup was made while the conflicts of an earlier decision were still open, so it brings that record back. What the
// bucket holds by now is a new finding, not the trace of a second server; and a look that ends late holds nothing.
TEST_F(RestoredServerDb, ARecordOfAnEarlierDecisionIsNoSecondServer) {
    const auto note = [&](const std::string& seen) {
        return ahead::note(remote(), {.seen = seen, .etag = "e", .epoch = 7, .key_version = std::nullopt, .published_at = {}});
    };
    const std::string first(64, 'a'), second(64, 'b');
    EXPECT_TRUE(note(first).waiting());
    ASSERT_TRUE(Ahead::accept(remote(), first, "test"));
    ahead::taken(remote());
    EXPECT_EQ(rac::mode(remote()), rac::Mode::Full);
    EXPECT_FALSE(note(first).waiting()) << "the look was under way when the state was taken in";
    EXPECT_EQ(rac::mode(remote()), rac::Mode::Full);

    const auto found = note(second);
    EXPECT_TRUE(found.waiting());
    EXPECT_FALSE(found.moved());
    EXPECT_FALSE(found.accepted());
    EXPECT_EQ(rac::mode(remote()), rac::Mode::ReadOnly);
    EXPECT_TRUE(note(first).moved()) << "and one more change is another server's";
}

// The list this machine keeps beside its database proves that it published the bucket's newest state itself. The next pass
// takes it in without a question or an alert, whatever the vault's conflict setting is, and everything it did is on record.
TEST_F(RestoredServerDb, WhatThisServerPublishedItselfIsTakenInWithoutAQuestion) {
    using Policy = sync::model::RemotePolicy::ConflictPolicy;
    for (const auto& [backblaze, policy] : {std::pair{false, Policy::KeepLocal}, std::pair{false, Policy::KeepRemote},
                                            std::pair{false, Policy::Auto}, std::pair{true, Policy::Ask}}) {
        SCOPED_TRACE(static_cast<int>(policy));
        fresh(backblaze);
        v.engine->remote_policy()->conflict_policy = policy;
        aDayLater();
        onTheSameMachine();
        write("/since.txt", "written after the restore");
        const auto theirs = head();
        (void)notifications::OperatorNotificationBus::instance().drain(512);

        const auto done = pass();
        EXPECT_EQ(done.status, "success") << done.reason;
        for (const auto& n : notifications::OperatorNotificationBus::instance().drain(512))
            EXPECT_NE(n.eventKey, "bucket_ahead") << n.rendered.text;
        EXPECT_EQ(rac::mode(remote()), rac::Mode::Full);
        EXPECT_FALSE(Ahead::get(remote())) << "nothing left open";
        EXPECT_EQ(read("/Docs/new.txt"), "written after the backup");
        EXPECT_EQ(read("/Docs/report.pdf"), "report v2");
        EXPECT_EQ(read("/old.txt"), "in the trash when the backup was made");
        EXPECT_EQ(keptInTrash("/gone.txt"), 1);
        EXPECT_EQ(read("/since.txt"), "written after the restore");
        const auto now = head();
        EXPECT_EQ(now.root.prev, theirs.acceptance.root_sha256);
        EXPECT_TRUE(byName(now.content, "since.txt"));
        EXPECT_EQ(pass().status, "success");
    }
}

// The same for the vault types that decide what is on this disk. In the hybrid vault /Docs is stored in the cloud only, so
// neither the restored file nor its newer content is here; what is in the bucket is still the newer state, and no damage.
TEST_F(RestoredServerDb, EveryVaultTypeTakesTheNewerStateIn) {
    for (const auto strategy : {Strategy::Mirror, Strategy::Sync, Strategy::Hybrid}) {
        for (const bool edited : {false, true}) {
            SCOPED_TRACE(to_string(strategy) + (edited ? ", edited here since" : ""));
            fresh(false, strategy);
            const auto on = [&](const std::string& path) { return v.engine->onDisk(row(path)); };
            if (strategy == Strategy::Hybrid) {
                db::Transactions::exec("RestoredServerDb::hybrid", [&](pqxx::work& txn) {   // so far only the engine knows it
                    txn.exec("UPDATE rsync SET strategy = 'hybrid' WHERE sync_id IN (SELECT id FROM sync WHERE vault_id = $1)",
                             pqxx::params{id()});
                });
                ASSERT_TRUE(db::query::fs::LocalSpace::setPin(id(), row("/Docs/notes.txt")->parent_id.value(),
                                                              db::query::fs::LocalSpace::Setting::Cloud, superUser->id));
                namespace space = vault::local_space;   // days later: what was written or opened just now stays for a while
                const auto freed = space::moveOut(v.engine, 60, {}, std::time(nullptr) + 3 * space::kOpenedStays);
                ASSERT_TRUE(freed);
                for (const auto& [why, count] : freed->stays) ADD_FAILURE() << space::code(why) << ": " << count.files;
                ASSERT_EQ(freed->freed.files, 2u);
                ASSERT_FALSE(on("/Docs/report.pdf"));
            }
            aDayLater();
            onTheSameMachine();
            if (edited) write("/Docs/report.pdf", "report, edited after the restore");
            const auto uidOf = byName(head().content, "report.pdf")->uid;
            const auto theirs = v.bucket->current("o/" + uidOf)->etag;

            for (int i = 0; i < 2; ++i) {
                const auto done = pass();
                EXPECT_EQ(done.status, "success") << done.reason;
                EXPECT_EQ(v.bucket->current("o/" + uidOf)->etag, theirs) << "not overwritten";
                EXPECT_EQ(read("/Docs/report.pdf"), edited ? "report, edited after the restore" : "report v2");
                EXPECT_EQ(read("/Docs/new.txt"), "written after the backup");
                EXPECT_EQ(read("/old.txt"), "in the trash when the backup was made");
                EXPECT_FALSE(row("/gone.txt"));
                EXPECT_TRUE(row("/Docs/renamed.txt"));
                EXPECT_EQ(db::query::sync::Conflict::listOpen(std::vector<uint32_t>{id()}).size(), edited ? 1u : 0u);
                EXPECT_EQ(Ahead::get(remote()).has_value(), edited) << "merged once nothing is open";
                EXPECT_TRUE(db::query::fs::LocalSpace::lost(id()).empty()) << "nothing is reported as lost";
            }
            if (!edited) continue;
            const auto open = db::query::sync::Conflict::listOpen(std::vector<uint32_t>{id()});
            ASSERT_EQ(open.size(), 1u);
            EXPECT_EQ(ops::conflicts::resolve(superUser, ops::conflicts::Decision::KeepLocal, {open.front().id}).resolved, 1u);
            EXPECT_EQ(pass().status, "success");
            EXPECT_NE(v.bucket->current("o/" + uidOf)->etag, theirs) << "now it is sent";
            EXPECT_EQ(read("/Docs/report.pdf"), "report, edited after the restore");
            EXPECT_EQ(pass().status, "success");
            EXPECT_FALSE(Ahead::get(remote()));
        }
    }
}

// The backup was made while a find of an earlier restore still waited, so it brings that record back. What the bucket holds by
// now is on this server's list: it is taken in, and nobody is told of a second server.
TEST_F(RestoredServerDb, ABackupMadeWhileABucketWaitedIsNoSecondServer) {
    aDayLater();
    EXPECT_EQ(pass().status, "stalled");
    later([&](mf::Content& c) { at(c, "top.txt").name = "top-2.txt"; });   // the server went on after that backup
    onTheSameMachine();
    restart();
    (void)notifications::OperatorNotificationBus::instance().drain(512);
    const auto done = pass();
    EXPECT_EQ(done.status, "success") << done.reason;
    for (const auto& n : notifications::OperatorNotificationBus::instance().drain(512))
        EXPECT_NE(n.eventKey, "bucket_ahead") << n.rendered.text;
    EXPECT_FALSE(Ahead::get(remote()));
    EXPECT_TRUE(row("/top-2.txt"));
}

// The list proves nothing about a state this server published something after, about one it never sent, and about a bucket
// that changed while it watched. Each of them is a question.
TEST_F(RestoredServerDb, AListThatDoesNotEndWithTheBucketsStateProvesNothing) {
    namespace roots = sync::vault_manifest::published_roots;
    EXPECT_EQ(roots::standingOf(remote(), uid(), head().acceptance.root_sha256), roots::Standing::Newest)
        << "the server's own passes keep the list";

    aDayLater();
    EXPECT_EQ(roots::standingOf(remote(), uid(), head().acceptance.root_sha256), roots::Standing::Unknown);
    EXPECT_EQ(pass().status, "stalled") << "new hardware, or another server";
    onTheSameMachine();
    EXPECT_EQ(roots::standingOf(remote(), uid(), head().acceptance.root_sha256), roots::Standing::Newest);

    // It changes while this server watches: somebody else is there, whatever the list says.
    later([&](mf::Content& c) { at(c, "top.txt").name = "top-2.txt"; });
    EXPECT_EQ(pass().status, "stalled");
    ASSERT_TRUE(Ahead::get(remote())->moved());
    onTheSameMachine();
    EXPECT_EQ(pass().status, "stalled");
    EXPECT_FALSE(Ahead::get(remote())->accepted());

    // The bucket was set back to an earlier state of this server.
    fresh();
    aDayLater();
    onTheSameMachine();
    roots::noteSending(remote(), uid(), std::string(64, 'c'));
    EXPECT_EQ(roots::standingOf(remote(), uid(), head().acceptance.root_sha256), roots::Standing::Newest)
        << "one that may never have arrived";
    roots::noteSent(remote(), uid(), std::string(64, 'c'));
    EXPECT_EQ(roots::standingOf(remote(), uid(), head().acceptance.root_sha256), roots::Standing::Passed);
    EXPECT_EQ(pass().status, "stalled");
}

TEST_F(RestoredServerDb, TheListStaysSmallAndSurvivesACutLine) {
    namespace roots = sync::vault_manifest::published_roots;
    const auto file = roots::fileOf(remote(), uid());
    const auto sha = [](const unsigned n) { return fmt::format("{:064x}", n); };
    {
        std::ofstream out(file, std::ios::app);
        for (unsigned n = 0; n < 1095; ++n) out << "sent " << sha(n) << "\n";
    }
    for (unsigned n = 1095; n < 1100; ++n) roots::noteSent(remote(), uid(), sha(n));
    EXPECT_LT(std::filesystem::file_size(file), 80u * 1024);
    EXPECT_EQ(roots::standingOf(remote(), uid(), sha(1099)), roots::Standing::Newest);
    EXPECT_EQ(roots::standingOf(remote(), uid(), sha(1098)), roots::Standing::Passed);
    EXPECT_EQ(roots::standingOf(remote(), uid(), sha(1)), roots::Standing::Unknown);
    roots::noteSent(remote(), uid(), sha(1098));
    EXPECT_EQ(roots::standingOf(remote(), uid(), sha(1099)), roots::Standing::Newest) << "recorded again, not published again";
    std::ofstream(file, std::ios::app) << "sent 00";
    EXPECT_EQ(roots::standingOf(remote(), uid(), sha(1099)), roots::Standing::Passed) << "a question more, never one less";
    roots::noteSending(remote(), uid(), sha(2000));
    EXPECT_EQ(roots::standingOf(remote(), uid(), sha(2000)), roots::Standing::Newest) << "not part of the cut line";
    std::filesystem::remove(file);
    std::filesystem::create_directory(file);
    EXPECT_NO_THROW(roots::noteSent(remote(), uid(), sha(1))) << "a list that can't be written stops no publish";
    std::filesystem::remove(file);
}

// The server was restored as a whole, so one report and one answer cover all its vaults, and people hear of it once. A vault
// that can't start is left out and the others go on; a second server that shows itself on one bucket is one for them all.
TEST_F(RestoredServerDb, OneAnswerCoversEveryVault) {
    const auto first = v;
    for (const auto& other : runtime::Deps::get().storageManager->getEngines())   // the vaults of the tests before
        if (other && other->sync && other != first.engine) other->sync->enabled = false;
    aDayLater();
    v = test_support::versioned::makeCloudVault(superUser, "rs2", Versioning::Enabled, true,
                                                sync::model::RemotePolicy::Strategy::Cache);
    write("/top.txt", "top");
    inlinePass();
    top_ = byName(head().content, "top.txt")->uid;
    const auto second = v;
    later([&](mf::Content& c) { at(c, "top.txt").name = "second.txt"; });
    restart();
    (void)notifications::OperatorNotificationBus::instance().drain(512);
    EXPECT_EQ(pass().status, "stalled");
    v = first;
    EXPECT_EQ(pass().status, "stalled");
    unsigned told = 0;
    for (const auto& n : notifications::OperatorNotificationBus::instance().drain(512))
        if (n.eventKey == "bucket_ahead") ++told;
    EXPECT_EQ(told, 1u);

    const auto of = [&](const vr::CatchUpAllResult& r, const uint32_t vault) -> const vr::CatchUpResult* {
        const auto it = std::ranges::find(r.vaults, vault, &vr::CatchUpResult::vault_id);
        return it == r.vaults.end() ? nullptr : &*it;
    };
    const auto report = vr::catchUpAll(superUser, {});
    EXPECT_FALSE(report.started);
    ASSERT_TRUE(of(report, first.id()));
    ASSERT_TRUE(of(report, second.id()));
    EXPECT_EQ(of(report, second.id())->buckets.front().plan.moved, 1u);
    const auto text = cli("vault remote catch-up all");
    EXPECT_EQ(text.first, 0) << text.second;
    EXPECT_NE(text.second.find("Add --confirm all to take in 2 vault(s)."), std::string::npos) << text.second;
    EXPECT_NE(cli("vault remote catch-up all --confirm " + first.engine->vault->name).first, 0);
    EXPECT_FALSE(Ahead::get(remoteOf(first.id()))->accepted());

    // One of them can't start now.
    second.engine->sync->enabled = false;
    const auto one = vr::catchUpAll(superUser, {.confirm = true});
    EXPECT_TRUE(one.started);
    EXPECT_TRUE(of(one, first.id())->started);
    EXPECT_FALSE(of(one, second.id())->started);
    EXPECT_EQ(pass().status, "success");
    try {
        (void)vr::catchUpAll(superUser, {.confirm = true});
        ADD_FAILURE() << "nothing could start";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "sync_disabled");
    }
    second.engine->sync->enabled = true;

    // Another server shows itself.
    v = second;
    later([&](mf::Content& c) { at(c, "second.txt").name = "third.txt"; });
    try {
        (void)vr::catchUpAll(superUser, {.confirm = true});
        ADD_FAILURE() << "decided although another server is running";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "bucket_still_changing");
    }
    EXPECT_TRUE(vr::catchUpAll(superUser, {}).second_server);

    // Its bucket doesn't answer now, which makes it no less running: no other vault starts next to it.
    v = first;
    later([&](mf::Content& c) { at(c, "top.txt").name = "top-3.txt"; });
    restart();
    second.bucket->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Transport, 8);
    const auto silent = vr::catchUpAll(superUser, {});
    EXPECT_FALSE(of(silent, second.id()));
    ASSERT_TRUE(of(silent, first.id()));
    EXPECT_TRUE(silent.second_server);
    second.bucket->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Transport, 8);
    EXPECT_THROW((void)vr::catchUpAll(superUser, {.confirm = true}), ops::Refused);
    EXPECT_FALSE(Ahead::get(remoteOf(first.id()))->accepted());
    second.bucket->clearFailures();
    v = second;
    EXPECT_TRUE(vr::catchUpAll(superUser, {.other_server_off = true, .confirm = true}).started);
    EXPECT_FALSE(vr::catchUpAll(superUser, {}).second_server) << "said to be off, for exactly this state";
    v = first;
    EXPECT_EQ(pass().status, "success");
    v = second;
    EXPECT_EQ(pass().status, "success");
    EXPECT_TRUE(row("/third.txt"));
    const auto none = vr::catchUpAll(superUser, {});
    EXPECT_FALSE(of(none, first.id()));
    EXPECT_FALSE(of(none, second.id()));
}

// A vault with two buckets, both ahead of this server.
class RestoredServerTwoBucketsDb : public test_buckets::VaultBucketsTest {};

// The second bucket changes at the moment the first one's state is accepted (a trigger stands in for the pass that sees it):
// nobody has decided about its new state, so it goes on waiting, and the first one's decision stands and is carried out.
TEST_F(RestoredServerTwoBucketsDb, ABucketThatChangesDuringTheAnswerWaitsAndTheOtherGoesOn) {
    const auto f = withTwo({"/a.txt", "/b.txt"});
    const auto engine = f.engine();
    const auto ref = [&](const std::string& name) { return vault::model::RemoteRef{.vault_id = f.vault, .id = f.remote(name).id}; };
    const auto waits = [&](const std::string& name) {   // for the decision, or for the pass that carries it out
        const auto r = Ahead::get(ref(name));
        return r && r->waiting();
    };
    const auto decided = [&](const std::string& name) {
        const auto r = Ahead::get(ref(name));
        return r && r->accepted();
    };
    for (const auto* name : {"aws", "b2"}) {
        const auto ofB = std::string(name) == "b2";
        publishLater(*engine, ofB ? f.b : f.a, ref(name), ofB, [](mf::Content& c) {
            for (auto& e : c.entries)
                if (e.name == "a.txt") e.name = "renamed.txt";
        }, "");
    }
    (void)f.engine();   // a start: what the buckets said before is forgotten
    for (const auto* name : {"aws", "b2"}) {
        (void)pass(f, name, false);
        const auto found = Ahead::get(ref(name));
        ASSERT_TRUE(found) << name;
        EXPECT_FALSE(found->moved()) << name;
    }
    const auto sql = [](const std::string& text) {
        db::Transactions::exec("RestoredServerTwoBucketsDb", [&](pqxx::work& txn) { txn.exec(text); });
    };
    sql("CREATE FUNCTION rs_meanwhile() RETURNS TRIGGER AS $$ BEGIN "
        "  UPDATE remote_ahead SET seen = repeat('e', 64) WHERE vault_id = NEW.vault_id AND remote_id <> NEW.remote_id "
        "    AND accepted_at IS NULL; RETURN NULL; END; $$ LANGUAGE plpgsql; "
        "CREATE TRIGGER rs_meanwhile AFTER UPDATE OF accepted_at ON remote_ahead FOR EACH ROW "
        "  WHEN (NEW.accepted_at IS NOT NULL) EXECUTE FUNCTION rs_meanwhile();");
    const auto answer = vr::catchUpAll(superUser, {.confirm = true});
    sql("DROP TRIGGER rs_meanwhile ON remote_ahead; DROP FUNCTION rs_meanwhile();");

    EXPECT_TRUE(answer.started) << "the first bucket's pass was asked for";
    ASSERT_EQ(answer.unasked.size(), 1u);
    EXPECT_EQ(answer.unasked.front().vault_id, f.vault);
    EXPECT_NE(answer.unasked.front().why.find("changed meanwhile"), std::string::npos) << answer.unasked.front().why;
    EXPECT_TRUE(decided("aws"));
    EXPECT_TRUE(waits("b2"));
    EXPECT_FALSE(decided("b2")) << "nobody was asked about this state";

    const auto puts = f.b->counters().put;
    (void)pass(f, "aws");
    EXPECT_TRUE(row(f, "/renamed.txt"));
    EXPECT_FALSE(row(f, "/a.txt"));
    EXPECT_FALSE(waits("aws"));
    (void)pass(f, "b2", false);
    EXPECT_EQ(f.b->counters().put, puts) << "nothing is written to a bucket that waits";
    EXPECT_TRUE(waits("b2"));
    EXPECT_TRUE(vr::catchUpAll(superUser, {.other_server_off = true, .confirm = true}).started);
    (void)pass(f, "b2");
    EXPECT_FALSE(waits("b2"));
}

}
