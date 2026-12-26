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
#include "../helpers/versioned_bucket.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "db/Transactions.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/ManifestApply.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "db/query/vault/RemoteAhead.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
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
#include "sync/Cloud.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/vault_manifest/Service.hpp"
#include "vault/EncryptionManager.hpp"

#include <vl/vaultfmt/manifest/Publisher.hpp>
#include <vl/vaultfmt/manifest/Reader.hpp>
#include <vl/vaultfmt/vhf1/Format.hpp>
#include <vl/vaultfmt/vhf1/Writer.hpp>

#include <algorithm>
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

    test_support::versioned::CloudVault v;
    bool versionLog = false;

    void SetUp() override {
        Suite::SetUp();
        if (!IsSkipped()) fresh();
    }

    // A new vault whose files are in its bucket: the state the backup was made of.
    //   /Docs/report.pdf, /Docs/notes.txt, /gone.txt, /top.txt, and /old.txt, which lies in the trash.
    void fresh(const bool backblaze = false) {
        versionLog = backblaze;
        v = test_support::versioned::makeCloudVault(superUser, "rst", Versioning::Enabled, true,
                                                    sync::model::RemotePolicy::Strategy::Cache);
        v.engine->remote_policy()->conflict_policy = sync::model::RemotePolicy::ConflictPolicy::KeepLocal;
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
    // Records of the trash for `path`, emptied since or not.
    [[nodiscard]] int trashed(const std::string& path) const {
        return db::Transactions::exec("RestoredServerDb::trashed", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND path = $2", pqxx::params{id(), path})
                .one_field_ref().as<int>();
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
    void later(const std::function<void(mf::Content&)>& change) const {
        v.bucket->setUsageRemote({});   // not this server's requests: its access gate says nothing about them
        for (int round = 0; round < 2; ++round) {
            const auto h = head();
            auto c = h.content;
            c.producer.node_id = db::query::device::Devices::nodeId();
            c.producer.vault_id = id();
            if (round == 0) change(c);
            else
                for (auto& e : c.entries)
                    if (e.uid == top_) e.mtime = "2031-01-02T03:04:0" + std::to_string(++ticks_ % 10) + "Z";
            const auto k = v.engine->encryptionManager->currentKey();
            mf::PublisherCache cache;
            mf::PublishOptions o;
            o.now = mf::isoTime(std::time(nullptr));
            (void)mf::publish(*store(), uid(), sync::vault_manifest::keyLookupOf(v.engine->encryptionManager), {k.version, k.key},
                              c, h.known(), cache, o);
        }
        v.bucket->setUsageRemote(remote());
    }
    mutable int ticks_ = 0;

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
        EXPECT_EQ(trashed("/gone.txt"), 1) << "deleted after the backup: through the trash, for as long as it keeps files";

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

}
