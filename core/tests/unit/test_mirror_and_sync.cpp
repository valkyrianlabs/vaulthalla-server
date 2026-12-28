// `sync` is the old name of the strategy `mirror`. The same steps on a vault made under each name lead to the same plan, the same
// files on both sides and the same trash, whoever writes to the bucket. (These steps compared the two while they were two.)

#include "../helpers/db_suite.hpp"
#include "../helpers/remote_of.hpp"
#include "../helpers/versioned_bucket.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/Manifest.hpp"
#include "fs/model/File.hpp"
#include "fs/ops/file.hpp"
#include "ops/Vaults.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Scope.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "sync/vault_manifest/Service.hpp"
#include "vault/EncryptionManager.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>
#include <vl/vaultfmt/manifest/Publisher.hpp>
#include <vl/vaultfmt/manifest/Reader.hpp>
#include <vl/vaultfmt/vhf1/Format.hpp>
#include <vl/vaultfmt/vhf1/Writer.hpp>

namespace vh::test_mirror_and_sync {

using Setting = sync::model::RemotePolicy::ConflictPolicy;
using Strategy = sync::model::RemotePolicy::Strategy;
using test_support::versioned::Versioning;
using Lines = std::vector<std::string>;
namespace mf = vl::vaultfmt::manifest;

class MirrorAndSync : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() {
        if (!setUpDbSuite("mirror_and_sync")) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        concurrency::ThreadPoolManager::instance().init();
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        tearDownDbSuite();
    }

    struct Vault : test_support::versioned::CloudVault {
        Lines did;   // what each pass planned, and how things stood after it

        void sql(const std::string& text) const {
            db::Transactions::exec("MirrorAndSync::sql", [&](pqxx::work& txn) { txn.exec(text, pqxx::params{id()}); });
        }
        void write(const std::string& path, const std::string& text) const {
            const auto folder = std::filesystem::path(path).parent_path();
            if (folder != "/" && !db::query::fs::Directory::getDirectoryIdByPath(id(), folder)) engine->mkdir(folder, superUser);
            (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                              .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                              .user = superUser, .overwrite = true});
        }
        void rename(const std::string& from, const std::string& to) const {
            ASSERT_EQ(fs::Filesystem::rename(engine->vaultPathToFusePath(from), engine->vaultPathToFusePath(to), superUser), 0);
        }
        void remove(const std::string& path) const { engine->remove(path, superUser->id); }
        void put(const std::string& path, const std::string& text) const { bucket->seed(path.substr(1), text); }
        void drop(const std::string& path) const { bucket->seedDeleteMarker(path.substr(1)); }
        // The object a file is stored in, whatever its name.
        [[nodiscard]] std::string objectOf(const std::string& path) const {
            return engine->objectKeyOf(*db::query::fs::File::getFileByPath(id(), path));
        }

        [[nodiscard]] Lines plan(const std::shared_ptr<sync::model::PassScope>& scope) const {
            const auto cloud = std::make_shared<sync::Cloud>(engine, scope);
            cloud->event = std::make_shared<sync::model::Event>();
            cloud->event->vault_id = id();
            cloud->event->timestamp_begin = std::time(nullptr);
            db::query::sync::Event::create(cloud->event);
            cloud->initBins();
            Lines out;
            for (const auto& a : cloud->planPass()) {
                const auto& f = a.local ? a.local : a.remote;
                // An encrypted vault's object is named by a random id: only a file's own path says the same in both.
                const auto name = !f ? std::string("-") : a.local || !engine->opaqueLayout() ? f->path.string() : std::string("(object)");
                out.push_back("plan " + std::to_string(static_cast<int>(a.type)) + " " + name + (a.remote ? " over an object" : "") +
                              (a.overrules ? " overrules" : "") + (a.changed_here ? " changed here" : "") +
                              (a.freeAfterDownload ? " freed" : "") + (a.after_upload_of ? " after an upload" : ""));
            }
            cloud->clearBins();
            std::ranges::sort(out);
            return out;
        }
        [[nodiscard]] Lines stands() const {
            Lines out;
            for (const auto& f : db::query::fs::File::listFilesInDir(id(), "/", true)) {
                const auto here = f->size_bytes && !engine->onDisk(f) ? std::string("(record)") : [&] {
                    const auto bytes = storage::readAll(*engine->openPlaintextReader(f), 1 << 20);
                    return std::string(bytes.begin(), bytes.end());
                }();
                out.push_back("here " + f->path.string() + " = " + here);
            }
            std::size_t contents = 0;
            for (const auto& key : bucket->keys()) {
                const auto object = bucket->current(key);
                if (!object || key.starts_with(".vaulthalla/")) continue;
                if (engine->opaqueLayout()) ++contents;
                else out.push_back("there " + key + " = " + std::string(object->body.begin(), object->body.end()));
            }
            out.push_back("objects " + std::to_string(contents));
            const auto n = [&](const std::string& text) {
                return db::Transactions::exec("MirrorAndSync::count", [&](pqxx::work& txn) {
                    return std::to_string(txn.exec(text, pqxx::params{id()}).one_field_ref().as<int64_t>());
                });
            };
            out.push_back("trash " + n("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL") + ", by sync " +
                          n("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL AND cause = 'sync'"));
            std::ranges::sort(out);
            return out;
        }
        // Planned (and noted), then run. Where nobody names the objects, the pass lists the bucket.
        void pass(const std::string& what, const std::shared_ptr<sync::model::PassScope>& scope = nullptr) {
            const auto unlisted = [&] { if (!scope) sql("UPDATE vault_remote SET listed_at = NULL WHERE vault_id = $1"); };
            did.push_back("== " + what);
            unlisted();
            std::ranges::move(plan(scope), std::back_inserter(did));
            unlisted();
            const auto task = std::make_shared<sync::Cloud>(engine, scope);
            (*task)();
            did.push_back("status " + std::to_string(static_cast<int>(task->event->status)) + " " + task->event->error_message +
                          task->event->stall_reason);
            std::ranges::move(stands(), std::back_inserter(did));
        }
        [[nodiscard]] std::shared_ptr<sync::model::PassScope> told(const Lines& changed, const Lines& removed) const {
            auto scope = std::make_shared<sync::model::PassScope>();
            for (const auto& p : changed) scope->changed.insert(std::filesystem::path(p).u8string());
            for (const auto& p : removed) scope->removed.insert(std::filesystem::path(p).u8string());
            for (const auto* paths : {&changed, &removed})
                for (const auto& p : *paths) {
                    scope->keys.insert(std::filesystem::path(p).u8string());
                    (void)engine->onlyRemote().relearnObject(p);
                }
            return scope;
        }
    };

    // As this server's database says it, which is what it starts with next time.
    static std::string strategyOf(const Vault& v) {
        return db::Transactions::exec("MirrorAndSync::strategy", [&](pqxx::work& txn) {
            return txn.exec("SELECT r.strategy FROM rsync r JOIN sync s ON s.id = r.sync_id WHERE s.vault_id = $1", pqxx::params{v.id()})
                .one_field_ref().as<std::string>();
        });
    }

    static Vault vault(const std::string& name, const Setting setting, const bool encrypted) {
        Vault v{test_support::versioned::makeCloudVault(superUser, "ms", Versioning::Enabled, encrypted, Strategy::Cache), {}};
        if (!encrypted) {
            const auto s3 = std::static_pointer_cast<vault::model::S3Vault>(v.engine->vault);
            s3->encrypt_upstream = false;
            s3->storage_layout = vault::model::StorageLayout::Transparent;
            v.sql("UPDATE s3 SET encrypt_upstream = FALSE, storage_layout = 'transparent' WHERE vault_id = $1");
            v.bucket->md5Etags = true;
        }
        ops::vaults::SyncPatch patch;
        patch.strategy = name;
        patch.conflict_policy = sync::model::to_string(setting);
        EXPECT_EQ(nlohmann::json(*std::static_pointer_cast<sync::model::RemotePolicy>(
                      ops::vaults::updateSync(superUser, v.id(), patch))).at("strategy"), "mirror") << "what every client is told";
        EXPECT_EQ(v.engine->remote_policy()->strategy, Strategy::Mirror);
        EXPECT_EQ(strategyOf(v), "mirror");
        return v;
    }

    // Another server that writes to the vault's encrypted bucket, with its keys.
    struct Other {
        const Vault& v;
        std::string node{"another-node"};
        mf::Content content{};
        std::vector<std::string> writers{};
        bool joins{true};
        mf::RootDocument root{};
        std::string rootHash{};

        [[nodiscard]] const mf::Uid& uid() const { return *v.engine->vault->uid; }
        [[nodiscard]] mf::SealingKey key() const { return sync::vault_manifest::sealingKeyOf(*v.engine->encryptionManager); }

        // Reads what the bucket says now.
        Other& read() {
            storage::s3::ManifestStore store(v.bucket);
            const auto head = mf::load(store, uid(), sync::vault_manifest::keyLookupOf(v.engine->encryptionManager));
            content = head.content;
            root = head.root;
            rootHash = head.acceptance.root_sha256;
            writers = root.writers.value_or(std::vector<std::string>{});
            return *this;
        }
        mf::Entry& at(const std::string& name) {
            for (auto& e : content.entries)
                if (e.name == name && e.kind != mf::EntryKind::Tombstone) return e;
            throw std::out_of_range(name);
        }
        // New content for the entry, sealed and stored as its writer does it.
        void write(mf::Entry& e, const std::string& text) const {
            const auto k = key();
            vl::vaultfmt::vhf1::HeaderParams hp;
            hp.kind = vl::vaultfmt::vhf1::Kind::FileContent;
            hp.keyVersion = k.version;
            hp.vaultUid = uid();
            hp.objectUid = mf::parseUid(e.uid, "uid", "entry");
            hp.salt = vl::vaultfmt::vhf1::freshSalt();
            const auto sealed = vl::vaultfmt::vhf1::seal(std::vector<uint8_t>(text.begin(), text.end()), hp, *k.key);
            (void)v.bucket->seed("o/" + e.uid, sealed);
            std::string generation;
            for (const auto b : hp.salt) generation += fmt::format("{:02x}", b);
            e.generation = generation;
            e.key_version = k.version;
            e.size = text.size();
            e.content_hash.reset();
            e.object = mf::ObjectRef{v.bucket->current("o/" + e.uid)->etag, sealed.size(), std::nullopt, std::nullopt};
        }
        void create(const std::string& name, const std::string& text) {
            auto e = at("same");
            e.uid = mf::uidText(crypto::id::newObjectUid());
            e.name = name;
            e.versions.clear();
            write(e, text);
            content.entries.push_back(e);
        }
        void trash(const std::string& name) {
            const auto was = at(name);
            mf::Entry t;
            t.uid = was.uid;
            t.kind = was.kind;
            t.parent = was.parent;
            t.name = was.name;
            t.size = was.size;
            t.object = was.object;
            t.versions = was.versions;
            t.trashed = mf::Trashed{"2026-11-15T00:00:00Z", "somebody there", "/" + name};
            at(name) = t;
        }
        void erase(const std::string& name) { std::erase_if(content.entries, [&](const auto& e) { return e.name == name; }); }
        void publish() const {
            storage::s3::ManifestStore store(v.bucket);
            auto c = content;
            c.producer.node_id = node;
            mf::PublisherCache cache;
            mf::PublishOptions o;
            o.now = mf::isoTime(std::time(nullptr));
            o.self_node = node;
            if (joins && std::ranges::find(writers, node) == writers.end())
                o.writers_change = mf::WritersChange{mf::WritersChange::Kind::Add, node};
            (void)mf::publish(store, uid(), sync::vault_manifest::keyLookupOf(v.engine->encryptionManager), key(), c,
                              mf::Known{root.epoch, rootHash}, cache, o);
        }
        // `vh vault join`: its first root names itself beside the others. (Older servers said there that the vault is a cache.)
        void join() {
            read();
            content.vault->sync_strategy = "cache";
            publish();
        }
    };

    // Everything that can happen to a file on either side, a pass after each round.
    static Lines readable(const std::string& name, const Setting setting, const bool laterThere) {
        auto v = vault(name, setting, false);
        const auto there = [&, at = std::time(nullptr) + (laterThere ? 3600 : -3600)] { v.bucket->setNow(at); };
        for (const auto* f : {"/same", "/mine", "/theirs", "/both", "/gone", "/gone-edited", "/removed", "/renamed", "/dir/deep"})
            v.write(f, std::string("first ") + f);
        v.pass("first");
        there();
        v.write("/mine", "edited here");
        v.put("/theirs", "edited there");
        v.write("/both", "edited here, later");
        v.put("/both", "edited there as well");
        v.drop("/gone");
        v.write("/gone-edited", "edited here");
        v.drop("/gone-edited");
        v.remove("/removed");
        v.rename("/renamed", "/renamed-to");
        v.write("/new-here", "new here");
        v.put("/new-there", "new there");
        v.put("/folder/new-there", "new there, in a folder");
        v.write("/new-both", "from here");
        v.put("/new-both", "from there, not the same");
        v.pass("after everything");
        v.pass("nothing new");
        there();
        v.write("/mine", "edited again");
        v.put("/mine", "and there");
        v.put("/theirs", "edited there again");
        v.drop("/same");
        v.pass("told", v.told({"/mine", "/theirs"}, {"/same"}));
        v.pass("listed after that");
        return v.did;
    }

    static Lines encrypted(const std::string& name, const Setting setting) {
        auto v = vault(name, setting, true);
        for (const auto* f : {"/same", "/mine", "/gone", "/gone-edited", "/removed", "/renamed", "/overwritten", "/dir/deep"})
            v.write(f, std::string("first ") + f);
        v.pass("first");
        const auto gone = v.objectOf("/gone"), edited = v.objectOf("/gone-edited"), over = v.objectOf("/overwritten");
        v.write("/mine", "edited here");
        v.write("/gone-edited", "edited here");
        v.bucket->seedDeleteMarker(gone);
        v.bucket->seedDeleteMarker(edited);
        v.bucket->seed(over, "somebody else's bytes");
        v.bucket->seed("a-foreign-object", "not of this vault");
        v.remove("/removed");
        v.rename("/renamed", "/renamed-to");
        v.write("/new-here", "new here");
        // An encrypted bucket is listed only where something asks for it, as here a new subscription to its events.
        sync::Cloud::setEventHooks({.baselineNeeded = [](uint32_t) { return true; }, .baselineListed = {}, .indexFresh = {}});
        v.pass("after everything");
        sync::Cloud::setEventHooks({});
        v.pass("nothing new");
        for (const auto* line : {"here /gone = first /gone", "here /overwritten = first /overwritten"})
            EXPECT_TRUE(std::ranges::contains(v.did, line)) << line;
        for (const auto& key : {gone, over})
            EXPECT_TRUE(v.bucket->current(key) && v.bucket->current(key)->body.size() != std::string("somebody else's bytes").size()) << "put back";
        EXPECT_GT(db::query::sync::Event::bucketChanges(v.engine->onlyRemote().ref()).put_back, 0u) << "somebody did this in the bucket itself";
        return v.did;
    }
};

// Another server joined the encrypted vault. What it changes comes here, and what that takes away here is in the trash.
TEST_F(MirrorAndSync, DoTheSameWithAServerThatJoined) {
    const auto shared = [](const std::string& name, const Setting setting) {
        auto v = vault(name, setting, true);
        for (const auto* f : {"/same", "/mine", "/both", "/trashed", "/gone", "/theirs", "/moved"}) v.write(f, std::string("first ") + f);
        v.pass("first");
        Other other{v};
        other.join();
        v.pass("joined");
        EXPECT_EQ(strategyOf(v), "mirror") << "what is kept on this disk is this server's own matter";
        using Rule = db::query::sync::BucketRule;
        EXPECT_TRUE(Rule::bucket(v.engine->onlyRemote().ref()).joined_at) << "said once, for a week";
        EXPECT_TRUE(std::ranges::contains(Rule::joinedVaults(), v.id()));
        v.sql("UPDATE remote_manifest_state SET joined_at = joined_at - INTERVAL '8 days' WHERE vault_id = $1");
        other.read();
        other.trash("trashed");
        other.erase("gone");
        other.write(other.at("theirs"), "edited there");
        other.write(other.at("both"), "edited there as well");
        other.at("moved").name = "moved-there";
        other.create("new-there", "new there");
        v.write("/mine", "edited here");
        v.write("/both", "edited here");
        v.write("/new-here", "new here");
        other.publish();
        v.pass("after everything");
        v.pass("nothing new");
        const auto epoch = other.read().root.epoch;
        v.pass("nothing new, again");
        EXPECT_EQ(other.read().root.epoch, epoch) << "the servers don't answer each other's manifest for ever";
        EXPECT_FALSE(other.content.vault->sync_strategy) << "no server says it for the others";
        EXPECT_TRUE(other.at("trashed").trashed) << "the shared manifest still has it, or the other server would empty its own trash";
        const auto outside = db::query::sync::Event::bucketChanges(v.engine->onlyRemote().ref());
        EXPECT_EQ(outside.followed + outside.put_back, 0u) << "it was done through Vaulthalla, not outside it";
        EXPECT_FALSE(outside.last_at);
        EXPECT_FALSE(Rule::bucket(v.engine->onlyRemote().ref()).joined_at) << "that server's later manifests say nothing new";
        EXPECT_FALSE(std::ranges::contains(Rule::joinedVaults(), v.id()));
        db::Transactions::exec("MirrorAndSync::trash", [&](pqxx::work& txn) {
            for (const auto& r : txn.exec("SELECT path, cause, elsewhere, blob_id IS NOT NULL FROM files_trashed WHERE vault_id = $1 "
                                          "ORDER BY path, id", pqxx::params{v.id()}))
                v.did.push_back("trash " + r[0].as<std::string>() + " " + r[1].as<std::string>() + (r[2].as<bool>() ? " elsewhere" : "") +
                                (r[3].as<bool>() ? " with its content" : " WITHOUT ITS CONTENT"));
        });
        return v.did;
    };
    for (const auto setting : {Setting::Auto, Setting::Ask, Setting::KeepLocal, Setting::KeepRemote}) {
        SCOPED_TRACE(sync::model::to_string(setting));
        const auto mirror = shared("mirror", setting);
        EXPECT_EQ(mirror, shared("sync", setting));
        for (const auto* line : {"trash /trashed deleted elsewhere with its content", "trash /gone sync with its content",
                                 "trash /theirs sync with its content", "here /moved-there = first /moved", "here /mine = edited here"})
            EXPECT_TRUE(std::ranges::contains(mirror, line)) << line;
    }
}

// Who holds the keys and never joined, and a second server with a copy of this one's database: neither is a server that joined.
TEST_F(MirrorAndSync, BothStopAtAServerThatDidNotJoin) {
    for (const std::string name : {"mirror", "sync"})
        for (const bool copy : {false, true}) {
            SCOPED_TRACE(name + (copy ? ", a copy of this server" : ", a stranger"));
            auto v = vault(name, Setting::Auto, true);
            v.write("/kept", "kept");
            v.write("/same", "same");
            v.pass("first");
            const auto before = v.stands();
            Other other{.v = v, .node = copy ? db::query::device::Devices::nodeId() : "a-stranger", .joins = false};
            other.read().erase("kept");
            other.publish();
            const auto task = std::make_shared<sync::Cloud>(v.engine);
            (*task)();
            EXPECT_EQ(task->event->status, sync::model::Event::Status::STALLED);
            const auto reason = task->event->stall_reason;
            EXPECT_NE(reason.find(copy ? "another server is running with a copy of its database" : "names other writers, not this server"), std::string::npos) << reason;
            EXPECT_EQ(v.stands(), before) << "nothing is taken in, and nothing goes";
        }
}

TEST_F(MirrorAndSync, DoTheSameWithReadableNamesUnderEveryConflictSetting) {
    for (const auto& [setting, laterThere] : std::vector<std::pair<Setting, bool>>{
             {Setting::Auto, true}, {Setting::Auto, false}, {Setting::Ask, true}, {Setting::KeepLocal, true}, {Setting::KeepRemote, false}}) {
        SCOPED_TRACE(sync::model::to_string(setting) + (laterThere ? ", the bucket later" : ", the bucket earlier"));
        const auto mirror = readable("mirror", setting, laterThere);
        EXPECT_EQ(mirror, readable("sync", setting, laterThere));
        // The steps reach what the rule decides, so that equal isn't equally nothing.
        const auto planned = [&](const sync::model::ActionType type) {
            return std::ranges::any_of(mirror, [&](const auto& l) { return l.starts_with("plan " + std::to_string(static_cast<int>(type)) + " "); });
        };
        EXPECT_TRUE(planned(sync::model::ActionType::Upload));
        EXPECT_TRUE(planned(sync::model::ActionType::Download));
        EXPECT_TRUE(planned(sync::model::ActionType::DeleteRemote) || setting == Setting::KeepRemote);
        EXPECT_EQ(planned(sync::model::ActionType::DeleteLocal), setting != Setting::KeepLocal);
    }
}

TEST_F(MirrorAndSync, DoTheSameInAnEncryptedBucketOfOneServer) {
    for (const auto setting : {Setting::Auto, Setting::Ask, Setting::KeepLocal, Setting::KeepRemote}) {
        SCOPED_TRACE(sync::model::to_string(setting));
        const auto mirror = encrypted("mirror", setting);
        EXPECT_EQ(mirror, encrypted("sync", setting));
        EXPECT_GT(std::ranges::count_if(mirror, [](const auto& l) { return l.starts_with("plan ") && l.find("/") != std::string::npos; }), 10);
    }
}

}
