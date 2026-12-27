// The strategies `mirror` and `sync` do the same wherever one server writes to the bucket: the same steps on a vault of each
// lead to the same plan, the same files on both sides and the same trash.

#include "../helpers/db_suite.hpp"
#include "../helpers/remote_of.hpp"
#include "../helpers/versioned_bucket.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Event.hpp"
#include "fs/model/File.hpp"
#include "fs/ops/file.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"
#include "sync/Cloud.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Scope.hpp"

namespace vh::test_mirror_and_sync {

using Setting = sync::model::RemotePolicy::ConflictPolicy;
using Strategy = sync::model::RemotePolicy::Strategy;
using test_support::versioned::Versioning;
using Lines = std::vector<std::string>;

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

    static Vault vault(const Strategy strategy, const Setting setting, const bool encrypted) {
        Vault v{test_support::versioned::makeCloudVault(superUser, "ms", Versioning::Enabled, encrypted, strategy), {}};
        if (!encrypted) {
            const auto s3 = std::static_pointer_cast<vault::model::S3Vault>(v.engine->vault);
            s3->encrypt_upstream = false;
            s3->storage_layout = vault::model::StorageLayout::Transparent;
            v.sql("UPDATE s3 SET encrypt_upstream = FALSE, storage_layout = 'transparent' WHERE vault_id = $1");
            v.bucket->md5Etags = true;
        }
        v.engine->remote_policy()->conflict_policy = setting;
        return v;
    }

    // Everything that can happen to a file on either side, a pass after each round.
    static Lines readable(const Strategy strategy, const Setting setting, const bool laterThere) {
        auto v = vault(strategy, setting, false);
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

    static Lines encrypted(const Strategy strategy, const Setting setting) {
        auto v = vault(strategy, setting, true);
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
        v.pass("after everything");
        v.pass("nothing new");
        return v.did;
    }
};

TEST_F(MirrorAndSync, DoTheSameWithReadableNamesUnderEveryConflictSetting) {
    for (const auto [setting, laterThere] : std::vector<std::pair<Setting, bool>>{
             {Setting::Auto, true}, {Setting::Auto, false}, {Setting::Ask, true}, {Setting::KeepLocal, true}, {Setting::KeepRemote, false}}) {
        SCOPED_TRACE(sync::model::to_string(setting) + (laterThere ? ", the bucket later" : ", the bucket earlier"));
        const auto mirror = readable(Strategy::Mirror, setting, laterThere);
        EXPECT_EQ(mirror, readable(Strategy::Sync, setting, laterThere));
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
        const auto mirror = encrypted(Strategy::Mirror, setting);
        EXPECT_EQ(mirror, encrypted(Strategy::Sync, setting));
        EXPECT_GT(std::ranges::count_if(mirror, [](const auto& l) { return l.starts_with("plan ") && l.find("/") != std::string::npos; }), 10);
    }
}

}
