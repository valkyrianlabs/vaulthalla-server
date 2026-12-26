#pragma once

// A vault's trash in tests: TrashTest (test_trash.cpp: files that were deleted; test_replace.cpp: contents that were
// replaced). DB-backed; skipped without the VH_TEST_DB_* environment.

#include "vault_buckets.hpp"

#include "db/query/fs/Trash.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "ops/Recovery.hpp"
#include "ops/Trash.hpp"
#include "protocols/ws/handler/Trash.hpp"
#include "recovery/Store.hpp"
#include "sync/Local.hpp"
#include "trash/Purge.hpp"
#include "vault/EncryptionManager.hpp"

namespace vh::test_trash {

namespace sfs = std::filesystem;
using test_support::versioned::Versioning;

class TrashTest : public test_buckets::VaultBucketsTest {
protected:
    static std::string text(const std::string& path) { return "content of " + path; }

    static void put(const std::shared_ptr<storage::Engine>& engine, const std::string& path, const std::string& body) {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(body.begin(), body.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
    }
    static void del(const std::shared_ptr<storage::Engine>& engine, const std::string& path) {
        fs::Filesystem::remove(engine->vaultPathToFusePath(path), superUser->id);
    }
    static std::shared_ptr<storage::Engine> localVault() {
        const auto v = ops::vaults::create(superUser, {.name = "trash_" + vh::test::parity::tag(),
                                                       .type = vault::model::VaultType::Local});
        return runtime::Deps::get().storageManager->getEngine(v->id);
    }
    // An ordinary pass, as the controller runs it.
    template <typename Task>
    static void run(const std::shared_ptr<storage::Engine>& engine) {
        const auto task = std::make_shared<Task>(engine);
        (*task)();
        ASSERT_TRUE(task->event);
        EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS)
            << task->event->error_message << task->event->stall_reason;
    }
    static uint64_t waiting(const uint32_t vaultId) {
        return count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL", pqxx::params{vaultId});
    }
    // Sealed files the server holds of a vault, wherever they are kept.
    static unsigned held(const std::shared_ptr<storage::Engine>& engine) {
        unsigned n = 0;
        for (const auto& dir : {sfs::path(engine->paths->backingVaultRoot),
                                recovery::store::vaultDir(recovery::store::vaultRef(*engine->vault))})
            if (sfs::exists(dir))
                for (const auto& e : sfs::recursive_directory_iterator(dir))
                    n += e.is_regular_file() && sfs::file_size(e.path()) > 0;
        return n;
    }
    // As if this much time had passed since.
    static void age(const uint32_t vaultId, const std::string& interval) {
        db::Transactions::exec("test_trash::age", [&](pqxx::work& txn) {
            txn.exec("UPDATE files_trashed SET held_since = held_since - $2::interval WHERE vault_id = $1 AND deleted_at IS NULL",
                     pqxx::params{vaultId, interval});
        });
    }
    // What a listing (or the bucket's event) notes of an object: its ETag and date, nothing of what is in it.
    static void listed(const test_support::versioned::CloudVault& v, const std::string& key) {
        const auto object = v.bucket->current(key);
        ASSERT_TRUE(object) << key;
        const auto row = std::make_shared<fs::model::File>(key, object->body.size(), object->last_modified);
        row->remote_etag = object->etag;
        db::query::sync::RemoteObjectIndex::upsertFile(v.engine->onlyRemote().ref(), row, "list_objects_v2");
    }
    static uint32_t idOf(const uint32_t vaultId, const std::string& path) {
        const auto rows = db::query::fs::Trash::waitingAt(vaultId, path);
        EXPECT_FALSE(rows.empty()) << path << " isn't in the trash";
        return rows.empty() ? 0 : rows.front()->id;
    }
    static std::string body(const std::shared_ptr<storage::Engine>& engine, const std::string& path) {
        const auto file = db::query::fs::File::getFileByPath(engine->vault->id, path);
        if (!file) return "(no such file)";
        const auto reader = engine->openPlaintextReader(file, {.remote = storage::RemoteFetchPolicy::Hydrate});
        const auto bytes = storage::readAll(*reader, 1 << 24);
        return {bytes.begin(), bytes.end()};
    }
    static ops::trash::RestoreReport::One back(const uint32_t vaultId, const std::string& path, const test_buckets::UserPtr& user = superUser) {
        const auto report = ops::trash::restore(user, vaultId, {idOf(vaultId, path)});
        EXPECT_EQ(report.files.size(), 1u);
        EXPECT_EQ(report.files.front().error.value_or(""), "");
        return report.files.front();
    }
    static test_buckets::UserPtr stranger() {
        const auto roles = db::query::rbac::role::Admin::list();
        const auto none = std::ranges::find(roles, std::string("unprivileged"), [](const auto& r) { return r->name; });
        const auto user = vh::test::identities::createUser("trash_" + vh::test::parity::tag(), *none,
                                                           vh::test::parity::tag() + "@vaulthalla.test");
        return identities::manager().user(user->id);
    }
    static void inCache(const std::shared_ptr<storage::CloudEngine>& engine) {
        engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Cache;
    }
};

}
