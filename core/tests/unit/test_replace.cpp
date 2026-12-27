// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Replacing a file: what it held waits in the trash and can come back, and before an upload a person can be told what is
// known of both contents. DB-backed; skipped without the VH_TEST_DB_* environment.

#include "../helpers/trash.hpp"

#include "crypto/util/hash.hpp"
#include "db/query/fs/ContentFacts.hpp"
#include "db/query/recovery/Policy.hpp"
#include "db/query/sync/ObjectIdentity.hpp"
#include "ops/Replace.hpp"
#include "protocols/ws/handler/fs/Storage.hpp"
#include "recovery/local/Versions.hpp"
#include "vault/Facts.hpp"
#include "vault/PrefixSealer.hpp"

#include <nlohmann/json.hpp>

#include <sys/stat.h>

namespace vh::test_trash {

class ReplaceTest : public TrashTest {
protected:
    // As the console's upload does after a person said so.
    static void replaceAsked(const std::shared_ptr<storage::Engine>& engine, const std::string& path, const std::string& body,
                             const std::optional<std::time_t> modified = {}) {
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(body.begin(), body.end()), .engine = engine,
                                          .user = superUser, .overwrite = true, .asked = true, .source_modified_at = modified});
    }
    static std::string digest(const std::string& body) {
        crypto::hash::Blake2bStream hash;
        hash.update({reinterpret_cast<const uint8_t*>(body.data()), body.size()});
        return hash.hexDigest();
    }
    static ops::replace::Answer ask(const uint32_t vaultId, const std::string& name, const std::string& body, const bool compared = false,
                                    const std::optional<std::time_t> modified = {}, const test_buckets::UserPtr& user = superUser) {
        return ops::replace::check(user, vaultId, "/", {{.name = name, .size_bytes = body.size(), .modified_at = modified,
                                                         .digest = compared ? std::optional(digest(body)) : std::nullopt}}).files.at(0);
    }
    static std::vector<db::query::fs::Trash::Row> contents(const uint32_t vaultId) {
        auto rows = db::query::fs::Trash::waiting(vaultId);
        std::erase_if(rows, [](const auto& r) { return !r->content_of; });
        return rows;
    }
};

TEST_F(ReplaceTest, WhatAFileHeldComesBackBesideIt) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "one");
    const auto uid = db::query::fs::File::getFileByPath(id, "/a.txt")->object_uid;
    put(engine, "/a.txt", "two");
    run<sync::Local>(engine);
    const auto listing = ops::trash::list(superUser, id);
    ASSERT_EQ(listing.items.size(), 1u);
    EXPECT_TRUE(listing.items[0].earlier_content);
    EXPECT_EQ(listing.items[0].cause, "replaced");
    EXPECT_EQ(listing.items[0].file, "/a.txt");
    EXPECT_EQ(listing.items[0].content, "here");
    EXPECT_EQ(listing.items[0].trashed_by, superUser->name());
    EXPECT_EQ(back(id, "/a.txt").restored_to, "/a (restored).txt");
    EXPECT_EQ(body(engine, "/a (restored).txt"), "one");
    EXPECT_EQ(body(engine, "/a.txt"), "two");
    EXPECT_EQ(db::query::fs::File::getFileByPath(id, "/a.txt")->object_uid, uid);
    EXPECT_NE(db::query::fs::File::getFileByPath(id, "/a (restored).txt")->object_uid, uid) << "it is a file of its own";
    EXPECT_EQ(waiting(id), 0u);
    EXPECT_EQ(held(engine), 2u);
}

TEST_F(ReplaceTest, AReplacementCanBeUndoneAndTheUndoneContentWaitsThen) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "one");
    const auto uid = db::query::fs::File::getFileByPath(id, "/a.txt")->object_uid;
    replaceAsked(engine, "/a.txt", "two");
    ASSERT_EQ(fs::Filesystem::rename(engine->vaultPathToFusePath("/a.txt"), engine->vaultPathToFusePath("/b.txt"), superUser, engine), 0);
    auto report = ops::trash::restore(superUser, id, {idOf(id, "/a.txt")}, true).files.at(0);
    EXPECT_EQ(report.error.value_or(""), "");
    EXPECT_TRUE(report.in_place);
    EXPECT_EQ(report.restored_to, "/b.txt") << "the file, wherever it is by now";
    EXPECT_EQ(body(engine, "/b.txt"), "one");
    EXPECT_EQ(db::query::fs::File::getFileByPath(id, "/b.txt")->object_uid, uid);
    ASSERT_EQ(contents(id).size(), 1u);
    report = ops::trash::restore(superUser, id, {contents(id)[0]->id}, true).files.at(0);
    EXPECT_EQ(report.error.value_or(""), "");
    EXPECT_EQ(body(engine, "/b.txt"), "two");
    EXPECT_EQ(contents(id).size(), 1u);
    EXPECT_EQ(held(engine), 2u);
    // Without its file it comes back as one.
    del(engine, "/b.txt");
    report = ops::trash::restore(superUser, id, {contents(id)[0]->id}, true).files.at(0);
    EXPECT_FALSE(report.in_place);
    EXPECT_EQ(body(engine, report.restored_to.value_or("")), "one");
}

TEST_F(ReplaceTest, InABucketTheFileKeepsItsObjectWhenTheWaitIsOver) {
    const auto f = withTwo({"/a.txt"});
    const auto key = keyOf(f, "/a.txt");
    put(f.engine(), "/a.txt", "two");
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    ASSERT_EQ(contents(f.vault).size(), 1u);
    age(f.vault, "2 days");
    for (int i = 0; i < 2; ++i)
        for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);
    EXPECT_EQ(waiting(f.vault), 0u);
    EXPECT_EQ(held(f.engine()), 1u);
    EXPECT_TRUE(f.a->current(key));
    EXPECT_TRUE(f.b->current(key));
    EXPECT_EQ(body(f.engine(), "/a.txt"), "two");
}

TEST_F(ReplaceTest, ContentThatOnlyTheBucketHasIsFetchedBeforeItsPlaceIsTaken) {
    for (const bool opaque : {true, false}) {
        SCOPED_TRACE(opaque ? "opaque" : "path-named");
        const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, opaque);
        put(v.engine, "/a.txt", "one");
        run<sync::Cloud>(v.engine);
        ASSERT_TRUE(sfs::remove(db::query::fs::File::getFileByPath(v.id(), "/a.txt")->backing_path));
        put(v.engine, "/a.txt", "two");
        ASSERT_EQ(contents(v.id()).size(), 1u);
        EXPECT_FALSE(contents(v.id())[0]->blob_id);
        EXPECT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "bucket");
        run<sync::Cloud>(v.engine);
        EXPECT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "here");
        EXPECT_EQ(back(v.id(), "/a.txt").restored_to, "/a (restored).txt");
        EXPECT_EQ(body(v.engine, "/a (restored).txt"), "one");
        EXPECT_EQ(body(v.engine, "/a.txt"), "two");
        run<sync::Cloud>(v.engine);
        EXPECT_EQ(waiting(v.id()), 0u);
    }
}

// The bucket's object is hidden from a pass only for a file that is gone.
TEST_F(ReplaceTest, APassStillSeesTheObjectOfTheFileThatGoesOn) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "one");
    run<sync::Cloud>(v.engine);
    put(v.engine, "/a.txt", "two");
    for (int i = 0; i < 3; ++i) run<sync::Cloud>(v.engine);
    EXPECT_EQ(body(v.engine, "/a.txt"), "two");
    EXPECT_EQ(contents(v.id()).size(), 1u);
    del(v.engine, "/a.txt");
    age(v.id(), "2 days");
    for (int i = 0; i < 2; ++i) run<sync::Cloud>(v.engine);
    EXPECT_EQ(waiting(v.id()), 0u);
    EXPECT_FALSE(v.bucket->current("a.txt"));
}

TEST_F(ReplaceTest, WhatSyncReplacesWaitsToo) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "mine");
    put(v.engine, "/b.txt", "theirs");
    run<sync::Cloud>(v.engine);
    v.bucket->setNow(std::time(nullptr) + 60);
    const auto theirs = v.bucket->current("b.txt");   // sealed as another server of the vault would
    (void)v.bucket->seed("a.txt", theirs->body, theirs->meta);
    listed(v, "a.txt");
    run<sync::Cloud>(v.engine);
    ASSERT_EQ(body(v.engine, "/a.txt"), "theirs");
    const auto item = ops::trash::list(superUser, v.id()).items.at(0);
    EXPECT_TRUE(item.earlier_content);
    EXPECT_EQ(item.cause, "sync");
    EXPECT_FALSE(item.trashed_by);
    EXPECT_EQ(back(v.id(), "/a.txt").restored_to, "/a (restored).txt");
    EXPECT_EQ(body(v.engine, "/a (restored).txt"), "mine");
}

// Sync asks nobody, and is what the trash's least hour is there for: each content it replaces waits its full time.
TEST_F(ReplaceTest, WhatSyncReplacesAgainAndAgainIsNotThinned) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "mine");
    for (const auto* other : {"b", "c", "d"}) put(v.engine, std::string("/") + other + ".txt", other);
    run<sync::Cloud>(v.engine);
    int64_t later = 60;
    for (const auto* other : {"b", "c", "d"}) {
        v.bucket->setNow(std::time(nullptr) + (later += 60));
        const auto theirs = v.bucket->current(std::string(other) + ".txt");
        (void)v.bucket->seed("a.txt", theirs->body, theirs->meta);
        listed(v, "a.txt");
        run<sync::Cloud>(v.engine);
        ASSERT_EQ(body(v.engine, "/a.txt"), other);
    }
    EXPECT_EQ(contents(v.id()).size(), 3u);
}

TEST_F(ReplaceTest, WithLocalVersioningTheVersionKeepsItInstead) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    db::query::recovery::PolicyRow policy;
    policy.vault_id = id;
    policy.local_versioning = {.enabled = true, .keep_last = std::nullopt, .max_age_days = std::nullopt, .quota_bytes = std::nullopt};
    db::query::recovery::Policy::upsert(policy);
    recovery::local::invalidatePolicy(id);
    put(engine, "/a.txt", "one");
    put(engine, "/a.txt", "two");
    EXPECT_EQ(contents(id).size(), 0u);
    EXPECT_EQ(count("SELECT count(*) FROM file_versions WHERE vault_id = $1", pqxx::params{id}), 1u);
    const auto a = ask(id, "a.txt", "one", true);
    EXPECT_EQ(a.same, "earlier");
    const auto report = ops::replace::check(superUser, id, "/", {{.name = "a.txt", .size_bytes = 1}});
    EXPECT_EQ(report.kept, "version");
    EXPECT_FALSE(report.ask) << "nothing can be lost";
    EXPECT_FALSE(report.may_keep_versions) << "they are kept already";
}

// A version keeps what is on this disk. What is only in the bucket goes the trash's way, and is asked about.
TEST_F(ReplaceTest, WhatIsOnlyInTheBucketIsToldAsItIs) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, true);
    put(v.engine, "/here.txt", "here");
    put(v.engine, "/there.txt", megabyte() + megabyte());
    run<sync::Cloud>(v.engine);
    ASSERT_TRUE(sfs::remove(db::query::fs::File::getFileByPath(v.id(), "/there.txt")->backing_path));
    const auto asked = [&](const std::vector<std::string>& names) {
        std::vector<ops::replace::Asked> files;
        for (const auto& n : names) files.push_back({.name = n, .size_bytes = 1});
        return ops::replace::check(superUser, v.id(), "/", files);
    };
    EXPECT_FALSE(asked({"there.txt"}).files.at(0).too_large);
    server("24h", "1MB");
    EXPECT_TRUE(asked({"there.txt"}).files.at(0).too_large);
    EXPECT_FALSE(asked({"here.txt"}).files.at(0).too_large);
    server("24h", "5MB");

    db::query::recovery::PolicyRow policy;
    policy.vault_id = v.id();
    policy.local_versioning = {.enabled = true, .keep_last = std::nullopt, .max_age_days = std::nullopt, .quota_bytes = std::nullopt};
    db::query::recovery::Policy::upsert(policy);
    recovery::local::invalidatePolicy(v.id());
    EXPECT_EQ(asked({"here.txt"}).kept, "version");
    EXPECT_FALSE(asked({"here.txt"}).ask);
    const auto both = asked({"here.txt", "there.txt"});
    EXPECT_EQ(both.kept, "trash");
    EXPECT_TRUE(both.ask);
    EXPECT_FALSE(both.may_keep_versions) << "they are on";
    replaceAsked(v.engine, "/there.txt", "new");
    EXPECT_EQ(contents(v.id()).size(), 1u);
    // One the trash can't take isn't fetched for it either.
    server("24h", "1MB");
    run<sync::Cloud>(v.engine);
}

TEST_F(ReplaceTest, WhoAskedNotToBeAskedIsOnlyAskedWhenTheTrashCantGiveItBack) {
    server("24h", "2MB");
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/small", "small");
    put(engine, "/large", megabyte() + megabyte() + megabyte());
    const auto asked = [&](const std::string& name, const test_buckets::UserPtr& user = superUser) {
        return ops::replace::check(user, id, "/", {{.name = name, .size_bytes = 1}});
    };
    EXPECT_TRUE(ops::replace::asks(superUser));
    EXPECT_TRUE(asked("small").ask);
    EXPECT_TRUE(asked("small").may_keep_versions);
    ops::replace::setAsks(superUser, false);
    EXPECT_FALSE(ops::replace::asks(superUser));
    EXPECT_TRUE(ops::replace::asks(stranger())) << "one person's choice";
    EXPECT_FALSE(asked("small").ask);
    EXPECT_FALSE(asked("small").asks);
    EXPECT_TRUE(asked("large").ask);
    (void)ops::trash::setKeep(superUser, id, 0, true);
    EXPECT_TRUE(asked("small").ask);
    ops::replace::setAsks(superUser, true);
    EXPECT_TRUE(asked("small").asks);
}

// "Don't ask me again" means it: where the old content would be gone for good the window comes once more, and has its own.
TEST_F(ReplaceTest, WhoSaysItForAVaultTooIsNeverAskedThere) {
    const auto engine = localVault(), other = localVault();
    const auto id = engine->vault->id;
    for (const auto& e : {engine, other}) {
        put(e, "/a", "old");
        (void)ops::trash::setKeep(superUser, e->vault->id, 0, true);
    }
    const auto asks = [&](const std::shared_ptr<storage::Engine>& e, const test_buckets::UserPtr& user = superUser) {
        return ops::replace::check(user, e->vault->id, "/", {{.name = "a", .size_bytes = 1}}).ask;
    };
    ops::replace::setAsksIn(superUser, id, false);
    EXPECT_TRUE(asks(engine)) << "who wants the question gets it";
    ops::replace::setAsks(superUser, false);
    EXPECT_FALSE(asks(engine));
    EXPECT_TRUE(asks(other)) << "only this vault";
    const auto send = [](const nlohmann::json& payload) {
        const auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        session->user = superUser;
        return protocols::ws::handler::fs::Storage::setReplaceAsk(payload, session);
    };
    EXPECT_EQ(send({{"ask", false}, {"vault_id", other->vault->id}})["ask"], false);
    EXPECT_FALSE(asks(other));
    EXPECT_NO_THROW(ops::replace::setAsksIn(superUser, 4'000'000, false)) << "nothing is told of vaults that aren't there";
    const auto listed = [](const test_buckets::UserPtr& user = superUser) {
        const auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        session->user = user;
        std::set<uint32_t> out;
        for (const auto& v : protocols::ws::handler::fs::Storage::replaceAsk({}, session)["vaults"]) {
            EXPECT_FALSE(v["vault_name"].get<std::string>().empty());
            out.insert(v["vault_id"].get<uint32_t>());
        }
        return out;
    };
    EXPECT_EQ(listed(), (std::set{id, other->vault->id}));
    const auto outsider = stranger();
    ops::replace::setAsksIn(outsider, id, false);
    EXPECT_TRUE(listed(outsider).empty()) << "no names of vaults they can't open";
    (void)ops::trash::setKeep(superUser, id, 3600, true);
    EXPECT_FALSE(asks(engine)) << "the trash keeps it again: the general choice applies";
    EXPECT_TRUE(listed().contains(id)) << "and this one waits";
    (void)ops::trash::setKeep(superUser, id, 0, true);
    EXPECT_FALSE(asks(engine));
    ops::replace::setAsksIn(superUser, id, true);
    EXPECT_FALSE(listed().contains(id));
    EXPECT_TRUE(asks(engine));
    ops::replace::setAsks(superUser, true);
    ops::replace::setAsks(superUser, false);
    EXPECT_TRUE(asks(other)) << "wanting the question again ends it for every vault";
    ops::replace::setAsks(superUser, true);
}

TEST_F(ReplaceTest, OfAProgramsSavesOneAnHourStaysAndOfAPersonsAll) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/doc.txt", "save 0");
    for (int n = 1; n <= 6; ++n) put(engine, "/doc.txt", "save " + std::to_string(n));
    EXPECT_EQ(contents(id).size(), 2u);
    EXPECT_EQ(held(engine), 3u) << "the file, the first save and the last one";
    for (int n = 7; n <= 10; ++n) replaceAsked(engine, "/doc.txt", "save " + std::to_string(n));
    EXPECT_EQ(contents(id).size(), 6u);
    EXPECT_EQ(body(engine, "/doc.txt"), "save 10");
}

TEST_F(ReplaceTest, NothingIsKeptWhenNothingChangesOrThereIsNoTrash) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "the same");
    put(engine, "/a.txt", "the same");
    EXPECT_EQ(waiting(id), 0u);
    put(engine, "/empty.txt", "");
    put(engine, "/empty.txt", "no more");
    EXPECT_EQ(waiting(id), 0u);
    (void)ops::trash::setKeep(superUser, id, 0, true);
    put(engine, "/a.txt", "another");
    EXPECT_EQ(waiting(id), 0u);
    EXPECT_EQ(ops::replace::check(superUser, id, "/", {{.name = "a.txt", .size_bytes = 1}}).kept, "nothing");
    EXPECT_EQ(held(engine), 2u);
}

// The deleted file's object holds what the file held before: it goes only once that is safe here.
TEST_F(ReplaceTest, TheEndOfADeletedFileLeavesItsEarlierContent) {
    for (const bool opaque : {true, false}) {
        SCOPED_TRACE(opaque ? "opaque" : "path-named");
        const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, opaque);
        put(v.engine, "/a.txt", "one");
        run<sync::Cloud>(v.engine);
        ASSERT_TRUE(sfs::remove(db::query::fs::File::getFileByPath(v.id(), "/a.txt")->backing_path));
        put(v.engine, "/a.txt", "two");
        const auto earlier = contents(v.id()).at(0)->id;
        del(v.engine, "/a.txt");
        for (const auto& r : db::query::fs::Trash::waiting(v.id()))
            if (!r->content_of) (void)ops::trash::empty(superUser, v.id(), {.ids = {r->id}, .all = false, .confirm = true});
        run<sync::Cloud>(v.engine);
        EXPECT_EQ(waiting(v.id()), 1u) << "the file has left the trash";
        EXPECT_EQ(ops::trash::list(superUser, v.id()).items.at(0).content, "here");
        const auto back = ops::trash::restore(superUser, v.id(), {earlier}).files.at(0);
        EXPECT_EQ(back.error.value_or(""), "");
        EXPECT_EQ(body(v.engine, back.restored_to.value_or("")), "one");
    }
}

// What can't come here now (its object is archived) keeps the object, without failing the pass, until it is over itself.
TEST_F(ReplaceTest, AnArchivedEarlierContentKeepsItsObject) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, true);
    put(v.engine, "/a.txt", "one");
    const auto key = v.engine->objectKeyOf(*db::query::fs::File::getFileByPath(v.id(), "/a.txt"));
    run<sync::Cloud>(v.engine);
    ASSERT_TRUE(sfs::remove(db::query::fs::File::getFileByPath(v.id(), "/a.txt")->backing_path));
    put(v.engine, "/a.txt", "two");
    del(v.engine, "/a.txt");
    const auto archived = [&](const std::string& tier) {
        db::Transactions::exec("test", [&](pqxx::work& txn) {
            txn.exec("UPDATE remote_object_index SET storage_class = $2 WHERE vault_id = $1", pqxx::params{v.id(), tier});
        });
    };
    const auto remote = [&]() -> const storage::Remote& { return v.engine->onlyRemote(); };
    const auto file = [&] {
        for (const auto& r : db::query::fs::Trash::waiting(v.id()))
            if (!r->content_of) return r;
        return db::query::fs::Trash::Row{};
    }();
    ASSERT_TRUE(file);
    archived("DEEP_ARCHIVE");
    EXPECT_FALSE(trash::keepBeforeDelete(*v.engine, remote(), *file, key));
    EXPECT_FALSE(contents(v.id()).at(0)->blob_id);
    archived("STANDARD");
    EXPECT_TRUE(trash::keepBeforeDelete(*v.engine, remote(), *file, key));
    EXPECT_TRUE(contents(v.id()).at(0)->blob_id);
}

// Nothing is put back at the price of what the file holds now.
TEST_F(ReplaceTest, PuttingBackIsRefusedWhenTheFilesContentWouldBeLost) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "one");
    const auto large = std::string(2 * kMegabyte, 'n');
    replaceAsked(engine, "/a.txt", large);
    server("24h", "1MB");
    const auto undo = [&] { return ops::trash::restore(superUser, id, {contents(id).at(0)->id}, true).files.at(0); };
    EXPECT_NE(undo().error.value_or("").find("larger than the trash may be"), std::string::npos) << undo().error.value_or("");
    EXPECT_EQ(body(engine, "/a.txt"), large);
    ASSERT_EQ(contents(id).size(), 1u) << "the earlier content still waits";
    server("24h", "5MB");
    EXPECT_EQ(undo().error.value_or(""), "");
    EXPECT_EQ(body(engine, "/a.txt"), "one");
    EXPECT_EQ(contents(id).at(0)->size_bytes, large.size());

    // Without a trash the same, as long as something still waits in it.
    (void)ops::trash::setKeep(superUser, id, 0, true);
    EXPECT_NE(undo().error.value_or("").find("has none"), std::string::npos) << undo().error.value_or("");
    EXPECT_EQ(body(engine, "/a.txt"), "one");
}

// It is on the disk already, so it needs no room to be put back.
TEST_F(ReplaceTest, PuttingBackNeedsNoRoom) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", megabyte());
    replaceAsked(engine, "/a.txt", "two");
    const auto blob = [&] {
        const auto handle = recovery::store::open(recovery::store::vaultRef(*engine->vault), *contents(id).at(0)->blob_id);
        struct stat st{};
        EXPECT_EQ(::stat(handle->path.c_str(), &st), 0);
        return st.st_ino;
    }();
    disk([] { return 0ULL; });
    const auto back = ops::trash::restore(superUser, id, {contents(id).at(0)->id}, true).files.at(0);
    ASSERT_EQ(back.error.value_or(""), "");
    struct stat st{};
    ASSERT_EQ(::stat(db::query::fs::File::getFileByPath(id, "/a.txt")->backing_path.c_str(), &st), 0);
    EXPECT_EQ(st.st_ino, blob);
    EXPECT_EQ(body(engine, "/a.txt"), megabyte());
    // Beside it, it is sealed for a file of its own, and that does.
    const auto beside = ops::trash::restore(superUser, id, {contents(id).at(0)->id}).files.at(0);
    EXPECT_TRUE(beside.error);
}

// files.content_hash is of the bytes on the disk, wherever the content came from.
TEST_F(ReplaceTest, AContentThatComesBackHasTheHashOfItsNewBytes) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    put(engine, "/a.txt", "one");
    put(engine, "/a.txt", "two");
    (void)back(id, "/a.txt");
    for (const auto* path : {"/a.txt", "/a (restored).txt"}) {
        const auto file = db::query::fs::File::getFileByPath(id, path);
        EXPECT_EQ(file->content_hash, crypto::hash::blake2b(file->backing_path)) << path;
    }
}

// A replaced content that waits under a name isn't the object somebody else has put there since.
TEST_F(ReplaceTest, AnObjectIsTrashedAlsoWhereAnEarlierContentWaits) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, false);
    put(v.engine, "/a.txt", "one");
    put(v.engine, "/a.txt", "two");
    ASSERT_EQ(fs::Filesystem::rename(v.engine->vaultPathToFusePath("/a.txt"), v.engine->vaultPathToFusePath("/b.txt"), superUser, v.engine), 0);
    for (int i = 0; i < 2; ++i) {
        db::query::fs::File::markRemoteFileAsTrashed(superUser->id, v.id(), "/a.txt", 5);
        EXPECT_EQ(waiting(v.id()), 2u) << "once";
    }
}

// The side a conflict was decided against is nobody's quick save.
TEST_F(ReplaceTest, WhatLostAConflictIsNotThinned) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "replace", Versioning::Suspended, false);
    const auto bytes = [](const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); };
    put(v.engine, "/a.txt", "save 1");
    put(v.engine, "/a.txt", "save 2");
    const auto now = storage::generationOf(*db::query::fs::File::getFileByPath(v.id(), "/a.txt")).sourceId();
    (void)v.engine->replaceLocalContent("/a.txt", bytes("the bucket's"), now);
    for (int n = 3; n < 6; ++n) put(v.engine, "/a.txt", "save " + std::to_string(n));
    bool found = false;
    for (const auto& item : ops::trash::list(superUser, v.id()).items) {
        if (item.cause != "sync") continue;
        EXPECT_FALSE(found);
        found = true;
        const auto back = ops::trash::restore(superUser, v.id(), {item.id}).files.at(0);
        EXPECT_EQ(body(v.engine, back.restored_to.value_or("")), "save 2");
    }
    EXPECT_TRUE(found);
}

// ---- before the upload ----

TEST_F(ReplaceTest, APersonIsToldWhatIsKnownOfBothContents) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    EXPECT_EQ(ask(id, "a.txt", "one").there, "nothing");
    replaceAsked(engine, "/a.txt", "one", 1'000'000);
    replaceAsked(engine, "/a.txt", "two", 2'000'000);
    engine->mkdir("/folder", superUser);

    const auto fresh = ask(id, "a.txt", "something new", true, 3'000'000);
    EXPECT_EQ(fresh.there, "file");
    EXPECT_TRUE(fresh.may_replace);
    EXPECT_EQ(fresh.modified_at, 2'000'000);
    EXPECT_FALSE(fresh.comparable) << "no content of that size was ever there";
    EXPECT_EQ(fresh.same, "");
    EXPECT_FALSE(fresh.older);
    EXPECT_EQ(fresh.free_name, "a (2).txt");
    EXPECT_EQ(fresh.content_version, storage::generationOf(*db::query::fs::File::getFileByPath(id, "/a.txt")).etag());

    EXPECT_TRUE(ask(id, "a.txt", "two").comparable);
    EXPECT_EQ(ask(id, "a.txt", "two").same, "") << "not without its digest";
    EXPECT_EQ(ask(id, "a.txt", "two", true).same, "now");
    const auto earlier = ask(id, "a.txt", "one", true);
    EXPECT_EQ(earlier.same, "earlier");
    EXPECT_TRUE(earlier.same_since);
    EXPECT_EQ(ask(id, "a.txt", "six", true).same, "");

    EXPECT_TRUE(ask(id, "a.txt", "new", false, 1'500'000).older);
    EXPECT_FALSE(ask(id, "a.txt", "new").older) << "a client that sends no date gives no reason to warn";
    put(engine, "/undated.txt", "x");
    EXPECT_FALSE(ask(id, "undated.txt", "new", false, 1).older) << "the time of an upload is no date of the content";

    EXPECT_EQ(ask(id, "folder", "x").there, "folder");
    EXPECT_FALSE(ask(id, "folder", "x").may_replace);
    EXPECT_THROW((void)ask(id, "../a.txt", "x"), ops::Invalid);
    // One call gives each file a name of its own.
    const auto both = ops::replace::check(superUser, id, "/", {{.name = "a.txt", .size_bytes = 1}, {.name = "a (2).txt", .size_bytes = 1}});
    EXPECT_EQ(both.kept, "trash");
    EXPECT_EQ(both.kept_seconds, 24 * 3600);
    EXPECT_EQ(both.files[0].free_name, "a (3).txt");
    EXPECT_EQ(both.files[1].there, "nothing");
}

// What was replaced counts like what was deleted, and one that is too large is said to be, before.
TEST_F(ReplaceTest, WhatAFileHeldFollowsTheTrashsSizeToo) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    const auto replacedBy = [&](const char c) { replaceAsked(engine, "/a.txt", std::string(kMegabyte, c)); };
    server("24h", "3MB");
    put(engine, "/a.txt", megabyte());
    EXPECT_FALSE(ask(id, "a.txt", "new").too_large);
    for (const char c : {'1', '2', '3'}) replacedBy(c);
    EXPECT_EQ(contents(id).size(), 2u) << "the oldest went";
    EXPECT_EQ(body(engine, "/a.txt"), std::string(kMegabyte, '3'));

    put(engine, "/b.txt", std::string(2 * kMegabyte, 'b'));
    server("24h", "1MB");
    EXPECT_TRUE(ask(id, "b.txt", "new").too_large);
    const auto before = contents(id).size();
    replaceAsked(engine, "/b.txt", "new");
    EXPECT_EQ(contents(id).size(), before) << "larger than the trash may be";
    EXPECT_EQ(body(engine, "/b.txt"), "new");

    server("24h");
    disk([] { return 6ULL << 30; });
    EXPECT_TRUE(ops::replace::check(superUser, id, "/", {{.name = "a.txt", .size_bytes = 1}}).low_space);
}

// Nobody was asked, so sync waits rather than lose what it replaced within the hour.
TEST_F(ReplaceTest, SyncWaitsForRoomForWhatItWouldReplace) {
    const auto v = test_support::versioned::makeCloudVault(superUser, "trash", Versioning::Suspended, false);
    v.engine->remote_policy()->strategy = sync::model::RemotePolicy::Strategy::Sync;
    server("24h", "2MB");
    put(v.engine, "/a.txt", megabyte());
    const auto file = [&] { return *db::query::fs::File::getFileByPath(v.id(), "/a.txt"); };
    {
        auto first = trash::Replaced::stage(*v.engine, file(), {.user = std::nullopt, .sync = true});
        ASSERT_TRUE(first.active());
        db::Transactions::exec("test", [&](pqxx::work& txn) { first.attach(txn); });
        first.committed();
    }
    EXPECT_THROW((void)trash::Replaced::stage(*v.engine, file(), {.user = std::nullopt, .sync = true}), sync::model::SyncStalled);
    EXPECT_EQ(contents(v.id()).size(), 1u);
}

TEST_F(ReplaceTest, WhoMayNotSeeAFileLearnsNothingOfIt) {
    const auto engine = localVault();
    put(engine, "/a.txt", "secret");
    EXPECT_THROW((void)ask(engine->vault->id, "a.txt", "secret", true, {}, stranger()), ops::Denied);
}

TEST_F(ReplaceTest, WhatIsKnownOutlivesAKeyAndTheDatabaseSaysNothing) {
    const auto engine = localVault();
    const auto id = engine->vault->id;
    for (const auto* p : {"/a.txt", "/b.txt"}) replaceAsked(engine, p, "the same", 1'000'000);
    const auto rows = db::Transactions::exec("test_replace::prints", [&](pqxx::work& txn) {
        std::vector<std::string> out;
        for (const auto r : txn.exec("SELECT encode(fingerprint, 'hex') FROM content_facts WHERE vault_id = $1", pqxx::params{id}))
            out.push_back(r[0].as<std::string>());
        return out;
    });
    ASSERT_EQ(rows.size(), 2u);
    EXPECT_NE(rows[0], rows[1]) << "equal contents show in the database";
    for (const auto& r : rows) EXPECT_NE(r, digest("the same"));

    replaceAsked(engine, "/a.txt", "a newer", 2'000'000);
    engine->encryptionManager->prepare_key_rotation();
    engine->encryptionManager->finish_key_rotation();
    EXPECT_EQ(ask(id, "a.txt", "the same", true).same, "earlier");
    ASSERT_EQ(ops::trash::restore(superUser, id, {contents(id).at(0)->id}, true).failed, 0u);
    EXPECT_EQ(ask(id, "a.txt", "the same", true).same, "now") << "sealed again under the new key";
    EXPECT_EQ(ask(id, "a.txt", "x").modified_at, 1'000'000) << "its date came with it";

    del(engine, "/a.txt");
    del(engine, "/b.txt");
    age(id, "2 days");
    run<sync::Local>(engine);
    (void)db::query::fs::ContentFacts::sweep();
    EXPECT_EQ(count("SELECT count(*) FROM content_facts WHERE vault_id = $1", pqxx::params{id}), 0u);
}

TEST_F(ReplaceTest, AContentIsNoFileOfTheVaultsTrashForItsOtherSides) {
    const auto f = withTwo({"/a.txt"});
    const auto uid = row(f, "/a.txt")->object_uid;
    put(f.engine(), "/a.txt", "two");
    EXPECT_FALSE(db::query::sync::ObjectIdentity::trashedUids(f.vault).contains(*uid));
    EXPECT_TRUE(db::query::fs::Trash::unfinishedAt(f.vault, "/a.txt").empty());
}

// The console and the command line: the same through both.
TEST_F(ReplaceTest, TheConsoleAndTheCommandLineUndoAReplacement) {
    const auto f = withTwo({"/a.txt"});
    put(f.engine(), "/a.txt", "two");
    const auto [listCode, listed] = cli("trash list " + f.id());
    EXPECT_EQ(listCode, 0) << listed;
    EXPECT_NE(listed.find("old content"), std::string::npos) << listed;
    const auto [code, out] = cli("trash restore " + f.id() + " " + std::to_string(idOf(f.vault, "/a.txt")) + " --in-place");
    EXPECT_EQ(code, 0) << out;
    EXPECT_NE(out.find("earlier content again"), std::string::npos) << out;
    EXPECT_EQ(body(f.engine(), "/a.txt"), text("/a.txt"));
}

}
