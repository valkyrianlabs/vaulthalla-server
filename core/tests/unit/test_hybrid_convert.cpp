// An S3 vault becomes hybrid and stops being it (.claude/context/hybrid-vaults.md, ops/Hybrid.hpp). Whatever is chosen, the
// change itself uploads, downloads and deletes nothing, on neither side, and it happens as a whole or not at all.

#include "../helpers/local_space.hpp"

#include "config/Registry.hpp"
#include "db/query/vault/Vault.hpp"
#include "ops/Hybrid.hpp"
#include "protocols/ws/handler/SyncProgress.hpp"
#include "vault/LocalSpaceMover.hpp"

namespace vh::test_hybrid_convert {

using namespace vh::test_local_space;
using Setting = Settings::Setting;
using Op = VersionedBucket::Op;
using WsSync = protocols::ws::handler::SyncProgress;
namespace hybrid = ops::hybrid;

class HybridConvertTest : public LocalSpaceTest {
protected:
    static std::shared_ptr<sync::model::RemotePolicy> stored(const Fixture& f) {
        return std::dynamic_pointer_cast<sync::model::RemotePolicy>(db::query::sync::Policy::getSync(f.vault));
    }
    static json reviewOf(const Fixture& f, const UserPtr& user = superUser) {
        (void)f.engine();
        return WsSync::hybridReview({{"vault_id", f.vault}}, ws(user));
    }
    static json convert(const Fixture& f, const std::string& plan, const json& entries = json::array(), const bool archivedOk = false) {
        (void)f.engine();
        return WsSync::hybridConvert({{"vault_id", f.vault}, {"plan", plan}, {"entries", entries}, {"archived_ok", archivedOk}}, ws());
    }
    static json entryOf(const json& review, const std::string& path) {
        for (const auto& e : review.at("entries"))
            if (e.at("path") == path) return e;
        ADD_FAILURE() << path << " isn't in " << review.dump();
        return {};
    }
    // What a change of settings must leave alone: the bucket and the files here.
    struct Untouched {
        const Fixture& f;
        std::map<std::string, bool> on;
        std::map<std::string, std::string> objects;
        explicit Untouched(const Fixture& fixture) : f(fixture) {
            forget(f);
            for (const auto& file : db::query::fs::File::listFilesInDir(f.vault, "/", true)) {
                const auto path = file->path.string();
                on[path] = here(f, path);
                if (const auto object = f.a->current(keyOf(f, path))) objects[path] = object->version_id;
            }
        }
        void check(const std::string& after) const {
            for (const auto& [path, was] : on) EXPECT_EQ(here(f, path), was) << after << ": " << path;
            for (const auto& [path, version] : objects) {
                const auto object = f.a->current(keyOf(f, path));
                ASSERT_TRUE(object) << after << ": " << path;
                EXPECT_EQ(object->version_id, version) << after << ": " << path;
            }
            EXPECT_TRUE(Settings::lost(f.vault).empty()) << after;
            EXPECT_TRUE(db::query::sync::Conflict::openForVault(f.vault).empty()) << after;
        }
    };
    static uint64_t bodiesOf(const Fixture& f, const Op op) {
        uint64_t out = 0;
        for (const auto& r : f.a->requests()) out += r.op == op && r.key.starts_with("o/");
        return out;
    }
};

// Everything of a mirror is here, and on disk is what it stays: there is nothing to ask, and nothing moves.
TEST_F(HybridConvertTest, AMirrorBecomesHybridAndNothingMoves) {
    for (const std::string how : {"mirror", "sync"}) {
        SCOPED_TRACE(how);
        const auto f = one({"/photos/1.txt", "/films/sub/1.txt", "/top.txt"});
        (void)cli("fs keep clear " + f.id() + " /photos");
        strategy(f, how);
        const auto review = reviewOf(f);
        EXPECT_EQ(review.at("from"), how);
        EXPECT_FALSE(review.at("asks").get<bool>()) << review.dump();
        EXPECT_EQ(review.at("entries").size(), 3u);
        for (const auto& e : review.at("entries")) EXPECT_EQ(e.at("store"), "disk") << e.dump();
        EXPECT_EQ(review.at("conflict_policy").is_null(), how == "mirror");
        const Untouched before(f);
        strategy(f, "hybrid");
        EXPECT_EQ(stored(f)->strategy, Strategy::Hybrid);
        for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
        before.check("becoming hybrid");
        EXPECT_EQ(bodiesOf(f, Op::Put) + bodiesOf(f, Op::Get) + bodiesOf(f, Op::Delete), 0u);
        EXPECT_FALSE(space::Pins(f.vault).anyCloud());
        write(f, "/new.txt", "new");
        (void)pass(f, "aws");
        EXPECT_TRUE(here(f, "/new.txt")) << "new entries start on disk";
        EXPECT_FALSE(space::Pins(f.vault).inCloud("/new.txt"));

        // And back: all of it is here.
        const Untouched again(f);
        strategy(f, how);
        for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
        again.check("becoming what it was");
        EXPECT_TRUE(Settings::pins(f.vault).empty()) << "no setting is left behind";
    }
}

// A cache: what is here, what isn't, and what ends, entry by entry; then as somebody chose.
TEST_F(HybridConvertTest, ACacheIsShownEntryByEntryAndConvertedAsChosen) {
    const auto f = one({"/films/1.txt", "/films/2.txt", "/photos/1.txt", "/photos/raw/1.txt", "/mixed/1.txt", "/mixed/2.txt",
                        "/top.txt"});
    for (const std::string path : {"/films/1.txt", "/films/2.txt", "/mixed/1.txt", "/top.txt"}) ASSERT_EQ(freeOne(f, path), "");
    for (const std::string line : {" /photos", " /mixed/2.txt", " /photos/raw --off"})
        ASSERT_EQ(cli("fs keep set " + f.id() + line + " --yes").first, 0) << line;
    ASSERT_EQ(cli("vault update " + f.id() + " --local-limit 5G").first, 0);

    const auto review = reviewOf(f);
    EXPECT_EQ(review.at("from"), "cache");
    EXPECT_TRUE(review.at("asks").get<bool>());
    EXPECT_EQ(entryOf(review, "/films").at("store"), "cloud") << "nothing of it is here";
    EXPECT_EQ(entryOf(review, "/films").at("on_disk").at("files"), 0);
    EXPECT_EQ(entryOf(review, "/mixed").at("store"), "disk");
    EXPECT_EQ(entryOf(review, "/mixed").at("on_disk").at("files"), 1);
    EXPECT_EQ(entryOf(review, "/top.txt").at("store"), "cloud");
    EXPECT_FALSE(entryOf(review, "/top.txt").at("folder").get<bool>());
    EXPECT_EQ(review.at("settings"), json::array({{{"path", "/mixed/2.txt"}, {"keep", true}}, {{"path", "/photos/raw"}, {"keep", false}}}))
        << "the setting of /photos is what storing it on disk is";
    EXPECT_EQ(review.at("limit_bytes"), 5ull * 1024 * 1024 * 1024);

    const auto [code, text] = cli("vault sync set " + f.id() + " --sync-strategy hybrid");
    EXPECT_NE(code, 0) << "there is something to look at first";
    EXPECT_NE(text.find("vh vault sync hybrid"), std::string::npos) << text;
    EXPECT_EQ(stored(f)->strategy, Strategy::Cache);
    const auto [shown, list] = cli("vault sync hybrid " + f.id());
    EXPECT_EQ(shown, 0);
    for (const std::string said : {"/films/", "/photos/raw: may be freed", "/mixed/2.txt: kept", "5"})
        EXPECT_NE(list.find(said), std::string::npos) << said << " in " << list;

    const Untouched before(f);
    EXPECT_THROW((void)convert(f, review.at("plan"), {{{"path", "/none"}, {"store", "cloud"}}}), ops::Invalid);
    EXPECT_EQ(refused([&] { (void)convert(f, "0123456789ab"); }), "hybrid_plan_changed");
    EXPECT_EQ(stored(f)->strategy, Strategy::Cache);
    (void)convert(f, review.at("plan"), {{{"path", "/photos"}, {"store", "cloud"}}, {{"path", "/top.txt"}, {"store", "disk"}}});
    EXPECT_EQ(stored(f)->strategy, Strategy::Hybrid);
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    before.check("the conversion");
    EXPECT_EQ(bodiesOf(f, Op::Put) + bodiesOf(f, Op::Get) + bodiesOf(f, Op::Delete), 0u);
    const space::Pins pins(f.vault);
    for (const std::string path : {"/films/1.txt", "/photos/1.txt", "/photos/raw/1.txt"}) EXPECT_TRUE(pins.inCloud(path)) << path;
    for (const std::string path : {"/mixed/1.txt", "/mixed/2.txt", "/top.txt", "/"}) EXPECT_FALSE(pins.inCloud(path)) << path;
    EXPECT_FALSE(Settings::limit(f.vault)) << "it would free what is stored on disk";
    EXPECT_EQ(audited("vault.sync.hybrid.convert", f), 1u);

    // What was chosen happens afterwards, by the rules of a hybrid vault.
    const auto run = space::moveOut(f.engine(), 30, {}, std::time(nullptr) + 30 * 24 * 3600);
    ASSERT_TRUE(run);
    EXPECT_EQ(run->freed.files, 2u);
    EXPECT_FALSE(here(f, "/photos/raw/1.txt"));
    EXPECT_TRUE(here(f, "/mixed/2.txt"));
    EXPECT_EQ(convert(f, review.at("plan")).at("from"), "hybrid") << "asked again, it is one already";
}

// Files that would be archived only: that is said, and agreed to, with the conversion too.
TEST_F(HybridConvertTest, WhatIsArchivedIsAgreedToOnce) {
    const auto f = one({"/films/1.txt"}, "deep_archive");
    ASSERT_EQ(freeOne(f, "/films/1.txt", {.archived_ok = true}), "");
    const auto review = reviewOf(f);
    EXPECT_TRUE(entryOf(review, "/films").at("archives").get<bool>());
    EXPECT_EQ(entryOf(review, "/films").at("archived").at("files"), 1);
    EXPECT_FALSE(review.at("archived_conditions").empty());
    EXPECT_THROW((void)convert(f, review.at("plan")), ops::NeedsConfirmation);
    EXPECT_EQ(stored(f)->strategy, Strategy::Cache);
    EXPECT_NE(cli("vault sync hybrid " + f.id() + " --yes").first, 0);
    (void)f.engine();
    const auto [code, text] = cli("vault sync hybrid " + f.id() + " --yes --archived-ok");
    ASSERT_EQ(code, 0) << text;
    const auto found = space::Pins(f.vault).at("/films");
    ASSERT_TRUE(found);
    EXPECT_TRUE(found->archived_ok);
    // What is stored on disk instead asks for nothing.
    const auto g = one({"/films/1.txt"}, "deep_archive");
    ASSERT_EQ(freeOne(g, "/films/1.txt", {.archived_ok = true}), "");
    (void)convert(g, reviewOf(g).at("plan"), {{{"path", "/films"}, {"store", "disk"}}});
    EXPECT_EQ(stored(g)->strategy, Strategy::Hybrid);
    EXPECT_FALSE(here(g, "/films/1.txt")) << "nothing is fetched or restored for it";
}

// A vault that isn't what it was when somebody looked: the change isn't made on an old list.
TEST_F(HybridConvertTest, AListThatIsOldIsRefused) {
    const auto f = one({"/d/a.txt", "/e/b.txt"});
    ASSERT_EQ(freeOne(f, "/d/a.txt"), "");
    const auto plan = reviewOf(f).at("plan").get<std::string>();
    const auto changed = [&](const std::string& how) {
        EXPECT_EQ(refused([&] { (void)convert(f, plan); }), "hybrid_plan_changed") << how;
        EXPECT_EQ(stored(f)->strategy, Strategy::Cache) << how;
    };
    ASSERT_EQ(freeOne(f, "/e/b.txt"), "");
    changed("/e has nothing here any more, so another way to store it is proposed");
    EXPECT_EQ(read(f, "/e/b.txt"), "content of /e/b.txt");
    mkdir(f, "/later");
    changed("another folder");
    ASSERT_EQ(cli("fs rm " + f.id() + " /later --recursive").first, 0);
    ASSERT_EQ(cli("vault update " + f.id() + " --local-limit 5G").first, 0);
    changed("a limit");
    ASSERT_EQ(cli("vault update " + f.id() + " --local-limit off").first, 0);
    (void)convert(f, plan);
    EXPECT_EQ(stored(f)->strategy, Strategy::Hybrid);
}

// The change breaks off in the middle: the vault is what it was, with every setting it had.
TEST_F(HybridConvertTest, AChangeThatBreaksOffChangesNothing) {
    const auto f = one({"/d/a.txt", "/d/keep/b.txt", "/e/c.txt"});
    ASSERT_EQ(cli("fs keep set " + f.id() + " /d/keep --yes").first, 0);
    ASSERT_EQ(cli("vault update " + f.id() + " --local-limit 5G").first, 0);
    const auto was = Settings::pins(f.vault);
    const auto intoHybrid = std::make_shared<sync::model::RemotePolicy>(*stored(f));
    intoHybrid->strategy = Strategy::Hybrid;
    EXPECT_THROW(db::query::vault::Vault::updateVaultSync(intoHybrid, vault::model::VaultType::S3, [&](pqxx::work& txn) {
        Settings::becomeHybrid(txn, f.vault, {static_cast<uint32_t>(row(f, "/e/c.txt")->parent_id.value())}, std::nullopt);
        throw std::runtime_error("the server stops here");
    }), std::exception);
    EXPECT_EQ(stored(f)->strategy, Strategy::Cache);
    const auto now = Settings::pins(f.vault);
    ASSERT_EQ(now.size(), was.size());
    EXPECT_EQ(now.front().path, was.front().path);
    EXPECT_EQ(now.front().setting, was.front().setting);
    EXPECT_EQ(Settings::limit(f.vault), 5ull * 1024 * 1024 * 1024);

    (void)convert(f, reviewOf(f).at("plan"), {{{"path", "/e"}, {"store", "cloud"}}});
    const auto back = std::make_shared<sync::model::RemotePolicy>(*stored(f));
    back->strategy = Strategy::Cache;
    EXPECT_THROW(db::query::vault::Vault::updateVaultSync(back, vault::model::VaultType::S3, [&](pqxx::work& txn) {
        Settings::leaveHybrid(txn, f.vault, true);
        throw std::runtime_error("and here");
    }), std::exception);
    EXPECT_EQ(stored(f)->strategy, Strategy::Hybrid);
    EXPECT_TRUE(space::Pins(f.vault).inCloud("/e/c.txt"));
    EXPECT_FALSE(space::Pins(f.vault).inCloud("/d/a.txt"));
}

// Where this server couldn't alone decide what is in the bucket, or something is undecided, it says so and stays as it is.
TEST_F(HybridConvertTest, WhereItCannotBeItIsRefusedWithTheReason) {
    const auto why = [](const Fixture& f) {
        const auto review = reviewOf(f);
        if (review.at("refused").is_null()) return std::string{};
        const auto code = review.at("refused").at("code").get<std::string>();
        EXPECT_EQ(refused([&] { (void)convert(f, review.at("plan")); }), code);
        EXPECT_NE(cli("vault sync set " + f.id() + " --sync-strategy hybrid").first, 0) << code;
        EXPECT_NE(cli("vault sync hybrid " + f.id() + " --yes").first, 0) << code;
        EXPECT_NE(stored(f)->strategy, Strategy::Hybrid) << code;
        return code;
    };
    const auto f = one({"/a.txt"});
    EXPECT_EQ(why(f), "");
    const auto file = row(f, "/a.txt");
    sql("INSERT INTO sync_conflicts (vault_id, event_id, file_id, conflict_type) SELECT $1, max(e.id), $2, 'mismatch' FROM sync_event e "
        "WHERE e.vault_id = $1", pqxx::params{f.vault, file->id});
    EXPECT_EQ(why(f), "hybrid_conflicts");
    sql("DELETE FROM sync_conflicts WHERE vault_id = $1", {f.vault});

    sql("UPDATE rsync SET strategy = 'mirror', mirror_hold = 'bucket' WHERE sync_id = (SELECT id FROM sync WHERE vault_id = $1)", {f.vault});
    runtime::Deps::get().storageManager->swapEngine(f.vault);
    EXPECT_EQ(why(f), "hybrid_unavailable") << "a mirror that waits for somebody";
    sql("UPDATE rsync SET strategy = 'cache', mirror_hold = NULL WHERE sync_id = (SELECT id FROM sync WHERE vault_id = $1)", {f.vault});

    sql("UPDATE s3 SET storage_layout = 'path_v0' WHERE vault_id = $1", {f.vault});
    runtime::Deps::get().storageManager->swapEngine(f.vault);
    EXPECT_EQ(why(f), "hybrid_unavailable") << "readable names";
    sql("UPDATE s3 SET storage_layout = 'opaque_v1' WHERE vault_id = $1", {f.vault});
    runtime::Deps::get().storageManager->swapEngine(f.vault);
    EXPECT_EQ(why(f), "");

    const auto local = ops::vaults::create(superUser, {.name = "hy_local_" + tag(), .type = vault::model::VaultType::Local});
    EXPECT_THROW((void)hybrid::review(superUser, local->id), ops::Invalid);
    EXPECT_THROW((void)hybrid::review(member(f, "power_user"), f.vault), ops::Denied);
}

// Every file of a mirror is on this disk. With some that aren't, the change is refused and says what bringing them here takes.
TEST_F(HybridConvertTest, LeavingItNeedsEverythingOnDisk) {
    const auto f = one({"/films/1.txt", "/photos/1.txt"});
    strategy(f, "mirror");
    strategy(f, "hybrid");
    (void)f.engine();
    ASSERT_EQ(cli("fs store " + f.id() + " /films cloud --yes").first, 0);
    ASSERT_EQ(space::moveOut(f.engine(), 10)->freed.files, 1u);
    for (const std::string how : {"mirror", "sync"}) {
        const auto [code, text] = cli("vault sync set " + f.id() + " --sync-strategy " + how);
        EXPECT_NE(code, 0) << how;
        for (const std::string said : {"/films", "vh fs store", "costs", "more on this server"})
            EXPECT_NE(text.find(said), std::string::npos) << said << " in " << text;
        EXPECT_EQ(stored(f)->strategy, Strategy::Hybrid);
    }
    EXPECT_NE(cli("vault update " + f.id() + " --bucket another-" + tag()).first, 0) << "the bucket has the only copy";
    (void)f.engine();
    ASSERT_EQ(cli("fs store " + f.id() + " /films disk --yes").first, 0);
    const Untouched before(f);
    strategy(f, "mirror");
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    before.check("leaving hybrid");
    EXPECT_TRUE(Settings::pins(f.vault).empty());
}

// A file is on its way off the disk while somebody makes the vault a mirror: whichever comes first, a mirror never has a file
// that isn't here without having said so.
TEST_F(HybridConvertTest, NothingLeavesTheDiskWhileItIsChanged) {
    const auto f = one({"/films/1.txt"});
    strategy(f, "mirror");
    strategy(f, "hybrid");
    (void)f.engine();
    ASSERT_EQ(cli("fs store " + f.id() + " /films cloud --yes").first, 0);
    std::promise<void> locked, go;
    space::Decider::setStepForTesting([&](const std::string_view step) {
        if (step != "locked") return;
        locked.set_value();
        go.get_future().wait();
    });
    const auto engine = f.engine();
    auto freeing = std::async(std::launch::async, [&] { return space::moveOut(engine, 10); });
    locked.get_future().wait();
    auto changing = std::async(std::launch::async, [&] { return cli("vault sync set " + f.id() + " --sync-strategy mirror"); });
    EXPECT_EQ(changing.wait_for(std::chrono::milliseconds(200)), std::future_status::timeout) << "it waits for the file";
    go.set_value();
    EXPECT_EQ(freeing.get()->freed.files, 1u);
    space::Decider::setStepForTesting({});
    EXPECT_NE(changing.get().first, 0) << "the file isn't here any more";
    EXPECT_EQ(stored(f)->strategy, Strategy::Hybrid);
}

// To a cache it can always go: what was stored on disk is kept there, and the rest may stay where it is.
TEST_F(HybridConvertTest, ToACacheItKeepsWhatWasOnDisk) {
    const auto f = one({"/films/1.txt", "/photos/1.txt"});
    strategy(f, "mirror");
    strategy(f, "hybrid");
    (void)f.engine();
    ASSERT_EQ(cli("fs store " + f.id() + " /films cloud --yes").first, 0);
    ASSERT_EQ(space::moveOut(f.engine(), 10)->freed.files, 1u);
    const Untouched before(f);
    strategy(f, "cache", "keep_newest");
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");
    before.check("becoming a cache");
    EXPECT_EQ(to_string(stored(f)->conflict_policy), "keep_newest");
    EXPECT_EQ(freeOne(f, "/photos/1.txt"), "kept");
    EXPECT_FALSE(kept(f, "/films/1.txt"));
    EXPECT_FALSE(space::Pins(f.vault).anyCloud());

    // Back without a word where nothing is to be asked, else the list names what it found.
    const auto review = reviewOf(f);
    EXPECT_EQ(entryOf(review, "/films").at("store"), "cloud");
    EXPECT_EQ(entryOf(review, "/photos").at("store"), "disk");
    EXPECT_TRUE(review.at("settings").empty()) << review.dump();
}

// It has no conflict policy, as a mirror has none.
TEST_F(HybridConvertTest, ThereIsNoConflictPolicy) {
    const auto f = one({"/a.txt"});
    strategy(f, "mirror");
    strategy(f, "hybrid");
    const auto [code, text] = cli("vault sync set " + f.id() + " --on-sync-conflict ask");
    EXPECT_NE(code, 0);
    EXPECT_NE(text.find("hybrid has no conflict policy"), std::string::npos) << text;
    const auto [_, info] = cli("vault sync info " + f.id());
    EXPECT_EQ(info.find("Conflict Policy"), std::string::npos) << info;
    ASSERT_EQ(cli("vault sync set " + f.id() + " --sync-strategy sync").first, 0);
    EXPECT_EQ(to_string(stored(f)->conflict_policy), config::Registry::get().vaults.s3.default_remote_conflict_policy);
}

// A new vault is hybrid with everything on disk, unless the operator or the person says otherwise.
TEST_F(HybridConvertTest, ANewVaultIsHybridUnlessToldOtherwise) {
    struct Restore {
        config::Config was = config::Registry::get();
        ~Restore() {
            config::Registry::set(was);
            vault::model::setNewEncryptingLayoutForTesting(vault::model::StorageLayout::PathV0);
        }
    } restore;
    auto shipped = restore.was;
    shipped.vaults.s3 = config::Config{}.vaults.s3;
    config::Registry::set(shipped);
    vault::model::setNewEncryptingLayoutForTesting(std::nullopt);   // as the server makes them
    const auto keyId = fixture().remote("aws").api_key_id;
    const auto made = [&](const bool encrypted, const std::optional<std::string>& how) {
        const auto vault = ops::vaults::create(superUser, {
            .name = "hy_new_" + tag(), .type = vault::model::VaultType::S3,
            .s3 = ops::vaults::S3Spec{.api_key_id = keyId, .bucket = "hy-" + tag(), .encrypt_upstream = encrypted},
            .sync = {.strategy = how}});
        const auto policy = std::dynamic_pointer_cast<sync::model::RemotePolicy>(db::query::sync::Policy::getSync(vault->id));
        EXPECT_FALSE(space::Pins(vault->id).inCloud("/"));
        return to_string(policy->strategy);
    };
    EXPECT_EQ(made(true, {}), "hybrid");
    EXPECT_EQ(made(true, "cache"), "cache");
    EXPECT_EQ(made(false, {}), "cache") << "hybrid needs encryption, and nobody asked for it";
    EXPECT_THROW((void)made(false, "hybrid"), ops::Invalid);
}

}
