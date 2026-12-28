#pragma once

// A vault whose files may leave this server's disk (vault/LocalSpace.hpp), over vault_buckets.hpp's fakes. For
// test_local_space.cpp and test_bucket_only.cpp.

#include "vault_buckets.hpp"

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

}
