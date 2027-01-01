// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Typed failures in the database (migration 229) and on what reads them: a vault's sync runs, its state, the findings, the failed
// operations and vh. Rows from before have none and read as they did.

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/stats/OperationStats.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/Operation.hpp"
#include "diag/Failure.hpp"
#include "ops/Stats.hpp"
#include "ops/VaultSyncState.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/OperationStats.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/Operation.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <ctime>
#include <memory>
#include <optional>
#include <string>

namespace vh::test_diag_failure_db {

using json = nlohmann::json;
using diag::Code;
using diag::Stage;
using Event = sync::model::Event;

class FailureDb : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<rbac::identities::User> owner;
    inline static std::uint32_t vaultId = 0;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("diag_failure")) return;
        superUser = test::identities::createUser("df_super", db::query::rbac::role::Admin::get("super_admin"), "df_super@vaulthalla.test");
        owner = test::identities::createUser("df_owner", db::query::rbac::role::Admin::get("unprivileged"), "df_owner@vaulthalla.test");
        vaultId = ops::vaults::create(superUser, {.name = "df_photos", .type = vault::model::VaultType::Local, .owner_id = owner->id})->id;
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (!IsSkipped()) exec("TRUNCATE sync_event, operations CASCADE");
    }

    static pqxx::result exec(const std::string& sql) {
        return db::Transactions::exec("test sql", [&](pqxx::work& txn) { return txn.exec(sql); });
    }

    static diag::Failure denied(const std::string& line) {
        return diag::failure({.code = Code::S3AccessDenied, .upstream = diag::upstream(403, "AccessDenied", "4TX9")}, Stage::Upload, line);
    }

    // Of a run that began `ago` seconds ago.
    static void run(const std::time_t ago, const Event::Status status, const std::optional<diag::Failure>& failure) {
        const auto event = std::make_shared<Event>();
        event->vault_id = vaultId;
        event->timestamp_begin = std::time(nullptr) - ago;
        event->status = Event::Status::RUNNING;
        db::query::sync::Event::create(event);
        event->status = status;
        event->timestamp_end = event->timestamp_begin + 5;
        event->failure = failure;
        if (failure) {
            (status == Event::Status::STALLED ? event->stall_reason : event->error_message) = failure->detail;
            diag::addTo(event->failed_operations, "upload", *failure);
        }
        db::query::sync::Event::upsert(event);
    }

    static std::uint64_t operation(const std::string& more = "", const std::string& values = "") {
        return exec("INSERT INTO operations (operation, target, fs_entry_id, source_path, destination_path, status, completed_at, error" + more +
                    ") SELECT 'move', 'file', MIN(id), '/a', '/b', 'error', now(), 'boom'" + values + " FROM fs_entry WHERE vault_id = " +
                    std::to_string(vaultId) + " RETURNING id").one_field_ref().as<std::uint64_t>();
    }
};

TEST_F(FailureDb, ARunKeepsItAndAnOlderRowHasNone) {
    run(200, Event::Status::ERROR, denied("PUT failed for private/taxes.pdf"));
    exec("INSERT INTO sync_event (vault_id, timestamp_begin, timestamp_end, status, error_message) VALUES (" + std::to_string(vaultId) +
         ", now() - interval '100 seconds', now(), 'error', 'an older failure')");
    run(50, Event::Status::SUCCESS, std::nullopt);

    const auto runs = ops::stats::syncRuns(owner, vaultId, {}).at("runs");
    ASSERT_EQ(runs.size(), 3u);
    EXPECT_TRUE(runs[0].at("failure").is_null());
    EXPECT_TRUE(runs[1].at("failure").is_null());
    EXPECT_EQ(runs[1].at("error_message"), "an older failure") << "nothing loses its message";
    EXPECT_TRUE(runs[1].at("failed_operations").empty());
    EXPECT_EQ(runs[2].at("failure"), json(denied("PUT failed for private/taxes.pdf")));
    EXPECT_EQ(runs[2].at("failed_operations").at(0).at("count"), 1);

    const auto stored = exec("SELECT failure::text || failed_operations::text FROM sync_event WHERE failure IS NOT NULL").one_field_ref().as<std::string>();
    EXPECT_FALSE(stored.contains("taxes")) << "a file is named in the message alone: " << stored;
    EXPECT_EQ(exec("SELECT count(*) FROM sync_event WHERE failed_operations IS NOT NULL").one_field_ref().as<int>(), 1);
}

TEST_F(FailureDb, TheVaultsStateAndTheFindingSayIt) {
    for (const int ago : {300, 200, 100}) run(ago, Event::Status::ERROR, denied("PUT failed (HTTP 403)"));
    const auto state = ops::vaults::SyncStates(owner, vaultId).of(vaultId);
    ASSERT_TRUE(state.failure);
    EXPECT_EQ(state.failure->code, Code::S3AccessDenied);
    EXPECT_EQ(state.failure->upstream->request_id, "4TX9");

    // Somebody who sees the vault's card but not how its syncs go is told neither the reason nor the code.
    const auto stranger = test::identities::createUser("df_stranger", db::query::rbac::role::Admin::get("unprivileged"), "df_stranger@vaulthalla.test");
    const auto seen = ops::vaults::toJson(ops::vaults::SyncStates(stranger, vaultId).of(vaultId));
    EXPECT_EQ(seen.at("state"), "failing");
    EXPECT_TRUE(seen.at("reason").is_null());
    EXPECT_TRUE(seen.at("failure").is_null());

    stats::model::DashboardOverviewRequest request;
    request.cards.push_back({.id = "system.storage", .variant = "tiles", .size = "2x1"});
    const auto card = stats::model::DashboardOverview::snapshot(request).cards.at(0);
    const auto issue = std::ranges::find(card.errors, "system.storage.sync_failing", &stats::model::DashboardIssueSummary::code);
    ASSERT_NE(issue, card.errors.end());
    ASSERT_EQ(issue->why.subjects.size(), 1u);
    ASSERT_TRUE(issue->why.subjects.front().failure);
    EXPECT_EQ(issue->why.subjects.front().failure->code, Code::S3AccessDenied);
}

TEST_F(FailureDb, AStallIsToldTheSameWay) {
    const auto slow = diag::failure({.code = Code::BudgetRequests}, Stage::Listing, "S3 request budget exceeded for LIST");
    for (const int ago : {300, 200, 100}) run(ago, Event::Status::STALLED, slow);
    const auto state = ops::vaults::SyncStates(owner, vaultId).of(vaultId);
    EXPECT_EQ(state.kind, ops::vaults::SyncState::Kind::Stalling);
    ASSERT_TRUE(state.failure);
    EXPECT_EQ(state.failure->code, Code::BudgetRequests);
    EXPECT_EQ(state.failure->detail, "S3 request budget exceeded for LIST");
}

TEST_F(FailureDb, AFailedOperationKeepsIt) {
    const auto old = operation();
    const auto id = static_cast<unsigned int>(operation());
    db::query::sync::Operation::markOperationStatus(id, sync::model::Operation::Status::Failed, "No space left on device",
                                                    diag::failure({.code = Code::DiskFull}, Stage::Transfer, "No space left on device"));
    const auto stats = db::query::stats::OperationStats::snapshotForVault(vaultId);
    ASSERT_EQ(stats->recentOperationErrors.size(), 2u);
    for (const auto& e : stats->recentOperationErrors) {
        if (e.id == std::to_string(old)) {
            EXPECT_FALSE(e.failure);
            EXPECT_EQ(e.error, "boom");
        } else {
            ASSERT_TRUE(e.failure);
            EXPECT_EQ(e.failure->code, Code::DiskFull);
            EXPECT_EQ(e.failure->detail, "No space left on device");
        }
    }
}

TEST_F(FailureDb, TheCommandLineSaysItInWords) {
    run(100, Event::Status::ERROR, denied("PUT failed (HTTP 403)"));
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::vault::registerCommands(router);
    const auto line = "vault sync runs " + std::to_string(vaultId);
    const auto [code, text] = test::parity::cli(*router, line, owner);
    EXPECT_EQ(code, 0) << text;
    EXPECT_TRUE(text.contains("The bucket refused access. (s3.access_denied, while uploading; HTTP 403 AccessDenied, request 4TX9) Cause: Permission.")) << text;
    EXPECT_TRUE(text.contains("1 x upload: ")) << text;
    EXPECT_TRUE(text.contains("PUT failed (HTTP 403)")) << "the line itself stays: " << text;
    const auto out = json::parse(test::parity::cli(*router, line + " --json", owner).second);
    EXPECT_EQ(out.at("runs").at(0).at("failure").at("code"), "s3.access_denied");
}

}
