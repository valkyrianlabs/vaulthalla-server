// Web-console wire contract pieces that live in core: typed refusal codes on ws ERROR responses, the admin gates
// that produce them, and the cheap dashboard severity read.

#include "../helpers/db_suite.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/core/handler_templates.hpp"
#include "protocols/ws/handler/Pricing.hpp"
#include "protocols/ws/handler/S3Gateway.hpp"
#include "protocols/ws/handler/Settings.hpp"
#include "protocols/ws/handler/Stats.hpp"
#include "rbac/role/Admin.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/DashboardOverview.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>

namespace vh::test_ws_console_contract {

using json = nlohmann::json;

template<class E>
protocols::ws::core::ErrorReply replyFor(const E& error) {
    try {
        throw error;
    } catch (...) {
        return protocols::ws::core::describeCurrentError();
    }
}

std::shared_ptr<protocols::ws::Session> sessionFor(const std::shared_ptr<rbac::identities::User>& user) {
    auto s = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    s->user = user;
    return s;
}

// An account whose admin role grants nothing (no DB needed for the gates under test).
std::shared_ptr<rbac::identities::User> powerlessUser() {
    vh::rbac::identities::UserState userState;
    userState.name = "console_contract_nobody";
    userState.roles.admin = std::make_shared<rbac::role::Admin>();
    auto user = vh::rbac::identities::User::detached(4242, std::move(userState));
    return user;
}

TEST(WsErrorCodes, OpsRefusalsCarryAStableCodeAndKeepTheirMessage) {
    auto reply = replyFor(ops::Denied("no"));
    EXPECT_EQ(reply.message, "no");
    EXPECT_EQ(reply.data, (json{{"code", "denied"}}));
    EXPECT_EQ(replyFor(ops::NotFound("gone")).data, (json{{"code", "not_found"}}));
    EXPECT_EQ(replyFor(ops::Invalid("bad")).data, (json{{"code", "invalid"}}));
    EXPECT_EQ(replyFor(ops::Conflict("taken")).data, (json{{"code", "conflict"}}));
    reply = replyFor(ops::NeedsConfirmation("encryption_waiver", "accept first"));
    EXPECT_EQ(reply.data, (json{{"code", "encryption_waiver"}}));
    EXPECT_EQ(reply.message, "accept first");

    // Faults are not refusals: message only, no data (Response omits an empty data).
    reply = replyFor(std::runtime_error("boom"));
    EXPECT_EQ(reply.message, "boom");
    EXPECT_TRUE(reply.data.empty());
    try {
        throw 7;
    } catch (...) {
        EXPECT_EQ(protocols::ws::core::describeCurrentError().message, "Unknown error");
    }
}

TEST(WsErrorCodes, AdminGatesRefuseWithDenied) {
    const auto s = sessionFor(powerlessUser());
    EXPECT_THROW((void)protocols::ws::handler::Stats::dashboardOverview(json::object(), s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::dashboardSeverity(s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::systemHealth(s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::systemTrends(json::object(), s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Settings::get(s), ops::Denied);
}

// #184: pricing.* reads explicit override_id / notification_id, refuses a bare `id` as "invalid" naming the field,
// and a missing field is "invalid" too (it used to escape as an untyped json out_of_range). DB-free: the refusal
// fires before any lookup.
TEST(WsPricingPayloads, BareOrMissingIdIsRefusedAsInvalidNamingTheExplicitField) {
    using protocols::ws::handler::Pricing;
    auto admin = powerlessUser();
    {
        auto next = *admin->state();
        next.roles.admin = std::make_shared<rbac::role::Admin>(rbac::role::Admin::SuperAdmin());
        admin->replaceDetachedState(std::move(next));
    }
    ASSERT_TRUE(admin->isSuperAdmin());
    const auto s = sessionFor(admin);

    using Handler = json (*)(const json&, const std::shared_ptr<protocols::ws::Session>&);
    const auto refusal = [&](const Handler handler, const json& payload) -> std::string {
        try {
            (void)handler(payload, s);
        } catch (const ops::Invalid& e) {
            EXPECT_EQ(replyFor(e).data, (json{{"code", "invalid"}}));
            return e.what();
        } catch (const std::exception& e) {
            ADD_FAILURE() << "expected ops::Invalid, got: " << e.what();
            return {};
        }
        ADD_FAILURE() << "payload was accepted: " << payload.dump();
        return {};
    };

    for (const auto& [handler, field] : {std::pair<Handler, std::string>{&Pricing::overrideApprove, "override_id"},
                                         std::pair<Handler, std::string>{&Pricing::overrideDeny, "override_id"},
                                         std::pair<Handler, std::string>{&Pricing::notificationsAck, "notification_id"}}) {
        const auto bare = refusal(handler, json{{"id", 7}, {"vault_id", 1}});
        EXPECT_NE(bare.find("bare 'id'"), std::string::npos) << bare;
        EXPECT_NE(bare.find(field), std::string::npos) << bare;
        // Even next to the explicit field, so a stray id can't be silently ignored.
        EXPECT_NE(refusal(handler, json{{field, 7}, {"id", 7}}).find(field), std::string::npos);
        EXPECT_NE(refusal(handler, json{{"vault_id", 1}}).find(field), std::string::npos);
        EXPECT_NE(refusal(handler, json{{field, "7"}}).find(field), std::string::npos);
    }
}

// #165: s3.gateway.* never guesses what a bare `id` means (credential, role override or permission). The refusal is
// typed "invalid" and names the explicit field the command takes; it fires before any DB or RBAC lookup.
TEST(WsS3GatewayPayloads, BareIdIsRefusedAsInvalidNamingTheExplicitField) {
    using protocols::ws::handler::S3Gateway;
    const auto s = sessionFor(powerlessUser());

    const auto messageFor = [](auto&& call) -> std::string {
        try {
            (void)call();
        } catch (const ops::Invalid& e) {
            EXPECT_EQ(replyFor(e).data, (json{{"code", "invalid"}}));
            return e.what();
        } catch (const std::exception& e) {
            ADD_FAILURE() << "expected ops::Invalid, got: " << e.what();
            return {};
        }
        ADD_FAILURE() << "a bare id was accepted";
        return {};
    };
    const auto names = [](const std::string& message, const std::string& field) {
        return message.find("bare 'id'") != std::string::npos && message.find(field) != std::string::npos;
    };

    // The credential-scoped commands: a bare id used to be read as the credential id.
    using Handler = json (*)(const json&, const std::shared_ptr<protocols::ws::Session>&);
    for (const Handler handler : {&S3Gateway::credentialsScopeUpdate,
                                  &S3Gateway::credentialsUpstreamSet,
                                  &S3Gateway::credentialsDefaultRoleGet,
                                  &S3Gateway::credentialsDefaultRoleSet,
                                  &S3Gateway::credentialsDefaultRoleClear,
                                  &S3Gateway::credentialsSelectedVaultsList,
                                  &S3Gateway::credentialsSelectedVaultsReplace,
                                  &S3Gateway::credentialsSelectedVaultsAdd,
                                  &S3Gateway::credentialsSelectedVaultsRemove,
                                  &S3Gateway::credentialsDefaultRoleOverridesList,
                                  &S3Gateway::credentialsRolesList,
                                  &S3Gateway::credentialsRolesAssign,
                                  &S3Gateway::credentialsRolesRevoke,
                                  &S3Gateway::credentialsRoleOverridesList}) {
        EXPECT_TRUE(names(messageFor([&] { return handler(json{{"id", 7}, {"vault_id", 1}}, s); }), "credential_id"));
    }

    // Override add: a bare id used to be the permission id, even next to an explicit credential_id.
    for (const Handler handler : {&S3Gateway::credentialsDefaultRoleOverridesAdd,
                                  &S3Gateway::credentialsRoleOverridesAdd}) {
        const auto message = messageFor([&] {
            return handler(json{{"credential_id", 3}, {"vault_id", 1}, {"id", 9}, {"effect", "deny"}, {"glob_path", "/x/**"}}, s);
        });
        EXPECT_TRUE(names(message, "permission_id")) << message;
    }

    // Override remove: a bare id used to be both the credential and the override.
    for (const Handler handler : {&S3Gateway::credentialsDefaultRoleOverridesRemove,
                                  &S3Gateway::credentialsRoleOverridesRemove}) {
        EXPECT_TRUE(names(messageFor([&] { return handler(json{{"id", 7}, {"vault_id", 1}}, s); }), "override_id"));
        EXPECT_TRUE(names(messageFor([&] { return handler(json{{"credential_id", 3}, {"vault_id", 1}, {"id", 7}}, s); }),
                          "override_id"));
    }

    EXPECT_TRUE(names(messageFor([&] { return S3Gateway::credentialsRevoke(json{{"id", 7}}, s); }), "access_key"));

    // Upstream profiles: a bare id is never read as the profile.
    for (const Handler handler : {&S3Gateway::upstreamProfilesUpdate, &S3Gateway::upstreamProfilesDelete})
        EXPECT_TRUE(names(messageFor([&] { return handler(json{{"id", 7}}, s); }), "profile_id"));
    EXPECT_TRUE(names(messageFor([&] { return S3Gateway::upstreamProfilesCreate(json{{"id", 7}, {"name", "vl-b2"}}, s); }),
                      "name"));
}

class DashboardSeverityTest : public vh::test::db::Suite {
protected:
    // runtime::Deps only: no fs::Filesystem.
    static void SetUpTestSuite() {
        if (setUpDbSuite("test_ws_console_contract", {.runtime = false})) vh::runtime::Deps::init();
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }
};

// #146: the nav badge needs the overview's severity, not its 85 KB of cards.
TEST_F(DashboardSeverityTest, SeverityMatchesTheOverviewSummaryWithoutTheCards) {
    const auto full = stats::model::DashboardOverview::snapshot();
    const auto slim = stats::model::DashboardOverview::severity();
    EXPECT_EQ(slim.overallStatus, full.overallStatus);
    EXPECT_EQ(slim.errorCount, full.errorCount);
    EXPECT_EQ(slim.warningCount, full.warningCount);
    EXPECT_TRUE(slim.sections.empty());

    // The two unattended counts (health findings: design/health/findings.md) are what still asks for a person; until
    // an operator marks a finding they equal the counts.
    EXPECT_EQ(slim.unattendedErrorCount, slim.errorCount);
    EXPECT_EQ(slim.unattendedWarningCount, slim.warningCount);

    const auto payload = stats::model::dashboardSeverityJson(slim);
    EXPECT_EQ(payload.size(), 6u);
    EXPECT_TRUE(payload.at("unattended_error_count").is_number_unsigned());
    EXPECT_TRUE(payload.at("unattended_warning_count").is_number_unsigned());
    EXPECT_TRUE(payload.at("overall_status").is_string());
    EXPECT_TRUE(payload.at("error_count").is_number_unsigned());
    EXPECT_TRUE(payload.at("warning_count").is_number_unsigned());
    EXPECT_TRUE(payload.at("checked_at").is_number_unsigned());
}

// #159: on a live (idle) test database the DB card never reports an unmeasured value as healthy, and the stats
// query's own transaction does not make oldest_tx warn.
TEST_F(DashboardSeverityTest, DbCardTonesNeverFakeHealth) {
    stats::model::DashboardOverviewRequest request;
    request.cards.push_back({.id = "system.db", .variant = "tiles", .size = "2x1"});
    const auto overview = stats::model::DashboardOverview::snapshot(request);
    ASSERT_EQ(overview.cards.size(), 1u);
    const auto& card = overview.cards.front();
    ASSERT_TRUE(card.available);

    bool sawOldestTx = false;
    bool sawSlowQueries = false;
    for (const auto& metric : card.metrics) {
        if (metric.value == "unknown") {
            EXPECT_EQ(metric.tone, "unknown") << metric.key;
        }
        if (metric.key == "oldest_tx") {
            sawOldestTx = true;
            EXPECT_EQ(metric.tone, "healthy") << metric.value;
        }
        if (metric.key == "slow_queries") sawSlowQueries = true;
    }
    EXPECT_TRUE(sawOldestTx);
    EXPECT_TRUE(sawSlowQueries);
}

}
