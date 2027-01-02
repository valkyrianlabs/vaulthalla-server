// What health and its events say, in words a person can act on: vaults by their names, settings by what
// changed.

#include "config/Config.hpp"
#include "ops/Config.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/OperationStats.hpp"
#include "stats/model/RetentionStats.hpp"
#include "stats/model/StorageBackendStats.hpp"
#include "stats/model/SystemHealth.hpp"
#include "storage/BucketAhead.hpp"
#include "sync/Outside.hpp"
#include "vault/LocalSpaceMover.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <string>
#include <vector>

namespace vh::test_health_wording {

namespace sm = vh::stats::model;

const sm::VaultNames kNames{{4, "photos"}, {5, "films"}, {6, "music"}};

// The one finding on the card, checked to have a name on each of its subjects.
std::string only(const sm::DashboardCardSummary& card, const std::vector<std::string>& names) {
    const auto& issues = card.errors.empty() ? card.warnings : card.errors;
    EXPECT_EQ(issues.size(), 1u);
    if (issues.empty()) return {};
    std::vector<std::string> told;
    for (const auto& s : issues.front().why.subjects) told.push_back(s.name.value_or("-"));
    EXPECT_EQ(told, names) << issues.front().code;
    return issues.front().message;
}

TEST(HealthWording, BucketFindingsNameTheVaults) {
    sm::DashboardCardSummary stopped;
    sm::addBucketFindings(stopped, {4, 5, 6, 7}, {}, {}, {}, kNames);
    EXPECT_TRUE(only(stopped, {"photos", "films", "music", "-"}).starts_with(
        "The buckets of vaults \"photos\", \"films\", \"music\" and 7 aren't the ones they knew"));
    sm::DashboardCardSummary held;
    sm::addBucketFindings(held, {}, {{.vault_id = 4, .files = 2}}, {}, {}, kNames);
    EXPECT_NE(only(held, {"photos"}).find("2 in vault \"photos\""), std::string::npos);
    sm::DashboardCardSummary unsent;
    sm::addBucketFindings(unsent, {}, {}, {{.vault_id = 5, .files = 2}}, {}, kNames);
    EXPECT_NE(only(unsent, {"films"}).find("vault \"films\": 2 ("), std::string::npos);
    sm::DashboardCardSummary joined;
    sm::addBucketFindings(joined, {}, {}, {}, {4, 6}, kNames);
    EXPECT_TRUE(only(joined, {"photos", "music"}).starts_with("Another server joined vaults \"photos\" and \"music\"."));
}

// A vault came with a name of its own; where another one has it too, the finding says whose it is.
TEST(HealthWording, AVaultWhoseNameIsSomebodyElsesTooIsToldWithItsOwner) {
    const sm::VaultNames names{{4, "photos (ann's)"}, {7, "photos (bob's)"}};
    sm::DashboardCardSummary failing;
    sm::addSyncFailingFinding(failing, {{.vault_id = 7, .error = "boom", .vault_name = "photos"}}, names);
    EXPECT_NE(only(failing, {"photos (bob's)"}).find("\"photos (bob's)\""), std::string::npos);
    sm::DashboardCardSummary stalling;
    sm::addSyncStallingFinding(stalling, {{.vault_id = 4, .vault_name = "photos", .reason = "request limit"}}, names);
    EXPECT_NE(only(stalling, {"photos (ann's)"}).find("\"photos (ann's)\""), std::string::npos);

    sm::OperationStats operations;
    operations.stalledOperations = 1;
    auto& move = operations.stalledNow.emplace_back();
    move.source = "operation";
    move.id = "9";
    move.operation = "move";
    move.vaultName = "photos";
    move.vaultId = 7;
    sm::DashboardCardSummary stuck;
    sm::addOperationFindings(stuck, operations, names);
    ASSERT_EQ(stuck.errors.size(), 1u);
    EXPECT_EQ(stuck.errors.front().why.subjects.at(0).detail, "in vault \"photos (bob's)\"");

    sm::SystemHealth health;
    health.vaultNames = names;
    auto& paused = health.vaultsRemoteUnavailable.emplace_back();
    paused.vaultId = 7;
    paused.vaultName = "photos";
    paused.paused = true;
    std::string subject, message;
    for (const auto& c : sm::systemHealthConcerns(health))
        for (const auto& s : c.why.subjects)
            if (s.kind == "vault") subject = s.name.value_or("-"), message = c.message;
    EXPECT_EQ(subject, "photos (bob's)");
    EXPECT_NE(message.find("photos (bob's)"), std::string::npos) << message;
}

TEST(HealthWording, AManagedStorageProblemNamesItsVault) {
    sm::SystemHealth health;
    health.cloudStorage.push_back({.code = "ended", .severity = "warning", .vault_id = 4, .detail = "Its storage ended.", .vault_name = "photos"});
    std::string named;
    for (const auto& c : sm::systemHealthConcerns(health))
        if (c.code == "system.health.managed_storage") named = c.why.subjects.at(0).name.value_or("-");
    EXPECT_EQ(named, "photos");
}

TEST(HealthWording, EveryOtherStorageFindingNamesTheVaults) {
    sm::DashboardCardSummary ahead;
    sm::addBucketAheadFinding(ahead, {{.vault_id = 4, .seen = "x"}}, kNames);
    EXPECT_TRUE(only(ahead, {"photos"}).starts_with("The bucket of vault \"photos\" holds a newer state"));
    sm::DashboardCardSummary limit;
    sm::addLocalLimitFinding(limit, {{.vault_id = 4, .limit = 1000, .bytes = 2000, .stays = {}}}, kNames);
    EXPECT_NE(only(limit, {"photos"}).find("vault \"photos\" has 2 kB"), std::string::npos);
    EXPECT_EQ(limit.warnings.front().why.evidence.front().label, "Vault \"photos\" on this disk");
    sm::DashboardCardSummary lost;
    sm::addFilesLostFinding(lost, {{.vault_id = 5, .path = "/a", .size_bytes = 1000}}, kNames);
    EXPECT_NE(only(lost, {"films"}).find("of vault \"films\""), std::string::npos);
    sm::DashboardCardSummary stays;
    sm::addCloudStaysFinding(stays, {{.vault_id = 6, .stays = {{vault::local_space::Why::NotUploaded, {.files = 1, .bytes = 10}}}}}, kNames);
    EXPECT_NE(only(stays, {"music"}).find("Vault \"music\": 1 file"), std::string::npos);
    sm::DashboardCardSummary changed;
    sm::addOutsideChangesFinding(changed, {{.id = 1, .vault_id = 4, .files = 30, .open = 30}}, kNames);
    EXPECT_NE(only(changed, {"photos"}).find("of the vault \"photos\" were changed"), std::string::npos);
    sm::DashboardCardSummary behind;
    sm::addOpaqueCopyBehindFinding(behind, {{.link_id = 7, .vault_id = 4, .state = "behind"}}, kNames);
    EXPECT_TRUE(only(behind, {"photos"}).starts_with("The opaque copy of vault \"photos\" (link 7)"));
    sm::DashboardCardSummary removed;
    sm::addOpaqueCopyRemovedFinding(removed, {{.id = 7, .vault_id = 4}}, kNames);
    EXPECT_TRUE(only(removed, {"photos"}).starts_with("The opaque copy of vault \"photos\" (link 7"));
    sm::DashboardCardSummary broken;
    sm::StorageBackendStats stats;
    stats.vaults.resize(1);
    stats.vaults[0].vaultId = 4;
    stats.vaults[0].vaultName = "photos";
    stats.vaults[0].backendStatus = "error";
    stats.vaults[0].statusReason = "no_bucket";
    stats.errorVaultCount = 1;
    sm::addVaultBackendFindings(broken, stats);
    EXPECT_NE(only(broken, {"photos"}).find("vault \"photos\": it has no bucket"), std::string::npos);
}

TEST(HealthWording, AChangedSettingSaysFromWhatToWhat) {
    const config::Config was;
    auto now = was;
    now.device_server.remote = !was.device_server.remote;
    auto told = ops::config::changesInWords(was, now);
    ASSERT_EQ(told.size(), 1u);
    EXPECT_EQ(told.front().settings, "device_server.remote");
    EXPECT_EQ(told.front().text, "device_server.remote from off to on");

    now.device_server.port = 40000;
    now.device_server.advertise.hostnames = {"nas.home", "nas.lan"};
    now.device_server.advertise.public_ = {{.host = "example.org", .port = 443, .kind = "wan"}};
    now.sharing.enable_anonymous = false;
    now.s3_gateway.port = 39001;
    told = ops::config::changesInWords(was, now);
    ASSERT_EQ(told.size(), 3u) << "one for each section";
    EXPECT_EQ(told[0].text, "s3_gateway.port from 39000 to 39001");
    EXPECT_EQ(told[2].text, "sharing.enable_anonymous from on to off");
    EXPECT_TRUE(told[1].text.starts_with("device_server: ")) << told[1].text;
    for (const auto* part : {"port from 36972 to 40000", "remote from off to on", "advertise.hostnames from none to nas.home + nas.lan",
                             "host example.org", "port 443"})
        EXPECT_NE(told[1].text.find(part), std::string::npos) << part << "\n" << told[1].text;
    for (const auto& t : told) EXPECT_EQ(t.text.find_first_of("{}[]"), std::string::npos) << t.text;
    EXPECT_TRUE(ops::config::changesInWords(was, was).empty());
}

// The cache is cleaned every quarter of an hour: between two rounds it is above its limit as a matter of course.
TEST(RetentionWording, ACacheAboveItsLimitSinceTheLastRoundIsNotLate) {
    sm::RetentionStats stats;
    stats.syncEventRetentionDays = stats.auditLogRetentionDays = stats.cacheExpiryDays = 30;
    stats.syncEventMaxEntries = 10000;
    stats.cacheMaxSizeBytes = 1000;
    stats.cacheBytesTotal = 1200;
    stats.cacheEvictionCandidates = 7;
    stats.cacheBytesSettled = 900;
    stats.finalize();
    EXPECT_EQ(stats.cleanupStatus, "healthy");
    stats.cacheBytesSettled = 1100;
    stats.finalize();
    EXPECT_EQ(stats.cleanupStatus, "overdue") << "what was there before the last rounds doesn't fit: they didn't run";
}

}
