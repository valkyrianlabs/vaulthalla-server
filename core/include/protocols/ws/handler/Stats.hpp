#pragma once

#include "nlohmann/json_fwd.hpp"
#include "protocols/ws/Fwd.hpp"
#include <memory>

namespace vh::protocols::ws::handler {

using json = nlohmann::json;

struct Stats {
    static json vault(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultSync(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultSyncRuns(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultActivity(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultShares(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultRecovery(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultOperations(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultStorage(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultRetention(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultTrends(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultSecurity(const json& payload, const std::shared_ptr<Session>& session);
    static json dashboardOverview(const json& payload, const std::shared_ptr<Session>& session);
    // The overview's severity only (nav badge): {stats: {overall_status, error_count, warning_count, checked_at}}.
    static json dashboardSeverity(const std::shared_ptr<Session>& session);
    static json systemHealth(const std::shared_ptr<Session>& session);
    static json systemThreadPools(const std::shared_ptr<Session>& session);
    static json systemFuse(const std::shared_ptr<Session>& session);
    static json systemDb(const std::shared_ptr<Session>& session);
    static json systemOperations(const std::shared_ptr<Session>& session);
    static json systemConnections(const std::shared_ptr<Session>& session);
    static json systemStorage(const std::shared_ptr<Session>& session);
    static json systemRetention(const std::shared_ptr<Session>& session);
    static json systemTrends(const json& payload, const std::shared_ptr<Session>& session);
    static json pricingBudget(const json& payload, const std::shared_ptr<Session>& session);
    static json vaultPricing(const json& payload, const std::shared_ptr<Session>& session);
    static json systemPricing(const std::shared_ptr<Session>& session);
    static json fsCache(const std::shared_ptr<Session>& session);
    static json httpCache(const std::shared_ptr<Session>& session);
};

}
