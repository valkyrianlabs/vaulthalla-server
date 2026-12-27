#pragma once

#include "sync/model/Policy.hpp"
#include "db/Fwd.hpp"
#include "sync/model/Action.hpp"
#include "storage/s3/Controller.hpp"
#include "fs/Fwd.hpp"
#include "sync/Fwd.hpp"

#include <string>
#include <optional>
#include <chrono>
#include <nlohmann/json_fwd.hpp>
#include <memory>

namespace vh::sync::model {

enum class S3BudgetPreset {
    Conservative,
    Balanced,
    Bulk,
    Unlimited
};

[[nodiscard]] vh::storage::s3::S3RequestBudget s3RequestBudgetForPreset(S3BudgetPreset preset);
[[nodiscard]] S3BudgetPreset s3BudgetPresetFromString(const std::string& str);
[[nodiscard]] std::string to_string(S3BudgetPreset preset);
[[nodiscard]] bool s3BudgetIsUnlimited(const vh::storage::s3::S3RequestBudget& budget);
[[nodiscard]] std::string s3BudgetPresetName(const vh::storage::s3::S3RequestBudget& budget);
[[nodiscard]] std::optional<std::chrono::seconds> remoteIndexAgeFromString(const std::string& str);

struct RemotePolicy final : public Policy {
    // Hybrid: its top-level entries may be stored in the cloud only (vault/LocalSpace.hpp). Mirror was once a second one, "sync",
    // which did the same: that name is still read everywhere, and never written.
    enum class Strategy { Cache, Mirror, Hybrid };

    enum class ConflictPolicy {
        KeepLocal,
        KeepRemote,
        Auto,        // the latest change wins, whichever side made it; its old name is keep_newest
        Ask
    };

    Strategy strategy{Strategy::Cache};
    // Which side wins when both changed since the last sync; keep_local also puts back what only the bucket changed. For
    // buckets whose files have readable names: in an encrypted one this server decides (Planner, .claude/context/bucket-rule.md).
    ConflictPolicy conflict_policy{ConflictPolicy::Auto};
    // How often such a bucket is listed: nullopt by its size (Cloud::listingDue), 0 never by itself.
    std::optional<std::chrono::seconds> list_every{};
    bool tell_unsent{false};   // rsync.tell_unsent; the pass that has said it clears it
    vh::storage::s3::S3RequestBudget s3_request_budget{};
    std::optional<std::chrono::seconds> max_remote_index_age{std::chrono::hours(24)};

    RemotePolicy();
    ~RemotePolicy() override = default;
    explicit RemotePolicy(pqxx::row_ref row);

    void rehash_config() override;
    [[nodiscard]] bool resolve_conflict(const std::shared_ptr<Conflict>& conflict) const override;

    // Whether this server alone may write to the bucket: no other one can join the vault (vh vault join).
    [[nodiscard]] static bool soleWriter(Strategy strategy) { return strategy == Strategy::Hybrid; }
    [[nodiscard]] bool soleWriter() const { return soleWriter(strategy); }

    [[nodiscard]] std::optional<ActionType> decideForBoth(const std::shared_ptr<fs::model::File>& L, const std::shared_ptr<fs::model::File>& R) const;
};

void to_json(nlohmann::json& j, const RemotePolicy& s);
void from_json(const nlohmann::json& j, RemotePolicy& s);

std::string to_string(const RemotePolicy::Strategy& s);
std::string to_string(const RemotePolicy::ConflictPolicy& cp);

RemotePolicy::Strategy strategyFromString(const std::string& str);
RemotePolicy::ConflictPolicy rsConflictPolicyFromString(const std::string& str);

std::string to_string(const std::shared_ptr<RemotePolicy>& sync);

}
