#pragma once

#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Event.hpp"
#include "ops/Actor.hpp"
#include "vault/Fwd.hpp"

#include <cstdint>
#include <ctime>
#include <functional>
#include <nlohmann/json_fwd.hpp>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// How a vault and its bucket get on (.claude/context/bucket-rule.md): ws sync.bucket.get and sync.bucket.resend,
// `vh vault sync bucket`. From the server's records: asking makes no request to the provider.
//
// Who: for looking, the vault's View and its sync settings' View, over the whole vault, as an object's name may be anybody's;
// for sending everything again, what changing the vault's sync takes.
namespace vh::ops::bucket_rule {

struct Status {
    uint32_t vault_id{};
    std::string vault_name, bucket;
    bool readable{};                          // its objects have their files' names: the rule and the conflict setting apply
    std::string conflict_policy{};
    db::query::sync::BucketRule::Bucket state;
    std::optional<int64_t> list_every_seconds{};   // as it applies now; 0: only by hand or while events work
    db::query::sync::BucketRule::NotTakenPage not_taken;
    db::query::sync::Event::BucketChanges changes;
    uint64_t conflicts{};                     // open ones
    // Once syncing with the bucket stopped: what sending everything again sends, and the files that were in it alone.
    db::query::sync::BucketRule::Files to_send{}, lost{};
    std::vector<std::pair<std::string, uint64_t>> lost_first{}; // up to kNamed, by path
    bool names_hidden{};
};

using Names = std::function<bool(const vault::model::Vault&)>;   // whether the person may be told a vault's names

inline constexpr uint64_t kNamed = 100;
[[nodiscard]] Status get(const Actor& actor, uint32_t vaultId, uint64_t offset = 0, const Names& names = {});
// Only while the bucket is stopped (Refused, bucket_not_stopped): the vault takes it for a new one and sends every file again.
// `bucket`: the one the person was asked about. Without it, the one `get` tells about: of several, the first that is stopped.
Status resend(const Actor& actor, uint32_t vaultId, const std::optional<std::string>& bucket = std::nullopt, const Names& names = {});

[[nodiscard]] nlohmann::json toJson(const Status& status);

}
