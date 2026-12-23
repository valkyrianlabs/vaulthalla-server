#pragma once

#include <pqxx/transaction>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <unordered_map>
#include <vector>

namespace vh::db::query::fs {

// What stays on this server's disk (migration 205; design/storage/several-buckets.md §5): the pins, when files were last
// used, and a vault's limit. Trusted primitives: ops::fs::local and ops::vaults check and audit.
class LocalSpace {
public:
    struct Pin {
        uint32_t entry_id{};
        std::filesystem::path path;   // in the vault, as it is now
        bool keep{true};
    };
    [[nodiscard]] static std::vector<Pin> pins(uint32_t vaultId);
    // False: the entry is gone.
    [[nodiscard]] static bool setPin(uint32_t vaultId, uint32_t entryId, bool keep);
    static void clearPin(uint32_t entryId);
    // An editor saves by renaming a new file over the old one: the new one takes the old one's setting unless it has one.
    static void passPin(pqxx::work& txn, uint32_t fromEntry, uint32_t toEntry);

    // Keeps the later time.
    static void noteUse(uint32_t fileId, std::time_t at);
    [[nodiscard]] static std::unordered_map<uint32_t, std::time_t> lastUses(uint32_t vaultId);

    [[nodiscard]] static std::optional<uint64_t> limit(uint32_t vaultId);
    // Forgets what was measured under the old one.
    static void setLimit(uint32_t vaultId, std::optional<uint64_t> bytes);
    // `stays` null: the limit is met.
    static void recordMeasured(uint32_t vaultId, uint64_t bytes, std::time_t at, const nlohmann::json& stays);
    struct Measured {
        uint64_t bytes{};
        std::time_t at{};
        nlohmann::json stays;   // null, or {reason: {files, bytes}} when the limit wasn't met
    };
    // The last check since the limit was set.
    [[nodiscard]] static std::optional<Measured> measured(uint32_t vaultId);

    // The vaults whose last check found more on disk than their limit, with nothing left that may be freed.
    struct Unmet {
        uint32_t vault_id{};
        uint64_t limit{}, bytes{};
        nlohmann::json stays;   // {reason: {files, bytes}}
    };
    [[nodiscard]] static std::vector<Unmet> unmet();
};

}
