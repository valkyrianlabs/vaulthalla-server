#pragma once

#include <pqxx/transaction>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace vh::db::query::fs {

// What stays on this server's disk (migrations 205 and 211; design/storage/several-buckets.md §5): the settings of files and
// folders, where a hybrid vault's top-level entries are stored (.claude/context/hybrid-vaults.md), when files were last used, a
// vault's limit, and the files that are nowhere any more. Trusted primitives: ops::fs::local and ops::vaults check and audit.
class LocalSpace {
public:
    enum class Setting {
        Vault,   // a cache vault: it may be freed; set below a folder that is kept
        Keep,    // a cache vault: "Keep on server"; a hybrid one: stored on disk
        Cloud    // a hybrid vault: stored in the cloud only
    };
    // Somebody agreed that files go though their only other copies are archived.
    struct ArchivedOk {
        std::time_t at{};
        std::string by{};   // the account's name; empty: it is gone
    };
    struct Pin {
        uint32_t entry_id{};
        std::filesystem::path path;   // in the vault, as it is now
        Setting setting{Setting::Keep};
        std::optional<ArchivedOk> archived_ok{};   // Cloud only
    };
    // Those that mean something in the vault: of a hybrid one its root's and its top-level entries', of others none in Cloud.
    [[nodiscard]] static std::vector<Pin> pins(uint32_t vaultId);
    // False: the entry is gone. `archivedOkBy`: this account agrees now; none leaves nothing of what was agreed before.
    [[nodiscard]] static bool setPin(uint32_t vaultId, uint32_t entryId, Setting setting,
                                     std::optional<uint32_t> archivedOkBy = std::nullopt);
    static void clearPin(uint32_t entryId);

    // Hybrid vaults. What new top-level entries start with is the root's setting. Changing it changes no entry that is there:
    // those without a setting of their own get what held for them.
    static void setDefault(uint32_t vaultId, Setting setting, std::optional<uint32_t> archivedOkBy = std::nullopt);
    // An entry is about to move within its vault, and has moved, in the same transaction: what comes to the top level stays
    // stored as it was, and what goes below another entry is stored as that one is. nullopt: the vault isn't hybrid.
    struct Moving {
        bool top{};
        Setting setting{Setting::Vault};
        std::optional<int64_t> archived_ok_at{};
        std::optional<uint32_t> archived_ok_by{};
    };
    [[nodiscard]] static std::optional<Moving> beforeMove(pqxx::work& txn, uint32_t vaultId, uint32_t entryId);
    // `replaced`: it took a file's place, and that one's setting (passPin).
    static void afterMove(pqxx::work& txn, uint32_t entryId, const Moving& was, bool replaced);
    // The vault becomes hybrid: these are its settings, and no others, nor a limit. `inCloud`: entry ids; the rest is on disk.
    static void becomeHybrid(pqxx::work& txn, uint32_t vaultId, const std::vector<uint32_t>& inCloud,
                             std::optional<uint32_t> archivedOkBy);
    // It stops being one: `kept` (it becomes a cache) keeps on this server what was stored on its disk.
    static void leaveHybrid(pqxx::work& txn, uint32_t vaultId, bool kept);
    // The live hybrid vaults that store something in the cloud.
    [[nodiscard]] static std::vector<uint32_t> vaultsWithCloud();
    // The vault has no bucket any more: nothing is stored in the cloud, and a bucket it gets later starts without. What was
    // recorded as lost is about that bucket too.
    static void dropCloud(pqxx::work& txn, uint32_t vaultId);
    // An editor saves by renaming a new file over the old one: the new one takes the old one's setting unless it has one.
    static void passPin(pqxx::work& txn, uint32_t fromEntry, uint32_t toEntry);

    // Keeps the later time.
    static void noteUse(uint32_t fileId, std::time_t at);
    static void noteFetched(uint32_t fileId, std::time_t at);   // a use too
    [[nodiscard]] static std::unordered_map<uint32_t, std::time_t> lastUses(uint32_t vaultId);
    struct Use {
        std::time_t last{};
        std::optional<std::time_t> fetched{};
    };
    [[nodiscard]] static std::optional<Use> useOf(uint32_t fileId);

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

    // Files with content that are neither on this disk nor, as this server knows them, in a bucket (table file_lost).
    enum class Lost {
        Missing,   // no bucket has an object
        Changed    // the bucket has another one in its place
    };
    // `whole`: these are all of the vault's, and what was recorded besides is found again. One that was known keeps its date.
    static void recordLost(uint32_t vaultId, const std::unordered_map<uint32_t, Lost>& files, bool whole);
    struct LostFile {
        uint32_t vault_id{}, file_id{};
        std::filesystem::path path;
        uint64_t size_bytes{};
        Lost what{};
        std::time_t since{};
    };
    // Without a vault: of all of them.
    [[nodiscard]] static std::vector<LostFile> lost(std::optional<uint32_t> vaultId = std::nullopt);
};

}
