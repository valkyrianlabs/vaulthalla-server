#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace vh::db::query::fs {

// The storage tiers of a vault's directories (migration 202). Trusted primitives: ops::fs::tier checks and audits.
class DirectoryTier {
public:
    struct Row {
        uint32_t directory_id{};
        std::filesystem::path path;   // in the vault, as it is now
        std::string tier_id;
    };

    [[nodiscard]] static std::vector<Row> list(uint32_t vaultId);
    // False: the directory is gone.
    [[nodiscard]] static bool set(uint32_t directoryId, const std::string& tierId);
    static void clear(uint32_t directoryId);

    // What a reader of list() keeps is good while epoch() is the one it read before asking. Whatever commits a change of
    // the answer (a setting, a directory's rename, move or deletion) calls changed() after the commit.
    [[nodiscard]] static uint64_t epoch() noexcept;
    static void changed() noexcept;
};

}
