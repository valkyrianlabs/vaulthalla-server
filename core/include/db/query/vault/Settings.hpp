#pragma once

#include <nlohmann/json_fwd.hpp>

#include <array>
#include <cstdint>
#include <string_view>

// How a vault is set, as its tables have it: every column of them, so that one added later is there without anybody thinking of
// it. For comparing before with after (ops/VaultSettings.hpp says which columns are settings, and in which words).
namespace vh::db::query::vault {

class Settings {
public:
    // One row a vault, or one a bucket (vault_remote).
    static constexpr std::array<std::string_view, 7> kTables{"vault", "s3", "sync", "fsync", "rsync", "vault_recovery_policy",
                                                             "vault_remote"};

    // {"vault": {column: value}, ..., "vault_remote": [{...}, ...]}; a table without a row for it is {}, but
    // vault_recovery_policy has its defaults then. Empty when there is no such vault.
    [[nodiscard]] static nlohmann::json all(uint32_t vaultId);
};

}
