#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>

namespace vh::stats::model { struct OperationStats; }

namespace vh::db::query::stats {

struct OperationStats {
    static std::shared_ptr<::vh::stats::model::OperationStats> snapshot();
    static std::shared_ptr<::vh::stats::model::OperationStats> snapshotForVault(std::uint32_t vaultId);
    // Operations and share uploads that failed, since <= when < until (epoch seconds): a vault's, or the whole server's. How many in
    // each `slot` seconds, by the slot's start (a multiple of `slot`); one without any is left out.
    static std::map<std::uint64_t, std::uint64_t> failedBetween(std::optional<std::uint32_t> vaultId, std::uint64_t since,
                                                                std::uint64_t until, std::uint32_t slot);
};

}
