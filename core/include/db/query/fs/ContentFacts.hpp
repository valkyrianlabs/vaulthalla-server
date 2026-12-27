#pragma once

#include "fs/Fwd.hpp"
#include "vault/Facts.hpp"

#include <pqxx/transaction>

#include <cstdint>
#include <ctime>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace vh::db::query::fs {

// content_facts (migration 210; vault/Facts.hpp says what they are): by generation, so files, trash rows and versions find
// them by what they are sealed with, whoever moved or copied the row.
class ContentFacts {
public:
    // In the transaction that writes the file's row. Nothing for content nobody here sealed.
    static void put(pqxx::work& txn, const vh::fs::model::File& file);
    static void put(pqxx::work& txn, uint32_t vaultId, const vh::vault::facts::Facts& facts);

    struct Known {
        std::optional<vh::vault::facts::Fingerprint> fingerprint{};
        std::optional<std::time_t> modified_at{};
    };
    [[nodiscard]] static std::map<std::string, Known> of(uint32_t vaultId, const std::vector<std::string>& generations);

    // Of generations nothing here holds any more. How many went.
    static uint64_t sweep();
};

// What is there under a name, and what this server still has of what was there before.
class Earlier {
public:
    struct Content {
        std::string generation;
        unsigned int key_version{};
        uint64_t size_bytes{};
        std::time_t since{};                // that content was stored then
        bool in_trash{false};               // else an earlier version
        int64_t id{};                       // the trash row's or the version's
    };
    // The newest first, at most `limit`. By the file that is there now, or by the path when none is.
    [[nodiscard]] static std::vector<Content> at(uint32_t vaultId, const std::string& path, std::optional<uint32_t> fileId,
                                                 std::size_t limit);
};

}
