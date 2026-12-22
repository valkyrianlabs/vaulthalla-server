#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace vh::db::query::aws {

// aws_authorities (migration 201). The caller seals and unseals the private key (aws/Authority.cpp).
struct Authority {
    struct Row {
        std::string state;   // "active" | "next"
        std::string common_name, certificate_pem, fingerprint;
        std::int64_t not_before{}, not_after{};   // unix seconds
        std::vector<std::uint8_t> encrypted_private_key, private_key_iv;
        unsigned int master_version{1};
    };

    [[nodiscard]] static std::optional<Row> find(const std::string& state);
    // False when the state is already taken (another process or thread was first).
    static bool insert(const Row& row);
    // Deletes the active row and makes the next one active, in one transaction. False without a next row.
    static bool promote();
    static bool remove(const std::string& state);
};

}
