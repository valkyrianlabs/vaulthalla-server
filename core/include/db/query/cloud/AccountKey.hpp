#pragma once

#include <array>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// The account recovery key generations this server has seen (cloud_account_key, migration 141) and the policy each
// covered vault applied (cloud_account_policy_vault). Trusted primitives: the MAC (cloud/AccountPin.hpp) is computed
// and checked by the caller; nothing here is secret.
namespace vh::db::query::cloud {

struct AccountKeyRow {
    std::string account_public_id;
    uint32_t generation{};
    std::string fingerprint;  // computed here from the statement, never taken from the cloud
    std::array<uint8_t, 32> x25519_public{};
    std::array<uint8_t, 32> ed25519_public{};
    std::string statement;
    std::array<uint8_t, 64> signature{};
    std::optional<std::array<uint8_t, 64>> previous_signature;
    // initial | rotation | replacement. On a refused row (waiting for a confirmation) it says how the row reaches the
    // pin: rotation when every generation from the pin to it is signed by the one before.
    std::string link;
    std::string state;  // pending | pinned | superseded | refused (a newer generation waiting for a confirmation)
    // user:<id> via cli|device; chain:<previous generation> on a pin reached through a signed rotation before
    // rotations needed a confirmation too.
    std::optional<std::string> confirmed_by;
    std::optional<std::time_t> confirmed_at;
    // The policy floor (on the pinned row): the highest accepted recovery policy, or sequence 0.
    uint32_t policy_sequence{};
    std::optional<std::array<uint8_t, 32>> policy_sha256;
    std::optional<std::string> policy;
    std::optional<std::array<uint8_t, 64>> policy_signature;
    std::time_t stored_at{};
    std::array<uint8_t, 32> mac{};
    // Public recipient keys withdrawn since the accepted policy, as newline-separated base64url. Covered by the pin MAC.
    std::string policy_withdrawals{};
};

struct AccountKeys {
    // The account's rows by generation, or every row (all accounts) when accountPublicId is empty.
    [[nodiscard]] static std::vector<AccountKeyRow> list(const std::string& accountPublicId);
    // Writes the rows in one transaction: each one replaces the row of its (account, generation). `drop` lists
    // generations of the account to delete in the same transaction (a pending key a newer one replaced).
    static void put(const std::vector<AccountKeyRow>& rows, const std::vector<uint32_t>& drop = {});
    // Deletes every row (vh cloud key forget).
    static void clear();
};

struct PolicyVaultRow {
    uint32_t vault_id{};
    std::string account_public_id;
    uint32_t sequence{};
    std::time_t applied_at{};
};

struct PolicyVaults {
    [[nodiscard]] static std::vector<PolicyVaultRow> list();
    static void applied(uint32_t vaultId, const std::string& accountPublicId, uint32_t sequence);
};

// A newer recovery policy that names recipients the accepted one doesn't, waiting for a person's confirmation
// (cloud_account_policy_waiting, migration 180). Untrusted: the caller verifies the signature against the pin on
// every read.
struct PolicyWaitingRow {
    std::string account_public_id;
    uint32_t generation{};  // the pinned generation it was verified against when stored
    uint32_t sequence{};
    std::array<uint8_t, 32> policy_sha256{};
    std::string policy;
    std::array<uint8_t, 64> policy_signature{};
    std::string source;  // where it came from: Vaulthalla Cloud, or a restored manifest root
    std::time_t stored_at{};
};

struct PoliciesWaiting {
    [[nodiscard]] static std::optional<PolicyWaitingRow> get(const std::string& accountPublicId);
    // Replaces the account's row.
    static void put(const PolicyWaitingRow& row);
    static void remove(const std::string& accountPublicId);
    // Deletes every row (vh cloud key forget).
    static void clear();
};

}
