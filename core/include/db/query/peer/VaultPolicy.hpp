#pragma once

#include "rbac/Fwd.hpp"

#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <vector>
#include <nlohmann/json_fwd.hpp>

// A linked server's vault roles on this server (migration 162): its per-link default (peer_vault_policy) and what
// rbac::resolver::PeerVault reads to decide its role on one vault. Trusted primitives: callers (ops::peer_policy,
// the resolver) authorize. Per-vault assignments are vault_role_assignments rows with subject_type 'peer', written
// through db::query::rbac::role::vault::Assignments like a user's or a group's.
namespace vh::db::query::peer {

struct LinkDefault {
    uint32_t peer_id{};
    std::shared_ptr<vh::rbac::role::Vault> role{};  // null: no default role
    std::optional<uint32_t> set_by{};
    std::optional<std::time_t> set_at{};             // nullopt: never set
};

// What decides a linked server's role on one vault, read in one snapshot.
struct PeerStanding {
    bool exists{false};
    bool live{false};                                      // linked: not revoked
    std::shared_ptr<vh::rbac::role::Vault> vault_role{};   // its assignment on the vault (with assignment info)
    std::shared_ptr<vh::rbac::role::Vault> link_default{}; // the link's default role
    bool mirrored_from_here{false};  // this server is the vault's core, mirrored with this linked server
    bool vault_live{false};          // the vault exists and is not deleted
};

struct AccountGrant {
    bool linked{false};     // an approval or revocation was recorded for this account number
    std::time_t account_created{};   // of the account it was recorded for; a later one of this number has no role
    std::shared_ptr<vh::rbac::role::Vault> role{};
};

struct BorrowedAssignment {
    uint32_t vault_id{};
    uint32_t peer_id{};
    uint32_t account_id{};
    std::time_t account_created{};
    std::shared_ptr<const vh::rbac::role::Vault> role{};
};

class VaultPolicy {
public:
    // The link's default (never set: no role, no set_by, no set_at).
    [[nodiscard]] static LinkDefault get(uint32_t peerId);
    // Sets (roleId) or clears (nullopt) the link's default, by `setBy`.
    static void set(uint32_t peerId, std::optional<uint32_t> roleId, uint32_t setBy);
    // Links whose default is this vault role (a role in use can't be deleted).
    [[nodiscard]] static uint32_t countForRole(uint32_t roleId);

    [[nodiscard]] static PeerStanding standing(uint32_t peerId, uint32_t vaultId);
    [[nodiscard]] static AccountGrant accountGrant(uint32_t peerId, uint32_t vaultId, uint32_t accountId,
                                                   std::time_t accountCreated);
    [[nodiscard]] static bool setAccountGrant(uint32_t peerId, uint32_t vaultId, uint32_t accountId,
                                              std::time_t accountCreated, std::optional<uint32_t> roleId,
                                              uint32_t approvedBy);
    [[nodiscard]] static nlohmann::json exportAccountGrants(uint32_t peerId, uint32_t vaultId,
                                                            uint64_t knownRevision, uint32_t afterAccount);
    static void importAccountGrants(uint32_t peerId, uint32_t vaultId, const nlohmann::json&);
    [[nodiscard]] static uint64_t borrowedRevision(uint32_t peerId, uint32_t vaultId);
    [[nodiscard]] static std::vector<BorrowedAssignment> borrowedAssignments();
    [[nodiscard]] static std::vector<uint32_t> vaultsGrantingRole(uint32_t roleId);
};

}
