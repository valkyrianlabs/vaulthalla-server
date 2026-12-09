#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "db/Fwd.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Opaque copies, the database side (migration 186; .claude/context/opaque-mirror.md): the offers and links each server
// keeps of a vault offered as an opaque copy (opaque_link), side core on the server that owns the vault's keys and side
// host on the linked server that holds it as ciphertext only. Trusted primitives: callers (mirror::opaque,
// ops::opaque_mirrors) authorize. Nothing here is a name, a path or key material beyond the vault's display name.
namespace vh::db::query::mirror {

struct OpaqueLink {
    uint32_t id{};
    std::string link_uid{};   // UUID text, the same on both servers
    std::string side{};       // core | host: this server's part in it
    uint32_t peer_id{};
    vh::crypto::id::ObjectUid vault_uid{};
    std::optional<uint32_t> vault_id{};   // core: the vault offered; host: the opaque vault created on accept
    std::string display_name{};
    uint64_t size_bytes{};
    uint32_t retention{};                 // the manifest generations the core asks the host to keep
    bool retention_override{false};       // core: given for this link (else the core's default at the offer)
    std::string owner_node_id{};          // the core's node id (host: from the authenticated peer row)
    std::string owner_key_fingerprint{};  // SHA-256 hex of the core's attestation public key
    // core: offered | linked | ending | ended | declined | cancelled | expired | failed
    // host: pending | linked | ended | removed | declined | cancelled | expired | failed
    // (ending: the owner ended a copy, the host not told yet; ended on the host: the link is over and the ciphertext
    // is kept there, closed, until its operator removes it; removed: the host's copy is gone. Migration 190.)
    std::string state{};
    bool notify{false};                   // the other server has not been told this state yet
    std::optional<std::string> reason{}, detail{};
    std::optional<bool> remove_copy{};          // the owner's choice when it ended the copy (nullopt until then)
    std::optional<std::string> copy_outcome{};  // removed | kept | missing: what became of the host's ciphertext
    std::optional<std::string> purge_copy{};    // core: remove | keep, what the vault's purge does to the copy
    std::optional<uint32_t> started_by{}, decided_by{};
    uint32_t attempts{};
    std::optional<std::string> last_error{};
    std::time_t created_at{}, updated_at{}, expires_at{};
    std::optional<std::time_t> linked_at{}, finished_at{};

    [[nodiscard]] bool finished() const noexcept { return finished_at.has_value(); }
};

// A re-bind asked for on this server, the claimant, and not settled yet (#554, migration 194; mirror/opaque/Rebind.hpp).
struct OpaqueRebind {
    uint32_t id{};
    std::string link_uid{};
    uint32_t peer_id{};                   // the holder
    std::optional<uint32_t> vault_id{};   // the restored vault (NULL once deleted)
    vh::crypto::id::ObjectUid vault_uid{};
    uint32_t copy{};                      // the copy's number on the holder
    std::string display_name{};
    uint64_t size_bytes{};
    uint32_t retention{};
    uint64_t head_generation{};
    std::string head_hash{};
    std::optional<uint64_t> incomplete_through{};
    std::optional<uint32_t> started_by{};
    uint32_t attempts{};
    std::optional<std::string> last_error{};
};

class OpaqueRebinds {
public:
    // In the restored vault's transaction (with the chain seeded).
    static void insert(pqxx::transaction_base& txn, const OpaqueRebind& rebind);
    [[nodiscard]] static std::optional<OpaqueRebind> byUid(const std::string& linkUid);
    [[nodiscard]] static std::vector<OpaqueRebind> all();
    // Whether one is unsettled for the vault (by uid) with that server.
    [[nodiscard]] static bool pending(const vh::crypto::id::ObjectUid& vaultUid, uint32_t peerId);
    // The holder took it: in one transaction the core row `linked` (owner this node and fingerprint) and its publish
    // record (head, head hash, incomplete_through, retention sent, not reconciled), the intent removed;
    // `beforeCommit` runs last inside it. nullopt when it was settled already.
    [[nodiscard]] static std::optional<OpaqueLink> complete(uint32_t id, const std::string& ownNodeId,
                                                            const std::string& ownFingerprint,
                                                            const std::function<void(pqxx::transaction_base&)>& beforeCommit);
    // Not taken: the intent goes. Its vault id (nullopt when it was settled already; an inner nullopt for a vault gone).
    [[nodiscard]] static std::optional<std::optional<uint32_t>> abandon(uint32_t id);
    static void noteAttempt(uint32_t id, const std::string& error);
};

class OpaqueLinks {
public:
    // ops::Conflict when an open offer or link of the vault with that linked server exists on this side already.
    // A row inserted `linked` gets linked_at now.
    [[nodiscard]] static OpaqueLink insert(const OpaqueLink& link);
    [[nodiscard]] static OpaqueLink insert(pqxx::transaction_base& txn, const OpaqueLink& link);
    [[nodiscard]] static std::optional<OpaqueLink> byId(uint32_t id);
    [[nodiscard]] static std::optional<OpaqueLink> byUid(const std::string& linkUid, const std::string& side);
    // Newest first. `side` empty: both; `openOnly`: offered, pending and linked rows.
    [[nodiscard]] static std::vector<OpaqueLink> list(const std::string& side, bool openOnly);
    // Every row of a vault on this side (`vaultId` here), newest first.
    [[nodiscard]] static std::vector<OpaqueLink> forVault(uint32_t vaultId, const std::string& side);
    // The open offer or link of a vault (by uid) with one linked server on this side, if any.
    [[nodiscard]] static std::optional<OpaqueLink> open(const vh::crypto::id::ObjectUid& vaultUid, uint32_t peerId,
                                                        const std::string& side);
    // Whether a vault here has an open offer or link as a core (any linked server).
    [[nodiscard]] static bool anyOpenAsCore(uint32_t vaultId);
    // A vault's core rows that are offered or linked (what deleting it must decide about), oldest first.
    [[nodiscard]] static std::vector<OpaqueLink> copiesOf(uint32_t vaultId);
    // Whether a vault here has a linked core row (its opaque chain is still needed).
    [[nodiscard]] static bool anyLinkedAsCore(uint32_t vaultId);
    // Core rows that are linked, whose vault is live (not pending deletion): what the publisher service publishes to.
    [[nodiscard]] static std::vector<OpaqueLink> publishable();
    // Open rows (either side) whose linked server is unlinked or gone.
    [[nodiscard]] static std::vector<OpaqueLink> openOfUnlinkedPeers();
    // Core rows ended because their host removed the copy (reason host_removed) with no newer copy of the vault linked
    // with that server since: the health finding.
    [[nodiscard]] static std::vector<OpaqueLink> removedByHost();
    // What the vault's purge does to its open core rows (remove | keep; nullopt clears it). Returns how many rows.
    static std::size_t setPurgeCopy(uint32_t vaultId, const std::optional<std::string>& choice);
    // What the offer service looks at: rows not finished, or finished with the other server still to be told.
    [[nodiscard]] static std::vector<OpaqueLink> withWork();

    struct Change {
        std::string to{};
        bool notify{false};
        std::optional<std::string> reason{}, detail{};
        std::optional<uint32_t> decided_by{};
        std::optional<uint32_t> vault_id{};
        std::optional<bool> remove_copy{};
        std::optional<std::string> copy_outcome{};
        // Core: the link stops being published to. Its publish record (opaque_link_publish, opaque_link_object) is
        // deleted in the same transaction, under the row's lock, so a delivery under way writes nothing after it
        // (OpaqueLinkPublish's writes take the row FOR SHARE and write only while it is linked).
        bool drop_publish{false};
    };
    // Compare-and-set from one of `from` to `change.to` (finished_at set for a finished state, linked_at for linked).
    // The row after the change, or nullopt when it was in none of them.
    static std::optional<OpaqueLink> transition(uint32_t id, const std::vector<std::string>& from, const Change& change);
    // The other server was told the row's state `state` (nothing changes when it moved on meanwhile).
    static bool told(uint32_t id, const std::string& state);
    // A failed attempt to tell the other server: counted, its error kept.
    static void noteAttempt(uint32_t id, const std::string& error);
    // The other server can no longer be told (its link was unlinked): queued notices of its rows are dropped.
    static std::size_t dropNotices(uint32_t peerId);
    // Offers not answered by expires_at (offered, pending) become `expired`, the other server to be told.
    static std::vector<OpaqueLink> expire();
    // Claiming a kept copy (#554, mirror/opaque/Recover.hpp), inside the caller's transaction (the one that removes
    // the copy's opaque vault and writes the recovered vault's rows): the host rows naming the opaque vault `vaultId`,
    // locked (FOR UPDATE) so no transition crosses the claim; then its `ended` rows settled as `removed` with
    // `reason`, the copy removed, nobody to tell. Returns the ids settled.
    [[nodiscard]] static std::vector<OpaqueLink> hostRowsLocked(pqxx::transaction_base& txn, uint32_t vaultId);
    static std::vector<uint32_t> settleClaimed(pqxx::transaction_base& txn, uint32_t vaultId, std::string_view reason,
                                               std::optional<uint32_t> decidedBy);
    // Re-binding a kept copy to the server that claimed it (#554, mirror/opaque/Rebind.hpp), inside the holder's
    // transaction: the opaque vault's `ended` host rows settled `removed`, reason `rebound`, the copy kept (it is the
    // claimant's copy now, under a new row). Returns the ids settled.
    static std::vector<uint32_t> settleRebound(pqxx::transaction_base& txn, uint32_t vaultId);
    // Finished rows older than `age` with nothing left to tell. Returns how many went. A host's `ended` row stays: the
    // ciphertext it describes is still here, until its operator removes it.
    static std::size_t sweepFinished(std::chrono::seconds age);
};

}
