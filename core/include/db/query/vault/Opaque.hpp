#pragma once

#include "db/Fwd.hpp"
#include "vault/opaque/Model.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The rows of opaque vaults (migrations 184, 185). Trusted: callers (vault/opaque/Store.cpp) decide; nothing here authorizes.
namespace vh::db::query::vault {

class Opaque {
public:
    using Record = vh::vault::opaque::Record;
    using Object = vh::vault::opaque::Object;
    using Generation = vh::vault::opaque::Generation;
    using ObjectId = vh::vault::opaque::ObjectId;
    using KeyOwner = vh::vault::opaque::KeyOwner;
    using Retention = vh::vault::opaque::Retention;   // Record::retention.effective is left 0 here: the store computes it

    // The vault row (type opaque, no owner, the given uid and backing alias) and its opaque_vault row, in one
    // transaction. Returns the vault id; nullopt (nothing written) when a vault with that uid exists.
    static std::optional<uint32_t> create(const std::string& displayName, const ObjectId& vaultUid,
                                          const std::string& backingAlias, const KeyOwner& owner,
                                          uint32_t ownerRetention);

    [[nodiscard]] static std::optional<Record> get(uint32_t vaultId);
    // The live opaque vault with that uid; nullopt for none or another kind of vault.
    [[nodiscard]] static std::optional<uint32_t> idByUid(const ObjectId& vaultUid);
    [[nodiscard]] static std::vector<Record> list();

    [[nodiscard]] static std::optional<Object> object(uint32_t vaultId, const ObjectId& id);
    // Every object, by sequence number then id.
    [[nodiscard]] static std::vector<Object> objects(uint32_t vaultId);
    // At most `limit` objects after (seq, id) `after` (nullopt: from the first), in the same order.
    struct After {
        uint64_t seq{};
        ObjectId id{};
    };
    [[nodiscard]] static std::vector<Object> objectsPage(uint32_t vaultId, const std::optional<After>& after,
                                                         uint32_t limit);
    // A staged object (no generation). False when the id is taken (nothing written).
    static bool insertObject(uint32_t vaultId, const Object& object);

    // Every generation, oldest first.
    [[nodiscard]] static std::vector<Generation> generations(uint32_t vaultId);
    [[nodiscard]] static std::optional<Generation> generation(uint32_t vaultId, uint64_t number);

    enum class CommitResult { Committed, HeadMoved, ObjectsNotStaged, NoVault };
    struct CommitOutcome {
        CommitResult result{};
        std::vector<uint64_t> pruned{};   // generations whose rows went (their files are the caller's to remove)
    };
    // Under the vault's row lock: when the head is still `expectedHead` (nullopt: none yet), inserts `generation`,
    // marks `introduced` (each staged, generation NULL) as its objects, moves the head to it and deletes the rows of the
    // generations older than the newest min(owner's retention, `ceiling`). Objects are never touched by that. Anything
    // else changes nothing.
    static CommitOutcome commit(uint32_t vaultId, std::optional<uint64_t> expectedHead, const Generation& generation,
                                const std::vector<ObjectId>& introduced, uint32_t ceiling);

    // Under the vault's row lock: records the owner's retention and deletes the rows of the generations older than the
    // newest min(it, `ceiling`) (returned as `retention.effective`). nullopt when the vault is gone.
    struct RetentionOutcome {
        Retention retention{};
        std::vector<uint64_t> pruned{};
    };
    static std::optional<RetentionOutcome> setRetention(uint32_t vaultId, uint32_t owner, uint32_t ceiling);

    // Deletes the named objects of the vault; returns the ids that were there.
    static std::vector<ObjectId> deleteObjects(uint32_t vaultId, const std::vector<ObjectId>& ids);

    struct Usage {
        uint64_t object_bytes{};
        uint64_t object_count{};
        uint64_t staged_count{};
        uint64_t manifest_bytes{};
    };
    [[nodiscard]] static Usage usage(uint32_t vaultId);

    // Every opaque vault together: how many, and their objects' and manifest generations' bytes.
    struct Totals {
        uint64_t vault_count{};
        uint64_t object_bytes{};
        uint64_t manifest_bytes{};
    };
    [[nodiscard]] static Totals totals();

    // #554 slice G1: the vault takes no more instructions (closed_at set). False when it was closed already or is gone.
    static bool close(uint32_t vaultId);
    // #554 (migration 192): the claim verifier the key owner sent (SHA-256 of its claim token, lower-case hex), recorded
    // while the vault is not closed. False when it is closed or gone (nothing written). Never logged.
    // The claim envelopes sent with it (migration 193, at most 16, each 150 bytes) replace the recorded ones in the
    // same transaction: none recorded when `envelopes` is empty.
    // Migration 195: `holderFingerprint`, this server's attestation key fingerprint the verifier and envelopes are bound
    // to, is recorded with them.
    static bool setClaimVerifier(uint32_t vaultId, const std::string& verifier, const std::string& holderFingerprint,
                                 const std::vector<std::vector<uint8_t>>& envelopes = {});
    // The verifier, its fingerprint and its envelopes dropped (a replacement this server refused: the old one is never
    // kept). False when the vault is closed or gone (nothing changed).
    static bool clearClaimVerifier(uint32_t vaultId);
    // The recorded verifier; nullopt when none was ever sent (a copy published before 192) or the vault is gone.
    [[nodiscard]] static std::optional<std::string> claimVerifier(uint32_t vaultId);
    // The fingerprint the recorded verifier is bound to (migration 195); nullopt exactly when there is no verifier.
    [[nodiscard]] static std::optional<std::string> claimHolderFingerprint(uint32_t vaultId);
    // The recorded claim envelopes (#554, migration 193), in the order they were sent; empty when none.
    [[nodiscard]] static std::vector<std::vector<uint8_t>> claimEnvelopes(uint32_t vaultId);
    [[nodiscard]] static std::size_t claimEnvelopeCount(uint32_t vaultId);
    // The vault's rows, all of them (vault, opaque_vault, generations, objects), under its row lock; what they recorded.
    // nullopt when it is not an opaque vault (gone already).
    struct Removed {
        uint64_t objects{}, object_bytes{}, generations{}, manifest_bytes{};
    };
    static std::optional<Removed> remove(uint32_t vaultId);
    // The same inside the caller's transaction (#554: claiming a kept copy removes its rows in the transaction that
    // writes the recovered vault's, so the uid is never held by both and never by neither).
    static std::optional<Removed> remove(pqxx::transaction_base& txn, uint32_t vaultId);
    // Takes the vault's row lock in the caller's transaction: whether it is closed; nullopt when it is not an opaque
    // vault (gone).
    [[nodiscard]] static std::optional<bool> lockClosed(pqxx::transaction_base& txn, uint32_t vaultId);
    // Re-binding a kept copy (#554, mirror/opaque/Rebind.hpp), inside the holder's transaction: the closed vault's key
    // owner becomes `ownerNodeId` with `fingerprint`, its owner retention `retention`, and it is opened (closed_at
    // NULL). False (nothing written) when it is not closed or gone.
    static bool rebind(pqxx::transaction_base& txn, uint32_t vaultId, const std::string& ownerNodeId,
                       const std::string& fingerprint, uint32_t retention);
};

}
