#pragma once

#include "vault/opaque/Model.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The rows of opaque vaults (migration 184). Trusted: callers (vault/opaque/Store.cpp) decide; nothing here authorizes.
namespace vh::db::query::vault {

class Opaque {
public:
    using Record = vh::vault::opaque::Record;
    using Object = vh::vault::opaque::Object;
    using Generation = vh::vault::opaque::Generation;
    using ObjectId = vh::vault::opaque::ObjectId;
    using KeyOwner = vh::vault::opaque::KeyOwner;

    // The vault row (type opaque, no owner, the given uid and backing alias) and its opaque_vault row, in one
    // transaction. Returns the vault id; nullopt (nothing written) when a vault with that uid exists.
    static std::optional<uint32_t> create(const std::string& displayName, const ObjectId& vaultUid,
                                          const std::string& backingAlias, const KeyOwner& owner);

    [[nodiscard]] static std::optional<Record> get(uint32_t vaultId);
    [[nodiscard]] static std::vector<Record> list();

    [[nodiscard]] static std::optional<Object> object(uint32_t vaultId, const ObjectId& id);
    // Every object, by sequence number then id.
    [[nodiscard]] static std::vector<Object> objects(uint32_t vaultId);
    // A staged object (no generation). False when the id is taken (nothing written).
    static bool insertObject(uint32_t vaultId, const Object& object);

    // Every generation, oldest first.
    [[nodiscard]] static std::vector<Generation> generations(uint32_t vaultId);
    [[nodiscard]] static std::optional<Generation> generation(uint32_t vaultId, uint64_t number);

    enum class CommitResult { Committed, HeadMoved, ObjectsNotStaged, NoVault };
    // Under the vault's row lock: when the head is still `expectedHead` (nullopt: none yet), inserts `generation`,
    // marks `introduced` (each staged, generation NULL) as its objects and moves the head to it. Anything else changes
    // nothing.
    static CommitResult commit(uint32_t vaultId, std::optional<uint64_t> expectedHead, const Generation& generation,
                               const std::vector<ObjectId>& introduced);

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
};

}
