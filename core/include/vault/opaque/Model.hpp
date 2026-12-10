#pragma once

#include "crypto/id/ObjectUid.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// What an opaque vault holds (migrations 184, 185; vault/opaque/Gate.hpp, Store.hpp). Nothing here is a name, a path or key
// material: object ids are the owner's opaque 16-byte ids, hashes are BLAKE2b-256 of ciphertext (lower-case hex).
namespace vh::vault::opaque {

using ObjectId = vh::crypto::id::ObjectUid;

// Who owns the vault's keys, as the owner states it: its node id and its key's fingerprint.
struct KeyOwner {
    std::string node_id{};
    std::string key_fingerprint{};
};

struct Object {
    ObjectId id{};
    uint64_t seq{};
    uint64_t size{};
    std::string hash{};                     // BLAKE2b-256 of the ciphertext
    // The manifest generation that introduced it, as plain data (it may since have been pruned); nullopt while staged.
    std::optional<uint64_t> generation{};
    std::time_t stored_at{};
};

struct Generation {
    uint64_t generation{};
    // The hash of the generation it follows: nullopt for generation 1, and for the first generation this node held
    // when the owner stated none (a first generation's parent is recorded as stated, unverified).
    std::optional<std::string> parent_hash{};
    std::string hash{};                         // BLAKE2b-256 of the encrypted manifest
    uint64_t size{};
    std::time_t received_at{};
};

// How many manifest generations are kept: the number the key owner stated (stored), and the one this node keeps, the
// smaller of that and its own ceiling (config.yaml vaults.opaque.max_retained_generations) as it is now (computed
// whenever it is needed, never stored). Generations beyond a lowered number go at the next commit or retention change.
struct Retention {
    uint32_t owner{};
    uint32_t effective{};
};

// The vault as this node records it.
struct Record {
    uint32_t vault_id{};
    ObjectId vault_uid{};
    std::string display_name{};
    std::string backing_alias{};   // vault.mount_point: the directory under the backing root
    KeyOwner owner{};
    std::optional<uint64_t> head{};
    Retention retention{};
    std::time_t created_at{};
    // Closed (#554 slice G1, migration 190): its link ended and the ciphertext is kept for this node's operator; it
    // takes no instruction and serves no read to anyone, its key owner included.
    std::optional<std::time_t> closed_at{};
    [[nodiscard]] bool closed() const noexcept { return closed_at.has_value(); }
};

// The read-outs: everything this node can say about an opaque vault.
struct Readout {
    uint32_t vault_id{};
    ObjectId vault_uid{};
    std::string display_name{};
    KeyOwner owner{};
    uint64_t storage_bytes{};   // objects and manifest generations, as stored
    uint64_t object_count{};    // committed and staged
    uint64_t staged_count{};    // objects no generation names yet
    std::optional<Generation> last_generation{};
    Retention retention{};
    std::time_t created_at{};
    std::optional<std::time_t> closed_at{};   // its link ended: kept here for the operator (dump or remove)
    // Closed, with a retention that ends in discard (#554, mirror/opaque/Retention.hpp): when the sweeper discards it.
    // Filled by ops::opaque_vaults (the store does not know linked servers); nullopt otherwise.
    std::optional<std::time_t> discard_at{};
};

void to_json(nlohmann::json& j, const KeyOwner& owner);
void to_json(nlohmann::json& j, const Object& object);
void to_json(nlohmann::json& j, const Generation& generation);
void to_json(nlohmann::json& j, const Retention& retention);
void to_json(nlohmann::json& j, const Readout& readout);

}
