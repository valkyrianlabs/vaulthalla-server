#pragma once

#include "crypto/id/ObjectUid.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// What an opaque vault holds (migration 184; vault/opaque/Gate.hpp, Store.hpp). Nothing here is a name, a path or key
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
    std::optional<uint64_t> generation{};   // the manifest generation that introduced it; nullopt while staged
    std::time_t stored_at{};
};

struct Generation {
    uint64_t generation{};
    std::optional<std::string> parent_hash{};   // the generation it follows; nullopt for generation 1
    std::string hash{};                         // BLAKE2b-256 of the encrypted manifest
    uint64_t size{};
    std::time_t received_at{};
};

// The vault as this node records it.
struct Record {
    uint32_t vault_id{};
    ObjectId vault_uid{};
    std::string display_name{};
    std::string backing_alias{};   // vault.mount_point: the directory under the backing root
    KeyOwner owner{};
    std::optional<uint64_t> head{};
    std::time_t created_at{};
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
    std::time_t created_at{};
};

void to_json(nlohmann::json& j, const KeyOwner& owner);
void to_json(nlohmann::json& j, const Object& object);
void to_json(nlohmann::json& j, const Generation& generation);
void to_json(nlohmann::json& j, const Readout& readout);

}
