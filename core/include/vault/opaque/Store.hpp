#pragma once

#include "ops/Error.hpp"
#include "vault/opaque/Model.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <istream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// An opaque vault's store on the node that hosts it (#553; .claude/context/opaque-vaults.md): the trusted operations
// beneath ops:: (ops/Actor.hpp). The key owner's instructions (create, put, commit, delete) come from whoever
// authenticated the owner: the mirror link (#554) or a paired Desktop (Desktop #152), neither built yet; each names
// the caller's node id and is refused unless it is the vault's recorded key owner. The read-outs and the dump are for
// this node's super admins (ops/OpaqueVaults.hpp: `vh vault opaque`, ws vault.opaque.*).
//
// This node performs no encryption or decryption and holds no keys: it stores ciphertext and checks its BLAKE2b-256
// (crypto::hash::blake2bFd, the content hash the opaque layout records for sealed bytes) and size. Bytes live in the
// vault's backing directory, `<backing root>/<vault.mount_point>/`:
//   objects/<object id, base32>     one file per object, written once (O_EXCL), never changed
//   manifests/<generation>          one file per manifest generation, written once
//   .staging/                       bytes being received, renamed into place once verified
// Writes of one vault are serialized (one process-wide mutex per vault, and the vault's row lock in the database).
// Logs and audit entries name objects by id and generations by number; never anything else of the vault's.
namespace vh::vault::opaque {

// A refused owner instruction, with a stable code.
struct Rejected : vh::ops::Refused {
    using vh::ops::Refused::Refused;
};
inline constexpr std::string_view kOwnerMismatch = "opaque_owner_mismatch";       // the caller is not the key owner
inline constexpr std::string_view kSizeMismatch = "opaque_size_mismatch";         // bytes received != stated size
inline constexpr std::string_view kHashMismatch = "opaque_hash_mismatch";         // BLAKE2b != stated hash
inline constexpr std::string_view kObjectConflict = "opaque_object_conflict";     // the id is held with other bytes
inline constexpr std::string_view kObjectsNotStaged = "opaque_objects_not_staged";  // a named object is missing or
                                                                                     // already in a generation
inline constexpr std::string_view kVaultUidTaken = "opaque_vault_uid_taken";      // a vault with this uid is here

// A manifest generation that does not follow the head (code "opaque_generation_refused"); nothing was stored. The
// sender re-reads the head (`head`, `head_hash`) and retries from there.
//   Replay      a generation this node already has, the same bytes (an old one resent, or a lost answer's retry)
//   Conflict    a generation this node has with other bytes, or the next number stating another parent
//   OutOfOrder  a gap: not the next number (the first generation is 1)
struct GenerationRefused final : vh::ops::Refused {
    enum class Reason { Replay, Conflict, OutOfOrder };
    Reason reason{};
    std::optional<uint64_t> head{};
    std::optional<std::string> head_hash{};
    GenerationRefused(uint32_t vaultId, uint64_t generation, Reason why, std::optional<uint64_t> head_,
                      std::optional<std::string> headHash);
};
inline constexpr std::string_view kGenerationRefused = "opaque_generation_refused";
[[nodiscard]] std::string_view to_string(GenerationRefused::Reason reason);   // replay | conflict | out_of_order

// ---- the key owner's instructions

struct Create {
    std::string display_name{};   // the vault's public name, as the owner gives it (1..100 bytes)
    ObjectId vault_uid{};         // the owner's vault uid: the same vault, the same uid
    KeyOwner owner{};
};
// Records the vault (no keys, no tree, no engine) and publishes it to the gate. Invalid for a bad field, Rejected
// kVaultUidTaken when this node has a vault with that uid already.
Record create(const Create& request);

struct PutObject {
    ObjectId id{};
    uint64_t seq{};       // the owner's sequence number for the object (>= 1)
    uint64_t size{};
    std::string hash{};   // BLAKE2b-256 of the ciphertext, lower-case hex
};
enum class PutOutcome { Stored, AlreadyHeld };
// Receives an object's ciphertext from `ciphertext` (exactly `size` bytes), checks size and hash, and stores it staged
// (no generation yet). The same object again (id, seq, size and hash) is AlreadyHeld and reads nothing; the id with
// anything else is kObjectConflict: an object never changes.
PutOutcome putObject(uint32_t vaultId, std::string_view callerNodeId, const PutObject& object,
                     std::istream& ciphertext);

struct CommitGeneration {
    uint64_t generation{};                      // numbered by the owner from 1
    std::optional<std::string> parent_hash{};   // the hash of the generation it follows; nullopt for generation 1
    uint64_t size{};
    std::string hash{};                         // BLAKE2b-256 of the encrypted manifest
    std::vector<ObjectId> introduces{};         // staged objects that become part of it
};
// Accepted only if it follows the head: generation 1 with no parent on an empty vault, else head + 1 stating the
// head's hash. GenerationRefused otherwise; kObjectsNotStaged when an object it introduces is not staged here; size
// and hash checked as for objects. Returns the generation as stored.
Generation commitGeneration(uint32_t vaultId, std::string_view callerNodeId, const CommitGeneration& request,
                            std::istream& manifest);

struct DeletionResult {
    std::vector<ObjectId> deleted{};
    std::vector<ObjectId> unknown{};   // named but not held here
};
// The owner's deletion instruction: the named objects go (rows, then bytes), whatever generation introduced them.
// Nothing else on this node deletes an opaque vault's objects.
DeletionResult applyDeletion(uint32_t vaultId, std::string_view callerNodeId, const std::vector<ObjectId>& ids);

// ---- read-outs

// NotFound when `vaultId` is not an opaque vault.
[[nodiscard]] Record record(uint32_t vaultId);
[[nodiscard]] Readout readout(uint32_t vaultId);
[[nodiscard]] std::vector<Readout> readouts();
[[nodiscard]] std::vector<Object> objects(uint32_t vaultId);
[[nodiscard]] std::vector<Generation> generations(uint32_t vaultId);

// ---- the dump: the whole vault as ciphertext, readable without this node
//
// One POSIX ustar archive (vault/opaque/Ustar.hpp), streamed: it leaves this host through whatever carries the bytes (the CLI's transfer frames,
// `vh vault opaque dump`) and is never written here. Extracted (`tar -xf`), it is one directory, kDumpRootPrefix + the
// vault's uid in base32, holding
//   objects/<object id, base32>   every object's ciphertext as held
//   manifests/<generation>        every encrypted manifest generation
//   vault.json                    the index (kDumpType, kDumpVersion): the vault's uid, display name, key owner, head,
//                                 and every object's and generation's facts, with a `damaged` flag each; written last
// which readDump reads. The index ends in spaces before its final newline: its length is fixed before the bytes are
// read, and a damaged flag is shorter than an undamaged one.

inline constexpr std::string_view kDumpIndexName = "vault.json";
inline constexpr std::string_view kDumpType = "vh.opaque.dump";
inline constexpr int kDumpVersion = 1;
inline constexpr std::string_view kDumpRootPrefix = "opaque-vault-";

// The archive's top directory for a vault.
[[nodiscard]] std::string dumpRootName(const ObjectId& vaultUid);

// Where the archive goes. `begin` is called once, with the archive's exact size, before any byte; then `write` with
// every piece in order. Either may throw to abandon the dump (the receiver went away): the exception propagates.
struct DumpSink {
    std::function<void(uint64_t archiveBytes)> begin;
    std::function<void(std::span<const uint8_t>)> write;
};

struct DumpResult {
    std::string root{};            // the archive's top directory (dumpRootName)
    uint64_t archive_bytes{};      // what `begin` announced and `write` delivered
    uint64_t objects{};
    uint64_t generations{};
    uint64_t bytes{};              // the objects' and generations' bytes in it
    // Held bytes that no longer match their recorded hash or size (or are gone): put in as they are (a missing file is
    // left out) and marked in the index.
    std::vector<ObjectId> damaged_objects{};
    std::vector<uint64_t> damaged_generations{};
};
// Streams the vault into `sink`. Writes of the vault wait while it runs (a dump is a consistent cut). NotFound when
// `vaultId` is not an opaque vault.
DumpResult dump(uint32_t vaultId, const DumpSink& sink);

struct DumpIndex {
    ObjectId vault_uid{};
    std::string display_name{};
    KeyOwner owner{};
    std::optional<uint64_t> head{};
    std::vector<Object> objects{};
    std::vector<Generation> generations{};
    std::vector<ObjectId> damaged_objects{};   // marked damaged when dumped: listed, not checked
    std::vector<uint64_t> damaged_generations{};
};
// Reads an extracted dump (its top directory) with nothing of this node (no database, no daemon): parses the index and
// checks every file's size and hash against it (but those marked damaged). std::runtime_error naming the first object
// or generation that is missing or differs.
[[nodiscard]] DumpIndex readDump(const std::filesystem::path& dir);

// The opaque vaults hosted here, together: how many, and the bytes their objects and manifest generations take (as
// recorded). For storage totals (stats::model::StorageBackendStats).
struct HostedTotals {
    uint64_t vaults{};
    uint64_t storage_bytes{};
};
[[nodiscard]] HostedTotals hostedTotals();

// Where the bytes live (tests, the dump).
[[nodiscard]] std::filesystem::path vaultDirectory(const Record& record);
[[nodiscard]] std::filesystem::path objectPath(const Record& record, const ObjectId& id);
[[nodiscard]] std::filesystem::path manifestPath(const Record& record, uint64_t generation);

}
