#pragma once

#include "db/Fwd.hpp"
#include "ops/Error.hpp"
#include "vault/opaque/Model.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <istream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// An opaque vault's store on the node that hosts it (#553, #554; .claude/context/opaque-vaults.md): the trusted
// operations beneath ops:: (ops/Actor.hpp). The key owner's instructions (create, put, commit, retention, delete) and
// reads (objects, generations, listings) come from whoever authenticated the owner: the mirror link (#554; its object
// lane, protocols/device/PeerOpaque.hpp, carries puts, commits and reads) or a paired Desktop (Desktop #152, not built);
// each names the caller's node id and is refused unless it is the vault's recorded key owner. The read-outs and the dump are for this node's super admins (ops/OpaqueVaults.hpp: `vh vault
// opaque`, ws vault.opaque.*).
//
// This node performs no encryption or decryption and holds no usable keys: it stores ciphertext and checks its
// BLAKE2b-256 (crypto::hash::blake2bFd, the content hash the opaque layout records for sealed bytes) and size. Bytes
// live in the vault's backing directory, `<backing root>/<vault.mount_point>/`:
//   objects/<object id, base32>     one file per object, written once (O_EXCL), never changed
//   manifests/<generation>          one file per manifest generation, written once
//   .staging/                       bytes being received, renamed into place once verified
// Bytes are received into staging and verified with no lock held; only the short step that puts them in place and
// records them is serialized per vault (in this process, and by the vault's row lock in the database). A dump holds the
// vault for its whole duration: an owner write arriving meanwhile is refused with kBusy (retry later), never queued
// behind it. Reads never wait: objects and generations are written once, and an open file outlives its removal.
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
inline constexpr std::string_view kBusy = "opaque_vault_busy";                    // a dump is running: retry later
inline constexpr std::string_view kRangeNotSatisfiable = "opaque_range_not_satisfiable";  // starts past the end
inline constexpr std::string_view kBytesDamaged = "opaque_bytes_damaged";         // held bytes != the recorded size
inline constexpr std::string_view kClosed = "opaque_vault_closed";                // its link ended: no instructions

// The bounds of a retention (a number of manifest generations), for the key owner's number and this node's ceiling
// (config.yaml vaults.opaque.max_retained_generations).
inline constexpr uint32_t kMinRetention = 1;
inline constexpr uint32_t kMaxRetention = 1000;

// A manifest generation that does not follow the head (code "opaque_generation_refused"); nothing was stored. The
// sender re-reads the head (`head`, `head_hash`) and retries from there.
//   Replay      a generation this node already has, the same bytes (an old one resent, or a lost answer's retry)
//   Conflict    a generation this node has with other bytes, or the next number stating another parent (or none)
//   OutOfOrder  a gap: past the next number
//   Stale       older than the head and not held here: pruned, or older than the first generation this node held
struct GenerationRefused final : vh::ops::Refused {
    enum class Reason { Replay, Conflict, OutOfOrder, Stale };
    Reason reason{};
    std::optional<uint64_t> head{};
    std::optional<std::string> head_hash{};
    GenerationRefused(uint32_t vaultId, uint64_t generation, Reason why, std::optional<uint64_t> head_,
                      std::optional<std::string> headHash);
};
inline constexpr std::string_view kGenerationRefused = "opaque_generation_refused";
[[nodiscard]] std::string_view to_string(GenerationRefused::Reason reason);   // replay | conflict | out_of_order | stale

// ---- the key owner's instructions

struct Create {
    std::string display_name{};   // the vault's public name, as the owner gives it (1..100 bytes)
    ObjectId vault_uid{};         // the owner's vault uid: the same vault, the same uid
    KeyOwner owner{};
    uint32_t retention{};         // how many manifest generations the owner wants kept (kMinRetention..kMaxRetention)
};
// Records the vault (no usable keys, no tree, no engine) and publishes it to the gate; it keeps the smaller of the
// owner's retention and this node's ceiling. Invalid for a bad field, Rejected kVaultUidTaken when this node has a
// vault with that uid already.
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
// anything else is kObjectConflict: an object never changes. kBusy, reading nothing, while a dump runs.
PutOutcome putObject(uint32_t vaultId, std::string_view callerNodeId, const PutObject& object,
                     std::istream& ciphertext);

struct CommitGeneration {
    uint64_t generation{};                      // numbered by the owner from 1
    std::optional<std::string> parent_hash{};   // the hash of the generation it follows; nullopt for generation 1
    uint64_t size{};
    std::string hash{};                         // BLAKE2b-256 of the encrypted manifest
    std::vector<ObjectId> introduces{};         // staged objects that become part of it
};
// Accepted only if it follows the head: on a vault with none yet, any number (the owner keeps one numbering for every
// node; a first generation past 1 may state a parent, recorded unverified), else head + 1 stating the head's hash.
// GenerationRefused otherwise; kObjectsNotStaged when an object it introduces is not staged here; size and hash
// checked as for objects; kBusy while a dump runs. Once it is recorded, the generations older than the newest
// `retention.effective` go (rows and files; never an object). Returns the generation as stored.
Generation commitGeneration(uint32_t vaultId, std::string_view callerNodeId, const CommitGeneration& request,
                            std::istream& manifest);
// The checks commitGeneration makes before it reads a byte (the request's fields, the key owner, a dump, the head and
// the objects it introduces), and nothing else: for a lane that must answer before it reads the request's body (the
// object lane, protocols/device/PeerOpaque.hpp, reads the introduced objects' list from the body; it checks the
// rest first with `introduces` empty). commitGeneration checks all of it again.
void checkGeneration(uint32_t vaultId, std::string_view callerNodeId, const CommitGeneration& request);

struct DeletionResult {
    std::vector<ObjectId> deleted{};
    std::vector<ObjectId> unknown{};   // named but not held here
};
// The owner's deletion instruction: the named objects go (rows, then bytes), whatever generation introduced them.
// Nothing else on this node deletes an opaque vault's objects.
DeletionResult applyDeletion(uint32_t vaultId, std::string_view callerNodeId, const std::vector<ObjectId>& ids);

// The owner's retention instruction: keep `keep` manifest generations (kMinRetention..kMaxRetention). Records it,
// prunes what is older than the effective number (the smaller of it and this node's ceiling now), and returns both.
// kBusy while a dump runs.
Retention setRetention(uint32_t vaultId, std::string_view callerNodeId, uint32_t keep);

// ---- the key owner's reads (its recovery): refused unless `callerNodeId` is the recorded key owner
//
// A whole object or generation, or a range of it, into `sink`: `begin` (optional) once with what is sent, then `write`
// with every piece in order. ops::NotFound when it is not held here (never was, deleted or pruned);
// kRangeNotSatisfiable when the range starts past the end (a range ending past it is cut at the end); kBytesDamaged
// when the held file's size is not the recorded one (nothing sent). The bytes are not hashed here: the owner checks
// them. A sink that throws ends the read.

struct ByteRange {
    uint64_t offset{};
    std::optional<uint64_t> length{};   // nullopt: to the end
};
struct ReadStart {
    uint64_t size{};       // the whole object's or generation's size
    std::string hash{};    // its recorded BLAKE2b-256
    uint64_t offset{};
    uint64_t length{};     // what `write` delivers
};
struct ReadSink {
    std::function<void(const ReadStart&)> begin;
    std::function<void(std::span<const uint8_t>)> write;
};
ReadStart readObject(uint32_t vaultId, std::string_view callerNodeId, const ObjectId& id,
                     const std::optional<ByteRange>& range, const ReadSink& sink);
ReadStart readGeneration(uint32_t vaultId, std::string_view callerNodeId, uint64_t generation,
                         const std::optional<ByteRange>& range, const ReadSink& sink);

// The same reads as an open file, for a reader that asks for ranges at its own pace (the object lane serves HTTP
// ranges from it): the facts as recorded and the held bytes, opened and their size checked against the record
// (NotFound, kBytesDamaged as above). The descriptor outlives a concurrent prune or deletion.
class HeldFile {
public:
    HeldFile(int fd, uint64_t size) noexcept : fd_(fd), size_(size) {}
    ~HeldFile();
    HeldFile(const HeldFile&) = delete;
    HeldFile& operator=(const HeldFile&) = delete;
    [[nodiscard]] uint64_t size() const noexcept { return size_; }
    // Up to out.size() bytes from `offset` (fewer only at the end); std::runtime_error if the file ends before `size`.
    std::size_t read(uint64_t offset, std::span<uint8_t> out) const;

private:
    int fd_{-1};
    uint64_t size_{};
};
struct HeldObject {
    Object object{};
    std::shared_ptr<const HeldFile> bytes{};
};
struct HeldGeneration {
    Generation generation{};
    std::shared_ptr<const HeldFile> bytes{};
};
[[nodiscard]] HeldObject openObject(uint32_t vaultId, std::string_view callerNodeId, const ObjectId& id);
[[nodiscard]] HeldGeneration openGeneration(uint32_t vaultId, std::string_view callerNodeId, uint64_t generation);

// The objects, by sequence number then id, a page at a time: at most `limit` (1..kMaxObjectPage) after `after`
// (nullopt: from the first). `next` is where the following page starts; nullopt when this one is the last.
inline constexpr uint32_t kMaxObjectPage = 10000;
struct ObjectCursor {
    uint64_t seq{};
    ObjectId id{};
};
struct ObjectPage {
    std::vector<Object> objects{};
    std::optional<ObjectCursor> next{};
};
[[nodiscard]] ObjectPage listObjects(uint32_t vaultId, std::string_view callerNodeId,
                                     const std::optional<ObjectCursor>& after, uint32_t limit);
// The retained manifest generations, oldest first (the last is the head).
[[nodiscard]] std::vector<Generation> listGenerations(uint32_t vaultId, std::string_view callerNodeId);

// The owner's claim verifier (#554, migration 192; mirror/opaque/ClaimToken.hpp): SHA-256 of the claim token it derived
// from the vault's current key version, 64 lower-case hex digits (Invalid otherwise). Recorded as sent, replacing the
// previous one (a key rotation makes a new one). Never logged, audited or shown. Refused like every owner instruction
// (kOwnerMismatch, kClosed). `envelopes` (migration 193; mirror/opaque/ClaimEnvelope.hpp, whose reader the caller has
// checked them with) replace the recorded claim envelopes with it: at most kMaxClaimEnvelopes, each kClaimEnvelopeBytes
// (Invalid otherwise); none recorded when empty. `holderFingerprint` (migration 195): this server's attestation key
// fingerprint they are bound to (a SHA-256 in lower-case hex; Invalid otherwise; the caller checked it is its own).
// clearClaimVerifier drops all three (a replacement this server refused: an old verifier is never kept); refused alike.
inline constexpr std::size_t kMaxClaimEnvelopes = 16;
inline constexpr std::size_t kClaimEnvelopeBytes = 150;
void setClaimVerifier(uint32_t vaultId, std::string_view callerNodeId, const std::string& verifier,
                      const std::string& holderFingerprint, const std::vector<std::vector<uint8_t>>& envelopes = {});
void clearClaimVerifier(uint32_t vaultId, std::string_view callerNodeId);

// ---- a verified claim's reads (#554; mirror/opaque/Orphans.hpp): no owner check, a closed vault served
//
// For the hosting server's claim service only, after a claimant presented a token whose hash is the vault's verifier:
// the same reads as the owner's, read-only, for a copy whose link ended. Nothing here checks who asks.
[[nodiscard]] HeldObject openObjectForClaim(uint32_t vaultId, const ObjectId& id);
[[nodiscard]] HeldGeneration openGenerationForClaim(uint32_t vaultId, uint64_t generation);
[[nodiscard]] ObjectPage objectsPageForClaim(uint32_t vaultId, const std::optional<ObjectCursor>& after, uint32_t limit);
// The recorded verifier (nullopt: none was sent, a copy published before migration 192). For the claim service only.
[[nodiscard]] std::optional<std::string> claimVerifier(uint32_t vaultId);
// The fingerprint it is bound to (nullopt exactly when there is no verifier): what a claimant derives with.
[[nodiscard]] std::optional<std::string> claimHolderFingerprint(uint32_t vaultId);
// The recorded claim envelopes (empty: none, a copy published without them). For the claim service only: the one thing
// it hands a linked server before a proof.
[[nodiscard]] std::vector<std::vector<uint8_t>> claimEnvelopes(uint32_t vaultId);
[[nodiscard]] std::size_t claimEnvelopeCount(uint32_t vaultId);
// Whether a claim in place (ClaimTurn) holds the vault now.
[[nodiscard]] bool claimingInPlace(uint32_t vaultId);

// ---- ending (#554 slice G1): this node's own decisions about a vault it hosts, never an owner instruction

// Closes the vault: from now on every owner instruction and read (above) is refused with kClosed (the object lane and
// the peer.opaque.* commands answer not_found), for everyone; the ciphertext stays for this node's operator to dump or
// remove. Idempotent. NotFound when it is not an opaque vault. Audited opaque.vault.close.
void close(uint32_t vaultId);

struct RemoveResult {
    uint64_t objects{}, generations{}, bytes{};
};
// Removes the vault and everything of it: its rows (objects, generations, staged objects included) and its backing
// directory. kBusy while a dump runs (retry once it ended; nothing is removed); waits for an owner write's publish step
// in progress. NotFound when it is not an opaque vault (removed already). Audited opaque.vault.remove (ids and
// numbers only). The only path that removes an opaque vault as a whole.
RemoveResult remove(uint32_t vaultId);

// ---- claiming (#554; mirror/opaque/Recover.hpp): this node's super admin, holding the vault's recovery material,
// restores a kept (closed) copy as a vault here. The claim reads the held files where they are and removes the vault's
// rows in the restored vault's transaction; its backing directory goes only after that commit.

// The claim's hold on the vault for its whole duration: refused with kBusy while a dump waits or runs (or another claim
// runs); from then on owner writes, dumps and remove() are refused with kBusy (they never wait behind a claim). Waits
// for an owner write's publish step in progress.
class ClaimTurn {
public:
    explicit ClaimTurn(uint32_t vaultId);
    ~ClaimTurn();
    ClaimTurn(const ClaimTurn&) = delete;
    ClaimTurn& operator=(const ClaimTurn&) = delete;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
// In the caller's transaction: the vault's rows (as remove(), under its row lock); nullopt when it is not an opaque
// vault (gone). The backing directory is the caller's to remove once the transaction has committed.
std::optional<RemoveResult> removeRows(pqxx::transaction_base& txn, uint32_t vaultId);
// In the caller's transaction: takes the vault's row lock; whether it is closed (nullopt: gone).
[[nodiscard]] std::optional<bool> lockClosed(pqxx::transaction_base& txn, uint32_t vaultId);
// After that commit: the vault leaves the gate; audited opaque.vault.claim (ids and numbers only).
void claimed(uint32_t vaultId, const std::string& ownerNode, const RemoveResult& removed, uint32_t restoredVaultId);

// ---- read-outs

// NotFound when `vaultId` is not an opaque vault.
[[nodiscard]] Record record(uint32_t vaultId);
// The opaque vault with the owner's vault uid `vaultUid`; nullopt when no live opaque vault has it (none, or the uid
// is another kind of vault's).
[[nodiscard]] std::optional<Record> find(const ObjectId& vaultUid);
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
// Streams the vault into `sink`. It waits for a write in progress to be recorded; owner writes arriving while it runs
// are refused with kBusy (a dump is a consistent cut). NotFound when `vaultId` is not an opaque vault.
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

// This node's ceiling on any opaque vault's retention (config.yaml vaults.opaque.max_retained_generations).
[[nodiscard]] uint32_t retentionCeiling();

// Where the bytes live (tests, the dump).
[[nodiscard]] std::filesystem::path vaultDirectory(const Record& record);
[[nodiscard]] std::filesystem::path objectPath(const Record& record, const ObjectId& id);
[[nodiscard]] std::filesystem::path manifestPath(const Record& record, uint64_t generation);

}
