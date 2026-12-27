#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "db/Fwd.hpp"

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

// The key-owning core's side of its opaque copies (migration 187; mirror/opaque/Chain.hpp, Publisher.hpp): the vault's
// one opaque manifest chain (its generations' sealed roots, the objects they name) and, per opaque link, what the
// hosting server holds. Trusted primitives: callers authorize. Nothing here leaves this server by itself; what the
// publisher sends is ids, sizes, hashes, numbers and the ciphertext.
namespace vh::db::query::mirror {

using ObjectId = vh::crypto::id::ObjectUid;

struct ChainGeneration {
    uint64_t generation{};
    std::string root_sha256{};                // the manifest's own chain hash (a root's prev)
    std::string hash{};                       // BLAKE2b-256 of the sealed root: what the host's parent_hash names
    std::optional<std::string> parent_hash{};
    uint64_t size{};
    std::vector<uint8_t> bytes{};             // only when asked for
    std::time_t published_at{};
};

enum class ChainObjectKind { Content, Segment, Envelope };
[[nodiscard]] std::string to_string(ChainObjectKind kind);

struct ChainObject {
    ObjectId id{};
    ChainObjectKind kind{ChainObjectKind::Content};
    uint64_t size{};
    std::optional<std::string> hash{};          // BLAKE2b-256 once computed
    std::optional<std::string> generation{};    // content: the VHF1 salt, hex
    std::optional<ObjectId> file_uid{};         // content: the file whose current generation it was
    std::optional<uint64_t> first_generation{}, last_generation{};
};

// One object a newly committed generation names (recordNamed).
struct NamedObject {
    ObjectId id{};
    ChainObjectKind kind{ChainObjectKind::Content};
    uint64_t size{};
    std::optional<std::string> generation{};
    std::optional<ObjectId> file_uid{};
};

// One object a seeded head names (OpaqueChain::seed).
struct SeedObject {
    ObjectId id{};
    std::string kind{};                            // content | segment | envelope
    uint64_t size{};
    std::optional<std::string> hash{};
    std::optional<std::string> generation{};       // content: the VHF1 salt, hex
    std::optional<ObjectId> file_uid{};            // content
    std::optional<std::vector<uint8_t>> bytes{};   // segments (and envelopes when read)
};

// The content object's backing file as the catalog has it now.
struct ContentFile {
    std::filesystem::path path{};
    std::string generation_b64{};   // files.encryption_iv
    uint64_t plaintext_size{};
    uint32_t key_version{};         // files.encrypted_with_key_version
};

class OpaqueChain {
public:
    [[nodiscard]] static std::optional<uint64_t> head(uint32_t vaultId);
    // An S3 vault whose files' bytes may exist only in the bucket: its sync strategy is cache, or hybrid with something stored in
    // the cloud.
    [[nodiscard]] static bool bucketOnlyFiles(uint32_t vaultId);
    [[nodiscard]] static std::optional<ChainGeneration> generation(uint32_t vaultId, uint64_t generation,
                                                                   bool withBytes);
    // The next generation: committed only while the head is `expectedHead` (nullopt: none yet), in one transaction
    // under the chain row's lock; nullopt when the head moved. Its parent hash is the head's.
    [[nodiscard]] static std::optional<ChainGeneration> commitRoot(uint32_t vaultId,
                                                                   const std::optional<uint64_t>& expectedHead,
                                                                   const std::vector<uint8_t>& bytes);
    // A segment written for the next root (no generation names it until recordNamed).
    static void stageSegment(uint32_t vaultId, const ObjectId& sid, const std::vector<uint8_t>& bytes);
    [[nodiscard]] static std::optional<std::vector<uint8_t>> objectBytes(uint32_t vaultId, const ObjectId& id);
    [[nodiscard]] static std::vector<ObjectId> segments(uint32_t vaultId);
    static void removeObject(uint32_t vaultId, const ObjectId& id);
    // `generation` names exactly `named`: new ones start at it, ones named again are named in the head, ones it no
    // longer names end at generation - 1, staged segments it does not name go.
    static void recordNamed(uint32_t vaultId, uint64_t generation, const std::vector<NamedObject>& named);
    // The objects `generation` names that the link does not hold yet.
    [[nodiscard]] static std::vector<ChainObject> missingFor(uint32_t vaultId, uint64_t generation, uint32_t linkId);
    static void setObjectHash(uint32_t vaultId, const ObjectId& id, const std::string& hash);
    static void setObjectBytes(uint32_t vaultId, const ObjectId& id, const std::vector<uint8_t>& bytes);
    [[nodiscard]] static std::optional<ContentFile> contentFile(uint32_t vaultId, const ObjectId& fileUid);
    // Drops the generations before `from` (never the head) and the objects no generation from `from` on names.
    static void prune(uint32_t vaultId, uint64_t from);
    // The oldest generation a linked core link of the vault may still need: per link with a head, the oldest the host
    // can retain (head - retention + 1); the head when no link has one.
    [[nodiscard]] static std::optional<uint64_t> keepFrom(uint32_t vaultId);
    // The vault's whole chain (head, generations, objects) goes, in one transaction, unless a core link of the vault is
    // linked meanwhile (checked under the links' row locks). True when it went (or there was none).
    static bool dropUnlessLinked(uint32_t vaultId);
    // A vault restored from an opaque copy it keeps (#554, mirror/opaque/Rebind.hpp), inside the restore's transaction:
    // its chain starts at the copy's head `generation` (the sealed root `root`, whose BLAKE2b is `hash` and parent
    // `parentHash` as the holder holds them) naming exactly `objects` (first_generation = generation). The vault must
    // have no chain yet (std::runtime_error otherwise).
    static void seed(pqxx::transaction_base& txn, uint32_t vaultId, uint64_t generation, const std::vector<uint8_t>& root,
                     const std::string& hash, const std::optional<std::string>& parentHash,
                     const std::vector<SeedObject>& objects);
};

struct LinkPublish {
    uint32_t link_id{};
    std::string state{"never"};   // never | publishing | current | behind | failed
    std::optional<std::string> reason{}, detail{};
    std::optional<uint64_t> head_generation{};
    // That head's hash (BLAKE2b-256 of the encrypted manifest generation, migration 189): what replay detection
    // compares the host's head with. nullopt with no head, or for a head recorded before 189.
    std::optional<std::string> head_hash{};
    // The newest generation the host holds that names objects it was not sent (nullopt: every one it holds is whole).
    std::optional<uint64_t> incomplete_through{};
    std::optional<uint32_t> retention_sent{};
    // The key version the claim verifier last sent to the copy was derived from (#554, migration 192); never the
    // verifier itself.
    std::optional<uint32_t> claim_key_version_sent{};
    // SHA-256 (hex) over the sorted recipient ids the claim envelopes sent with that verifier were wrapped to (#554,
    // migration 193; empty set: SHA-256 of nothing); nullopt when none were sent (a host without opaque_claim_kit).
    std::optional<std::string> claim_recipients_sent{};
    // The fingerprint of the host's pinned attestation key that verifier was bound to (#554, migration 195), accepted
    // or refused as not the host's current key; nullopt before one was sent.
    std::optional<std::string> claim_holder_fingerprint_sent{};
    bool reconciled{false};
    uint64_t objects_sent{}, bytes_sent{};
    std::optional<std::time_t> published_at{}, not_before{};
    // When the copy stopped being current and has not been since (migration 188; nullopt while current or never).
    // save() writes it; the retry schedule below is the service's alone (schedule()).
    std::optional<std::time_t> behind_since{};
    uint32_t attempts{};                          // failed attempts in a row (read only here)
    std::optional<std::time_t> next_attempt_at{}; // when the service tries again (read only here)
};

// A linked copy that has been behind (or failed) since before a cutoff (the health finding).
struct BehindLink {
    uint32_t link_id{};
    uint32_t vault_id{};
    std::string state{};
    std::optional<std::string> reason{};
    std::time_t behind_since{};
};

struct LinkObject {
    ObjectId id{};
    uint64_t seq{};
    uint64_t size{};
    std::string hash{};
    bool held{false};
    bool introduced{false};
};

class OpaqueLinkPublish {
public:
    [[nodiscard]] static LinkPublish get(uint32_t linkId);
    // Everything but the retry schedule (attempts, next_attempt_at), which only schedule() writes.
    static void save(const LinkPublish& state);
    // The publisher service's retry schedule for a link (its row created when it has none).
    static void schedule(uint32_t linkId, uint32_t attempts, const std::optional<std::time_t>& nextAttemptAt);
    // Accepted copies on this server's core side that need attention: every failed one (a reason that needs a person),
    // and those behind or publishing since at or before `cutoff`; oldest first.
    [[nodiscard]] static std::vector<BehindLink> behindSince(std::time_t cutoff);
    [[nodiscard]] static std::optional<LinkObject> object(uint32_t linkId, const ObjectId& id);
    // Recorded before the bytes are sent (held false), so a retry resends with the same sequence number.
    static void intend(uint32_t linkId, const LinkObject& object);
    static void markHeld(uint32_t linkId, const ObjectId& id);
    static void markIntroduced(uint32_t linkId, const std::vector<ObjectId>& ids);
    // What the host listed: held, introduced when a generation names it there.
    static void seed(uint32_t linkId, const std::vector<LinkObject>& objects);
    [[nodiscard]] static std::vector<ObjectId> heldNotIntroduced(uint32_t linkId, std::size_t limit);
    // Held objects no generation from `oldestRetained` on names (or no kept generation at all).
    [[nodiscard]] static std::vector<ObjectId> deletable(uint32_t linkId, uint32_t vaultId, uint64_t oldestRetained);
    static void forget(uint32_t linkId, const std::vector<ObjectId>& ids);
    struct Held {
        uint64_t objects{}, bytes{};
    };
    [[nodiscard]] static Held held(uint32_t linkId);
};

}
