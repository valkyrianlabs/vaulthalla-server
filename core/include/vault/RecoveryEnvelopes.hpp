#pragma once

#include "crypto/SecretKey.hpp"
#include "db/query/vault/RecoveryGrants.hpp"
#include "sync/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// KEV1 envelopes for a vault's recovery recipients (design/encryption/03-metadata-recovery.md §5.1): every key
// version the vault holds, current and future, wrapped to every usable (customer, not revoked) grant and written to
// the vault's own bucket as `.vaulthalla/key/<kid>` (If-None-Match: *). The bucket is where envelopes are written, and
// no other host, account or service ever receives a key (RecoveryNoSilentCustody). One exception for envelopes, by
// the product owner's decision of 2026-11-10 (spec 05 §3, Tier B): `vh cloud recovery enroll` sends a vault's existing
// envelopes, read byte for byte from this bucket, to the linked Vaulthalla Cloud account, explicitly per vault and
// revocably (ops::cloud_recovery). They are ciphertext to the customer's own recipients; nothing else sends them.
//
// A local vault has no bucket: its envelopes are kept in this server's database (vault_key_envelope.envelope,
// migration 138), written in the transaction that records them. They serve a lost vault master on the same host
// (`vh vault keys import --recovery-kit`) and attaching a remote (vault/RemoteAttach.hpp), which copies them into the
// new bucket before the vault switches to it; they don't recover a local vault whose disk is gone.
//
// When:
//   - a rotation (EncryptionManager::prepare_key_rotation, the salvage key, a vault's first key): the new version's
//     envelopes are PUT before the version is committed, so it never seals a file without them; a failed PUT fails the
//     rotation, which changes nothing;
//   - an enrollment (ops::recovery_recipients::add): every version the vault holds;
//   - each sync pass (CloudEngine::ensureRecoveryEnvelopes): whatever is still missing (a bucket that was unreachable).
// A vault without a usable grant makes no request at all.
namespace vh::vault::envelopes {

// Where a vault's envelopes are: an S3 vault's bucket, through its API key (tests replace that), or for a local vault
// the database. Throws std::runtime_error for an S3 vault without a bucket. With several buckets the store of the vault
// is for reading: each request goes to the first bucket that may be read and answers it.
using StoreFactory = std::function<std::shared_ptr<vl::vaultfmt::manifest::ObjectStore>(model::RemoteRef bucket)>;
void setStoreFactoryForTesting(StoreFactory factory);
[[nodiscard]] std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> storeFor(uint32_t vaultId);
[[nodiscard]] std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> storeFor(model::RemoteRef bucket);

// Envelopes PUT for one version and not yet recorded.
struct Pending {
    uint32_t vault_id{};
    uint32_t version{};
    std::vector<db::query::vault::KeyEnvelope> envelopes;
    std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> store;
    std::optional<model::RemoteRef> bucket;   // the one `store` writes; empty: the database
    [[nodiscard]] bool empty() const { return envelopes.empty(); }
};

// Wraps `key` (vault version `version`) to every usable grant that has no envelope for that version and PUTs each one.
// Empty (and no request) when no grant needs one. Throws when an envelope can't be written (the ones already PUT are
// removed, best effort). They go into `bucket`; without one, into the vault's only bucket, or of several into the first
// that takes them: the others get copies in their next sync pass (copyMissing).
[[nodiscard]] Pending put(uint32_t vaultId, uint32_t version, const crypto::SecretKey& key,
                          std::optional<model::RemoteRef> bucket = std::nullopt);
// Records what put() wrote (vault_key_envelope).
void record(const Pending& pending);
// The version never came to be: removes the objects put() wrote, best effort (never throws).
void discard(const Pending& pending) noexcept;
// An S3 vault about to become local without its bucket (vault/RemoteDetach.hpp, in place): wraps `key` (version
// `version`) to every usable grant that has no database-held envelope of that version and records each one with its
// bytes, whatever the bucket holds. No request to any bucket. Returns the number written.
unsigned wrapIntoDatabase(uint32_t vaultId, uint32_t version, const crypto::SecretKey& key);
// put() then record(); returns the number written.
unsigned writeFor(uint32_t vaultId, uint32_t version, const crypto::SecretKey& key,
                  std::optional<model::RemoteRef> bucket = std::nullopt);

// Every missing envelope for `versions` (keyOf returns nullptr for a version it can't produce: skipped). Returns the
// number written; throws on a failed PUT (what was written before is recorded).
unsigned ensure(uint32_t vaultId, const std::vector<uint32_t>& versions,
                const std::function<crypto::SecretKeyPtr(uint32_t)>& keyOf,
                std::optional<model::RemoteRef> bucket = std::nullopt);

// Copies into `bucket` the envelopes the vault's other buckets hold and it lacks, byte for byte and each checked against
// its name. No request when it lacks none. Returns the number copied; throws when one can't be.
unsigned copyMissing(model::RemoteRef bucket);

// ---- D2 (spec 03 §5.5): does the vault have recovery material independent of this host?
//
// A self-hosted vault that encrypts upstream (BYOS; storage layout path_v0 or opaque_v1) is covered by a recovery
// recipient whose envelopes exist for every needed key version, or by a verified export of the current version (the
// CLI's export, or a paired device's confirmation with a matching key check: vault_keys.exported_version). Otherwise it
// is `recovery_material_missing`: status and health report it (degraded, never hidden). A rotation makes an export
// stale. Local and transparent vaults keep the export guidance and are `not_required`. Managed storage (#375) will
// require a recipient outright; it doesn't exist yet.
inline constexpr const char* kMaterialNotRequired = "not_required";
inline constexpr const char* kMaterialRecipient = "recipient";
inline constexpr const char* kMaterialExport = "export";
inline constexpr const char* kMaterialMissing = "recovery_material_missing";

struct Material {
    bool required{false};
    std::string state{kMaterialNotRequired};
    unsigned recipients{};                  // usable grants
    std::vector<uint32_t> uncovered;        // needed versions no usable grant has an envelope for (with recipients)
    bool export_current{false};             // the recorded export is of the current version
    // A revoked grant still holds an envelope of a version the vault itself uses (not one only a bucket still names).
    bool rotation_needed{false};
    std::string detail;                     // what to do, when missing (or a revocation needs a rotation)
};

// `needed` = the versions the vault still needs (current first), `current` its current version.
[[nodiscard]] Material material(uint32_t vaultId, const std::vector<uint32_t>& needed, uint32_t current);
// The same with the needed versions read from the database (health): the current version, a pending rotation's
// outgoing key, older versions live files are sealed under (except salvaged ones), and versions recovery data or one of
// the vault's buckets references.
[[nodiscard]] Material material(uint32_t vaultId);

}
