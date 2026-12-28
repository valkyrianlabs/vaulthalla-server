#pragma once

#include "vault/model/RemoteRef.hpp"

#include <vl/vaultfmt/manifest/Session.hpp>

#include <pqxx/transaction>

#include <cstdint>
#include <ctime>
#include <optional>
#include <set>
#include <string>
#include <vector>

// The database side of manifest v2 (#368; design/encryption/03-metadata-recovery.md §3.4, §4.1; migration 125):
// the vault's chain position (remote_manifest_state, manifest_key '.vaulthalla/root'), the sids of its last three
// roots (remote_manifest_root, for garbage collection), and the collector that turns the vault's rows into manifest
// Content.
namespace vh::db::query::sync {

class Manifest {
public:
    // The roots this vault keeps the segments of, and how many.
    static constexpr std::size_t kRetainedRoots = 3;

    // The state and root record types are the manifest's (sync/manifest/Session.hpp: ChainState, RootRecord); these
    // functions are what the server's StateStore (sync/vault_manifest/Service.cpp) calls for one vault.
    [[nodiscard]] static vl::vaultfmt::manifest::ChainState state(RemoteRef remote);

    // The recorded chain position of each of the vault's buckets, in the order they were added; a bucket without a
    // recorded root is left out.
    struct Position {
        std::string remote, bucket;           // its name in the vault, its name at the provider
        std::string endpoint;                 // its API key's S3 endpoint
        uint64_t epoch{};
        std::string root_sha256;
        std::optional<std::string> recorded_at;   // ISO 8601, UTC: when this server published it or took it over
    };
    [[nodiscard]] static std::vector<Position> positions(uint32_t vaultId);

    // A root this vault published (or verified as the next one): its chain position and ETag, plus its sids in the
    // root history, which keeps the newest kRetainedRoots. Clears a recorded refusal (the chain moved on), and the
    // applying marker when it names this root. In the same transaction the base copy (remote_manifest_state.base_root,
    // remote_manifest_base by sid) becomes this root's: its bytes, the named sids' bytes from the record or the ones
    // already stored, every other sid dropped; a record without one drops the copy.
    static void recordRoot(RemoteRef remote, const vl::vaultfmt::manifest::RootRecord& record);
    // The same inside the caller's transaction (attach-remote's cutover records the root it verified with the rest).
    static void recordRoot(pqxx::work& txn, RemoteRef remote, const vl::vaultfmt::manifest::RootRecord& record);

    // A join, leave or replica removal (migration 150): every publish carries it until a recorded root shows it, then
    // recordRoot clears it; nullopt clears it now. Throws std::runtime_error when the vault has no recorded root.
    static void setWritersChange(RemoteRef remote, const std::optional<vl::vaultfmt::manifest::WritersChange>& change);
    static void setWritersChange(pqxx::work& txn, RemoteRef remote,
                                 const std::optional<vl::vaultfmt::manifest::WritersChange>& change);

    // The local base copy of the recorded root (migration 145): the root's sealed bytes and those of the segments it
    // names, as recordRoot stored them; nullopt when none is stored.
    [[nodiscard]] static std::optional<vl::vaultfmt::manifest::BaseCopy> base(RemoteRef remote);
    // This server is about to PUT the root of this hash (added to remote_manifest_state.publishing_roots, migration
    // 146, the oldest dropped past 256; recordRoot resets the set to the recorded root).
    static void notePublishing(RemoteRef remote, const std::string& rootSha256,
                               const vl::vaultfmt::manifest::BaseCopy& pending);
    // The pending base copy kept for a root noted since the last record (remote_manifest_pending, migration 147).
    [[nodiscard]] static std::optional<vl::vaultfmt::manifest::BaseCopy> pendingBase(RemoteRef remote,
                                                                                     const std::string& rootSha256);
    // The bucket's root is still the recorded one, so the index of its objects is current (RemoteObjectIndex::summary).
    // Every pass finds that out, also when nothing was sent for days.
    static void confirmed(RemoteRef remote);

    // An apply of this root begins (remote_manifest_state.applying_*); recordRoot of the same root clears it.
    static void markApplying(RemoteRef remote, uint64_t epoch, const std::string& rootSha256);

    // A root the chain rules refused. True when it is not the root already recorded as refused: the caller alerts
    // the operator once per root, not once per pass.
    [[nodiscard]] static bool recordRefused(RemoteRef remote, const std::string& reason, uint64_t epoch,
                                            const std::string& rootSha256);

    // Every sid the retained roots name.
    [[nodiscard]] static std::set<std::string> retainedSids(RemoteRef remote);

    static void markCollected(RemoteRef remote);

    // version_log GC (spec 06 §5.4): when a segment became unreferenced by the canonical chain. first sets it (now) once
    // and returns it; forget drops it (referenced again, or collected).
    [[nodiscard]] static std::time_t firstUnreferenced(RemoteRef remote, const std::string& sid);
    static void forgetUnreferenced(RemoteRef remote, const std::string& sid);

    // The vault as a manifest says it: the tree (directories, files, symlinks; files_trashed as trash entries; o/<uid>
    // provider versions as each file's versions, and as tombstones once the file is gone), the ready snapshots and
    // their members, the key history with key checks and attestations, the vault's settings and the producer
    // (this node, software version). Directories and symlinks without a uid get one here (libsodium) in the same
    // transaction. Throws std::runtime_error for a vault without a uid or a tree without one root.
    [[nodiscard]] static vl::vaultfmt::manifest::Content collect(RemoteRef remote);

    // The key versions the bucket's recorded manifest is sealed under, from the headers of its local copy: a segment whose
    // content didn't change keeps the key it was sealed under when the root moves on to a newer one.
    struct KeyVersions {
        bool published{};               // a root is recorded
        std::optional<uint32_t> root;   // of the recorded root; none when there is no local copy of it
        std::set<uint32_t> all;         // that, the roots being published and every segment and snapshot
    };
    [[nodiscard]] static KeyVersions keyVersions(RemoteRef remote);

    // Attach-remote (vault/RemoteAttach.hpp) publishes a still-local vault's manifest before its cutover: the objects
    // the bucket already holds, which the remote index doesn't name until the cutover commits, and the sync strategy
    // the vault will have then.
    struct StagedObject {
        std::string object_key;              // o/<uid>
        uint64_t plaintext_bytes{};
        std::string generation;              // files.encryption_iv form
        std::optional<std::string> etag, version_id, storage_class;
    };
    struct CollectOptions {
        // The bucket whose objects and provider versions the content names. Absent: an attach before its cutover
        // (`staged` says what the bucket holds) or the vault's own files (local_files).
        std::optional<RemoteRef> remote;
        std::vector<StagedObject> staged;
        std::optional<std::string> sync_strategy;
        // The vault's own files are the objects (an opaque copy's chain, #554 slice E): each file's current object is
        // its local backing file, a VHF1 generation named by files.encryption_iv (an empty file names none), instead
        // of what remote_object_index says a bucket holds. No version or snapshot history: provider versions,
        // tombstones, trash, deferred entries and snapshots are left out.
        bool local_files{false};
    };
    [[nodiscard]] static vl::vaultfmt::manifest::Content collect(uint32_t vaultId, const CollectOptions& options);
};

}
