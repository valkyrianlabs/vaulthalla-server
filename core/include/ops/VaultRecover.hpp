#pragma once

#include "ops/Actor.hpp"
#include "mirror/opaque/Recover.hpp"
#include "ops/VaultKeys.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"

#include <nlohmann/json.hpp>
#include <vl/keykit/kit.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <string>

// `vh vault recover` and ws `vault.recover` (#371, design/encryption/03-metadata-recovery.md §6): rebuild a vault on
// this instance from its bucket plus the customer's recovery material (a recovery kit and/or a key export), after the
// original server, database and TPM are gone. vault::recover plans it (no writes); this layer authorizes, confirms,
// writes it (db::query::vault::Recover), starts the vault in the cache strategy (nothing is downloaded until a file is
// read), runs a salvage when one was confirmed, and publishes a new manifest root (epoch + 1), so the old node, should
// it come back, sees a fork and stops.
//
// Who: the encryption-key Export permission (super admins), vault Create for the owner, Consume on the API key.
// Where (D4): the local CLI or a paired device (recover_requires_device for browser sessions; agents denied and
// excluded from MCP). A paired device also needs the keys step-up (a device approval or a console approval, #361);
// the host CLI is exempt by design.
//
// Recovery only (key-backup.md, revision 3, carried to a new node by D1): a key version becomes canonical only when
// its original node's attestation verifies against a key pinned in the customer's material; it is then re-sealed
// under this host's vault master and re-attested by this node, its origin recorded. Nothing else is ever stored as a
// version: a restore that needs an unproven (or missing) version stops with `salvage_required`; `salvage` (confirmed
// by typing the vault's name, NeedsConfirmation "vault_recover_salvage") then re-encrypts what the supplied key
// decrypts under a fresh key this node creates, above every version the bucket names, and never stores the supplied
// key. `dry_run` writes nothing and makes no request but reads. No key material goes anywhere but the bucket.
namespace vh::ops::vault_recover {

inline constexpr const char* RECOVER_SALVAGE = "vault_recover_salvage";

struct Request {
    unsigned int api_key_id{};
    std::string bucket{};
    nlohmann::json const* kit{};         // a recovery kit (vh-recovery kit create), not owned
    nlohmann::json const* exported{};    // a key export (vh vault keys export), not owned
    // A checkpoint from outside the bucket that isn't in a kit (--from-cloud: the cloud's record); see rec::Material.
    std::optional<vl::keykit::KitCheckpoint> checkpoint{};
    std::optional<std::string> into{};   // the new vault's name (default: the manifest's)
    std::optional<std::string> vault_uid{};  // which vault of the bucket (base32; default: the kit's or the hint)
    std::optional<unsigned int> owner_id{};
    bool accept_rollback{false};
    bool dry_run{false};
    bool salvage{false};
    std::optional<std::string> confirm_name{};
    // vh vault join (ops::vault_replicas::join): the same restore, as one more writer of the vault instead of a
    // takeover (design/cloud/mirrors.md, "Join (server side)"): every version canonical (no salvage), the manifest's
    // name, at most kMaxWriters writers, a bucket with conditional writes, every recovery grant one this server can
    // hold too; its first publish adds this node to the root's writers and keeps the others.
    bool join{false};
    // #554 slice F: an opaque copy as the source instead of a bucket (api_key_id and bucket unset): the vault comes back
    // as a local vault on this server, every file downloaded and authenticated (mirror/opaque/Recover.hpp) before
    // anything is written. The keys come exactly as for a bucket: the copy's recovery envelopes opened by the kit's
    // seed, or an export, under the same proofs, salvage rule, step-up and refusals. No join, no accept_rollback (the
    // kit's checkpoint describes a bucket's chain, not the copy's: see Opaque).
    struct Opaque {
        // Read over the link: a core link's uid (or id). The copy's server serves only its pinned key owner, so this
        // works while this server is still that owner. Its records (the head committed there, generations sent
        // incomplete) bound the recovery: a copy that rolled back or diverged is refused.
        std::optional<std::string> link{};
        // A dump already read into staging (DumpReader::finish), or a test's source. No record of the copy exists for
        // it: a copy that serves an older generation than its latest can't be told (freshness unverified).
        std::shared_ptr<mirror::opaque::recover::Source> source{};
        // A kept copy this server holds itself (the opaque vault's number here, as `vh vault opaque list` shows it),
        // claimed in place: closed because its link ended, restored as a vault of this server, the opaque copy gone
        // once the vault is committed (mirror/opaque/Recover.hpp, "Claiming a kept copy"). Super admins, a person.
        // This server then holds the vault's keys, given to it by whoever supplied the material. No record of the copy
        // exists for it either: freshness unverified, as for a dump.
        std::optional<uint32_t> held{};
        // #554: an orphaned copy a linked server holds (its link ended), claimed over the link: this server presents
        // claim tokens derived from the vault's keys in the material (a key export: mirror/opaque/ClaimToken.hpp), the
        // holder compares their hashes with the verifier the key owner left with the copy, and only then serves the copy
        // to this server for the restore (mirror/opaque/Orphans.hpp). Super admins, a person, as `link`. The holder's
        // copy stays as it was (an orphan, for its own operator). No record of the copy exists here: freshness
        // unverified, as for a dump.
        struct Orphan {
            std::string peer{};    // the holding server, as ops::peers names one
            uint32_t copy{};       // its opaque vault's number there (vh mirror opaque orphans <server>)
        };
        std::optional<Orphan> orphan{};
        // #554, with `orphan`: keep the holder as this server's opaque copy of the restored vault (mirror/opaque/
        // Rebind.hpp): once the vault is committed, the claim token is presented again and the holder re-binds the copy
        // to this server, which publishes to it from the head it verified. Refused before anything is written for a
        // salvage (rebind::kSalvage), a generation other than the head (rebind::kNotHead), an open opaque row of the
        // vault with that server here (opaque_already_held) and a holder without opaque_keep_copy.
        bool keep_copy{false};
        std::optional<uint64_t> generation{};   // default: the copy's head
    };
    std::optional<Opaque> opaque{};
};

struct Result {
    nlohmann::json report{};             // vault::recover::toJson(plan) plus what was written
    bool dry_run{false};
    bool written{false};
    std::optional<unsigned int> vault_id{};
    std::string vault_name{};
    std::string mode{};                  // canonical | salvage
    bool key_available{false};           // the vault's engine runs
    std::optional<uint64_t> published_epoch{};
    std::optional<vault_keys::SalvageReport> salvage{};
    std::optional<std::string> note{};
};

[[nodiscard]] Result recover(const Actor& actor, const Request& request, vault_keys::Channel channel);
// The checks a recovery from an opaque copy makes before reading anything (who, where, the step-up, the owner and
// name), so the CLI refuses before it accepts a dump's bytes. recover() makes them again.
void authorizeOpaque(const Actor& actor, const Request& request, vault_keys::Channel channel);
[[nodiscard]] nlohmann::json toJson(const Result& result);

// Test seams. The bucket a restore reads (default: a storage::s3::ManifestStore over the API key's controller,
// opaque_v1 rules), and a hook called with the new vault's engine before anything is published or salvaged (tests
// install a fake bucket).
using StoreFactory = std::function<std::shared_ptr<vl::vaultfmt::manifest::ObjectStore>(unsigned int apiKeyId,
                                                                               const std::string& bucket)>;
void setStoreFactoryForTesting(StoreFactory factory);
using EngineHook = std::function<void(const std::shared_ptr<storage::Engine>& engine)>;
void setEngineHookForTesting(EngineHook hook);

}
