#pragma once

#include "config/Fwd.hpp"
#include "db/query/sync/Event.hpp"
#include "ops/Actor.hpp"
#include "storage/BucketAhead.hpp"
#include "storage/RemoteAccess.hpp"
#include "sync/vault_manifest/Applier.hpp"
#include "vault/RemoteAttach.hpp"
#include "vault/RemoteDetach.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/RemoteRemoval.hpp"
#include "vault/Remotes.hpp"
#include "vault/model/S3Vault.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

// Attaching a remote to a local vault (vault/RemoteAttach.hpp, design/storage/attach-remote.md) and detaching it again
// (vault/RemoteDetach.hpp) for operators: `vh vault remote attach | detach | status | abort`, ws vault.remote.attach |
// vault.remote.detach | vault.remote.status | vault.remote.abort.
//
// Who: attach, detach and abort need what binding a bucket to a vault needs (the admin Edit permission on the vault, the
// vault's sync config Edit permission, the API key's Consume permission) and the encryption-key Rotate permission (as
// the bucket layout migration: the operation decides where every object of the vault goes); super admins hold all of
// them (detach and abort ask for no API key permission: they use none). Status needs the admin View permission on the
// vault. Step-up (#359): attach, detach and abort are `keys`, bound to the vault ("vault.remote.attach:<id>",
// "vault.remote.detach:<id>", "vault.remote.abort:<id>"); the host CLI is exempt, and an agent can never satisfy it
// (where a vault's data goes is decided by a person). All three are in the audit trail (vault.remote.attach,
// vault.remote.detach, vault.remote.abort); the service records the cutovers, failures and the aborts' outcomes.
//
// Attach checks every precondition now, so a refusal is immediate and nothing was written beyond the capability
// probe's own object (which the probe deletes): then it records the attach and hands it to the RemoteAttachService.
// A vault's type never changes through storage.vault.update: attach is the one path from local to S3, detach the one
// path back.
//
// The further buckets of a vault that has one (design/storage/several-buckets.md §3): `vh vault remote add | list | set |
// remove`, ws vault.remote.add | .list | .set | .remove. Who and step-up: add as attach ("vault.remote.add:<id>"), remove as
// detach ("vault.remote.remove:<id>"), set as detach without a step-up, list as status. Audited vault.remote.add,
// vault.remote.set and vault.remote.remove.
//
// A bucket that is ahead of this server (storage/BucketAhead.hpp, design/sync/restored-server.md): `vh vault remote catch-up`,
// ws vault.remote.catch_up. Who and step-up: as detach ("vault.remote.catch_up:<id>"). Audited vault.remote.catch_up.
namespace vh::ops::vault_remote {

struct ItemCounts {
    uint64_t files_pending{}, files_sent{}, files_failed{}, envelopes{}, metadata_objects{}, orphans{};
};

struct DetachCounts {
    uint64_t files_pending{}, files_verified{}, files_failed{}, files_fetched{}, envelopes{}, envelopes_copied{};
};

struct Status {
    unsigned int vault_id{};
    std::string vault_name;
    std::string type;                               // local | s3
    std::string remote;                             // none | attaching:<state> | attached | detaching:<state> |
                                                    // removing:<state> (one of several buckets)
    std::optional<vault::remote::Row> attach;       // none until an operator starts one
    std::optional<vault::remote::detach::Row> detach;   // or the removal of one bucket (Row::removal)
    // The running (or failed) operation's progress: the detach's while one is unfinished, else the attach's.
    std::optional<vault::remote::Progress> progress;
    ItemCounts items;
    DetachCounts detach_items;
    // An S3 vault's remote access gate (storage/RemoteAccess.hpp), as the daemon enforces it now; nullopt for a local
    // vault. With several remotes the first one's; `remotes` has each.
    std::optional<storage::remote_access::State> access;
    struct RemoteAccess {
        vault::model::VaultRemote remote;
        storage::remote_access::State access;
    };
    std::vector<RemoteAccess> remotes;
};

// One vault, or with nullopt every live vault that has (or had) an attach and that the caller may view. `remote` narrows
// one vault's `access` and `remotes` to that one.
[[nodiscard]] std::vector<Status> status(const Actor& actor, std::optional<unsigned int> vaultId = std::nullopt,
                                         const vault::remotes::Selector& remote = {});
[[nodiscard]] nlohmann::json toJson(const Status& status);

// "none" | "attaching:<state>" | "attached" | "detaching:<state>" | "removing:<state>", for storage.vault.get and vault
// lists: what the vault's type and its attach and detach rows (if any) say together.
[[nodiscard]] std::string remoteSummary(unsigned int vaultId, bool s3Vault);

struct AttachRequest {
    unsigned int vault_id{};
    unsigned int api_key_id{};
    std::string bucket;
    std::optional<std::string> storage_tier;
    bool accept_unpriced{false};
    // The first S3 upstream's pricing source answer (#547), as for ops::vaults::Create.
    std::optional<vh::config::PricingSourcePolicy> pricing_source{};
};
// Refusals: Denied, NotFound, Invalid, Conflict (an attach already runs, the bucket is another vault's or reserved, a
// failed attach names another bucket), and Refused with one of: key_rotation_running, key_salvage_running,
// legacy_content, key_version_missing, key_version_unattested, recovery_material_missing, bucket_listing_failed,
// bucket_not_empty, bucket_probe_failed, bucket_capability_insufficient. A failed attach started again with the same
// key and bucket resumes.
[[nodiscard]] Status attach(const Actor& actor, const AttachRequest& request);

struct DetachRequest {
    unsigned int vault_id{};
    std::string confirm;       // the vault's name, typed
};
// An S3 vault becomes a local vault in place: every file's current generation is fetched where it has no local copy
// and authenticated, recovery envelopes are copied from the bucket into the database, and then in one transaction the
// vault switches (vault/RemoteDetach.hpp). The bucket and its objects are left in place. Refusals: Denied, NotFound,
// Invalid (confirm), Conflict (not an S3 vault, a detach already runs, the vault isn't loaded), and Refused with one
// of: several_remotes_unsupported (all but one are removed first), attach_running, layout_migration_running,
// key_rotation_running, key_salvage_running, legacy_content, key_version_missing, event_sync_active, sync_conflicts_open. A
// failed detach started again resumes.
[[nodiscard]] Status detach(const Actor& actor, const DetachRequest& request);

struct AccessRequest {
    unsigned int vault_id{};
    storage::remote_access::Mode mode{storage::remote_access::Mode::Full};
    std::optional<std::string> reason;
    vault::remotes::Selector remote{};
    bool all{false};           // every remote of the vault, instead of naming one
};
// Sets an S3 vault's remote access gate by hand (`vh vault remote access`): read_only stops every write to the bucket
// (sync passes are skipped, local changes wait), none every request; full lifts it. The same permissions as detach,
// no step-up (it adds no way to read anything). Refusals: Denied, NotFound, Invalid, Conflict (not an S3 vault).
// The managed-storage service sets the same gate through storage::remote_access::set.
[[nodiscard]] Status setAccess(const Actor& actor, const AccessRequest& request);

struct AbortRequest {
    unsigned int vault_id{};
    std::string confirm;       // the vault's name, typed
};
// Before the cutover only, of whichever runs: an attach's abort deletes exactly what the attach recorded and releases
// the bucket (state aborted), retrying deletes the provider refuses; a detach's abort, or a removal's, leaves the vault its
// bucket (the local copies it fetched stay). Records the request; the service carries it out.
[[nodiscard]] Status abort(const Actor& actor, const AbortRequest& request);

// ---- several buckets ----------------------------------------------------------------------------------------------------

// One remote as lists and vault info show it.
struct RemoteInfo {
    vault::model::VaultRemote remote;                       // its state as the running engine has it
    std::string provider{};                                 // the API key's; empty when the key is gone
    std::optional<std::string> publish{};                   // conditional | version_log | insufficient; none: not probed
    storage::remote_access::State access{};
    std::optional<db::query::sync::Event::LastPass> last_pass{};
    // What it still lacks. Only for a vault with several remotes whose engine runs.
    std::optional<vault::remotes::FillStatus> fill{};
};
[[nodiscard]] nlohmann::json toJson(const RemoteInfo& info);
// Every remote in the order they were added; no request to any bucket. Without permission checks: for ops that have
// checked the admin View permission on the vault.
[[nodiscard]] std::vector<RemoteInfo> remotesOf(const vault::model::S3Vault& vault);

struct RemoteList {
    unsigned int vault_id{};
    std::string vault_name;
    std::vector<RemoteInfo> remotes;                        // empty for a local vault
};
[[nodiscard]] RemoteList list(const Actor& actor, unsigned int vaultId);
[[nodiscard]] nlohmann::json toJson(const RemoteList& list);

struct AddRequest {
    unsigned int vault_id{};
    unsigned int api_key_id{};
    std::string bucket;
    std::optional<std::string> name;           // default: the provider's short name
    std::optional<std::string> storage_tier;   // none unless asked for
    bool start{false};                         // otherwise only the estimate
};
struct AddResult {
    unsigned int vault_id{};
    std::string vault_name;
    std::string bucket;
    std::string provider;                      // its display name
    std::optional<std::string> storage_tier;
    vault::remotes::FillEstimate estimate;
    bool sync_enabled{true};                   // the vault's sync, which fills the bucket
    std::optional<RemoteInfo> added;           // when started
};
// Gives a vault that has a bucket another one, filled by the ordinary sync passes. Every check but the capability probe
// runs without `start` too, and nothing is written then: only the new bucket is listed. Refusals: Denied, NotFound,
// Invalid, Conflict (the name is taken, the vault isn't loaded) and Refused with vault::remotes::addBlockers' and
// requireAddable's codes, or attach's for the bucket (bucket_listing_failed, bucket_not_empty, bucket_holds_this_vault,
// bucket_probe_failed, bucket_capability_insufficient).
[[nodiscard]] AddResult add(const Actor& actor, const AddRequest& request);
[[nodiscard]] nlohmann::json toJson(const AddResult& result);

struct SetRequest {
    unsigned int vault_id{};
    vault::remotes::Selector remote{};
    std::optional<std::optional<int>> read_rank;   // an inner nullopt: by price again
    std::optional<bool> paused;
    std::optional<std::string> storage_tier;       // "default" clears it; for what is uploaded from now on
};
// Changes one remote's settings. A paused bucket gets no request at all: its uploads, deletes and its part of the trash
// wait, reads go to the other buckets, and health reports it. Resuming starts its pass. Refusals: Denied, NotFound,
// Invalid, Conflict (being removed), Refused (remote_required, remote_not_found, managed_storage).
[[nodiscard]] RemoteInfo set(const Actor& actor, const SetRequest& request);

struct RemoveRequest {
    unsigned int vault_id{};
    vault::remotes::Selector remote{};
    bool fetch_first{false};                   // files that are only in it are brought to this server's disk first
    bool archived_ok{false};                   // files whose other bucket copies are all archived may stay like that
    std::optional<std::string> confirm{};      // the vault's name, typed; none: only what it would mean
};
struct RemoveResult {
    unsigned int vault_id{};
    std::string vault_name;
    vault::model::VaultRemote remote;
    vault::remotes::RemovalPlan plan;
    std::vector<vault::remotes::Blocker> blockers{};   // of the request as it was made
    bool started{false};
};
// Takes one of a vault's several buckets away: its passes stop, and what this server recorded about it is forgotten. The
// bucket stays as it is; nothing is written or deleted there. Files that no other bucket has are checked on this server's
// disk first. The RemoteAttachService carries it out (vault/RemoteDetach.hpp, Row::removal); status and abort follow it,
// and started again after a failure it resumes. Works for a filling, paused or restricted bucket, and asks it nothing but
// the files that `fetch_first` fetches. Without `confirm` nothing changes. Refusals: Denied, NotFound, Invalid (confirm),
// Conflict (a local vault, one runs already, the vault isn't loaded) and Refused with last_remote (detach it), only_copy,
// only_archived_copies, fetch_no_space, remote_required, remote_not_found or managed_storage.
[[nodiscard]] RemoveResult remove(const Actor& actor, const RemoveRequest& request);
[[nodiscard]] nlohmann::json toJson(const RemoveResult& result);

struct CatchUpRequest {
    unsigned int vault_id{};
    vault::remotes::Selector remote{};         // none: every bucket of the vault that is ahead
    bool other_server_off{false};              // the bucket changed meanwhile, and the person says the other server is off
    std::optional<std::string> confirm{};      // the vault's name, typed; none: only what it would mean
};
struct CatchUpResult {
    unsigned int vault_id{};
    std::string vault_name;
    struct Bucket {
        vault::model::VaultRemote remote;
        storage::bucket_ahead::Row found;
        vh::sync::vault_manifest::Preview plan;
        std::vector<vault::remotes::Blocker> blockers{};   // of the request as it was made
    };
    std::vector<Bucket> buckets;               // those ahead of this server; empty: there is nothing to decide
    bool started{false};
};
// Buckets that hold a newer state of the vault than this server remembers, written under its own name (storage/
// BucketAhead.hpp): the server was restored from an older backup, or another one runs with a copy of its database. Asks the
// buckets now. With `confirm` each one's state, exactly as it is now, is taken in by the vault's next pass, which is started:
// what changed there comes in, what is gone there goes to the trash here, and what changed here since is kept and sent.
// Refusals: Denied, NotFound, Invalid (confirm), Conflict (a local vault, one that isn't encrypted under opaque names, the
// vault isn't loaded, a pass is taking it in, the bucket doesn't answer or holds a refused root) and Refused with
// remote_not_found, bucket_not_ahead, bucket_still_changing (without other_server_off), why the state can't be taken in
// (manifest_key_missing, manifest_key_mismatch, manifest_head_incomplete, manifest_writer_floor), and why no pass would do it
// (remote_access_limited, sync_disabled).
[[nodiscard]] CatchUpResult catchUp(const Actor& actor, const CatchUpRequest& request);
[[nodiscard]] nlohmann::json toJson(const CatchUpResult& result);

struct CatchUpAllRequest {
    bool other_server_off{false};
    bool confirm{false};                       // false: only what it would mean
};
struct CatchUpAllResult {
    std::vector<CatchUpResult> vaults;         // those with a bucket ahead of this server
    struct Unasked { unsigned int vault_id{}; std::string vault_name; std::string why; };
    std::vector<Unasked> unasked;              // their buckets couldn't be asked now; nothing is known about them
    bool second_server{false};                 // a bucket changed while this server only watched
    bool started{false};
};
// The same for the whole server, which was restored as a whole: one report and one answer for every encrypted vault the actor
// may decide about. A vault with a blocker is left out (its `started` stays false) and the others start. Refusals: Denied (the
// actor may decide about none), and with `confirm` Refused with bucket_not_ahead (nothing waits), bucket_still_changing (one
// bucket showed that another server is running, which holds for them all) or the first blocker when no vault can start.
[[nodiscard]] CatchUpAllResult catchUpAll(const Actor& actor, const CatchUpAllRequest& request);
[[nodiscard]] nlohmann::json toJson(const CatchUpAllResult& result);

// ---- managed storage (ops::cloud_storage only) -------------------------------------------------------------------------
// The managed-storage service's own path (design/cloud/managed-remotes.md): no actor, permission or step-up, because
// the decision is the vault's managed-storage switch, which a person turned on (or the server's default for new
// vaults), and the bucket is the account's. Never reachable from a transport. An operator's attach, detach, abort and
// access changes refuse a vault in managed storage (managed_storage): its switch is the one control.

// Starts (or resumes) an attach with origin cloud to the managed bucket with the cloud-issued key: the same checks as
// attach (the managed hooks add the account key's grant first). Refusals as attach's (vault::remote::Refusal codes),
// Conflict for a vault that isn't a loaded local vault.
void attachForCloud(unsigned int vaultId, unsigned int apiKeyId, const std::string& bucket);
// Starts (or resumes) a detach: `inPlace` for a bucket out of reach (no request to it; files held only there are
// listed as lost). Refusals as detach's.
void detachForCloud(unsigned int vaultId, bool inPlace);
// Asks the attach of a managed vault to abort (the switch turned off before the cutover). False when none runs.
bool abortForCloud(unsigned int vaultId);

}
