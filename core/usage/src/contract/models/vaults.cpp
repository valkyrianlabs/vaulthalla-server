// ws models: vaults — the vault record, its remote sync policy, deletions, the removal plan and upstream API keys
// (core/src/vault/model, core/src/sync/model, core/src/protocols/ws/handler/vault). Checked against their
// serializers by core/tests/unit/contract/models_vaults.cpp.

#include "models.hpp"

namespace vh::contract::ws::detail {

namespace {

WsField vaultModelTimestamp(std::string name) {
    return str(std::move(name)).desc("ISO-8601 UTC (\"2026-10-20T12:00:00Z\").");
}

}

std::vector<WsModel> vaultModels() {
    std::vector<WsModel> out;

    out.push_back(model("Vault",
        "A vault (vault::model::to_json(Vault), core/src/vault/model/Vault.cpp). S3 vaults add their upstream members "
        "(to_json(S3Vault)) where the vault is serialized as its dynamic type: storage.vault.list rows and "
        "storage.vault.get. storage.vault.list and storage.vault.get add `owner` and `sync_state`; storage.vault.get adds an S3 vault's "
        "`sync` (handler::Vaults::detailsJson). storage.vault.add/update/restore send the base members only.",
        {uinteger("id"),
         str("name"),
         str("slug"),
         str("fuse_name").nullable().desc("The configured FUSE directory name; null = derived from the slug."),
         str("effective_fuse_name"),
         str("type").oneOf({"local", "s3"}),
         str("description"),
         uinteger("quota").desc("Bytes, 0 = unlimited."),
         uinteger("owner_id"),
         str("mount_point").desc("The backing directory name."),
         boolean("allow_fs_write"),
         boolean("is_active"),
         vaultModelTimestamp("created_at"),
         str("vault_uid").nullable().desc("The vault's uid (26 base32 symbols), as recovery kits and managed storage "
                                          "name it: an identifier, not a secret."),
         object("identity_check", "VaultIdentityCheck"),
         uinteger("api_key_id").opt().desc("S3 vaults: the first bucket's; see remotes."),
         str("bucket").opt().desc("S3 vaults: the first one; see remotes."),
         str("storage_tier_id").opt().nullable().desc("S3 vaults: the first bucket's; see remotes."),
         objectArray("remotes", "VaultRemoteInfo").opt()
             .desc("S3 vaults: every bucket, in the order they were added. list: what the vault records of each; get: as "
                   "vault.remote.list."),
         boolean("encrypt_upstream").opt().desc("S3 vaults: objects are encrypted with the vault key."),
         uinteger("local_limit_bytes").opt().nullable()
             .desc("S3 vaults: how much may stay on this server's disk; null: no limit."),
         uinteger("local_bytes").opt().nullable()
             .desc("S3 vaults with a limit: how much there was at the last check; null: not checked."),
         str("storage_layout").opt().oneOf({"transparent", "path_v0", "opaque_v1"})
             .desc("S3 vaults, read-only: how objects sit in the bucket (design/encryption/01 §4.6). transparent: "
                   "readable names, unencrypted objects; path_v0: encrypted objects under their file paths; "
                   "opaque_v1: opaque object ids. It follows encrypt_upstream; no request sets it."),
         str("owner").opt().desc("The owner's name (\"\" when it no longer resolves): list and get."),
         object("sync_state", "VaultSyncState").opt().desc("storage.vault.list and storage.vault.get."),
         str("remote").opt().desc("storage.vault.get: none (a local vault), attaching:<state> (a remote is being "
                                  "attached: vault.remote.status), attached (an S3 vault) or detaching:<state> (an "
                                  "S3 vault becoming local)."),
         object("sync", "RemoteSyncPolicy").opt().desc("storage.vault.get of an S3 vault."),
         object("manifest", "VaultManifestStatus").opt().desc("storage.vault.get of an opaque_v1 S3 vault: its "
                                                              "encrypted manifest (with several buckets, the first one's).")}));

    out.push_back(model("VaultSyncState",
        "Whether the vault's syncs work, for whoever may see the vault (ops::vaults::SyncStates, core/src/ops/VaultSyncState.cpp). "
        "failing and stalling are what the findings system.storage.sync_failing and system.storage.sync_stalling name the vault for.",
        {str("state").oneOf({"ok", "failing", "stalling", "unknown"}).desc(
             "failing: every recent sync failed; stalling: every recent sync of a bucket stopped before its end; ok: neither; "
             "unknown: no sync has succeeded yet, sync is off, or the syncs stop for what another finding reports."),
         integer("since").nullable().desc("Unix seconds: when the first failed or stopped sync in a row began. null for ok and unknown."),
         str("reason").nullable().desc("The server's reason in one line. null when there is none, or when the caller may read neither the "
                                       "vault's sync runs nor the health findings."),
         object("failure", "Failure").opt().nullable().desc("The same as data, for the same people.")}));

    out.push_back(model("VaultManifestStatus",
        "The encrypted manifest of an opaque_v1 vault (db::query::sync::ManifestApply::status): the recorded root, an "
        "apply in progress, the root's writers, entries waiting for an open file to close and the last apply of a root "
        "this server did not publish (design/sync/manifest-applier.md).",
        {uinteger("epoch").nullable().desc("The recorded root's epoch; null before the first."),
         uinteger("own_epoch").nullable().desc("The last root this server published itself."),
         uinteger("applying_epoch").nullable().desc("An apply that has not finished: nothing is published meanwhile."),
         strArray("writers").desc("The node ids the recorded root names as its writers."),
         uinteger("deferred").desc("Entries an apply deferred until their open file closes."),
         object("last_apply", "ManifestApplyReport").nullable().desc("null: no root was applied here yet."),
         objectArray("replicas", "ManifestReplica").desc("Each writer the recorded root names (a replicated vault has "
                                                         "several; experimental, design/cloud/mirrors.md)."),
         object("writers_change", "ManifestWritersChange").nullable().desc(
             "A join, leave or replica removal this server's publishes carry until a recorded root shows it."),
         object("ahead", "",
                {uinteger("epoch").nullable().desc("Of the bucket's newest root; null: sealed with a key this server doesn't have."),
                 str("published_at").nullable(),
                 integer("found_at").desc("Unix seconds."),
                 boolean("moved").desc("The bucket changed while this server only watched: another server writes to it."),
                 boolean("accepted").desc("Someone decided to take it in; the next pass does.")})
             .nullable()
             .desc("The bucket holds a newer state than this server remembers, written under its own name: nothing is written "
                   "there until someone decides (vault.remote.catch_up). null: it doesn't."),
         boolean("behind").desc("This server has not taken in everything the bucket's head says: an apply in "
                                "progress, skipped or stopped, entries waiting for an open file, a bucket that is ahead, or a "
                                "writers change not published yet."),
         objectArray("cloud_only", "ManifestCloudOnly").desc(
             "Servers the linked account's replica set lists as holding the vault that the recorded root doesn't name "
             "(joining, or removed here and not yet by the account holder); empty when unlinked.")}));

    out.push_back(model("ManifestCloudOnly", "A server the linked account lists for the vault that isn't one of its writers.",
        {str("deployment_id"), str("name"), str("node_id"),
         str("unlisted_by").nullable().desc("The server that reported removing it from the manifest; null: none did.")}));

    out.push_back(model("ManifestReplica", "One writer of a vault's manifest (manifest_writer_root, migration 150).",
        {str("node_id"),
         boolean("self").desc("This server."),
         uinteger("last_epoch").nullable().desc("Its last root this server recorded; null: none since this server "
                                                "held the vault."),
         str("last_root_sha256").nullable(),
         str("last_published_at").nullable().desc("ISO-8601 UTC, as the root says."),
         str("cloud").nullable().oneOf({"listed", "unlisted", "former", "not_listed"}).desc(
             "The linked account's replica set at the last poll: listed, listed but reported removed from the manifest "
             "(unlisted), removed there (former: the next publish drops it), or not listed; null: not linked or not "
             "polled yet.")}));

    out.push_back(model("ManifestWritersChange", "remote_manifest_state.writers_change (migration 150).",
        {str("kind").oneOf({"add", "remove"}), str("node")}));

    out.push_back(model("ManifestApplyReport",
        "The last apply of another writer's root (manifest_apply_report, migration 147).",
        {uinteger("epoch"),
         str("producer").desc("The node id that published the root."),
         boolean("recorded").desc("The root became the recorded one; false: an operation was skipped (a local write "
                                  "since the collect) and the next pass applies it again."),
         boolean("union_base").desc("No usable base copy: merged without one (nothing deleted)."),
         uinteger("applied"), uinteger("skipped"), uinteger("deferred"),
         uinteger("kept").desc("Left to the planner, or kept for a local edit."),
         uinteger("conflicts_decided"), uinteger("conflicts_open"),
         strArray("notes"),
         str("at").desc("ISO-8601 UTC."),
         str("stopped").nullable().desc("The reason the last apply stopped at its root (the pass stalls; alerted once): "
                                        "manifest_key_missing, manifest_key_mismatch, manifest_head_incomplete, "
                                        "manifest_hybrid_shared, manifest_writer_floor (the root was written by a "
                                        "newer Vaulthalla: upgrade this server; a refused publish records it too); "
                                        "null when it did not stop.")}));

    out.push_back(model("AccessibleVault",
        "A vault the caller reaches (ops::vaults::toJson(AccessibleVault), core/src/ops/Vaults.cpp): a summary of the "
        "vault (no backing directory or upstream details; storage.vault.get has them, behind manage) and what the "
        "resolvers that enforce access grant at its root. storage.vault.accessible.list rows, `vh vault list "
        "--accessible --json`.",
        {uinteger("id"),
         str("name"),
         str("slug"),
         str("effective_fuse_name").desc("The vault's directory under the FUSE mount."),
         str("type").oneOf({"local", "s3"}),
         str("description"),
         uinteger("quota").desc("Bytes, 0 = unlimited."),
         uinteger("owner_id").desc("0 when the owner account was deleted."),
         str("owner").desc("The owner's name; \"\" when it no longer resolves."),
         boolean("is_active"),
         vaultModelTimestamp("created_at"),
         boolean("browse").desc("Filesystem List at the vault root (rbac::resolver::Vault, FilesystemAction::List on "
                                "the root's FUSE path): the file browser can open it."),
         boolean("manage").desc("Admin vault View (rbac::resolver::Admin, admin.vaults.<scope>.view): its settings "
                                "and storage.vault.get."),
         strArray("via", {"owner", "vault_role", "group_role", "admin_policy", "super_admin"})
             .desc("Every path by which the caller reaches the vault, in this order; never empty. admin_policy: the "
                   "admin role's vault permissions grant manage, or its global vault filesystem policy grants browse "
                   "where no vault role applies."),
         str("vault_uid").nullable().desc("The vault's uid (26 base32 symbols): an identifier, not a secret."),
         object("identity_check", "VaultIdentityCheck").desc(
             "A protected vault is listed whatever its lock state; browse is false until the session passed the "
             "identity check (and for agents always)."),
         object("sync_state", "VaultSyncState").opt().desc("storage.vault.accessible.list.")}));

    out.push_back(model("VaultIdentityCheck",
        "Whether the vault's contents need an identity check (design/core/identity-gates.md; auth::identity::describe, "
        "core/src/auth/identity/Gate.cpp), and the calling session's state. Listing, reading or writing a protected "
        "vault's contents without it answers step_up_required {family: identity, vault_id}; an agent gets "
        "identity_check_required_person, the local CLI identity_check_required_console.",
        {boolean("required").desc("The contents need an identity check (by the vault's setting or the node-wide one)."),
         str("by").nullable().oneOf({"vault", "node"}).desc(
             "vault: vault.identity.set; node: auth.identity_check.all_vaults; null: not protected."),
         boolean("allow_s3").desc("The S3 gateway may still reach it while protected."),
         boolean("allow_shares").desc("Share links may still be made for and used on it while protected."),
         boolean("verified").desc("The calling session is identity verified on this node (false for anyone who can't "
                                  "be: agents, the local CLI)."),
         uinteger("expires_in").nullable().desc("Seconds the calling session's check lasts without use (sliding); "
                                               "null when not verified.")}));

    out.push_back(model("VaultIdentityAnswer",
        "vault.identity.set and vault.identity.status (ops::vault_identity::toJson, core/src/ops/VaultIdentity.cpp).",
        {uinteger("vault_id"),
         object("identity_check", "VaultIdentityCheck"),
         boolean("changed").desc("set: the change was applied (false: it was already so); status: false."),
         object("cut_off", "", {objectArray("s3_credentials", "VaultIdentityCutOffCredential").desc(
                                    "Enabled S3 gateway credentials that reached the vault through a bucket bound to "
                                    "it and no longer do."),
                                objectArray("share_links", "VaultIdentityCutOffLink").desc(
                                    "Live share links on the vault that no longer work.")}),
         strArray("warnings").opt().desc("Present when S3 or share links are allowed on the protected vault: they "
                                         "bypass the identity check.")}));
    out.push_back(model("VaultIdentityCutOffCredential", "An S3 gateway credential a change cut off.",
        {uinteger("id"), str("name"), str("access_key").desc("The access key id (never the secret)."),
         uinteger("principal_user_id")}));
    out.push_back(model("VaultIdentityCutOffLink", "A share link a change cut off.",
        {str("id"), str("name").nullable()}));

    out.push_back(model("RemoteSyncPolicy",
        "An S3 vault's sync policy (sync::model::to_json(RemotePolicy), core/src/sync/model/RemotePolicy.cpp, over "
        "to_json(Policy) in Policy.cpp).",
        {uinteger("id"),
         uinteger("vault_id"),
         str("interval").desc("Sync interval as text (\"5m 0s\", \"1d 0h 0m 0s\")."),
         boolean("enabled"),
         vaultModelTimestamp("last_sync_at"),
         vaultModelTimestamp("last_success_at"),
         vaultModelTimestamp("created_at"),
         vaultModelTimestamp("updated_at"),
         str("strategy").oneOf({"hybrid", "cache", "mirror", "sync"})
             .desc("sync: only servers before 1.44 send it. It does the same as mirror."),
         str("conflict_policy").oneOf({"auto", "keep_local", "keep_remote", "ask", "keep_newest"})
             .desc("For a file that changed here and in the bucket; auto: the newer one wins; before 1.44 it was called keep_newest. Without a "
                   "meaning for an encrypted bucket."),
         uinteger("list_every_seconds").opt().nullable()
             .desc("How often the bucket is listed, to notice what was changed there by hand; 0: only on request. null: hourly up to "
                   "100,000 objects, daily above. Absent before 1.44."),
         object("s3_request_budget", "",
                {uinteger("list_requests").nullable(), uinteger("head_requests").nullable(),
                 uinteger("get_requests").nullable(), uinteger("put_requests").nullable(),
                 uinteger("copy_requests").nullable(), uinteger("delete_requests").nullable(),
                 uinteger("downloaded_bytes").nullable()})
             .desc("Per-pass S3 request limits; null = unlimited."),
         uinteger("max_remote_index_age_seconds").nullable()}));

    out.push_back(model("VaultDeletion",
        "A scheduled, running or finished vault deletion (vault::model::to_json(Deletion), "
        "core/src/vault/model/Deletion.cpp).",
        {uinteger("vault_id"),
         str("vault_name"),
         uinteger("owner_id").nullable(),
         str("owner"),
         str("type").oneOf({"local", "s3"}),
         str("provider").nullable(),
         str("bucket").nullable(),
         boolean("encrypt_upstream").nullable(),
         boolean("delete_upstream"),
         uinteger("deleted_by").nullable(),
         vaultModelTimestamp("deleted_at"),
         vaultModelTimestamp("purge_after"),
         vaultModelTimestamp("key_retain_until"),
         uinteger("key_version").nullable(),
         vaultModelTimestamp("key_exported_at").nullable(),
         boolean("key_retained"),
         boolean("upstream_key_at_risk").desc("Encrypted upstream data whose key was never exported and is kept."),
         str("export_command"),
         str("state").oneOf({"pending", "purging", "purged"}),
         boolean("restorable"),
         vaultModelTimestamp("purge_started_at").nullable(),
         vaultModelTimestamp("upstream_purged_at").nullable(),
         vaultModelTimestamp("purged_at").nullable(),
         vaultModelTimestamp("key_purged_at").nullable(),
         vaultModelTimestamp("next_attempt_at").nullable(),
         uinteger("attempts"),
         str("last_error").nullable()}));

    out.push_back(model("VaultRemovalPlan",
        "What deleting a vault would do (protocols::ws::handler::Vaults::removalPlanJson over "
        "ops::vaults::RemovalPlan).",
        {uinteger("vault_id"),
         str("name"),
         str("type").oneOf({"local", "s3"}),
         str("provider").nullable().desc("S3: the API key's provider; null for local vaults."),
         str("bucket").nullable().desc("S3: the bucket; null for local vaults."),
         boolean("encrypted_upstream").desc("S3 objects are encrypted with the vault key."),
         uinteger("key_version"),
         boolean("key_exported").desc("Whether the current key version was ever exported."),
         vaultModelTimestamp("key_exported_at").nullable(),
         str("retention_window").desc("The restore window as config text (\"30d\")."),
         integer("retention_window_seconds"),
         str("key_retention_window"),
         integer("key_retention_window_seconds"),
         str("export_command").desc("The CLI command that exports the vault key.")}));

    out.push_back(model("RolesAnywhere",
        "How an AWS API key or SES email signs in with IAM Roles Anywhere (aws::to_json(RolesAnywhere), "
        "core/src/aws/RolesAnywhere.cpp). No secrets.",
        {str("trust_anchor_arn"), str("profile_arn"), str("role_arn"),
         uinteger("duration_seconds").opt().nullable().min(900).max(43200)
             .desc("Session length; null: the profile's own."),
         str("certificate_source").opt().oneOf({"managed", "files"})
             .desc("managed: this node issues the certificates; files: PEM files on the server."),
         str("certificate_path").opt().nullable(), str("private_key_path").opt().nullable(),
         str("chain_path").opt().nullable(),
         str("subject").opt().nullable()
             .desc("managed: the certificates' common name, which the role's trust policy pins. Set by the server.")}));
    out.push_back(model("APIKey",
        "An upstream S3 API key's metadata; the secret is never sent (vault::model::to_json(APIKey), "
        "core/src/vault/model/APIKey.cpp).",
        {uinteger("api_key_id"),
         uinteger("user_id"),
         str("name"),
         vaultModelTimestamp("created_at"),
         str("provider").oneOf({"AWS", "Cloudflare R2", "Wasabi", "Backblaze B2", "DigitalOcean", "MinIO", "Ceph",
                                "Storj", "Other"}),
         str("auth").oneOf({"access_key", "roles_anywhere"}),
         object("roles_anywhere", "RolesAnywhere").nullable(),
         str("access_key").desc("Empty for a Roles Anywhere key."),
         str("region"),
         str("endpoint"),
         boolean("admin_enabled").desc("Provider administration (#237) is on."),
         str("provider_account_id").nullable(),
         boolean("has_provider_token"),
         vaultModelTimestamp("admin_validated_at").nullable(),
         str("origin").oneOf({"customer", "cloud"})
             .desc("Who issued the key: a person (customer) or managed storage for a vault's bucket (cloud)."),
         boolean("editable").desc("False for a key managed storage issued: shown, never changed by people (its "
                                  "update and removal are refused).")}));

    // A mirrored vault beside its row (mirror.list and mirror.get; ops::mirrors::toJson(Status), core/src/ops/Mirrors.cpp).
    out.push_back(model("MirrorFirstCopy",
        "A mirrored vault's first copy (ops::mirrors::toJson(Status)): on the mirror, how far it got; on the core, "
        "whether its mirror acknowledged it (the core can't tell how many entries arrived).",
        {boolean("finished"),
         integer("entries_copied").nullable().desc("mirror: the baseline entries applied so far; core: null."),
         integer("entries_total").nullable().desc("The baseline's entries while it is kept; null once dropped.")}));
    out.push_back(model("MirrorSettings",
        "The settings that apply to a mirrored vault's row (ops::mirrors::toJson(Status)): on a mirror, the versions it "
        "keeps of what its core replaces or deletes; for the row's linked server, this server's link settings.",
        {object("versions", "",
                {boolean("enabled"), integer("keep_last").nullable(), integer("max_age_days").nullable(),
                 integer("quota_bytes").nullable(), integer("set_by").nullable(), integer("set_at").nullable()})
             .nullable()
             .desc("A mirror row only (mirror.versions.set); null on the core."),
         boolean("accept_all").desc("This server accepts every vault the linked server offers (mirror.accept_all.set)."),
         boolean("keep_removed").desc("This server keeps the vaults the linked server removes (mirror.keep_removed.set)."),
         boolean("mirror_all").desc("This server, as core, offers the linked server every vault "
                                    "(mirror.mirror_all.set).")}));

    // #554 retention of keyed mirrors (mirror/retention/Retention.hpp).
    out.push_back(model("MirrorCopyPolicy",
        "How long this server keeps a mirror it holds once orphaned, and where each part comes from (#554; "
        "mirror::retention::policyJson).",
        {uinteger("vault_id").desc("The vault here."),
         integer("core_ask_days").nullable().desc("The days its core asks (null: off)."),
         boolean("keep_removed").desc("Kept, orphaned, when its core asks to remove it."),
         integer("own_days").nullable().desc("This server's own retention in days (null: none)."),
         str("at_end").oneOf({"discard", "hold"}).desc("When the retention ends: discard, or hold with no deadline."),
         integer("days").nullable().desc("The retention that applies: the longer of the core's ask and this server's "
                                         "own; null: none (kept until someone detaches, relinks or removes it)."),
         object("sources", "", {str("keep_removed").oneOf({"mirror", "server", "default"}),
                                str("own_days").oneOf({"mirror", "server", "default"}),
                                str("at_end").oneOf({"mirror", "server", "default"})})
             .desc("Where each setting comes from: this mirror's own, its linked server's, or the default."),
         integer("orphaned_at").nullable().desc("When the copy was orphaned (the retention's clock starts)."),
         integer("discard_at").nullable().desc("When the sweeper removes it; null while live or held."),
         boolean("held").desc("Orphaned with no deadline: kept until someone detaches, relinks or removes it.")}));

    out.push_back(model("MirrorRetention",
        "A mirrored vault's retention once orphaned, as one server sees it (#554; mirror::retention::mirroredJson). Core: "
        "the ask and what the mirror node reported (at the end of the mirror: the ask it ended with and the node's date "
        "or held); mirror node: the core's ask and this server's policy.",
        {str("side").oneOf({"core", "mirror"}),
         integer("ask_days").nullable().desc("core: the days asked of the mirror node (null: off)."),
         str("ask_source").nullable().oneOf({"mirror", "server", "default", "at_end"}).desc(
             "core: this mirror's own ask, its linked server's, none, or (a mirror ended here) the ask the cancel "
             "carried."),
         boolean("told").nullable().desc("core: the mirror node acknowledged the ask in effect; null: a node without "
                                         "the feature, or a mirror that ended."),
         object("holder", "", {boolean("keep_removed"), integer("days").nullable(),
                               str("at_end").oneOf({"discard", "hold"}), integer("reported_at").nullable()})
             .nullable()
             .desc("core: what the mirror node last reported it will do once the copy is orphaned; null: nothing "
                   "reported yet (or a node without the feature)."),
         integer("core_ask_days").nullable().desc("mirror: the days the core asks (null: off)."),
         object("policy", "MirrorCopyPolicy").nullable().desc("mirror: this server's policy for the copy."),
         integer("discard_at").nullable().desc("An orphaned copy's date: when it is removed (core: as the node said at "
                                               "the cancel)."),
         boolean("held").desc("An orphaned copy kept with no deadline.")}));

    out.push_back(model("MirrorServerRetention",
        "This server's keyed mirror retention settings for one linked server (#554; "
        "ops::mirrors::toJson(MirrorPeerRetention)). A mirror's own setting overrides each.",
        {object("peer", "", {uinteger("id"), str("node_id"), str("name")}),
         integer("ask_days").nullable().desc("As core: the days asked of that server for its mirrors (null: off)."),
         boolean("keep_removed").desc("As mirror node: keep that server's mirrors it asks to remove "
                                      "(mirror.keep_removed.set)."),
         integer("own_days").nullable().desc("As mirror node: this server's own retention in days (null: none)."),
         str("at_end").oneOf({"discard", "hold"}).desc("As mirror node: what happens when an orphaned copy's retention "
                                                       "ends."),
         integer("set_by").nullable(), integer("set_at").nullable()}));

    return out;
}

}
