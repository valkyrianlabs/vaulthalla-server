// ws models: vault key backup (Vaulthalla Desktop S2/S6; .claude/context/key-backup.md). The ops::vault_keys::toJson
// overloads (core/src/ops/VaultKeys.cpp). Checked against those serializers by
// core/tests/unit/contract/models_keys.cpp. Key bytes appear only in VaultKeyExport (paired devices and the CLI).

#include "models.hpp"

namespace vh::contract::ws::detail {

namespace {

WsField vaultKeyCheck(std::string name) {
    return str(std::move(name)).desc("32 lowercase hex digits: BLAKE2b-128 keyed by the 32-byte key over "
                                     "\"vh-key-check-v1\" ‖ vault_id (ASCII decimal) ‖ UInt32BE(version).");
}

WsField vaultKeyReason() {
    return str("reason").oneOf({"current", "rotation", "recovery"}).desc(
        "Why the version is needed: the current key, the outgoing key of an unfinished rotation (or a version live "
        "files are still sealed under), or a retired key recovery data references. A version that is several reports "
        "the first.");
}

WsField vaultKeyTime(std::string name) { return uinteger(std::move(name)).desc("Unix seconds."); }

WsField vaultRemoteState() {
    return str("state").oneOf({"filling", "active", "paused", "removing"})
        .desc("filling: files are still being sent there; active: it holds them all; paused: no request goes to it; "
              "removing: it is being taken out of the vault.");
}

// Import document members (VaultKeyImportDocument): optional, and null reads as absent.
WsField importKeyCheck(const std::string& what) {
    return vaultKeyCheck("key_check").opt().nullable().desc("32 lowercase hex digits. " + what);
}

WsField importAttestation() { return object("attestation", "VaultKeyAttestation").opt().nullable(); }

WsField vaultKeyAttestation(std::string name) {
    return object(std::move(name), "VaultKeyAttestation").nullable()
        .desc("This node's attestation of the version (public, like the key check); null when none is recorded.");
}

// Three functions: an unoptimized build keeps every model's temporaries on the stack at once, and all of them together are
// more than a secondary thread has on macOS (512 KiB).
void recoveryAndCloudModels(std::vector<WsModel>& out) {
    out.push_back(model("VaultKeyAttestation",
        "This node's Ed25519 signature over one key version (vault/KeyAttestation.hpp): \"vh-key-attest-v1\" ‖ node_id "
        "‖ UInt64BE(vault_id) ‖ UInt32BE(version) ‖ key_check (16 bytes). `vh vault keys import` restores a version as "
        "canonical only when it verifies under one of this node's attestation keys.",
        {uinteger("key_id").min(1).max(2147483647)
             .desc("Which of this node's attestation keys signed (key_attestation_keys.id, a PostgreSQL integer). An "
                   "import reads any other value as a malformed attestation: that version needs salvage."),
         str("signature").desc("base64 (64 bytes)."),
         str("public_key").opt().nullable()
             .desc("base64 (32 bytes): the signing key's public key (key_attestation_keys), so the backup can anchor "
                   "provenance on another node (spec 03 §5.4). An import on this node requires it to be this node's key "
                   "of key_id; absent in exports from before #370, which still import here.")}));

    out.push_back(model("VaultKeyAttestationKey",
        "One of this node's attestation signing keys (key_attestation_keys): what a recovery kit pins as "
        "attestation_public_keys (spec 03 §5.3). Public.",
        {uinteger("key_id").min(1).max(2147483647), str("public_key").desc("base64 (32 bytes, Ed25519)."),
         vaultKeyTime("retired_at").nullable().desc("When a newer signing key replaced it (its signatures stay valid).")}));

    out.push_back(model("VaultKeyCheckpoint",
        "The vault's manifest v2 chain position (opaque_v1 vaults): a recovery kit's checkpoint bounds rollback (spec 03 "
        "§4.5).",
        {uinteger("epoch").min(1), str("root_sha256").desc("64 lowercase hex digits: SHA-256 of the root object.")}));

    out.push_back(model("VaultKeyBucketCheckpoint",
        "The manifest v2 chain position of one of the vault's buckets, and which bucket that is: an entry of a recovery "
        "kit's bucket_checkpoints (spec 03 §5.3), which takes every member but remote.",
        {str("remote").desc("The bucket's name in the vault (vault.remote.list)."),
         str("bucket").desc("The bucket's name at its provider."),
         str("endpoint").desc("The host of the S3 endpoint it is reached at (lower case, a port only when it isn't the "
                              "scheme's own): two providers may each have a bucket of that name."),
         uinteger("epoch").min(1), str("root_sha256").desc("64 lowercase hex digits: SHA-256 of the root object."),
         str("at").nullable().desc("When this server recorded it (ISO 8601).")}));

    out.push_back(model("VaultRecoveryMaterial",
        "D2 (spec 03 §5.5): whether the vault has recovery material independent of this host. "
        "ops::vault_keys::toJson(RecoveryMaterial) (core/src/ops/VaultKeys.cpp).",
        {boolean("required").desc("A self-hosted S3 vault that encrypts upstream: it needs a recovery recipient or a "
                                  "current export."),
         str("state").oneOf({"not_required", "recipient", "export", "recovery_material_missing"})
             .desc("recipient: a recovery recipient's envelopes cover every needed key version; export: the current "
                   "version was exported (a rotation makes an export stale); recovery_material_missing: neither "
                   "(health is degraded); not_required: a local or transparent vault (the export guidance applies)."),
         uinteger("recipients").desc("Usable (customer, not revoked) recovery recipients."),
         intArray("uncovered_versions").desc("Needed key versions without an envelope for a usable recipient (only "
                                             "with recipients)."),
         boolean("export_current").desc("The recorded export is of the current key version."),
         boolean("rotation_needed").desc("A revoked recipient still holds envelopes of key versions the vault uses: "
                                         "only a key rotation cuts it off from new data."),
         str("detail").nullable().desc("What is missing and what to do.")}));

    out.push_back(model("VaultRecoveryRecipient",
        "A recovery recipient: an independently revocable grant of the vault's key versions to a customer-held X25519 "
        "public key (spec 03 §5.7). ops::recovery_recipients::toJson(Recipient) (core/src/ops/RecoveryRecipients.cpp). "
        "Public: never a seed or key.",
        {str("grant_id").desc("26 base32 symbols."),
         str("recipient_id").desc("64 lowercase hex digits: SHA-256 of the public key (KEV1 recipient_id)."),
         str("public_key").desc("base64 (32 bytes, X25519)."),
         uinteger("suite").desc("KEV1 suite: 1 (X25519 + HKDF-SHA-256 + AES-256-GCM)."),
         str("class").oneOf({"customer"}).desc("Customer-controlled: the only class implemented."),
         str("label").nullable(), vaultKeyTime("added_at"),
         str("authorized_by").desc("Who enrolled it: user:<id> via cli|device."),
         vaultKeyTime("revoked_at").nullable(), str("revoked_by").nullable(),
         intArray("envelope_versions").desc("Key versions wrapped to it (KEV1 envelopes in the vault's bucket)."),
         uinteger("account_key_generation").nullable().desc(
             "Set on the grant of the linked account's pinned recovery key: the generation it was pinned at."),
         uinteger("account_policy_sequence").nullable().desc(
             "Set on a grant the account's signed recovery policy added (the sequence that added it); only the policy "
             "revokes it.")}));

    // ---- the linked account's recovery key (design/cloud/key-manager.md; ops::cloud_keys, core/src/ops/CloudKeys.cpp)
    out.push_back(model("CloudKeyGeneration",
        "One generation of the linked account's recovery key as this server verified it: "
        "ops::cloud_keys::toJson(Generation). Public values only.",
        {uinteger("generation"),
         str("fingerprint").desc("Eight groups of four lowercase hex digits, computed here from the key statement."),
         str("state").oneOf({"pending", "pinned", "superseded", "refused"}).desc(
             "pending: verified, waiting for a super admin's confirmation; pinned: what this server wraps to; "
             "superseded: a pin a later generation replaced; refused: a newer generation (rotation or replacement) "
             "waiting for a confirmation."),
         str("link").oneOf({"initial", "rotation", "replacement"}).desc(
             "How it follows the generation before it, as the signatures show. On a refused generation: rotation when "
             "every generation from the pinned one to it is signed by the one before, replacement otherwise."),
         str("reason").oneOf({"initial", "routine", "compromise", "unknown"}).desc("The statement's signed reason."),
         str("x25519_public").desc("base64url (32 bytes): the recovery recipient key."),
         str("confirmed_by").nullable().desc("user:<id> via cli|device, or chain:<previous generation> (a pin reached "
                                             "through a signed rotation before rotations needed a confirmation)."),
         vaultKeyTime("confirmed_at").nullable()}));

    out.push_back(model("CloudKeyStatus",
        "The linked account's recovery key on this server: ops::cloud_keys::toJson(Status). Read from the database "
        "only; public values only.",
        {str("state").oneOf({"unlinked", "unchecked", "none", "pending", "pinned", "change_pending", "tampered"}),
         str("account_public_id").nullable().desc("The account's public id (UUID text) the key statements name."),
         str("deployment_id").nullable().desc("The Cloud deployment id this server is linked as."),
         object("pinned", "CloudKeyGeneration").nullable(),
         object("waiting", "CloudKeyGeneration").nullable().desc("The first key, or a rotation or replacement (its "
                                                                 "link says which), waiting for a fingerprint "
                                                                 "confirmation."),
         objectArray("generations", "CloudKeyGeneration"),
         object("policy", "",
                {uinteger("sequence"), uinteger("generation"), str("sha256").desc("64 lowercase hex digits."),
                 str("issued_at"),
                 objectArray("recipients", "", {str("recipient_id").desc("64 lowercase hex digits."), str("label")})})
             .nullable()
             .desc("The highest signed recovery policy this server accepted, or null."),
         object("waiting_policy", "",
                {uinteger("sequence"), uinteger("generation"), str("sha256").desc("64 lowercase hex digits."),
                 str("issued_at"),
                 objectArray("recipients", "", {str("recipient_id").desc("64 lowercase hex digits."), str("label")}),
                 str("fingerprint").desc("The first 16 bytes of its SHA-256, in eight groups of four hex digits."),
                 objectArray("added", "", {str("recipient_id").desc("64 lowercase hex digits."), str("label")})
                     .desc("Recipients it names that the accepted policy doesn't: nothing is wrapped to them until it "
                           "is confirmed."),
                 objectArray("removed", "", {str("recipient_id").desc("64 lowercase hex digits."), str("label")})
                     .desc("Recipients of the accepted policy it no longer names: already revoked."),
                 str("source").desc("Where it came from: Vaulthalla Cloud, or a restored manifest root."),
                 vaultKeyTime("stored_at")})
             .nullable()
             .desc("A newer signed recovery policy that names recipients the accepted one doesn't, waiting for a super "
                   "admin's confirmation (cloud.key.policy.confirm), or null."),
         objectArray("vaults", "",
                     {vaultId(), str("vault_name"), uinteger("account_key_generation").nullable(),
                      uinteger("policy_grants"), uinteger("applied_sequence").nullable()})
             .desc("Vaults with account-managed recovery grants."),
         str("offline_copy").oneOf({"confirmed", "none", "unknown"}),
         vaultKeyTime("offline_copy_at").nullable(), vaultKeyTime("checked_at").nullable(),
         str("check").nullable().desc("The last check: ok, none, unreachable, refused, rejected or tampered."),
         str("check_detail").nullable(),
         str("issue").nullable().desc("cloud_account_key_tampered, cloud_account_key_change_pending or "
                                      "cloud_recovery_policy_pending (the first that applies)."),
         str("next_step").nullable()}));

    out.push_back(model("CloudKeyConfirm",
        "A confirmed account recovery key: ops::cloud_keys::toJson(Confirmed).",
        {object("generation", "CloudKeyGeneration"),
         boolean("replacement").desc("It replaced an earlier pin."),
         intArray("vaults").desc("Vaults whose account-key grant moved to it.")}));

    out.push_back(model("CloudKeyPolicyConfirm",
        "A confirmed recovery policy: ops::cloud_keys::toJson(PolicyConfirmed).",
        {object("policy", "",
                {uinteger("sequence"), uinteger("generation"), str("sha256").desc("64 lowercase hex digits."),
                 str("issued_at"),
                 objectArray("recipients", "", {str("recipient_id").desc("64 lowercase hex digits."), str("label")})})
             .desc("The policy now accepted (the floor)."),
         str("fingerprint").desc("Its fingerprint, as confirmed."),
         uinteger("added").desc("Grants added across the covered vaults."),
         uinteger("revoked").desc("Grants revoked across the vaults.")}));

    out.push_back(model("CloudLinkStatus",
        "Whether this server is linked to an account, from the database only: ops::cloud::toJson(LinkStatus). Super "
        "admins and the encryption-key View permission see the identifiers; any other session sees `linked` alone.",
        {boolean("linked"),
         str("installation_id").opt().nullable(), str("deployment_id").opt().nullable(),
         str("account_public_id").opt().nullable(),
         object("account_key", "", {uinteger("generation"), str("fingerprint")})
             .opt()
             .nullable()
             .desc("The pinned account recovery key, or null.")}));

    out.push_back(model("CloudStorageRequest",
        "An enrollment request made in the web console: ops::cloud_storage::toJson(Request). It waits for `vh cloud "
        "storage approve` or a paired device (cloud.storage.request.approve).",
        {uinteger("id"), str("kind").oneOf({"vault", "new_vaults"}).desc("A vault's switch, or the standing policy."),
         uinteger("vault_id").nullable(), str("vault_name").nullable(),
         str("requested_by").desc("Who asked (user:<name>)."), vaultKeyTime("requested_at"),
         vaultKeyTime("expires_at").desc("72 hours after it was asked."),
         uinteger("account_key_generation").desc("The account recovery key pinned when it was asked."),
         str("account_key_fingerprint").desc("Its fingerprint: the request is void once another key is pinned."),
         str("state").oneOf({"pending", "approved", "cancelled", "expired", "void"}),
         str("resolved_by").nullable(), vaultKeyTime("resolved_at").nullable(), str("reason").nullable(),
         str("approve").desc("The command that authorizes it on the server.")}));

    out.push_back(model("CloudStorageNewVaults",
        "The standing policy after a change: ops::cloud_storage::toJson(NewVaultsResult).",
        {boolean("new_vaults").desc("The setting as stored."),
         str("state").oneOf({"on", "off", "suspended"}).desc("suspended: another account key is pinned now."),
         object("request", "CloudStorageRequest").nullable().desc("Asked in the web console: waiting for approval.")}));

    out.push_back(model("CloudStorageVault",
        "A vault as managed storage sees it: ops::cloud_storage::toJson(VaultEntry).",
        {vaultId(), str("vault_name"), str("vault_uid").desc("26 base32 symbols."),
         str("storage").oneOf({"managed", "own", "local"})
             .desc("managed: it has a managed-storage row; own: an S3 vault on the customer's own storage; local: a "
                   "local vault managed storage hasn't considered."),
         str("switch").nullable().oneOf({"on", "off", "offered", "declined"}),
         str("state").desc("managed: unregistered | registered | waiting | keyed | attaching | active | detaching | "
                           "off | moved | ejected | ended | failed; otherwise own or local."),
         str("reason").nullable().desc("Why it waits (e.g. empty, payment_required, over_quota, bucket_limit)."),
         str("summary").desc("The state in words."),
         uinteger("local_bytes").desc("The vault's content held on this server."),
         str("access").nullable().oneOf({"full", "read_only", "none"}).desc("An S3 vault's remote access gate."),
         str("key_state").oneOf({"none", "issued", "active", "superseded"}),
         str("key_access").nullable().oneOf({"full", "read_delete"}),
         uinteger("retention_days").nullable().desc("The noncurrent-version retention the vault asks for."),
         uinteger("retention_sent").nullable().desc("What the account's service holds."),
         boolean("retention_pending"),
         str("recovery").nullable().oneOf({"ready", "behind", "none"}).desc("The automatic recovery enrollment."),
         object("progress", "VaultRemoteProgress").nullable().desc("While uploading or making it local again."),
         object("lost", "", {objectArray("files", "", {uinteger("file_id"), str("path"), uinteger("size_bytes")}),
                             uinteger("envelopes_left_in_bucket").opt()})
             .nullable()
             .desc("After a conversion in place: the files that were held only in the bucket."),
         str("last_error").nullable(), vaultKeyTime("active_at").nullable(), vaultKeyTime("moved_at").nullable(),
         vaultKeyTime("ejected_at").nullable(), vaultKeyTime("ended_at").nullable(),
         object("request", "CloudStorageRequest").nullable().desc("A pending web console request to switch it on.")}));

    out.push_back(model("CloudStorageStatus",
        "Managed storage on this server: ops::cloud_storage::toJson(Status). Reads the database only.",
        {boolean("linked"), str("account_key").oneOf({"unlinked", "unconfirmed", "pinned", "tampered"}),
         boolean("available").desc("Linked, the account recovery key confirmed and the account entitled."),
         str("entitlement").nullable().desc("active | past_due | restricted | suspended | ended; null: no plan."),
         str("plan").nullable(), uinteger("quota_bytes").nullable(),
         uinteger("used_bytes").nullable().desc("The account's figure, as of usage_day."), str("usage_day").nullable(),
         str("storage_access").nullable().oneOf({"full", "read_delete", "none"}), str("cause").nullable(),
         uinteger("managed_local_bytes").desc("This server's own figure: the managed vaults' content held here."),
         boolean("new_vaults").desc("The standing policy's setting as stored."),
         str("new_vaults_state").oneOf({"on", "off", "suspended"})
             .desc("on: new vaults use managed storage; suspended: another account key is pinned since it was set."),
         object("new_vaults_policy", "", {str("set_by"), vaultKeyTime("set_at"),
                                          str("channel").oneOf({"cli", "device", "upgrade"}),
                                          uinteger("account_key_generation"), str("account_key_fingerprint")})
             .nullable()
             .desc("Who turned the standing policy on, when, through which authority and against which account key."),
         object("new_vaults_request", "CloudStorageRequest").nullable()
             .desc("A pending web console request to turn the standing policy on."),
         objectArray("requests", "CloudStorageRequest").desc("Pending enrollment requests, oldest first."),
         boolean("offer_open"),
         objectArray("offered", "CloudStorageVault").desc("Vaults waiting for a person's decision."),
         objectArray("vaults", "CloudStorageVault"),
         object("billing").nullable().desc("The account's billing summary as last fetched."),
         object("ejection").nullable().desc("An ejection's progress, as the service reports it."),
         vaultKeyTime("fetched_at").nullable().desc("When the account's state was last confirmed."),
         str("fetch_error").nullable(),
         object("ended", "", {vaultKeyTime("since"), vaultKeyTime("converts_at").desc("Without a confirmation."),
                              str("confirmed_by").nullable()})
             .nullable()
             .desc("The plan ended and the conversion to local waits: an admin's confirmation, or the grace period."),
         str("next_step").nullable()}));

    out.push_back(model("CloudStorageEndedConfirmation", "ops::cloud_storage::toJson(EndedConfirmation).",
        {boolean("confirmed"), vaultKeyTime("since").nullable(),
         uinteger("vaults").desc("The managed vaults it converts.")}));

    out.push_back(model("CloudStorageOffer", "An answer to the offer: ops::cloud_storage::toJson(OfferResult).",
        {intArray("vaults").desc("The vaults the answer changed."),
         intArray("requests").desc("Accepted in the web console: the enrollment requests made instead."),
         boolean("offer_open")}));

    out.push_back(model("CloudStorageHandoff", "A billing page address: ops::cloud_storage::toJson(Handoff).",
        {str("kind").oneOf({"checkout", "portal"}), str("url").desc("Open it in a browser; never stored."),
         vaultKeyTime("expires_at").nullable()}));

    out.push_back(model("VaultRecoveryRecipientList",
        "A vault's recovery recipients: ops::recovery_recipients::toJson(RecipientList).",
        {vaultId(), str("vault_name"),
         str("vault_uid").desc("26 base32 symbols: how a recovery kit names the vault."),
         objectArray("recipients", "VaultRecoveryRecipient").desc("Oldest first, revoked ones included."),
         object("recovery", "VaultRecoveryMaterial")}));

    out.push_back(model("VaultRecoveryRecipientAdd",
        "An enrollment: ops::recovery_recipients::toJson(AddResult).",
        {object("recipient", "VaultRecoveryRecipient"),
         uinteger("envelopes_written").desc("KEV1 envelopes written to the vault's bucket now."),
         intArray("versions").desc("The key versions wrapped to the recipient."),
         str("note").nullable().desc("Set when not every envelope could be written yet (the sync pass retries)."),
         object("recovery", "VaultRecoveryMaterial")}));

    out.push_back(model("VaultRecoveryRecipientRevoke",
        "A revocation: ops::recovery_recipients::toJson(RevokeResult). recovery.rotation_needed says whether a key "
        "rotation is needed to cut the recipient off from new data.",
        {object("recipient", "VaultRecoveryRecipient"), object("recovery", "VaultRecoveryMaterial")}));

    // ---- bucket layout migration (#373; ops::vault_layout, core/src/ops/VaultLayout.cpp) -------------------------
    out.push_back(model("VaultLayoutEntry",
        "One legacy (path-named) object version or delete marker of the bucket: vault::layout::toJson(CleanupEntry). "
        "The key is the old object key, the file's vault path without its leading slash.",
        {str("key"), str("version_id").nullable().desc("The provider's version id (null on an unversioned bucket)."),
         boolean("delete_marker"), uinteger("size").desc("Bytes the provider stores."),
         vaultKeyTime("last_modified").nullable(),
         str("reason").desc("Why it stays: archived, key_unavailable, unattributed, not_inventoried, legal_hold, "
                            "object_lock_retention, refused: <code>, failed: <error>, ...; \"\" when it can be "
                            "deleted."),
         vaultKeyTime("retain_until").nullable().desc("Object Lock retention: when it becomes deletable.")}));

    out.push_back(model("VaultLayoutItemCounts", "Inventory items by state.",
        {uinteger("pending"), uinteger("verified"), uinteger("superseded"), uinteger("skipped"), uinteger("failed")}));

    out.push_back(model("VaultLayoutEstimate",
        "LayoutMigrationCost: what the migration sends (vault::layout::toJson(Estimate)), computed after the inventory "
        "and its HEADs, before any write.",
        {uinteger("list_requests"), uinteger("head_requests"), uinteger("get_requests"), uinteger("put_requests"),
         uinteger("delete_requests"), uinteger("download_bytes"), uinteger("upload_bytes"),
         uinteger("readback_worst_case_gets").desc("If the provider's ETags are not MD5s every PUT is read back."),
         uinteger("readback_worst_case_bytes"),
         uinteger("metadata_puts").desc("The encrypted manifest after the cutover (approximate)."),
         uinteger("objects"), uinteger("versions"), uinteger("delete_markers"), uinteger("backlog"),
         uinteger("current_files"), uinteger("sample").desc("Objects always read back and authenticated."),
         boolean("priced"), str("estimated_cost").nullable().desc("The price budget's estimate, when priced.")}));

    out.push_back(model("VaultLayoutUsage", "Requests and bytes the migration's run sent (a capture of the run).",
        {uinteger("list_requests"), uinteger("head_requests"), uinteger("get_requests"), uinteger("put_requests"),
         uinteger("delete_requests"), uinteger("downloaded_bytes"), uinteger("uploaded_bytes")}));

    out.push_back(model("VaultLayoutMigration",
        "A vault's bucket layout migration (vault_layout_migration).",
        {str("state").oneOf({"copying", "verifying", "failed", "cut_over", "cleanup", "cleanup_blocked", "complete"})
             .desc("copying/verifying/failed: still path_v0, nothing deleted (failed: start it again to resume); "
                   "cut_over: opaque_v1, legacy objects kept until cleanup_after; cleanup: a confirmed cleanup runs; "
                   "cleanup_blocked: legacy versions remain (see blocked); complete: a complete listing shows none."),
         vaultKeyTime("started_at"), uinteger("started_by").nullable(), uinteger("attempts"),
         boolean("versioned").nullable().desc("The inventory came from ListObjectVersions (version ids)."),
         uinteger("wait_days"), boolean("accept_unpriced"), vaultKeyTime("verified_at").nullable(),
         vaultKeyTime("cutover_at").nullable(), vaultKeyTime("cleanup_after").nullable(),
         vaultKeyTime("manifest_verified_at").nullable()
             .desc("The encrypted manifest was loaded back from the bucket alone and matched the database."),
         vaultKeyTime("cleanup_confirmed_at").nullable(), vaultKeyTime("cleanup_run_at").nullable(),
         vaultKeyTime("completed_at").nullable(), object("estimate", "VaultLayoutEstimate").nullable(),
         object("usage", "VaultLayoutUsage").nullable(), str("last_error").nullable()}));

    out.push_back(model("VaultLayoutStatus",
        "ops::vault_layout::toJson(Status): the vault's layout and its migration.",
        {vaultId(), str("vault_name"), str("layout").oneOf({"local", "transparent", "path_v0", "opaque_v1"}),
         object("migration", "VaultLayoutMigration").nullable().desc("null until an operator starts one."),
         object("items", "", {object("versions", "VaultLayoutItemCounts"),
                              object("delete_markers", "VaultLayoutItemCounts"),
                              object("backlog", "VaultLayoutItemCounts"), object("current", "VaultLayoutItemCounts")}),
         uinteger("legacy_remaining").desc("Legacy versions and markers with path names not deleted yet."),
         uinteger("legacy_deleted"),
         objectArray("blocked", "VaultLayoutEntry").desc("What stays, each with its reason (the first 200)."),
         uinteger("blocked_total")}));

    out.push_back(model("VaultLayoutCleanup",
        "ops::vault_layout::toJson(CleanupAnswer): the cleanup's dry run, or its confirmation.",
        {boolean("dry_run"), boolean("started").desc("The confirmed cleanup runs in the background."),
         vaultKeyTime("cleanup_after").nullable(),
         object("plan", "", {boolean("complete_listing"), uinteger("deletable"), uinteger("deletable_bytes"),
                             uinteger("deletable_markers"), vaultKeyTime("oldest").nullable(),
                             vaultKeyTime("newest").nullable(), uinteger("already_gone"),
                             objectArray("kept", "VaultLayoutEntry"),
                             objectArray("deletable_entries", "VaultLayoutEntry")})}));

    // ---- attaching a remote to a local vault (ops::vault_remote, core/src/ops/VaultRemote.cpp) -----------------
}

void vaultRemoteModels(std::vector<WsModel>& out) {
    out.push_back(model("VaultRemoteEstimate",
        "RemoteAttachCost: what the attach sends (vault::remote::toJson(Estimate)), computed before the first content "
        "PUT.",
        {uinteger("list_requests"), uinteger("head_requests"), uinteger("get_requests"),
         uinteger("put_requests").desc("One per file, or a multipart upload's requests."),
         uinteger("delete_requests"), uinteger("download_bytes").desc("The read-back sample."),
         uinteger("upload_bytes"),
         uinteger("readback_worst_case_gets").desc("If the provider's ETags are not MD5s every object is read back."),
         uinteger("readback_worst_case_bytes"),
         uinteger("metadata_puts").desc("Recovery envelopes and the encrypted manifest (approximate)."),
         uinteger("files"), uinteger("envelopes"),
         uinteger("sample").desc("Objects always read back and authenticated."), boolean("priced"),
         str("estimated_cost").nullable().desc("The price budget's estimate, when priced.")}));

    out.push_back(model("VaultRemoteProgress",
        "vault::remote::toJson(Progress): rendered as is by clients, for the attach or, while one is unfinished, the "
        "detach.",
        {str("phase").oneOf({"preparing", "uploading", "catching_up", "verifying", "cutover", "done", "failed",
                             "aborted", "hydrating"})
             .desc("The operation's state; hydrating: a detach fetches and verifies the files locally."),
         uinteger("files_total"), uinteger("files_done"), uinteger("bytes_total"), uinteger("bytes_done"),
         uinteger("bytes_per_second").nullable().desc("Over the last minute; null while unknown."),
         uinteger("eta_seconds").nullable().desc("null while unknown."),
         uinteger("passes").desc("Catch-up passes so far."), vaultKeyTime("updated_at")}));

    out.push_back(model("VaultRemoteAttach",
        "A vault's remote attach (vault_remote_attach).",
        {str("state").oneOf({"preparing", "uploading", "catching_up", "verifying", "cutover", "done", "failed",
                             "aborted"})
             .desc("preparing to verifying: the vault is local and in use; cutover: the vault uses its bucket and its "
                   "first sync pass runs; done; failed: something failed before the cutover, the vault is local and "
                   "untouched (start the attach again to resume); aborted: what the attach uploaded was deleted."),
         str("origin").oneOf({"byos"}).desc("Whose bucket: the operator's own."),
         uinteger("api_key_id").nullable().desc("null when the key was deleted meanwhile."), str("bucket"),
         str("storage_tier").nullable(),
         str("manifest_publish").nullable().oneOf({"conditional", "version_log"})
             .desc("How the bucket's manifest is published, from its probe."),
         boolean("versioned").nullable().desc("Listings and deletes go by provider version id."),
         vaultKeyTime("started_at"), uinteger("started_by").nullable(), uinteger("attempts"),
         boolean("accept_unpriced"), vaultKeyTime("verified_at").nullable(), vaultKeyTime("cutover_at").nullable(),
         vaultKeyTime("done_at").nullable(), vaultKeyTime("aborted_at").nullable(),
         vaultKeyTime("abort_requested_at").nullable(),
         boolean("rotation_queued").desc("A key rotation was asked for meanwhile and starts when the attach ends."),
         object("estimate", "VaultRemoteEstimate").nullable(),
         object("usage", "", {uinteger("list_requests"), uinteger("head_requests"), uinteger("get_requests"),
                              uinteger("put_requests"), uinteger("delete_requests"), uinteger("downloaded_bytes"),
                              uinteger("uploaded_bytes")})
             .nullable().desc("Requests and bytes sent so far."),
         object("first_pass", "", {str("status").desc("The sync event's status, or not_run."),
                                   vaultKeyTime("started_at").nullable(), vaultKeyTime("finished_at").nullable(),
                                   str("error").nullable()})
             .nullable().desc("The vault's first sync pass after the cutover, once it ended."),
         str("last_error").nullable()}));

    out.push_back(model("VaultRemoteDetachEstimate",
        "vault::remote::detach::toJson(Estimate): what the detach does, computed when it starts.",
        {uinteger("files").desc("Live files with content."), uinteger("bytes").desc("Their sealed bytes."),
         uinteger("files_remote_only").desc("Of those, fetched from the bucket (one GET each)."),
         uinteger("bytes_remote_only"), uinteger("envelopes").desc("Recovery envelopes of the vault."),
         uinteger("envelopes_to_copy").desc("Of those, read from the bucket into the database."),
         uinteger("history_in_bucket_only")
             .desc("Local versions whose body only the bucket's history holds: not restorable from this host after "
                   "the detach."),
         uinteger("trash_without_local_copy").desc("Trashed files without a local copy: their objects stay in the "
                                                   "bucket.")}));

    out.push_back(model("VaultRemoteDetach",
        "A vault's remote detach, or the removal of one of its buckets (vault_remote_detach).",
        {str("state").oneOf({"preparing", "hydrating", "verifying", "cutover", "done", "failed", "aborted"})
             .desc("preparing to verifying: the vault is an S3 vault and in use while every file is held and verified "
                   "locally; cutover: the vault is local and its engine is switched; done; failed: something failed "
                   "before the cutover, the vault is still an S3 vault (start the detach again to resume); aborted."),
         str("mode").oneOf({"hydrate", "in_place"})
             .desc("hydrate: every file is fetched and verified first; in_place (the bucket isn't the one the vault "
                   "knew, or managed storage out of reach): no request to the bucket, files held only there are listed in lost."),
         object("removal", "", {uinteger("remote_id"), str("name"),
                                boolean("fetch_first").desc("Files only this bucket had are fetched first."),
                                boolean("archived_ok")})
             .opt().nullable()
             .desc("Set when one of several buckets is removed (vault.remote.remove): the vault stays an S3 vault on the "
                   "others, and only the files none of them has are held locally. null: the vault's only bucket is "
                   "detached."),
         object("lost", "", {objectArray("files", "", {uinteger("file_id"), str("path"), uinteger("size_bytes")}),
                             uinteger("envelopes_left_in_bucket").opt()})
             .nullable()
             .desc("In place: the files held only in the bucket (moved to the trash; nothing local was deleted) and the "
                   "records of revoked grants' envelopes only the bucket held."),
         uinteger("api_key_id").nullable().desc("The binding the vault had (null when the key was deleted)."),
         str("bucket").desc("The bucket the vault used: left in place."), vaultKeyTime("started_at"),
         uinteger("started_by").nullable(), uinteger("attempts"), vaultKeyTime("verified_at").nullable(),
         vaultKeyTime("cutover_at").nullable(), vaultKeyTime("done_at").nullable(),
         vaultKeyTime("aborted_at").nullable(), vaultKeyTime("abort_requested_at").nullable(),
         object("estimate", "VaultRemoteDetachEstimate").nullable(),
         object("items", "", {uinteger("files_pending"), uinteger("files_verified"), uinteger("files_failed"),
                              uinteger("files_fetched").desc("Fetched from the bucket."), uinteger("envelopes"),
                              uinteger("envelopes_copied").desc("Copied from the bucket into the database.")})
             .desc("What the detach verified locally."),
         str("last_error").nullable()}));

    out.push_back(model("VaultRemoteAccess",
        "An S3 vault's remote access gate (storage/RemoteAccess.hpp), as the daemon enforces it now.",
        {str("mode").oneOf({"full", "read_only", "none"})
             .desc("full: everything; read_only: reads and fetches work, no upload, delete or manifest publish (sync "
                   "passes are skipped, local changes wait); none: no request to the bucket, files without a local "
                   "copy are unavailable."),
         str("reason").nullable(), str("set_by").nullable().desc("user:<name> or system:<service>; null: never set."),
         vaultKeyTime("set_at").nullable()}));

    out.push_back(model("VaultRemoteStatus",
        "ops::vault_remote::toJson(Status): a vault's remote storage, its access, its attach and its detach.",
        {vaultId(), str("vault_name"), str("type").oneOf({"local", "s3"}),
         str("remote").desc("none, attaching:<state>, attached, detaching:<state>, or removing:<state> while one "
                            "of several buckets is taken away."),
         object("access", "VaultRemoteAccess").nullable().desc("null for a local vault. With several remotes the first "
                                                               "one's: see remotes."),
         objectArray("remotes", "",
                     {uinteger("id"), str("name"), str("bucket"), vaultRemoteState(), object("access", "VaultRemoteAccess")})
             .opt()
             .desc("Each remote's access (the one remote_id named); empty for a local vault."),
         object("attach", "VaultRemoteAttach").nullable().desc("null until an operator starts one."),
         object("detach", "VaultRemoteDetach").nullable().desc("null until an operator starts one."),
         object("progress", "VaultRemoteProgress").nullable(),
         object("items", "", {uinteger("files_pending"), uinteger("files_sent"), uinteger("files_failed"),
                              uinteger("envelopes"), uinteger("metadata_objects"), uinteger("orphans")})
             .desc("What the attach recorded in the bucket.")}));

    out.push_back(model("VaultRemoteInfo",
        "One of a vault's buckets (design/storage/several-buckets.md): ops::vault_remote::toJson(RemoteInfo). Rows of "
        "storage.vault.list have the fields up to active_at that the vault itself records.",
        {uinteger("id"), str("name"), uinteger("api_key_id"), str("bucket"), str("storage_tier").nullable(),
         vaultRemoteState(), integer("read_rank").nullable().desc("The lowest is read first; null: by price."),
         vaultKeyTime("added_at"), vaultKeyTime("active_at").nullable().desc("When it first held every file."),
         str("provider").opt().desc("The API key's provider; \"\" when the key is gone."),
         str("publish").opt().nullable().oneOf({"conditional", "version_log", "insufficient"})
             .desc("How the vault's manifest is published there; null: not probed yet."),
         object("access", "VaultRemoteAccess").opt(),
         object("last_pass", "",
                {str("status"), vaultKeyTime("started_at"), vaultKeyTime("finished_at").nullable(), str("error").nullable()})
             .opt().nullable().desc("Its last sync pass."),
         object("fill", "",
                {uinteger("files").desc("The vault's files."), uinteger("bytes"),
                 uinteger("pending_files").desc("Sent in the next passes."), uinteger("pending_bytes"),
                 uinteger("waiting_for_restore").desc("Not on disk, and archived wherever there is a copy."),
                 uinteger("waiting_bytes"),
                 uinteger("source_unavailable").desc("Not on disk, and the bucket that has it can't be read now."),
                 uinteger("missing").desc("Not on disk and in no bucket.")})
             .opt().nullable().desc("What it still lacks; null for a vault with one bucket, or one that isn't loaded."),
         str("last_error").opt().nullable().desc("Why its last pass did not succeed.")}));

    out.push_back(model("VaultRemoteAdd",
        "ops::vault_remote::toJson(AddResult): what filling another bucket sends and costs, and the remote once started.",
        {vaultId(), str("vault_name"), str("bucket"), str("provider").desc("For display."), str("storage_tier").nullable(),
         boolean("started"),
         boolean("sync_enabled").desc("false: the vault's sync is off, and nothing fills the bucket until it is on."),
         object("estimate", "",
                {uinteger("files").desc("The vault's files."), uinteger("bytes"),
                 uinteger("disk_files").desc("Uploaded from the server's disk."), uinteger("disk_bytes"),
                 objectArray("fetched", "",
                             {uinteger("remote_id"), str("remote"), str("bucket"), uinteger("files"), uinteger("bytes"),
                              str("estimated_cost").nullable()})
                     .desc("Not on disk: downloaded from another bucket first, which its provider bills."),
                 object("upload", "", {uinteger("files"), uinteger("bytes"), str("estimated_cost").nullable()})
                     .desc("Everything sent to the new bucket."),
                 uinteger("check_files").desc("Read back from the new bucket at the end, at most."), uinteger("check_bytes"),
                 uinteger("waiting_for_restore").desc("Archived wherever there is a copy: sent once restored."),
                 uinteger("waiting_bytes"),
                 uinteger("source_unavailable").desc("The bucket that has it can't be read now."),
                 uinteger("missing").desc("Not on disk and in no bucket."),
                 str("currency").nullable(), str("unpriced").nullable().desc("Why a price is missing.")})
             .desc("List prices without any free tier; monthly storage is not included."),
         object("remote", "VaultRemoteInfo").nullable().desc("null until started.")}));

    const auto removalPart = [](const std::string& name) {
        return object(name, "", {uinteger("files"), uinteger("bytes"), strArray("paths").desc("The first few.")});
    };
    out.push_back(model("VaultRemoteRemoval",
        "ops::vault_remote::toJson(RemoveResult): what taking one of a vault's buckets away means, and whether it started.",
        {vaultId(), str("vault_name"), uinteger("remote_id"), str("remote").desc("Its name."),
         str("bucket").desc("Left as it is."), boolean("started"),
         objectArray("blockers", "",
                     {str("code").oneOf({"only_copy", "only_archived_copies", "fetch_no_space"}), str("message")})
             .desc("What is in the way of the request as it was made; empty: it can start."),
         object("plan", "",
                {uinteger("files").desc("The vault's files."), uinteger("bytes"),
                 uinteger("held").desc("Of those, the bucket has."),
                 removalPart("disk_only").desc("In no other bucket, but on the server's disk."),
                 removalPart("only_copy").desc("Nowhere else: fetch_first downloads them."),
                 uinteger("unreadable").desc("Of only_copy, can't be downloaded now (archived, or access is closed)."),
                 removalPart("only_archived").desc("Not on disk, and only archived in the other buckets."),
                 removalPart("trash").desc("Files in the trash whose content is nowhere else."),
                 uinteger("versions").desc("Earlier versions only this bucket's history holds."),
                 str("fetch_cost").nullable().desc("Of downloading only_copy, at list prices."),
                 str("currency").nullable(), str("unpriced").nullable().desc("Why the price is missing.")})}));

    out.push_back(model("VaultRemoteCatchUp",
        "ops::vault_remote::toJson(CatchUpResult): the vault's buckets that hold a newer state than this server remembers, "
        "what taking it in would change here, and whether it was started.",
        {vaultId(), str("vault_name"), boolean("started"),
         objectArray("buckets", "",
             {uinteger("remote_id"), str("remote").desc("Its name."), str("bucket"),
              uinteger("epoch").nullable().desc("Of the bucket's newest manifest root; null: it is sealed with a key this server "
                                                 "doesn't have (the blocker manifest_key_missing)."),
              str("published_at").nullable().desc("ISO-8601 UTC, as that root says."),
              uinteger("known_epoch").nullable().desc("The last root this server remembers; null: none."),
              str("known_at").nullable().desc("ISO-8601 UTC: when it recorded that one."),
              integer("found_at").desc("Unix seconds: when the server first found the bucket ahead."),
              integer("moved_at").nullable().desc("Unix seconds: the bucket changed while this server only watched, so another "
                                                  "server writes to it."),
              objectArray("blockers", "",
                          {str("code").oneOf({"bucket_still_changing", "manifest_key_missing", "manifest_key_mismatch",
                                              "manifest_head_incomplete", "manifest_writer_floor",
                                              "remote_access_limited", "sync_disabled"}), str("message")})
                  .desc("What is in the way of the request as it was made; empty: it can start."),
              object("plan", "",
                     {uinteger("files_new").desc("Only in the bucket: they come in."), uinteger("bytes_new"),
                      uinteger("files_changed").desc("Newer in the bucket: replaced here."),
                      uinteger("files_deleted").desc("Gone in the bucket's state: they go to the trash here."),
                      uinteger("moved").desc("Under another name or in another folder there."),
                      uinteger("folders_new"), uinteger("folders_deleted"),
                      uinteger("conflicts").desc("Changed there and here."),
                      boolean("nothing_deleted").desc("This server can't tell what the bucket held at the time of its last root, "
                                                      "so nothing is deleted here.")})
                  .nullable().desc("null: the state can't be taken in as it is (blockers says why).")})
             .desc("Empty: no bucket is ahead of this server.")}));

    out.push_back(model("VaultRemoteCatchUpAll", "ops::vault_remote::toJson(CatchUpAllResult): the same for the whole server.",
        {boolean("started").desc("At least one vault takes its buckets' state in now (its own started says which)."),
         boolean("second_server").desc("A bucket changed while this server only watched, so another server runs with a copy of "
                                       "its database; confirm then needs other_server_off. That bucket may be one of a vault "
                                       "that could not be asked now."),
         objectArray("vaults", "VaultRemoteCatchUp").desc("Those with a bucket ahead of this server."),
         objectArray("unasked", "", {vaultId(), str("vault_name"), str("message")})
             .desc("Vaults whose buckets could not be asked now, or changed since: nothing is known about them.")}));
}

void vaultStorageAndKeyModels(std::vector<WsModel>& out) {
    out.push_back(model("VaultStorageProbe",
        "ops::vault_storage::toJson(ProbeAnswer): what the vault's bucket supports for writes that must never overwrite "
        "(design/encryption/06-publish-without-preconditions.md §7), probed now and recorded.",
        {vaultId(), str("vault_name"), uinteger("remote_id").opt().desc("The remote that was probed."),
         str("remote").opt().desc("Its name."), str("layout").oneOf({"transparent", "path_v0", "opaque_v1"}),
         str("previous").oneOf({"unknown", "conditional", "version_log", "insufficient"})
             .desc("What was recorded before this probe (unknown: never probed)."),
         boolean("previously_changed").desc("The recorded verdict had been marked bucket_capability_changed."),
         boolean("manifest_publishable")
             .desc("Whether the vault's manifest can be published on the bucket (an opaque_v1 vault needs conditional "
                   "writes or object versions: false only on an insufficient bucket)."),
         object("probe", "",
                {str("capability").oneOf({"conditional", "version_log", "insufficient"}),
                 str("conditional_put").oneOf({"supported", "rejected", "ignored", "inconsistent"}),
                 boolean("versioning"), boolean("get_if_match"), boolean("md5_etags"), str("reason"),
                 objectArray("steps", "",
                             {str("step"), str("expected").oneOf({"ok", "precondition_failed"}),
                              str("got").desc("ok | precondition_failed | not_implemented | error | unversioned")}),
                 uinteger("leftover_versions").desc("Probe versions the bucket refused to delete."),
                 integer("probed_at").desc("Unix seconds.")})}));

    out.push_back(model("VaultKeySalvageFailure",
        "One file a key salvage could not re-encrypt.",
        {str("path").desc("Vault path."), uinteger("version").desc("The key version it is sealed under."),
         str("kind").oneOf({"unrecoverable", "skipped_remote", "deferred", "failed"})
             .desc("unrecoverable: does not authenticate under the supplied key (corrupted, or another key's file) or "
                   "its local copy is gone; skipped_remote: the remote read was refused (price budget, request caps) or "
                   "the object changed, the reason carries the estimate; deferred: open for writing; failed: anything "
                   "else. All but unrecoverable can be retried by running the salvage again."),
         str("reason")}));

    out.push_back(model("VaultKeySalvageReport",
        "A key salvage pass: ops::vault_keys::toJson(SalvageReport) (core/src/ops/VaultKeys.cpp; the vault_key_salvage "
        "row). Files sealed under unverified key versions are re-encrypted under a fresh daemon key; the supplied keys "
        "are never stored.",
        {uinteger("id"), intArray("versions").desc("The unverified versions files were salvaged from."),
         uinteger("new_version").nullable().desc("The fresh key version files were re-encrypted under."),
         str("state").oneOf({"running", "finished"}).desc("running: interrupted (run the salvage again to resume)."),
         vaultKeyTime("started_at"), vaultKeyTime("finished_at").nullable(),
         uinteger("salvaged").desc("Files re-encrypted under new_version."), uinteger("unrecoverable"),
         uinteger("skipped_remote"), uinteger("deferred"), uinteger("failed"),
         objectArray("failures", "VaultKeySalvageFailure").desc("The first 50 files not salvaged.")}));

    out.push_back(model("VaultKeyNeededVersion",
        "A key version still needed to decrypt the vault's data, identified by its key check (never key bytes): "
        "ops::vault_keys::toJson(KeyStatus) needed_versions[] (core/src/ops/VaultKeys.cpp).",
        {uinteger("version"),
         vaultKeyCheck("key_check").nullable().desc("Null when this host can't read that version."),
         vaultKeyReason(), vaultKeyAttestation("attestation"),
         object("origin", "",
                {str("node_id").desc("The node that minted the version."),
                 uinteger("vault_id").desc("The vault's id on that node."),
                 uinteger("key_id").desc("That node's attestation key that signed it."),
                 str("anchor").oneOf({"kit", "export", "peer"})
                     .desc("What verified it: kit or export, the customer material whose pinned key verified the "
                           "attestation; peer, the attestation key pinned when the linked core that handed the version "
                           "over was paired."),
                 vaultKeyTime("recovered_at").desc("Unix seconds: when it was recovered or handed over.")})
             .nullable()
             .opt()
             .desc("Where a version this node did not mint came from, attested by its original node: recovered by "
                   "`vh vault recover` (#371) and verified with a key the customer pinned, or handed over by the "
                   "linked core this node mirrors the vault for and verified with the attestation key pinned at "
                   "pairing. Null for versions this node minted.")}));

    out.push_back(model("VaultKeyStatus",
        "One vault's key backup state: ops::vault_keys::toJson(KeyStatus) (core/src/ops/VaultKeys.cpp; also "
        "`vh vault keys status --json`). Never key bytes.",
        {vaultId(), str("vault_name"),
         boolean("deleted").desc("A deleted vault within its key retention window."),
         vaultKeyTime("key_retain_until").nullable().desc("Deleted vaults: when the retained key is destroyed."),
         uinteger("version").desc("The current key version (with no key record, the highest version the daemon's "
                                  "records reference)."),
         vaultKeyCheck("key_check").nullable().desc("The current key's check; null when it can't be read here."),
         boolean("key_available").desc("Every key the vault needs to run is readable on this host."),
         str("unavailable_reason").oneOf({"key_missing", "key_unsealable", "version_missing"}).nullable()
             .desc("vault::KeyUnavailable's code: why the vault's keys can't be used here (null when they can)."),
         str("unavailable_detail").nullable().desc("What happened and the command that restores the keys."),
         uinteger("exported_version").nullable().desc("The last version recorded as exported."),
         vaultKeyTime("exported_at").nullable(),
         boolean("rotation_in_progress"),
         objectArray("needed_versions", "VaultKeyNeededVersion").desc("Current first, then ascending."),
         intArray("missing_versions").desc("Needed versions this host can't read."),
         vaultKeyAttestation("attestation").desc("The current version's attestation; null when none is recorded."),
         object("last_salvage", "VaultKeySalvageReport").nullable().desc("The vault's last key salvage, if any."),
         str("vault_uid").nullable().opt().desc("26 base32 symbols (null for a deleted vault): how a recovery kit "
                                                "names the vault."),
         str("node_id").opt().desc("This node's id (device_node.node_id): the origin a recovery kit records."),
         objectArray("attestation_public_keys", "VaultKeyAttestationKey").opt()
             .desc("Every attestation signing key this node has had: what a recovery kit pins."),
         object("checkpoint", "VaultKeyCheckpoint").nullable().opt()
             .desc("The last manifest root this node recorded in the vault's bucket (opaque_v1 vaults), else null. Null too "
                   "for a vault with several buckets, each of which has a position of its own: bucket_checkpoints."),
         objectArray("bucket_checkpoints", "VaultKeyBucketCheckpoint").opt()
             .desc("The last manifest root this node recorded in each of the vault's buckets, in the order they were added; "
                   "a bucket without a manifest yet is left out. Absent from servers before several buckets."),
         object("recovery", "VaultRecoveryMaterial").opt().desc("D2: the vault's recovery material.")}));

    out.push_back(model("VaultKeyExport",
        "One vault's export document: ops::vault_keys::toJson(VaultExport) (core/src/ops/VaultKeys.cpp), the CLI's "
        "`vh vault keys export` shape (vault::model::generate_json_key_object) plus key_check and every needed "
        "version. vault.keys.import (and `vh vault keys import`) takes it back, alone or in an `all` array.",
        {vaultId(), str("vault_name"),
         str("node_id").desc("This node's id (device_node.node_id): the node the attestations are over (#371)."),
         str("vault_uid").nullable().desc("The vault's uid (26 base32 symbols; #371); null for a deleted vault."),
         str("key").desc("The current key, base64 (32 bytes)."),
         vaultKeyCheck("key_check").desc("The current key's key check."),
         vaultKeyAttestation("attestation").opt().desc("The current version's attestation by this node: what makes the "
                                                       "export importable as canonical. Absent in exports from before "
                                                       "attestations (they can only be salvaged)."),
         object("key_info", "",
                {str("type").desc("\"AES-256-GCM\"."), uinteger("key_size"), uinteger("key_version"),
                 uinteger("iv_size"), uinteger("tag_size"), str("iv_gen"), str("cipher_impl"), str("hardware_accel"),
                 boolean("aad"), str("files_hashed_with"), str("sealed_by").desc("\"Vaulthalla v<version>\"."),
                 str("created_at"), str("exported_by"), str("exported_at"), vaultKeyCheck("key_check"),
                 vaultKeyAttestation("attestation").opt()})
             .desc("Key metadata (timestamps as the database's text form)."),
         objectArray("historical_keys", "",
                     {uinteger("key_version"), str("key").desc("base64 (32 bytes)."), vaultKeyCheck("key_check"),
                      vaultKeyAttestation("attestation").opt(), vaultKeyReason(), str("created_at").nullable(),
                      str("retired_at").nullable()})
             .opt()
             .desc("Every other version still needed: an unfinished rotation's outgoing key (rotation) and retired "
                   "versions recovery data references (recovery), ascending. Absent when there are none."),
         intArray("missing_key_versions").opt().desc("Needed versions this host no longer holds."),
         boolean("deleted_vault").opt().desc("Present (true) for a deleted vault within its key retention window.")}));

    // What ops::vault_keys::readImportDocument (the import's parser) reads; the rest of an export is ignored.
    // ContractModels.VaultKeyImportDocument* hold this model to that parser, member by member.
    out.push_back(model("VaultKeyImportDocument",
        "One vault's entry in a key import (vault.keys.import keys, `vh vault keys import --file`): what "
        "ops::vault_keys::importKeys reads (core/src/ops/VaultKeys.cpp readImportDocument). A whole VaultKeyExport is "
        "one; members not declared here, at any depth, are accepted and ignored. Missing or mistyped required members, "
        "a key that isn't base64 of 32 bytes, a version given two different keys, or a key_check that doesn't match "
        "its key refuse the whole import (invalid). An attestation that is malformed (key_id out of range, a signature "
        "that isn't base64 of 64 bytes) is not an error: that version needs salvage.",
        {vaultId().desc("The vault the entry is for: the request's vault_id (the entry of an `all` array whose "
                        "vault_id matches is used; the others are not read)."),
         str("key").desc("The key of key_info.key_version, base64 (32 bytes)."),
         importKeyCheck("The backup's own key check of `key` (consistency only: a mismatch refuses the import as "
                        "damaged). When absent, key_info.key_check is read; null or absent in both: none."),
         importAttestation().desc("This node's attestation of key_info.key_version, as the export carried it: what "
                                  "restores that version as canonical. When absent, key_info.attestation is read; null "
                                  "or absent in both: the version can only be salvaged."),
         object("key_info", "",
                {uinteger("key_version").min(1).max(4294967295).desc("The version `key` is."),
                 importKeyCheck("Read only when the entry has no key_check member."),
                 importAttestation().desc("Read only when the entry has no attestation member.")})
             .desc("Only key_version is required; the export's other key metadata is ignored."),
         objectArray("historical_keys", "",
                     {uinteger("key_version").min(1).max(4294967295), str("key").desc("base64 (32 bytes)."),
                      importKeyCheck("The backup's own key check of this key (consistency only)."),
                      importAttestation().desc("This node's attestation of this version; null or absent: it can only "
                                               "be salvaged.")})
             .opt()
             .desc("The entry's other versions (an export's rotation and recovery versions). A version listed twice "
                   "must carry the same key.")}));

    out.push_back(model("VaultKeyImportResult",
        "What a key import did: ops::vault_keys::toJson(ImportResult) (core/src/ops/VaultKeys.cpp; also "
        "`vh vault keys import --json`).",
        {vaultId(), str("vault_name"), boolean("deleted"),
         str("mode").oneOf({"recover", "salvage"}),
         boolean("written").desc("False when nothing was restored or salvaged."),
         boolean("key_available").desc("The vault runs on this host now (a deleted vault needs a restore first)."),
         str("note").nullable().desc("What is still missing or needed, when anything is."),
         objectArray("versions", "",
                     {uinteger("version"),
                      str("outcome").oneOf({"restored", "unchanged", "needs_salvage", "refused", "salvaged"})
                          .desc("restored: attested by this node (or matching a key it holds) and re-sealed here; "
                                "unchanged: already held; needs_salvage: the vault references it but the backup can't "
                                "prove it is this vault's key, nothing written; refused: the vault has no record of "
                                "the version (an import never introduces one); salvaged: its files went through the "
                                "salvage pass, the key itself was not stored."),
                      str("detail").desc("Which proof restored it, or why not.")})
             .desc("Every version the backup carries for the vault, ascending."),
         object("salvage", "VaultKeySalvageReport").nullable().desc("Salvage mode: the pass's report."),
         object("recovery_kit", "",
                {uinteger("envelopes").desc("Objects under .vaulthalla/key/ in the vault's bucket."),
                 uinteger("unwrapped").desc("Addressed to the kit's recipient and authentic."),
                 uinteger("skipped").desc("Another recipient's, or a reserved purpose or recipient class."),
                 uinteger("rejected").desc("Damaged, for another vault, or not KEV1."),
                 uinteger("ignored").desc("Unwrapped, but not the key the vault's records name for that version."),
                 boolean("root_consulted").desc("The manifest root's key history supplied attestations.")})
             .opt()
             .desc("`vh vault keys import --recovery-kit` only: what the envelopes in the bucket held.")}));

    out.push_back(model("VaultRecoverOpaque",
        "A recovery from an opaque copy (#554 slice F; ops::vault_recover, mirror/opaque/Recover.hpp), the claim of "
        "a kept copy held here, or the claim of an orphaned copy over the link: where the manifest and content came from, and what the copy lacks. Ids, numbers and "
        "the paths of missing files only (readable where the manifest was decrypted with the recovery material).",
        {str("source").oneOf({"link", "dump", "held", "orphan"}),
         str("link").nullable().desc("The copy's link uid (link source)."),
         uinteger("opaque_vault").nullable().desc("The opaque vault claimed here (held source)."),
         object("orphan", "",
                {uinteger("peer_id").desc("The linked server holding the copy."), str("peer").desc("Its name."),
                 uinteger("copy").desc("The copy's number there.")})
             .nullable()
             .desc("An orphaned copy a linked server holds, claimed over the link (orphan source, #554)."),
         uinteger("generation").desc("The manifest generation restored (or examined by a dry run)."),
         uinteger("head").desc("The copy's head generation."),
         uinteger("oldest_retained").desc("The oldest generation the copy retains."),
         uinteger("recorded_generation").nullable().desc(
             "The head this server recorded as committed there (link only; null after total loss or for a dump)."),
         uinteger("incomplete_through").nullable().desc(
             "The newest generation this server recorded as sent incomplete there: older ones are refused."),
         object("missing", "",
                {uinteger("count").desc("Files whose content the copy does not hold."),
                 uinteger("damaged").desc("Of those, held damaged (a dump's members)."),
                 strArray("paths").desc("The first 20 of them.")})
             .desc("Non-zero refuses the restore (opaque_generation_incomplete / opaque_object_damaged)."),
         str("history").oneOf({"not_included"}).desc("A copy holds no version history."),
         object("claimed", "",
                {uinteger("objects"), uinteger("generations"), uinteger("bytes"),
                 uinteger("links_settled").desc("Host rows of the copy settled removed (reason claimed).")})
             .opt()
             .desc("A claim that was written: what the opaque copy held, no longer held as one."),
         str("key_holder").opt().desc("A claim that was written: that this server now holds the vault's keys."),
         object("kept", "",
                {str("state").oneOf({"linked", "pending", "not_kept"}),
                 uinteger("link").nullable().desc("This server's opaque link to the kept copy, once linked."),
                 str("link_uid").desc("The link's uid, the same on both servers."),
                 str("reason").nullable().desc("Why not (yet): a code."),
                 str("detail").nullable().desc("The holder's or this server's words.")})
             .opt()
             .desc("An orphan claimed with opaque_keep_copy (#554): what became of keeping it as this vault's opaque "
                   "copy.")}));

    out.push_back(model("VaultRecoverResult",
        "What `vh vault recover` / vault.recover read and did (#371, spec 03 §6): ops::vault_recover::toJson "
        "(core/src/ops/VaultRecover.cpp) over vault::recover::toJson(Plan). Public data only: key checks, attestation "
        "verdicts and counts, never key material.",
        {str("vault_uid").desc("The vault's uid (26 base32 symbols): the same as in the bucket."),
         object("origin", "", {str("node_id").nullable(), uinteger("vault_id").nullable()})
             .desc("Where the manifest was produced (the root's producer), or what the material says without one."),
         str("manifest_vault_name").nullable().desc("The manifest's name for the vault; null in a blind rebuild."),
         boolean("blind").desc("No usable manifest root: content recovered under /Recovered without names (§4.3)."),
         uinteger("epoch").nullable().desc("The loaded root's epoch."),
         str("root_sha256").nullable(),
         str("published_at").opt().nullable()
             .desc("When that root was published (ISO 8601): later changes are not in it. A bucket that fell behind "
                   "another one of the vault's gives an older state."),
         str("freshness").oneOf({"unverified", "verified", "rollback_accepted"}),
         str("freshness_report").desc("What the bucket was compared with, for a person: \"freshness unverified: no "
                                      "checkpoint supplied\" without a kit checkpoint; unverified too when the kit has "
                                      "checkpoints of the vault's other buckets only, or one that doesn't say which bucket "
                                      "it is of and can't be found in this bucket's history."),
         strArray("issues").desc("Manifest fallbacks and adjustments (segments from versions or older roots, ...)."),
         object("counts", "",
                {uinteger("files"), uinteger("folders"), uinteger("symlinks"), uinteger("trashed"),
                 uinteger("tombstones"), uinteger("provider_versions"), uinteger("bytes"), uinteger("snapshots"),
                 uinteger("snapshot_members"), uinteger("snapshot_members_restorable")}),
         objectArray("key_versions", "",
                     {uinteger("version"),
                      str("verdict").oneOf({"verified", "no_anchor", "empty_anchor", "unattested", "unverified",
                                            "wrong_node", "wrong_vault", "self_attested", "key_check_mismatch"})
                          .desc("D1: verified = attested by the original node under a key the customer pinned."),
                      str("detail"), boolean("held"), str("key_source").opt(),
                      boolean("current"), boolean("needed").desc("Live files are sealed under it (or it is current)."),
                      str("state").oneOf({"canonical", "salvage_only", "refused", "missing"}),
                      object("anchor", "", {uinteger("key_id"), str("source").oneOf({"kit", "export"})}).opt(),
                      object("origin", "", {str("node_id"), uinteger("vault_id"),
                                            str("source").oneOf({"root", "origin", "export"})}).opt()}),
         uinteger("current_version"), uinteger("highest_version_seen"),
         intArray("canonical_versions"), intArray("blocking_versions"), intArray("salvageable_versions"),
         strArray("orphans").desc("Uids of objects no manifest entry names, restored under /Recovered."),
         strArray("missing_objects").desc("Uids of files whose object the bucket doesn't hold (restored unavailable)."),
         strArray("rejected_objects").desc("Objects that did not authenticate (left untouched)."),
         object("envelopes", "", {uinteger("listed"), uinteger("unwrapped"), uinteger("skipped"), uinteger("rejected")}),
         object("anchors", "", {boolean("supplied"), uinteger("keys")}),
         object("downloads", "",
                {uinteger("manifest_bytes"), uinteger("envelope_bytes"), uinteger("header_bytes"),
                 uinteger("content_bytes"), uinteger("other_bytes"), uinteger("gets"), uinteger("ranged_gets"),
                 uinteger("lists"), uinteger("version_lists")})
             .desc("What the restore read: never a file's content (content_bytes stays 0)."),
         str("mode").oneOf({"canonical", "salvage"}),
         uinteger("unrecoverable_files").desc("Files sealed under a version no material holds (left out)."),
         object("restored", "",
                {uinteger("vault_id"), uinteger("files"), uinteger("folders"), uinteger("symlinks"), uinteger("trashed"),
                 uinteger("index_rows"), uinteger("provider_versions"), uinteger("snapshots"),
                 uinteger("snapshot_members"), uinteger("left_out"), strArray("notes"),
                 uinteger("fresh_version").opt(),
                 uinteger("empty_files").opt().desc("From an opaque copy: empty files (no object)."),
                 uinteger("bytes").opt().desc("From an opaque copy: ciphertext bytes placed on this server."),
                 uinteger("plaintext_bytes").opt().desc("From an opaque copy: the restored files' sizes.")})
             .opt()
             .desc("What was written (absent on a dry run)."),
         object("opaque", "VaultRecoverOpaque").opt().desc("From an opaque copy (#554): the source and generation."),
         boolean("dry_run"), boolean("written"), uinteger("vault_id").nullable(), str("vault_name"),
         boolean("key_available"), uinteger("published_epoch").nullable(),
         object("salvage", "VaultKeySalvageReport").nullable(), str("note").nullable()}));
}

}

std::vector<WsModel> vaultKeyModels() {
    std::vector<WsModel> out;
    recoveryAndCloudModels(out);
    vaultRemoteModels(out);
    vaultStorageAndKeyModels(out);
    return out;
}

}
