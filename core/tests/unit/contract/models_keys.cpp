// Contract models: vault key backup against their declared shapes (see model_suites.hpp): the ops::vault_keys::toJson
// overloads for key status, the export document and an import's result. DB-free: the structs are seeded directly.

#include "model_suites.hpp"

#include "crypto/SecretKey.hpp"
#include "crypto/util/encrypt.hpp"
#include "ops/Cloud.hpp"
#include "ops/CloudKeys.hpp"
#include "ops/CloudStorage.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/VaultKeys.hpp"
#include "ops/VaultLayout.hpp"
#include "ops/VaultRemote.hpp"
#include "ops/VaultRecover.hpp"
#include "ops/VaultStorage.hpp"
#include "vault/KeyAttestation.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_contract_models_keys {

namespace keys = ops::vault_keys;

crypto::SecretKeyPtr keyOf(const uint8_t fill) {
    std::array<uint8_t, 32> bytes{};
    bytes.fill(fill);
    return std::make_shared<const crypto::SecretKey>(bytes);
}

keys::KeyAttestationInfo attestationOf(const unsigned int keyId) {
    return {.key_id = keyId, .signature = std::string(86, 'A') + "==", .public_key = std::string(43, 'B') + "="};
}

keys::RecoveryMaterial missingMaterial() {
    return {.required = true, .state = "recovery_material_missing", .recipients = 1, .uncovered_versions = {3},
            .export_current = false, .rotation_needed = true,
            .detail = "recovery envelopes are missing for key version(s) 3"};
}

keys::SalvageReport salvageReport() {
    return {.id = 4, .versions = {2}, .new_version = 4, .state = "finished", .started_at = 1770000000,
            .finished_at = 1770000060, .salvaged = 10, .unrecoverable = 1, .skipped_remote = 1, .deferred = 0,
            .failed = 0,
            .failures = {{.path = "/a/broken.bin", .version = 2, .kind = "unrecoverable",
                          .reason = "does not authenticate under the supplied key"},
                         {.path = "/remote.mkv", .version = 2, .kind = "skipped_remote",
                          .reason = "S3 price budget refused key_salvage (estimate: 1 HEAD + 1 GET, 1048592 bytes)"}}};
}

// A vault mid-rotation whose current key doesn't unseal here: every nullable member set.
keys::KeyStatus unavailableStatus() {
    return {.vault_id = 12,
            .vault_name = "archive",
            .deleted = true,
            .key_retain_until = 1770000000,
            .version = 3,
            .key_check = std::string(32, 'a'),
            .key_available = false,
            .unavailable_reason = "version_missing",
            .unavailable_detail = "the outgoing key of the vault's pending rotation (version 2) is not held here; "
                                  "restore it with `vh vault keys import 12 --file <export.json>`",
            .exported_version = 2,
            .exported_at = 1760000000,
            .rotation_in_progress = true,
            .needed_versions = {{.version = 3, .key_check = std::string(32, 'a'), .reason = keys::NeedReason::Current,
                                 .attestation = attestationOf(1)},
                                {.version = 2, .key_check = std::nullopt, .reason = keys::NeedReason::Rotation},
                                {.version = 1, .key_check = std::string(32, 'b'), .reason = keys::NeedReason::Recovery,
                                 .attestation = attestationOf(1)}},
            .missing_versions = {2},
            .attestation = attestationOf(1),
            .last_salvage = salvageReport(),
            .vault_uid = std::nullopt,
            .node_id = "00000000-0000-4000-8000-000000000001",
            .attestation_public_keys = {{.key_id = 1, .public_key = std::string(43, 'B') + "=", .retired_at = 1760000000},
                                        {.key_id = 2, .public_key = std::string(43, 'C') + "=", .retired_at = std::nullopt}},
            .checkpoint = keys::ManifestCheckpoint{.epoch = 812, .root_sha256 = std::string(64, 'a')},
            .bucket_checkpoints = {{.remote = "aws", .bucket = "finance", .endpoint = "s3.us-east-1.amazonaws.com",
                                    .epoch = 812, .root_sha256 = std::string(64, 'a'), .at = "2026-12-23T09:00:00Z"}},
            .recovery = missingMaterial()};
}

// A healthy live vault never exported: the nullable members null.
keys::KeyStatus freshStatus() {
    return {.vault_id = 1,
            .vault_name = "photos",
            .version = 1,
            .key_check = std::string(32, 'c'),
            .needed_versions = {{.version = 1, .key_check = std::string(32, 'c'),
                                 .origin = keys::KeyOriginInfo{.node_id = "00000000-0000-4000-8000-00000000000a",
                                                               .vault_id = 42, .key_id = 3, .anchor = "kit",
                                                               .recovered_at = 1770000000}}},
            .missing_versions = {},
            .vault_uid = "as4f38nkrkaydxr834n3pk2xdr",
            .bucket_checkpoints = {{.remote = "aws", .bucket = "photos", .endpoint = "s3.us-east-1.amazonaws.com",
                                    .epoch = 812, .root_sha256 = std::string(64, 'a'), .at = std::nullopt},
                                   {.remote = "b2", .bucket = "photos", .endpoint = "s3.us-west-004.backblazeb2.com",
                                    .epoch = 97, .root_sha256 = std::string(64, 'b'), .at = "2026-12-23T09:00:00Z"}},
            .recovery = {.required = true, .state = "recipient", .recipients = 1}};
}

// A vault this node mirrors: its current version handed over by the linked core (vault_key_origin.anchor 'peer',
// written by db::query::mirror::MirrorKeys::install).
keys::KeyStatus mirroredStatus() {
    auto s = freshStatus();
    s.needed_versions.front().origin->anchor = "peer";
    return s;
}

ops::recovery_recipients::Recipient recipient(const bool revoked) {
    ops::recovery_recipients::Recipient r{.grant_id = "79y1x7s0pkawdszr14d2pf2dbr", .recipient_id = std::string(64, 'e'),
                                          .public_key = std::string(43, 'D') + "=", .suite = 1,
                                          .recipient_class = "customer", .label = "Recovery kit 2026-11",
                                          .added_at = 1770000000, .authorized_by = "user:1 via cli",
                                          .envelope_versions = {1, 2}};
    if (revoked) {
        r.label = std::nullopt;
        r.revoked_at = 1770000100;
        r.revoked_by = "user:1 via device";
        r.account_policy_sequence = 3;
    } else {
        r.account_key_generation = 2;
    }
    return r;
}

ops::cloud_keys::Generation generation(const uint32_t n, const std::string& state) {
    return {.generation = n, .fingerprint = "741a-97c7-d21a-4099-45fd-efcb-4ad4-825c", .state = state,
            .link = n == 1 ? "initial" : "rotation", .reason = n == 1 ? "initial" : "routine",
            .x25519_public = std::string(43, 'A'),
            .confirmed_by = state == "pending" ? std::optional<std::string>{} : std::optional<std::string>("user:1 via cli"),
            .confirmed_at = state == "pending" ? std::optional<std::time_t>{} : std::optional<std::time_t>(1770000000)};
}

ops::cloud_keys::Status keyStatus() {
    ops::cloud_keys::Status s;
    s.state = "change_pending";
    s.account_public_id = "5f0c3a3e-8d1b-4c2a-9e47-6b1d2f3a4c5e";
    s.deployment_id = "d3p1qymnt00000000000000000";
    s.pinned = generation(1, "pinned");
    s.waiting = generation(2, "refused");
    s.generations = {*s.pinned, *s.waiting};
    s.policy = ops::cloud_keys::Policy{.sequence = 2, .generation = 1, .sha256 = std::string(64, 'a'),
                                       .issued_at = "2026-11-14T00:00:00Z",
                                       .recipients = {{.recipient_id = std::string(64, 'b'), .label = "kit"}}};
    s.vaults = {{.vault_id = 3, .vault_name = "photos", .account_key_generation = 1, .policy_grants = 1,
                 .applied_sequence = 2}};
    s.offline_copy = "confirmed";
    s.offline_copy_at = 1770000000;
    s.checked_at = 1770000100;
    s.check = "ok";
    s.check_detail = "replacement: generation 2 isn't signed by the pin";
    s.issue = "cloud_account_key_change_pending";
    s.next_step = "confirm it";
    return s;
}

// Pinned, with a newer policy that adds one recipient and drops another waiting for a confirmation.
ops::cloud_keys::Status policyPendingStatus() {
    auto s = keyStatus();
    s.state = "pinned";
    s.waiting.reset();
    s.generations = {*s.pinned};
    s.waiting_policy = ops::cloud_keys::WaitingPolicy{
        .policy = {.sequence = 3, .generation = 1, .sha256 = std::string(64, 'c'), .issued_at = "2026-11-15T00:00:00Z",
                   .recipients = {{.recipient_id = std::string(64, 'd'), .label = "spouse"}}},
        .fingerprint = "cccc-cccc-cccc-cccc-cccc-cccc-cccc-cccc",
        .added = {{.recipient_id = std::string(64, 'd'), .label = "spouse"}},
        .removed = {{.recipient_id = std::string(64, 'b'), .label = "kit"}},
        .source = "Vaulthalla Cloud",
        .stored_at = 1770000200};
    s.issue = "cloud_recovery_policy_pending";
    s.next_step = "confirm the policy";
    return s;
}

// A deleted vault mid-rotation whose recovery-referenced version 1 is gone: every optional member present.
keys::VaultExport fullExport() {
    keys::VaultExport e;
    e.vault_id = 12;
    e.vault_name = "archive";
    e.deleted = true;
    e.current = {.version = 3, .key = keyOf(3), .key_check = std::string(32, 'a'), .attestation = attestationOf(2),
                 .created_at = 1760000000};
    e.historical = {{.version = 2, .key = keyOf(2), .key_check = std::string(32, 'd'), .attestation = attestationOf(1),
                     .reason = keys::NeedReason::Rotation, .created_at = 1755000000, .retired_at = 1760000000}};
    e.missing = {1};
    e.node_id = "00000000-0000-4000-8000-000000000001";
    return e;
}

// One live vault, one version: the optional members absent.
keys::VaultExport currentOnlyExport() {
    keys::VaultExport e;
    e.vault_id = 1;
    e.vault_name = "photos";
    e.current = {.version = 1, .key = keyOf(9), .key_check = std::string(32, 'c'), .created_at = 1760000000};
    e.node_id = "00000000-0000-4000-8000-000000000001";
    e.vault_uid = "as4f38nkrkaydxr834n3pk2xdr";
    return e;
}

// What Vaulthalla Desktop sends (key-backup.md "Desktop"): only the members the import reads.
nlohmann::json desktopDocument() {
    const auto attestation = [](const unsigned int keyId) {
        return nlohmann::json{{"key_id", keyId}, {"signature", std::string(86, 'A') + "=="}};
    };
    return {{"vault_id", 12},
            {"key", crypto::util::b64_encode(std::vector<uint8_t>(32, 3))},
            {"key_check", std::string(32, 'a')},
            {"attestation", attestation(2)},
            {"key_info", {{"key_version", 3}}},
            {"historical_keys", nlohmann::json::array({{{"key_version", 2},
                                                        {"key", crypto::util::b64_encode(std::vector<uint8_t>(32, 2))},
                                                        {"key_check", std::string(32, 'd')},
                                                        {"attestation", attestation(1)}}})}};
}

keys::ImportResult restoredImport() {
    return {.vault_id = 12,
            .vault_name = "archive",
            .written = true,
            .key_available = true,
            .versions = {{.version = 2, .outcome = keys::ImportOutcome::Restored,
                          .detail = "attested by this node (signing key 1)"},
                         {.version = 3, .outcome = keys::ImportOutcome::Unchanged, .detail = "already held"},
                         {.version = 9, .outcome = keys::ImportOutcome::Refused,
                          .detail = "the vault has no record of key version 9"}}};
}

keys::ImportResult partialDeletedImport() {
    return {.vault_id = 13,
            .vault_name = "old",
            .deleted = true,
            .note = "the vault is deleted: restore it to use the imported keys",
            .versions = {{.version = 1, .outcome = keys::ImportOutcome::NeedsSalvage,
                          .detail = "the backup carries no attestation by this node for it; not restored"}}};
}

keys::ImportResult kitImport() {
    auto r = restoredImport();
    r.recovery_kit = keys::KitImportReport{.envelopes = 5, .unwrapped = 3, .skipped = 1, .rejected = 0, .ignored = 1,
                                           .root_consulted = true};
    return r;
}

keys::ImportResult salvageImport() {
    return {.vault_id = 12,
            .vault_name = "archive",
            .mode = keys::ImportMode::Salvage,
            .written = true,
            .key_available = true,
            .versions = {{.version = 2, .outcome = keys::ImportOutcome::Salvaged,
                          .detail = "not stored; its files were salvaged into key version 4"}},
            .salvage = salvageReport()};
}

// vault.recover: a canonical restore that was written, and a salvage dry run.
nlohmann::json recoverResult(const bool written) {
    ops::vault_recover::Result r;
    r.dry_run = !written;
    r.written = written;
    r.vault_name = "finance";
    r.mode = written ? "canonical" : "salvage";
    r.key_available = written;
    r.report = {
        {"vault_uid", "as4f38nkrkaydxr834n3pk2xdr"},
        {"origin", {{"node_id", "00000000-0000-4000-8000-00000000000a"}, {"vault_id", 42}}},
        {"manifest_vault_name", written ? nlohmann::json("finance") : nlohmann::json(nullptr)},
        {"blind", !written},
        {"epoch", written ? nlohmann::json(812) : nlohmann::json(nullptr)},
        {"root_sha256", written ? nlohmann::json(std::string(64, 'a')) : nlohmann::json(nullptr)},
        {"published_at", written ? nlohmann::json("2026-12-22T10:00:00Z") : nlohmann::json(nullptr)},
        {"freshness", written ? "verified" : "unverified"},
        {"freshness_report", "freshness unverified: no checkpoint supplied"},
        {"issues", nlohmann::json::array({"segment x: segment_missing (blind)"})},
        {"counts", {{"files", 3}, {"folders", 2}, {"symlinks", 0}, {"trashed", 1}, {"tombstones", 1},
                    {"provider_versions", 7}, {"bytes", 1000}, {"snapshots", 1}, {"snapshot_members", 2},
                    {"snapshot_members_restorable", 1}}},
        {"key_versions",
         nlohmann::json::array(
             {{{"version", 1}, {"verdict", "verified"}, {"detail", "attested by node A"}, {"held", true},
               {"key_source", "envelope"}, {"current", true}, {"needed", true}, {"state", "canonical"},
               {"anchor", {{"key_id", 3}, {"source", "kit"}}},
               {"origin", {{"node_id", "00000000-0000-4000-8000-00000000000a"}, {"vault_id", 42}, {"source", "root"}}}},
              {{"version", 2}, {"verdict", "unattested"}, {"detail", "no material holds it"}, {"held", false},
               {"current", false}, {"needed", true}, {"state", "missing"}}})},
        {"current_version", 1},
        {"highest_version_seen", 2},
        {"canonical_versions", {1}},
        {"blocking_versions", written ? nlohmann::json::array() : nlohmann::json({2})},
        {"salvageable_versions", nlohmann::json::array()},
        {"orphans", nlohmann::json::array({"as4f38nkrkaydxr834n3pk2xdr"})},
        {"missing_objects", nlohmann::json::array()},
        {"rejected_objects", nlohmann::json::array()},
        {"envelopes", {{"listed", 3}, {"unwrapped", 2}, {"skipped", 1}, {"rejected", 0}}},
        {"anchors", {{"supplied", true}, {"keys", 1}}},
        {"downloads", {{"manifest_bytes", 4096}, {"envelope_bytes", 450}, {"header_bytes", 360}, {"content_bytes", 0},
                       {"other_bytes", 0}, {"gets", 5}, {"ranged_gets", 3}, {"lists", 2}, {"version_lists", 0}}},
        {"mode", r.mode},
        {"unrecoverable_files", written ? 0 : 1}};
    if (written) {
        r.vault_id = 7;
        r.published_epoch = 813;
        r.report["restored"] = {{"vault_id", 7}, {"files", 3}, {"folders", 2}, {"symlinks", 0}, {"trashed", 1},
                                {"index_rows", 4}, {"provider_versions", 7}, {"snapshots", 1},
                                {"snapshot_members", 2}, {"left_out", 0}, {"notes", nlohmann::json::array()},
                                {"fresh_version", 3}};
    } else {
        r.salvage = salvageReport();
        r.note = "a restore would need salvage";
    }
    return ops::vault_recover::toJson(r);
}

// vault.recover from an opaque copy (#554 slice F): written over the link.
nlohmann::json recoverFromCopyResult() {
    auto j = recoverResult(true);
    j["opaque"] = {{"source", "link"},
                   {"link", "0b6a3f8e-3c3a-4e8e-9d55-6a3f8e0b6a3f"},
                   {"opaque_vault", nullptr},
                   {"orphan", nullptr},
                   {"generation", 4},
                   {"head", 4},
                   {"oldest_retained", 2},
                   {"recorded_generation", 4},
                   {"incomplete_through", 1},
                   {"missing", {{"count", 0}, {"damaged", 0}, {"paths", nlohmann::json::array()}}},
                   {"history", "not_included"}};
    j["restored"]["empty_files"] = 1;
    j["restored"]["bytes"] = 4096;
    j["restored"]["plaintext_bytes"] = 1000;
    return j;
}

// vault.recover claiming a kept copy held here (#554): written, the copy no longer held.
nlohmann::json claimResult() {
    auto j = recoverFromCopyResult();
    j["opaque"]["source"] = "held";
    j["opaque"]["link"] = nullptr;
    j["opaque"]["opaque_vault"] = 12;
    j["opaque"]["recorded_generation"] = nullptr;
    j["opaque"]["incomplete_through"] = nullptr;
    j["opaque"]["claimed"] = {{"objects", 40}, {"generations", 3}, {"bytes", 81920}, {"links_settled", 1}};
    j["opaque"]["key_holder"] = "this server now holds the vault's keys: you gave them to it with this claim";
    return j;
}

// vault.recover claiming an orphaned copy a linked server holds, over the link (#554): written, the copy stays there.
nlohmann::json orphanClaimResult() {
    auto j = recoverFromCopyResult();
    j["opaque"]["source"] = "orphan";
    j["opaque"]["link"] = nullptr;
    j["opaque"]["orphan"] = {{"peer_id", 3}, {"peer", "vps"}, {"copy", 12}};
    j["opaque"]["recorded_generation"] = nullptr;
    j["opaque"]["incomplete_through"] = nullptr;
    return j;
}

// The same with opaque_keep_copy (#554, mirror/opaque/Rebind.hpp): the holder kept as this vault's opaque copy, and one
// whose answer went missing.
nlohmann::json keptOrphanClaimResult(const bool linked) {
    auto j = orphanClaimResult();
    j["opaque"]["kept"] = {{"state", linked ? "linked" : "pending"},
                           {"link", linked ? nlohmann::json(9) : nlohmann::json(nullptr)},
                           {"link_uid", "0b9f0d4e-1f0a-4c55-9f0d-6c1a2b3c4d5e"},
                           {"reason", linked ? nlohmann::json(nullptr) : nlohmann::json("rebind_unsettled")},
                           {"detail", linked ? nlohmann::json(nullptr) : nlohmann::json("no answer from that server")}};
    return j;
}

}

namespace vh::test::contract_models {

void checkVaultKeyModels(Checker& c) {
    namespace t = test_contract_models_keys;
    namespace keys = ops::vault_keys;
    c.check(keys::toJson(t::unavailableStatus()), "VaultKeyStatus", "vault.keys.status vaults[] (unavailable)");
    c.check(keys::toJson(t::freshStatus()), "VaultKeyStatus", "vault.keys.status vaults[] (healthy)");
    c.check(keys::toJson(t::mirroredStatus()), "VaultKeyStatus", "vault.keys.status vaults[] (a mirror's, from its core)");
    c.check(keys::toJson(t::fullExport(), "alice"), "VaultKeyExport", "vault.keys.export (deleted, mid-rotation)");
    c.check(keys::toJson(t::currentOnlyExport(), "alice"), "VaultKeyExport", "vault.keys.export (current only)");
    c.checkInput(keys::toJson(t::fullExport(), "alice"), "VaultKeyImportDocument", "vault.keys.import keys (an export)");
    c.checkInput(keys::toJson(t::currentOnlyExport(), "alice"), "VaultKeyImportDocument",
                 "vault.keys.import keys (an export, current only)");
    c.checkInput(t::desktopDocument(), "VaultKeyImportDocument", "vault.keys.import keys (Desktop's document)");
    c.check(keys::toJson(t::restoredImport()), "VaultKeyImportResult", "vault.keys.import (restored)");
    c.check(keys::toJson(t::partialDeletedImport()), "VaultKeyImportResult", "vault.keys.import (deleted, skipped)");
    c.check(keys::toJson(t::salvageImport()), "VaultKeyImportResult", "vault.keys.import (salvage)");
    c.check(keys::toJson(t::kitImport()), "VaultKeyImportResult", "vh vault keys import --recovery-kit --json");
    c.check(t::recoverResult(true), "VaultRecoverResult", "vault.recover (canonical, written)");
    c.check(t::recoverResult(false), "VaultRecoverResult", "vh vault recover --dry-run --json (salvage needed)");
    c.check(t::recoverFromCopyResult(), "VaultRecoverResult", "vault.recover opaque_link (written)");
    c.check(t::claimResult(), "VaultRecoverResult", "vault.recover opaque_vault (claimed)");
    c.check(t::orphanClaimResult(), "VaultRecoverResult", "vault.recover opaque_orphan (claimed over the link)");
    c.check(t::keptOrphanClaimResult(true), "VaultRecoverResult", "vault.recover opaque_keep_copy (linked)");
    c.check(t::keptOrphanClaimResult(false), "VaultRecoverResult", "vault.recover opaque_keep_copy (pending)");

    namespace rr = ops::recovery_recipients;
    c.check(rr::toJson(rr::RecipientList{.vault_id = 12, .vault_name = "archive",
                                         .vault_uid = "as4f38nkrkaydxr834n3pk2xdr",
                                         .recipients = {t::recipient(false), t::recipient(true)},
                                         .recovery = t::missingMaterial()}),
            "VaultRecoveryRecipientList", "vault.keys.recipients.list");
    c.check(rr::toJson(rr::RecipientList{.vault_id = 1, .vault_name = "photos", .vault_uid = "as4f38nkrkaydxr834n3pk2xdr",
                                         .recipients = {}, .recovery = {.state = "not_required"}}),
            "VaultRecoveryRecipientList", "vault.keys.recipients.list (none)");
    c.check(rr::toJson(rr::AddResult{.recipient = t::recipient(false), .envelopes_written = 2, .versions = {1, 2},
                                     .note = "the next sync pass writes the missing ones",
                                     .recovery = {.required = true, .state = "recipient", .recipients = 1}}),
            "VaultRecoveryRecipientAdd", "vault.keys.recipients.add");
    c.check(rr::toJson(rr::RevokeResult{.recipient = t::recipient(true), .recovery = t::missingMaterial()}),
            "VaultRecoveryRecipientRevoke", "vault.keys.recipients.revoke");

    // design/cloud/key-manager.md: the linked account's recovery key.
    namespace ck = ops::cloud_keys;
    c.check(ck::toJson(t::keyStatus()), "CloudKeyStatus", "cloud.key.status (a replacement pending)");
    c.check(ck::toJson(ck::Status{}), "CloudKeyStatus", "cloud.key.status (unlinked)");
    c.check(ck::toJson(ck::Confirmed{.generation = t::generation(2, "pinned"), .replacement = true, .vaults = {3}}),
            "CloudKeyConfirm", "cloud.key.confirm");
    c.check(ck::toJson(t::policyPendingStatus()), "CloudKeyStatus", "cloud.key.status (a policy pending)");
    c.check(ck::toJson(ck::PolicyConfirmed{.policy = t::policyPendingStatus().waiting_policy->policy,
                                           .fingerprint = "cccc-cccc-cccc-cccc-cccc-cccc-cccc-cccc", .added = 1,
                                           .revoked = 1}),
            "CloudKeyPolicyConfirm", "cloud.key.policy.confirm");
    c.check(ops::cloud::toJson(ops::cloud::LinkStatus{.linked = true, .detailed = true,
                                                     .installation_id = "kceypk9vfn5tv6yx5c6qpfebdm",
                                                     .deployment_id = "kceypk9vfn5tv6yx5c6qpfebdm",
                                                     .account_public_id = "5f0c3a3e-8d1b-4c2a-9e47-6b1d2f3a4c5e",
                                                     .account_key_generation = 1,
                                                     .account_key_fingerprint = "741a-97c7-d21a-4099-45fd-efcb-4ad4-825c"}),
            "CloudLinkStatus", "cloud.link.status (super admin)");
    c.check(ops::cloud::toJson(ops::cloud::LinkStatus{.linked = true}), "CloudLinkStatus", "cloud.link.status (a user)");

    // design/cloud/managed-remotes.md: managed storage.
    namespace cst = ops::cloud_storage;
    cst::VaultEntry managed{.vault_id = 3, .vault_name = "photos", .vault_uid = "as4f38nkrkaydxr834n3pk2xdr",
                            .storage = "managed", .switch_state = "on", .state = "attaching", .reason = "over_quota",
                            .summary = "uploading", .local_bytes = 1024, .access = "full", .key_state = "active",
                            .key_access = "full", .retention_days = 30, .retention_sent = 30, .retention_pending = false,
                            .recovery = "ready",
                            .progress = vault::remote::toJson(vault::remote::Progress{
                                .phase = "uploading", .files_total = 2, .files_done = 1, .bytes_total = 10, .bytes_done = 5,
                                .bytes_per_second = 5, .eta_seconds = 1, .passes = 1, .updated_at = 1'763'000'000}),
                            .lost = {{"files", nlohmann::json::array({{{"file_id", 9}, {"path", "/b.txt"}, {"size_bytes", 5}}})},
                                     {"envelopes_left_in_bucket", 0}},
                            .last_error = "a refusal", .active_at = 1'763'000'000, .moved_at = 1'763'000'100,
                            .ejected_at = 1'763'000'200, .ended_at = 1'763'000'300};
    const cst::Request asked{.id = 4, .kind = "vault", .vault_id = 5, .vault_name = "music", .requested_by = "user:alice",
                             .requested_at = 1'763'000'000, .expires_at = 1'763'259'200, .account_key_generation = 1,
                             .account_key_fingerprint = "741a-97c7-d21a-4099-45fd-efcb-4ad4-825c", .state = "pending",
                             .resolved_by = std::nullopt, .resolved_at = std::nullopt, .reason = std::nullopt,
                             .approve = "vh cloud storage approve 4"};
    const cst::Request policyAsked{.id = 6, .kind = "new_vaults", .vault_id = std::nullopt, .vault_name = std::nullopt,
                                   .requested_by = "user:alice", .requested_at = 1'763'000'000,
                                   .expires_at = 1'763'259'200, .account_key_generation = 1,
                                   .account_key_fingerprint = "741a-97c7-d21a-4099-45fd-efcb-4ad4-825c",
                                   .state = "approved", .resolved_by = "user:admin via cli",
                                   .resolved_at = 1'763'000'600, .reason = std::nullopt,
                                   .approve = "vh cloud storage approve 6"};
    cst::VaultEntry requested{.vault_id = 5, .vault_name = "music", .vault_uid = "as4f38nkrkaydxr834n3pk2xdt",
                              .storage = "managed", .switch_state = "offered", .state = "unregistered",
                              .summary = "offered: waiting for a person to accept", .progress = nullptr, .lost = nullptr,
                              .request = asked};
    c.check(cst::toJson(requested), "CloudStorageVault", "cloud.storage.switch (asked in the console)");
    c.check(cst::toJson(asked), "CloudStorageRequest", "cloud.storage.status requests[]");
    c.check(cst::toJson(policyAsked), "CloudStorageRequest", "cloud.storage.request.approve (the standing policy)");
    cst::Request closed = asked;
    closed.state = "cancelled";
    closed.resolved_by = "user:alice via console";
    closed.resolved_at = 1'763'000'300;
    closed.reason = "cancelled";
    c.check(cst::toJson(closed), "CloudStorageRequest", "cloud.storage.request.cancel (cancelled)");
    c.check(cst::toJson(cst::NewVaultsResult{.new_vaults = false, .state = "off", .request = policyAsked}),
            "CloudStorageNewVaults", "cloud.storage.new_vaults (asked in the console)");
    c.check(cst::toJson(cst::NewVaultsResult{.new_vaults = true, .state = "on", .request = std::nullopt}),
            "CloudStorageNewVaults", "cloud.storage.new_vaults");
    cst::VaultEntry own{.vault_id = 4, .vault_name = "s3", .vault_uid = "as4f38nkrkaydxr834n3pk2xds", .storage = "own",
                        .state = "own", .summary = "uses its own storage", .progress = nullptr, .lost = nullptr};
    c.check(cst::toJson(managed), "CloudStorageVault", "cloud.storage.switch (uploading)");
    c.check(cst::toJson(own), "CloudStorageVault", "an S3 vault on its own storage");
    cst::Status status{.linked = true, .account_key = "pinned", .available = true, .entitlement = "active",
                       .plan = "storage-1tb", .quota_bytes = 1'000'000, .used_bytes = 10, .usage_day = "2026-11-13",
                       .storage_access = "full", .cause = "active", .managed_local_bytes = 1024, .new_vaults = true,
                       .new_vaults_state = "suspended",
                       .new_vaults_policy = cst::NewVaultsPolicy{.set_by = "user:admin", .set_at = 1'763'000'000,
                                                                 .channel = "cli", .account_key_generation = 1,
                                                                 .account_key_fingerprint =
                                                                     "741a-97c7-d21a-4099-45fd-efcb-4ad4-825c"},
                       .new_vaults_request = policyAsked, .requests = {asked, policyAsked},
                       .offer_open = true, .offered = {managed, requested}, .vaults = {managed, own, requested},
                       .billing = {{"state", "active"}}, .ejection = {{"state", "requested"}}, .fetched_at = 1'763'000'000,
                       .fetch_error = "unreachable",
                       .ended = cst::EndedPending{.since = 1'763'000'000, .converts_at = 1'763'086'400,
                                                  .confirmed_by = "user:admin"},
                       .next_step = "accept the offer"};
    c.check(cst::toJson(status), "CloudStorageStatus", "cloud.storage.status");
    c.check(cst::toJson(cst::Status{.billing = nullptr, .ejection = nullptr}), "CloudStorageStatus",
            "cloud.storage.status (unlinked)");
    c.check(cst::toJson(cst::EndedConfirmation{.confirmed = true, .since = 1'763'000'000, .vaults = 2}),
            "CloudStorageEndedConfirmation", "cloud.storage.ended.confirm");
    c.check(cst::toJson(cst::OfferResult{.vaults = {3}, .requests = {}, .offer_open = false}), "CloudStorageOffer",
            "cloud.storage.offer.accept");
    c.check(cst::toJson(cst::OfferResult{.vaults = {}, .requests = {4}, .offer_open = true}), "CloudStorageOffer",
            "cloud.storage.offer.accept (asked in the console)");
    c.check(cst::toJson(cst::Handoff{.kind = "portal", .url = "https://vaulthalla.test/handoff#h1", .expires_at = 1'763'000'600}),
            "CloudStorageHandoff", "cloud.storage.billing.handoff");

    // Spec 06 §7: the bucket capability probe.
    namespace vs = ops::vault_storage;
    vs::ProbeAnswer probed{.vault_id = 3, .vault_name = "archive", .layout = "opaque_v1",
                           .previous = vl::vaultfmt::manifest::WriteCapability::Unknown, .previously_changed = true, .probe = {},
                           .manifest_publishable = false};
    probed.probe.capability = vl::vaultfmt::manifest::WriteCapability::VersionLog;
    probed.probe.conditional_put = "rejected";
    probed.probe.versioning = true;
    probed.probe.get_if_match = true;
    probed.probe.md5_etags = true;
    probed.probe.reason = "the bucket rejects conditional writes (not implemented) and keeps object versions";
    probed.probe.steps = {{"put_if_none_match_absent", "ok", "not_implemented"}};
    probed.probe.leftover_versions = 0;
    probed.probe.probed_at = 1'700'000'000;
    c.check(vs::toJson(probed), "VaultStorageProbe", "vault.storage.probe (Backblaze B2)");

    // #373: the bucket layout migration.
    namespace vl = ops::vault_layout;
    namespace lm = vault::layout;
    vl::Status none;
    none.vault_id = 3;
    none.vault_name = "archive";
    none.layout = "path_v0";
    c.check(vl::toJson(none), "VaultLayoutStatus", "vault.layout.status (no migration)");
    lm::Row row;
    row.vault_id = 3;
    row.state = lm::State::CleanupBlocked;
    row.started_by = 1;
    row.started_at = 1'760'000'000;
    row.versioned = true;
    row.attempts = 1;
    row.verified_at = row.cutover_at = 1'760'000'600;
    row.cleanup_after = 1'760'605'400;
    row.manifest_verified_at = 1'760'000'700;
    row.cleanup_confirmed_at = row.cleanup_run_at = 1'760'700'000;
    row.estimate = lm::toJson(lm::Estimate{.list_requests = 2, .head_requests = 9, .get_requests = 12, .put_requests = 9,
                                           .delete_requests = 1, .download_bytes = 4096, .upload_bytes = 5120,
                                           .readback_worst_case_gets = 9, .readback_worst_case_bytes = 5120,
                                           .metadata_puts = 2, .objects = 4, .versions = 7, .delete_markers = 1,
                                           .backlog = 1, .current_files = 2, .sample = 9,
                                           .estimated_cost = "0.000412", .priced = true});
    row.usage = nlohmann::json{{"list_requests", 2}, {"head_requests", 9}, {"get_requests", 12}, {"put_requests", 9},
                               {"delete_requests", 1}, {"downloaded_bytes", 4096}, {"uploaded_bytes", 5120}};
    row.last_error = "manifest: transient";
    const lm::CleanupEntry locked{.key = "docs/a.txt", .version_id = "3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY",
                                  .delete_marker = false, .size = 1234, .last_modified = 1'759'000'000,
                                  .reason = "object_lock_retention", .retain_until = 1'790'000'000};
    vl::Status blocked = none;
    blocked.layout = "opaque_v1";
    blocked.migration = row;
    blocked.versions.verified = 6;
    blocked.versions.skipped = 1;
    blocked.markers.verified = 1;
    blocked.backlog.superseded = 1;
    blocked.current.verified = 2;
    blocked.legacy_listed = 2;
    blocked.legacy_deleted = 7;
    blocked.blocked = {locked};
    blocked.blocked_total = 1;
    c.check(vl::toJson(blocked), "VaultLayoutStatus", "vault.layout.status (cleanup_blocked)");
    blocked.migration->state = lm::State::Complete;
    blocked.migration->completed_at = 1'760'800'000;
    blocked.blocked.clear();
    blocked.blocked_total = 0;
    c.check(vl::toJson(blocked), "VaultLayoutStatus", "vault.layout.status (complete)");
    lm::CleanupPlan plan;
    plan.complete_listing = true;
    plan.deletable = 1;
    plan.deletable_bytes = 99;
    plan.oldest = plan.newest = 1'759'000'000;
    plan.kept = {locked};
    plan.deletable_entries = {{.key = "b.txt", .version_id = std::nullopt, .delete_marker = false, .size = 99,
                               .last_modified = 1'759'000'000, .reason = "", .retain_until = std::nullopt}};
    c.check(vl::toJson(vl::CleanupAnswer{.dry_run = true, .started = false, .cleanup_after = 1'760'605'400, .plan = plan}),
            "VaultLayoutCleanup", "vault.layout.cleanup (dry run)");

    // design/storage/attach-remote.md: attaching a remote to a local vault.
    namespace vr = ops::vault_remote;
    namespace ra = vault::remote;
    vr::Status untouched;
    untouched.vault_id = 4;
    untouched.vault_name = "photos";
    untouched.type = "local";
    untouched.remote = "none";
    c.check(vr::toJson(untouched), "VaultRemoteStatus", "vault.remote.status (no attach)");

    // design/storage/several-buckets.md: the buckets of a vault that has two.
    vr::RemoteInfo b2;
    b2.remote = {.id = 8, .api_key_id = 3, .bucket = "photos-b2", .storage_tier_id = std::nullopt, .name = "b2",
                 .state = vault::model::RemoteState::Filling, .added_at = 1'766'000'000};
    c.check(vr::toJson(b2), "VaultRemoteInfo", "vault.remote.list row (just added, its key gone, not probed)");
    vr::RemoteInfo aws;
    aws.remote = {.id = 7, .api_key_id = 2, .bucket = "photos-vault", .storage_tier_id = "deep_archive", .name = "aws",
                  .read_rank = 0, .state = vault::model::RemoteState::Active, .added_at = 1'762'000'000,
                  .active_at = 1'762'000'000};
    aws.provider = "AWS";
    aws.publish = "conditional";
    aws.access = {.vault_id = 4, .mode = storage::remote_access::Mode::ReadOnly, .reason = "maintenance",
                  .set_by = "user:admin", .set_at = 1'766'000'000};
    aws.last_pass = {.status = "error", .started_at = 1'766'000'000, .finished_at = 1'766'000'060, .error = "503"};
    aws.fill = {.files = 4, .bytes = 400, .pending_files = 1, .pending_bytes = 100, .waiting_for_restore = 1,
                .waiting_bytes = 100, .last_error = "503"};
    c.check(vr::toJson(aws), "VaultRemoteInfo", "vault.remote.list row (active, read-only, one file missing)");
    c.check(json{{"remote", vr::toJson(aws)}}.at("remote"), "VaultRemoteInfo", "vault.remote.set");
    vr::AddResult estimated{.vault_id = 4, .vault_name = "photos", .bucket = "photos-b2", .provider = "Backblaze B2",
                            .storage_tier = std::nullopt, .estimate = {}, .sync_enabled = true, .added = std::nullopt};
    estimated.estimate = {.files = 4, .bytes = 400, .disk = {.files = 2, .bytes = 200},
                          .fetched = {{.remote_id = 7, .name = "aws", .bucket = "photos-vault",
                                       .part = {.files = 1, .bytes = 100, .cost = "0.01"}}},
                          .upload = {.files = 3, .bytes = 300, .cost = "0.00"}, .check = {.files = 3, .bytes = 300},
                          .waiting_for_restore = {.files = 1, .bytes = 100}, .currency = "USD"};
    c.check(vr::toJson(estimated), "VaultRemoteAdd", "vault.remote.add (estimate)");
    auto added = estimated;
    added.estimate.currency.clear();
    added.estimate.unpriced = "no price for this provider";
    added.added = b2;
    added.storage_tier = "glacier_ir";
    c.check(vr::toJson(added), "VaultRemoteAdd", "vault.remote.add (started, not priced)");
    vr::RemoveResult report{.vault_id = 4, .vault_name = "photos", .remote = b2.remote, .plan = {}};
    report.plan = {.files = 4, .bytes = 400, .held = 3, .disk_only = {.files = 1, .bytes = 100, .paths = {"/a.txt"}},
                   .only_copy = {.files = 1, .bytes = 100, .paths = {"/b.txt"}}, .versions = 2, .fetch_cost = "0.01",
                   .currency = "USD"};
    report.blockers = {{.code = "only_copy", .text = "1 file(s) are only there"}};
    c.check(vr::toJson(report), "VaultRemoteRemoval", "vault.remote.remove (report)");
    report.plan = {.files = 4, .bytes = 400, .held = 4, .unpriced = "no price for this provider"};
    report.blockers.clear();
    report.started = true;
    c.check(vr::toJson(report), "VaultRemoteRemoval", "vault.remote.remove (started)");
    vr::CatchUpResult ahead{.vault_id = 4, .vault_name = "photos", .buckets = {}};
    c.check(vr::toJson(ahead), "VaultRemoteCatchUp", "vault.remote.catch_up (no bucket is ahead)");
    vr::CatchUpResult::Bucket bucket{.remote = aws.remote, .found = {}, .plan = {}};
    bucket.found = {.vault_id = 4, .remote_id = 7, .seen = std::string(64, 'a'), .etag = "etag", .epoch = 9,
                    .published_at = "2026-11-15T00:00:00Z", .known_epoch = 7, .known_at = "2026-11-01T00:00:00Z",
                    .found_at = 1'766'000'000};
    bucket.plan = {.files_new = 3, .bytes_new = 300, .files_changed = 2, .files_deleted = 1, .moved = 1, .folders_new = 1,
                   .folders_deleted = 1, .conflicts = 1};
    ahead.buckets = {bucket};
    c.check(vr::toJson(ahead), "VaultRemoteCatchUp", "vault.remote.catch_up (report)");
    ahead.buckets.front().found.published_at.reset();
    ahead.buckets.front().found.epoch.reset();
    ahead.buckets.front().found.key_version = 3;
    ahead.buckets.front().found.known_epoch.reset();
    ahead.buckets.front().found.known_at.reset();
    ahead.buckets.front().found.moved_at = 1'766'000'100;
    ahead.buckets.front().plan.stop = {.code = "manifest_key_missing", .why = "a key this server lacks"};
    ahead.buckets.front().blockers = {{.code = "bucket_still_changing", .text = "another server writes to it"}};
    c.check(vr::toJson(ahead), "VaultRemoteCatchUp", "vault.remote.catch_up (another server, a key is missing)");
    vr::CatchUpAllResult everything{.vaults = {ahead}, .unasked = {{.vault_id = 5, .vault_name = "papers", .why = "no answer"}}};
    c.check(vr::toJson(everything), "VaultRemoteCatchUpAll", "vault.remote.catch_up_all");
    c.check(vr::toJson(vr::CatchUpAllResult{}), "VaultRemoteCatchUpAll", "vault.remote.catch_up_all (nothing is ahead)");
    vr::Status two = untouched;
    two.type = "s3";
    two.remote = "attached";
    two.access = aws.access;
    two.remotes = {{.remote = aws.remote, .access = aws.access}, {.remote = b2.remote, .access = b2.access}};
    c.check(vr::toJson(two), "VaultRemoteStatus", "vault.remote.status (two buckets)");
    two.remote = "removing:preparing";
    vault::remote::detach::Row removal;
    removal.vault_id = 4;
    removal.api_key_id = 3;
    removal.bucket = "photos-b2";
    removal.started_at = 1'766'000'000;
    removal.estimate = json{{"removal", {{"remote_id", 8}, {"name", "b2"}, {"fetch_first", true}, {"archived_ok", false}}}};
    two.detach = removal;
    c.check(vr::toJson(two), "VaultRemoteStatus", "vault.remote.status (one of two is removed)");

    ra::Row attaching;
    attaching.vault_id = 4;
    attaching.api_key_id = 2;
    attaching.bucket = "photos-vault";
    attaching.storage_tier_id = "standard";
    attaching.manifest_publish = "conditional";
    attaching.versioned = true;
    attaching.state = ra::State::Uploading;
    attaching.started_by = 1;
    attaching.started_at = 1'762'000'000;
    attaching.accept_unpriced = true;
    attaching.attempts = 1;
    attaching.passes = 1;
    attaching.abort_requested_at = 1'762'000'300;
    attaching.rotation_queued_at = 1'762'000'200;
    attaching.estimate = ra::toJson(ra::Estimate{.list_requests = 2, .head_requests = 0, .get_requests = 104,
                                                 .put_requests = 120, .delete_requests = 0, .download_bytes = 4096,
                                                 .upload_bytes = 1'048'576, .readback_worst_case_gets = 118,
                                                 .readback_worst_case_bytes = 1'048'576, .metadata_puts = 5,
                                                 .files = 118, .envelopes = 2, .sample = 100,
                                                 .estimated_cost = "0.000912", .priced = true});
    attaching.usage = nlohmann::json{{"list_requests", 1}, {"head_requests", 0}, {"get_requests", 9}, {"put_requests", 40},
                                     {"delete_requests", 0}, {"downloaded_bytes", 512}, {"uploaded_bytes", 349'525}};
    attaching.last_error = "item 7 (o/01j...): transient";
    attaching.updated_at = 1'762'000'400;
    vr::Status running = untouched;
    running.remote = "attaching:uploading";
    running.attach = attaching;
    running.progress = ra::Progress{.phase = "uploading", .files_total = 118, .files_done = 40, .bytes_total = 1'048'576,
                                    .bytes_done = 349'525, .bytes_per_second = 65'536, .eta_seconds = 11, .passes = 1,
                                    .updated_at = 1'762'000'400};
    running.items = {.files_pending = 77, .files_sent = 40, .files_failed = 1, .envelopes = 2, .metadata_objects = 0,
                     .orphans = 0};
    c.check(vr::toJson(running), "VaultRemoteStatus", "vault.remote.status (uploading, an abort asked for)");
    vr::Status finished = running;
    finished.type = "s3";
    finished.remote = "attached";
    finished.access = storage::remote_access::State{.vault_id = 4, .mode = storage::remote_access::Mode::Full,
                                                    .reason = std::nullopt, .set_by = std::nullopt,
                                                    .set_at = std::nullopt};
    finished.attach->state = ra::State::Done;
    finished.attach->verified_at = 1'762'000'900;
    finished.attach->cutover_at = 1'762'000'950;
    finished.attach->done_at = 1'762'001'000;
    finished.attach->abort_requested_at.reset();
    finished.attach->first_pass = nlohmann::json{{"status", "success"}, {"started_at", 1'762'000'960},
                                                 {"finished_at", 1'762'000'990}, {"error", "none"}};
    finished.progress->phase = "done";
    finished.progress->bytes_per_second.reset();
    finished.progress->eta_seconds.reset();
    c.check(vr::toJson(finished), "VaultRemoteStatus", "vault.remote.status (done)");
    vr::Status aborted = running;
    aborted.remote = "none";
    aborted.attach->state = ra::State::Aborted;
    aborted.attach->aborted_at = 1'762'000'500;
    aborted.progress->phase = "aborted";
    c.check(vr::toJson(aborted), "VaultRemoteStatus", "vault.remote.status (aborted)");

    // ... and detaching it again (vault/RemoteDetach.hpp).
    namespace rdt = vault::remote::detach;
    rdt::Row detaching;
    detaching.vault_id = 4;
    detaching.api_key_id = 2;
    detaching.bucket = "photos-vault";
    detaching.state = rdt::State::Hydrating;
    detaching.started_by = 1;
    detaching.started_at = 1'763'000'000;
    detaching.attempts = 1;
    detaching.passes = 1;
    detaching.abort_requested_at = 1'763'000'100;
    detaching.estimate = rdt::toJson(rdt::Estimate{.files = 118, .bytes = 1'048'576, .files_remote_only = 3,
                                                   .bytes_remote_only = 4096, .envelopes = 2, .envelopes_to_copy = 2,
                                                   .history_in_bucket_only = 5, .trash_without_local_copy = 1});
    detaching.last_error = "file 7 could not be held locally: transient";
    detaching.updated_at = 1'763'000'200;
    detaching.mode = rdt::Mode::InPlace;
    detaching.lost = nlohmann::json{{"files", nlohmann::json::array({{{"file_id", 9}, {"path", "/b.txt"}, {"size_bytes", 5}}})},
                                    {"envelopes_left_in_bucket", 1}};
    vr::Status hydrating = finished;
    hydrating.remote = "detaching:hydrating";
    hydrating.detach = detaching;
    hydrating.progress = ra::Progress{.phase = "hydrating", .files_total = 118, .files_done = 60, .bytes_total = 1'048'576,
                                      .bytes_done = 524'288, .bytes_per_second = std::nullopt, .eta_seconds = std::nullopt,
                                      .passes = 1, .updated_at = 1'763'000'200};
    hydrating.detach_items = {.files_pending = 57, .files_verified = 60, .files_failed = 1, .files_fetched = 2,
                              .envelopes = 2, .envelopes_copied = 2};
    hydrating.access = storage::remote_access::State{.vault_id = 4, .mode = storage::remote_access::Mode::ReadOnly,
                                                     .reason = std::string("payment overdue"),
                                                     .set_by = std::string("system:storage"), .set_at = 1'763'000'050};
    c.check(vr::toJson(hydrating), "VaultRemoteStatus", "vault.remote.status (detaching, an abort asked for)");
    vr::Status detached = hydrating;
    detached.type = "local";
    detached.access.reset();
    detached.remote = "none";
    detached.attach.reset();
    detached.detach->state = rdt::State::Done;
    detached.detach->verified_at = 1'763'000'900;
    detached.detach->cutover_at = 1'763'000'950;
    detached.detach->done_at = 1'763'000'960;
    detached.detach->aborted_at = 1'763'000'970;
    detached.detach->abort_requested_at.reset();
    detached.detach->api_key_id.reset();
    detached.detach->started_by.reset();
    detached.detach->estimate.reset();
    detached.detach->last_error.reset();
    detached.progress->phase = "done";
    c.check(vr::toJson(detached), "VaultRemoteStatus", "vault.remote.status (detached)");
}

}

// ---- VaultKeyImportDocument against the import's own parser (ops::vault_keys::readImportDocument) -------------------

namespace vh::test_contract_models_keys {

using nlohmann::json;
using test::contract_models::Checker;

const contract::WsModel& modelNamed(const std::string& name) {
    static const auto all = contract::ws::models();
    for (const auto& m : all)
        if (m.name == name) return m;
    throw std::out_of_range(name);
}

const contract::WsField& fieldOf(const contract::WsModel& m, const std::string& name) {
    for (const auto& f : m.fields)
        if (f.name == name) return f;
    throw std::out_of_range(m.name + "." + name);
}

// The model's verdict on a document: the problems a fresh Checker reports for it as an input.
std::vector<std::string> contractProblems(const json& doc) {
    Checker c;
    c.checkInput(doc, "VaultKeyImportDocument", "doc");
    return c.problems();
}

// What the parser reads of a document as it arrives (parsed from the frame's text: positive integers are unsigned).
std::vector<keys::ImportDocumentVersion> readDoc(const json& doc) {
    return keys::readImportDocument(json::parse(doc.dump()), 12);
}

// The parser's verdict: whether the import reads the document or refuses it (invalid).
bool parserAccepts(const json& doc) {
    try {
        (void)readDoc(doc);
        return true;
    } catch (const ops::Invalid&) {
        return false;
    }
}

// Every member the model declares for an entry, at any depth of its inline objects (historical_keys through its first
// element), as (path, field, the JSON object holding it in `doc`).
void eachMember(const std::vector<contract::WsField>& fields, const std::string& path,
                const std::function<json&(json&)>& holder,
                const std::function<void(const std::string&, const contract::WsField&,
                                         const std::function<json&(json&)>&)>& visit) {
    for (const auto& f : fields) {
        visit(path + f.name, f, holder);
        if (f.fields.empty()) continue;
        const bool list = f.items == "object";
        eachMember(f.fields, path + f.name + (list ? "[]." : "."),
                   [holder, name = f.name, list](json& doc) -> json& {
                       return list ? holder(doc).at(name).at(0) : holder(doc).at(name);
                   },
                   visit);
    }
}

}

namespace vh::test_contract_models_keys_import {

namespace t = test_contract_models_keys;
namespace keys = ops::vault_keys;
using nlohmann::json;

// The model declares exactly what the import requires: removing a member, or sending null for it, is refused by the
// parser exactly when the model calls it a problem; and every document the model accepts (an export with all its
// extra members, Desktop's document, the bare minimum) the parser reads.
TEST(ContractModels, VaultKeyImportDocumentRequiresWhatTheImportReads) {
    const auto model = t::modelNamed("VaultKeyImportDocument");
    const auto exported = keys::toJson(t::fullExport(), "alice");
    const json minimal{{"vault_id", 12},
                       {"key", crypto::util::b64_encode(std::vector<uint8_t>(32, 3))},
                       {"key_info", {{"key_version", 3}}}};
    for (const auto& [doc, what] : {std::pair{exported, "an export"}, std::pair{t::desktopDocument(), "Desktop's"},
                                    std::pair{minimal, "the minimum"}}) {
        EXPECT_TRUE(t::contractProblems(doc).empty()) << what << ": " << t::contractProblems(doc).front();
        EXPECT_TRUE(t::parserAccepts(doc)) << what;
        EXPECT_TRUE(t::parserAccepts(json::array({{{"vault_id", 7}}, doc}))) << what << " in an `all` array";
    }

    int members = 0;
    t::eachMember(model.fields, "", [](json& doc) -> json& { return doc; },
                  [&](const std::string& path, const contract::WsField& f, const std::function<json&(json&)>& holder) {
                      ++members;
                      auto without = t::desktopDocument();
                      holder(without).erase(f.name);
                      EXPECT_EQ(!t::contractProblems(without).empty(), f.required) << path << " removed";
                      EXPECT_EQ(t::parserAccepts(without), !f.required) << path << " removed";

                      auto null = t::desktopDocument();
                      holder(null)[f.name] = nullptr;
                      const bool nullable = std::ranges::find(f.types, "null") != f.types.end();
                      EXPECT_EQ(t::contractProblems(null).empty(), nullable) << path << " null";
                      EXPECT_EQ(t::parserAccepts(null), nullable) << path << " null";
                  });
    EXPECT_EQ(members, 13);  // vault_id, key, key_check, attestation, key_info{3}, historical_keys{4}

    // key_version's declared bounds are the parser's.
    for (const auto* holder : {"key_info", "historical_keys"}) {
        const auto f = holder == std::string("key_info") ? t::fieldOf(model, "key_info").fields.front()
                                                          : t::fieldOf(model, "historical_keys").fields.front();
        ASSERT_EQ(f.name, "key_version");
        ASSERT_TRUE(f.minimum && f.maximum);
        const auto set = [&](const int64_t v) {
            auto doc = t::desktopDocument();
            auto& target = holder == std::string("key_info") ? doc["key_info"] : doc["historical_keys"][0];
            target["key_version"] = v;
            return doc;
        };
        for (const auto v : {*f.minimum, *f.maximum}) {
            EXPECT_TRUE(t::contractProblems(set(v)).empty()) << holder << " " << v;
            EXPECT_TRUE(t::parserAccepts(set(v))) << holder << " " << v;
        }
        for (const auto v : {*f.minimum - 1, *f.maximum + 1}) {
            EXPECT_FALSE(t::contractProblems(set(v)).empty()) << holder << " " << v;
            EXPECT_FALSE(t::parserAccepts(set(v))) << holder << " " << v;
        }
    }
}

// key_id: the contract's bounds are the signing key ids the database can hold. Outside them the attestation is
// malformed (that version needs salvage), never narrowed: 2^32 + 2 used to read as signing key 2.
TEST(ContractModels, VaultKeyAttestationKeyIdBoundsAreTheImports) {
    const auto keyId = t::fieldOf(t::modelNamed("VaultKeyAttestation"), "key_id");
    ASSERT_TRUE(keyId.minimum && keyId.maximum);
    EXPECT_EQ(*keyId.minimum, static_cast<int64_t>(vault::attestation::kMinKeyId));
    EXPECT_EQ(*keyId.maximum, static_cast<int64_t>(vault::attestation::kMaxKeyId));
    EXPECT_EQ(*keyId.maximum, std::numeric_limits<int32_t>::max());  // key_attestation_keys.id is a SERIAL

    const auto withKeyId = [](const uint64_t id) {
        auto doc = t::desktopDocument();
        doc["attestation"]["key_id"] = id;
        return doc;
    };
    const auto current = [](const json& doc) {
        for (const auto& v : t::readDoc(doc))
            if (v.version == 3) return v;
        throw std::logic_error("version 3 not read");
    };

    for (const auto id : {static_cast<uint64_t>(*keyId.minimum), static_cast<uint64_t>(*keyId.maximum)}) {
        const auto v = current(withKeyId(id));
        EXPECT_EQ(v.attestation_key_id, id);
        EXPECT_FALSE(v.attestation_problem);
        EXPECT_TRUE(t::contractProblems(withKeyId(id)).empty()) << id;
    }
    for (const uint64_t id : {uint64_t{0}, static_cast<uint64_t>(*keyId.maximum) + 1, (uint64_t{1} << 32) + 2,
                              std::numeric_limits<uint64_t>::max()}) {
        const auto v = current(withKeyId(id));
        EXPECT_FALSE(v.attestation_key_id) << id << " read as signing key " << v.attestation_key_id.value_or(0);
        ASSERT_TRUE(v.attestation_problem) << id;
        EXPECT_NE(v.attestation_problem->find("malformed"), std::string::npos) << *v.attestation_problem;
        EXPECT_FALSE(t::contractProblems(withKeyId(id)).empty()) << id;
    }
    // The other version's attestation is untouched by this one's.
    for (const auto& v : t::readDoc(withKeyId((uint64_t{1} << 32) + 2)))
        if (v.version == 2) {
            EXPECT_EQ(v.attestation_key_id, 1u);
        }
}

}
