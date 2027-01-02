// Contract models: vault serializers (Vault, AccessibleVault, RemoteSyncPolicy, VaultDeletion, VaultRemovalPlan,
// APIKey) against their declared shapes (see model_suites.hpp). DB-free: seeded in-memory instances through the real
// serializers.

#include "model_suites.hpp"

#include "auth/identity/Gate.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/stepup/StepUp.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/versions/Versions.hpp"
#include "ops/VaultIdentity.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "ops/Mirrors.hpp"
#include "ops/Vaults.hpp"
#include "ops/VaultSyncState.hpp"
#include "protocols/ws/handler/vault/Vaults.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/Deletion.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <vector>

namespace vh::test_contract_models_vaults {

using json = nlohmann::json;
using vault::model::S3Vault;
using vault::model::Vault;
using vault::model::VaultType;

constexpr std::time_t kT0 = 1792483200;  // 2026-10-20T00:00:00Z

std::shared_ptr<Vault> localVault() {
    auto v = std::make_shared<Vault>();
    v->id = 3;
    v->owner_id = 7;
    v->name = "docs";
    v->description = "team documents";
    v->slug = "docs";
    v->fuse_name = "Docs";
    v->quota = 1024;
    v->type = VaultType::Local;
    v->mount_point = "docs-3";
    v->allow_fs_write = true;
    v->created_at = kT0;
    return v;
}

std::shared_ptr<S3Vault> s3Vault() {
    auto v = std::make_shared<S3Vault>("media", 5, "vh-media-bucket");
    v->id = 4;
    v->owner_id = 7;
    v->slug = "media";
    v->mount_point = "media-4";
    v->onlyRemote().storage_tier_id = "STANDARD_IA";
    v->local_limit_bytes = 700ull << 30;
    v->local_bytes = 600ull << 30;
    v->created_at = kT0;
    return v;
}

std::shared_ptr<sync::model::RemotePolicy> remotePolicy(const bool limited) {
    auto p = std::make_shared<sync::model::RemotePolicy>();
    p->id = 9;
    p->vault_id = 4;
    p->last_sync_at = kT0 + 60;
    p->last_success_at = kT0 + 60;
    p->created_at = kT0;
    p->updated_at = kT0 + 30;
    if (limited) {
        p->strategy = sync::model::RemotePolicy::Strategy::Mirror;
        p->list_every = std::chrono::hours(1);
        auto& b = p->s3_request_budget;
        b.max_list_requests = 10;
        b.max_head_requests = 20;
        b.max_get_requests = 30;
        b.max_put_requests = 40;
        b.max_copy_requests = 50;
        b.max_delete_requests = 60;
        b.max_downloaded_bytes = 1 << 20;
    } else {
        p->max_remote_index_age = std::nullopt;
    }
    return p;
}

}

namespace vh::test::contract_models {

void checkVaultModels(Checker& c) {
    using namespace test_contract_models_vaults;
    using protocols::ws::handler::Vaults;

    // Vault: the base members (add/update/restore), list rows as the dynamic type, get with owner and sync.
    const auto local = localVault();
    local->uid = *vl::keykit::fromBase32("as4f38nkrkaydxr834n3pk2xdr");
    c.check(json(*local), "Vault", "local vault (storage.vault.add/update/restore)");
    auto noFuse = localVault();
    noFuse->fuse_name.reset();
    c.check(json(*noFuse), "Vault", "local vault without fuse_name");
    const auto s3 = s3Vault();
    for (const auto& row : json(std::vector<std::shared_ptr<Vault>>{local, s3}))
        c.check(row, "Vault", "storage.vault.list row (before the handler adds owner)");
    for (const auto& state : {ops::vaults::SyncState{}, ops::vaults::SyncState{.kind = ops::vaults::SyncState::Kind::Ok},
                              ops::vaults::SyncState{.kind = ops::vaults::SyncState::Kind::Failing, .since = kT0, .reason = "AccessDenied",
                                                     .failure = diag::failure({.code = diag::Code::S3AccessDenied}, diag::Stage::Upload, "AccessDenied")},
                              ops::vaults::SyncState{.kind = ops::vaults::SyncState::Kind::Stalling, .since = kT0}})
        for (auto [row, model] : {std::pair{json(Vaults::detailsJson({.vault = local, .sync = nullptr, .owner_name = "", .remote = "none"})), "Vault"},
                                  std::pair{ops::vaults::toJson({.vault = local, .owner_name = "", .browse = true, .manage = false,
                                                                 .via = {ops::vaults::AccessVia::VaultRole}}), "AccessibleVault"}}) {
            row["sync_state"] = ops::vaults::toJson(state);   // as the handlers add it
            c.check(row, model, "storage.vault.list, get and accessible.list say whether the syncs work");
        }
    c.check(Vaults::detailsJson({.vault = s3, .sync = remotePolicy(true), .owner_name = "alice", .remote = "attached"}), "Vault",
            "storage.vault.get of an S3 vault with request limits");
    c.check(Vaults::detailsJson({.vault = s3, .sync = remotePolicy(false), .owner_name = "alice", .remote = "attached",
                                 .remotes = {{.remote = s3->firstRemote()}, {.remote = s3->firstRemote()}}}), "Vault",
            "storage.vault.get of an S3 vault with two buckets");
    c.check(Vaults::detailsJson({.vault = s3, .sync = remotePolicy(false), .owner_name = "alice",
                                 .remote = "attaching:cutover"}), "Vault",
            "storage.vault.get of an S3 vault, unlimited");
    c.check(Vaults::detailsJson({.vault = s3, .sync = remotePolicy(false), .owner_name = "alice", .remote = "attached",
                                 .manifest = json{{"epoch", 7}, {"own_epoch", 6}, {"applying_epoch", nullptr},
                                                  {"writers", json::array({"node-a", "node-b"})}, {"deferred", 1},
                                                  {"replicas", json::array({
                                                      {{"node_id", "node-a"}, {"self", true}, {"last_epoch", 6},
                                                       {"last_root_sha256", std::string(64, 'a')},
                                                       {"last_published_at", "2026-11-15T00:00:00Z"}, {"cloud", "listed"}},
                                                      {{"node_id", "node-b"}, {"self", false}, {"last_epoch", nullptr},
                                                       {"last_root_sha256", nullptr}, {"last_published_at", nullptr},
                                                       {"cloud", "former"}}})},
                                                  {"writers_change", {{"kind", "add"}, {"node", "node-a"}}},
                                                  {"ahead", {{"epoch", 9}, {"published_at", "2026-11-15T00:00:00Z"},
                                                             {"found_at", 1'766'000'000}, {"moved", false},
                                                             {"accepted", false}}},
                                                  {"behind", true},
                                                  {"cloud_only", json::array({{{"deployment_id", "dep-c"}, {"name", "C"},
                                                                               {"node_id", "node-c"},
                                                                               {"unlisted_by", "A"}}})},
                                                  {"last_apply", {{"epoch", 7}, {"producer", "node-b"},
                                                                  {"recorded", true}, {"union_base", false},
                                                                  {"applied", 3}, {"skipped", 0}, {"deferred", 1},
                                                                  {"kept", 0}, {"conflicts_decided", 1},
                                                                  {"conflicts_open", 0}, {"notes", json::array()},
                                                                  {"at", "2026-11-15T00:00:00Z"},
                                                                  {"stopped", nullptr}}}}}),
            "Vault", "storage.vault.get of an opaque_v1 vault with its manifest status");
    c.check(Vaults::detailsJson({.vault = s3, .sync = remotePolicy(false), .owner_name = "alice", .remote = "attached",
                                 .manifest = json{{"epoch", 7}, {"own_epoch", nullptr}, {"applying_epoch", 8},
                                                  {"writers", json::array({"node-a"})}, {"deferred", 0},
                                                  {"replicas", json::array({{{"node_id", "node-a"}, {"self", true},
                                                                             {"last_epoch", 7},
                                                                             {"last_root_sha256", std::string(64, 'b')},
                                                                             {"last_published_at", nullptr},
                                                                             {"cloud", nullptr}}})},
                                                  {"writers_change", nullptr}, {"ahead", nullptr}, {"behind", false},
                                                  {"cloud_only", json::array()},
                                                  {"last_apply", {{"epoch", 8}, {"producer", "node-b"},
                                                                  {"recorded", false}, {"union_base", true},
                                                                  {"applied", 0}, {"skipped", 0}, {"deferred", 0},
                                                                  {"kept", 0}, {"conflicts_decided", 0},
                                                                  {"conflicts_open", 0},
                                                                  {"notes", json::array({"a note"})},
                                                                  {"at", "2026-11-15T00:00:00Z"},
                                                                  {"stopped", "manifest_key_missing"}}}}}),
            "Vault", "storage.vault.get of an opaque_v1 vault whose apply stopped");
    c.check(Vaults::detailsJson({.vault = local, .sync = nullptr, .owner_name = "", .remote = "none"}), "Vault",
            "storage.vault.get of a local vault");

    // A protected vault as a verified web session sees it (design/core/identity-gates.md), and vault.identity.set's
    // answer with what it cut off.
    {
        auto prot = localVault();
        prot->require_identity_check = true;
        prot->identity_allow_s3 = true;
        auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        rbac::identities::UserState state;
        state.name = "contract-identity";
        session->user = rbac::identities::User::detached(4242, std::move(state));
        session->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
        session->tokens->refreshToken->jti = "contract-models-identity";
        auth::identity::grant(session, "test");
        {
            const auth::stepup::Scope scope(session);
            c.check(json(*prot), "Vault", "protected vault, verified session");
            c.check(ops::vault_identity::toJson({.vault = prot, .changed = true,
                                                 .s3_credentials = {{.id = 3, .name = "backup", .access_key = "VHAK1",
                                                                     .principal_user_id = 4242}},
                                                 .share_links = {{.id = "l1", .name = "for alice"}, {.id = "l2", .name = std::nullopt}},
                                                 .warnings = auth::identity::s3Warnings(*prot)}),
                    "VaultIdentityAnswer", "vault.identity.set that cut off a credential and two links");
        }
        auth::identity::resetForTesting();
    }

    // AccessibleVault (ops::vaults::toJson): an owned local vault reached several ways, an S3 vault reachable only
    // for management, and a super admin's row.
    using ops::vaults::AccessVia;
    c.check(ops::vaults::toJson({.vault = local, .owner_name = "alice", .browse = true, .manage = true,
                                 .via = {AccessVia::Owner, AccessVia::VaultRole, AccessVia::GroupRole,
                                         AccessVia::AdminPolicy}}),
            "AccessibleVault", "owned local vault, every relationship");
    c.check(ops::vaults::toJson({.vault = s3, .owner_name = "", .browse = false, .manage = true,
                                 .via = {AccessVia::AdminPolicy}}),
            "AccessibleVault", "S3 vault reachable only for management, owner gone");
    c.check(ops::vaults::toJson({.vault = noFuse, .owner_name = "bob", .browse = true, .manage = true,
                                 .via = {AccessVia::SuperAdmin}}),
            "AccessibleVault", "super admin");

    // VaultDeletion: a fresh S3 deletion with every optional set, and a purged local one with none.
    vault::model::Deletion full;
    full.vault_id = 4;
    full.vault_name = "media";
    full.owner_id = 7;
    full.owner_name = "alice";
    full.vault_type = VaultType::S3;
    full.provider = "AWS";
    full.bucket = "vh-media-bucket";
    full.encrypt_upstream = true;
    full.delete_upstream = false;
    full.deleted_by = 1;
    full.deleted_at = kT0;
    full.purge_after = kT0 + 86400;
    full.key_retain_until = kT0 + 2 * 86400;
    full.key_version = 2;
    full.key_exported_at = kT0 - 60;
    full.state = vault::model::DeletionState::Purging;
    full.purge_started_at = kT0 + 86400;
    full.upstream_purged_at = kT0 + 86500;
    full.purged_at = kT0 + 86600;
    full.key_purged_at = kT0 + 2 * 86400;
    full.next_attempt_at = kT0 + 87000;
    full.attempts = 2;
    full.last_error = "upstream timeout";
    c.check(json(full), "VaultDeletion", "S3 deletion, every optional set");
    vault::model::Deletion bare;
    bare.vault_id = 3;
    bare.vault_name = "docs";
    bare.vault_type = VaultType::Local;
    bare.deleted_at = kT0;
    bare.purge_after = kT0 + 86400;
    bare.key_retain_until = kT0 + 86400;
    c.check(json(bare), "VaultDeletion", "pending local deletion, no optionals");

    // VaultRemovalPlan (Vaults::removalPlanJson): an S3 vault whose key was exported, and a local vault.
    ops::vaults::RemovalPlan plan{.vault = s3,
                                  .provider = "AWS",
                                  .bucket = "vh-media-bucket",
                                  .encrypted_upstream = true,
                                  .key_version = 2,
                                  .key_exported_at = kT0,
                                  .retention_window = std::chrono::hours(24 * 30),
                                  .key_retention_window = std::chrono::hours(24 * 90),
                                  .export_command = vault::model::keyExportCommand(4)};
    c.check(Vaults::removalPlanJson(plan), "VaultRemovalPlan", "S3 vault, key exported");
    c.check(Vaults::removalPlanJson({.vault = local,
                                     .provider = {},
                                     .bucket = {},
                                     .retention_window = std::chrono::hours(24),
                                     .key_retention_window = std::chrono::hours(24),
                                     .export_command = vault::model::keyExportCommand(3)}),
            "VaultRemovalPlan", "local vault");

    // APIKey: administration enabled (every optional set), a plain key and an IAM Roles Anywhere key.
    vault::model::APIKey key;
    key.id = 5;
    key.user_id = 7;
    key.name = "aws-main";
    key.created_at = kT0;
    key.provider = vault::model::S3Provider::AWS;
    key.access_key = "AKIAEXAMPLE";
    key.region = "us-east-2";
    key.endpoint = "https://s3.us-east-2.amazonaws.com";
    key.admin_enabled = true;
    key.provider_account_id = "123456789012";
    key.admin_validated_at = kT0;
    key.provider_token = "runtime-only";
    c.check(json(key), "APIKey", "admin-enabled key");
    vault::model::APIKey plain;
    plain.id = 6;
    plain.user_id = 7;
    plain.name = "r2";
    plain.provider = vault::model::S3Provider::CloudflareR2;
    c.check(json(plain), "APIKey", "plain key");
    vault::model::APIKey roles = key;
    roles.auth = aws::AuthMode::RolesAnywhere;
    roles.access_key.clear();
    // Every optional member at once; a real one has a common name (managed) or paths (files).
    roles.roles_anywhere = aws::RolesAnywhere{
        .trust_anchor_arn = "arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/a",
        .profile_arn = "arn:aws:rolesanywhere:us-east-2:123456789012:profile/p",
        .role_arn = "arn:aws:iam::123456789012:role/vh",
        .duration_seconds = 3600,
        .source = aws::CertificateSource::Files,
        .certificate_path = "/etc/vaulthalla/aws/vh.pem",
        .private_key_path = "/etc/vaulthalla/aws/vh.key",
        .chain_path = "/etc/vaulthalla/aws/chain.pem",
        .subject = "vaulthalla-0123456789abcdef0123456789abcdef"};
    c.check(json(roles), "APIKey", "Roles Anywhere key");

    // A mirrored vault beside its row (ops::mirrors::toJson(Status)): a mirror partway through its first copy that
    // keeps versions, a core whose mirror acknowledged it, a row with no mirror row and no linked server.
    namespace mirrors = ops::mirrors;
    mirrors::Status copying{.pending_changes = 2,
                            .first_copy = mirrors::Status::FirstCopy{.finished = false, .entries_copied = 40,
                                                                     .entries_total = 120},
                            .link_up = true,
                            .confirmed_at = kT0,
                            .settings = mirrors::Status::Settings{
                                .versions = vh::mirror::versions::Setting{
                                    .policy = {.enabled = true, .keep_last = 10, .max_age_days = 30,
                                               .quota_bytes = 1 << 20},
                                    .set_by = 1, .set_at = kT0},
                                .accept_all = true, .keep_removed = false, .mirror_all = false}};
    const auto mirrorJson = mirrors::toJson(copying);
    c.check(mirrorJson.at("first_copy"), "MirrorFirstCopy", "a mirror's first copy partway");
    c.check(mirrorJson.at("settings"), "MirrorSettings", "a mirror that keeps versions");
    mirrors::Status core{.pending_changes = 0, .first_copy = mirrors::Status::FirstCopy{.finished = true},
                         .link_up = false,
                         .settings = mirrors::Status::Settings{.mirror_all = true}};
    const auto coreJson = mirrors::toJson(core);
    c.check(coreJson.at("first_copy"), "MirrorFirstCopy", "a core whose mirror acknowledged its first copy");
    c.check(coreJson.at("settings"), "MirrorSettings", "a core's linked server");
    const auto none = mirrors::toJson(mirrors::Status{});
    EXPECT_TRUE(none.at("first_copy").is_null() && none.at("settings").is_null() && none.at("confirmed_at").is_null());

    // #554 retention of keyed mirrors: the core's view (asked, told, reported; ended with a date), the mirror node's
    // policy (orphaned with a date, and held), a linked server's settings.
    namespace rt = vh::mirror::retention;
    const auto coreView = rt::coreJson({.ask = 30, .source = "mirror", .told = true,
                                        .holder = db::query::mirror::HolderReport{.keep_removed = true, .days = 45,
                                                                                  .at_end = "discard"},
                                        .reported_at = kT0});
    c.check(coreView, "MirrorRetention", "a core's mirror, the ask acknowledged and the node's report");
    c.check(rt::coreJson({.source = "at_end", .holder = db::query::mirror::HolderReport{.at_end = "hold"},
                          .reported_at = kT0, .held = true}),
            "MirrorRetention", "a mirror ended here, its copy held");
    c.check(rt::coreJson({.source = "default"}), "MirrorRetention", "a core's mirror with nothing asked or reported");
    const auto dated = rt::resolve({.vault_id = 12, .peer_id = 2, .role = "orphaned", .core_ask = 30,
                                    .own_days_override = true, .own_days = 45, .orphaned_at = kT0},
                                   {.peer_id = 2, .keep_removed = true, .keep_removed_set = true, .at_end = "discard",
                                    .set = true});
    ASSERT_TRUE(dated.discard_at.has_value());
    c.check(rt::copyJson(dated), "MirrorRetention", "an orphaned mirror with a removal date");
    c.check(rt::policyJson(dated), "MirrorCopyPolicy", "an orphaned mirror's policy");
    const auto held = rt::resolve({.vault_id = 13, .peer_id = 2, .role = "orphaned", .orphaned_at = kT0}, {.peer_id = 2});
    EXPECT_TRUE(held.held());
    c.check(rt::copyJson(held), "MirrorRetention", "an orphaned mirror held with no deadline");
    vh::peer::Record peer;
    peer.id = 2;
    peer.node_id = "node-two";
    peer.name = "two";
    c.check(mirrors::toJson(db::query::mirror::MirrorPeerRetention{.peer_id = 2, .ask_days = 14, .keep_removed = true,
                                                                   .own_days = 60, .at_end = "discard", .set = true,
                                                                   .set_by = 1, .set_at = kT0},
                            peer),
            "MirrorServerRetention", "mirror.retain_default settings");
}

}
