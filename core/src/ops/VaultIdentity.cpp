// A vault's identity check (ops/VaultIdentity.hpp; design/core/identity-gates.md).

#include "ops/VaultIdentity.hpp"

#include "auth/identity/Gate.hpp"
#include "config/Registry.hpp"
#include "db/model/ListQueryParams.hpp"
#include "db/query/s3/Gateway.hpp"
#include "db/query/share/Link.hpp"
#include "db/query/vault/Vault.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/VaultSettings.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "share/Link.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <ctime>

namespace vh::ops::vault_identity {

namespace {

using VaultIdentityPerm = rbac::permission::admin::VaultPermissions;
using VaultIdentityFs = rbac::permission::vault::FilesystemAction;
using VaultIdentityPtr = std::shared_ptr<vault::model::Vault>;

VaultIdentityPtr vaultIdentityRequire(const unsigned int vaultId) {
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    auto vault = runtime::Deps::get().storageManager->getVault(vaultId);
    if (!vault) throw NotFound("vault not found: " + std::to_string(vaultId));
    return vault;
}

bool vaultIdentityCan(const Actor& actor, const VaultIdentityPerm permission, const unsigned int vaultId) {
    return rbac::resolver::Admin::has<VaultIdentityPerm>({.user = actor, .permission = permission, .vault_id = vaultId});
}

VaultIdentityPtr vaultIdentityCopy(const VaultIdentityPtr& v) {
    if (const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(v)) return std::make_shared<vault::model::S3Vault>(*s3);
    return std::make_shared<vault::model::Vault>(*v);
}

// Whether the S3 gateway, and share links, reach a vault in this state.
bool vaultIdentityProtected(const bool required) {
    return required || vh::config::Registry::get().auth.identity_check.all_vaults;
}

// Gateway credentials that reach the vault: only through a bucket bound to it, with a scope that includes it.
std::vector<CutOffCredential> vaultIdentityCredentials(const vault::model::Vault& v) {
    const auto buckets = db::query::s3::Gateway::listBuckets(std::nullopt);
    if (std::ranges::none_of(buckets, [&](const auto& b) { return b.vault_id == v.id; })) return {};
    const auto engine = runtime::Deps::get().storageManager->getEngine(v.id);
    std::vector<CutOffCredential> out;
    for (const auto& c : db::query::s3::Gateway::listCredentialsAdmin(false)) {
        if (!c.enabled) continue;
        bool reaches = db::query::s3::Gateway::getEffectiveCredentialVaultRole(c.id, v.id, c.scope_mode) != nullptr;
        if (!reaches && c.scope_mode == "user_access" && engine)
            if (const auto principal = vh::identities::manager().user(c.principal_user_id))
                reaches = rbac::resolver::Vault::grantsBeforeIdentityCheck<VaultIdentityFs>(
                    {.user = principal, .permission = VaultIdentityFs::List, .vault_id = v.id,
                     .path = engine->vaultPathToFusePath("/")});
        if (reaches)
            out.push_back({.id = c.id, .name = c.name, .access_key = c.access_key, .principal_user_id = c.principal_user_id});
    }
    return out;
}

std::vector<CutOffLink> vaultIdentityLinks(const vault::model::Vault& v) {
    std::vector<CutOffLink> out;
    const auto now = std::time(nullptr);
    db::model::ListQueryParams params;
    params.limit = 1000;
    for (const auto& link : db::query::share::Link::listForVault(v.id, params))
        if (link && link->isActive(now)) out.push_back({.id = link->id, .name = link->name});
    return out;
}

std::vector<std::string> vaultIdentityWarnings(const vault::model::Vault& v) {
    std::vector<std::string> out;
    if (v.identity_allow_s3)
        for (auto& w : auth::identity::s3Warnings(v)) out.push_back(std::move(w));
    if (v.identity_allow_shares)
        for (auto& w : auth::identity::shareWarnings(v)) out.push_back(std::move(w));
    return out;
}

constexpr const char* kVaultIdentityAction = "vault.identity.set";
constexpr const char* kVaultIdentityTag = "ops::vault_identity";

Result vaultIdentitySet(const Actor& actor, const Change& change) {
    requireActor(actor);
    const auto existing = vaultIdentityRequire(change.vault_id);
    // A copy's settings are its core's (the mirror carries these flags): said to whoever may see the vault.
    if (vaultIdentityCan(actor, VaultIdentityPerm::View, existing->id))
        vh::mirror::access::refuseIfHeld(existing->id, "vault.identity.set");
    if (!vaultIdentityCan(actor, VaultIdentityPerm::Edit, existing->id))
        throw Denied("you do not have permission to edit this vault");
    if (!change.required && !change.allow_s3 && !change.allow_shares)
        throw Invalid("say what to change: required, allow_s3 or allow_shares");

    const bool required = change.required.value_or(existing->require_identity_check);
    const bool allowS3 = change.allow_s3.value_or(existing->identity_allow_s3);
    const bool allowShares = change.allow_shares.value_or(existing->identity_allow_shares);
    const bool wasProtected = vaultIdentityProtected(existing->require_identity_check);
    const bool nowProtected = vaultIdentityProtected(required);

    // Weakening needs a verified sign-in; making it stricter needs nothing more.
    const bool weakens = (existing->require_identity_check && !required) ||
                         (nowProtected && allowS3 && !existing->identity_allow_s3) ||
                         (nowProtected && allowShares && !existing->identity_allow_shares);
    if (weakens) auth::identity::requireVerifiedForChange(existing->id);

    Result out;
    out.changed = required != existing->require_identity_check || allowS3 != existing->identity_allow_s3 ||
                  allowShares != existing->identity_allow_shares;
    // What the change shuts out: reached before, refused after.
    const bool s3Before = !wasProtected || existing->identity_allow_s3;
    const bool sharesBefore = !wasProtected || existing->identity_allow_shares;
    const bool s3After = !nowProtected || allowS3;
    const bool sharesAfter = !nowProtected || allowShares;
    if (s3Before && !s3After) out.s3_credentials = vaultIdentityCredentials(*existing);
    if (sharesBefore && !sharesAfter) out.share_links = vaultIdentityLinks(*existing);

    if (out.changed) {
        vault_settings::record(actor, existing->id, [&](vault_settings::Event&) {
            db::query::vault::Vault::setIdentityCheck(existing->id, required, allowS3, allowShares);
            auto staged = vaultIdentityCopy(existing);
            staged->require_identity_check = required;
            staged->identity_allow_s3 = allowS3;
            staged->identity_allow_shares = allowShares;
            if (required) auth::identity::noteProtectedVault();
            runtime::Deps::get().storageManager->updateVault(staged);  // the engine reloads the row with its flags
        }, {.action = kVaultIdentityAction,
            .tag = kVaultIdentityTag,
            .details = {{"required", required}, {"allow_s3", allowS3}, {"allow_shares", allowShares},
                        {"was_required", existing->require_identity_check},
                        {"was_allow_s3", existing->identity_allow_s3},
                        {"was_allow_shares", existing->identity_allow_shares},
                        {"s3_credentials_cut_off", static_cast<int64_t>(out.s3_credentials.size())},
                        {"share_links_cut_off", static_cast<int64_t>(out.share_links.size())}},
            .level = weakens ? spdlog::level::warn : spdlog::level::info});
    }
    out.vault = vaultIdentityRequire(existing->id);
    out.warnings = vaultIdentityWarnings(*out.vault);
    return out;
}

}

Result set(const Actor& actor, const Change& change) {
    Result out;
    vault_settings::refusals(actor, change.vault_id, [&] {
        const auto v = vaultIdentityRequire(change.vault_id);
        std::string names;
        const auto add = [&](const char* name, const std::optional<bool>& wanted, const bool is) {
            if (wanted && *wanted != is) names += (names.empty() ? "" : ",") + std::string("identity_check.") + name;
        };
        add("required", change.required, v->require_identity_check);
        add("allow_s3", change.allow_s3, v->identity_allow_s3);
        add("allow_shares", change.allow_shares, v->identity_allow_shares);
        return names;
    }, [&] { out = vaultIdentitySet(actor, change); }, {.action = kVaultIdentityAction, .tag = kVaultIdentityTag});
    return out;
}

Result status(const Actor& actor, const unsigned int vaultId) {
    requireActor(actor);
    const auto vault = vaultIdentityRequire(vaultId);
    if (!vaultIdentityCan(actor, VaultIdentityPerm::View, vault->id))
        throw Denied("you do not have permission to view this vault");
    Result out;
    out.vault = vault;
    out.warnings = vaultIdentityWarnings(*vault);
    // Not protected yet: what turning the check on (with the current allowances) would cut off, so a console can
    // say so before the switch is flipped.
    if (!vaultIdentityProtected(vault->require_identity_check)) {
        if (!vault->identity_allow_s3) out.s3_credentials = vaultIdentityCredentials(*vault);
        if (!vault->identity_allow_shares) out.share_links = vaultIdentityLinks(*vault);
    }
    return out;
}

nlohmann::json toJson(const Result& result) {
    auto credentials = nlohmann::json::array();
    for (const auto& c : result.s3_credentials)
        credentials.push_back({{"id", c.id}, {"name", c.name}, {"access_key", c.access_key},
                               {"principal_user_id", c.principal_user_id}});
    auto links = nlohmann::json::array();
    for (const auto& l : result.share_links)
        links.push_back({{"id", l.id}, {"name", l.name ? nlohmann::json(*l.name) : nlohmann::json(nullptr)}});
    nlohmann::json out{{"vault_id", result.vault->id},
                       {"identity_check", auth::identity::describe(*result.vault)},
                       {"changed", result.changed},
                       {"cut_off", {{"s3_credentials", std::move(credentials)}, {"share_links", std::move(links)}}}};
    auth::identity::addWarnings(out, result.warnings);
    return out;
}

}
