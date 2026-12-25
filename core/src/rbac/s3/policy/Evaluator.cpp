#include "rbac/s3/policy/Evaluator.hpp"

#include "db/query/s3/Gateway.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/fs/policy/Evaluator.hpp"
#include "rbac/Mirrored.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "rbac/role/Vault.hpp"

#include <algorithm>
#include <utility>

namespace vh::rbac::s3::policy {
namespace {
using FsAction = permission::vault::FilesystemAction;

bool principalHas(const S3PolicyRequest& request, const FsAction action) {
    if (!request.principal) return false;
    // Not on a vault held here as another server's copy: there the resolver answers from its core's grant alone.
    // A super admin is not exempt from a vault's identity check (design/core/identity-gates.md): while one may apply,
    // the resolver answers (true for a super admin, then the check).
    if (request.principal->isSuperAdmin() && !vh::rbac::mirrored::find(request.vault_id) &&
        !vh::auth::identity::mayApply())
        return true;
    return resolver::Vault::has<FsAction>({
        .user = request.principal,
        .permission = action,
        .vault_id = request.vault_id,
        .path = request.fuse_path ? *request.fuse_path : request.vault_path
    });
}
}

std::optional<FsAction> Evaluator::filesystemActionFor(
    const S3Action action,
    const bool objectExists,
    const bool isDirectoryMarker) {
    switch (action) {
    case S3Action::ListBuckets:
    case S3Action::HeadBucket:
    case S3Action::ListObjects:
    case S3Action::ListMultipartUploads:
        return FsAction::List;

    case S3Action::HeadObject:
    case S3Action::GetObject:
    case S3Action::CopyObjectSource:
    case S3Action::ListParts:
        return FsAction::Read;

    case S3Action::PutObject:
    case S3Action::CopyObjectDestination:
    case S3Action::CreateMultipartUpload:
    case S3Action::UploadPart:
    case S3Action::CompleteMultipartUpload:
        if (isDirectoryMarker) return FsAction::Touch;
        return objectExists ? FsAction::Overwrite : FsAction::Write;

    case S3Action::DeleteObject:
    case S3Action::DeleteObjects:
    case S3Action::AbortMultipartUpload:
        return FsAction::Delete;

    case S3Action::CreateBucket:
    case S3Action::DeleteBucket:
    case S3Action::ManageBucketBinding:
    case S3Action::ManageCredential:
    case S3Action::ManageBudget:
        return std::nullopt;
    }
    return std::nullopt;
}

KeyRules Evaluator::keyRules(
    const std::shared_ptr<rbac::identities::User>& principal,
    const uint32_t credentialId,
    const std::string& scopeMode,
    const uint32_t vaultId) {
    if (credentialId == 0 || scopeMode == "user_access") return {};

    if (scopeMode == "global" && !principal->isAdmin())
        return {.refused = Decision::Reason::GlobalPrincipalRequired};

    if (scopeMode == "vault_allowlist") {
        const auto selectedVaults = db::query::s3::Gateway::listCredentialSelectedVaults(credentialId);
        const auto selected = std::ranges::any_of(selectedVaults, [&](const auto& selectedVault) {
            return selectedVault.vault_id == vaultId && selectedVault.enabled;
        });
        if (!selected) return {.refused = Decision::Reason::VaultNotSelected};
    }

    if (scopeMode == "vault_allowlist" || scopeMode == "global") {
        const auto defaultRole = db::query::s3::Gateway::getCredentialDefaultVaultRole(credentialId);
        if (!defaultRole || !defaultRole->enabled) return {.refused = Decision::Reason::MissingDefaultRole};
    }

    auto role = db::query::s3::Gateway::getEffectiveCredentialVaultRole(credentialId, vaultId, scopeMode);
    if (!role) return {.refused = Decision::Reason::CredentialRoleMissing};
    return {.role = std::move(role)};
}

Decision Evaluator::evaluate(const S3PolicyRequest& request) {
    if (!request.principal)
        return {
            .allowed = false,
            .reason = Decision::Reason::MissingPrincipal
        };

    if (request.vault_id == 0)
        return {
            .allowed = false,
            .reason = Decision::Reason::MissingVault
        };

    const auto fsAction = filesystemActionFor(request.action, request.object_exists, request.is_directory_marker);
    if (!fsAction)
        return {
            .allowed = false,
            .reason = Decision::Reason::NoFilesystemMapping
        };

    if (!principalHas(request, *fsAction))
        return {
            .allowed = false,
            .reason = Decision::Reason::PrincipalRbacDenied,
            .principal_allowed = false
        };

    const auto key = keyRules(request.principal, request.credential_id, request.scope_mode, request.vault_id);
    if (key.refused)
        return {
            .allowed = false,
            .reason = *key.refused,
            .principal_allowed = true,
            .credential_allowed = false
        };

    if (!key.role)
        return {
            .allowed = true,
            .reason = Decision::Reason::Allowed,
            .principal_allowed = true,
            .credential_allowed = true
        };

    const auto credentialDecision = fs::policy::Evaluator::evaluate(
        key.role->fs,
        fs::policy::Evaluator::ResolvedRequest{
            .action = *fsAction,
            .vaultPath = request.vault_path,
            .exists = request.object_exists,
            .isDirectory = request.is_directory_marker || request.vault_path == std::filesystem::path{"/"}
        });

    if (!credentialDecision.allowed)
        return {
            .allowed = false,
            .reason = Decision::Reason::EffectiveCredentialRoleDenied,
            .principal_allowed = true,
            .credential_allowed = false,
            .credential_decision = credentialDecision
        };

    return {
        .allowed = true,
        .reason = Decision::Reason::Allowed,
        .principal_allowed = true,
        .credential_allowed = true,
        .credential_decision = credentialDecision
    };
}

} // namespace vh::rbac::s3::policy
