#include "rbac/fs/policy/Evaluator.hpp"

#include "rbac/fs/glob/Matcher.hpp"
#include "rbac/permission/Override.hpp"
#include "rbac/permission/vault/Filesystem.hpp"

#include <algorithm>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

using namespace vh::rbac::fs::policy;

namespace {
    using Action = vh::rbac::permission::vault::FilesystemAction;
    using OverrideOpt = vh::rbac::permission::OverrideOpt;

    [[nodiscard]]
    bool isDirectoryListOverride(const vh::rbac::permission::Override& ov) {
        const auto perm = vh::rbac::permission::vault::fs::Directories::resolveFromQualifiedName(
            ov.permission.qualified_name
        );
        return perm && *perm == vh::rbac::permission::vault::fs::DirectoryPermissions::List;
    }

    [[nodiscard]]
    bool allowsDirectoryListTraversalThrough(
        const std::vector<vh::rbac::permission::Override>& overrides,
        const std::filesystem::path& directory
    ) {
        return std::ranges::any_of(overrides, [&](const vh::rbac::permission::Override& o) {
            return o.enabled &&
                   o.effect == vh::rbac::permission::OverrideOpt::ALLOW &&
                   isDirectoryListOverride(o) &&
                   vh::rbac::fs::glob::Matcher::requiresTraversalThrough(o.pattern, directory);
        });
    }
}

Decision Evaluator::evaluate(const VaultRoles &roles, const ResolvedRequest &req) {
    if (const auto refused = refuseMalformed(req)) return *refused;

    // 1) The account's own vault role: base policy + its overrides
    if (roles.own)
        if (auto decision = decideBy(*roles.own, req, true)) return std::move(*decision);

    // 2) Its groups' vault roles, in group order
    for (const auto *group : roles.groups)
        if (group)
            if (auto decision = decideBy(*group, req, true)) return std::move(*decision);

    // 3) Its global vault filesystem policy, last resort, in the one scope this vault falls under for the account (its
    // own, an admin's, a user's; resolver::vaultScope, the rule admin.vaults.<scope> and the sync/role globals use).
    if (roles.global)
        if (auto decision = decideBy(*roles.global, req, false)) return std::move(*decision);

    // 4) Default deny
    return {
        .allowed = false,
        .reason = Decision::Reason::DeniedByBasePermissions,
        .evaluated_path = req.vaultPath
    };
}

Decision Evaluator::evaluate(
    const permission::vault::Filesystem &perms,
    const ResolvedRequest &req
) {
    return evaluate(VaultRoles{.own = &perms}, req);
}

Decision Evaluator::evaluateStrict(
    const permission::vault::Filesystem &perms,
    const ResolvedRequest &req
) {
    if (const auto refused = refuseMalformed(req)) return *refused;
    const auto stage = resolveStage(perms, req, req.action);
    return {
        .allowed = stage.allowed.value_or(false),
        .reason = stage.reason,
        .evaluated_path = req.vaultPath
    };
}

std::optional<Decision> Evaluator::decideBy(
    const permission::vault::Filesystem &perms,
    const ResolvedRequest &req,
    const bool lookupTraversal
) {
    const auto stage = resolveStage(perms, req, req.action);
    if (!stage.matched || !stage.allowed.has_value()) return std::nullopt;

    if (!*stage.allowed && lookupTraversal && req.action == permission::vault::FilesystemAction::Lookup
        && requiresTraversalThrough(perms.overrides, req.vaultPath.string()))
        return Decision{
            .allowed = true,
            .reason = Decision::Reason::LowRiskOpRequiredForOverrideTraversal,
            .evaluated_path = req.vaultPath
        };

    if (!*stage.allowed && req.action == permission::vault::FilesystemAction::List
        && allowsDirectoryListTraversalThrough(perms.overrides, req.vaultPath))
        return Decision{
            .allowed = true,
            .reason = Decision::Reason::LowRiskOpRequiredForOverrideTraversal,
            .evaluated_path = req.vaultPath
        };

    return Decision{
        .allowed = *stage.allowed,
        .reason = stage.reason,
        .evaluated_path = req.vaultPath,
        .matched_override = stage.matchedOverride,
        .override_effect = stage.overrideEffect
    };
}

std::optional<Decision> Evaluator::refuseMalformed(const ResolvedRequest &req) {
    if (req.vaultPath.empty())
        return Decision{
            .allowed = false,
            .reason = Decision::Reason::MissingPath
        };

    if (!req.exists && requiresExistingEntry(req.action))
        return Decision{
            .allowed = false,
            .reason = Decision::Reason::MissingEntry,
            .evaluated_path = req.vaultPath
        };

    if (req.isDirectory ? !isValidForDirectory(req.action) : !isValidForFile(req.action))
        return Decision{
            .allowed = false,
            .reason = Decision::Reason::InvalidActionForEntryType,
            .evaluated_path = req.vaultPath
        };

    return std::nullopt;
}

std::optional<vh::rbac::permission::vault::fs::DirectoryPermissions> Evaluator::directoryPermissionForAction(
    const permission::vault::FilesystemAction action
) {
    using A = permission::vault::FilesystemAction;
    using D = permission::vault::fs::DirectoryPermissions;

    switch (action) {
        case A::List: return D::List;
        case A::Write: return D::Upload;
        case A::Read: return D::Download;
        case A::Rename: return D::Rename;
        case A::Delete: return D::Delete;
        case A::Move: return D::Move;
        case A::Copy: return D::Copy;
        case A::Touch: return D::Touch;
        case A::Link: return D::Touch;
        case A::Lookup: return D::List;
        case A::Preview:
        case A::Overwrite:
        case A::ShareInternal:
        case A::SharePublic:
        case A::SharePublicValidated:
            return std::nullopt;
    }

    return std::nullopt;
}

std::optional<vh::rbac::permission::vault::fs::FilePermissions> Evaluator::filePermissionForAction(
    const permission::vault::FilesystemAction action
) {
    using A = permission::vault::FilesystemAction;
    using F = permission::vault::fs::FilePermissions;

    switch (action) {
        case A::Preview: return F::Preview;
        case A::Write: return F::Upload;
        case A::Read: return F::Download;
        case A::Overwrite: return F::Overwrite;
        case A::Rename: return F::Rename;
        case A::Delete: return F::Delete;
        case A::Move: return F::Move;
        case A::Copy: return F::Copy;
        case A::Lookup: return F::Preview;
        case A::ShareInternal:
        case A::SharePublic:
        case A::SharePublicValidated:
        case A::List:
        case A::Touch:
        case A::Link:
            return std::nullopt;
    }

    return std::nullopt;
}

bool Evaluator::overridesMayAffectListing(
    const permission::vault::Filesystem& perms,
    const std::filesystem::path& directory
) {
    // Any enabled override that could match the directory or anything below it. It used to count only a match on the
    // directory or a literal prefix below it, so a wildcard reaching in from above ("/**/secret.txt",
    // "/docs/*/secret.txt" for /docs/a) skipped the per-entry filter and listed what Lookup hides (#255).
    return std::ranges::any_of(perms.overrides, [&](const permission::Override& o) {
        return o.enabled && glob::Matcher::mayMatchWithin(o.pattern, directory);
    });
}

Evaluator::StageResult Evaluator::resolveStage(
    const permission::vault::Filesystem &perms,
    const ResolvedRequest &target,
    const permission::vault::FilesystemAction action
) {
    const auto resolve = [&](const permission::vault::FilesystemAction a) -> StageResult {
        if (const auto overrides = resolveOverrides(perms.overrides, target.vaultPath.string(), a); overrides.matched)
            return overrides;

        const bool allowed = allowedByBase(perms, target.isDirectory, a);
        return {
            .matched = true,
            .allowed = allowed,
            .reason = allowed
                          ? Decision::Reason::AllowedByBasePermissions
                          : Decision::Reason::DeniedByBasePermissions
        };
    };

    auto stage = resolve(action);

    // Seeing a file is implied by being allowed to download it. A file Lookup (Preview) that is denied falls back to
    // the Read decision, so a download-only grant (e.g. an allow override on vault.fs.files.download) is reachable
    // and listed through FUSE. It used to work only while another uid's walk had left the dentries cached (#183).
    if (action == permission::vault::FilesystemAction::Lookup && !target.isDirectory && target.exists &&
        stage.allowed.has_value() && !*stage.allowed) {
        if (auto read = resolve(permission::vault::FilesystemAction::Read); read.allowed.value_or(false))
            return read;
    }

    return stage;
}

Evaluator::StageResult Evaluator::resolveOverrides(
    const std::vector<permission::Override> &overrides,
    const std::string_view absolutePath,
    const permission::vault::FilesystemAction& action
) {
    const auto *best = findBestOverride(overrides, absolutePath, action);
    if (best) {
        if (const auto effect = overrideEffect(*best); effect.has_value()) {
            if (*effect == OverrideOpt::ALLOW)
                return {
                    .matched = true,
                    .allowed = true,
                    .reason = Decision::Reason::AllowedByOverride,
                    .matchedOverride = best->pattern.source,
                    .overrideEffect = effect
                };

            if (*effect == OverrideOpt::DENY)
                return {
                    .matched = true,
                    .allowed = false,
                    .reason = Decision::Reason::DeniedByOverride,
                    .matchedOverride = best->pattern.source,
                    .overrideEffect = effect
                };
        }
    }

    return {};
}

bool Evaluator::requiresExistingEntry(const permission::vault::FilesystemAction action) {
    using A = permission::vault::FilesystemAction;

    switch (action) {
        case A::Preview:
        case A::Read:
        case A::Overwrite:
        case A::Rename:
        case A::Delete:
        case A::Move:
        case A::Copy:
        case A::ShareInternal:
        case A::SharePublic:
        case A::SharePublicValidated:
        case A::List:
        case A::Lookup:
            return true;

        case A::Touch:
        case A::Write:
        case A::Link:
            return false;
    }

    return true;
}

bool Evaluator::inferIsDirectoryForMissingEntry(const permission::vault::FilesystemAction action) {
    using A = permission::vault::FilesystemAction;

    switch (action) {
        case A::Touch:
        case A::Link:
            return true;

        case A::Write:
        default:
            return false;
    }
}

bool Evaluator::isValidForFile(const permission::vault::FilesystemAction action) {
    using A = permission::vault::FilesystemAction;

    switch (action) {
        case A::Preview:
        case A::Write:
        case A::Read:
        case A::Overwrite:
        case A::Rename:
        case A::Delete:
        case A::Move:
        case A::Copy:
        case A::ShareInternal:
        case A::SharePublic:
        case A::SharePublicValidated:
        case A::Lookup:
            return true;

        case A::List:
        case A::Touch:
        case A::Link:
            return false;
    }

    return false;
}

bool Evaluator::isValidForDirectory(const permission::vault::FilesystemAction action) {
    using A = permission::vault::FilesystemAction;

    switch (action) {
        case A::List:
        case A::Write:
        case A::Read:
        case A::Touch:
        case A::Link:
        case A::Rename:
        case A::Delete:
        case A::Move:
        case A::Copy:
        case A::ShareInternal:
        case A::SharePublic:
        case A::SharePublicValidated:
        case A::Lookup:
            return true;

        case A::Preview:
        case A::Overwrite:
            return false;
    }

    return false;
}

bool Evaluator::allowedByBase(
    const permission::vault::Filesystem &perms,
    const bool isDir,
    const permission::vault::FilesystemAction action
) {
    using A = permission::vault::FilesystemAction;

    if (isDir) {
        const auto &d = perms.directories;

        switch (action) {
            case A::List: return d.canList();
            case A::Write: return d.canUpload();
            case A::Read: return d.canDownload();
            case A::Touch: return d.canTouch();
            case A::Link: return d.canTouch();
            case A::Rename: return d.canRename();
            case A::Delete: return d.canDelete();
            case A::Move: return d.canMove();
            case A::Copy: return d.canCopy();
            case A::ShareInternal: return d.canShareInternally();
            case A::SharePublic: return d.canSharePublicly();
            case A::SharePublicValidated: return d.canSharePubliclyWithVal();
            case A::Lookup: return d.canList();
            case A::Preview:
            case A::Overwrite:
                return false;
        }
    }

    const auto &f = perms.files;

    switch (action) {
        case A::Preview: return f.canPreview();
        case A::Write: return f.canUpload();
        case A::Read: return f.canDownload();
        case A::Overwrite: return f.canOverwrite();
        case A::Rename: return f.canRename();
        case A::Delete: return f.canDelete();
        case A::Move: return f.canMove();
        case A::Copy: return f.canCopy();
        case A::ShareInternal: return f.canShareInternally();
        case A::SharePublic: return f.canSharePublicly();
        case A::SharePublicValidated: return f.canSharePubliclyWithVal();
        case A::Lookup: return f.canPreview();
        case A::List:
        case A::Touch:
        case A::Link:
            return false;
    }

    return false;
}

std::optional<vh::rbac::permission::OverrideOpt> Evaluator::overrideEffect(
    const permission::Override &o
) {
    if (!o.enabled) return std::nullopt;
    return o.effect;
}

bool Evaluator::requiresTraversalThrough(
    const std::vector<permission::Override> &overrides,
    const std::filesystem::path &absolutePath
) {
    return std::ranges::any_of(overrides, [&](const permission::Override &o) {
        return o.enabled &&
               o.effect == permission::OverrideOpt::ALLOW &&
               glob::Matcher::requiresTraversalThrough(o.pattern, absolutePath);
    });
}

const vh::rbac::permission::Override *Evaluator::findBestOverride(
    const std::vector<permission::Override> &overrides,
    const std::filesystem::path &absolutePath,
    const rbac::permission::vault::FilesystemAction &action
) {
    const permission::Override *best = nullptr;
    std::size_t bestScore = 0;

    for (const auto &o : overrides) {
        if (!o.enabled) continue;

        if (const auto fPerm = permission::vault::fs::Files::resolveFromQualifiedName(o.permission.qualified_name); fPerm.has_value()) {
            const auto reqPerm = filePermissionForAction(action);
            if (!reqPerm.has_value() || *fPerm != *reqPerm) continue;
        }

        if (const auto dPerm = permission::vault::fs::Directories::resolveFromQualifiedName(o.permission.qualified_name); dPerm.has_value()) {
            const auto reqPerm = directoryPermissionForAction(action);
            if (!reqPerm.has_value() || *dPerm != *reqPerm) continue;
        }

        if (!glob::Matcher::matches(o.pattern, absolutePath)) continue;

        const auto score = scorePattern(o.pattern);
        if (!best || score > bestScore) {
            best = &o;
            bestScore = score;
        }
    }

    return best;
}

std::size_t Evaluator::scorePattern(const glob::model::Pattern &pattern) {
    using T = glob::model::Token::Type;

    std::size_t score = 0;

    for (const auto &token: pattern.tokens) {
        switch (token.type) {
            case T::Literal:
                score += 10 + token.value.size();
                break;

            case T::Slash:
                score += 1;
                break;

            case T::Question:
                score += 2;
                break;

            case T::Star:
            case T::DoubleStar:
                break;
        }
    }

    return score;
}
