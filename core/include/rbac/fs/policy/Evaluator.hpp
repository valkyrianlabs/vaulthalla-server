#pragma once

#include "rbac/fs/glob/model/Pattern.hpp"
#include "rbac/fs/policy/Decision.hpp"
#include "rbac/permission/vault/Filesystem.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vh::rbac::fs::policy {
    // The filesystem decision itself: may the holder of these roles do this action on this vault path. Pure (part of
    // the RBAC rules set): the caller has already resolved the target and chosen the roles. The daemon's resolution
    // of a user, an entry and a vault into this request is rbac::fs::decide (rbac/fs/Decide.hpp).
    struct Evaluator {
        struct ResolvedRequest {
            permission::vault::FilesystemAction action{};
            std::filesystem::path vaultPath{};
            bool exists{true};
            bool isDirectory{false};
        };

        // The roles that can decide a filesystem action on one vault for one account, read in this order; the first
        // one present decides, and with none the action is denied. Null = absent. The pointers are only read during
        // evaluate().
        struct VaultRoles {
            // The account's own vault role on this vault.
            const permission::vault::Filesystem* own{nullptr};
            // Its groups' vault roles on this vault, in the order of its groups.
            std::vector<const permission::vault::Filesystem*> groups{};
            // Its global vault policy in the scope this vault falls under for it (rbac/resolver/VaultScope.hpp). Read
            // last, and an override there opens no Lookup traversal (List traversal it does).
            const permission::vault::Filesystem* global{nullptr};
        };

        // One role's answer, with the traversal allowances: a denied Lookup on a folder an allow override lies below,
        // and a denied List on a folder a directory-List allow override lies below, are allowed
        // (LowRiskOpRequiredForOverrideTraversal).
        [[nodiscard]]
        static Decision evaluate(const permission::vault::Filesystem &perms, const ResolvedRequest &req);

        // The account's answer from the roles that apply to it on this vault (VaultRoles).
        [[nodiscard]]
        static Decision evaluate(const VaultRoles &roles, const ResolvedRequest &req);

        // One role's answer without the traversal allowances: what a core's grant caps a vault this server holds as
        // its copy at (rbac/Mirrored.hpp).
        [[nodiscard]]
        static Decision evaluateStrict(const permission::vault::Filesystem &perms, const ResolvedRequest &req);

        // The refusal a request gets before any role is read: an empty path, a missing target the action needs, an
        // action that doesn't apply to a file (or to a folder). nullopt when the request is well formed.
        [[nodiscard]]
        static std::optional<Decision> refuseMalformed(const ResolvedRequest &req);

        // The kind a target that doesn't exist yet is judged as: a folder for Touch and Link, else a file.
        [[nodiscard]]
        static bool inferIsDirectoryForMissingEntry(permission::vault::FilesystemAction action);

        [[nodiscard]]
        static std::optional<permission::vault::fs::FilePermissions> filePermissionForAction(
            permission::vault::FilesystemAction action
        );

        [[nodiscard]]
        static std::optional<permission::vault::fs::DirectoryPermissions> directoryPermissionForAction(
            permission::vault::FilesystemAction action
        );

        // False only when no enabled override can match `directory` or any entry below it: every entry in that
        // subtree is then judged by the base permissions alone (per kind, the same for all of them).
        [[nodiscard]]
        static bool overridesMayAffectListing(
            const permission::vault::Filesystem& perms,
            const std::filesystem::path& directory
        );

    private:
        struct StageResult {
            bool matched{false};
            std::optional<bool> allowed{};
            Decision::Reason reason{Decision::Reason::DeniedByBasePermissions};
            std::optional<std::string> matchedOverride{};
            std::optional<permission::OverrideOpt> overrideEffect{};
        };

        // One role's decision on a well-formed request, with the traversal allowances (Lookup only when
        // `lookupTraversal`); nullopt when the role doesn't decide.
        [[nodiscard]]
        static std::optional<Decision> decideBy(
            const permission::vault::Filesystem &perms,
            const ResolvedRequest &req,
            bool lookupTraversal
        );

        [[nodiscard]]
        static StageResult resolveStage(
            const permission::vault::Filesystem &perms,
            const ResolvedRequest &target,
            permission::vault::FilesystemAction action
        );

        [[nodiscard]]
        static StageResult resolveOverrides(
            const std::vector<permission::Override> &overrides,
            std::string_view absolutePath,
            const rbac::permission::vault::FilesystemAction& action
        );

        [[nodiscard]]
        static bool requiresExistingEntry(permission::vault::FilesystemAction action);

        [[nodiscard]]
        static bool isValidForFile(permission::vault::FilesystemAction action);

        [[nodiscard]]
        static bool isValidForDirectory(permission::vault::FilesystemAction action);

        [[nodiscard]]
        static bool allowedByBase(
            const permission::vault::Filesystem &perms,
            bool isDir,
            permission::vault::FilesystemAction action
        );

        [[nodiscard]]
        static std::optional<permission::OverrideOpt> overrideEffect(const permission::Override &o);

        [[nodiscard]] static bool requiresTraversalThrough(
            const std::vector<permission::Override> &overrides,
            const std::filesystem::path& absolutePath
        );

        [[nodiscard]] static const permission::Override *findBestOverride(
            const std::vector<permission::Override> &overrides,
            const std::filesystem::path& absolutePath,
            const rbac::permission::vault::FilesystemAction& action
        );

        [[nodiscard]]
        static std::size_t scorePattern(const ::vh::rbac::fs::glob::model::Pattern &pattern);
    };
}
