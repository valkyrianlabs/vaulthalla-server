// The filesystem path decision of the RBAC rules set (rbac/fs/policy/Evaluator.hpp): what a host with no database,
// storage or filesystem model asks once it has the roles that apply. The daemon's resolution of an account, an entry
// and a vault into this request is rbac::fs::decide (rbac/fs/Decide.hpp), covered by the DB-backed suites.

#include "rbac/fs/glob/model/Pattern.hpp"
#include "rbac/fs/policy/Decision.hpp"
#include "rbac/fs/policy/Evaluator.hpp"
#include "rbac/permission/Override.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/VaultScope.hpp"
#include "rbac/role/Vault.hpp"

#include <gtest/gtest.h>

#include <optional>
#include <string>
#include <utility>

namespace vh::test_fs_policy_decision {

using Action = rbac::permission::vault::FilesystemAction;
using Reason = rbac::fs::policy::Decision::Reason;
using rbac::fs::policy::Evaluator;
using Filesystem = rbac::permission::vault::Filesystem;

rbac::permission::Override allow(const std::string& permission, const std::string& glob) {
    rbac::permission::Override out;
    out.permission.qualified_name = permission;
    out.effect = rbac::permission::OverrideOpt::ALLOW;
    out.enabled = true;
    out.pattern = rbac::fs::glob::model::Pattern::make(glob);
    return out;
}

Evaluator::ResolvedRequest file(const Action action, const std::string& path, const bool exists = true) {
    return {.action = action, .vaultPath = path, .exists = exists, .isDirectory = false};
}

Evaluator::ResolvedRequest folder(const Action action, const std::string& path) {
    return {.action = action, .vaultPath = path, .exists = true, .isDirectory = true};
}

Filesystem denyAll() { return rbac::role::Vault::ImplicitDeny().fs; }
Filesystem reader() { return rbac::role::Vault::Reader().fs; }

TEST(FsPolicyDecision, TheFirstRolePresentDecidesInOrder) {
    const auto deny = denyAll();
    const auto read = reader();
    const auto request = file(Action::Read, "/docs/a.txt");

    // The account's own role decides even when a group's would allow.
    auto d = Evaluator::evaluate(Evaluator::VaultRoles{.own = &deny, .groups = {&read}, .global = &read}, request);
    EXPECT_FALSE(d.allowed);
    EXPECT_EQ(d.reason, Reason::DeniedByBasePermissions);

    // Without one, the first group that has a role on the vault decides.
    d = Evaluator::evaluate(Evaluator::VaultRoles{.groups = {nullptr, &read, &deny}, .global = &deny}, request);
    EXPECT_TRUE(d.allowed);
    EXPECT_EQ(d.reason, Reason::AllowedByBasePermissions);
    EXPECT_EQ(d.evaluated_path, std::optional<std::string>{"/docs/a.txt"});

    // The global policy in the vault's scope is the last resort.
    d = Evaluator::evaluate(Evaluator::VaultRoles{.global = &read}, request);
    EXPECT_TRUE(d.allowed);

    // No role at all: denied, and the path is named.
    d = Evaluator::evaluate(Evaluator::VaultRoles{}, request);
    EXPECT_FALSE(d.allowed);
    EXPECT_EQ(d.reason, Reason::DeniedByBasePermissions);
    EXPECT_EQ(d.evaluated_path, std::optional<std::string>{"/docs/a.txt"});
}

TEST(FsPolicyDecision, OneRoleIsTheChainWithOnlyThatRole) {
    auto perms = denyAll();
    perms.overrides.push_back(allow("vault.fs.files.download", "/docs/*.txt"));
    for (const auto& request : {file(Action::Read, "/docs/a.txt"), file(Action::Read, "/b.txt"),
                                folder(Action::Lookup, "/docs"), file(Action::Preview, "/docs/a.txt")}) {
        const auto one = Evaluator::evaluate(perms, request);
        const auto chain = Evaluator::evaluate(Evaluator::VaultRoles{.own = &perms}, request);
        EXPECT_EQ(one.allowed, chain.allowed);
        EXPECT_EQ(one.reason, chain.reason);
        EXPECT_EQ(one.evaluated_path, chain.evaluated_path);
        EXPECT_EQ(one.matched_override, chain.matched_override);
    }
}

TEST(FsPolicyDecision, AnOverrideNamesItselfInTheDecision) {
    auto perms = denyAll();
    perms.overrides.push_back(allow("vault.fs.files.download", "/docs/*.txt"));
    const auto d = Evaluator::evaluate(perms, file(Action::Read, "/docs/a.txt"));
    EXPECT_TRUE(d.allowed);
    EXPECT_EQ(d.reason, Reason::AllowedByOverride);
    EXPECT_EQ(d.matched_override, std::optional<std::string>{"/docs/*.txt"});
    EXPECT_EQ(d.override_effect, std::optional{rbac::permission::OverrideOpt::ALLOW});
}

TEST(FsPolicyDecision, LookupTraversalOpensThroughVaultRolesButNotTheGlobalPolicy) {
    auto perms = denyAll();
    perms.overrides.push_back(allow("vault.fs.files.download", "/docs/secret/*.txt"));
    const auto lookup = folder(Action::Lookup, "/docs");

    for (const auto& roles : {Evaluator::VaultRoles{.own = &perms}, Evaluator::VaultRoles{.groups = {&perms}}}) {
        const auto d = Evaluator::evaluate(roles, lookup);
        EXPECT_TRUE(d.allowed);
        EXPECT_EQ(d.reason, Reason::LowRiskOpRequiredForOverrideTraversal);
    }

    const auto global = Evaluator::evaluate(Evaluator::VaultRoles{.global = &perms}, lookup);
    EXPECT_FALSE(global.allowed);
    EXPECT_EQ(global.reason, Reason::DeniedByBasePermissions);
}

TEST(FsPolicyDecision, ListTraversalOpensThroughEveryRole) {
    auto perms = denyAll();
    perms.overrides.push_back(allow("vault.fs.directories.list", "/docs/secret"));
    const auto list = folder(Action::List, "/docs");

    for (const auto& roles : {Evaluator::VaultRoles{.own = &perms}, Evaluator::VaultRoles{.groups = {&perms}},
                              Evaluator::VaultRoles{.global = &perms}}) {
        const auto d = Evaluator::evaluate(roles, list);
        EXPECT_TRUE(d.allowed);
        EXPECT_EQ(d.reason, Reason::LowRiskOpRequiredForOverrideTraversal);
    }
    EXPECT_FALSE(Evaluator::evaluate(perms, folder(Action::List, "/other")).allowed);
}

TEST(FsPolicyDecision, StrictHasNoTraversalAllowance) {
    auto perms = denyAll();
    perms.overrides.push_back(allow("vault.fs.directories.list", "/docs/secret"));
    perms.overrides.push_back(allow("vault.fs.files.download", "/docs/secret/*.txt"));

    for (const auto& request : {folder(Action::List, "/docs"), folder(Action::Lookup, "/docs")}) {
        EXPECT_TRUE(Evaluator::evaluate(perms, request).allowed);
        const auto strict = Evaluator::evaluateStrict(perms, request);
        EXPECT_FALSE(strict.allowed);
        EXPECT_EQ(strict.reason, Reason::DeniedByBasePermissions);
        EXPECT_EQ(strict.evaluated_path, std::optional<std::string>{"/docs"});
    }

    // The download-implies-lookup rule is the role's own, so strict keeps it.
    const auto seen = Evaluator::evaluateStrict(perms, file(Action::Lookup, "/docs/secret/a.txt"));
    EXPECT_TRUE(seen.allowed);
    EXPECT_EQ(seen.reason, Reason::AllowedByOverride);
}

TEST(FsPolicyDecision, MalformedRequestsAreRefusedBeforeAnyRole) {
    const auto read = reader();
    const Evaluator::VaultRoles roles{.own = &read};

    auto d = Evaluator::evaluate(roles, file(Action::Read, ""));
    EXPECT_EQ(d.reason, Reason::MissingPath);
    EXPECT_FALSE(d.evaluated_path.has_value());

    d = Evaluator::evaluate(roles, file(Action::Read, "/gone.txt", false));
    EXPECT_FALSE(d.allowed);
    EXPECT_EQ(d.reason, Reason::MissingEntry);

    d = Evaluator::evaluate(roles, folder(Action::Preview, "/docs"));
    EXPECT_FALSE(d.allowed);
    EXPECT_EQ(d.reason, Reason::InvalidActionForEntryType);

    d = Evaluator::evaluate(roles, file(Action::List, "/docs/a.txt"));
    EXPECT_EQ(d.reason, Reason::InvalidActionForEntryType);

    EXPECT_EQ(Evaluator::evaluateStrict(read, file(Action::Read, "/gone.txt", false)).reason, Reason::MissingEntry);
    EXPECT_FALSE(Evaluator::refuseMalformed(file(Action::Write, "/new.txt", false)).has_value());
    EXPECT_FALSE(Evaluator::refuseMalformed(folder(Action::Touch, "/new")).has_value());
}

TEST(FsPolicyDecision, AMissingTargetIsAFolderOnlyForTouchAndLink) {
    EXPECT_TRUE(Evaluator::inferIsDirectoryForMissingEntry(Action::Touch));
    EXPECT_TRUE(Evaluator::inferIsDirectoryForMissingEntry(Action::Link));
    EXPECT_FALSE(Evaluator::inferIsDirectoryForMissingEntry(Action::Write));
    EXPECT_FALSE(Evaluator::inferIsDirectoryForMissingEntry(Action::Read));
}

TEST(FsPolicyDecision, TheVaultScopeRule) {
    using rbac::resolver::VaultScope;
    EXPECT_EQ(rbac::resolver::vaultScope(7, 7, true), VaultScope::Self);
    EXPECT_EQ(rbac::resolver::vaultScope(7, 7, false), VaultScope::Self);
    EXPECT_EQ(rbac::resolver::vaultScope(7, 8, true), VaultScope::Admin);
    EXPECT_EQ(rbac::resolver::vaultScope(7, 8, false), VaultScope::User);

    const rbac::permission::admin::VaultGlobals globals{};
    EXPECT_EQ(&rbac::resolver::inScope(VaultScope::Self, globals), &globals.self);
    EXPECT_EQ(&rbac::resolver::inScope(VaultScope::Admin, globals), &globals.admin);
    EXPECT_EQ(&rbac::resolver::inScope(VaultScope::User, globals), &globals.user);
}

// Reasons are logged, put in share and S3 refusals and compared by operators: their spelling is part of the surface.
TEST(FsPolicyDecision, ReasonStringsAreStable) {
    const std::pair<Reason, const char*> spelled[] = {
        {Reason::Allowed, "Allowed"},
        {Reason::MissingPath, "MissingPath"},
        {Reason::MissingEntry, "MissingEntry"},
        {Reason::MissingPathAndEntry, "MissingPathAndEntry"},
        {Reason::MissingUser, "MissingUser"},
        {Reason::InvalidActionForEntryType, "InvalidActionForEntryType"},
        {Reason::DeniedByOverride, "DeniedByOverride"},
        {Reason::AllowedByOverride, "AllowedByOverride"},
        {Reason::DeniedByBasePermissions, "DeniedByBasePermissions"},
        {Reason::AllowedByBasePermissions, "AllowedByBasePermissions"},
        {Reason::StorageEngineNotFound, "StorageEngineNotFound"},
        {Reason::UnableToResolvePaths, "UnableToResolvePaths"},
        {Reason::LowRiskOpRequiredForOverrideTraversal, "LowRiskOpRequiredForOverrideTraversal"},
        {Reason::EntryVaultMismatch, "EntryVaultMismatch"},
        {Reason::NotGrantedOnMirror, "NotGrantedOnMirror"},
    };
    for (const auto& [reason, text] : spelled) EXPECT_EQ(rbac::fs::policy::reasonToString(reason), text);

    const rbac::fs::policy::Decision d{.allowed = false, .reason = Reason::DeniedByOverride, .evaluated_path = "/a",
                                       .matched_override = "/a", .override_effect = rbac::permission::OverrideOpt::DENY};
    EXPECT_EQ(d.toString(), "Decision: Denied\nReason: DeniedByOverride\nPath: /a\nMatched: /a\nOverride: " +
                                rbac::permission::to_string(rbac::permission::OverrideOpt::DENY) + "\n");
}

}
