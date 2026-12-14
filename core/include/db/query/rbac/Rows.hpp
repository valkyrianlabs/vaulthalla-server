#pragma once

#include "db/Fwd.hpp"
#include "rbac/Fwd.hpp"

#include <vector>

// Row -> RBAC model decoding. The models in rbac/permission and rbac/role know nothing of the database (they are the
// rules half of RBAC, free of daemon dependencies): every query that loads a role, permission or override decodes its
// rows here. Rows are row_ref views: each decoder copies what it needs and keeps nothing of the row.
namespace vh::db::query::rbac {

// A `permission` row, or the permission columns of an override row (permission_id or id, name, description, ...).
[[nodiscard]] vh::rbac::permission::Permission permissionFromRow(pqxx::row_ref row);

// A vault permission override row joined with its permission.
[[nodiscard]] vh::rbac::permission::Override overrideFromRow(pqxx::row_ref row);
[[nodiscard]] std::vector<vh::rbac::permission::Override> overridesFromResult(const pqxx::result& res);

// The files/directories masks of a vault role row; with `overrides`, every override row in it is attached.
[[nodiscard]] vh::rbac::permission::vault::Filesystem filesystemFromRow(pqxx::row_ref row);
[[nodiscard]] vh::rbac::permission::vault::Filesystem filesystemFromRow(pqxx::row_ref row, const pqxx::result& overrides);

// The roles/sync/filesystem masks of a vault role or global vault policy row.
[[nodiscard]] vh::rbac::role::vault::Base vaultBaseFromRow(pqxx::row_ref row);
[[nodiscard]] vh::rbac::role::vault::Base vaultBaseFromRow(pqxx::row_ref row, const pqxx::result& overrides);

// An admin_role row (optionally carrying user_id); with `globalVaultRoles`, the user's user_global_vault_policy rows.
[[nodiscard]] vh::rbac::role::Admin adminRoleFromRow(pqxx::row_ref row);
[[nodiscard]] vh::rbac::role::Admin adminRoleFromRow(pqxx::row_ref row, const pqxx::result& globalVaultRoles);

// A vault_role row, with its assignment when the row carries a non-null assignment_id; with `overrides`, every
// override row in it is attached to the role's filesystem permissions.
[[nodiscard]] vh::rbac::role::Vault vaultRoleFromRow(pqxx::row_ref row);
[[nodiscard]] vh::rbac::role::Vault vaultRoleFromRow(pqxx::row_ref row, const pqxx::result& overrides);

// One user_global_vault_policy row.
[[nodiscard]] vh::rbac::role::vault::Global globalVaultRoleFromRow(pqxx::row_ref row);

// A user's user_global_vault_policy rows, each into the scope it names (a scope without a row keeps its default).
[[nodiscard]] vh::rbac::permission::admin::VaultGlobals vaultGlobalsFromResult(const pqxx::result& res);

// One user_global_vault_policy row into the scope it names; throws on an unknown scope.
void assignVaultGlobal(vh::rbac::permission::admin::VaultGlobals& globals, pqxx::row_ref row);

}
