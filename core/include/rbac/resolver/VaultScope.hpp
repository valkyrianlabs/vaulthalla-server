#pragma once

#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/VaultGlobals.hpp"
#include "rbac/role/vault/Global.hpp"

#include <cstdint>

namespace vh::rbac::resolver {
    // The scope a vault falls under for the account asking about it: its own vault (self), a vault owned by an admin
    // identity (admin), any other account's vault (user). The one rule for every per-scope vault permission: the admin
    // role's vault permissions (admin.vaults.<scope>) and the account's global vault policy
    // (user_global_vault_policy, scope self | admin | user). "Admin" is User::isAdmin() of the owner. Part of the
    // resolvers (the rules set never includes it); the daemon reads an owner known only by id from its identities
    // (rbac/resolver/VaultOwner.hpp).
    enum class VaultScope : uint8_t { Self, Admin, User };

    [[nodiscard]]
    constexpr VaultScope vaultScope(const uint32_t actorId, const uint32_t ownerId, const bool ownerIsAdmin) {
        if (ownerId == actorId) return VaultScope::Self;
        return ownerIsAdmin ? VaultScope::Admin : VaultScope::User;
    }

    // The same, with the owner's account at hand.
    [[nodiscard]]
    inline VaultScope vaultScope(const uint32_t actorId, const rbac::identities::User &owner) {
        return vaultScope(actorId, owner.id, owner.id != actorId && owner.isAdmin());
    }

    // The member of a self/admin/user triple that `scope` names.
    template<typename T>
    [[nodiscard]] const T &inScope(const VaultScope scope, const T &self, const T &admin, const T &user) {
        switch (scope) {
            case VaultScope::Self: return self;
            case VaultScope::Admin: return admin;
            case VaultScope::User: return user;
        }
        return user;
    }

    [[nodiscard]]
    inline const role::vault::Global &inScope(const VaultScope scope, const permission::admin::VaultGlobals &globals) {
        return inScope(scope, globals.self, globals.admin, globals.user);
    }
}
