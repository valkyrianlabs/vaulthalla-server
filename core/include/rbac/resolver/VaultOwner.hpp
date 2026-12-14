#pragma once

#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/resolver/VaultScope.hpp"

#include <cstdint>
#include <optional>

// The scope a vault falls under for an account (rbac/resolver/VaultScope.hpp), with the owner's admin standing read
// from the daemon's identities.
namespace vh::rbac::resolver {
    [[nodiscard]]
    inline VaultScope vaultScope(const uint32_t actorId, const rbac::identities::User &owner) {
        return vaultScope(actorId, owner.id, owner.id != actorId && owner.isAdmin());
    }

    // The same, for a vault known by its owner's id (the canonical account; memory, no database round trip on a warm
    // index). nullopt when the owner is unknown: no scope applies, so nothing is granted.
    [[nodiscard]]
    inline std::optional<VaultScope> vaultScope(const rbac::identities::User &actor, const uint32_t ownerId) {
        if (ownerId == actor.id) return VaultScope::Self;
        const auto owner = vh::identities::manager().user(ownerId);
        if (!owner) return std::nullopt;
        return vaultScope(actor.id, *owner);
    }
}
