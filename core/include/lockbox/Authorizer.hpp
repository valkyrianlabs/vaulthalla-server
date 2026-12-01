#pragma once

#include "lockbox/Fwd.hpp"

#include <cstdint>
#include <memory>

// The permission answers Manager asks (design/core/lockbox.md "Permissions and settings"): admin.lockbox.use (create
// and manage your own) and admin.lockbox.manage_all (list, revoke and delete anyone's; never collect). Ownership and
// opener rules are Manager's own; this only answers for the account.
namespace vh::lockbox {

class Authorizer {
public:
    virtual ~Authorizer() = default;

    [[nodiscard]] virtual bool canUse(uint32_t userId) const = 0;
    [[nodiscard]] virtual bool canManageAll(uint32_t userId) const = 0;
};

// The account is active and a super admin or holds the bit through an admin role (identities::Manager).
[[nodiscard]] std::shared_ptr<Authorizer> makeDefaultAuthorizer();

}
