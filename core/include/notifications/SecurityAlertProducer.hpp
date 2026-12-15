#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include "rbac/identities/Fwd.hpp"
#include "rbac/Fwd.hpp"

namespace vh::notifications {

struct SecurityAlertActor {
    std::string source;
    std::optional<std::uint32_t> userId;
    std::string userName;
};

[[nodiscard]] SecurityAlertActor actorFromUser(
    std::string source,
    const std::shared_ptr<rbac::identities::User>& user
);

void enqueueAdminRoleCreated(
    const std::shared_ptr<rbac::role::Admin>& role,
    const SecurityAlertActor& actor
);

void enqueueAdminRoleUpdated(
    const std::shared_ptr<rbac::role::Admin>& role,
    const SecurityAlertActor& actor
);

void enqueueAdminRoleDeleted(
    const std::shared_ptr<rbac::role::Admin>& role,
    const SecurityAlertActor& actor
);

}
