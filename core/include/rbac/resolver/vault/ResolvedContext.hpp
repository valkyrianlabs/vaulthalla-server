#pragma once

#include "rbac/identities/User.hpp"
#include "rbac/identities/Group.hpp"
#include "rbac/VaultRef.hpp"

#include <cstdint>
#include <memory>
#include <optional>

namespace vh::rbac::resolver::vault {
    struct ResolvedContext {
        std::shared_ptr<rbac::VaultRef> vault;
        std::shared_ptr<rbac::identities::User> owner;
        std::shared_ptr<rbac::identities::User> targetUser;
        std::shared_ptr<rbac::identities::Group> targetGroup;
        // A linked server as the subject of a vault role (migration 162): the `peer` row's id. Whether it exists and
        // may be named is ops::roles' and ops::peer_policy's to check; the resolver judges the actor's right.
        std::optional<uint32_t> targetPeer;

        // A vault and its owner. The host resolves the vault from its storage (the daemon: from the vault's storage
        // engine, so a vault present means an engine was found too) and says what it could not resolve; nothing is
        // logged here.
        [[nodiscard]] bool isValid() const {
            return vault && owner;
        }

        [[nodiscard]] bool hasTargetUser() const { return !!targetUser; }
        [[nodiscard]] bool hasTargetGroup() const { return !!targetGroup; }
        [[nodiscard]] bool hasTargetPeer() const { return targetPeer.has_value(); }
        [[nodiscard]] bool hasTargetSubject() const { return targetUser || targetGroup || targetPeer; }
    };
}
