#pragma once

#include "rbac/identities/User.hpp"
#include "rbac/identities/Group.hpp"
#include "storage/Engine.hpp"
#include "rbac/resolver/admin/Context.hpp"
#include "vault/model/Vault.hpp"

#include <memory>

namespace vh::rbac::resolver::admin {

    struct ResolvedContext {
        std::shared_ptr<storage::Engine> engine;
        std::shared_ptr<::vh::vault::model::Vault> vault;
        std::shared_ptr<rbac::identities::User> owner;
        std::shared_ptr<rbac::identities::Group> group;
        std::optional<Entity> identity{};  // Users, Admins, Groups

        [[nodiscard]] bool isValid() const {
            if (identity == Entity::Group) return !!group;
            // User/admin identity permissions are class-wide ("add admins"): there may be no target account yet.
            if (identity) return true;
            return !!owner;
        }

        [[nodiscard]] bool hasOwner() const { return !!owner; }
    };

}
