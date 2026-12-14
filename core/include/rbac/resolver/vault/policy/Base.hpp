#pragma once

#include "rbac/resolver/ContextPolicy/Fwd.hpp"
#include "rbac/resolver/vault/ResolvedContext.hpp"
#include "rbac/resolver/vault/Context.hpp"
#include "rbac/identities/Fwd.hpp"

#include <memory>

namespace vh::rbac::resolver::vault {
    template<typename EnumT>
    struct ContextPolicy {
        static bool validate(const std::shared_ptr<rbac::identities::User>&,
                             const ResolvedContext&) {
            return true;
        }

        static bool validate(const std::shared_ptr<rbac::identities::User>&,
                             const ResolvedContext&,
                             EnumT,
                             const Context<EnumT>&) {
            return true;
        }
    };
}
