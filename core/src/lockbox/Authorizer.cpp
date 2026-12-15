#include "lockbox/Authorizer.hpp"

#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Lockbox.hpp"

namespace vh::lockbox {
namespace authorizer_detail {

class DefaultAuthorizer final : public Authorizer {
public:
    [[nodiscard]] bool canUse(const uint32_t userId) const override {
        const auto user = active(userId);
        return user && (user->isSuperAdmin() || user->lockboxPerms().canUse());
    }

    [[nodiscard]] bool canManageAll(const uint32_t userId) const override {
        const auto user = active(userId);
        return user && (user->isSuperAdmin() || user->lockboxPerms().canManageAll());
    }

private:
    static std::shared_ptr<rbac::identities::User> active(const uint32_t userId) {
        if (userId == 0) return nullptr;
        auto user = identities::manager().user(userId);
        return user && user->isActive() ? user : nullptr;
    }
};

}

std::shared_ptr<Authorizer> makeDefaultAuthorizer() { return std::make_shared<authorizer_detail::DefaultAuthorizer>(); }

}
