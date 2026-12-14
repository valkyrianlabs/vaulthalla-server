#include "rbac/permission/admin/VaultGlobals.hpp"

#include <nlohmann/json.hpp>

namespace vh::rbac::permission::admin {
    VaultGlobals::VaultGlobals() {
        self.scope = role::vault::Global::Scope::Self;
        admin.scope = role::vault::Global::Scope::Admin;
        user.scope = role::vault::Global::Scope::User;
    }

    void to_json(nlohmann::json &j, const VaultGlobals &v) {
        j = {
                {"self", v.self},
                {"admin", v.admin},
                {"user",  v.user}
        };
    }

    void from_json(const nlohmann::json &j, VaultGlobals &v) {
        j.at("self").get_to(v.self);
        j.at("admin").get_to(v.admin);
        j.at("user").get_to(v.user);
    }
}
