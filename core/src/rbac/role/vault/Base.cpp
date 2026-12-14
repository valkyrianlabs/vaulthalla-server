#include "rbac/role/vault/Base.hpp"

#include <nlohmann/json.hpp>

#include <ostream>
#include <sstream>

namespace vh::rbac::role::vault {
    std::string Base::toFlagsString() const {
        std::ostringstream oss;
        // Space-separated like role::Admin's: these are CLI flags, and gluing the groups together produced
        // tokens such as "--allow-roles-view_override--deny-sync-action-trigger" that no command accepts.
        oss << roles.toFlagsString() << ' '
                << sync.toFlagsString() << ' '
                << fs.toFlagString();
        return oss.str();
    }

    std::string Base::toString(const uint8_t indent) const {
        std::ostringstream oss;
        oss << std::string(indent, ' ') << "Vault Permissions:\n";
        const auto i = indent + 2;
        oss << roles.toString(i);
        oss << sync.toString(i);
        oss << fs.toString(i);
        return oss.str();
    }

    void to_json(nlohmann::json &j, const Base &v) {
        j = {
            {"roles", v.roles},
            {"sync", v.sync},
            {"filesystem", v.fs},
        };
    }

    void from_json(const nlohmann::json &j, Base &v) {
        j.at("roles").get_to(v.roles);
        j.at("sync").get_to(v.sync);
        j.at("filesystem").get_to(v.fs);
    }
}
