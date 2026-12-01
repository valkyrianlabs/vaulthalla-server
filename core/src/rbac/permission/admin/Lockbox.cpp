#include "rbac/permission/admin/Lockbox.hpp"

#include <nlohmann/json.hpp>
#include <ostream>
#include <sstream>

namespace vh::rbac::permission::admin {
    std::string Lockbox::toString(const uint8_t indent) const {
        std::ostringstream oss;
        oss << std::string(indent, ' ') << "Lockbox:\n";
        const auto in = std::string(indent + 2, ' ');
        oss << in << "Use: " << bool_to_string(canUse()) << "\n";
        oss << in << "Manage all: " << bool_to_string(canManageAll()) << "\n";
        return oss.str();
    }

    std::string Lockbox::toFlagsString() const {
        return joinFlagsWithOwn();
    }

    Lockbox::Mask Lockbox::toMask() const { return packWithOwn(); }
    void Lockbox::fromMask(const Mask mask) { unpackWithOwn(mask); }

    void to_json(nlohmann::json &j, const Lockbox &s) {
        j = {{"use", s.canUse()}, {"manage_all", s.canManageAll()}};
    }

    void from_json(const nlohmann::json &j, Lockbox &s) {
        s.clear();
        if (j.value("use", false)) s.grant(LockboxPermissions::Use);
        if (j.value("manage_all", false)) s.grant(LockboxPermissions::ManageAll);
    }
}
