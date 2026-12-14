#include "rbac/permission/vault/Filesystem.hpp"

#include <nlohmann/json.hpp>

#include <ostream>
#include <sstream>

namespace vh::rbac::permission::vault {

std::string Filesystem::toString(const uint8_t indent) const {
    std::ostringstream oss;
    oss << std::string(indent, ' ') << "Filesystem:\n";
    const auto i = indent + 2;
    oss << files.toString(i);
    oss << directories.toString(i);
    return oss.str();
}

std::string Filesystem::toFlagString() const {
    std::ostringstream oss;
    oss << files.toFlagsString() << " " << directories.toFlagsString();
    return oss.str();
}

void to_json(nlohmann::json& j, const Filesystem& f) {
    j = {
        {"files", f.files},
        {"directories", f.directories},
    };
}

void from_json(const nlohmann::json& j, Filesystem& f) {
    j.at("files").get_to(f.files);
    j.at("directories").get_to(f.directories);
}

}
