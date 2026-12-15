#include "rbac/permission/Permission.hpp"

#include <nlohmann/json.hpp>

#include <utility>

namespace vh::rbac::permission {

Permission::Permission(const nlohmann::json& j) { from_json(j, *this); }

Permission::Permission(const uint32_t bitPos, std::string name, std::string description, const std::vector<std::string>& flags, uint64_t rawValue, std::type_index enumType)
    : bit_position(bitPos), qualified_name(std::move(name)), description(std::move(description)),
      flags(flags), rawValue(rawValue), enumType(enumType) {}

void to_json(nlohmann::json& j, const std::vector<std::shared_ptr<Permission> >& permissions) {
    j = nlohmann::json::array();
    for (const auto& perm : permissions) j.emplace_back(*perm);
}

// Reads what to_json writes: bit_position, qualified, description, slug, and value when present. It wanted name, id and
// created_at, none of which the writer emits, so no permission (nor any override carrying one) read back. The id and
// the timestamps are the catalog's, set from the database and never from JSON (role::Meta keeps the same rule): a
// written id is ignored.
void from_json(const nlohmann::json& j, Permission& p) {
    p.bit_position = j.at("bit_position").get<uint32_t>();
    p.qualified_name = j.at("qualified").get<std::string>();
    p.description = j.at("description").get<std::string>();
    if (j.contains("slug")) p.slug = j.at("slug").get<std::string>();
    if (j.contains("value") && !j.at("value").is_null()) p.value = j.at("value").get<bool>();
}

void to_json(nlohmann::json& j, const Permission& p) {
    j = {
        {"bit_position", p.bit_position},
        {"qualified", p.qualified_name},
        {"description", p.description},
        {"slug", !p.slug.empty() ? p.slug : p.qualified_name.substr(p.qualified_name.find_last_of('.') + 1)}
    };

    if (p.id > 0) j["id"] = p.id;
    if (p.value.has_value()) j["value"] = *p.value;
}

}
