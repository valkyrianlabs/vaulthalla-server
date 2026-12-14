#include "rbac/role/Meta.hpp"
#include "rbac/Timestamp.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <iomanip>
#include <ostream>
#include <sstream>

namespace vh::rbac::role {
    Meta::Meta(const nlohmann::json &json) { from_json(json, *this); }

    void Meta::updateFromJson(const nlohmann::json &j) {
        if (j.contains("name")) j.at("name").get_to(name);
        if (j.contains("description")) j.at("description").get_to(description);
    }

    std::string BasicMeta::toString(const uint8_t indent) const {
        const std::string in(indent + 2, ' ');
        std::ostringstream oss;
        oss << in << "- Created At: " << formatTimestamp(created_at) << std::endl;
        oss << in << "- Updated At: " << formatTimestamp(updated_at) << std::endl;
        if (assigned_at) oss << in << "- Assigned At: " << formatTimestamp(*assigned_at) << std::endl;
        return oss.str();
    }

    std::string Meta::toString(const uint8_t indent) const {
        const std::string in(indent + 2, ' ');
        std::ostringstream oss;
        oss << in << "- Role ID: " << std::to_string(id) << std::endl;
        oss << in << "- Assignment ID: " << std::to_string(assignment_id) << std::endl;
        oss << in << "- Name: " << name << std::endl;
        oss << in << "- Description: " << description << std::endl;
        oss << BasicMeta::toString(indent);
        return oss.str();
    }

    std::string BasicMeta::formatPermissionTable(
        const std::vector<std::string> &flags,
        std::string_view header,
        std::string_view footer
    ) {
        std::ostringstream os;
        os << header << '\n';

        if (flags.empty()) {
            os << "  (no permissions available)\n";
            return os.str();
        }

        // Expect groups of 3: base, allow, deny
        constexpr size_t stride = 3;

        size_t col1 = 0, col2 = 0, col3 = 0;

        // Pass 1: compute max widths
        for (size_t i = 0; i + 2 < flags.size(); i += stride) {
            col1 = std::max(col1, flags[i].size());
            col2 = std::max(col2, flags[i + 1].size());
            col3 = std::max(col3, flags[i + 2].size());
        }

        // Pass 2: print rows
        for (size_t i = 0; i + 2 < flags.size(); i += stride) {
            os << "  "
                    << std::left << std::setw(col1) << flags[i] << " | "
                    << std::left << std::setw(col2) << flags[i + 1] << " | "
                    << std::left << std::setw(col3) << flags[i + 2] << '\n';
        }

        os << '\n' << footer;
        return os.str();
    }

    void to_json(nlohmann::json &j, const BasicMeta &m) {
        j = {
            {"created_at", m.created_at},
            {"updated_at", m.updated_at},
            {"assigned_at", m.assigned_at},
        };
    }

    void to_json(nlohmann::json &j, const Meta &m) {
        j = static_cast<BasicMeta>(m);
        j["id"] = m.id;
        j["assigned_at"] = m.assigned_at;
        j["name"] = m.name;
        j["description"] = m.description;
    }

    void from_json(const nlohmann::json &j, Meta &m) {
        // keep this tight, don't let client dictate timestamps or id's
        j.at("name").get_to(m.name);
        j.at("description").get_to(m.description);
    }
}
