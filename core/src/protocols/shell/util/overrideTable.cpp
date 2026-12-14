#include "protocols/shell/util/overrideTable.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/lineHelpers.hpp"

namespace vh::protocols::shell {

std::string overrideTable(const std::vector<rbac::permission::Override>& overrides) {
    if (overrides.empty()) return "No overrides";

    Table tbl({
                  {"ID", Align::Left, 4, 8, false, false},
                  {"NAME", Align::Left, 4, 32, false, false},
                  {"DESCRIPTION", Align::Left, 4, 64, false, false},
                  {"GLOB PATH", Align::Left, 4, 64, false, false},
                  {"EFFECT", Align::Left, 4, 8, false, false},
                  {"ENABLED", Align::Left, 4, 8, false, false}
              }, term_width());

    for (const auto& ovr : overrides) {
        tbl.add_row({
            std::to_string(ovr.id),
            ovr.permission.qualified_name,
            ovr.permission.description,
            ovr.glob_path(),
            rbac::permission::to_string(ovr.effect),
            ovr.enabled ? "On" : "Off"
        });
    }

    return tbl.render();
}

}
