#include "protocols/shell/util/identityTables.hpp"
#include "db/encoding/timestamp.hpp"
#include "rbac/identities/Group.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "rbac/role/Admin.hpp"

namespace vh::protocols::shell {

std::string userTable(const std::vector<std::shared_ptr<rbac::identities::User>>& users) {
    using db::encoding::timestampToString;
    if (users.empty()) return "No users found\n";

    Table tbl({
                  {"ID", Align::Right, 4, 6, false, false},
                  {"Name", Align::Left, 4, 32, false, false},
                  {"Email", Align::Left, 4, 32, false, false},
                  {"Admin Role", Align::Left, 4, 20, false, false},
                  {"Created At", Align::Left, 4, 20, false, false},
                  {"Last Login", Align::Left, 4, 20, false, false},
                  {"Active", Align::Left, 4, 8, false, false}
              }, term_width());

    for (const auto& user : users) {
        if (!user) continue;
        const auto s = user->state();

        tbl.add_row({
            std::to_string(user->id),
            s->name,
            s->email.value_or("N/A"),
            s->roles.admin ? snake_case_to_title(s->roles.admin->name) : "No Role",
            timestampToString(s->meta.created_at),
            s->meta.last_login ? timestampToString(*s->meta.last_login) : "Never",
            s->meta.is_active ? "Yes" : "No"
        });
    }

    return "Vaulthalla users:\n" + tbl.render();
}

std::string groupTable(const std::vector<std::shared_ptr<rbac::identities::Group>>& groups) {
    using db::encoding::timestampToString;
    if (groups.empty()) return "No groups found";

    Table tbl({
        {"ID", Align::Left, 4, 8, false, false},
        {"Name", Align::Left, 8, 30, true, true},
        {"Description", Align::Left, 30, 50, true, true},
        {"Created At", Align::Left, 20, 30, true, true},
        {"Members", Align::Left, 4, 10, false, false}
    }, term_width());

    for (const auto& g : groups) {
        const auto s = g->state();
        tbl.add_row({
            std::to_string(g->id),
            s->name,
            s->description.value_or(""),
            timestampToString(s->created_at),
            std::to_string(identities::manager().memberCount(g->id))
        });
    }

    return tbl.render();
}

}
