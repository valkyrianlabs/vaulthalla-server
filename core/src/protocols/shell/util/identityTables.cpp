#include "protocols/shell/util/identityTables.hpp"
#include "db/encoding/timestamp.hpp"
#include "rbac/identities/Group.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "rbac/role/Admin.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/Timestamp.hpp"

#include <map>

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

std::string userDetails(const std::shared_ptr<rbac::identities::User>& user) {
    using rbac::formatTimestamp;
    if (!user) return "No user found\n";
    const auto s = user->state();
    const auto orElse = [](const auto& value, const char* otherwise, const auto& words) { return value ? words(*value) : std::string(otherwise); };
    const auto number = [](const auto n) { return std::to_string(n); };

    std::string out;
    const auto line = [&out](const std::string& name, const std::string& value) { out += name + ": " + value + "\n"; };
    line("User ID", std::to_string(user->id));
    line("User", s->name);
    line("Email", s->email.value_or("N/A"));
    line("Linux UID", orElse(s->meta.linux_uid, "Not set", number));
    line("Created By", orElse(s->meta.created_by, "N/A", number));
    line("Updated By", orElse(s->meta.updated_by, "N/A", number));
    line("Created At", formatTimestamp(s->meta.created_at));
    line("Updated At", formatTimestamp(s->meta.updated_at));
    line("Last Login", orElse(s->meta.last_login, "Never", formatTimestamp));
    line("Password Changed At", orElse(s->meta.password_changed_at, "Unknown", formatTimestamp));
    line("Deactivated At", orElse(s->meta.deactivated_at, "N/A", formatTimestamp));
    line("Active", s->meta.is_active ? "Yes" : "No");
    out += "Admin Role: " + (s->roles.admin ? s->roles.admin->toString() : std::string("None\n"));

    // Per vault, by name: `vh vault role list <vault>` has the permissions. The global policies belong to the admin role above.
    std::map<uint32_t, std::string> direct;
    for (const auto& [vaultId, role] : s->roles.vaults)
        if (role) direct.emplace(vaultId, snake_case_to_title(role->name));
    out += "Direct Vault Roles:\n";
    if (direct.empty()) out += "  None\n";
    for (const auto& [vaultId, name] : direct) out += "  Vault " + std::to_string(vaultId) + ": " + name + "\n";

    line("Groups", std::to_string(s->groups.size()));
    return out;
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
