#include "db/query/identities/Rows.hpp"
#include "db/encoding/has.hpp"
#include "db/encoding/timestamp.hpp"
#include "rbac/identities/Group.hpp"
#include "rbac/identities/User.hpp"

#include <pqxx/row>

#include <ctime>
#include <optional>
#include <string>

namespace vh::db::query::identities {

namespace {

using encoding::hasColumn;
using encoding::parsePostgresTimestamp;

template<typename T>
std::optional<T> try_as_optional(pqxx::row_ref row, const char *column) {
    // Check first, never catch: libpqxx marks row[name] [[gnu::pure]], which clang treats as non-throwing,
    // so a missing column would bypass this catch and terminate.
    if (!hasColumn(row, column)) return std::nullopt;
    try {
        const auto field = row[column];
        if (field.is_null()) return std::nullopt;
        return field.as<T>();
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::string> try_as_optional_string(pqxx::row_ref row, const char *column) {
    // Check first, never catch: libpqxx marks row[name] [[gnu::pure]], which clang treats as non-throwing,
    // so a missing column would bypass this catch and terminate.
    if (!hasColumn(row, column)) return std::nullopt;
    try {
        const auto field = row[column];
        if (field.is_null()) return std::nullopt;
        return field.as<std::string>();
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::time_t> try_as_optional_timestamp(pqxx::row_ref row, const char *column) {
    // Check first, never catch: libpqxx marks row[name] [[gnu::pure]], which clang treats as non-throwing,
    // so a missing column would bypass this catch and terminate.
    if (!hasColumn(row, column)) return std::nullopt;
    try {
        const auto field = row[column];
        if (field.is_null()) return std::nullopt;
        return parsePostgresTimestamp(field.as<std::string>());
    } catch (...) {
        return std::nullopt;
    }
}

std::time_t try_as_timestamp_or_now(pqxx::row_ref row, const char *column) {
    // Check first, never catch: libpqxx marks row[name] [[gnu::pure]], which clang treats as non-throwing,
    // so a missing column would bypass this catch and terminate.
    if (!hasColumn(row, column)) return std::time(nullptr);
    try {
        const auto field = row[column];
        if (field.is_null()) return std::time(nullptr);
        return parsePostgresTimestamp(field.as<std::string>());
    } catch (...) {
        return std::time(nullptr);
    }
}

} // namespace

vh::rbac::identities::UserState userStateFromRow(pqxx::row_ref row) {
    vh::rbac::identities::UserState s;
    s.name = try_as_optional_string(row, "name").value_or("");
    s.email = try_as_optional_string(row, "email");
    s.isProtected = try_as_optional<bool>(row, "protected").value_or(false);
    s.systemOnly = try_as_optional<bool>(row, "system_only").value_or(false);

    s.meta.linux_uid = try_as_optional<uint32_t>(row, "linux_uid");
    s.meta.created_by = try_as_optional<uint32_t>(row, "created_by");

    // Support either new updated_by or legacy last_modified_by while you transition.
    s.meta.updated_by = try_as_optional<uint32_t>(row, "updated_by");
    if (!s.meta.updated_by) s.meta.updated_by = try_as_optional<uint32_t>(row, "last_modified_by");

    s.meta.created_at = try_as_timestamp_or_now(row, "created_at");
    s.meta.updated_at = try_as_timestamp_or_now(row, "updated_at");

    s.meta.last_login = try_as_optional_timestamp(row, "last_login");
    s.meta.password_changed_at = try_as_optional_timestamp(row, "password_changed_at");
    s.meta.deactivated_at = try_as_optional_timestamp(row, "deactivated_at");

    s.meta.is_active = try_as_optional<bool>(row, "is_active").value_or(true);

    s.homeNode = try_as_optional_string(row, "home_node");
    s.homeId = try_as_optional<uint32_t>(row, "home_id");
    s.remote = try_as_optional<bool>(row, "remote").value_or(false);
    if (s.remote) s.homeNodeName = try_as_optional_string(row, "home_node_name");
    return s;
}

vh::rbac::identities::GroupState groupStateFromRow(pqxx::row_ref gr) {
    vh::rbac::identities::GroupState s;
    s.linux_gid = gr["linux_gid"].as<std::optional<unsigned int>>();
    s.name = gr["name"].as<std::string>();
    s.description = gr["description"].is_null() ? std::nullopt : std::make_optional(gr["description"].as<std::string>());
    s.created_at = parsePostgresTimestamp(gr["created_at"].as<std::string>());
    s.updated_at = gr["updated_at"].is_null()
                       ? std::nullopt
                       : std::make_optional(parsePostgresTimestamp(gr["updated_at"].as<std::string>()));
    // Checked first: libpqxx's row[name] is [[gnu::pure]], so a missing column can't be caught under clang.
    if (hasColumn(gr, "home_node") && !gr["home_node"].is_null()) s.homeNode = gr["home_node"].as<std::string>();
    if (hasColumn(gr, "home_id") && !gr["home_id"].is_null()) s.homeId = gr["home_id"].as<uint32_t>();
    if (hasColumn(gr, "remote") && !gr["remote"].is_null()) s.remote = gr["remote"].as<bool>();
    return s;
}

}
