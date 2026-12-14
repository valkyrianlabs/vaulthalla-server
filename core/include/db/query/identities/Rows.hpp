#pragma once

#include "db/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"

// Row -> identity state decoding. vh::rbac::identities::User and Group know nothing of the database (like the RBAC
// rules set, see db/query/rbac/Rows.hpp): the loader decodes their rows here. Rows are row_ref views: each decoder
// copies what it needs and keeps nothing of the row.
namespace vh::db::query::identities {

// A `users` row (with the loader's home_node_name column). A missing or unreadable optional column reads as unset,
// a missing created_at/updated_at as now.
[[nodiscard]] vh::rbac::identities::UserState userStateFromRow(pqxx::row_ref row);

// A `groups` row.
[[nodiscard]] vh::rbac::identities::GroupState groupStateFromRow(pqxx::row_ref row);

}
