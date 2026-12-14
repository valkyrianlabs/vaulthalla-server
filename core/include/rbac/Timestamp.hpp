#pragma once

#include <ctime>
#include <string>

// Timestamps as the RBAC models read them from JSON (PostgreSQL's text form, e.g. "2026-01-02 03:04:05.123+00") and
// print them (ISO 8601 UTC). The same formats as db::encoding::parsePostgresTimestamp and timestampToString, kept in
// the rules set so it needs no database code; test_role_permissions holds the two to the same answers.
namespace vh::rbac {

[[nodiscard]] std::time_t parseTimestamp(const std::string& text);

[[nodiscard]] std::string formatTimestamp(std::time_t ts);

}
