#pragma once

#include "db/Transactions.hpp"
#include "identities/Manager.hpp"
#include "seed/include/SqlDeployer.hpp"
#include "runtime/TestInstance.hpp"
#include <paths.h>

#include <pqxx/pqxx>

#include <optional>
#include <stdexcept>
#include <string>

namespace vh::db::seed {

inline void init_tables_if_not_exists() {
    Transactions::exec("init_db_tables::deploy_sql", [&](pqxx::work& txn) {
        SqlDeployer::ensureMigrationsTable(txn);
        SqlDeployer::applyDir(txn, paths::getPsqlSchemasPath());
    });
}


// ################################################################################################################
// ############################################## TESTING ONLY ####################################################
// ################################################################################################################

// Every destructive helper below checks first: the process is in test mode and connected to a test database
// (runtime/TestInstance: vh_harness_* or a name containing "test"). Whatever chose the connection, a wipe can't reach
// a dev or production database.
inline void requireTestDatabase(const char* what) {
    if (!paths::isTestMode()) throw std::runtime_error(std::string(what) + ": refused outside test mode");
    const auto name = Transactions::exec("reset_db::current_database", [&](pqxx::work& txn) {
        return txn.exec("SELECT current_database()").one_field_ref().as<std::string>();
    });
    if (!runtime::test_instance::isTestDatabaseName(name))
        throw std::runtime_error(std::string(what) + ": refused on database '" + name + "' (not a test database)");
}

// Hard reset: drop & recreate the entire `public` schema (tables, types,
// funcs, triggers, policies, indexes, everything), then rebuild schema.
inline void nuke_and_recreate_schema_public() {
    requireTestDatabase("nuke_and_recreate_schema_public");
    // The tables first, a few at a time: one DROP SCHEMA takes 4,800 of the server's 6,400 locks, so two test processes
    // doing it at once would run out of them.
    while (Transactions::exec("reset_db::drop_tables", [](pqxx::work& txn) {
        const auto tables = txn.exec("SELECT string_agg(format('%I.%I', schemaname, tablename), ', ') FROM "
                                     "(SELECT schemaname, tablename FROM pg_tables WHERE schemaname = 'public' LIMIT 20) t")
                                .one_field_ref().as<std::optional<std::string>>();
        if (tables) txn.exec("DROP TABLE " + *tables + " CASCADE");
        return tables.has_value();
    })) {}
    // Drop + recreate schema in its own transaction
    Transactions::exec("reset_db::nuke_and_recreate_schema_public", [&](pqxx::work& txn) {
        txn.exec(R"(
DO $$
BEGIN
    EXECUTE 'DROP SCHEMA IF EXISTS public CASCADE';
    EXECUTE 'CREATE SCHEMA public';
    -- Restore typical grants; adjust as needed for your DB roles
    EXECUTE 'GRANT USAGE, CREATE ON SCHEMA public TO PUBLIC';
END
$$;
        )");
    });

    // Recreate everything
    init_tables_if_not_exists();

    // Ids are reused by the new schema: forget every identity the previous one held.
    identities::manager().reset();
}

}
