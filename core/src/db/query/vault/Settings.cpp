#include "db/query/vault/Settings.hpp"

#include "db/Transactions.hpp"
#include "recovery/Model.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <optional>
#include <string>

namespace vh::db::query::vault {

nlohmann::json Settings::all(const uint32_t vaultId) {
    return Transactions::exec("vault::Settings::all", [&](pqxx::work& txn) -> nlohmann::json {
        // The amount as text: JSON numbers would make a float of it.
        const auto res = txn.exec(
            "SELECT json_build_object("
            "'vault', to_jsonb(v), "
            "'s3', (SELECT to_jsonb(s) - 'local_stays' FROM s3 s WHERE s.vault_id = v.id), "
            "'sync', to_jsonb(y), "
            "'fsync', (SELECT to_jsonb(f) FROM fsync f WHERE f.sync_id = y.id), "
            "'rsync', (SELECT to_jsonb(r) FROM rsync r WHERE r.sync_id = y.id), "
            "'vault_recovery_policy', (SELECT to_jsonb(p) || jsonb_build_object('cost_alert_monthly', "
            "    trim_scale(p.cost_alert_monthly)::text) FROM vault_recovery_policy p WHERE p.vault_id = v.id), "
            "'vault_remote', (SELECT jsonb_agg(to_jsonb(b) - 'bucket_probe' ORDER BY b.id) FROM vault_remote b "
            "    WHERE b.vault_id = v.id)) "
            "FROM vault v LEFT JOIN sync y ON y.vault_id = v.id WHERE v.id = $1",
            pqxx::params{vaultId});
        if (res.empty()) return nlohmann::json::object();
        auto out = nlohmann::json::parse(res.one_field_ref().as<std::string>());
        for (const auto table : kTables) {
            auto& rows = out[std::string(table)];
            if (!rows.is_null()) continue;
            rows = table == "vault_remote" ? nlohmann::json::array() : nlohmann::json::object();
            if (table == "vault_recovery_policy")
                rows = {{"mode", "off"}, {"local_versioning", false},
                        {"abort_incomplete_multipart_days", vh::recovery::kDefaultAbortIncompleteMultipartDays}};
        }
        return out;
    });
}

}
