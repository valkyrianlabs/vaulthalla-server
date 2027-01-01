#include "db/query/health/Diagnosis.hpp"

#include "db/Transactions.hpp"

#include <pqxx/pqxx>

namespace vh::db::query::health {

namespace {

std::optional<Diagnosis::Operation> operationFrom(const pqxx::result& res) {
    if (res.empty()) return std::nullopt;
    const auto row = res[0];
    const auto text = [&](const int i) { return row[i].as<std::optional<std::string>>(); };
    const auto time = [&](const int i) { return row[i].as<std::optional<std::uint64_t>>(); };
    const auto error = text(6);
    return Diagnosis::Operation{.row = {.source = *text(0), .id = *text(1), .operation = *text(2), .status = *text(3), .target = *text(4),
                                     .path = text(5).value_or(""), .error = error, .occurredAt = time(10) ? time(10) : time(9),
                                     .failure = diag::fromStored(text(7), error.value_or(""))},
                             .vaultId = row[8].as<std::optional<std::uint32_t>>(), .startedAt = time(9), .endedAt = time(10)};
}

}

std::vector<::vh::diag::guess::Bucket> Diagnosis::buckets() {
    return Transactions::exec("HealthDiagnosis::buckets", [&](pqxx::work& txn) {
        std::vector<::vh::diag::guess::Bucket> out;
        for (const auto& row : txn.exec(
                 "SELECT r.vault_id, r.id, r.api_key_id, last.status <> 'success', last.failure::text, "
                 "       EXTRACT(EPOCH FROM last.timestamp_end::timestamptz)::bigint, streak.runs, streak.since "
                 "FROM vault_remote r "
                 "JOIN vault v ON v.id = r.vault_id AND v.is_active AND v.deleted_at IS NULL "
                 "JOIN sync s ON s.vault_id = v.id AND s.enabled "
                 "CROSS JOIN LATERAL (SELECT e.* FROM sync_event e WHERE e.vault_id = r.vault_id AND e.remote_id = r.id "
                 "                      AND e.status IN ('success', 'error', 'stalled') "
                 "                    ORDER BY e.timestamp_begin DESC, e.id DESC LIMIT 1) last "
                 "CROSS JOIN LATERAL (SELECT count(*) AS runs, EXTRACT(EPOCH FROM min(e.timestamp_begin::timestamptz))::bigint AS since "
                 "                    FROM sync_event e WHERE e.vault_id = r.vault_id AND e.remote_id = r.id AND e.status IN ('error', 'stalled') "
                 "                      AND e.timestamp_begin > COALESCE((SELECT max(ok.timestamp_begin) FROM sync_event ok WHERE ok.vault_id = r.vault_id "
                 "                                                        AND ok.remote_id = r.id AND ok.status = 'success'), '-infinity')) streak "
                 "WHERE r.state IN ('active', 'filling') ORDER BY r.vault_id, r.id"))
            out.push_back({.vaultId = row[0].as<std::uint64_t>(), .remoteId = row[1].as<std::uint64_t>(), .credentialId = row[2].as<std::uint64_t>(),
                           .failing = row[3].as<bool>(), .runs = row[6].as<std::uint64_t>(), .since = row[7].as<std::optional<std::uint64_t>>(),
                           .lastAt = row[5].as<std::optional<std::uint64_t>>(),
                           .failure = diag::fromStored(row[4].as<std::optional<std::string>>(), "")});
        return out;
    });
}

std::vector<std::pair<::vh::diag::redact::Kind, std::string>> Diagnosis::names() {
    using Kind = ::vh::diag::redact::Kind;
    return Transactions::exec("HealthDiagnosis::names", [&](pqxx::work& txn) {
        std::vector<std::pair<Kind, std::string>> out;
        const auto add = [&](const Kind kind, const std::string& sql) {
            for (const auto& row : txn.exec(sql)) out.emplace_back(kind, row[0].as<std::string>());
        };
        add(Kind::Vault, "SELECT DISTINCT name FROM vault ORDER BY name");
        add(Kind::Bucket, "SELECT bucket FROM vault_remote UNION SELECT bucket FROM sync_event WHERE bucket IS NOT NULL "
                          "UNION SELECT bucket FROM vault_remote_attach UNION SELECT bucket_name FROM s3_gateway_bucket ORDER BY 1");
        // The daemon's own account has no person behind it, and its name is a word of every other line.
        add(Kind::Account, "SELECT name FROM users WHERE name <> 'system' ORDER BY name");
        add(Kind::Email, "SELECT email FROM users WHERE email IS NOT NULL ORDER BY email");
        add(Kind::Host, "SELECT name FROM peer UNION SELECT e->>'host' FROM peer, jsonb_array_elements(endpoints) e WHERE e->>'host' IS NOT NULL ORDER BY 1");
        add(Kind::Name, "SELECT name FROM groups UNION SELECT name FROM devices UNION SELECT name FROM api_keys UNION SELECT access_key FROM api_keys "
                        "UNION SELECT name FROM s3_gateway_credentials UNION SELECT name FROM share_link WHERE name IS NOT NULL "
                        "UNION SELECT public_label FROM share_link WHERE public_label IS NOT NULL ORDER BY 1");
        return out;
    });
}

std::optional<Diagnosis::Operation> Diagnosis::operation(const std::uint64_t id) {
    return Transactions::exec("HealthDiagnosis::operation", [&](pqxx::work& txn) {
        return operationFrom(txn.exec("SELECT 'operation', o.id::text, o.operation, o.status, o.target, o.destination_path, o.error, o.failure::text, "
                                      "       fs.vault_id, EXTRACT(EPOCH FROM o.created_at::timestamptz)::bigint, "
                                      "       EXTRACT(EPOCH FROM o.completed_at::timestamptz)::bigint "
                                      "FROM operations o LEFT JOIN fs_entry fs ON fs.id = o.fs_entry_id WHERE o.id = $1::bigint",
                                      pqxx::params{static_cast<long long>(id)}));
    });
}

std::optional<Diagnosis::Operation> Diagnosis::upload(const std::string& uuid) {
    return Transactions::exec("HealthDiagnosis::upload", [&](pqxx::work& txn) {
        return operationFrom(txn.exec("SELECT 'share_upload', su.id::text, 'upload', su.status, 'file', su.target_path, su.error, su.failure::text, "
                                      "       sl.vault_id, EXTRACT(EPOCH FROM su.started_at)::bigint, EXTRACT(EPOCH FROM su.completed_at)::bigint "
                                      "FROM share_upload su JOIN share_link sl ON sl.id = su.share_id WHERE su.id = $1::uuid",
                                      pqxx::params{uuid}));
    });
}

}
