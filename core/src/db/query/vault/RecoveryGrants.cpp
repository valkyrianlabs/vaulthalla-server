#include "db/query/vault/RecoveryGrants.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

namespace vh::db::query::vault {

namespace recovery_grants_detail {

constexpr const char* kNoteStored =
    "INSERT INTO remote_key_envelope (remote_id, kid) VALUES ($1, $2) ON CONFLICT DO NOTHING";

constexpr const char* kColumns =
    "vault_id, grant_id, recipient_id, public_key, suite, class, label, "
    "EXTRACT(EPOCH FROM added_at)::bigint AS added_at, authorized_by, "
    "EXTRACT(EPOCH FROM revoked_at)::bigint AS revoked_at, revoked_by, account_key_generation, "
    "account_policy_sequence";

RecoveryGrant grantFrom(const pqxx::row_ref row) {
    RecoveryGrant g;
    g.vault_id = row["vault_id"].as<uint32_t>();
    g.grant_id = row["grant_id"].as<std::string>();
    g.recipient_id = row["recipient_id"].as<std::string>();
    g.public_key = encoding::from_hex_bytea(row["public_key"].as<std::string>());
    g.suite = row["suite"].as<uint16_t>();
    g.recipient_class = row["class"].as<std::string>();
    if (!row["label"].is_null()) g.label = row["label"].as<std::string>();
    g.added_at = row["added_at"].as<std::time_t>();
    g.authorized_by = row["authorized_by"].as<std::string>();
    if (!row["revoked_at"].is_null()) g.revoked_at = row["revoked_at"].as<std::time_t>();
    if (!row["revoked_by"].is_null()) g.revoked_by = row["revoked_by"].as<std::string>();
    if (!row["account_key_generation"].is_null()) g.account_key_generation = row["account_key_generation"].as<uint32_t>();
    if (!row["account_policy_sequence"].is_null())
        g.account_policy_sequence = row["account_policy_sequence"].as<uint32_t>();
    return g;
}

std::string intArray(const std::vector<uint32_t>& values) {
    std::string out = "{";
    for (std::size_t i = 0; i < values.size(); ++i) out += (i ? "," : "") + std::to_string(values[i]);
    return out + "}";
}

}

std::vector<RecoveryGrant> RecoveryGrants::list(const uint32_t vaultId) {
    using namespace recovery_grants_detail;
    return Transactions::exec("RecoveryGrants::list", [&](pqxx::work& txn) {
        std::vector<RecoveryGrant> out;
        for (const auto row : txn.exec(std::string("SELECT ") + kColumns +
                                       " FROM vault_recovery_grant WHERE vault_id = $1 ORDER BY added_at, grant_id",
                                       pqxx::params{vaultId}))
            out.push_back(grantFrom(row));
        return out;
    });
}

std::vector<RecoveryGrant> RecoveryGrants::usable(const uint32_t vaultId) {
    auto all = list(vaultId);
    std::erase_if(all, [](const RecoveryGrant& g) { return !g.usable(); });
    return all;
}

std::optional<RecoveryGrant> RecoveryGrants::get(const uint32_t vaultId, const std::string& grantId) {
    using namespace recovery_grants_detail;
    return Transactions::exec("RecoveryGrants::get", [&](pqxx::work& txn) -> std::optional<RecoveryGrant> {
        const auto res = txn.exec(std::string("SELECT ") + kColumns +
                                  " FROM vault_recovery_grant WHERE vault_id = $1 AND grant_id = $2",
                                  pqxx::params{vaultId, grantId});
        if (res.empty()) return std::nullopt;
        return grantFrom(res[0]);
    });
}

bool RecoveryGrants::add(const RecoveryGrant& g) {
    return Transactions::exec("RecoveryGrants::add", [&](pqxx::work& txn) {
        const auto res = txn.exec(
            "INSERT INTO vault_recovery_grant (vault_id, grant_id, recipient_id, public_key, suite, class, label, "
            "  authorized_by, account_key_generation, account_policy_sequence) "
            "VALUES ($1, $2, $3, $4::bytea, $5, $6, $7, $8, $9, $10) "
            "ON CONFLICT (vault_id, recipient_id) WHERE revoked_at IS NULL DO NOTHING RETURNING 1",
            pqxx::params{g.vault_id, g.grant_id, g.recipient_id, encoding::to_hex_bytea(g.public_key),
                         static_cast<int>(g.suite), g.recipient_class, g.label, g.authorized_by,
                         g.account_key_generation, g.account_policy_sequence});
        return !res.empty();
    });
}

bool RecoveryGrants::revoke(const uint32_t vaultId, const std::string& grantId, const std::string& revokedBy) {
    return Transactions::exec("RecoveryGrants::revoke", [&](pqxx::work& txn) {
        const auto res = txn.exec(
            "UPDATE vault_recovery_grant SET revoked_at = CURRENT_TIMESTAMP, revoked_by = $3 "
            "WHERE vault_id = $1 AND grant_id = $2 AND revoked_at IS NULL RETURNING 1",
            pqxx::params{vaultId, grantId, revokedBy});
        return !res.empty();
    });
}

std::vector<RecoveryGrant> RecoveryGrants::accountManaged() {
    using namespace recovery_grants_detail;
    return Transactions::exec("RecoveryGrants::accountManaged", [&](pqxx::work& txn) {
        std::vector<RecoveryGrant> out;
        for (const auto row : txn.exec(std::string("SELECT ") + kColumns +
                                       " FROM vault_recovery_grant WHERE revoked_at IS NULL AND "
                                       "(account_key_generation IS NOT NULL OR account_policy_sequence IS NOT NULL) "
                                       "ORDER BY vault_id, added_at, grant_id"))
            out.push_back(grantFrom(row));
        return out;
    });
}

std::vector<KeyEnvelope> RecoveryGrants::envelopes(const uint32_t vaultId) {
    return Transactions::exec("RecoveryGrants::envelopes", [&](pqxx::work& txn) {
        std::vector<KeyEnvelope> out;
        for (const auto row : txn.exec("SELECT grant_id, key_version, kid FROM vault_key_envelope WHERE vault_id = $1 "
                                       "ORDER BY key_version, kid",
                                       pqxx::params{vaultId}))
            out.push_back({row[0].as<std::string>(), row[1].as<uint32_t>(), row[2].as<std::string>(), {}});
        return out;
    });
}

void RecoveryGrants::recordEnvelopes(const uint32_t vaultId, const uint32_t keyVersion,
                                     const std::vector<KeyEnvelope>& written,
                                     const std::optional<::vh::vault::model::RemoteRef> bucket) {
    if (written.empty()) return;
    Transactions::exec("RecoveryGrants::recordEnvelopes", [&](pqxx::work& txn) {
        for (const auto& e : written) {
            txn.exec("INSERT INTO vault_key_envelope (vault_id, grant_id, key_version, kid, envelope) "
                     "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (vault_id, grant_id, key_version) DO NOTHING",
                     pqxx::params{vaultId, e.grant_id, keyVersion, e.kid,
                                  e.envelope.empty() ? std::optional<std::string>{}
                                                     : std::make_optional(encoding::to_hex_bytea(e.envelope))});
            if (bucket && bucket->id) txn.exec(recovery_grants_detail::kNoteStored, pqxx::params{bucket->id, e.kid});
        }
    });
}

void RecoveryGrants::noteStored(const ::vh::vault::model::RemoteRef bucket, const std::string& kid) {
    Transactions::exec("RecoveryGrants::noteStored", [&](pqxx::work& txn) {
        txn.exec(recovery_grants_detail::kNoteStored, pqxx::params{bucket.id, kid});
    });
}

void RecoveryGrants::keepStored(const ::vh::vault::model::RemoteRef bucket, const std::vector<std::string>& kids) {
    Transactions::exec("RecoveryGrants::keepStored", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM remote_key_envelope h WHERE h.remote_id = $1 AND NOT EXISTS "
                 "(SELECT 1 FROM jsonb_array_elements_text($2::jsonb) AS k WHERE k = h.kid)",
                 pqxx::params{bucket.id, nlohmann::json(kids).dump()});
        txn.exec("DELETE FROM vault_key_envelope e USING vault_recovery_grant g WHERE e.vault_id = $1 AND e.envelope IS NULL "
                 "AND g.grant_id = e.grant_id AND g.revoked_at IS NULL AND NOT EXISTS (SELECT 1 FROM remote_key_envelope h "
                 "JOIN vault_remote r ON r.id = h.remote_id WHERE r.vault_id = e.vault_id AND h.kid = e.kid)",
                 pqxx::params{bucket.vault_id});
    });
}

std::vector<std::string> RecoveryGrants::missingIn(const ::vh::vault::model::RemoteRef bucket) {
    return Transactions::exec("RecoveryGrants::missingIn", [&](pqxx::work& txn) {
        std::vector<std::string> out;
        for (const auto row : txn.exec("SELECT DISTINCT e.kid FROM vault_key_envelope e JOIN remote_key_envelope h "
                                       "ON h.kid = e.kid JOIN vault_remote r ON r.id = h.remote_id "
                                       "WHERE e.vault_id = $1 AND r.vault_id = $1 AND NOT EXISTS (SELECT 1 FROM "
                                       "remote_key_envelope m WHERE m.remote_id = $2 AND m.kid = e.kid) ORDER BY 1",
                                       pqxx::params{bucket.vault_id, bucket.id}))
            out.push_back(row[0].as<std::string>());
        return out;
    });
}

std::vector<::vh::vault::model::RemoteRef> RecoveryGrants::holdersOf(const uint32_t vaultId, const std::string& kid) {
    return Transactions::exec("RecoveryGrants::holdersOf", [&](pqxx::work& txn) {
        std::vector<::vh::vault::model::RemoteRef> out;
        for (const auto row : txn.exec("SELECT r.id FROM remote_key_envelope h JOIN vault_remote r ON r.id = h.remote_id "
                                       "WHERE r.vault_id = $1 AND h.kid = $2 ORDER BY r.id", pqxx::params{vaultId, kid}))
            out.push_back({.vault_id = vaultId, .id = row[0].as<uint32_t>()});
        return out;
    });
}

void RecoveryGrants::holdEnvelope(const uint32_t vaultId, const KeyEnvelope& e) {
    Transactions::exec("RecoveryGrants::holdEnvelope", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO vault_key_envelope (vault_id, grant_id, key_version, kid, envelope) VALUES ($1, $2, $3, $4, "
                 "$5) ON CONFLICT (vault_id, grant_id, key_version) DO UPDATE SET kid = EXCLUDED.kid, envelope = "
                 "EXCLUDED.envelope WHERE vault_key_envelope.envelope IS NULL",
                 pqxx::params{vaultId, e.grant_id, e.key_version, e.kid, encoding::to_hex_bytea(e.envelope)});
    });
}

std::vector<RecoveryGrant> RecoveryGrants::missingFor(const uint32_t vaultId, const uint32_t keyVersion) {
    using namespace recovery_grants_detail;
    return Transactions::exec("RecoveryGrants::missingFor", [&](pqxx::work& txn) {
        std::vector<RecoveryGrant> out;
        for (const auto row : txn.exec(
                 std::string("SELECT ") + kColumns +
                     " FROM vault_recovery_grant g WHERE g.vault_id = $1 AND g.revoked_at IS NULL "
                     "AND g.class = 'customer' AND NOT EXISTS (SELECT 1 FROM vault_key_envelope e "
                     "  WHERE e.vault_id = g.vault_id AND e.grant_id = g.grant_id AND e.key_version = $2) "
                     "ORDER BY g.added_at, g.grant_id",
                 pqxx::params{vaultId, keyVersion}))
            out.push_back(grantFrom(row));
        return out;
    });
}

std::vector<uint32_t> RecoveryGrants::uncovered(const uint32_t vaultId, const std::vector<uint32_t>& versions) {
    using namespace recovery_grants_detail;
    if (versions.empty()) return {};
    return Transactions::exec("RecoveryGrants::uncovered", [&](pqxx::work& txn) {
        std::vector<uint32_t> out;
        for (const auto row : txn.exec(
                 "SELECT v FROM unnest($2::int[]) AS v WHERE NOT EXISTS (SELECT 1 FROM vault_key_envelope e "
                 "  JOIN vault_recovery_grant g ON g.grant_id = e.grant_id "
                 "  WHERE e.vault_id = $1 AND e.key_version = v AND g.revoked_at IS NULL AND g.class = 'customer') "
                 "ORDER BY v",
                 pqxx::params{vaultId, intArray(versions)}))
            out.push_back(row[0].as<uint32_t>());
        return out;
    });
}

bool RecoveryGrants::revokedWithAccess(const uint32_t vaultId, const std::vector<uint32_t>& versions) {
    using namespace recovery_grants_detail;
    if (versions.empty()) return false;
    return Transactions::exec("RecoveryGrants::revokedWithAccess", [&](pqxx::work& txn) {
        return !txn.exec("SELECT 1 FROM vault_key_envelope e JOIN vault_recovery_grant g ON g.grant_id = e.grant_id "
                         "WHERE e.vault_id = $1 AND g.revoked_at IS NOT NULL AND e.key_version = ANY($2::int[]) "
                         "AND NOT (g.account_key_generation IS NOT NULL AND starts_with(g.revoked_by, $3)) LIMIT 1",
                         pqxx::params{vaultId, intArray(versions), std::string(kRoutineRotationPrefix)})
                    .empty();
    });
}

}
