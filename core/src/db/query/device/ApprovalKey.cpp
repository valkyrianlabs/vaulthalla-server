#include "db/query/device/ApprovalKey.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"
#include "ops/Error.hpp"

#include <pqxx/pqxx>

namespace vh::db::query::device {

namespace {

constexpr const char* kApprovalKeyColumns =
    "device_id, public_key_spki, spki_sha256, registered_via, EXTRACT(EPOCH FROM registered_at)::BIGINT AS "
    "registered_at, EXTRACT(EPOCH FROM revoked_at)::BIGINT AS revoked_at";

ApprovalKey approvalKeyFromRow(const pqxx::row_ref row) {
    ApprovalKey k;
    k.device_id = row["device_id"].as<uint32_t>();
    k.public_key_spki = db::encoding::from_hex_bytea(row["public_key_spki"].as<std::string>());
    k.spki_sha256 = row["spki_sha256"].as<std::string>();
    k.registered_via = row["registered_via"].as<std::string>();
    k.registered_at = static_cast<std::time_t>(row["registered_at"].as<int64_t>());
    if (!row["revoked_at"].is_null()) k.revoked_at = static_cast<std::time_t>(row["revoked_at"].as<int64_t>());
    return k;
}

}

std::optional<ApprovalKey> ApprovalKeys::forDevice(const uint32_t deviceId) {
    return Transactions::read("ApprovalKeys::forDevice", [&](pqxx::transaction_base& txn) -> std::optional<ApprovalKey> {
        const auto res = txn.exec(std::string("SELECT ") + kApprovalKeyColumns +
                                      " FROM device_approval_keys WHERE device_id = $1",
                                  pqxx::params{deviceId});
        if (res.empty()) return std::nullopt;
        return approvalKeyFromRow(res.one_row_ref());
    });
}

bool ApprovalKeys::known(const std::string& spkiSha256) {
    return Transactions::read("ApprovalKeys::known", [&](pqxx::transaction_base& txn) {
        return !txn.exec("SELECT 1 FROM device_approval_keys WHERE spki_sha256 = $1 "
                         "UNION ALL SELECT 1 FROM device_approval_keys_retired WHERE spki_sha256 = $1 "
                         "UNION ALL SELECT 1 FROM devices WHERE spki_sha256 = $1 OR previous_spki_sha256 = $1 LIMIT 1",
                         pqxx::params{spkiSha256})
                    .empty();
    });
}

ApprovalKey ApprovalKeys::registerKey(const uint32_t deviceId, const std::vector<uint8_t>& spkiDer,
                                      const std::string& spkiSha256, const std::string& via) {
    try {
        return Transactions::exec("ApprovalKeys::registerKey", [&](pqxx::work& txn) {
            // The device row is locked so a revocation can't slip between the check and the insert.
            if (txn.exec("SELECT 1 FROM devices WHERE id = $1 AND revoked_at IS NULL FOR UPDATE", pqxx::params{deviceId})
                    .empty())
                throw ops::Conflict("this device is not paired with this node");
            if (!txn.exec("SELECT 1 FROM devices WHERE spki_sha256 = $1 OR previous_spki_sha256 = $1",
                          pqxx::params{spkiSha256})
                     .empty())
                throw ops::Conflict("an approval key must not be a device key");
            if (!txn.exec("SELECT 1 FROM device_approval_keys_retired WHERE spki_sha256 = $1", pqxx::params{spkiSha256})
                     .empty())
                throw ops::Conflict("this approval key was retired here; use a new key");
            const auto res = txn.exec(std::string("INSERT INTO device_approval_keys (device_id, public_key_spki, "
                                                  "spki_sha256, registered_via) VALUES ($1, $2, $3, $4) "
                                                  "ON CONFLICT DO NOTHING RETURNING ") +
                                          kApprovalKeyColumns,
                                      pqxx::params{deviceId, db::encoding::to_hex_bytea(spkiDer), spkiSha256, via});
            if (res.empty())
                throw ops::Conflict("this device already has an approval key, or the key is known to this node");
            return approvalKeyFromRow(res.one_row_ref());
        });
    } catch (const pqxx::unique_violation&) {
        throw ops::Conflict("this device already has an approval key, or the key is known to this node");
    }
}

ApprovalKey ApprovalKeys::replaceKey(const uint32_t deviceId, const std::string& currentSpkiSha256,
                                     const std::vector<uint8_t>& spkiDer, const std::string& spkiSha256) {
    try {
        return Transactions::exec("ApprovalKeys::replaceKey", [&](pqxx::work& txn) {
            // The device row first, then the key row: the order Devices::revoke takes them in.
            if (txn.exec("SELECT 1 FROM devices WHERE id = $1 AND revoked_at IS NULL FOR UPDATE", pqxx::params{deviceId})
                    .empty())
                throw ops::Conflict("this device is not paired with this node");
            const auto current = txn.exec("SELECT registered_via, registered_at FROM device_approval_keys "
                                          "WHERE device_id = $1 AND spki_sha256 = $2 AND revoked_at IS NULL FOR UPDATE",
                                          pqxx::params{deviceId, currentSpkiSha256});
            if (current.empty()) throw ops::Conflict("this device's approval key changed meanwhile; ask again");
            if (!txn.exec("SELECT 1 FROM device_approval_keys WHERE spki_sha256 = $1 "
                          "UNION ALL SELECT 1 FROM device_approval_keys_retired WHERE spki_sha256 = $1 "
                          "UNION ALL SELECT 1 FROM devices WHERE spki_sha256 = $1 OR previous_spki_sha256 = $1 LIMIT 1",
                          pqxx::params{spkiSha256})
                     .empty())
                throw ops::Conflict("this approval key is already known to this node; use a new key");
            txn.exec("INSERT INTO device_approval_keys_retired (spki_sha256, device_id, registered_via, registered_at, "
                     "replaced_by) SELECT spki_sha256, device_id, registered_via, registered_at, $3 "
                     "FROM device_approval_keys WHERE device_id = $1 AND spki_sha256 = $2",
                     pqxx::params{deviceId, currentSpkiSha256, spkiSha256});
            const auto res = txn.exec(std::string("UPDATE device_approval_keys SET public_key_spki = $2, spki_sha256 = $3, "
                                                  "registered_via = 'replacement', registered_at = NOW() "
                                                  "WHERE device_id = $1 RETURNING ") +
                                          kApprovalKeyColumns,
                                      pqxx::params{deviceId, db::encoding::to_hex_bytea(spkiDer), spkiSha256});
            return approvalKeyFromRow(res.one_row_ref());
        });
    } catch (const pqxx::unique_violation&) {
        throw ops::Conflict("this approval key is already known to this node; use a new key");
    }
}

bool ApprovalKeys::revoke(const uint32_t deviceId) {
    return Transactions::exec("ApprovalKeys::revoke", [&](pqxx::work& txn) {
        return txn.exec("UPDATE device_approval_keys SET revoked_at = NOW() WHERE device_id = $1 AND revoked_at IS NULL",
                        pqxx::params{deviceId})
                   .affected_rows() == 1;
    });
}

}
