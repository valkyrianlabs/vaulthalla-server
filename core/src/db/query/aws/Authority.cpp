#include "db/query/aws/Authority.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"

#include <pqxx/pqxx>

namespace vh::db::query::aws {

std::optional<Authority::Row> Authority::find(const std::string& state) {
    return Transactions::exec("aws::Authority::find", [&](pqxx::work& txn) -> std::optional<Row> {
        const auto res = txn.exec("SELECT state, common_name, certificate_pem, fingerprint, "
                                  "EXTRACT(EPOCH FROM not_before)::bigint AS not_before, "
                                  "EXTRACT(EPOCH FROM not_after)::bigint AS not_after, "
                                  "encrypted_private_key, private_key_iv, master_version "
                                  "FROM aws_authorities WHERE state = $1",
                                  pqxx::params{state});
        if (res.empty()) return std::nullopt;
        const auto row = res.one_row_ref();
        return Row{.state = row["state"].as<std::string>(),
                   .common_name = row["common_name"].as<std::string>(),
                   .certificate_pem = row["certificate_pem"].as<std::string>(),
                   .fingerprint = row["fingerprint"].as<std::string>(),
                   .not_before = row["not_before"].as<std::int64_t>(),
                   .not_after = row["not_after"].as<std::int64_t>(),
                   .encrypted_private_key = encoding::from_hex_bytea(row["encrypted_private_key"].as<std::string>()),
                   .private_key_iv = encoding::from_hex_bytea(row["private_key_iv"].as<std::string>()),
                   .master_version = row["master_version"].as<unsigned int>()};
    });
}

bool Authority::insert(const Row& row) {
    return Transactions::exec("aws::Authority::insert", [&](pqxx::work& txn) {
        return txn.exec("INSERT INTO aws_authorities (state, common_name, certificate_pem, fingerprint, not_before, "
                        "not_after, encrypted_private_key, private_key_iv, master_version) "
                        "VALUES ($1, $2, $3, $4, to_timestamp($5::bigint), to_timestamp($6::bigint), $7, $8, $9) "
                        "ON CONFLICT (state) DO NOTHING",
                        pqxx::params{row.state, row.common_name, row.certificate_pem, row.fingerprint, row.not_before,
                                     row.not_after, encoding::to_hex_bytea(row.encrypted_private_key),
                                     encoding::to_hex_bytea(row.private_key_iv), row.master_version})
                   .affected_rows() == 1;
    });
}

bool Authority::promote() {
    return Transactions::exec("aws::Authority::promote", [&](pqxx::work& txn) {
        if (txn.exec("SELECT 1 FROM aws_authorities WHERE state = 'next' FOR UPDATE").empty()) return false;
        txn.exec("DELETE FROM aws_authorities WHERE state = 'active'");
        txn.exec("UPDATE aws_authorities SET state = 'active' WHERE state = 'next'");
        return true;
    });
}

bool Authority::remove(const std::string& state) {
    return Transactions::exec("aws::Authority::remove", [&](pqxx::work& txn) {
        return txn.exec("DELETE FROM aws_authorities WHERE state = $1", pqxx::params{state}).affected_rows() > 0;
    });
}

}
