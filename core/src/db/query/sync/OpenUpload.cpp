#include "db/query/sync/OpenUpload.hpp"

#include "db/Transactions.hpp"

#include <pqxx/result>

namespace vh::db::query::sync {

void OpenUpload::add(const RemoteRef remote, const std::string& bucket, const Row& upload) {
    Transactions::exec("OpenUpload::add", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO sync_open_upload (remote_id, upload_id, bucket, object_key, server_run) VALUES ($1, $2, $3, $4, $5)",
                 pqxx::params{remote.id, upload.upload_id, bucket, upload.object_key, upload.server_run});
    });
}

void OpenUpload::remove(const RemoteRef remote, const std::string& uploadId) {
    Transactions::exec("OpenUpload::remove", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM sync_open_upload WHERE remote_id = $1 AND upload_id = $2", pqxx::params{remote.id, uploadId});
    });
}

std::vector<OpenUpload::Row> OpenUpload::list(const RemoteRef remote, const std::string& bucket) {
    return Transactions::read("OpenUpload::list", [&](pqxx::transaction_base& txn) {
        std::vector<Row> out;
        for (const auto& row : txn.exec("SELECT object_key, upload_id, server_run FROM sync_open_upload "
                                        "WHERE remote_id = $1 AND bucket = $2 ORDER BY started_at, upload_id",
                                        pqxx::params{remote.id, bucket}))
            out.push_back({.object_key = row[0].as<std::string>(), .upload_id = row[1].as<std::string>(),
                           .server_run = row[2].as<std::string>()});
        return out;
    });
}

}
