#pragma once

#include "vault/model/RemoteRef.hpp"

#include <string>
#include <vector>

// sync_open_upload (migration 231): the multipart uploads this server has open in its vaults' buckets.
namespace vh::db::query::sync {

class OpenUpload {
public:
    struct Row {
        std::string object_key, upload_id;
        std::string server_run;   // the process that started it
    };

    static void add(RemoteRef remote, const std::string& bucket, const Row& upload);
    static void remove(RemoteRef remote, const std::string& uploadId);
    // Oldest first.
    [[nodiscard]] static std::vector<Row> list(RemoteRef remote, const std::string& bucket);
};

}
