#pragma once

#include <ctime>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <boost/uuid/uuid.hpp>
#include "crypto/id/ObjectUid.hpp"
#include "db/Fwd.hpp"

namespace vh::fs::model {
struct File;
}

namespace vh::fs::model::file {

// A file in the trash (files_trashed; design: .claude/context/trash.md).
struct Trashed {
    unsigned int id{}, vault_id{};
    std::string base32_alias{};
    std::filesystem::path path{}, backing_path{};
    std::time_t trashed_at{}, trashed_by{};   // trashed_by 0: nobody of this server
    std::optional<std::string> trashed_by_name;   // the account of another server that writes to the same bucket
    std::optional<std::time_t> deleted_at{};
    uint64_t size_bytes{};
    // files_trashed.object_uid: the file's uid, kept while it is in the trash (its o/<uid> object under opaque_v1).
    std::optional<crypto::id::ObjectUid> object_uid{};
    // Not a file, but what the file with this uid held until it was replaced (migration 210). It has no object_uid.
    std::optional<crypto::id::ObjectUid> content_of{};
    // The uid its content is stored under in an opaque_v1 bucket.
    [[nodiscard]] const std::optional<crypto::id::ObjectUid>& storedUid() const { return content_of ? content_of : object_uid; }

    // Its wait (migration 209).
    std::time_t held_since{};                  // its time runs from here
    std::string cause{"deleted"};              // deleted | replaced | sync
    bool by_program{};
    bool elsewhere{};                          // another server that writes to the same bucket deleted it (migration 215)
    // Nobody here was asked: it has sync's window (trash::Keep::bySync).
    [[nodiscard]] bool bySync() const { return cause == "sync" || elsewhere; }
    std::optional<int64_t> blob_id{};          // its content on this server (recovery_blob)
    std::optional<std::time_t> emptied_at{};   // it can't be restored any more; its buckets are being cleaned
    std::optional<std::string> remote_etag{};  // the object a path-named bucket had under its name (209_trash_keeps.sql)

    // What its rows said. `encryption_iv` without a value: not known.
    std::optional<std::string> encryption_iv{}, content_hash{}, mime_type{};
    unsigned int encrypted_with_key_version{};
    std::optional<int> mode{}, owner_uid{}, group_gid{};
    std::optional<std::time_t> created_at{}, modified_at{};
    std::optional<unsigned int> created_by{}, last_modified_by{};

    Trashed() = default;
    explicit Trashed(pqxx::row_ref row);

    // The generation it was, for what asks about a file's content. No id.
    [[nodiscard]] std::shared_ptr<File> asFile() const;
};
}
