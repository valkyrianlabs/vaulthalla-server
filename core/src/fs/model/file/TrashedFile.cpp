#include "fs/model/file/Trashed.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "fs/model/File.hpp"
#include <boost/uuid/string_generator.hpp>

#include "db/encoding/has.hpp"
#include "db/encoding/timestamp.hpp"
#include <pqxx/result>

using namespace vh::fs::model::file;
using namespace vh::db::encoding;

namespace {

std::optional<std::time_t> timeOf(const pqxx::row_ref row, const char* column) {
    const auto text = try_get<std::string>(row, column);
    return text ? std::make_optional(parsePostgresTimestamp(*text)) : std::nullopt;
}

}

Trashed::Trashed(pqxx::row_ref row)
    : id(row["id"].as<unsigned int>()),
      vault_id(row["vault_id"].as<unsigned int>()),
      base32_alias(row["base32_alias"].as<std::string>()),
      path(row["path"].as<std::string>()),
      backing_path(row["backing_path"].as<std::string>()),
      trashed_at(timeOf(row, "trashed_at").value_or(0)),
      trashed_by(row["trashed_by"].as<std::optional<unsigned int>>().value_or(0)),
      trashed_by_name(try_get<std::string>(row, "trashed_by_name")),
      deleted_at(timeOf(row, "deleted_at")),
      size_bytes(row["size_bytes"].as<uint64_t>()),
      held_since(timeOf(row, "held_since").value_or(0)),
      cause(try_get<std::string>(row, "cause").value_or("deleted")),
      by_program(try_get<bool>(row, "by_program").value_or(false)),
      elsewhere(try_get<bool>(row, "elsewhere").value_or(false)),
      blob_id(try_get<int64_t>(row, "blob_id")),
      emptied_at(timeOf(row, "emptied_at")),
      remote_etag(try_get<std::string>(row, "remote_etag")),
      encryption_iv(try_get<std::string>(row, "encryption_iv")),
      content_hash(try_get<std::string>(row, "content_hash")),
      mime_type(try_get<std::string>(row, "mime_type")),
      encrypted_with_key_version(try_get<unsigned int>(row, "encrypted_with_key_version").value_or(0)),
      mode(try_get<int>(row, "mode")),
      owner_uid(try_get<int>(row, "owner_uid")),
      group_gid(try_get<int>(row, "group_gid")),
      created_at(timeOf(row, "created_at")),
      modified_at(timeOf(row, "modified_at")),
      created_by(try_get<unsigned int>(row, "created_by")),
      last_modified_by(try_get<unsigned int>(row, "last_modified_by")) {
    if (const auto uid = try_get<std::string>(row, "object_uid")) object_uid = vh::crypto::id::fromUuid(*uid);
    if (const auto uid = try_get<std::string>(row, "content_of")) content_of = vh::crypto::id::fromUuid(*uid);
}

std::shared_ptr<vh::fs::model::File> Trashed::asFile() const {
    auto f = std::make_shared<File>();
    f->vault_id = vault_id;
    f->path = path;
    f->name = path.filename().string();
    f->size_bytes = size_bytes;
    f->object_uid = storedUid();
    f->encryption_iv = encryption_iv.value_or("");
    f->encrypted_with_key_version = encrypted_with_key_version;
    f->content_hash = content_hash;
    f->mime_type = mime_type;
    return f;
}
