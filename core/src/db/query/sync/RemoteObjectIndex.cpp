#include "db/query/sync/RemoteObjectIndex.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/encoding/u8.hpp"
#include "fs/model/File.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "sync/model/RemoteObject.hpp"
#include "storage/s3/ETagProof.hpp"
#include "vault/Content.hpp"

#include <nlohmann/json.hpp>
#include <algorithm>
#include <cctype>
#include <optional>
#include <string>
#include <unordered_map>

using namespace vh::db::encoding;

namespace vh::db::query::sync {

namespace {
    std::string normalizedSequencer(std::string value) {
        std::ranges::transform(value, value.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        while (!value.empty() && value.front() == '0') value.erase(value.begin());
        return value;
    }
}

bool s3SequencerIsNewerOrEqual(
    const std::optional<std::string>& candidate,
    const std::optional<std::string>& current) {
    if (!candidate || candidate->empty()) return true;
    if (!current || current->empty()) return true;

    const auto next = normalizedSequencer(*candidate);
    const auto existing = normalizedSequencer(*current);
    if (next.size() != existing.size()) return next.size() > existing.size();
    return next >= existing;
}

bool RemoteIndexSummary::isStale(const std::optional<std::chrono::seconds> maxAge, const std::time_t now) const noexcept {
    if (!maxAge || !indexed_at) return false;
    return now > *indexed_at && now - *indexed_at > maxAge->count();
}

uint64_t RemoteObjectIndex::count(const RemoteRef remote) {
    return Transactions::exec("RemoteObjectIndex::count", [&](pqxx::work& txn) {
        return txn.exec(pqxx::prepped{"remote_object_index.count"}, remote.id).one_field_ref().as<uint64_t>();
    });
}

RemoteIndexSummary RemoteObjectIndex::summary(const RemoteRef remote, const std::string& manifestKey) {
    return Transactions::exec("RemoteObjectIndex::summary", [&](pqxx::work& txn) {
        RemoteIndexSummary summary;

        const auto indexRes = txn.exec(pqxx::prepped{"remote_object_index.summary"}, remote.id);
        if (!indexRes.empty()) {
            const auto row = indexRes.one_row_ref();
            summary.object_count = row["object_count"].as<uint64_t>();
            if (!row["source"].is_null()) summary.source = row["source"].as<std::string>();
            if (!row["indexed_at"].is_null()) summary.indexed_at = parsePostgresTimestamp(row["indexed_at"].as<std::string>());
        }

        const auto manifestRes = txn.exec(pqxx::prepped{"remote_manifest_state.get"}, pqxx::params{remote.id, manifestKey});
        if (!manifestRes.empty()) {
            const auto row = manifestRes.one_row_ref();
            if (!row["etag"].is_null()) summary.manifest_etag = row["etag"].as<std::string>();
            if (!row["updated_at"].is_null()) summary.manifest_updated_at = parsePostgresTimestamp(row["updated_at"].as<std::string>());
            if (!row["generated_at"].is_null()) summary.manifest_generated_at = parsePostgresTimestamp(row["generated_at"].as<std::string>());
            if (!row["object_count"].is_null()) summary.manifest_object_count = row["object_count"].as<uint64_t>();
            if (!row["object_checksum"].is_null()) summary.manifest_object_checksum = row["object_checksum"].as<std::string>();
        }

        return summary;
    });
}

std::vector<RemoteObjectIndex::FilePtr> RemoteObjectIndex::listFiles(const RemoteRef remote) {
    return Transactions::exec("RemoteObjectIndex::listFiles", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"remote_object_index.list"}, remote.id);
        std::vector<FilePtr> files;
        files.reserve(res.size());
        for (const auto& row : res)
            files.push_back(vh::sync::model::RemoteObject(row).toFile());
        return files;
    });
}

namespace remote_object_index_detail {

std::string normalized(const std::filesystem::path& key) {
    auto out = to_utf8_string(key.lexically_normal().u8string());
    while (!out.empty() && out.front() == '/') out.erase(out.begin());
    return out;
}

}

std::unordered_map<std::string, RemoteObjectIndex::FilePtr> RemoteObjectIndex::getFiles(const RemoteRef remote,
                                                                                      const std::vector<std::string>& keys) {
    std::unordered_map<std::string, FilePtr> out;
    if (keys.empty()) return out;
    std::unordered_map<std::string, std::string> given;
    for (const auto& key : keys) given.emplace(remote_object_index_detail::normalized(key), key);
    auto wanted = nlohmann::json::array();
    for (const auto& [key, _] : given) wanted.push_back(key);
    Transactions::exec("RemoteObjectIndex::getFiles", [&](pqxx::work& txn) {
        out.clear();
        for (const auto& row : txn.exec("SELECT i.* FROM jsonb_array_elements_text($2::jsonb) k "
                                        "JOIN remote_object_index i ON i.remote_id = $1 AND i.object_key = k",
                                        pqxx::params{remote.id, wanted.dump()}))
            out.emplace(given.at(row["object_key"].as<std::string>()), vh::sync::model::RemoteObject(row).toFile());
    });
    return out;
}

RemoteObjectIndex::FilePtr RemoteObjectIndex::getFile(const RemoteRef remote, const std::filesystem::path& key) {
    return Transactions::exec("RemoteObjectIndex::getFile", [&](pqxx::work& txn) -> FilePtr {
        const auto res = txn.exec("SELECT * FROM remote_object_index WHERE remote_id = $1 AND object_key = $2 LIMIT 1",
                                  pqxx::params{remote.id, remote_object_index_detail::normalized(key)});
        if (res.empty()) return nullptr;
        return vh::sync::model::RemoteObject(res[0]).toFile();
    });
}

void RemoteObjectIndex::setRestoreStatus(const RemoteRef remote, const std::string& objectKey,
                                         const std::optional<std::string>& status) {
    Transactions::exec("RemoteObjectIndex::setRestoreStatus", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET restore_status = $3 "
                 "WHERE remote_id = $1 AND object_key = $2 AND restore_status IS DISTINCT FROM $3",
                 pqxx::params{remote.id, objectKey, status});
    });
}

void RemoteObjectIndex::replaceFromListObjects(const RemoteRef remote, const std::vector<FilePtr>& files) {
    replace(remote, files, "list_objects_v2");
}

RemoteObjectIndex::Listed RemoteObjectIndex::listed(const RemoteRef remote) {
    return Transactions::exec("RemoteObjectIndex::listed", [&](pqxx::work& txn) {
        Listed out;
        for (const auto& row : txn.exec("SELECT object_key, EXTRACT(EPOCH FROM indexed_at)::bigint FROM remote_object_index "
                                        "WHERE remote_id = $1 AND source = 'list_objects_v2'", pqxx::params{remote.id})) {
            out.keys.insert(row[0].as<std::string>());
            const auto at = row[1].as<std::optional<std::time_t>>();
            if (at && (!out.at || *at > *out.at)) out.at = at;
        }
        return out;
    });
}

void RemoteObjectIndex::markListed(const RemoteRef remote, const std::vector<std::string>& keys) {
    if (keys.empty()) return;
    Transactions::exec("RemoteObjectIndex::markListed", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_object_index SET source = 'list_objects_v2', indexed_at = CURRENT_TIMESTAMP "
                 "WHERE remote_id = $1 AND object_key IN (SELECT jsonb_array_elements_text($2::jsonb))",
                 pqxx::params{remote.id, nlohmann::json(keys).dump()});
    });
}

void RemoteObjectIndex::replaceFromManifest(const RemoteRef remote, const std::vector<FilePtr>& files) {
    replace(remote, files, "manifest");
}

void RemoteObjectIndex::replace(const RemoteRef remote, const std::vector<FilePtr>& files, const std::string& source) {
    Transactions::exec("RemoteObjectIndex::replace", [&](pqxx::work& txn) {
        // A listing doesn't say which archived objects are being restored, which ones were proven to be what was sent, or
        // which sealing of a file an opaque object is: the same object (same ETag) keeps what the index knew. Without the
        // last the manifest published next would name no generation for any file, and nobody could tell an archived object's
        // from it.
        std::unordered_map<std::string, vh::sync::model::RemoteObject> known;
        for (const auto& row : txn.exec("SELECT * FROM remote_object_index WHERE remote_id = $1 AND etag IS NOT NULL "
                                        "AND (restore_status IS NOT NULL OR verified OR encryption_iv IS NOT NULL)",
                                        pqxx::params{remote.id}))
            known.emplace(row["object_key"].as<std::string>(), vh::sync::model::RemoteObject(row));
        txn.exec(pqxx::prepped{"remote_object_index.delete_all"}, remote.id);

        for (const auto& file : files) {
            if (!file) continue;
            if (vh::sync::model::remote_manifest::isVaulthallaManifestKey(file->path)) continue;
            vh::sync::model::RemoteObject object(remote.vault_id, file, source);
            const auto before = known.find(to_utf8_string(object.object_key.u8string()));
            // An S3 Inventory has the ETag without the quotes a listing has.
            if (before != known.end() && object.etag &&
                storage::s3::etag::unquoted(*object.etag) == storage::s3::etag::unquoted(*before->second.etag)) {
                const auto& was = before->second;
                if (!object.restore_status) object.restore_status = was.restore_status;
                object.verified = object.verified || was.verified;
                // Such a row has the size of the file's content, a listed one that of the object.
                if (object.encryption_iv.empty() && object.object_key.string().starts_with("o/") &&
                    vault::content::isVhf1(was.encryption_iv) &&
                    vault::content::sealedSizeOf(was.size_bytes, was.encryption_iv) == object.size_bytes) {
                    object.size_bytes = was.size_bytes;
                    object.content_hash = was.content_hash;
                    object.encrypted = was.encrypted;
                    object.encryption_iv = was.encryption_iv;
                    object.encrypted_with_key_version = was.encrypted_with_key_version;
                }
            }
            upsert(txn, remote, object);
        }
    });
}

void RemoteObjectIndex::upsert(pqxx::work& txn, const RemoteRef remote, const vh::sync::model::RemoteObject& object) {
    const pqxx::params params{
        object.vault_id,
        to_utf8_string(object.object_key.u8string()),
        object.size_bytes,
        timestampToString(object.last_modified),
        object.etag,
        object.storage_class,
        object.restore_status,
        object.version_id,
        object.event_sequencer,
        object.content_hash,
        object.encrypted,
        object.encryption_iv.empty() ? std::optional<std::string>{} : std::make_optional(object.encryption_iv),
        object.encrypted_with_key_version == 0
            ? std::optional<unsigned int>{}
            : std::make_optional(object.encrypted_with_key_version),
        object.source,
        remote.id,
        object.verified
    };
    txn.exec(pqxx::prepped{"remote_object_index.upsert"}, params);
}

void RemoteObjectIndex::upsertFile(const RemoteRef remote, const FilePtr& file, const std::string& source) {
    if (!file || vh::sync::model::remote_manifest::isVaulthallaManifestKey(file->path)) return;

    Transactions::exec("RemoteObjectIndex::upsertFile", [&](pqxx::work& txn) {
        const vh::sync::model::RemoteObject object(remote.vault_id, file, source);
        upsert(txn, remote, object);
    });
}

uint64_t RemoteObjectIndex::completeGenerations(const RemoteRef remote, const std::vector<Known>& known) {
    if (known.empty()) return 0;
    return Transactions::exec("RemoteObjectIndex::completeGenerations", [&](pqxx::work& txn) {
        uint64_t out = 0;
        for (const auto& [key, etag, file] : known)
            out += txn.exec("UPDATE remote_object_index SET size_bytes = $4, content_hash = $5, encrypted = TRUE, "
                            "encryption_iv = $6, encrypted_with_key_version = $7 WHERE remote_id = $1 AND object_key = $2 "
                            "AND etag IS NOT DISTINCT FROM $3 AND encryption_iv IS NULL",
                            pqxx::params{remote.id, key, etag, static_cast<int64_t>(file->size_bytes), file->content_hash,
                                         file->encryption_iv, file->encrypted_with_key_version}).affected_rows();
        return out;
    });
}

void RemoteObjectIndex::upsertEventFile(const RemoteRef remote, const FilePtr& file) {
    upsertFile(remote, file, "event");
}

void RemoteObjectIndex::deleteKey(const RemoteRef remote, const std::filesystem::path& key) {
    Transactions::exec("RemoteObjectIndex::deleteKey", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"remote_object_index.delete_key"}, pqxx::params{remote.id, remote_object_index_detail::normalized(key)});
    });
}

void RemoteObjectIndex::deleteEventKey(
    const RemoteRef remote,
    const std::filesystem::path& key,
    const std::optional<std::string>& sequencer) {
    Transactions::exec("RemoteObjectIndex::deleteEventKey", [&](pqxx::work& txn) {
        txn.exec(
            pqxx::prepped{"remote_object_index.delete_key_if_not_stale_event"},
            pqxx::params{remote.id, remote_object_index_detail::normalized(key), sequencer});
    });
}

std::optional<std::string> RemoteObjectIndex::getManifestETag(const RemoteRef remote, const std::string& manifestKey) {
    return Transactions::exec("RemoteObjectIndex::getManifestETag", [&](pqxx::work& txn) -> std::optional<std::string> {
        const auto res = txn.exec(pqxx::prepped{"remote_manifest_state.get_etag"}, pqxx::params{remote.id, manifestKey});
        if (res.empty() || res.one_row_ref()["etag"].is_null()) return std::nullopt;
        return res.one_row_ref()["etag"].as<std::string>();
    });
}

void RemoteObjectIndex::upsertManifestState(
    const RemoteRef remote,
    const std::string& manifestKey,
    const std::optional<std::string>& etag,
    const std::optional<std::time_t> generatedAt,
    const std::optional<uint64_t> objectCount,
    const std::optional<std::string>& objectChecksum) {
    Transactions::exec("RemoteObjectIndex::upsertManifestState", [&](pqxx::work& txn) {
        txn.exec(
            pqxx::prepped{"remote_manifest_state.upsert"},
            pqxx::params{
                remote.id,
                manifestKey,
                etag,
                generatedAt ? std::make_optional(timestampToString(*generatedAt)) : std::optional<std::string>{},
                objectCount,
                objectChecksum,
                remote.vault_id
            });
    });
}

void RemoteObjectIndex::upsertManifestETag(
    const RemoteRef remote,
    const std::string& manifestKey,
    const std::optional<std::string>& etag) {
    upsertManifestState(remote, manifestKey, etag);
}

}
