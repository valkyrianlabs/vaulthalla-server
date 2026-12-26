#include "db/query/sync/RemoteObjectIndex.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/encoding/u8.hpp"
#include "fs/model/File.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "sync/model/RemoteObject.hpp"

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
        // A listing doesn't say which archived objects are being restored, or which ones were proven to be what was
        // sent: the same object (same ETag) keeps what the index knew.
        struct Known {
            std::string etag;
            std::optional<std::string> restore_status;
            bool verified{};
        };
        std::unordered_map<std::string, Known> known;
        for (const auto& row : txn.exec("SELECT object_key, etag, restore_status, verified FROM remote_object_index "
                                        "WHERE remote_id = $1 AND (restore_status IS NOT NULL OR verified) "
                                        "AND etag IS NOT NULL",
                                        pqxx::params{remote.id}))
            known[row["object_key"].as<std::string>()] = {row["etag"].as<std::string>(),
                                                          row["restore_status"].as<std::optional<std::string>>(),
                                                          row["verified"].as<bool>()};
        txn.exec(pqxx::prepped{"remote_object_index.delete_all"}, remote.id);

        for (const auto& file : files) {
            if (!file) continue;
            if (vh::sync::model::remote_manifest::isVaulthallaManifestKey(file->path)) continue;
            vh::sync::model::RemoteObject object(remote.vault_id, file, source);
            const auto before = known.find(to_utf8_string(object.object_key.u8string()));
            if (before != known.end() && object.etag == before->second.etag) {
                if (!object.restore_status) object.restore_status = before->second.restore_status;
                object.verified = object.verified || before->second.verified;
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
