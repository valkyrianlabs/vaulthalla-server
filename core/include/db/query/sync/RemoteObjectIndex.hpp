#pragma once

#include <cstdint>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>
#include <pqxx/transaction>
#include "fs/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

namespace vh::db::query::sync {

[[nodiscard]] bool s3SequencerIsNewerOrEqual(
    const std::optional<std::string>& candidate,
    const std::optional<std::string>& current);

struct RemoteIndexSummary {
    uint64_t object_count{};
    std::optional<std::string> source;
    std::optional<std::time_t> indexed_at;
    std::optional<std::string> manifest_etag;
    std::optional<std::time_t> manifest_updated_at;
    std::optional<std::time_t> manifest_generated_at;
    std::optional<uint64_t> manifest_object_count;
    std::optional<std::string> manifest_object_checksum;

    [[nodiscard]] bool hasIndex() const noexcept { return object_count > 0 && indexed_at.has_value(); }
    [[nodiscard]] bool isStale(std::optional<std::chrono::seconds> maxAge, std::time_t now = std::time(nullptr)) const noexcept;
};

// The objects of one bucket of a vault, as last seen there or written there.
class RemoteObjectIndex {
public:
    using FilePtr = std::shared_ptr<vh::fs::model::File>;

    static uint64_t count(RemoteRef remote);
    static RemoteIndexSummary summary(RemoteRef remote, const std::string& manifestKey = ".vaulthalla/index-v1.json");
    static std::vector<FilePtr> listFiles(RemoteRef remote);
    // One indexed object by vault path or key (leading slashes ignored), or nullptr.
    static FilePtr getFile(RemoteRef remote, const std::filesystem::path& key);
    // The same for many, by the key as given; one that isn't indexed isn't in it.
    static std::unordered_map<std::string, FilePtr> getFiles(RemoteRef remote, const std::vector<std::string>& keys);
    // An archived object's restore state (s3::archive::indexValue), on the row as it is; no row is not an error.
    static void setRestoreStatus(RemoteRef remote, const std::string& objectKey, const std::optional<std::string>& status);
    static void replaceFromListObjects(RemoteRef remote, const std::vector<FilePtr>& files);
    // The rows the provider's own list confirmed and nothing replaced since, and when it was last asked. A complete
    // listing fills them (replaceFromListObjects), or confirms rows that are there already (markListed).
    struct Listed {
        std::unordered_set<std::string> keys;   // as stored: no leading slash
        std::optional<std::time_t> at;
    };
    [[nodiscard]] static Listed listed(RemoteRef remote);
    static void markListed(RemoteRef remote, const std::vector<std::string>& keys);
    static void replaceFromManifest(RemoteRef remote, const std::vector<FilePtr>& files);
    static void replace(RemoteRef remote, const std::vector<FilePtr>& files, const std::string& source);
    static void upsert(pqxx::work& txn, RemoteRef remote, const vh::sync::model::RemoteObject& object);
    static void upsertFile(RemoteRef remote, const FilePtr& file, const std::string& source = "manifest");
    // opaque_v1 rows that say no generation (a listing's) and were proven to be the given files' objects. Rows whose object
    // changed meanwhile stay as they are. Returns how many were completed.
    struct Known {
        std::string object_key;
        std::optional<std::string> etag;   // as the row has it
        FilePtr file;                      // whose content it is
    };
    static uint64_t completeGenerations(RemoteRef remote, const std::vector<Known>& known);
    static void upsertEventFile(RemoteRef remote, const FilePtr& file);
    static void deleteKey(RemoteRef remote, const std::filesystem::path& key);
    static void deleteEventKey(RemoteRef remote, const std::filesystem::path& key, const std::optional<std::string>& sequencer);
    static std::optional<std::string> getManifestETag(RemoteRef remote, const std::string& manifestKey);
    static void upsertManifestState(
        RemoteRef remote,
        const std::string& manifestKey,
        const std::optional<std::string>& etag,
        std::optional<std::time_t> generatedAt = std::nullopt,
        std::optional<uint64_t> objectCount = std::nullopt,
        const std::optional<std::string>& objectChecksum = std::nullopt);
    static void upsertManifestETag(RemoteRef remote, const std::string& manifestKey, const std::optional<std::string>& etag);
};

}
