#pragma once

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <optional>
#include <pqxx/pqxx>
#include "crypto/id/ObjectUid.hpp"
#include "fs/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

namespace vh::fs::model {
namespace stats { struct Extension; }
}

namespace vh::db::query::fs {

class File {
    using F = vh::fs::model::File;
    using T = vh::fs::model::file::Trashed;
    using FilePtr = std::shared_ptr<F>;
    using TrashedFilePtr = std::shared_ptr<T>;
    using EncryptionPair = std::optional<std::pair<std::string, unsigned int>>;

public:
    File() = default;

    // upsertFile: another entry, with a backing file of its own, is already at the path. Nothing was changed.
    struct PathTaken final : std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    // Records a file whose content is at its own backing file (base32_alias). Throws PathTaken.
    static unsigned int upsertFile(const FilePtr& file);

    static void updateFile(const FilePtr& file);
    // In the caller's transaction (content writers that retain the prior generation in the same transaction).
    // `mtime`: the modification time the row keeps (a download of content the manifest already dated); nullopt: now.
    static void updateFile(pqxx::work& txn, const FilePtr& file, std::optional<std::time_t> mtime = std::nullopt);

    static void markTrashedFileDeleted(unsigned int id);

    // Past the trash: the file is gone, nothing can restore it (an upload's staging file, an empty target nobody saw).
    static void deleteFile(unsigned int userId, const FilePtr& file);
    static void deleteFile(pqxx::work& txn, std::optional<unsigned int> userId, const FilePtr& file);

    [[nodiscard]] static std::string getMimeType(unsigned int vaultId, const std::filesystem::path& relPath);

    [[nodiscard]] static bool isFile(unsigned int vaultId, const std::filesystem::path& relPath);

    static FilePtr getFileById(unsigned int id);
    // The object uid of the file row holding this inode, if there is one.
    [[nodiscard]] static std::optional<vh::crypto::id::ObjectUid> objectUidByInode(uint64_t inode);

    static FilePtr getFileByPath(unsigned int vaultId, const std::filesystem::path& relPath);

    static void moveFile(const FilePtr& file, const std::filesystem::path& newPath, unsigned int userId);

    static std::vector<FilePtr> listFilesInDir(unsigned int vaultId, const std::filesystem::path& path = {"/"}, bool recursive = true);

    static std::vector<TrashedFilePtr> listTrashedFiles(unsigned int vaultId);

    // What a trash row says besides what the file's own rows said.
    struct Trashing {
        std::optional<int64_t> blob_id{};       // its content, held on this server (recovery_blob)
        std::string_view cause{"deleted"};      // deleted | replaced | sync
        bool by_program{false};                 // the mounted drive or the S3 gateway, which can't ask anybody
        bool elsewhere{false};                  // another server that writes to the same bucket deleted it
    };
    // In the caller's transaction. Only trash::Hold calls it: that is what keeps the content. `backingPath` is what the
    // trash row records; the caller removes the bytes once the transaction has committed. The row's id. Throws when the file is gone.
    static uint32_t markFileAsTrashed(pqxx::work& txn, std::optional<unsigned int> userId, unsigned int fsId,
                                      const std::filesystem::path& backingPath, const Trashing& how);

    static void markRemoteFileAsTrashed(
        unsigned int userId,
        unsigned int vaultId,
        const std::filesystem::path& relPath,
        std::uint64_t sizeBytes = 0);

    // Takes a removed file's (or symlink's) size and count off every ancestor's subtree totals. Never removes a
    // folder: one left without files stays (#168).
    static void updateParentStats(pqxx::work& txn, std::optional<unsigned int> parentId, std::uint64_t sizeBytes);

    [[nodiscard]] static EncryptionPair getEncryptionIVAndVersion(unsigned int vaultId, const std::filesystem::path& relPath);

    static void setEncryptionIVAndVersion(const FilePtr& f);

    // Compare-and-set: records f's IV and key version only while the row (same vault and path) still holds
    // expectedIv / expectedVersion. False when it no longer does (rewritten, moved or deleted meanwhile). With
    // `contentHash`, the sealed bytes' new BLAKE2b goes in the same update (a key rotation's new generation: a mirror
    // checks the bytes it fetches against it); without, the recorded one stays. A new hash moves a cloud vault's sync
    // baseline with it (the same plaintext, re-sealed: no local change). With `published` (the bucket the rotation
    // uploaded the new generation to) that is this bucket's baseline only, with its remote hash and ETag and the remote
    // index entry of the old generation (by its IV): neither side reads as changed there, and the index is brought to the
    // new key version (reconcileRemoteIndex). The vault's other buckets still hold the old generation and read as behind.
    [[nodiscard]] static bool compareAndSetEncryptionIVAndVersion(const F& f,
                                                                  const std::string& expectedIv,
                                                                  unsigned int expectedVersion,
                                                                  const std::optional<std::string>& contentHash = std::nullopt,
                                                                  const std::optional<RemoteRef>& published = std::nullopt);

    // Encrypted files (non-empty IV) sealed with a key version older than keyVersion: what a key rotation still has
    // to re-encrypt. Empty files and legacy plaintext carry no IV and are not included.
    static std::vector<FilePtr> getFilesOlderThanKeyVersion(unsigned int vaultId, unsigned int keyVersion);

    [[nodiscard]] static std::string getContentHash(unsigned int vaultId, const std::filesystem::path& relPath);

    static FilePtr getLargestFile(unsigned int vaultId);

    static std::vector<FilePtr> getNLargestFiles(unsigned int vaultId, unsigned int n = 1);

    static std::vector<FilePtr> getAllFiles(unsigned int vaultId);

    static std::vector<vh::fs::model::stats::Extension> getTopExtensionsBySize(unsigned int vaultId, unsigned int limit = 10);
};

}
