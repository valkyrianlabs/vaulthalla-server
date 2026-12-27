#pragma once

#include "Entry.hpp"
#include "db/Fwd.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "vault/Fwd.hpp"

namespace vh::fs::model {
    struct File final : Entry {
        std::string encryption_iv;
        std::optional<std::string> mime_type, content_hash;
        std::optional<std::string> remote_storage_class, remote_etag, remote_restore_status;
        std::optional<std::string> remote_version_id, remote_sequencer;
        std::optional<bool> remote_encrypted;
        bool remote_verified{};   // the bucket's checksum of the object was compared with what was sent (s3::etag::proves)
        unsigned int encrypted_with_key_version{};
        // files.object_uid (spec 01 §4.1): the file's identity in the bucket under opaque_v1. Drawn by
        // db::query::fs::File::upsertFile when the row is created; rename, move, overwrite and key rotation keep it. A
        // copy is a new file: clear it before storing the copy's row. Empty on a file not yet stored, or loaded by a
        // query that doesn't select it.
        std::optional<vh::crypto::id::ObjectUid> object_uid;

        // What is known of the content that was just sealed: whoever writes the row stores it (db::query::fs::ContentFacts).
        // Not loaded with a row.
        std::shared_ptr<const vh::vault::facts::Facts> facts;

        File() = default;

        File(pqxx::row_ref row, const pqxx::result &parentRows);

        File(const std::string &s3_key, uint64_t size, const std::optional<std::time_t> &updated = {});

        [[nodiscard]] bool isDirectory() const override { return false; }

        [[nodiscard]] bool operator==(const File &other) const;

        // An index row's object that is archived with no restore known to have been requested: its body can't be
        // read. False once a restore was requested; a HEAD (CloudEngine::selectedDownloadBlocked) then says
        // whether it has finished.
        [[nodiscard]] bool requiresArchiveRestoreForBodyGet() const;
    };

    void to_json(nlohmann::json &j, const File &f);

    void from_json(const nlohmann::json &j, File &f);

    void to_json(nlohmann::json &j, const std::vector<std::shared_ptr<File> > &files);

    // Rows to entries, each with its parent chain read in `txn` (the caller's transaction, on the connection it
    // already holds): never a second pooled connection while one is held, which deadlocked concurrent listers once
    // the pool was in use. Rows sharing a parent read its chain once.
    std::vector<std::shared_ptr<File> > files_from_pq_res(const pqxx::result &res, pqxx::transaction_base &txn);

    // Throws when it isn't a complete listing. `odd`: the objects whose names no file can have (isPlainKey), by their names;
    // without it they are left out.
    struct OddObject {
        std::string key;
        uint64_t bytes{};
    };
    std::vector<std::shared_ptr<File> > filesFromS3XML(const std::u8string &xml, std::vector<OddObject> *odd = nullptr);

    std::unordered_map<std::u8string, std::shared_ptr<File> > groupEntriesByPath(
        const std::vector<std::shared_ptr<File> > &entries);
}
