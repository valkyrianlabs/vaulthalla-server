#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "fs/Fwd.hpp"
#include "vault/Fwd.hpp"

#include <pqxx/transaction>

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <unordered_set>
#include <vector>

namespace vh::db::query::fs {

// The files in the trash (files_trashed, migration 209; design: .claude/context/trash.md). A row waits, then it is
// emptied (nobody can restore it any more), then it is gone (deleted_at: every bucket has deleted its object). Trusted
// primitives: ops::trash checks and audits.
class Trash {
public:
    using Row = std::shared_ptr<vh::fs::model::file::Trashed>;

    [[nodiscard]] static std::vector<Row> waiting(uint32_t vaultId);            // the newest first
    [[nodiscard]] static std::vector<Row> waitingAt(uint32_t vaultId, const std::string& path);   // the newest first
    [[nodiscard]] static std::vector<Row> unfinishedAt(uint32_t vaultId, const std::string& path);   // files, waiting or emptied
    [[nodiscard]] static std::vector<Row> emptied(uint32_t vaultId);            // and not gone yet
    [[nodiscard]] static Row get(uint32_t id);                                  // as it is, gone rows too

    enum class Why { Time, Person, Room, Disk, Size, Superseded, Missing };
    [[nodiscard]] static std::string_view code(Why why);
    // Ends the wait of what has waited `keepSeconds`. How many.
    static uint64_t endDue(uint32_t vaultId, int64_t keepSeconds);
    // Ends the wait of what nobody holds: a file with content, not a byte of it here, in a vault without a bucket. How many.
    static uint64_t endWithoutContent(uint32_t vaultId);
    // Of many saves of one file in an hour, only the first and the last stay (thin_trashed_saves): the ones that go now.
    [[nodiscard]] static std::vector<uint32_t> thin(pqxx::work& txn, uint32_t vaultId, const std::string& path);
    // Every file that waits gets its full time again (a deleted vault that is restored).
    static void restartWait(uint32_t vaultId);
    // Before this server's copy of another server's vault becomes its own (a switch, a take over, a detach): the time that
    // server had set is the vault's from now on, and every file that waits gets it in full.
    static void takeCharge(pqxx::work& txn, uint32_t vaultId);
    // Ends the wait of these; the ones that still waited.
    static std::vector<uint32_t> empty(const std::vector<uint32_t>& ids, Why why);
    static std::vector<uint32_t> empty(pqxx::work& txn, const std::vector<uint32_t>& ids, Why why);

    // What the file `fileId` holds now, as a row of its own (content_of), before its rows say what it holds next. `sealed`:
    // how the held content is sealed, when that isn't what the file's row says.
    struct Content {
        uint32_t file_id{};
        std::optional<uint32_t> user{};
        std::optional<int64_t> blob_id{};       // nullopt: only the bucket has it
        std::string_view cause{"replaced"};     // replaced | sync
        bool by_program{};
        std::optional<std::pair<std::string, unsigned int>> sealed{};
    };
    static uint32_t addContent(pqxx::work& txn, const Content& content);   // the row's id
    // What the object of this file in a bucket is the only copy of, as nothing has fetched it yet.
    [[nodiscard]] static std::vector<Row> contentInBucketOnly(uint32_t vaultId, const vh::crypto::id::ObjectUid& fileUid);
    // Replaced content whose time is over and that is off this disk is gone: no bucket has anything to delete for it.
    static void finishContent(uint32_t vaultId);

    // The content this server holds of rows: taken off them, and returned for recovery::store::removeBlobs.
    static std::vector<int64_t> releaseBlobs(const std::vector<uint32_t>& ids);
    // The content of the file `f`, on the newest trash row of its uid, or on this row.
    static void noteContent(pqxx::work& txn, uint32_t vaultId, const vh::fs::model::File& f, int64_t blobId);
    static bool setContent(pqxx::work& txn, uint32_t id, int64_t blobId, const std::string& iv, unsigned int keyVersion);

    // Its bucket let it go by somebody else's hand: from now on it waits on this server only, as what sync took away. False
    // when this server holds nothing of it, or it doesn't wait.
    static bool keepHere(uint32_t id);
    // Whether a live file of the vault has this uid (another writer, or a restore, brought it back).
    [[nodiscard]] static bool isLive(uint32_t vaultId, const vh::crypto::id::ObjectUid& uid);

    // A file back in its folder: its entry under its old uid, and its row ends, in the caller's transaction (which makes
    // it a restore in the replication log). nullopt: it doesn't wait any more, or the name is taken.
    struct Place {
        unsigned int parent_id{};
        std::string name, path, base32_alias;
        uint64_t inode{};
        std::string encryption_iv;          // of the content that is there now, which may be sealed again
        unsigned int key_version{};
        std::optional<std::string> content_hash;
        unsigned int user_id{};             // who restores it
        std::shared_ptr<const vh::vault::facts::Facts> facts{};   // when it is sealed again
    };
    [[nodiscard]] static std::optional<unsigned int> bringBack(pqxx::work& txn, const vh::fs::model::file::Trashed& row,
                                                               const Place& place);
    // Replaced content that is the file's again: its row ends. False: it had ended already.
    static bool finishRestored(uint32_t id);

    // What waits with content here, of one vault or of all, the longest waiting first.
    struct Held {
        uint32_t id{}, vault_id{};
        int64_t blob_id{};
        std::string storage_name, alias;    // the content's file, and its vault's (recovery::store::blobPath)
        uint64_t bytes{};                   // of the content here, sealed
        bool shared{false};                 // a snapshot or an earlier version keeps that content too
        bool in_sync_window{false};         // sync took the file away or put another in its place within trash::kSyncWindow
        // Kept until somebody decides about a change made outside Vaulthalla (sync/Outside.hpp): the event, and whether it is
        // only a version between the last one from here and what is there now.
        std::optional<uint64_t> outside{};
        bool in_between{false};
        bool decided{false};                // it was kept for such a decision, and that was made
        std::string role;                   // of a linked server's vault held here: mirror | orphaned. Else ""
    };
    [[nodiscard]] static std::vector<Held> heldHere(std::optional<uint32_t> vaultId);
    // A snapshot or an earlier version keeps this generation: the trash takes no room of its own for it.
    [[nodiscard]] static bool keptByVersion(uint32_t vaultId, const std::string& iv, unsigned int keyVersion);

    struct Usage {
        uint64_t files{}, bytes{};          // what waits
        uint64_t here_bytes{};              // of its content on this disk that nothing else keeps, sealed
    };
    [[nodiscard]] static Usage usage(uint32_t vaultId);
    // What left the trash early for the disk (Why::Disk) since then, in all vaults.
    [[nodiscard]] static Usage emptiedForDisk(std::chrono::seconds within);
    // here_bytes alone, of one vault or of all.
    [[nodiscard]] static uint64_t hereBytes(std::optional<uint32_t> vaultId);
    // The same without what no limit counts: what sync took away within trash::kSyncWindow, and what waits for a decision.
    // `withDecided`: also what was kept for a decision that was made since. It goes before the rest.
    [[nodiscard]] static uint64_t countedBytes(std::optional<uint32_t> vaultId, bool withDecided = true);
    // What waits for a decision about a change made outside Vaulthalla (sync/Outside.hpp): the rows of one vault, and what
    // their content takes here, in one vault or in all.
    [[nodiscard]] static std::unordered_set<uint32_t> undecided(uint32_t vaultId);
    // The rows of one vault that wait trash::kSyncWindow at least, whatever the vault's own time is.
    [[nodiscard]] static std::unordered_set<uint32_t> inSyncWindow(uint32_t vaultId);
    [[nodiscard]] static uint64_t undecidedBytes(std::optional<uint32_t> vaultId);

    // What a time of `keepSeconds` would end now, in one vault.
    [[nodiscard]] static Usage olderThan(uint32_t vaultId, int64_t keepSeconds);
    // The live files at or below these paths, and those of them with more than `above` bytes, the largest first.
    struct Files {
        uint64_t files{}, bytes{};
        std::vector<uint32_t> large;        // at most 100
        uint64_t larger{};                  // how many there are
    };
    [[nodiscard]] static Files filesAt(uint32_t vaultId, const std::vector<std::string>& paths, uint64_t above);

    // Where objects lie under their files' names: a file that was deleted before its upload was in the index (a pass records
    // what it sent when it ends) has the object the index names now. Without it the object would be somebody else's.
    static void noteObject(uint32_t vaultId, const std::string& objectUid, const std::string& path);

    // The names of accounts that trashed files; accounts that are gone aren't in it.
    [[nodiscard]] static std::map<uint32_t, std::string> accountNames(const std::vector<uint32_t>& ids);

    // A vault's own settings (vault_recovery_policy).
    struct Setting {
        std::optional<int64_t> keep_seconds;
        std::optional<uint64_t> max_bytes;
        bool operator==(const Setting&) const = default;
    };
    [[nodiscard]] static Setting setting(uint32_t vaultId);
    static void setSetting(uint32_t vaultId, const Setting& setting, std::optional<uint32_t> by);
};

}
