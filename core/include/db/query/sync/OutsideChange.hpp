#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "vault/model/RemoteRef.hpp"

#include <pqxx/transaction>

#include <chrono>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace vh::db::query::sync {

// What somebody changed in a bucket without Vaulthalla, until a person has decided about it (migration 214;
// .claude/context/outside-changes.md). Trusted primitives: ops::outside checks and audits, sync::outside decides what is kept.
class OutsideChange {
public:
    enum class What { Changed, Deleted, Both };
    enum class Lost { NotHere, NotFetched, LetGo };
    enum class Decision { Keep, Mine, Theirs, Time };
    [[nodiscard]] static std::string_view code(What what);
    [[nodiscard]] static std::string_view code(Lost lost);
    [[nodiscard]] static std::string_view code(Decision decision);

    struct Version {
        uint64_t bytes{};
        std::time_t at{};
    };

    // ---- recording ----
    // The event a change found now belongs to: the bucket's open one that had a change within the last hour, or a new one.
    // An event takes in no more than a day.
    [[nodiscard]] static uint64_t eventFor(::vh::vault::model::RemoteRef remote, const std::string& remoteName, uint64_t vaultFiles,
                                           uint64_t expected);

    struct Note {
        uint64_t event_id{};
        uint32_t vault_id{};
        std::optional<::vh::crypto::id::ObjectUid> file_uid{};
        std::string path{};
        What what{What::Changed};
        bool server_won{};
        bool mine_is_theirs{};                   // what the bucket replaced now came from it with the change before
        std::optional<Version> mine{}, theirs{};
        std::string theirs_etag{};
        std::optional<uint32_t> kept{};          // the trash row that has what was replaced, or the bucket's version (server_won)
        std::optional<Lost> lost{};              // without one: why
    };
    // The file's open change, or a new one. Its trash row waits for the decision from here on.
    static uint64_t record(pqxx::work& txn, const Note& note);
    static void notFetched(uint64_t changeId);
    // The generation the bucket's version has here now, and its size (a listing may know only that of the sealed object).
    static void followed(uint32_t vaultId, const ::vh::crypto::id::ObjectUid& fileUid, const std::string& source, uint64_t bytes);
    // A trash row that holds what the file with this uid was changed to in the bucket, without its content: whoever has the
    // object fetches it (CloudEngine::fetchTrashed).
    [[nodiscard]] static uint32_t addTheirs(pqxx::work& txn, uint32_t fileId, const Version& theirs, const std::string& etag,
                                            const std::string& iv, unsigned int keyVersion);

    // ---- what is open ----
    struct Event {
        uint64_t id{};
        uint32_t vault_id{};
        std::optional<uint32_t> remote_id{};
        std::string remote_name{};
        std::time_t started_at{}, last_at{};
        uint64_t vault_files{}, expected{};
        uint64_t files{};                        // everything in it, decided or not
        uint64_t open{};
        uint64_t kept_files{}, kept_bytes{};     // of the open ones: what this server's disk holds for them, sealed
        std::optional<std::time_t> ends_at{}, ends_since{}, held_at{};
        int told{};
        uint64_t let_go{};                       // open ones whose kept version had to go, as the room was needed

        // More than a tenth of the vault, and at least 20 files.
        [[nodiscard]] bool large() const {
            const auto n = files > expected ? files : expected;
            return n >= 20 && n * 10 > vault_files;
        }
    };
    // The oldest first; of one vault, or of all. Only of vaults somebody can decide about: not deleted, with a bucket, and this
    // server's own.
    [[nodiscard]] static std::vector<Event> openEvents(std::optional<uint32_t> vaultId = std::nullopt);
    [[nodiscard]] static std::optional<Event> event(uint64_t id);
    [[nodiscard]] static bool anyOpen();
    // The vaults with at least so many events in the last so many days, decided or not, and how many.
    [[nodiscard]] static std::vector<std::pair<uint32_t, uint64_t>> often(uint64_t atLeast, int days);

    struct Row {
        uint64_t id{}, event_id{};
        uint32_t vault_id{};
        std::optional<::vh::crypto::id::ObjectUid> file_uid{};
        std::string path{};
        What what{};
        bool server_won{};
        std::optional<Version> mine{}, theirs{};
        std::string theirs_etag{}, theirs_source{};
        std::optional<uint32_t> mine_kept{}, theirs_kept{};
        std::optional<Lost> lost{};
        uint64_t kept_bytes{};
        uint32_t in_between{};
        std::time_t changed_at{};
        std::optional<Decision> decision{};
    };
    [[nodiscard]] static std::vector<Row> openChanges(uint64_t eventId);     // by path
    [[nodiscard]] static std::optional<Row> change(uint64_t id);             // as it is
    // The open change of a file, wherever it is now, or of a name whose file is gone.
    [[nodiscard]] static std::optional<Row> openOf(uint32_t vaultId, const std::optional<::vh::crypto::id::ObjectUid>& fileUid,
                                                   const std::string& path);

    // ---- deciding ----
    // False: it was decided before. What is kept of it isn't held back any more, and waits in the trash from now on.
    static bool decide(uint64_t changeId, Decision decision, std::optional<uint32_t> by);
    static void hold(uint64_t eventId, uint32_t by);

    // ---- upkeep (sync::outside::settle) ----
    // Changes whose kept version was restored or deleted by somebody in the trash are decided by that; what the server had to
    // let go of is noted; what is past its end, whose vault nobody here can decide about any more, or has kept nothing for a week, is over; events without open changes close.
    static void reconcile();
    // The versions in between of an event (since somebody asked to hold it, if so) are kept for the decision no longer, but for
    // sync's own window (trash::kSyncWindow) from now on. False: there are none.
    static bool letInBetweenGo(uint64_t eventId);
    static void setEnd(uint64_t eventId, std::optional<std::chrono::seconds> fromNow);
    static void setTold(uint64_t eventId, int told);

    // In a query on files_trashed t: it is kept for a decision nobody has made yet.
    static constexpr std::string_view kUndecided =
        "EXISTS (SELECT 1 FROM outside_change oc JOIN outside_event oe ON oe.id = oc.event_id WHERE oc.id = t.outside "
        "  AND oc.decided_at IS NULL AND (oe.ends_at IS NULL OR oe.ends_at > CURRENT_TIMESTAMP))";
};

}
