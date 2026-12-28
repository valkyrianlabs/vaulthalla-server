#pragma once

#include "vault/model/RemoteRef.hpp"

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace vh::db::query::sync {

using RemoteRef = ::vh::vault::model::RemoteRef;

// What the rule for bucket vaults remembers of one bucket (migration 211; .claude/context/bucket-rule.md).
class BucketRule {
public:
    // ---- this server's own uploads (sync_sent), by object key as the vault names it ("/folder/file") ----
    struct Sent {
        std::string content_hash;   // or kPublished, kRemoved
        std::string etag;   // unquoted; empty: not known (the upload was cut off before all of it was read)
    };
    // Before the upload: what is about to be there, and the ETag it will have when that is known already.
    static void sending(RemoteRef remote, const std::string& key, const std::string& contentHash, const std::string& etag);
    static void knowEtag(RemoteRef remote, const std::string& key, const std::string& contentHash, const std::string& etag);
    // Everything sent within kRememberSent, however it ended: an upload that was given up can still arrive.
    static constexpr int kRememberSentDays = 7;
    [[nodiscard]] static std::unordered_map<std::string, std::vector<Sent>> sent(RemoteRef remote);
    // The bucket's own index is newer than this database, which was restored: `etags` are what this server put there later,
    // `gone` the names it deleted later.
    static constexpr std::string_view kPublished = "vh-published", kRemoved = "vh-removed";
    static void published(RemoteRef remote, const std::vector<std::pair<std::string, std::string>>& etags,
                          const std::vector<std::string>& gone);

    // ---- objects under a file's former name (sync_left): their ETag, empty when not known. A baseline whose object_key
    // changes puts them there (Conflict.cpp, upsertBaselineTxn).
    [[nodiscard]] static std::unordered_map<std::string, std::string> left(RemoteRef remote);

    // What the vault has now.
    struct Files {
        uint64_t files{}, bytes{};
    };
    [[nodiscard]] static Files filesOf(uint32_t vaultId);

    // What was on its way or left behind too long ago to matter.
    static void forgetOld(RemoteRef remote);

    // ---- objects that aren't taken over (sync_not_taken) ----
    enum class Why { Archived, NoSpace, Budget, Name };
    [[nodiscard]] static std::string_view code(Why why);
    struct NotTaken {
        std::string key;
        std::string why;   // code()
        uint64_t bytes{};
        std::time_t since{};
    };
    struct Left {
        std::string key;
        Why why{};
        uint64_t bytes{};
    };
    // Every one there is now; those that were there before keep their `since`.
    // `listed`: the pass listed the bucket. Without that a pass can't know of names no file can have, which the index leaves out.
    static void setNotTaken(RemoteRef remote, const std::vector<Left>& all, bool listed = true);
    struct NotTakenPage {
        uint64_t total{}, bytes{};
        std::vector<NotTaken> first;   // the longest waiting first
    };
    [[nodiscard]] static NotTakenPage notTaken(RemoteRef remote, uint64_t limit, uint64_t offset = 0);

    // ---- the bucket itself (vault_remote) ----
    struct Bucket {
        std::optional<std::time_t> listed_at, stopped_at;
        struct Unsent {
            uint64_t files{}, bytes{};
            std::time_t at{};
        };
        std::optional<Unsent> unsent;
        std::optional<std::time_t> joined_at;   // another server joined the vault (joinedVaults)
    };
    [[nodiscard]] static Bucket bucket(RemoteRef remote);
    static void listed(RemoteRef remote);
    // It isn't the bucket the vault knew. True: it wasn't stopped already.
    static bool stop(RemoteRef remote);
    // Everything here goes up again, as to a bucket that never had anything: nothing is remembered of it. Of an encrypted one what
    // each object was, so those that are there all the same aren't sent again, and where its chain of roots was, as another server
    // of the vault refuses one that begins anew. False: not stopped.
    static bool startOver(RemoteRef remote);
    // The first pass of an upgraded mirror that sends files of its own (rsync.tell_unsent, which ends).
    static void tellUnsent(RemoteRef remote, uint64_t files, uint64_t bytes);

    struct Finding {
        uint32_t vault_id{};
        uint64_t files{}, bytes{};
    };
    [[nodiscard]] static std::vector<uint32_t> stoppedVaults();
    // Within the last week, by vault.
    [[nodiscard]] static std::vector<Finding> toldUnsent();
    // Vaults another server joined within the last week (vh vault join): what it changes and deletes happens here, too.
    [[nodiscard]] static std::vector<uint32_t> joinedVaults();
    // Vaults whose last complete pass left files unsent because of a rule, and how many (sync_event.bucket_held).
    [[nodiscard]] static std::vector<Finding> held();
};

}
