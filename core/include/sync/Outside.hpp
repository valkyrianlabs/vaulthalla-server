#pragma once

#include "db/query/sync/OutsideChange.hpp"
#include "storage/Fwd.hpp"
#include "sync/BucketChange.hpp"

#include <pqxx/transaction>

#include <chrono>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>

// Smart versioning (design: .claude/context/outside-changes.md). A vault that decides by time alone (conflict setting auto)
// and keeps no versions keeps the previous file when something changes in its bucket that Vaulthalla didn't do, until
// somebody decides which one stays, or the room is needed.
//
// The content itself waits in the trash (trash/Hold.hpp), which every replacement and removal caused by a bucket goes through:
// secured before the file changes, in the store before the transaction, in the same transaction as the change. What this adds is
// the change it belongs to, which holds it back from the trash's time and size limits.
namespace vh::sync::outside {

using Changes = db::query::sync::OutsideChange;

// How long what doesn't fit into the limit stays, counted from the event's last change.
inline constexpr std::chrono::hours kEndsAfter{24};

// config.yaml vaults.smart_versioning.limit_gb, of the whole server. 0: this server keeps nothing for it.
[[nodiscard]] uint64_t limitBytes();
// Whether outside changes of this vault are kept for a decision.
[[nodiscard]] bool keeps(const storage::CloudEngine& engine);

// While it lives, what this thread puts into the trash because of `change` is kept for that change (sync::bucket_change::follow).
class Recording {
public:
    Recording(const storage::CloudEngine& engine, const bucket_change::Change& change);
    ~Recording();
    Recording(const Recording&) = delete;
    Recording& operator=(const Recording&) = delete;

    // For the trash, in the transaction that takes the previous file away or puts another content in its place.
    static void kept(pqxx::work& txn, uint32_t trashId);
    static void unchanged() noexcept;   // the new content is the one the file had: nothing to decide about

    // It was followed: `now` is the file as it is, if there is one. Records what had nothing here to keep.
    void followed(const std::shared_ptr<fs::model::File>& now);

private:
    const storage::CloudEngine& engine_;
    const bucket_change::Change& change_;
    Recording* outer_{};
    Changes::Note note_{};
    bool active_{}, recorded_{}, unchanged_{};
};

// Whether the file has what the bucket had last, so that nothing was made here since that would be lost.
[[nodiscard]] bool holdsTheirs(const Changes::Row& change, const fs::model::File& file, const storage::Remote* remote);

// Before this server's later version of a file goes over the bucket's: that one is fetched and kept, if there is room for it
// and the budgets allow it. Else it is listed. Throws what a connection throws: the upload waits then.
void keepTheirs(const storage::CloudEngine& engine, const bucket_change::Change& change);

// After a pass, and every half minute: what somebody did in the trash itself is taken over, what doesn't fit gets an end, and
// what is past it is over.
void settle();
// settle(), and the notices to the operator: at once, at half the time and an hour before the end.
void tick() noexcept;

// What a large event, or one with an end, says to people, without any file's name. `now` for the time left.
[[nodiscard]] std::string describe(const Changes::Event& event, const std::string& vaultName, std::time_t now);
// The events somebody has to hear of: large ones, those with an end, and those whose versions had to go for lack of room.
[[nodiscard]] std::vector<Changes::Event> pressing();

}
