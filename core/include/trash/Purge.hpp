#pragma once

#include "db/query/fs/Trash.hpp"
#include "fs/Fwd.hpp"
#include "recovery/Store.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

// The end of a file's wait in the trash.
namespace vh::trash {

// Ends what has waited the vault's time, and what nobody holds: content that is gone from this disk (rows of releases before
// migration 209, or a lost file), in a vault with buckets only once every one of them has said that it hasn't got it either.
// The content this server holds of everything that has ended goes; the buckets' part is the sync passes'. Then the trash is
// brought within its limits (trash/Room.hpp).
void expire(const storage::Engine& engine);

// Ends these at once. The ones that still waited.
std::vector<uint32_t> empty(const storage::Engine& engine, const std::vector<uint32_t>& ids,
                            db::query::fs::Trash::Why why);

// The content this server holds of trash rows: off the rows and, unless something else keeps it, off the disk.
void freeContent(const recovery::store::VaultRef& vault, const std::vector<uint32_t>& ids) noexcept;

// Whether the object `indexed` (an index row) is the trashed file's. Under opaque_v1 an object belongs to one file for
// good. Where objects lie under their files' names, the name can be in use again: then it is the trashed file's only while
// it is the very object the bucket had when the file was deleted.
[[nodiscard]] bool isObjectOf(const storage::CloudEngine& engine, const fs::model::file::Trashed& file,
                              const fs::model::File& indexed);

// Whether a pass has to delete the file's object in this bucket. No, when it isn't there any more, or when what is there
// is another file's: one live at that name, one trashed after it (whose own end deletes it), or one that somebody else put
// there. Where objects lie under their files' names the bucket is asked (one HEAD): the index can be older than that.
// Throws when the bucket doesn't say.
[[nodiscard]] bool hasObjectToDelete(const storage::CloudEngine& engine, const storage::Remote& remote,
                                     const fs::model::file::Trashed& file, const std::string& key);

// Before that object is deleted: content that still waits in the trash and is only in it (what the file held before it was
// replaced, for one) comes to this server first. False: that can't be done now, so the object stays, and a later pass asks
// again; once that content has left the trash too, nothing is in the way.
[[nodiscard]] bool keepBeforeDelete(const storage::CloudEngine& engine, const storage::Remote& remote,
                                    const fs::model::file::Trashed& file, const std::string& key);

// Before the file is sent to a bucket: content in the trash that is only in the object it takes the place of comes to this
// server first. That is what the file itself held before (its object was never fetched), and where objects lie under their
// files' names, what another file of its name left there. Throws what a read throws (archived, over the budget, no room): the
// upload waits then, and says why.
void keepBeforeOverwrite(const storage::CloudEngine& engine, const storage::Remote& remote, const fs::model::File& file);

// Of these, by their ids, the ones whose very content a bucket holds, checked against its checksum when it was sent, and
// gives back at once.
[[nodiscard]] std::unordered_set<uint32_t> provenInBucket(const storage::CloudEngine& engine,
                                                          const std::vector<db::query::fs::Trash::Row>& files);

}
