#pragma once

#include "db/query/fs/Trash.hpp"
#include "fs/Fwd.hpp"
#include "recovery/Store.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <string>
#include <vector>

// The end of a file's wait in the trash.
namespace vh::trash {

// A disk with less than this free, or less than a twentieth of it, is low: the trash makes room before anybody has to ask.
inline constexpr uintmax_t kLowDisk = 10ULL << 30;

// Ends what has waited the vault's time, and what neither this server nor a bucket holds (rows from before migration 209).
// The content this server holds of everything that has ended goes; the buckets' part is the sync passes'. On a low disk
// more goes (makeRoomOnDisk).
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

// Before the file is sent to a bucket: content in the trash that is only in the object it takes the place of comes to this
// server first. That is what the file itself held before (its object was never fetched), and where objects lie under their
// files' names, what another file of its name left there. Throws what a read throws (archived, over the budget, no room): the
// upload waits then, and says why.
void keepBeforeOverwrite(const storage::CloudEngine& engine, const storage::Remote& remote, const fs::model::File& file);

// Room on the engine's disk, or in its quota: frees what the trash keeps until `needed` bytes are free, but only when that
// is enough for them. First the copies here of what a bucket holds readable and proven (those files still wait), then the
// longest waiting files, none before kFloor. Returns what is free then.
uintmax_t makeRoom(const storage::Engine& engine, uintmax_t needed);
// How much makeRoom could free, without doing it: for plans and reports.
[[nodiscard]] uintmax_t roomFor(const storage::Engine& engine, uintmax_t needed);
// The same for the disk alone, whatever the vault's quota: before bytes are written that no quota was asked for.
void makeRoomOnDisk(const storage::Engine& engine, uintmax_t needed) noexcept;

}
