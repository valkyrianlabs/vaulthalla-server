#pragma once

#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <memory>
#include <string>

// The one place where something that was done in a bucket, and not by this server, changes a file here
// (.claude/context/bucket-rule.md): the passes of vaults whose objects have their files' names come through follow() for
// every file that is added, replaced or removed because of the bucket. Whoever has to act on such a change, before or after
// it, finds the previous file, what is there now and the event here.
namespace vh::sync::bucket_change {

// Everything one check of the bucket found that concerns files here: a pass is one event, however many files it changes.
struct Event {
    std::string id{};          // sync_event.run_uuid
    uint64_t changes{};        // files here that the bucket replaces or removes, or whose object this server overrules
    uint64_t vault_files{};    // before it

    [[nodiscard]] bool large() const { return changes >= 20 && changes * 10 > vault_files; }
};

struct Change {
    enum class What {
        Added,      // an object this server has no file for
        Replaced,   // another content under the file's name
        Removed,    // the file's object is gone
        Overruled   // another content under the file's name, and this server's goes over it (beforeOverwrite)
    };
    What what{};
    const storage::Remote& remote;
    std::string key;                               // the object, as the vault names it: "/folder/file"
    std::shared_ptr<fs::model::File> previous{};   // the file as the pass knew it; Added: none
    std::shared_ptr<fs::model::File> object{};     // what the index says is there; Removed: none
    bool changed_here{};                           // the file was changed here as well: the vault's conflict setting decided
    bool record_only{};                            // the content stays in the bucket (cache vaults)
    Event event{};
};

struct Result {
    enum class Outcome {
        Followed,
        PutBack,   // what is there can't be read as this vault's: the file here went up again instead
        Later      // one of the sides isn't what the pass knew any more: nothing was done, the next pass looks again
    };
    Outcome outcome{Outcome::Later};
    std::shared_ptr<fs::model::File> file{};       // as it is now; Removed: none
};

// Asks the bucket first, whatever the index says, and never acts on an answer that isn't one: a removal needs a 404.
// The previous file goes to the trash (trash::Hold, cause sync) and to the versions a vault keeps
// (recovery::local::versions::retain), and one that was saved again meanwhile stays. Throws what the transfer throws.
[[nodiscard]] Result follow(storage::CloudEngine& engine, const Change& change);

// On the uploading thread, before this server's version of a file is sent over somebody else's: the last moment at which that
// one can be fetched. The upload replaces only change.object's ETag. What it throws holds the upload back, as a failed upload does.
void beforeOverwrite(storage::CloudEngine& engine, const Change& change);

}
