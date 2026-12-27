#pragma once

#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

// A file back out of the trash.
namespace vh::trash {

// Where a trashed file's content can come from now, by what the database and this disk say. No request.
struct Source {
    bool here{false};                     // on this server: a restore costs nothing
    const storage::Remote* bucket{};      // else the one to read it from
    std::string archived{};               // the storage class it is archived in there, which has to be restored first
    bool stays_in_bucket{false};          // it comes back as a file whose content is only in the bucket: others there are
                                          // too, or it is archived (nothing downloads it until a person has it restored)
    [[nodiscard]] bool any() const { return here || bucket; }
};
[[nodiscard]] Source sourceOf(const storage::Engine& engine, const fs::model::file::Trashed& file);

// Who holds the content of these, by their ids: this server, and how many of the vault's buckets, by what their indexes say.
// For many files at once; sourceOf says how one comes back.
struct Whereabouts {
    bool here{false};
    unsigned int buckets{};
    uint64_t bucket_bytes{};              // what they take there, in all of them
    std::string bucket{};                 // one of them
    [[nodiscard]] bool any() const { return here || buckets; }
};
[[nodiscard]] std::unordered_map<uint32_t, Whereabouts> whereabouts(
    const storage::Engine& engine, const std::vector<std::shared_ptr<fs::model::file::Trashed>>& files);

struct Restored {
    uint32_t id{};                        // the file's entry
    std::filesystem::path path{};         // where it is now: beside the file that has its name, when one does
    bool renamed{false};
    bool only_in_bucket{false};
    std::string archived{};               // and archived there, in this storage class
    bool in_place{false};                 // the file it was the content of has it again
};

// Puts the file back where it was, in its folders (made again if they are gone), as the file it was: its object in the
// buckets is named again and nothing is sent. Content that has to come from a bucket is fetched first (metered; it throws
// what a read throws). The name is in use: "name (restored).ext". Throws ops::Conflict when the file doesn't wait any more or
// something that isn't a folder is in the way, ops::Refused "trash_content_gone" when nobody holds its content.
//
// Content that was replaced (content_of) comes back as a file of its own, beside the one that has its name.
[[nodiscard]] Restored restore(const std::shared_ptr<storage::Engine>& engine, const fs::model::file::Trashed& file,
                               const std::shared_ptr<rbac::identities::User>& user);

// The file whose content this was, where it is now; null when it is gone, or for a trashed file.
[[nodiscard]] std::shared_ptr<fs::model::File> fileOf(const fs::model::file::Trashed& content);
// Replaced content back into that file. What the file holds now goes to the trash instead (or stays as a version). Throws like
// restore, ops::Conflict when somebody has changed the file meanwhile or it is open, and ops::Refused "not_kept" when what the
// file holds now would be lost: it is larger than the trash may be, or the vault has no trash any more.
[[nodiscard]] Restored putBack(const std::shared_ptr<storage::Engine>& engine, const fs::model::file::Trashed& content,
                               const fs::model::File& into, const std::shared_ptr<rbac::identities::User>& user);

}
