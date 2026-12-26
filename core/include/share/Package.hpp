#pragma once

#include "db/Fwd.hpp"
#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "share/Link.hpp"

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Packages (design/sharing/packages.md): files and folders of one vault, put together for one person, who gets them as
// one finished download. A feature of its own, not a kind of share link: a share_link row is only the key that opens
// one (token, expiry, sessions, email codes, counts) and grants no operation on the vault.
//
// What goes in is decided once, when the package is packed: the picks are walked, and every file and folder they come
// to is written down under its path in the download. What is put into a picked folder later isn't in the package until
// somebody packs it again. So the sender knows what they sent, and a download of days can go on where it broke off.
namespace vh::share {

inline constexpr std::size_t kMaxPackagePicks = 2000;
inline constexpr std::size_t kMaxPackageMembers = 50'000;  // what one ZIP takes (http/handler/Archive.hpp)
inline constexpr std::size_t kMaxPackageEmails = 50;
// How long a visitor who confirmed their address, or whose download runs, is remembered after the last sign of them.
inline constexpr std::time_t kPackageSessionSeconds = 7 * 24 * 3600;

enum class PackageState { Draft, Active, Paused, Expired, Ended };
[[nodiscard]] std::string to_string(PackageState state);

// An entry taken in or left out, with everything in it: the nearest pick on an entry's path decides (its own, else that
// of the closest folder above it). Same rule as web/src/features/packages/selection.ts.
struct PackagePick {
    uint32_t entry_id{};
    bool include{true};
};

// A pick as it was saved: the entry, unless it was deleted since, and the place it had.
struct SavedPick {
    std::optional<uint32_t> entry_id{};
    bool include{true};
    std::optional<uint32_t> folder_id{};
    std::string path{};  // in the vault
};

// A file or folder of the download.
struct PackageMember {
    std::optional<uint32_t> entry_id{};  // none once the entry was deleted
    bool directory{false};
    std::string path{};                  // inside the package: '/'-separated, relative
    std::time_t modified{};
    // Known once it was saved:
    std::string source{};                // where it lay in the vault when it was packed
    bool rewritten{false};               // its content was written since
};

struct Package {
    std::shared_ptr<Link> link;  // the key; its id is the package's, its name the package's
    std::string recipient, sender, message;
    std::vector<std::string> emails;
    // The linked server whose address its link has, by node id; none: this server's own.
    std::optional<std::string> front{};
    std::optional<uint32_t> packed_by;
    std::time_t packed_at{};
    std::optional<std::time_t> published_at, last_download_at;

    Package() = default;
    explicit Package(pqxx::row_ref row);

    [[nodiscard]] PackageState state(std::time_t now) const;
};

// What the picker needs of the vault to pack: entries as the packer sees them.
struct PackSource {
    using Entry = std::shared_ptr<fs::model::Entry>;

    std::function<Entry(uint32_t id)> entry;                    // null: not there, or not to be seen
    std::function<std::vector<Entry>(const Entry& dir)> children;  // what they can see of a folder
    std::function<bool(const Entry&)> maySend;                  // may they read it, and hand it out
};

// The picks as the files and folders of a download, folders before what is in them. Throws ops::Invalid (nothing picked,
// a pick that is gone, no file in it, too many) and ops::Denied (something in it they may not send).
[[nodiscard]] std::vector<PackageMember> pack(const std::vector<PackagePick>& picks, uint32_t vaultId, std::size_t maxMembers,
                                              const PackSource& source);

// Names for entries that share one folder without having lived in one: the first keeps its name, a later one that
// would be the same file on a disk that ignores case gets " (2)", " (3)", … before its extension.
[[nodiscard]] std::vector<std::string> uniqueNames(const std::vector<std::pair<std::string, bool>>& namesAndIsFolder);

// One thing at the top of the package, with everything in it.
struct PackageItem {
    std::string name;
    bool directory{false};
    uint64_t files{};
    uint64_t size_bytes{};
};

// What is served now: the members that are still there and that the packer may still read.
struct PackageContents {
    struct Member {
        std::string path;
        std::time_t modified{};
        std::shared_ptr<fs::model::File> file{};  // null for a folder
    };
    std::vector<Member> members;
    std::vector<std::string> missing{};  // paths of packed files that can't be sent any more
    // What became of the others since they were packed: written anew (the new content is sent), or somewhere else in the
    // vault now (sent as before).
    struct Moved {
        std::string path, to;
    };
    std::vector<std::string> changed{};
    std::vector<Moved> moved{};

    [[nodiscard]] std::vector<PackageItem> items() const;
    [[nodiscard]] uint64_t files() const;
    [[nodiscard]] uint64_t bytes() const;
    // The one file of a package that is nothing else: it is sent as it is, not as a ZIP of one.
    [[nodiscard]] const Member* single() const;
    // The name of the download.
    [[nodiscard]] std::string filename(std::string_view packageName) const;
};

}
