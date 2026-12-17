#pragma once

#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <vector>

// Which entries of a vault directory a caller may see: deny means hidden (#170). An entry the caller cannot Lookup is
// left out of a listing, and out of the folder totals shown next to it. One rule for every surface that lists a
// directory (FUSE readdir, ws fs.dir.list / fs.list, `vh fs ls`), decided by the filesystem evaluator
// (rbac::resolver::Vault::has, FilesystemAction::Lookup) over the cached entries, without database round trips
// except a subtree listing when totals have to be recounted (#255).
//
// Not for the mount root (no vault): FUSE lists vault roots by its own rule (fuse/Resolver.cpp).
namespace vh::rbac::fs::visibility {

using EntryPtr = std::shared_ptr<vh::fs::model::Entry>;

// Whether `user` may Lookup `entry`. Hidden is an answer here, not a refused request: denials are not logged.
[[nodiscard]] bool canLookup(const std::shared_ptr<rbac::identities::User>& user, const EntryPtr& entry);

// Whether `user` can see every entry in `directory`'s subtree, so a listing and the stored totals need no filtering.
// True for a super admin and the vault's owner (FUSE readdir's long-standing rule), and when no override of the
// user's can reach the subtree and the base permissions show both files and folders there.
[[nodiscard]] bool seesWholeSubtree(const std::shared_ptr<rbac::identities::User>& user, const EntryPtr& directory);

// Whether any path override the evaluator reads for `user` on vault `vaultId` (its own vault role, its groups' vault
// roles, the global policy in the vault's scope) may match `vaultPath` or anything below it. False also wherever no
// override applies at all (a super admin outside a mirrored vault; a mirrored vault, whose grant and borrowed account
// roles carry none): every entry in that subtree is then judged by the base permissions of its kind alone. An unknown
// vault or owner answers true (the per-entry path, which denies what it cannot resolve).
[[nodiscard]] bool overridesMayReach(const std::shared_ptr<rbac::identities::User>& user, uint32_t vaultId,
                                     const std::filesystem::path& vaultPath);

// Hidden equals missing (#170): the entry at `vaultPath` (vault-relative) in vault `vaultId` as `user` may know it,
// null when nothing is there or `user` cannot Lookup what is. The vault root is always there. Unlike canLookup, a
// refusal the resolver throws (an opaque vault's) propagates: callers answer requests with it.
[[nodiscard]] EntryPtr visibleEntry(const std::shared_ptr<rbac::identities::User>& user, uint32_t vaultId,
                                    const std::filesystem::path& vaultPath);

// The one ancestor rule for a path that holds nothing `user` may see (nothing there, or an entry it cannot Lookup):
// may it be told so? True when it may List the nearest ancestor that exists and that it can see (the vault root at
// the latest), where a listing would show the name absent anyway; the answer is then "not found", otherwise the
// refusal an entry it may see but not use gets. vl-rbac's tree::mayKnowAbsent over the cache, with the server's way of
// seeing (Seeing::EntryAlone: an entry is seen by its own Lookup, inside a hidden folder too). ops::fs, the HTTP lanes
// and the AI file tools all answer by it.
[[nodiscard]] bool mayKnowAbsent(const std::shared_ptr<rbac::identities::User>& user, uint32_t vaultId,
                                 const std::filesystem::path& vaultPath);

// `children` (the entries directly in `directory`) without the ones `user` cannot Lookup, order kept.
[[nodiscard]] std::vector<EntryPtr> visibleChildren(const std::shared_ptr<rbac::identities::User>& user,
                                                    const EntryPtr& directory, std::vector<EntryPtr> children);

// A folder's subtree totals as `user` sees them: what a walk down through visible folders would find.
struct Totals {
    std::uintmax_t size_bytes{0};
    unsigned int file_count{0};          // files and symlinks
    unsigned int subdirectory_count{0};

    bool operator==(const Totals&) const = default;
};

// nullopt when the stored totals already are what `user` sees (seesWholeSubtree); otherwise recounted over the
// visible part of the subtree (one cached subtree listing).
[[nodiscard]] std::optional<Totals> visibleTotals(const std::shared_ptr<rbac::identities::User>& user,
                                                  const EntryPtr& directory);

}
