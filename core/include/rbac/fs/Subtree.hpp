#pragma once

#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "rbac/Fwd.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>

// Path rules (permission overrides on globs) hold for what a folder carries. A folder is deleted, moved or renamed
// with everything in it, and rules are by path: a delete checked on the folder alone took what a deny rule protects
// below it, and a rename took `/a/secret/**` out from under the rule that hid it. These are the checks on every entry
// below a folder (and, for a move, on the entry itself at its new path). The decision for each entry is the
// evaluator's, asked through a Judge; nothing here decides anything itself.
//
// Cost: a vault without path rules is the common case. Where no rule a judge reads may reach the subtree, every entry
// in it of one kind gets the same answer, so one probe per kind answers for all of them and nothing is listed. A walk
// is one cached subtree listing (fs::cache::Registry::listDir) and in-memory decisions: never a query per entry.
//
// Users: ops::fs::remove, move and rename (every surface on top of them: ws fs.*, `vh fs rm|mv`, AI agents through
// vh_run, a linked server's submitted change) and FUSE rename (fuse/Bridge.cpp). Daemon-internal callers (sync, the
// manifest applier, restore, remote detach) are not users and never ask.
namespace vh::rbac::fs::subtree {

using Action = permission::vault::FilesystemAction;
using EntryPtr = std::shared_ptr<vh::fs::model::Entry>;

// Who decides, on one vault.
struct Judge {
    // May the caller do `action` at `vaultPath` (vault-relative)? With `exists`, judged as an existing entry of that
    // kind there (also where an entry would be once moved); without, as what the action creates there. A "no" is an
    // answer, not a refused request: denials are not logged.
    std::function<bool(Action, const std::filesystem::path& vaultPath, bool exists, bool isDirectory)> allows;
    // Whether a path rule this judge reads may match `vaultPath` or anything below it.
    std::function<bool(const std::filesystem::path& vaultPath)> rulesMayReach;
};

// An account, through the daemon's resolver (rbac::resolver::Vault::has; visibility::overridesMayReach).
[[nodiscard]] Judge forAccount(const std::shared_ptr<rbac::identities::User>& user, uint32_t vaultId);

// Every entry below `folder` (not the folder itself) passes `action`, and Lookup, at its own path: deleting a folder
// needs Delete on everything in it, moving or renaming one the same Move or Rename. True for anything but a folder.
[[nodiscard]] bool allBelowAllow(const Judge& judge, const EntryPtr& folder, Action action);

// Whether allBelowAllow answers for `folder` without listing it: no rule the judge reads reaches it, and an entry of
// either kind there passes `action` and Lookup. Then nothing added to the folder meanwhile can change the answer, so
// the change needs no lock held for it. True for anything but a folder.
[[nodiscard]] bool settledByKind(const Judge& judge, const EntryPtr& folder, Action action);

// A move or rename opens nothing: for `entry` and everything below it, no reading action (List, Preview, Read,
// Lookup, as they apply to the kind) the judge refuses at its path now is allowed at the path it would have once
// `entry` sits at `to` (vault-relative). Copying needs Read at the source already, so only these.
[[nodiscard]] bool opensNothing(const Judge& judge, const EntryPtr& entry, const std::filesystem::path& to);

// Every entry below `folder` may be created where it would be once `folder` sits at `to` (vault-relative): Touch for
// a folder, Write for a file or symlink (placement::createAction; #256). True for anything but a folder.
[[nodiscard]] bool allBelowPlaceable(const Judge& judge, const EntryPtr& folder, const std::filesystem::path& to);

// How many subtree listings the checks above made in this process: tests prove a vault without path rules is never
// walked.
[[nodiscard]] uint64_t walksForTesting() noexcept;

}
