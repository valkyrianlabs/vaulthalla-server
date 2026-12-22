#pragma once

#include "ops/Actor.hpp"
#include "fs/Filesystem.hpp"
#include "fs/Fwd.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// File operations as one account performs them on one vault: the operation layer every write surface is to share, so
// that a change submitted by a linked server and one made in the console run the same code (design/peers/mirror.md,
// "A change made on the mirror"). Each op does, inside it: the filesystem permission check, the space check where
// that operation has one, name-clash handling, the mutation through vh::fs::Filesystem, the `operations` record
// (move, rename, copy) and the audit event; then it asks the sync controller for an early pass.
//
// Paths are vault-relative ("/docs/a.txt"), as the ws fs.* commands name them. Refusals are ops::Error types: Denied
// (no permission, no actor), NotFound (no engine for the vault, a missing source or destination folder), Conflict
// (the name is taken), Invalid (into itself), ContentConflict below. Anything else is a fault.
//
// Hidden equals missing: an entry the caller may not Lookup is answered, code and text, like nothing at its path
// (check()). Path rules hold for what a folder carries: deleting, moving or renaming a folder needs that action, and
// Lookup, on every entry below it, a move or rename may not make readable at the new path what the caller may not
// read where it is, a rename within a folder needs Rename at the new path of each entry, and a copy may not make
// listable or readable what isn't where it is (vl-rbac's rbac/fs/tree/Rules.hpp, over rbac/fs/CacheTree.hpp). Such a
// refusal says the folder holds something the account may not change, never which entry.
//
// Every operation that changes the vault refuses first, after its permission check, for a vault held here as another
// server's copy that is not Live (vh::mirror::access::requireWritable: MirrorReadOnly, ws code "read_only" with its
// reason). On a Live mirror, mkdir, move, rename and remove are applied here at once as pending changes and submitted
// to the core (mirror::submit::Local, right after the gate's line); copy is submitted only (its new entries come back
// from the core). The person sees the change at once; the core executes it as that person, and the change is
// confirmed through the log, or reverted and kept (a conflict copy or a held change) when the core refuses.
//
// Callers today: the ws fs.* handlers (protocols/ws/handler/fs/Storage.cpp, Upload.cpp), `vh fs mkdir|mv|rm`
// (protocols/shell/commands/fs.cpp), the AI file tools (protocols/mcp/FileTools.cpp) and FUSE setattr. The HTTP
// lanes, text save, `vh fs put`, shares, the S3 gateway and the rest of FUSE still have their own paths to
// vh::fs::Filesystem (which refuses for such a vault too).
namespace vh::ops::fs {

// A change a linked server submitted for a vault this server is the core of (mirror::submit; design/peers/mirror.md
// "A change made on the mirror" step 4). While one is alive on this thread, the ops run as the person the mirror named
// (a remote account, which never authorizes on its own) and are authorized for vault `vault_id` by that linked server's
// vault role, the ceiling (rbac::resolver::PeerVault: the role's base permissions, no path overrides), and, for an
// account the core approved or revoked, that account's grant, not by the person's own RBAC. Both are asked for every
// entry a change touches (a folder's contents included, rbac/fs/tree/Rules.hpp), each read once per change. The audit
// event names the peer and the request. Other vaults resolve as always.
class PeerSubmission {
public:
    struct View {
        uint32_t peer_id{};
        uint32_t vault_id{};
        std::string request_id{};
        std::string peer_node{};
        uint32_t remote_account_id{};
        int64_t account_created{};
        bool linked_account{};
    };
    explicit PeerSubmission(View view);
    ~PeerSubmission();
    PeerSubmission(const PeerSubmission&) = delete;
    PeerSubmission& operator=(const PeerSubmission&) = delete;

    // This thread's submission, nullptr without one.
    [[nodiscard]] static const View* current() noexcept;

private:
    View view_;
    const View* outer_;
};

// A sealed commit was based on a generation the file no longer has (or the file is gone, or open through the mount).
// Nothing was written. ws code "conflict", like the name clash it is told apart from by type.
struct ContentConflict final : Conflict {
    using Conflict::Conflict;
};

// Whether `actor` may do `action` at `path`, telling a missing entry from a refusal without an existence oracle
// (design decision, wave 4; piece B's "changed meanwhile" needs it): Missing only for an action on an existing entry
// (not Write, Touch or Link, which create one) when nothing the actor may see is at `path` (nothing there, or an entry
// it cannot Lookup) and it may list the nearest folder it can see (it could see the name is not there anyway:
// rbac::fs::visibility::mayKnowAbsent, the HTTP lanes' rule too); Denied for a refusal, and for such a path under a
// folder the actor may not list. Every op below refuses the same way: NotFound for Missing (commitSealed's replacement:
// ContentConflict, the base is gone), Denied for Denied. NotFound (thrown) without an engine for the vault.
enum class Access { Allowed, Denied, Missing };
[[nodiscard]] Access check(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path,
                           vh::rbac::permission::vault::FilesystemAction action);

// fs.dir.create: Touch at `path`; Conflict when something is there, NotFound when its folder is missing. Audited
// fs.mkdir.
void mkdir(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path);

// fs.entry.move / fs.entry.rename: Move (or Rename), and Lookup, on the source and everything a folder carries; nothing
// the caller may not list, preview or read becomes so at the new path; within its folder, a rename needs Rename at the
// new path of each entry too (tree::mayRename); into another folder, what creating the entry (and everything a folder
// carries) there needs (#256). NotFound for a missing source or destination folder,
// Conflict for a taken destination (never replaced), Invalid for a folder into itself. Recorded in `operations`,
// audited fs.move / fs.rename.
void move(const Actor& actor, uint32_t vaultId, const std::filesystem::path& from, const std::filesystem::path& to,
          bool replaceSubmitted = false);
void rename(const Actor& actor, uint32_t vaultId, const std::filesystem::path& from, const std::filesystem::path& to,
            bool replaceSubmitted = false);

// fs.entry.copy: every copied entry passes Copy, Lookup (and Read for a file) on its source and Touch or Write at its
// new path, and the copy makes nothing listable or readable that isn't where it is (tree::mayCopy), all before anything
// is written (#167); the vault's quota is checked by vh::fs::Filesystem::copy. Recorded in
// `operations`, audited fs.copy.
void copy(const Actor& actor, uint32_t vaultId, const std::filesystem::path& from, const std::filesystem::path& to);

// Read-only authorization and planning for a same-folder copy. The copy still authorizes again when requested.
void checkDuplicate(const Actor& actor, uint32_t vaultId, const std::filesystem::path& from,
                    const std::filesystem::path& to);

// A folder found not empty by a removal that asked for an empty one (RemoveFolder::OnlyIfEmpty): nothing was removed.
// Only when the caller sees something in it; a folder holding only what it may not see is Denied.
struct NotEmpty final : Conflict {
    using Conflict::Conflict;
};

// What remove does with a folder that holds something: removes it with everything in it, or refuses (NotEmpty),
// decided under the lock the removal holds, against the folder as it finds it.
enum class RemoveFolder { WithContents, OnlyIfEmpty };

// fs.entry.delete: Delete at `path`, and Delete and Lookup on everything a folder holds. Files go to the trash (local
// versioning keeps their last generation), folders and symlinks are deleted (vh::fs::Filesystem::remove). Audited
// fs.delete.
void remove(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path,
            RemoveFolder folder = RemoveFolder::WithContents);

// The ws upload lane (fs.upload.*), whose bytes the session writes through the mount to a staged entry beside the
// target (`.upload-<id>.part`, sealed by FUSE). authorizeUpload is the check fs.upload.start and .finish make (Write at
// `path`; NotFound "Unknown storage engine") and returns the engine. commitStaged checks it again and renames the
// staged entry onto `path` (vh::fs::RenameMode::NoReplace); a failed rename is a fault naming errno, as before.
struct StagedCommit {
    uint32_t vault_id{};
    std::filesystem::path path{};    // where the file goes
    std::filesystem::path staged{};  // the staged entry holding its bytes
};
std::shared_ptr<vh::storage::Engine> authorizeUpload(const Actor& actor, uint32_t vaultId,
                                                     const std::filesystem::path& path);
void commitStaged(const Actor& actor, const StagedCommit& commit);

// A setattr through the mount (chmod, chown, utimens; design/peers/mirror.md, the known limit of migration 160): the
// entry's mode, owner uid, group gid and modification time, each only when given, in one transaction
// (db::query::fs::Entry::setAttributes) so the change journal and the replication log record it. Write at `path` for
// any of them; an owner or group that differs from the entry's needs a super admin (as chown needs root), else Denied.
// Audited fs.chown when the owner or group changes (mode and times are not audited: a copy with `cp -p` sets them on
// every file). NotFound for a missing entry.
struct Attributes {
    std::optional<uint32_t> mode{};
    std::optional<int32_t> owner_uid{}, group_gid{};
    std::optional<int64_t> mtime_us{};
};
void setAttributes(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path, const Attributes& attrs);

// Commits a file from bytes that are already sealed (vh::fs::NewFileContext::sealed): nothing is encrypted and no
// plaintext exists. Without `base`, a new file: Write at `path`, and a name already taken (a file, a folder, or a
// create of the same path in progress) is a Conflict, never an overwrite. With `base`, a replacement of the file
// whose current generation is that one (storage::Generation::sourceId): Overwrite at `path`, a compare-and-swap under
// the file's content lock; a file that has another generation by then, is gone, or is open through the mount is a
// ContentConflict. The folder must exist (NotFound). No space check: no caller of this path checks one at commit (the
// HTTP lanes check when an upload begins). Audited fs.commit.
struct SealedCommit {
    uint32_t vault_id{};
    std::filesystem::path path{};
    std::optional<std::string> base{};
    vh::fs::SealedWriter sealed{};
};
std::shared_ptr<vh::fs::model::File> commitSealed(const Actor& actor, const SealedCommit& commit);

// A file's whole content from memory, sealed here (the AI file tools' fs_write, protocols/mcp/FileTools): the rules
// of commitSealed (a create never replaces, a replacement is a compare-and-swap on `base`, the folder must exist and is
// never created), the same mirror gate and pending change on a Live mirror, audited fs.write. Free space is the
// caller's to check, as with every commit.
struct PlaintextCommit {
    uint32_t vault_id{};
    std::filesystem::path path{};
    std::optional<std::string> base{};  // storage::Generation::sourceId of the file replaced; nullopt: create
    std::vector<uint8_t> bytes{};
};
std::shared_ptr<vh::fs::model::File> commitPlaintext(const Actor& actor, const PlaintextCommit& write);

}
