#pragma once

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <utility>
#include <pqxx/pqxx>

#include "diag/Reason.hpp"
#include "fuse/resolver/Resolved.hpp"
#include "fs/Fwd.hpp"
#include "fs/PlaintextSource.hpp"
#include "rbac/identities/Fwd.hpp"
#include "recovery/Fwd.hpp"
#include "storage/Fwd.hpp"
#include "vault/Fwd.hpp"

namespace vh::fs {

// What a rename does to an existing entry at its destination.
enum class RenameMode {
    NoReplace,  // -EEXIST (the default: ws rename/move, uploads, RENAME_NOREPLACE)
    Replace     // POSIX rename(2): the destination goes the way an unlink/rmdir would take it, in the same transaction
};

// A user's check on everything a rename or delete is about to change (ops::fs, FUSE rename: rbac/fs/tree/Rules.hpp), run
// under the lock that orders the tree's structural changes (Filesystem::mutex_, which every create, mkdir, copy's rows
// and rename take), right before the change and in the same hold of it: what it checked is what the change finds.
// Throws to refuse; nothing has changed then and the exception propagates.
using ChangeAuthorizer = std::function<void()>;

// Backing-path changes a rename made before its transaction committed, undone (newest first) if it does not commit.
struct RenameJournal {
    std::vector<std::pair<std::filesystem::path, std::filesystem::path>> moved;  // from -> to
    std::vector<std::filesystem::path> created;
    void rollback() noexcept;
};

struct RenameContext {
    std::filesystem::path from, to;
    std::vector<uint8_t> buffer;
    std::shared_ptr<rbac::identities::User> user;
    std::shared_ptr<storage::Engine> engine;
    std::shared_ptr<model::Entry> entry;   // a private copy: published to the cache only once the rename commits
    std::shared_ptr<model::Entry> parent;  // its destination parent (as it will be after the rename)
    RenameJournal& journal;
    pqxx::work& txn;
};

// Content that is already sealed (recovery restores a retained generation): how the bytes a SealedWriter produced are
// sealed. An empty IV (with key version 0) only for an empty file, as every empty file is stored.
struct SealedContent {
    std::string encryption_iv{};
    unsigned int key_version{};
    uint64_t plaintext_size{};
    std::optional<std::string> mime_type{};   // nullopt: inferred from the path (sealed bytes can't be sniffed)
    // BLAKE2b of the sealed bytes as files.content_hash holds it, when the writer already computed it while sealing
    // (resumable uploads): createFile then skips reading the whole file back. nullopt: createFile hashes dst.
    std::optional<std::string> content_hash{};
    // What is known of the content, when it was sealed for this (else by its generation, if that was known before).
    std::shared_ptr<const vault::facts::Facts> facts{};
    // Sealed for this commit alone (an upload in parts): a new file takes the object uid the header names. Unset for
    // bytes that another file has or had (a restored generation).
    bool names_new_file{};
};

// Creates `dst` (the content sidecar on an overwrite, the new backing path otherwise) holding the sealed bytes
// (AES-256-GCM body‖tag, or nothing) and says how they are sealed; createFile fsyncs and publishes them. Throws to
// refuse; whatever it left at dst is removed.
using SealedWriter = std::function<SealedContent(const std::filesystem::path& dst)>;

struct NewFileContext {
    std::filesystem::path path{}, fuse_path{};
    std::vector<uint8_t> buffer{};
    // Plaintext to seal, streamed (staged uploads: a crypto::ScratchFile; fs::sourceOf). Takes precedence over buffer.
    std::optional<PlaintextSource> source{};
    std::shared_ptr<storage::Engine> engine = nullptr;
    std::shared_ptr<rbac::identities::User> user = nullptr;
    std::shared_ptr<rbac::identities::Group> group = nullptr;
    mode_t mode = 0644;
    bool overwrite = false;
    // Conditional overwrite: only replace the content if it is still this generation (storage::Generation::sourceId)
    // and not open through FUSE; otherwise ContentConflict. No generation has the id "": with overwrite, that means
    // "create it only if it does not exist" (an existing file is a ContentConflict).
    std::optional<std::string> expected_source_id{};
    // Why an overwrite replaces the content, as local versioning records the replaced generation (default overwrite):
    // a sync download, a restore, a conflict resolution.
    std::optional<recovery::local::Reason> version_reason{};
    // A person was asked before this replaces what is there: what it replaces stays in the trash whatever comes after it,
    // while of what nobody was asked about, one an hour and the newest stay (trash::Replaced).
    bool asked = false;
    // What it replaces has to stay somewhere, as an earlier version or in the trash: else ops::Refused, and nothing changes.
    bool must_keep = false;
    // The content's own modification date, as the client that sends it says (not the time of the upload).
    std::optional<std::time_t> source_modified_at{};
    // The modification time an overwritten row keeps (a sync download of content the row already dates: opaque_v1's
    // manifest mtime); nullopt: now.
    std::optional<std::time_t> mtime{};
    // Commits content that is already sealed instead of buffer/source_path (nothing is encrypted, no plaintext is
    // produced) through the same overwrite and new-file branches: content lock, CAS, refusals, rows, cache. The
    // writer runs under the content lock on an overwrite.
    SealedWriter sealed{};
    // Whoever sent the content was told already that it is taken (an upload whose space was asked for when it began, what a
    // program wrote through the mount): it is stored whatever stays free on the disk (storage/DiskSpace.hpp).
    bool accepted = false;
};

struct ContentConflict final : std::runtime_error, diag::Reasoned {
    explicit ContentConflict(const std::string& message) : std::runtime_error(message), Reasoned(diag::Code::ContentChanged) {}
};

struct MkdirContext {
    std::filesystem::path path{};
    mode_t mode = 0755;
    std::shared_ptr<storage::Engine> engine = nullptr;
    std::shared_ptr<rbac::identities::User> user = nullptr;
    std::shared_ptr<rbac::identities::Group> group = nullptr;
    std::shared_ptr<model::Entry> parent = nullptr;
    bool failIfExists = false;
};

// Authorizes a copy as a whole before anything is written: every entry it would copy (the copied entry first, then
// everything under it, shallowest first, as the database holds them) and the FUSE path the copied entry would be
// copied to. Throws to refuse the whole copy (the exception reaches the caller of Filesystem::copy unchanged).
using CopyAuthorizer = std::function<void(const std::vector<std::shared_ptr<model::Entry>>& sources,
                                          const std::filesystem::path& destination)>;

struct CopyContext {
    std::filesystem::path from{}, to{};  // FUSE paths, in one vault
    unsigned int userId = 0;
    std::shared_ptr<storage::Engine> engine = nullptr;
    // Called once with the copied entry and, for a directory, every entry under it.
    CopyAuthorizer authorize{};
};

struct FuseMkdirContext {
    fuse::resolver::Resolved resolved{};
    mode_t mode = 0755;
};

struct FuseCreateFileContext {
    fuse::resolver::Resolved resolved{};
    mode_t mode = 0644;
};

struct FuseCreateSymlinkContext {
    fuse::resolver::Resolved resolved{};
    std::string target{};
};

// An HTTP upload's staging file (".upload-http-<id>.part": protocols/http/upload/Staging.hpp, through the mount on
// Linux): the upload's bytes until its commit writes the real file. Never content: snapshots, archives and copies skip
// it, the replication log never records it, and on a mirror it is this server's own scratch (mirror::submit::Scratch).
[[nodiscard]] bool isUploadStagingName(std::string_view name) noexcept;

class Filesystem {
public:
    static void init(const std::shared_ptr<storage::Manager>& manager);
    static bool isReady();
    static void mkVault(const std::filesystem::path& absPath, unsigned int vaultId, mode_t mode = 0755);
    static bool exists(const std::filesystem::path& absPath);

    static int mkdir(const MkdirContext& ctx);
    static std::pair<int, std::shared_ptr<model::Entry>> mkdir(const FuseMkdirContext& ctx);

    // Copies a file, symlink or directory (with everything under it) within one vault (#167). Every copied file gets
    // its bytes at once, at its own alias backing path: the source's sealed bytes are copied as they are (no AAD, the
    // IV and key version travel with them in the row; any later write of either file draws a fresh IV), so no
    // plaintext is produced and a corrupted source stays detectable instead of being re-sealed as valid. A cloud
    // file with no local copy is hydrated first (metered, price-preflighted); the next sync uploads the copy.
    // Refuses before writing anything: -ENOENT/-EEXIST, -EXDEV (other vault), -EINVAL (into itself, or a symlink
    // whose target would leave the vault), -ENOSPC (the vault's quota), -ENODATA (remote content unavailable).
    // On a failure after that, nothing of the copy is left. Exceptions from ctx.authorize propagate.
    static int copy(const CopyContext& ctx, bool checkOnly = false);
    // `authorize` (a user's delete): run under mutex_ first, and the removal holds it to the end. Without one (the
    // daemon's own removals) the removal takes no lock, as always.
    // Files go to the trash with their content (trash/Hold.hpp): the removal stops, with an exception, at one whose
    // content can't be kept. `byProgram`: the S3 gateway, which can't ask anybody.
    static void remove(const std::filesystem::path& path, unsigned int userId, const ChangeAuthorizer& authorize = {},
                       bool byProgram = false);
    // Moves an entry (with everything under it) within one vault. Nothing changes on a refusal or a failure: -ENOENT,
    // -EXDEV (other vault), -EINVAL (into itself), -EBUSY (a vault root), -EEXIST (destination taken, NoReplace).
    // With RenameMode::Replace an existing destination is replaced as rename(2) replaces it (the FUSE handler, after
    // checking Delete on it): a file is trashed like an unlink (row, backing bytes, derived artifacts), a symlink or
    // an empty folder deleted; -EISDIR / -ENOTDIR / -ENOTEMPTY when the types don't allow it.
    // `authorize` runs under mutex_ before anything is looked at (its exception propagates).
    static int rename(const std::filesystem::path& oldPath, const std::filesystem::path& newPath,
                      const std::shared_ptr<rbac::identities::User>& user = nullptr,
                      std::shared_ptr<storage::Engine> engine = nullptr, RenameMode mode = RenameMode::NoReplace,
                      const ChangeAuthorizer& authorize = {});

    static std::pair<int, std::shared_ptr<model::Entry>> createFile(const FuseCreateFileContext& ctx);
    static std::shared_ptr<model::File> createFile(const NewFileContext& ctx);
    static std::pair<int, std::shared_ptr<model::Symlink>> createSymlink(const FuseCreateSymlinkContext& ctx);

    // Serializes content replacement of one file across every writer (web/API overwrite, FUSE seal, key rotation).
    // Striped by file id; never held while taking mutex_.
    static std::mutex& contentWriteMutex(uint32_t fileId);

    struct AtRestRepair {
        unsigned int encrypted = 0;  // stored in plaintext, now sealed
        unsigned int resized = 0;    // sealed, but the recorded size was not the plaintext size
        unsigned int failed = 0;
    };

    // Brings a vault's files to the at-rest format the FUSE mount relies on (#173): ciphertext on disk, IV recorded,
    // size_bytes the plaintext size. Older builds left files written through FUSE in plaintext and recorded the
    // ciphertext length for files the rename path encrypted. Files open in FUSE are left to their own seal; files
    // with no local bytes (cloud index-only) are skipped.
    static AtRestRepair repairAtRest(const std::shared_ptr<storage::Engine>& engine);

private:
    inline static std::mutex mutex_;
    inline static std::shared_ptr<storage::Manager> storageManager_ = nullptr;

    static int handleRename(const RenameContext& ctx);
    // The bodies of the mutators above. On a vault held here as a Live mirror, each public mutator runs its body as a
    // pending change (mirror::submit::Local: applied here at once, submitted to the vault's core), unless a caller
    // above it (ops::fs) already does.
    static int mkdirImpl(const MkdirContext& ctx);
    static int copyImpl(const CopyContext& ctx, bool checkOnly = false);
    static int renameImpl(const std::filesystem::path& oldPath, const std::filesystem::path& newPath,
                          const std::shared_ptr<rbac::identities::User>& user, std::shared_ptr<storage::Engine> engine,
                          RenameMode mode, const ChangeAuthorizer& authorize);
    static void removeImpl(const std::filesystem::path& path, unsigned int userId, const ChangeAuthorizer& authorize,
                           bool byProgram);
    static std::shared_ptr<model::File> createFileImpl(const NewFileContext& ctx);
    static std::pair<int, std::shared_ptr<model::Entry>> createFileImpl(const FuseCreateFileContext& ctx);

    static bool canFastPath(const std::shared_ptr<model::Entry>& entry, const std::shared_ptr<storage::Engine>& engine);
};

}
