#pragma once

#include <sys/types.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>
#include "crypto/ScratchFile.hpp"
#include "fs/Fwd.hpp"
#include "fs/PlaintextSource.hpp"
#include "storage/PlaintextReader.hpp"

namespace vh::fuse {

// Vault bytes are always ciphertext on disk; the FUSE mount is the decrypting view (#173). What a handle reads from
// depends on whether anybody may change the file through the mount:
//
// - A file somebody has open for writing (or whose last save failed) has a private working copy (under the daemon's
//   state directory, never inside the mount): the whole plaintext, decrypted by the open that made it, shared by
//   every handle on that inode. Reads and writes go to the copy. A modified copy is sealed back over the backing file
//   (new IV, atomic rename) on flush, fsync and the last release, and the files row records the IV, key version and
//   the plaintext size.
// - A read-only open of a file without one is a read stream (ReadStream below): positioned reads of the sealed bytes,
//   each chunk authenticated before a byte of it is returned, nothing written anywhere. Opening costs one header, a
//   read costs the chunks it touches, whatever the file's size.
//
// Permission checks stay in the FUSE handlers: only a handle that passed the resolver ever reaches a copy or a stream.
//
// The copy itself is never plaintext on disk (#328): it is a crypto::ScratchFile, block-wise XChaCha20-Poly1305 under
// a key that exists only in this process's memory. A crash leaves only ciphertext nobody can read; the next start
// deletes it (clearStale).
//
// A copy whose last seal fails is not dropped: it moves to unsaved/ and stays the inode's working copy ("unsaved"),
// as if the daemon still held it open. Reopening the file shows those changes, writers that refuse open files
// (If-Match uploads, `vh fs put --overwrite`, restores) keep refusing, and the seal is retried in the background
// (after kRetryInterval, then backing off to kMaxRetryInterval: each attempt re-encrypts the whole file), on the next
// flush/fsync/release of the file and at shutdown. A file deleted meanwhile is restored
// as a new file where it was (WorkingCopyHooks::recover). Changes still unsaved when the process ends are lost: their
// key goes with it. clearStale() reports how many a crash left behind.
struct WorkingCopy {
    uint64_t ino{};
    std::unique_ptr<crypto::ScratchFile> file;  // the plaintext, encrypted under the process key; set when opened
    std::shared_ptr<fs::model::File> opened;    // the entry as first opened; hooks.current() wins once it moves
    std::shared_ptr<fs::model::File> lastSeen;  // the entry the last seal found (where an unsaved copy belongs)

    std::mutex mutex;                          // serializes materializing, writes, truncation and sealing
    bool ready = false;
    bool dirty = false;
    bool truncated = false;                    // emptied (O_TRUNC, truncate to 0) since the last seal
    // The first write that failed since then and wasn't made good: where, and what the program was told (writeRefused).
    struct Refused {
        uint64_t at{};
        int error{};
    };
    std::optional<Refused> refused;
    std::atomic<bool> unsaved{false};          // the last seal at the last release failed; retried until it works
    unsigned int failedRetries = 0;            // unsaved: background retries that failed (backoff)
    std::chrono::steady_clock::time_point retryAt{};  // unsaved: the background retry waits until then

    std::optional<int32_t> lastWriter;
    std::string source;                        // the version it was made from (storage::Generation::sourceId)
    unsigned int refs = 0;                     // guarded by the registry mutex
    bool live = false;                         // guarded by the registry mutex: ready, and read-only opens join it
};

// A read-only handle on a file that has no working copy: the version the open found, read in place through a
// storage::PlaintextReader (VHF1: whole 64 KiB chunks authenticated before any byte leaves; a damaged or cut-off chunk
// fails that read, and every later one on the handle). It holds the backing file open, so it reads that version to
// its end whatever replaces the file's content meanwhile without a working copy (an upload, a restore, a sync or
// mirror apply, a key rotation: each renames new bytes over the name, or unlinks it). What it does not survive is the
// entry going away: every read resolves the inode first (fuse::Bridge::read), so a deleted file's reader gets an
// error at its next read. Deletes that arrive from elsewhere (sync, a linked server) therefore wait for readers as
// they wait for writers; a local delete does not, and never did.
//
// The moment a working copy of that same version is ready (somebody opened the file for writing through the mount),
// every stream on it joins the copy and reads what the writer sees from then on, as handles on one file always did: a
// program that reads a file while another appends to it must not be left on the old bytes. That is the one thing
// that ends a stream early, and it happens to all of the version's streams at once (WorkingCopies::open), never by
// timing of their reads. A stream of an OLDER version (the file was replaced after it opened) is left alone: the
// copy holds a different file, and joining it would hand the reader the rest of that one.
struct ReadStream {
    uint64_t ino{};
    uint32_t fileId{};                                 // for the log, as the open knew them
    std::filesystem::path path;
    std::atomic<bool> failed{false};                   // its first failed read is logged, the later ones are not
    std::string generation;                            // the version it reads (sourceId); empty while it is still
                                                       // being opened. Guarded by the registry mutex
    std::mutex mutex;                                  // the reader (a reply may come on any FUSE worker)
    std::unique_ptr<storage::PlaintextReader> reader;  // set by the open; dropped once a working copy took over
    std::shared_ptr<WorkingCopy> copy;                 // set once, under the registry mutex, before `joined`
    std::atomic<bool> joined{false};
};

struct WorkingCopyHooks {
    // Writes the file's plaintext into `to` (empty). Files stored without an IV (left in plaintext by older builds)
    // are copied as they are; the copy is then marked modified so the next seal encrypts it. On a throw the copy is
    // discarded, so a sink fed unauthenticated plaintext before the tag check failed leaves nothing behind.
    std::function<void(const fs::model::File& file, crypto::ScratchFile& to)> materialize;
    // Encrypts `from` into `to` and records the IV and key version on `staged`.
    std::function<void(const fs::PlaintextSource& from, const std::filesystem::path& to,
                       const std::shared_ptr<fs::model::File>& staged)> seal;
    // The live entry for an inode (renames move it), or null once it has been deleted.
    std::function<std::shared_ptr<fs::model::File>(uint64_t ino)> current;
    // Records the staged row (the files table only) BEFORE the sealed bytes are renamed into place. `prior` is the
    // entry as it still is (its sealed bytes at prior.backing_path, which local versioning keeps); `truncated` says
    // the copy was emptied since the last seal. Optional.
    struct Commit {
        const fs::model::File& prior;
        const std::shared_ptr<fs::model::File>& staged;
        bool truncated{};
    };
    std::function<void(const Commit& commit)> commit;
    // Records a sealed entry after the rename: cache, directory totals (and the row, if `commit` is not set).
    std::function<void(const std::shared_ptr<fs::model::File>& file)> saved;
    // Serializes content replacement of one file with every other writer (fs::Filesystem::contentWriteMutex).
    std::function<std::unique_lock<std::mutex>(uint32_t fileId)> lock;
    // An unsaved copy whose file was deleted after its seal failed: stores the content as a new file where `last`
    // was (or beside it when that name is taken), attributed to `writer`. Throws to retry later. Without this hook
    // such a copy stays unsaved.
    std::function<void(const fs::model::File& last, const fs::PlaintextSource& content,
                       std::optional<int32_t> writer)> recover;
    // A reader of the file's current generation for a read stream, or null when the file can't be served that way
    // (its format doesn't authenticate ranges): such a file gets a working copy as before. A file that isn't on this
    // server's disk is fetched first, exactly as materialize does. Throws what materialize would. Without this hook
    // every open gets a working copy.
    std::function<std::unique_ptr<storage::PlaintextReader>(const fs::model::File& file)> stream;
    // Before a file's `bytes` are discarded (O_TRUNC, a truncate to nothing). Most programs save that way: they empty the
    // file and write it anew. A save the disk has no room for has to fail here, while the file is whole, and not at its
    // first write. Throws to refuse; nothing has changed then. Optional.
    std::function<void(const fs::model::File& file, uint64_t bytes)> emptying{};
};

class WorkingCopies {
public:
    struct Handle {
        std::shared_ptr<WorkingCopy> copy;   // null for a read stream
        int flags = -1;  // the open(2) flags (access mode, O_APPEND); -1 once released
        std::shared_ptr<ReadStream> stream;  // a read-only handle that found no working copy
    };

    // What clearStale() found.
    struct StaleSweep {
        std::size_t removed{};             // working copies a previous run left (unreadable now), deleted
        std::size_t unsavedLost{};         // of those, copies with changes that run never wrote back
        std::size_t legacyPlaintextKept{}; // plaintext older versions left in <legacy>/unsaved, kept for the operator
    };

    // How long a read-only open that failed waits for the entry to name another version before it gives up (see
    // openStream): the time a writer needs between renaming new bytes into place and updating the entry.
    static constexpr auto kReplacedWait = std::chrono::milliseconds(200);
    static constexpr auto kRetryInterval = std::chrono::seconds(60);
    static constexpr auto kMaxRetryInterval = std::chrono::minutes(15);
    // Where versions before #328 kept plaintext copies (next to root()); clearStale() cleans it up.
    static constexpr std::string_view kLegacyDirName = ".fuse-plaintext";

    WorkingCopies(std::filesystem::path root, WorkingCopyHooks hooks);
    ~WorkingCopies();

    WorkingCopies(const WorkingCopies&) = delete;
    WorkingCopies& operator=(const WorkingCopies&) = delete;

    // The daemon's registry: copies under <backing>/.fuse-working, sealed with each vault's key.
    static WorkingCopies& instance();
    // The hooks instance() uses (vault keys, the files table with local versioning, the FS cache), for a registry
    // over another root (tests).
    static WorkingCopyHooks daemonHooks();

    // At startup, before anything is open: deletes what a previous run left under root() (ciphertext under a key
    // that died with it), logging how many unsaved changes that loses, and the stale plaintext copies of versions
    // before #328 (their unsaved/ files are the operator's: kept, with a warning).
    StaleSweep clearStale() const;

    // `flags` are the open(2) flags the kernel passed. O_TRUNC on a writable open empties the copy. Throws
    // std::system_error (errno) on failure.
    // `userId`: who opens it for writing (the change's person when it is sealed: a truncating open changes the file
    // before any write does).
    // A read-only open of a file without a working copy returns a read stream (Handle::stream) when the file can be
    // served as one; any other open makes or joins the inode's working copy, and takes the streams of the version
    // the copy was made from with it.
    Handle open(uint64_t ino, const std::shared_ptr<fs::model::File>& file, int flags,
                std::optional<int32_t> userId = std::nullopt);

    ssize_t read(const Handle& handle, char* buf, size_t size, off_t off) const;
    ssize_t write(const Handle& handle, const char* buf, size_t size, off_t off, std::optional<int32_t> userId) const;
    void truncate(const Handle& handle, off_t size, std::optional<int32_t> userId) const;

    // Seals a modified copy now (flush, fsync). No-op when nothing changed.
    void persist(const Handle& handle) const;

    // Closes the handle; the last one seals what changed and deletes the copy. A copy that fails to seal is kept as
    // unsaved (see above, logged) and the error is rethrown.
    void release(Handle& handle);

    // Tries to write back every unsaved copy no handle holds; returns how many are still unsaved. `due`: only those
    // whose backoff has run out (the background retry).
    std::size_t retryUnsaved(bool due = false);
    [[nodiscard]] std::size_t unsavedCount() const;
    // Runs retryUnsaved(due) every kRetryInterval on a thread of its own until stopRetrying() (the FUSE service,
    // while mounted).
    void startRetrying();
    void stopRetrying();
    // At shutdown: a last retry, then the copies still unsaved are logged as lost and deleted. Returns that count.
    std::size_t shutdown();

    // Plaintext size of an open copy, for getattr while writes are in flight.
    [[nodiscard]] std::optional<uintmax_t> openSize(uint64_t ino) const;
    // Whether a working copy exists for the inode (open, or unsaved). Registry lock only (never a copy's mutex), so it
    // is safe to call while holding fs::Filesystem::contentWriteMutex (seal takes copy mutex -> content lock).
    // This is what every content writer outside the mount asks (conditional uploads, restores, sync and mirror
    // applies, key rotation): a working copy may hold changes that a later seal writes over theirs. A read stream
    // never writes anything back, so it does not count here: those writers go ahead and the stream keeps the
    // generation it opened.
    [[nodiscard]] bool isOpen(uint64_t ino) const;
    // Whether a read stream has the inode's sealed bytes open. For the one thing that needs to know: freeing a file's
    // local copy (vault::local_space), which would free no space while the bytes are held open and would turn the
    // next read into a download. Registry lock only, like isOpen.
    [[nodiscard]] bool isStreaming(uint64_t ino) const;
    // Gives a live cached entry the content fields of `stored` (size, generation, hash, type, date, author). Under the
    // registry lock, because an open copies the entry under it and must never see half of the change. Call it with the
    // file's content lock held, like every change of content.
    void updateLiveEntry(fs::model::File& live, const fs::model::File& stored) const;
    // A write was answered with `error` and nothing of it is in the copy. A program that empties a file, writes it anew and is
    // told on the way that it failed must not cost anybody what the file held: unless it empties the file again, or writes
    // what was refused after all, persist() says the same error and the last release drops the copy.
    void writeRefused(const Handle& handle, off_t off, int error) const;
    // The `emptying` hook, for a copy that holds something. Its lock is held.
    void requireRoomToEmpty(const WorkingCopy& copy) const;
    // Read streams open right now (handles that have not joined a working copy).
    [[nodiscard]] std::size_t streamCount() const;

    [[nodiscard]] const std::filesystem::path& root() const { return root_; }

private:
    void materialize(WorkingCopy& copy) const;
    // A read stream on the inode, or null when it has (or must get) a working copy.
    std::shared_ptr<ReadStream> openStream(uint64_t ino, const std::shared_ptr<fs::model::File>& file,
                                           std::shared_ptr<WorkingCopy>& joined);
    void dropStream(const std::shared_ptr<ReadStream>& stream, std::shared_ptr<WorkingCopy>& joined);
    // A ready copy takes the streams of its own version with it, and those still being opened (copy mutex held).
    void adoptStreams(const std::shared_ptr<WorkingCopy>& copy);
    // A copy of the inode's entry once it names another version than `asked`, waiting up to `wait` for that; null
    // when it still names `asked` then, or is gone.
    std::shared_ptr<fs::model::File> replacedSince(uint64_t ino, const std::string& asked,
                                                   std::chrono::milliseconds wait) const;
    void seal(WorkingCopy& copy) const;
    // Whether the copy is the rest of such a save (writeRefused), over a file that holds something. Its lock is held.
    [[nodiscard]] bool isFailedSave(const WorkingCopy& copy) const;
    void keepUnsaved(WorkingCopy& copy) const;
    void markSaved(WorkingCopy& copy) const;

    std::filesystem::path root_;
    WorkingCopyHooks hooks_;
    mutable std::mutex mutex_;
    std::unordered_map<uint64_t, std::shared_ptr<WorkingCopy>> copies_;
    std::unordered_map<uint64_t, std::vector<std::shared_ptr<ReadStream>>> streams_;  // not yet joined to a copy

    std::mutex retryMutex_;
    std::condition_variable retryCv_;
    bool retryStop_{false};
    std::thread retrier_;
};

}
