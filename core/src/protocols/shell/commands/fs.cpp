#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/fs.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/Transfer.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/http/Access.hpp"
#include "CommandUsage.hpp"
#include "config/Registry.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/query/mirror/Contents.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "crypto/ScratchFile.hpp"
#include "log/Redact.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "ops/FsLocal.hpp"
#include "ops/FsRestore.hpp"
#include "ops/FsTier.hpp"
#include "ops/Trash.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "runtime/Deps.hpp"
#include "share/Scope.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "sync/Controller.hpp"
#include "usage/include/UsageManager.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>
#include <paths.h>
#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

// `vh fs ls|get|put` (#229): vault file access for a local operator when there is no mount (macOS: FUSE disabled or
// service-private). The caller is the peer-credential-mapped user like every `vh` command; authorization is the HTTP
// lane's evaluator (protocols/http/Access: same path normalization, same no-existence-oracle rule); bytes move in the
// bounded frames of protocols/shell/Transfer.hpp and the daemon never touches a caller-local path.
namespace vh::protocols::shell::commands {

namespace {

namespace tx = transfer;
using FsAction = ::vh::rbac::permission::vault::FilesystemAction;
using Clock = std::chrono::steady_clock;

// Work one client can hold: one transfer per connection (the socket's own concurrency limit applies on top), at most
// this many at once daemon-wide, and none longer than the deadline. `put` keeps one chunk in memory and stages the
// rest on disk; `get` holds one chunk.
constexpr int kMaxConcurrentGets = 4;
constexpr int kMaxConcurrentPuts = 2;
constexpr auto kMaxTransferDuration = std::chrono::hours(6);
// Authorization is re-evaluated (with the user reloaded) every this many chunks of a download, and before a put is
// committed: revoking access stops a long transfer within 8 MiB.
constexpr std::uint64_t kRecheckEveryChunks = 32;

std::atomic<int> activeGets{0};
std::atomic<int> activePuts{0};

class Slot {
public:
    Slot(std::atomic<int>& counter, const int max) : counter_(counter) {
        if (counter_.fetch_add(1) >= max) { counter_.fetch_sub(1); return; }
        held_ = true;
    }
    ~Slot() { if (held_) counter_.fetch_sub(1); }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;
    explicit operator bool() const { return held_; }
private:
    std::atomic<int>& counter_;
    bool held_{false};
};

CommandResult fail(const int code, const std::string& prefix, const std::string& msg) {
    return {code, "", prefix + ": " + msg};
}

// The vault is read-only here (the server mirror's gate): its own exit code, the reason code and the sentence.
CommandResult readOnlyFailure(const std::string& prefix, const ::vh::ops::ReadOnly& e) {
    return fail(tx::exitcode::kReadOnly, prefix, "read-only (" + e.reason + "): " + e.what() + "; nothing was stored");
}

// The access layer's typed failures as exit codes. Forbidden covers a missing path under a subtree the caller can't
// read (no existence oracle), exactly as the HTTP lane answers 403 there.
CommandResult accessFailure(const std::string& prefix) {
    try {
        throw;
    } catch (const http::access::Forbidden&) {
        return fail(tx::exitcode::kNoPerm, prefix, "permission denied");
    } catch (const http::access::Unauthorized&) {
        return fail(tx::exitcode::kNoPerm, prefix, "permission denied");
    } catch (const http::access::NotFound&) {
        return fail(tx::exitcode::kNoInput, prefix, "no such file or directory");
    } catch (const http::access::BadRequest& e) {
        return fail(tx::exitcode::kUsage, prefix, e.what());
    } catch (const ::vh::ops::ReadOnly& e) {
        return readOnlyFailure(prefix, e);
    }
}

struct VaultRef {
    std::shared_ptr<::vh::vault::model::Vault> vault;
    std::shared_ptr<storage::Engine> engine;
};

std::optional<VaultRef> vaultFor(const CommandCall& call, const std::shared_ptr<CommandUsage>& usage,
                                 const std::string& prefix, std::string& error) {
    const auto lookup = vault::resolveVault(call, call.positionals.at(0), usage, prefix);
    if (!lookup) { error = lookup.error; return std::nullopt; }
    auto engine = runtime::Deps::get().storageManager->getEngine(lookup.ptr->id);
    if (!engine) { error = prefix + ": vault " + std::to_string(lookup.ptr->id) + " has no storage engine"; return std::nullopt; }
    return VaultRef{lookup.ptr, std::move(engine)};
}

// The user as the daemon knows it now (roles reloaded); null if the account is gone.
std::shared_ptr<vh::rbac::identities::User> currentUser(const CommandCall& call) {
    if (!call.user) return nullptr;
    if (call.user->id == 0) return call.user;  // the synthetic users of read-only commands never reach here
    return identities::manager().user(call.user->id);
}

bool stillAllowed(const CommandCall& call, const std::shared_ptr<storage::Engine>& engine,
                  const std::string& vaultPath, const FsAction action) {
    try {
        const auto user = currentUser(call);
        if (!user) return false;
        http::access::requireUser(user, engine, vaultPath, action);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

std::string utc(const std::time_t t) {
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%SZ", &tm);
    return buf;
}

std::string humanSize(const uintmax_t bytes) {
    static constexpr const char* kUnits[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(bytes);
    std::size_t u = 0;
    while (v >= 1024.0 && u + 1 < std::size(kUnits)) { v /= 1024.0; ++u; }
    char buf[32];
    if (u == 0) std::snprintf(buf, sizeof(buf), "%ju B", bytes);
    else std::snprintf(buf, sizeof(buf), "%.1f %s", v, kUnits[u]);
    return buf;
}

// ---------------------------------------------------------------------------------------------------------- ls ----

CommandResult handleLs(const CommandCall& call) {
    const std::string prefix = "fs ls";
    const auto usage = resolveUsage({"fs", "ls"});
    if (call.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs ls <vault> <path>");
    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};

    http::access::Target target;
    try {
        target = http::access::resolveUserPath(call.user, ref->vault->id, call.positionals.at(1),
                                               http::access::Need::List, http::access::Expect::Any);
    } catch (const http::access::Forbidden&) {
        // A file: listing it is reading its metadata, which needs Read on the file itself.
        try {
            target = http::access::resolveUserPath(call.user, ref->vault->id, call.positionals.at(1),
                                                   http::access::Need::Download, http::access::Expect::File);
        } catch (...) {
            return accessFailure(prefix);
        }
    } catch (...) {
        return accessFailure(prefix);
    }

    std::vector<std::shared_ptr<fs::model::Entry>> entries;
    // Children the caller cannot Lookup are left out, as in FUSE readdir and ws fs.dir.list (#170, #255).
    if (target.entry->isDirectory()) {
        auto children = runtime::Deps::get().fsCache->listDir(target.entry->id, false);
        entries = ::vh::rbac::fs::visibility::visibleChildren(call.user, target.entry, std::move(children));
    }
    else entries.push_back(target.entry);
    std::ranges::sort(entries, [](const auto& a, const auto& b) {
        if (a->isDirectory() != b->isDirectory()) return a->isDirectory();
        return a->name < b->name;
    });

    // An S3 vault's files may be in its buckets only (vh fs free): whether each is on this server's disk.
    const ::vh::ops::fs::local::Listing local(ref->vault->id);
    std::vector<Column> columns{{.header = "TYPE"}, {.header = "SIZE", .align = Align::Right}, {.header = "MODIFIED"}};
    if (local.applies()) columns.push_back({.header = "ON DISK"});
    if (local.byEntry()) columns.push_back({.header = "STORED"});
    columns.push_back({.header = "NAME", .ellipsize_middle = true});
    Table table(columns);
    // A detached vault's files whose contents never arrived say so (opening one fails).
    const auto missing = ::vh::db::query::mirror::PendingContents::missingFileIds(ref->vault->id);
    const auto isMissing = [&](const std::shared_ptr<fs::model::Entry>& e) {
        return !e->isDirectory() && !e->isSymlink() && missing.contains(e->id);
    };
    for (const auto& e : entries) {
        std::vector<std::string> row{e->isDirectory() ? "dir" : e->isSymlink() ? "link" : isMissing(e) ? "missing" : "file",
                                     e->isDirectory() ? "-" : humanSize(e->size_bytes), utc(e->updated_at)};
        if (local.applies()) row.push_back(local.word(*e).empty() ? "-" : local.word(*e));
        if (local.byEntry()) row.push_back(e->isSymlink() ? "-" : local.inCloud(*e) ? "cloud" : "disk");
        row.push_back(e->name + (e->isDirectory() ? "/" : ""));
        table.add_row(row);
    }
    return {0, entries.empty() ? std::string{} : table.render(), ""};
}

// --------------------------------------------------------------------------------------------------------- get ----

CommandResult handleGet(const CommandCall& call) {
    const std::string prefix = "fs get";
    const auto usage = resolveUsage({"fs", "get"});
    if (call.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs get <vault> <path> [-o <file>|-]");
    if (!call.transfer)
        return fail(tx::exitcode::kUsage, prefix, "this vh client can't receive files; use the vh that came with the daemon");
    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};

    http::access::Target target;
    try {
        target = http::access::resolveUserPath(call.user, ref->vault->id, call.positionals.at(1),
                                               http::access::Need::Download, http::access::Expect::File);
    } catch (...) {
        return accessFailure(prefix);
    }

    const Slot slot(activeGets, kMaxConcurrentGets);
    if (!slot) return fail(tx::exitcode::kTempFail, prefix, "too many file transfers in progress; try again shortly");

    // Optimistic: bytes are released as they are read and the whole GCM message is authenticated before the result
    // says ok. The client keeps the file only on an ok result (stdout readers get the exit code).
    std::unique_ptr<storage::PlaintextReader> reader;
    try {
        reader = target.engine->openPlaintextReader(target.file, {.integrity = storage::IntegrityPolicy::Optimistic});
    } catch (const storage::ContentArchived& e) {
        return fail(1, prefix, e.what());
    } catch (const storage::ContentUnavailable& e) {
        return fail(1, prefix, std::string("the content is not available locally: ") + e.what());
    }
    const auto size = reader->size();
    const int fd = call.transfer->fd;
    if (!SocketIO::send_json(fd, {{"type", "transfer"}, {"size", size}}))
        return fail(tx::exitcode::kTempFail, prefix, "the client went away");

    const auto started = Clock::now();
    std::vector<std::uint8_t> chunk(tx::kChunkBytes);
    std::uint64_t offset = 0, seq = 0;
    while (offset < size) {
        const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), size - offset));
        const auto n = reader->read(offset, std::span(chunk.data(), want));
        if (n == 0) return fail(1, prefix, "the stored file is shorter than its recorded size");
        if (!SocketIO::send_json(fd, {{"type", "data"}, {"seq", seq}, {"b64", tx::encode(std::span(chunk.data(), n))}}))
            return fail(tx::exitcode::kTempFail, prefix, "the client stopped reading");  // SO_SNDTIMEO or hang-up
        offset += n;
        ++seq;
        if (seq % kRecheckEveryChunks == 0 && !stillAllowed(call, target.engine, target.vaultPath, FsAction::Read))
            return fail(tx::exitcode::kNoPerm, prefix, "permission revoked during the transfer");
        if (Clock::now() - started > kMaxTransferDuration) return fail(tx::exitcode::kTempFail, prefix, "transfer took too long");
    }
    try {
        reader->requireAuthenticated();
    } catch (const std::exception& e) {
        log::Registry::audit()->warn("vh fs get: {} vault {} {}: integrity check failed: {}", call.user->name(),
                                     ref->vault->id, log::file(target.entry->id, target.vaultPath), e.what());
        return fail(1, prefix, "the stored file failed its integrity check; discard what was received");
    }
    if (!stillAllowed(call, target.engine, target.vaultPath, FsAction::Read))
        return fail(tx::exitcode::kNoPerm, prefix, "permission revoked during the transfer");

    log::Registry::audit()->info("vh fs get: {} read vault {} {} ({} bytes)", call.user->name(), ref->vault->id,
                                 log::file(target.entry->id, target.vaultPath), size);
    return {0, "", ""};
}

// --------------------------------------------------------------------------------------------------------- put ----

// The bytes of one put, in a file inside a 0700 directory under the daemon's private state root (never the mount, never
// the caller's filesystem), as ciphertext under the process's in-memory key (crypto::ScratchFile, #328), removed on
// every path out. Leftovers from a crash are unreadable and are swept when the CLI server starts.
class Staged {
public:
    explicit Staged(const std::filesystem::path& dir) {
        std::filesystem::create_directories(dir);
        if (::chmod(dir.c_str(), 0700) != 0) throw std::runtime_error("cannot make the staging directory private");
        unsigned char id[16];
        randombytes_buf(id, sizeof id);
        std::string name = "put-";
        static constexpr char kHex[] = "0123456789abcdef";
        for (const auto b : id) { name.push_back(kHex[b >> 4]); name.push_back(kHex[b & 15]); }
        file_ = std::make_unique<crypto::ScratchFile>(dir / (name + ".part"));
    }

    void write(const std::vector<std::uint8_t>& bytes) const { file_->append(bytes); }
    [[nodiscard]] fs::PlaintextSource source() const { return fs::sourceOf(*file_); }

private:
    std::unique_ptr<crypto::ScratchFile> file_;
};

std::filesystem::path stagingDir() { return paths::getBackingPath() / ".cli-staging"; }

CommandResult handlePut(const CommandCall& call) {
    const std::string prefix = "fs put";
    const auto usage = resolveUsage({"fs", "put"});
    if (call.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs put <vault> <local-file|-> <path> [--overwrite]");
    if (!call.transfer || !call.transfer->putSize)
        return fail(tx::exitcode::kUsage, prefix, "this vh client can't send files; use the vh that came with the daemon");
    // positionals[1] is the caller's local file: the client reads it and sends the bytes; the daemon never opens it.
    const auto& rawPath = call.positionals.at(2);
    if (!share::Scope::contains("/", rawPath)) return fail(tx::exitcode::kUsage, prefix, "the path escapes the vault");
    const auto vaultPath = share::Scope::normalizeVaultPath(rawPath);
    if (vaultPath == "/" || rawPath.ends_with('/'))
        return fail(tx::exitcode::kUsage, prefix, "the vault path must name a file, not a directory");

    const auto size = *call.transfer->putSize;
    const auto limit = config::Registry::get().transfer.maxFileBytes();
    if (size > limit)
        return fail(1, prefix, "the file is " + std::to_string(size) + " bytes; the upload limit is " + std::to_string(limit));

    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};
    const auto& engine = ref->engine;
    const auto fusePath = engine->vaultPathToFusePath(vaultPath);
    const bool overwrite = hasFlag(call, "overwrite");

    // Same rules as the HTTP lanes: creating needs Write on the target path (missing parents are created, as an
    // upload does); replacing needs Overwrite on the existing file and is a compare-and-swap on the generation that
    // was authorized, so a concurrent change is a conflict, never silently lost.
    const auto existing = runtime::Deps::get().fsCache->getEntry(fusePath);
    std::optional<std::string> expectedSource;
    FsAction commitAction = FsAction::Write;
    try {
        if (existing && overwrite) {
            const auto target = http::access::resolveUserPath(call.user, ref->vault->id, vaultPath,
                                                              http::access::Need::Overwrite, http::access::Expect::File);
            expectedSource = storage::generationOf(*target.file).sourceId();
            commitAction = FsAction::Overwrite;
        } else {
            http::access::requireUser(call.user, engine, vaultPath, FsAction::Write);
            if (existing)
                return fail(tx::exitcode::kCantCreat, prefix, vaultPath + " already exists (use --overwrite to replace it)");
        }
    } catch (...) {
        return accessFailure(prefix);
    }
    if (!engine->takes(size, size)) return fail(1, prefix, engine->whyNoRoom(2 * size));   // staged, then sealed beside it

    const Slot slot(activePuts, kMaxConcurrentPuts);
    if (!slot) return fail(tx::exitcode::kTempFail, prefix, "too many file transfers in progress; try again shortly");

    Staged staged(stagingDir());
    const int fd = call.transfer->fd;
    if (!SocketIO::send_json(fd, {{"type", "transfer-ready"}, {"size", size}}))
        return fail(tx::exitcode::kTempFail, prefix, "the client went away");

    // Every frame is size-checked before it is read into memory (recv_json), every chunk before it is decoded.
    // A hang-up, a stall past the socket's receive timeout or an oversized frame throws: the staging file goes with
    // the stack and the client (if still there) gets the error.
    const auto started = Clock::now();
    std::uint64_t received = 0, seq = 0;
    for (;;) {
        const auto frame = SocketIO::recv_json(fd, tx::kMaxTransferFrameBytes);
        const auto type = frame.value("type", std::string{});
        if (type == "data") {
            if (!frame.contains("seq") || !frame["seq"].is_number_unsigned() || frame["seq"].get<std::uint64_t>() != seq)
                return fail(tx::exitcode::kDataErr, prefix, "a data frame arrived out of order");
            if (!frame.contains("b64") || !frame["b64"].is_string())
                return fail(tx::exitcode::kDataErr, prefix, "a data frame has no payload");
            const auto bytes = tx::decodeChunk(frame["b64"].get_ref<const std::string&>());
            if (!bytes || bytes->empty()) return fail(tx::exitcode::kDataErr, prefix, "a data frame is malformed");
            if (bytes->size() > size - received)
                return fail(tx::exitcode::kDataErr, prefix, "more bytes arrived than were announced");
            staged.write(*bytes);
            received += bytes->size();
            ++seq;
        } else if (type == "transfer-end") {
            if (!frame.contains("bytes") || !frame["bytes"].is_number_unsigned() ||
                frame["bytes"].get<std::uint64_t>() != size || received != size)
                return fail(tx::exitcode::kDataErr, prefix, "the transfer ended with " + std::to_string(received) +
                                                                " of " + std::to_string(size) + " bytes; nothing was stored");
            break;
        } else if (type == "transfer-abort") {
            return fail(1, prefix, "cancelled by the client; nothing was stored");
        } else {
            return fail(tx::exitcode::kDataErr, prefix, "unexpected frame during the transfer");
        }
        if (Clock::now() - started > kMaxTransferDuration) return fail(tx::exitcode::kTempFail, prefix, "transfer took too long");
    }

    // The vault became read-only during the transfer (a copy of another server's vault whose link went down): the
    // staged bytes are discarded, as an interrupted upload's are.
    if (const auto why = ::vh::mirror::access::refusalReason(ref->vault->id))
        return readOnlyFailure(prefix, ::vh::mirror::access::MirrorReadOnly(ref->vault->id, *why, "vh fs put"));

    // Authorization is evaluated again with the user as it is now: a role revoked mid-upload commits nothing.
    const auto user = currentUser(call);
    if (!user || !stillAllowed(call, engine, vaultPath, commitAction))
        return fail(tx::exitcode::kNoPerm, prefix, "permission revoked during the transfer; nothing was stored");

    uint32_t storedId = 0;
    try {
        if (!existing) {
            if (fs::Filesystem::mkdir({.path = fusePath.parent_path(), .engine = engine, .user = user}) != 0)
                return fail(1, prefix, "cannot create the parent directory");
        }
        // Seal (fresh IV) from the staged plaintext straight into the vault, then the row; for a replacement the
        // ciphertext lands in a sidecar first and is renamed over the old bytes only after the row (fs::Filesystem).
        const auto stored = fs::Filesystem::createFile({.path = vaultPath, .fuse_path = fusePath,
                                                        .source = staged.source(), .engine = engine, .user = user,
                                                        .overwrite = static_cast<bool>(existing),
                                                        .expected_source_id = expectedSource, .accepted = true});
        if (!stored) return fail(1, prefix, "the file could not be stored");
        storedId = stored->id;
    } catch (const ::vh::ops::ReadOnly& e) {
        return readOnlyFailure(prefix, e);
    } catch (const fs::ContentConflict& e) {
        return fail(1, prefix, std::string("the file changed while uploading (") + e.what() + "); nothing was stored");
    } catch (const std::filesystem::filesystem_error& e) {
        if (e.code() == std::errc::file_exists)
            return fail(tx::exitcode::kCantCreat, prefix, vaultPath + " was created by someone else meanwhile, or is a directory");
        throw;
    }

    try {
        if (const auto& sync = runtime::Deps::get().syncController) sync->requestSync(ref->vault->id);
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[vh fs put] could not trigger sync for vault {}: {}", ref->vault->id, e.what());
    }
    log::Registry::audit()->info("vh fs put: {} {} vault {} {} ({} bytes)", user->name(),
                                 existing ? "replaced" : "created", ref->vault->id, log::file(storedId, vaultPath), size);
    return {0, "stored " + humanSize(size) + " at " + vaultPath + "\n", ""};
}

// ------------------------------------------------------------------------------------------------ rm, mkdir, mv ----

// These go through the operation layer the console's fs.* commands use (ops::fs): the same permission check, mirror
// gate, pending change on a Live mirror, audit event and early sync pass. Its refusals become the exit codes above.
CommandResult opsFailure(const std::string& prefix) {
    try {
        throw;
    } catch (const ::vh::ops::ReadOnly& e) {
        return readOnlyFailure(prefix, e);
    } catch (const ::vh::ops::Denied&) {
        return fail(tx::exitcode::kNoPerm, prefix, "permission denied");
    } catch (const ::vh::ops::NotFound&) {
        return fail(tx::exitcode::kNoInput, prefix, "no such file or directory");
    } catch (const ::vh::ops::Conflict& e) {
        return fail(tx::exitcode::kCantCreat, prefix, e.what());
    } catch (const ::vh::ops::Invalid& e) {
        return fail(tx::exitcode::kUsage, prefix, e.what());
    } catch (const ::vh::ops::Error& e) {
        return fail(1, prefix, e.what());
    }
}

// A vault path from the command line, normalized as the other lanes do; nullopt (and `error`) for one outside the vault
// or, unless `rootOk`, the vault's top folder.
std::optional<std::string> vaultPathArg(const std::string& raw, const std::string& prefix, CommandResult& error) {
    if (!share::Scope::contains("/", raw)) {
        error = fail(tx::exitcode::kUsage, prefix, "the path escapes the vault");
        return std::nullopt;
    }
    auto path = share::Scope::normalizeVaultPath(raw);
    if (path == "/") {
        error = fail(tx::exitcode::kUsage, prefix, "the vault's top folder can't be " +
                                                       std::string(prefix == "fs mkdir" ? "created" : "changed"));
        return std::nullopt;
    }
    return path;
}

CommandResult handleRm(const CommandCall& call) {
    const std::string prefix = "fs rm";
    const auto usage = resolveUsage({"fs", "rm"});
    if (call.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs rm <vault> <path> [--recursive]");
    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};
    CommandResult refused;
    const auto path = vaultPathArg(call.positionals.at(1), prefix, refused);
    if (!path) return refused;
    const auto vaultId = ref->vault->id;

    std::shared_ptr<fs::model::Entry> entry;
    ::vh::ops::trash::Check undo;
    try {
        // Delete on the path first, telling a missing entry from a refusal without an existence oracle (ops::fs::check).
        switch (::vh::ops::fs::check(call.user, vaultId, *path, FsAction::Delete)) {
            case ::vh::ops::fs::Access::Allowed: break;
            case ::vh::ops::fs::Access::Denied: return fail(tx::exitcode::kNoPerm, prefix, "permission denied");
            case ::vh::ops::fs::Access::Missing: return fail(tx::exitcode::kNoInput, prefix, "no such file or directory");
        }
        entry = runtime::Deps::get().fsCache->getEntry(ref->engine->vaultPathToFusePath(*path));
        if (!entry) return fail(tx::exitcode::kNoInput, prefix, "no such file or directory");
        // Like rm(1): a folder that holds anything goes only when asked for, with everything in it.
        if (entry->isDirectory() && !hasFlag(call, std::vector<std::string>{"recursive", "r"}) &&
            !runtime::Deps::get().fsCache->listDir(entry->id, false).empty())
            return fail(1, prefix, *path + " is a folder that isn't empty; --recursive removes it and everything in it");
        undo = ::vh::ops::trash::check(call.user, vaultId, {*path});
        if (undo.files && (!undo.undo || undo.too_large) && call.io && !hasFlag(call, "yes") &&
            !call.io->confirm(undo.text + " Delete " + *path + "? [y/N]"))
            return fail(1, prefix, "not confirmed; nothing was deleted");
        ::vh::ops::fs::remove(call.user, vaultId, *path);
    } catch (...) {
        return opsFailure(prefix);
    }
    const auto what = entry->isDirectory() ? "removed folder " + *path + (undo.files && undo.undo && !undo.too_large
                                                                              ? " (its files are in the vault's trash)\n" : "\n")
                    : entry->isSymlink()   ? "removed link " + *path + "\n"
                    : undo.undo            ? "moved " + *path + " to the vault's trash\n"
                                           : "deleted " + *path + " for good\n";
    return {0, undo.files && (!undo.undo || undo.too_large || undo.low_space) ? what + undo.text + "\n" : what, ""};
}

CommandResult handleMkdir(const CommandCall& call) {
    const std::string prefix = "fs mkdir";
    const auto usage = resolveUsage({"fs", "mkdir"});
    if (call.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs mkdir <vault> <path>");
    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};
    CommandResult refused;
    const auto path = vaultPathArg(call.positionals.at(1), prefix, refused);
    if (!path) return refused;
    try {
        ::vh::ops::fs::mkdir(call.user, ref->vault->id, *path);
    } catch (...) {
        return opsFailure(prefix);
    }
    return {0, "created folder " + *path + "\n", ""};
}

CommandResult handleMv(const CommandCall& call) {
    const std::string prefix = "fs mv";
    const auto usage = resolveUsage({"fs", "mv"});
    if (call.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs mv <vault> <from> <to>");
    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};
    CommandResult refused;
    const auto from = vaultPathArg(call.positionals.at(1), prefix, refused);
    if (!from) return refused;
    const auto to = vaultPathArg(call.positionals.at(2), prefix, refused);
    if (!to) return refused;
    try {
        // Within one folder it is a rename (the Rename permission), into another a move, as in the console.
        const std::filesystem::path f(*from), t(*to);
        if (f.parent_path() == t.parent_path()) ::vh::ops::fs::rename(call.user, ref->vault->id, f, t);
        else ::vh::ops::fs::move(call.user, ref->vault->id, f, t);
    } catch (...) {
        return opsFailure(prefix);
    }
    return {0, "moved " + *from + " to " + *to + "\n", ""};
}

// ------------------------------------------------------------------------------------------------------ restore ----

std::string files(const uint64_t n) { return std::to_string(n) + (n == 1 ? " file" : " files"); }

std::string groupText(const ::vh::ops::fs::RestoreGroup& g) { return files(g.files) + " (" + humanSize(g.bytes) + ")"; }

std::string restoreText(const ::vh::ops::fs::RestoreReport& r, const ::vh::ops::fs::RestoreAsk& ask) {
    const auto path = ask.path.string() + (r.remote ? " in remote " + *r.remote : std::string{});
    std::string out;
    for (const auto& [name, there] : r.readable_elsewhere)
        out += "  readable in remote " + name + (there.reachable ? ", no restore needed: " : ", which can't be read now: ") +
               groupText(there.files) + "\n";
    if (r.local) out += "  held here (no restore needed): " + files(r.local) + "\n";
    if (r.readable) out += "  not archived:                  " + files(r.readable) + "\n";
    if (r.restoring.files) out += "  restore under way:             " + groupText(r.restoring) + "\n";
    if (r.restored.files)
        out += "  restored, readable now:        " + groupText(r.restored) +
               (r.restored_until ? ", until " + *r.restored_until : std::string{}) + "\n";
    if (r.unknown) out += "  no answer from the provider:   " + files(r.unknown) + "\n";
    if (r.unchecked)
        out += "  in INTELLIGENT_TIERING:        " + files(r.unchecked) + ", read at once unless AWS archived them; name "
               "one file to check it\n";

    const auto wanted = r.toRequest();
    if (!ask.send) {
        for (const auto& [cls, group] : r.archived) out += "  archived in " + cls + ": " + groupText(group) + "\n";
        if (!wanted.files) return path + ":\n" + (out.empty() ? "  no files\n" : out) + "Nothing to restore.\n";
        const auto batch = std::min<uint64_t>(wanted.files, ::vh::ops::fs::kMaxRestoresPerCall);
        out += "A restore would send " + std::to_string(batch) + " request" + (batch == 1 ? "" : "s") + " now" +
               (batch < wanted.files ? " (run it again for the rest)" : "") + " and retrieve " + humanSize(wanted.bytes) +
               " in total with the " + (ask.bulk ? "bulk" : "standard") + " retrieval tier.\n";
        for (const auto& tier : r.tiers)
            if (tier.wire_class && r.archived.contains(*tier.wire_class) && !tier.immediate_read)
                out += "  " + *tier.wire_class + " files are readable after " +
                       (ask.bulk ? tier.bulk_retrieval : tier.standard_retrieval) + ", for " +
                       std::to_string(ask.days) + (ask.days == 1 ? " day" : " days") + ".\n";
        out += "The provider bills each request, the data retrieved and, until it expires, the readable copy at the "
               "S3 Standard rate.\nThe cost is unknown: Vaulthalla has no prices for restores.\n"
               "Nothing was requested. Add --yes to request it.\n";
        return path + ":\n" + out;
    }

    if (r.requested) out += "  requested now:                 " + files(r.requested) + "\n";
    if (r.failed) out += "  failed:                        " + files(r.failed) + "\n";
    for (const auto& line : r.failures) out += "    " + line + "\n";
    if (r.stopped) out += "Stopped: " + *r.stopped + "\n";
    if (r.left) out += files(r.left) + " still to request: run the same command again.\n";
    if (!wanted.files) out += "Nothing to restore.\n";
    if (r.requested)
        out += "Run it again without --yes to see how far the provider is.\n";
    return path + ":\n" + out;
}

CommandResult handleRestore(const CommandCall& call) {
    const std::string prefix = "fs restore";
    const auto usage = resolveUsage({"fs", "restore"});
    if (call.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs restore <vault> <path> [--days <n>] "
                                                  "[--tier standard|bulk] [--remote <remote>] [--yes]");
    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};
    if (!share::Scope::contains("/", call.positionals.at(1)))
        return fail(tx::exitcode::kUsage, prefix, "the path escapes the vault");

    ::vh::ops::fs::RestoreAsk ask{.vault_id = ref->vault->id,
                                  .path = share::Scope::normalizeVaultPath(call.positionals.at(1)),
                                  .send = hasFlag(call, "yes")};
    if (const auto days = optVal(call, "days")) {
        const auto n = parseUInt(*days);
        if (!n) return fail(tx::exitcode::kUsage, prefix, "--days takes a number of days");
        ask.days = *n;
    }
    if (const auto tier = optVal(call, "tier")) {
        if (*tier != "standard" && *tier != "bulk")
            return fail(tx::exitcode::kUsage, prefix, "--tier is standard or bulk (Expedited retrieval isn't offered: "
                                                      "DEEP_ARCHIVE has none)");
        ask.bulk = *tier == "bulk";
    }
    try {
        ask.remote = vault::remoteFromOption(call);
        const auto report = ::vh::ops::fs::restore(call.user, ask);
        const auto text = restoreText(report, ask);
        const bool bad = report.stopped || report.failed;
        return bad ? CommandResult{1, "", text} : CommandResult{0, text, ""};
    } catch (const ::vh::ops::Conflict& e) {
        return fail(1, prefix, e.what());   // the bucket is out of reach, not "already exists"
    } catch (...) {
        return opsFailure(prefix);
    }
}

namespace tier_ops = ::vh::ops::fs::tier;

std::string tierLabel(const std::optional<storage::s3::provider::StorageTier>& tier) {
    return tier ? tier->id + " (" + tier->display_name + ")" : std::string("the provider's default");
}

std::string tierText(const tier_ops::View& v) {
    std::string out = v.path.string() + (v.remote ? " in remote " + *v.remote : std::string{}) + ":\n";
    if (v.problem) out += "  " + *v.problem + "\n";
    else
        out += "  storage tier:  " + tierLabel(v.tier) + "\n  set on:        " +
               (!v.from ? std::string("the vault") : *v.from == v.path ? std::string("this directory") : v.from->string()) +
               "\n";
    if (!v.folder) {
        out += "  stored in:     " + v.object_class.value_or("nothing uploaded yet") + "\n";
        if (v.differs)
            out += "The file was stored before that tier applied to it, and keeps its storage class until its contents "
                   "are written again or vh fs tier apply rewrites it.\n";
    }
    if (!v.below.empty()) {
        out += "  directories below with their own tier:\n";
        for (const auto& b : v.below) out += "    " + b.path.string() + ": " + b.tier + "\n";
    }
    if (v.tier)
        if (const auto lines = storage::s3::provider::tierConditions(*v.tier); !lines.empty()) {
            out += "About " + v.tier->id + ":\n";
            for (const auto& line : lines) out += "  " + line + "\n";
        }
    return out;
}

std::string applyText(const tier_ops::ApplyReport& r, const std::string& path, const bool sent) {
    std::string out = path + (r.remote ? " in remote " + *r.remote : std::string{}) + ":\n";
    if (!r.files) return out + "  no files\nNothing to rewrite.\n";
    if (r.matching) out += "  already in their tier:         " + files(r.matching) + "\n";
    if (r.not_uploaded) out += "  not uploaded yet:              " + files(r.not_uploaded) + "\n";
    if (r.archived.files)
        out += "  archived, skipped:             " + groupText(r.archived) + ", restore them first (vh fs restore)\n";
    if (r.too_large.files)
        out += "  too large to copy, skipped:    " + groupText(r.too_large) + "; upload them again instead\n";

    const auto wanted = r.toRewrite();
    if (!sent) {
        for (const auto& [cls, group] : r.rewrite) out += "  to rewrite as " + cls + ": " + groupText(group) + "\n";
        if (!wanted.files) return out + "Nothing to rewrite.\n";
        const auto batch = std::min<uint64_t>(wanted.files, tier_ops::kMaxRewritesPerCall);
        out += "This would send " + std::to_string(batch) + " copy request" + (batch == 1 ? "" : "s") + " now" +
               (batch < wanted.files ? " (run it again for the rest)" : "") + "; the provider bills them.\n";
        for (const auto& [cls, early] : r.early)
            out += "Early deletion: " + groupText(early.group) + " are in " + cls + ", which is billed for at least " +
                   std::to_string(early.days) + " days. Rewriting one sooner than that is billed for the rest.\n";
        if (r.keeps_versions)
            out += "The bucket keeps object versions: the replaced objects stay in it, and are billed, until they are "
                   "deleted.\n";
        for (const auto& tier : r.tiers)
            if (tier.wire_class && r.rewrite.contains(*tier.wire_class))
                if (const auto lines = storage::s3::provider::tierConditions(tier); !lines.empty()) {
                    out += "About " + tier.id + ":\n";
                    for (const auto& line : lines) out += "  " + line + "\n";
                }
        return out + "Nothing was rewritten. Add --yes to do it.\n";
    }

    if (r.rewritten.files) out += "  rewritten now:                 " + groupText(r.rewritten) + "\n";
    if (r.failed) out += "  failed:                        " + files(r.failed) + "\n";
    for (const auto& line : r.failures) out += "    " + line + "\n";
    if (r.stopped) out += "Stopped: " + *r.stopped + "\n";
    if (r.left) out += files(r.left) + " still to rewrite: run the same command again.\n";
    if (!wanted.files) out += "Nothing to rewrite.\n";
    return out;
}

CommandResult handleTier(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    std::string verb;
    for (const auto* v : {"set", "clear", "show", "apply"})
        if (isCommandMatch({"fs", "tier", v}, sub)) verb = v;
    if (verb.empty()) return invalid(call.constructFullArgs(), "Unknown fs tier subcommand: '" + std::string(sub) + "'");

    const auto prefix = "fs tier " + verb;
    const auto usage = resolveUsage({"fs", "tier", verb});
    if (subcall.positionals.size() != usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh " + prefix + " <vault> <path>" +
                                                      (verb == "set" ? " <tier>" : verb == "apply" ? " [--yes]" : "") +
                                                      " [--remote <remote>]");
    std::string error;
    const auto ref = vaultFor(subcall, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};
    if (!share::Scope::contains("/", subcall.positionals.at(1)))
        return fail(tx::exitcode::kUsage, prefix, "the path escapes the vault");
    const auto path = share::Scope::normalizeVaultPath(subcall.positionals.at(1));
    const auto vaultId = ref->vault->id;
    try {
        const auto remote = vault::remoteFromOption(subcall);
        if (verb == "show") return {0, tierText(tier_ops::show(subcall.user, vaultId, path, remote)), ""};
        const std::string scope = "New files take it; files already stored keep their storage class (vh fs tier apply "
                                  "rewrites them).\n";
        if (verb == "set")
            return {0, tierText(tier_ops::set(subcall.user, vaultId, path, subcall.positionals.at(2), remote)) + scope, ""};
        if (verb == "clear") return {0, tierText(tier_ops::clear(subcall.user, vaultId, path, remote)) + scope, ""};

        const bool send = hasFlag(subcall, "yes");
        const auto report = tier_ops::apply(subcall.user, vaultId, path, send, remote);
        const auto text = applyText(report, path, send);
        return report.stopped || report.failed ? CommandResult{1, "", text} : CommandResult{0, text, ""};
    } catch (const ::vh::ops::Conflict& e) {
        return fail(1, prefix, e.what());   // the bucket is out of reach or a pass is running, not "already exists"
    } catch (...) {
        return opsFailure(prefix);
    }
}

// ------------------------------------------------------------------------------------------------------ keep, free ----

namespace local_ops = ::vh::ops::fs::local;

std::string countText(const local_ops::Count& c) { return files(c.files) + " (" + humanSize(c.bytes) + ")"; }

std::string staysText(const std::vector<local_ops::StayGroup>& stays) {
    std::string out;
    for (const auto& g : stays) {
        out += "    " + countText(g.count) + ": " + ::vh::vault::local_space::text(g.stay) + "\n";
        for (std::size_t i = 0; i < g.files.size() && i < 5; ++i) out += "      " + g.files[i] + "\n";
        if (g.count.files > 5) out += "      and " + std::to_string(g.count.files - 5) + " more\n";
    }
    return out;
}

std::string lostText(const local_ops::KeepView& v) {
    if (!v.lost.files) return {};
    std::string out = "  neither here nor in a bucket: " + countText(v.lost) + ". Their objects were deleted or replaced in the "
                      "bucket:\n";
    for (const auto& name : v.lost_files) out += "    " + name + "\n";
    if (v.lost.files > v.lost_files.size()) out += "    and " + std::to_string(v.lost.files - v.lost_files.size()) + " more\n";
    return out;
}

std::string bucketsText(const local_ops::KeepView& v) {
    std::string out;
    for (const auto& c : v.copies) {
        out += "  in bucket " + c.name + ": " + c.state;
        if (c.state == "current" && !c.verified) out += ", not proven by a checksum yet";
        if (!c.archive.empty() && c.archive != "readable") out += ", " + c.archive;
        out += "\n";
    }
    return out;
}

// A path of a hybrid vault.
std::string storeText(const local_ops::KeepView& v) {
    const bool root = v.path.string() == "/", cloud = *v.cloud;
    const auto top = ::vh::vault::local_space::topOf(v.path).string();
    std::string out = v.path.string() + ":\n";
    out += std::string(root ? "  new files and folders here: " : "  stored:               ") +
           (cloud ? root ? "stored in the cloud" : "in the cloud" : root ? "stored on disk" : "on disk") +
           (top != v.path.string() ? " (as " + top + " is)" : std::string()) + "\n";
    if (v.archived_ok)
        out += "    also when that is archived, agreed" + (v.archived_ok->by.empty() ? "" : " by " + v.archived_ok->by) + " on " +
               ::vh::db::encoding::timestampToString(v.archived_ok->at).substr(0, 10) + "\n";
    out += "  on this server now:   " + countText(v.on_disk) + " of " + countText(v.files) + "\n";
    if (v.leaving.files) {
        out += "  still to leave it:    " + countText(v.leaving) + ", once every bucket is proven to have them\n";
        out += staysText(v.stays);
    }
    if (const local_ops::Count away{.files = v.files.files - v.on_disk.files, .bytes = v.files.bytes - v.on_disk.bytes};
        away.files && !cloud && !root)
        out += "  only in the bucket:   " + countText(away) + ". A sync doesn't download them. Opening one does, and vh fs store ... " +
               top + " disk --yes brings all of them here.\n";
    return out + lostText(v) + bucketsText(v);
}

std::string keepText(const local_ops::KeepView& v) {
    if (v.cloud) return storeText(v);
    std::string out = v.path.string() + ":\n";
    if (v.everything_stays) {
        out += *v.everything_stays + ".\n";
        if (v.on_disk.files < v.files.files)
            out += "Of its files, " + countText({.files = v.files.files - v.on_disk.files,
                                                 .bytes = v.files.bytes - v.on_disk.bytes}) +
                   " were freed or never downloaded before that, and are downloaded when they are opened.\n";
        return out + lostText(v);
    }
    out += "  kept on this server:  " + std::string(v.kept ? "yes" : "no");
    out += v.from ? *v.from == v.path ? std::string(" (set here)") : " (set on " + v.from->string() + ")"
                  : std::string(" (nothing is set: it may be freed)");
    out += "\n  on this server now:   " + countText(v.on_disk) + " of " + countText(v.files) + "\n" + lostText(v);
    if (!v.below.empty()) {
        out += "  settings below:\n";
        for (const auto& b : v.below) out += "    " + b.path.string() + ": " + (b.keep ? "kept" : "may be freed") + "\n";
    }
    return out + bucketsText(v);
}

std::string keepReportText(const local_ops::KeepReport& r) {
    std::string out;
    if (r.wanted.files) {
        out += "  to download:          " + countText(r.wanted) + "; " + humanSize(r.free_space) + " free for this vault\n";
        for (const auto& s : r.sources)
            out += "    from bucket " + s.bucket + ": " + countText(s.part) +
                   (s.cost ? ", about " + *s.cost + " " + r.currency + " at list prices" : std::string(", price not known")) + "\n";
        if (r.unpriced) out += "    (" + *r.unpriced + ")\n";
    }
    if (r.archived.files) {
        out += "  archived, not downloaded: " + countText(r.archived) + "; vh fs restore makes them readable first\n";
        for (const auto& name : r.archived_files) out += "    " + name + "\n";
        if (r.archived.files > r.archived_files.size())
            out += "    and " + std::to_string(r.archived.files - r.archived_files.size()) + " more\n";
    }
    if (r.unavailable.files) out += "  can't be downloaded now: " + countText(r.unavailable) + "\n";
    if (r.fetched.files) out += "  downloaded:           " + countText(r.fetched) + "\n";
    if (r.failed) out += "  failed:               " + files(r.failed) + "\n";
    for (const auto& [path, error] : r.failures) out += "    " + path + ": " + error + "\n";
    if (r.stopped) out += "Stopped: " + *r.stopped + "\n";
    if (r.left.files) out += countText(r.left) + " still to download: run the same command again.\n";
    if (!r.set) out += r.view.cloud ? "Nothing was changed. Add --yes to store it on disk and download them.\n"
                                       : "Nothing was changed. Add --yes to keep it and download them.\n";
    return keepText(r.view) + out;
}

std::string storeInCloudText(const local_ops::CloudReport& r) {
    const bool root = r.view.path.string() == "/";
    std::string conditions;
    if (r.archived) {
        conditions += "  the bucket archives " + std::string(root ? "what is stored there" : "these files") + ": opening one takes a "
                      "restore first (vh fs restore)\n";
        for (const auto& line : r.archived_conditions) conditions += "    " + line + "\n";
    }
    if (r.set) return keepText(r.view) + conditions;
    std::string buckets;
    for (const auto& name : r.buckets) buckets += (buckets.empty() ? "" : ", ") + name;
    std::string out = r.view.path.string() + ":\n";
    if (root) {
        out += "  new files and folders here would be stored in the cloud. What is there now stays as it is.\n";
    } else {
        out += "  would be stored in the cloud: " + countText(r.files) + ", " + countText(r.here) + " of them on this server now\n";
        if (r.goes.files) out += "  would leave this server soon: " + countText(r.goes) + "\n";
        if (!r.stays.empty()) out += "  would stay for now:\n" + staysText(r.stays);
    }
    out += "  the only copies left would be in: " + buckets + "\n";
    if (r.read_cost && r.files.files)
        out += "  downloading all of it once: about " + *r.read_cost + " " + r.currency + " at list prices\n";
    return out + conditions + "Nothing was changed. Add --yes" + (r.archived ? " --archived-ok" : "") + " to store it in the cloud.\n";
}

std::string storedText(const uint32_t vaultId, const local_ops::Status& status, const std::vector<local_ops::Stored>& entries) {
    std::string out = "New files and folders at the top of the vault are stored " +
                      std::string(status.hybrid->cloud ? "in the cloud" : "on disk") + " (vh fs store " + std::to_string(vaultId) +
                      " / disk|cloud).\n";
    if (status.hybrid->unavailable) out += "Nothing can be stored in the cloud now: " + *status.hybrid->unavailable + "\n";
    if (entries.empty()) return out + "The vault is empty.\n";
    Table table({{.header = "STORED"}, {.header = "SIZE", .align = Align::Right}, {.header = "ON DISK", .align = Align::Right},
                 {.header = "NOTE"}, {.header = "NAME", .ellipsize_middle = true}});
    for (const auto& e : entries) {
        std::string note;
        if (e.lost.files) note = files(e.lost.files) + " lost";
        else if (e.cloud && e.on_disk.files) note = "leaving";
        else if (!e.cloud && e.on_disk.files < e.files.files) note = files(e.files.files - e.on_disk.files) + " in the bucket";
        table.add_row({e.cloud ? "cloud" : "disk", humanSize(e.files.bytes), humanSize(e.on_disk.bytes), note.empty() ? "-" : note,
                       e.path.string() + (e.folder ? "/" : "")});
    }
    return out + "\n" + table.render();
}

std::string freeText(const local_ops::FreeReport& r, const std::string& path, const bool sent, const bool archivedOk) {
    std::string out = path + ":\n  on this server's disk:  " + countText(r.here) + " of " + countText(r.files) + "\n";
    if (!sent) {
        out += "  would be freed:         " + countText(r.goes) + "\n";
        if (r.read_back.files)
            out += "    of those, " + countText(r.read_back) + " aren't proven by a recorded checksum. They are compared with "
                   "this disk first, and downloaded once where that proves nothing: at most " + humanSize(r.read_back.bytes) +
                   " per bucket" + (r.read_back_cost ? ", about " + *r.read_back_cost + " " + r.currency + " at list prices"
                                                     : std::string(", price not known")) + "\n";
    } else {
        out += "  freed:                  " + countText(r.freed) + "\n";
    }
    if (r.archived_only.files) {
        out += "  " + countText(r.archived_only) + " would only be left in archived copies. Opening one needs a restore first "
               "(vh fs restore):\n";
        for (const auto& line : r.archived_conditions) out += "    " + line + "\n";
    }
    if (!r.stays.empty()) out += "  stays:\n" + staysText(r.stays);
    if (r.stopped) out += "Stopped: " + *r.stopped + "\n";
    if (r.left) out += files(r.left) + " not looked at yet: run the same command again.\n";
    if (!sent && r.goes.files)
        out += "Nothing was deleted. Opening a freed file downloads all of it again. Add --yes" +
               std::string(archivedOk ? " and --confirm <vault>" : "") + " to free them.\n";
    return out;
}

// The vault and the path of a command that takes both; nullopt and `refused` when they can't be used.
struct VaultPath {
    VaultRef ref;
    std::filesystem::path path;
};
std::optional<VaultPath> vaultAndPath(const CommandCall& call, const std::vector<std::string>& command,
                                      const std::string& prefix, const std::string& flags, CommandResult& refused) {
    const auto usage = resolveUsage(command);
    if (call.positionals.size() != usage->positionals.size()) {
        refused = fail(tx::exitcode::kUsage, prefix, "usage: vh " + prefix + " <vault> <path>" + flags);
        return std::nullopt;
    }
    std::string error;
    auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) {
        refused = {tx::exitcode::kNoInput, "", error};
        return std::nullopt;
    }
    if (!share::Scope::contains("/", call.positionals.at(1))) {
        refused = fail(tx::exitcode::kUsage, prefix, "the path escapes the vault");
        return std::nullopt;
    }
    return VaultPath{.ref = std::move(*ref), .path = share::Scope::normalizeVaultPath(call.positionals.at(1))};
}

CommandResult handleKeep(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    std::string verb;
    for (const auto* v : {"set", "clear", "show"})
        if (isCommandMatch({"fs", "keep", v}, sub)) verb = v;
    if (verb.empty()) return invalid(call.constructFullArgs(), "Unknown fs keep subcommand: '" + std::string(sub) + "'");
    const auto prefix = "fs keep " + verb;
    CommandResult refused;
    const auto at = vaultAndPath(subcall, {"fs", "keep", verb}, prefix, verb == "set" ? " [--off] [--yes]" : "", refused);
    if (!at) return refused;
    const auto vaultId = at->ref.vault->id;
    try {
        if (verb == "show") return {0, keepText(local_ops::show(subcall.user, vaultId, at->path)), ""};
        if (verb == "clear") return {0, keepText(local_ops::clear(subcall.user, vaultId, at->path)), ""};
        const auto report = local_ops::set(subcall.user, vaultId, at->path, !hasFlag(subcall, "off"), hasFlag(subcall, "yes"));
        const auto text = keepReportText(report);
        return report.failed || report.stopped ? CommandResult{1, "", text} : CommandResult{0, text, ""};
    } catch (...) {
        return opsFailure(prefix);
    }
}

// `vh fs store <vault>` lists; with a path it shows it; with disk or cloud it sets it.
CommandResult handleStore(const CommandCall& call) {
    const std::string prefix = "fs store";
    const auto usage = resolveUsage({"fs", "store"});
    const auto given = call.positionals.size();
    if (given < 1 || given > usage->positionals.size())
        return fail(tx::exitcode::kUsage, prefix, "usage: vh fs store <vault> [<path> [disk|cloud]] [--archived-ok] [--yes]");
    std::string error;
    const auto ref = vaultFor(call, usage, prefix, error);
    if (!ref) return {tx::exitcode::kNoInput, "", error};
    const auto vaultId = ref->vault->id;
    try {
        if (given == 1) {
            const auto entries = local_ops::entries(call.user, vaultId);
            return {0, storedText(vaultId, local_ops::status(call.user, vaultId), entries), ""};
        }
        if (!share::Scope::contains("/", call.positionals.at(1)))
            return fail(tx::exitcode::kUsage, prefix, "the path escapes the vault");
        const auto path = share::Scope::normalizeVaultPath(call.positionals.at(1));
        if (given == 2) return {0, keepText(local_ops::show(call.user, vaultId, path)), ""};
        const auto& where = call.positionals.at(2);
        if (where == "cloud")
            return {0, storeInCloudText(local_ops::storeInCloud(call.user, vaultId, path,
                                                                {.send = hasFlag(call, "yes"),
                                                                 .archived_ok = hasFlag(call, "archived-ok")})), ""};
        if (where != "disk") return fail(tx::exitcode::kUsage, prefix, "a file or folder is stored on disk or in the cloud: disk or "
                                                                       "cloud, not '" + where + "'");
        const auto report = local_ops::storeOnDisk(call.user, vaultId, path, hasFlag(call, "yes"));
        const auto text = keepReportText(report);
        return report.failed || report.stopped ? CommandResult{1, "", text} : CommandResult{0, text, ""};
    } catch (...) {
        return opsFailure(prefix);
    }
}

CommandResult handleFree(const CommandCall& call) {
    const std::string prefix = "fs free";
    CommandResult refused;
    const auto at = vaultAndPath(call, {"fs", "free"}, prefix, " [--archived-ok --confirm <vault>] [--yes]", refused);
    if (!at) return refused;
    const local_ops::FreeAsk ask{.send = hasFlag(call, "yes"), .archived_ok = hasFlag(call, "archived-ok"),
                                 .confirm = optVal(call, "confirm")};
    try {
        const auto report = local_ops::free(call.user, at->ref.vault->id, at->path, ask);
        const auto text = freeText(report, at->path.string(), ask.send, ask.archived_ok);
        return report.stopped ? CommandResult{1, "", text} : CommandResult{0, text, ""};
    } catch (...) {
        return opsFailure(prefix);
    }
}

CommandResult handleFs(const CommandCall& call) {
    if (call.positionals.empty() || hasKey(call, "help") || hasKey(call, "h")) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"fs", "ls"}, sub)) return handleLs(subcall);
    if (isCommandMatch({"fs", "get"}, sub)) return handleGet(subcall);
    if (isCommandMatch({"fs", "put"}, sub)) return handlePut(subcall);
    if (isCommandMatch({"fs", "rm"}, sub)) return handleRm(subcall);
    if (isCommandMatch({"fs", "mkdir"}, sub)) return handleMkdir(subcall);
    if (isCommandMatch({"fs", "mv"}, sub)) return handleMv(subcall);
    if (isCommandMatch({"fs", "restore"}, sub)) return handleRestore(subcall);
    if (isCommandMatch({"fs", "tier"}, sub)) return handleTier(subcall);
    if (isCommandMatch({"fs", "keep"}, sub)) return handleKeep(subcall);
    if (isCommandMatch({"fs", "store"}, sub)) return handleStore(subcall);
    if (isCommandMatch({"fs", "free"}, sub)) return handleFree(subcall);
    return invalid(call.constructFullArgs(), "Unknown fs subcommand: '" + std::string(sub) + "'");
}

}

void sweepFsStaging() noexcept {
    std::error_code ec;
    const auto dir = stagingDir();
    if (!std::filesystem::is_directory(dir, ec)) return;
    std::size_t removed = 0;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
        if (!e.path().filename().string().ends_with(".part")) continue;
        std::error_code rm;
        if (std::filesystem::remove(e.path(), rm)) ++removed;
    }
    if (removed)
        log::Registry::shell()->warn("[vh fs] removed {} unfinished upload(s) left by an earlier run (unreadable: "
                                     "encrypted under that run's in-memory key)", removed);
}

void registerFsCommands(const std::shared_ptr<Router>& r) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    r->registerCommand(usageManager->resolve("fs"), handleFs);
}

}
