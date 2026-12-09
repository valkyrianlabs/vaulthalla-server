#include "vault/opaque/Store.hpp"

#include "audit/Trail.hpp"
#include "crypto/id/Generator.hpp"
#include "crypto/util/hash.hpp"
#include "db/query/vault/Opaque.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "platform/Durable.hpp"
#include "vault/opaque/Gate.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <span>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace vh::vault::opaque {

namespace opaque_store_detail {

namespace sfs = std::filesystem;
using Query = vh::db::query::vault::Opaque;

constexpr std::size_t kMaxDisplayName = 100;
constexpr std::size_t kIoChunk = 64 * 1024;

// One writer per vault at a time (puts, commits, deletions, dumps); the row lock backs it across processes.
std::mutex& vaultMutex(const uint32_t vaultId) {
    static std::mutex mapMutex;
    static std::map<uint32_t, std::unique_ptr<std::mutex>> mutexes;
    std::scoped_lock lock(mapMutex);
    auto& slot = mutexes[vaultId];
    if (!slot) slot = std::make_unique<std::mutex>();
    return *slot;
}

bool isHash(const std::string_view value) {
    return value.size() == 64 &&
           std::ranges::all_of(value, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

bool isToken(const std::string_view value, const std::size_t maxLength) {
    return !value.empty() && value.size() <= maxLength &&
           std::ranges::all_of(value, [](const char c) { return c > 0x20 && c < 0x7f; });
}

void requireHash(const std::string_view value, const std::string_view what) {
    if (!isHash(value)) throw vh::ops::Invalid(fmt::format("{} must be a BLAKE2b-256 hash in lower-case hex", what));
}

std::string idText(const ObjectId& id) { return vl::keykit::toBase32(id); }

std::string idList(const std::vector<ObjectId>& ids) {
    std::string out;
    for (const auto& id : ids) {
        if (!out.empty()) out += ' ';
        out += idText(id);
    }
    return out.empty() ? "none" : out;
}

Record requireRecord(const uint32_t vaultId) {
    auto record = Query::get(vaultId);
    if (!record) throw vh::ops::NotFound(fmt::format("no opaque vault with ID {}", vaultId));
    return *record;
}

void requireOwner(const Record& record, const std::string_view caller) {
    if (caller != record.owner.node_id)
        throw Rejected(std::string(kOwnerMismatch),
                       fmt::format("vault {} takes instructions from its key owner only", record.vault_id));
}

// A file descriptor closed with its scope.
class Fd {
public:
    explicit Fd(const int fd) noexcept : fd_(fd) {}
    ~Fd() {
        if (fd_ >= 0) ::close(fd_);
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    [[nodiscard]] int get() const noexcept { return fd_; }

private:
    int fd_;
};

// A path removed with its scope unless kept.
class Leftover {
public:
    explicit Leftover(sfs::path path) : path_(std::move(path)) {}
    ~Leftover() {
        if (path_.empty()) return;
        std::error_code ec;
        sfs::remove(path_, ec);
    }
    Leftover(const Leftover&) = delete;
    Leftover& operator=(const Leftover&) = delete;
    void keep() noexcept { path_.clear(); }

private:
    sfs::path path_;
};

void writeAll(const int fd, const char* data, std::size_t length) {
    while (length > 0) {
        const auto n = ::write(fd, data, length);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::generic_category(), "write");
        }
        data += n;
        length -= static_cast<std::size_t>(n);
    }
}

int createExclusive(const sfs::path& path) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) throw std::system_error(errno, std::generic_category(), "create " + path.filename().string());
    return fd;
}

// Receives what `in` holds into a new file at `path` (O_EXCL), at most `size` + 1 bytes, and makes it durable.
// Returns how many bytes it received: `size` + 1 means the stream held more than stated.
uint64_t receive(std::istream& in, const sfs::path& path, const uint64_t size) {
    const Fd fd(createExclusive(path));
    std::array<char, kIoChunk> buffer{};
    uint64_t received = 0;
    while (received <= size && in.good()) {
        const auto want = static_cast<std::streamsize>(std::min<uint64_t>(buffer.size(), size + 1 - received));
        in.read(buffer.data(), want);
        const auto got = in.gcount();
        if (got <= 0) break;
        writeAll(fd.get(), buffer.data(), static_cast<std::size_t>(got));
        received += static_cast<uint64_t>(got);
    }
    if (vh::platform::durable::sync(fd.get()) != 0)
        throw std::system_error(errno, std::generic_category(), "fsync");
    return received;
}

struct Facts {
    uint64_t size{};
    std::string hash;
};

Facts factsOf(const sfs::path& path) {
    const Fd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "open " + path.filename().string());
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0) throw std::system_error(errno, std::generic_category(), "stat");
    return {static_cast<uint64_t>(st.st_size), vh::crypto::hash::blake2bFd(fd.get())};
}

void ensureDirectory(const sfs::path& dir) {
    sfs::create_directories(dir);
    sfs::permissions(dir, sfs::perms::owner_all, sfs::perm_options::replace);
}

void ensureDirectories(const Record& record) {
    ensureDirectory(vaultDirectory(record) / "objects");
    ensureDirectory(vaultDirectory(record) / "manifests");
    ensureDirectory(vaultDirectory(record) / ".staging");
}

sfs::path stagingPath(const Record& record) {
    return vaultDirectory(record) / ".staging" / ("rx-" + vh::fs::ops::generate_random_suffix(16));
}

// Receives `size` bytes into staging and checks them; the staged file, still to be renamed into place.
sfs::path receiveVerified(const Record& record, std::istream& in, const uint64_t size, const std::string& hash,
                          const std::string& what) {
    ensureDirectories(record);
    auto staged = stagingPath(record);
    Leftover leftover(staged);
    const auto received = receive(in, staged, size);
    if (received != size)
        throw Rejected(std::string(kSizeMismatch),
                       fmt::format("{} of vault {}: {} bytes were stated, {} arrived", what, record.vault_id, size,
                                   received > size ? "more" : std::to_string(received)));
    if (factsOf(staged).hash != hash)
        throw Rejected(std::string(kHashMismatch),
                       fmt::format("{} of vault {}: the bytes don't match the stated hash", what, record.vault_id));
    leftover.keep();
    return staged;
}

void placeFile(const sfs::path& staged, const sfs::path& target) {
    Leftover leftover(staged);
    // A file already at `target` is a leftover of a write the database never recorded (nothing names it): replaced.
    if (::rename(staged.c_str(), target.c_str()) != 0)
        throw std::system_error(errno, std::generic_category(), "rename into " + target.filename().string());
    leftover.keep();
    vh::fs::ops::fsyncDirectory(target.parent_path());
}

std::vector<ObjectId> unique(const std::vector<ObjectId>& ids) {
    std::vector<ObjectId> out;
    std::set<ObjectId> seen;
    for (const auto& id : ids)
        if (seen.insert(id).second) out.push_back(id);
    return out;
}

void auditOwnerAction(const Record& record, const std::string& action, nlohmann::json details,
                      const std::string& message) {
    details["owner_node"] = record.owner.node_id;
    vh::audit::record({.action = action, .actor = "key owner " + record.owner.node_id, .vault_id = record.vault_id,
                       .details = std::move(details)},
                      message);
}

}

namespace osd = opaque_store_detail;

GenerationRefused::GenerationRefused(const uint32_t vaultId, const uint64_t generation, const Reason why,
                                     std::optional<uint64_t> head_, std::optional<std::string> headHash)
    : vh::ops::Refused(std::string(kGenerationRefused),
                       fmt::format("manifest generation {} of vault {} does not follow the head ({}): {}; re-read the "
                                   "head and retry", generation, vaultId,
                                   head_ ? std::to_string(*head_) : std::string("none yet"), to_string(why))),
      reason(why), head(head_), head_hash(std::move(headHash)) {}

std::string_view to_string(const GenerationRefused::Reason reason) {
    switch (reason) {
        case GenerationRefused::Reason::Replay: return "replay";
        case GenerationRefused::Reason::Conflict: return "conflict";
        case GenerationRefused::Reason::OutOfOrder: return "out_of_order";
    }
    return "conflict";
}

std::filesystem::path vaultDirectory(const Record& record) {
    return vh::paths::getBackingPath() / record.backing_alias;
}

std::filesystem::path objectPath(const Record& record, const ObjectId& id) {
    return vaultDirectory(record) / "objects" / osd::idText(id);
}

std::filesystem::path manifestPath(const Record& record, const uint64_t generation) {
    return vaultDirectory(record) / "manifests" / std::to_string(generation);
}

// ---- the key owner's instructions

Record create(const Create& request) {
    const auto& name = request.display_name;
    if (name.empty() || name.size() > osd::kMaxDisplayName ||
        std::ranges::any_of(name, [](const char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }))
        throw vh::ops::Invalid("the display name must be 1 to 100 bytes without control characters");
    if (!osd::isToken(request.owner.node_id, 64))
        throw vh::ops::Invalid("the key owner's node id must be 1 to 64 printable characters without spaces");
    if (!osd::isToken(request.owner.key_fingerprint, 128))
        throw vh::ops::Invalid("the key owner's key fingerprint must be 1 to 128 printable characters without spaces");

    const auto uidText = vl::keykit::toBase32(request.vault_uid);
    const auto alias = vh::crypto::id::Generator({.namespace_token = uidText}).generate();
    const auto id = osd::Query::create(name, request.vault_uid, alias, request.owner);
    if (!id)
        throw Rejected(std::string(kVaultUidTaken),
                       fmt::format("this node already has a vault with uid {}", uidText));
    const auto record = osd::requireRecord(*id);
    try {
        osd::ensureDirectories(record);
    } catch (const std::exception& e) {
        // The first put makes them again; the vault exists either way.
        log::Registry::storage()->warn("[opaque] vault {}: could not make its backing directories yet: {}", *id,
                                       e.what());
    }
    published(*id);
    osd::auditOwnerAction(record, "opaque.vault.create", {{"vault_uid", uidText}},
                          fmt::format("[opaque] vault {} (uid {}) is hosted here as an opaque vault for key owner {}",
                                      *id, uidText, record.owner.node_id));
    return record;
}

PutOutcome putObject(const uint32_t vaultId, const std::string_view callerNodeId, const PutObject& object,
                     std::istream& ciphertext) {
    if (object.seq == 0) throw vh::ops::Invalid("an object's sequence number starts at 1");
    osd::requireHash(object.hash, "the object's hash");

    std::scoped_lock lock(osd::vaultMutex(vaultId));
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);

    const auto id = osd::idText(object.id);
    if (const auto held = osd::Query::object(vaultId, object.id)) {
        if (held->seq == object.seq && held->size == object.size && held->hash == object.hash)
            return PutOutcome::AlreadyHeld;
        throw Rejected(std::string(kObjectConflict),
                       fmt::format("object {} of vault {} is held with other facts: an object never changes", id,
                                   vaultId));
    }

    const auto staged = osd::receiveVerified(record, ciphertext, object.size, object.hash, "object " + id);
    osd::placeFile(staged, objectPath(record, object.id));
    if (!osd::Query::insertObject(vaultId, {.id = object.id, .seq = object.seq, .size = object.size,
                                            .hash = object.hash}))
        throw Rejected(std::string(kObjectConflict), fmt::format("object {} of vault {} arrived twice at once", id,
                                                                 vaultId));
    log::Registry::storage()->info("[opaque] vault {}: object {} stored (seq {}, {} bytes), staged", vaultId, id,
                                   object.seq, object.size);
    return PutOutcome::Stored;
}

Generation commitGeneration(const uint32_t vaultId, const std::string_view callerNodeId,
                            const CommitGeneration& request, std::istream& manifest) {
    using Reason = GenerationRefused::Reason;
    if (request.generation == 0) throw vh::ops::Invalid("manifest generations are numbered from 1");
    osd::requireHash(request.hash, "the manifest generation's hash");
    if (request.parent_hash) osd::requireHash(*request.parent_hash, "the parent generation's hash");
    if ((request.generation == 1) != !request.parent_hash)
        throw vh::ops::Invalid("generation 1 follows nothing; every later generation states the hash of the one it "
                               "follows");
    if (osd::unique(request.introduces).size() != request.introduces.size())
        throw vh::ops::Invalid("a generation names each object it introduces once");

    std::scoped_lock lock(osd::vaultMutex(vaultId));
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);

    const auto headGeneration = record.head ? osd::Query::generation(vaultId, *record.head) : std::nullopt;
    const auto refuse = [&](const Reason why) {
        log::Registry::storage()->warn("[opaque] vault {}: manifest generation {} refused ({}), head {}", vaultId,
                                       request.generation, to_string(why),
                                       record.head ? std::to_string(*record.head) : std::string("none"));
        throw GenerationRefused(vaultId, request.generation, why, record.head,
                                headGeneration ? std::optional<std::string>(headGeneration->hash) : std::nullopt);
    };
    if (!record.head) {
        if (request.generation != 1) refuse(Reason::OutOfOrder);
    } else if (request.generation <= *record.head) {
        const auto stored = osd::Query::generation(vaultId, request.generation);
        refuse(stored && stored->hash == request.hash ? Reason::Replay : Reason::Conflict);
    } else if (request.generation == *record.head + 1) {
        if (!headGeneration || request.parent_hash != headGeneration->hash) refuse(Reason::Conflict);
    } else {
        refuse(Reason::OutOfOrder);
    }

    for (const auto& id : request.introduces) {
        const auto held = osd::Query::object(vaultId, id);
        if (!held || held->generation)
            throw Rejected(std::string(kObjectsNotStaged),
                           fmt::format("generation {} of vault {} introduces object {}, which is {}",
                                       request.generation, vaultId, osd::idText(id),
                                       held ? "in an earlier generation" : "not held here"));
    }

    const auto staged = osd::receiveVerified(record, manifest, request.size, request.hash,
                                             "manifest generation " + std::to_string(request.generation));
    const auto target = manifestPath(record, request.generation);
    osd::placeFile(staged, target);

    const Generation generation{.generation = request.generation, .parent_hash = request.parent_hash,
                                .hash = request.hash, .size = request.size};
    const auto result = osd::Query::commit(vaultId, record.head, generation, request.introduces);
    if (result != osd::Query::CommitResult::Committed) {
        // Nothing recorded: the bytes go (the head is another process's, or an object went meanwhile).
        std::error_code ec;
        std::filesystem::remove(target, ec);
        if (result == osd::Query::CommitResult::NoVault)
            throw vh::ops::NotFound(fmt::format("no opaque vault with ID {}", vaultId));
        if (result == osd::Query::CommitResult::ObjectsNotStaged)
            throw Rejected(std::string(kObjectsNotStaged),
                           fmt::format("generation {} of vault {}: an object it introduces changed meanwhile",
                                       request.generation, vaultId));
        refuse(Reason::Conflict);
    }
    log::Registry::storage()->info("[opaque] vault {}: manifest generation {} accepted ({} bytes), introducing {}",
                                   vaultId, request.generation, request.size, osd::idList(request.introduces));
    auto stored = osd::Query::generation(vaultId, request.generation);
    return stored ? *stored : generation;
}

DeletionResult applyDeletion(const uint32_t vaultId, const std::string_view callerNodeId,
                             const std::vector<ObjectId>& ids) {
    const auto named = osd::unique(ids);
    std::scoped_lock lock(osd::vaultMutex(vaultId));
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);

    DeletionResult out;
    out.deleted = osd::Query::deleteObjects(vaultId, named);
    const std::set<ObjectId> gone(out.deleted.begin(), out.deleted.end());
    for (const auto& id : named)
        if (!gone.contains(id)) out.unknown.push_back(id);

    for (const auto& id : out.deleted) {
        std::error_code ec;
        std::filesystem::remove(objectPath(record, id), ec);
        if (ec)
            log::Registry::storage()->warn("[opaque] vault {}: object {} left on disk after its deletion: {}", vaultId,
                                           osd::idText(id), ec.message());
    }
    if (!out.deleted.empty()) {
        try {
            vh::fs::ops::fsyncDirectory(objectPath(record, out.deleted.front()).parent_path());
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[opaque] vault {}: directory sync after a deletion failed: {}", vaultId,
                                           e.what());
        }
    }
    osd::auditOwnerAction(record, "opaque.objects.delete",
                          {{"deleted", out.deleted.size()}, {"unknown", out.unknown.size()}},
                          fmt::format("[opaque] vault {}: key owner {} deleted {} objects: {}; not held: {}", vaultId,
                                      record.owner.node_id, out.deleted.size(), osd::idList(out.deleted),
                                      osd::idList(out.unknown)));
    return out;
}

// ---- read-outs

Record record(const uint32_t vaultId) { return osd::requireRecord(vaultId); }

namespace opaque_store_detail {
Readout readoutOf(const Record& record) {
    const auto usage = Query::usage(record.vault_id);
    Readout out{.vault_id = record.vault_id, .vault_uid = record.vault_uid, .display_name = record.display_name,
                .owner = record.owner, .storage_bytes = usage.object_bytes + usage.manifest_bytes,
                .object_count = usage.object_count, .staged_count = usage.staged_count,
                .created_at = record.created_at};
    if (record.head) out.last_generation = Query::generation(record.vault_id, *record.head);
    return out;
}
}

Readout readout(const uint32_t vaultId) { return osd::readoutOf(osd::requireRecord(vaultId)); }

std::vector<Readout> readouts() {
    std::vector<Readout> out;
    for (const auto& r : osd::Query::list()) out.push_back(osd::readoutOf(r));
    return out;
}

std::vector<Object> objects(const uint32_t vaultId) {
    (void)osd::requireRecord(vaultId);
    return osd::Query::objects(vaultId);
}

std::vector<Generation> generations(const uint32_t vaultId) {
    (void)osd::requireRecord(vaultId);
    return osd::Query::generations(vaultId);
}

// ---- the dump

namespace opaque_store_detail {

// A POSIX ustar archive, written forward into a DumpSink (pax and GNU tar, bsdtar and busybox read it). Sizes past the
// 11 octal digits of the header (8 GiB) use the base-256 form GNU tar and bsdtar read.
constexpr std::size_t kBlock = 512;

uint64_t padded(const uint64_t size) { return (size + kBlock - 1) / kBlock * kBlock; }

void octalField(char* field, const std::size_t width, uint64_t value) {
    // width - 1 digits, then NUL.
    field[width - 1] = '\0';
    for (std::size_t i = width - 1; i-- > 0;) {
        field[i] = static_cast<char>('0' + (value & 7));
        value >>= 3;
    }
}

void sizeField(char* field, uint64_t size) {
    constexpr std::size_t width = 12;
    if (size < (uint64_t{1} << 33)) {
        octalField(field, width, size);
        return;
    }
    field[0] = static_cast<char>(0x80);
    for (std::size_t i = width; i-- > 1;) {
        field[i] = static_cast<char>(size & 0xff);
        size >>= 8;
    }
}

std::array<uint8_t, kBlock> tarHeader(const std::string& name, const uint64_t size, const bool directory,
                                      const std::time_t mtime) {
    if (name.empty() || name.size() > 100) throw std::logic_error("an opaque dump entry name must fit 100 bytes");
    std::array<char, kBlock> h{};
    std::ranges::copy(name, h.begin());
    octalField(&h[100], 8, directory ? 0700 : 0600);   // mode
    octalField(&h[108], 8, 0);                          // uid
    octalField(&h[116], 8, 0);                          // gid
    sizeField(&h[124], directory ? 0 : size);
    octalField(&h[136], 12, static_cast<uint64_t>(std::max<std::time_t>(mtime, 0)));
    std::fill_n(&h[148], 8, ' ');                       // the checksum counts its own field as spaces
    h[156] = directory ? '5' : '0';
    std::ranges::copy(std::string_view("ustar\0" "00", 8), &h[257]);
    unsigned sum = 0;
    for (const auto c : h) sum += static_cast<unsigned char>(c);
    octalField(&h[148], 7, sum);                        // six digits, NUL, and the space already there
    std::array<uint8_t, kBlock> out{};
    std::ranges::transform(h, out.begin(), [](const char c) { return static_cast<uint8_t>(c); });
    return out;
}

// One archive member planned: where it comes from and the size its header announces.
struct Member {
    std::string name{};
    sfs::path source{};
    uint64_t size{};
    std::time_t mtime{};
    bool present{};   // the held file was there (its size is the file's); missing ones are left out
};

Member plan(const std::string& name, const sfs::path& source, const std::time_t mtime) {
    Member m{.name = name, .source = source, .mtime = mtime};
    struct stat st {};
    if (::stat(source.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
        m.present = true;
        m.size = static_cast<uint64_t>(st.st_size);
    }
    return m;
}

// Feeds the sink and counts what it was given.
class Writer {
public:
    explicit Writer(const DumpSink& sink) : sink_(sink) {}
    void bytes(const std::span<const uint8_t> b) {
        if (b.empty()) return;
        sink_.write(b);
        written_ += b.size();
    }
    void zeros(uint64_t n) {
        static constexpr std::array<uint8_t, kBlock> kZero{};
        while (n > 0) {
            const auto take = std::min<uint64_t>(n, kZero.size());
            bytes(std::span(kZero.data(), take));
            n -= take;
        }
    }
    void directory(const std::string& name, const std::time_t mtime) {
        const auto h = tarHeader(name, 0, true, mtime);
        bytes(h);
    }
    [[nodiscard]] uint64_t written() const { return written_; }

private:
    const DumpSink& sink_;
    uint64_t written_{0};
};

struct Emitted {
    uint64_t size{};
    std::string hash{};
    bool complete{};   // every planned byte came from the file
};

// The member's header and exactly the planned bytes from its file (zeros for any the file no longer gives), padded
// to the block; what was read is hashed on the way.
Emitted emit(Writer& w, const Member& m, const uint32_t vaultId) {
    const auto h = tarHeader(m.name, m.size, false, m.mtime);
    w.bytes(h);
    vh::crypto::hash::Blake2bStream hash;
    Emitted out{.complete = true};
    const Fd fd(::open(m.source.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0) out.complete = false;
    std::array<uint8_t, kIoChunk> buffer{};
    while (out.complete && out.size < m.size) {
        const auto want = static_cast<std::size_t>(std::min<uint64_t>(buffer.size(), m.size - out.size));
        const auto n = ::read(fd.get(), buffer.data(), want);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            out.complete = false;
            break;
        }
        const std::span piece(buffer.data(), static_cast<std::size_t>(n));
        hash.update(piece);
        w.bytes(piece);
        out.size += static_cast<uint64_t>(n);
    }
    if (!out.complete)
        log::Registry::storage()->error("[opaque] vault {}: {} could not be read whole for the dump", vaultId,
                                        m.source.filename().string());
    w.zeros(m.size - out.size);
    w.zeros(padded(m.size) - m.size);
    out.hash = hash.hexDigest();
    return out;
}

}

std::string dumpRootName(const ObjectId& vaultUid) {
    return std::string(kDumpRootPrefix) + vl::keykit::toBase32(vaultUid);
}

DumpResult dump(const uint32_t vaultId, const DumpSink& sink) {
    using osd::Member;
    if (!sink.begin || !sink.write) throw std::logic_error("an opaque vault dump needs a sink");

    std::scoped_lock lock(osd::vaultMutex(vaultId));
    const auto record = osd::requireRecord(vaultId);
    const auto objects = osd::Query::objects(vaultId);
    const auto generations = osd::Query::generations(vaultId);
    const auto dumpedAt = std::time(nullptr);
    const auto root = dumpRootName(record.vault_uid);

    std::vector<Member> objectMembers, generationMembers;
    for (const auto& o : objects)
        objectMembers.push_back(osd::plan(root + "/objects/" + osd::idText(o.id), objectPath(record, o.id),
                                          o.stored_at));
    for (const auto& g : generations)
        generationMembers.push_back(osd::plan(root + "/manifests/" + std::to_string(g.generation),
                                              manifestPath(record, g.generation), g.received_at));

    // The index with every flag as it may turn out: `damaged` per entry, known only once its bytes went by.
    const auto indexText = [&](const std::vector<bool>& objectDamaged, const std::vector<bool>& generationDamaged) {
        nlohmann::json objectsJson = nlohmann::json::array();
        for (std::size_t i = 0; i < objects.size(); ++i) {
            nlohmann::json j = objects[i];
            j["damaged"] = static_cast<bool>(objectDamaged[i]);
            objectsJson.push_back(std::move(j));
        }
        nlohmann::json generationsJson = nlohmann::json::array();
        for (std::size_t i = 0; i < generations.size(); ++i) {
            nlohmann::json j = generations[i];
            j["damaged"] = static_cast<bool>(generationDamaged[i]);
            generationsJson.push_back(std::move(j));
        }
        const nlohmann::json index{
            {"type", kDumpType},
            {"v", kDumpVersion},
            {"vault_uid", vl::keykit::toBase32(record.vault_uid)},
            {"display_name", record.display_name},
            {"key_owner", record.owner},
            {"head", record.head ? nlohmann::json(*record.head) : nlohmann::json(nullptr)},
            {"dumped_at", static_cast<int64_t>(dumpedAt)},
            {"generations", std::move(generationsJson)},
            {"objects", std::move(objectsJson)}};
        return index.dump(2);
    };
    // "false" is longer than "true": the length with no damage is the most the index can take.
    const auto indexBytes = indexText(std::vector<bool>(objects.size(), false),
                                      std::vector<bool>(generations.size(), false)).size() + 1;

    uint64_t total = 3 * osd::kBlock;   // the top, objects/ and manifests/ directories
    for (const auto* members : {&objectMembers, &generationMembers})
        for (const auto& m : *members)
            if (m.present) total += osd::kBlock + osd::padded(m.size);
    total += osd::kBlock + osd::padded(indexBytes) + 2 * osd::kBlock;   // the index, then the end-of-archive blocks

    sink.begin(total);
    osd::Writer w(sink);
    DumpResult out{.root = root, .archive_bytes = total};
    w.directory(root + "/", dumpedAt);

    std::vector<bool> objectDamaged(objects.size(), true), generationDamaged(generations.size(), true);
    w.directory(root + "/objects/", dumpedAt);
    for (std::size_t i = 0; i < objects.size(); ++i) {
        const auto& m = objectMembers[i];
        if (m.present) {
            const auto e = osd::emit(w, m, vaultId);
            objectDamaged[i] = !e.complete || e.size != objects[i].size || e.hash != objects[i].hash;
            out.bytes += m.size;
        } else {
            log::Registry::storage()->error("[opaque] vault {}: object {} is missing; dumped as damaged", vaultId,
                                            osd::idText(objects[i].id));
        }
        if (objectDamaged[i]) out.damaged_objects.push_back(objects[i].id);
        ++out.objects;
    }
    w.directory(root + "/manifests/", dumpedAt);
    for (std::size_t i = 0; i < generations.size(); ++i) {
        const auto& m = generationMembers[i];
        if (m.present) {
            const auto e = osd::emit(w, m, vaultId);
            generationDamaged[i] = !e.complete || e.size != generations[i].size || e.hash != generations[i].hash;
            out.bytes += m.size;
        } else {
            log::Registry::storage()->error("[opaque] vault {}: manifest generation {} is missing; dumped as damaged",
                                            vaultId, generations[i].generation);
        }
        if (generationDamaged[i]) out.damaged_generations.push_back(generations[i].generation);
        ++out.generations;
    }

    auto text = indexText(objectDamaged, generationDamaged);
    if (text.size() + 1 > indexBytes) throw std::logic_error("the opaque dump's index outgrew its reserved length");
    text.append(indexBytes - 1 - text.size(), ' ');
    text += '\n';
    w.bytes(osd::tarHeader(root + "/" + std::string(kDumpIndexName), indexBytes, false, dumpedAt));
    w.bytes(std::span(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
    w.zeros(osd::padded(indexBytes) - indexBytes);
    w.zeros(2 * osd::kBlock);
    if (w.written() != total) throw std::logic_error("the opaque dump's length differs from what it announced");

    log::Registry::storage()->info("[opaque] vault {}: dumped {} objects and {} manifest generations ({} bytes, {} "
                                   "damaged)", vaultId, out.objects, out.generations, out.bytes,
                                   out.damaged_objects.size() + out.damaged_generations.size());
    return out;
}

HostedTotals hostedTotals() {
    const auto totals = osd::Query::totals();
    return {.vaults = totals.vault_count, .storage_bytes = totals.object_bytes + totals.manifest_bytes};
}

DumpIndex readDump(const std::filesystem::path& dir) {
    const auto text = vh::fs::ops::readFileToString(dir / kDumpIndexName);
    const auto index = nlohmann::json::parse(text);
    if (index.value("type", "") != kDumpType || index.value("v", 0) != kDumpVersion)
        throw std::runtime_error("not an opaque vault dump this reader knows");

    const auto uid = [](const std::string& value) {
        const auto parsed = vl::keykit::fromBase32(value);
        if (!parsed) throw std::runtime_error("the dump names a malformed id: " + value);
        return *parsed;
    };
    const auto checked = [](const std::filesystem::path& path, const uint64_t size, const std::string& hash,
                            const std::string& what) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec)) throw std::runtime_error(what + " is missing from the dump");
        const auto facts = osd::factsOf(path);
        if (facts.size != size || facts.hash != hash) throw std::runtime_error(what + " differs from the dump's index");
    };

    DumpIndex out;
    out.vault_uid = uid(index.at("vault_uid").get<std::string>());
    out.display_name = index.at("display_name").get<std::string>();
    out.owner = {.node_id = index.at("key_owner").at("node_id").get<std::string>(),
                 .key_fingerprint = index.at("key_owner").at("key_fingerprint").get<std::string>()};
    if (!index.at("head").is_null()) out.head = index.at("head").get<uint64_t>();
    for (const auto& g : index.at("generations")) {
        Generation generation{.generation = g.at("generation").get<uint64_t>(), .hash = g.at("hash").get<std::string>(),
                              .size = g.at("size").get<uint64_t>(),
                              .received_at = static_cast<std::time_t>(g.at("received_at").get<int64_t>())};
        if (!g.at("parent_hash").is_null()) generation.parent_hash = g.at("parent_hash").get<std::string>();
        if (g.value("damaged", false)) out.damaged_generations.push_back(generation.generation);
        else checked(dir / "manifests" / std::to_string(generation.generation), generation.size, generation.hash,
                "manifest generation " + std::to_string(generation.generation));
        out.generations.push_back(std::move(generation));
    }
    for (const auto& o : index.at("objects")) {
        Object object{.id = uid(o.at("id").get<std::string>()), .seq = o.at("seq").get<uint64_t>(),
                      .size = o.at("size").get<uint64_t>(), .hash = o.at("hash").get<std::string>(),
                      .stored_at = static_cast<std::time_t>(o.at("stored_at").get<int64_t>())};
        if (!o.at("generation").is_null()) object.generation = o.at("generation").get<uint64_t>();
        if (o.value("damaged", false)) out.damaged_objects.push_back(object.id);
        else checked(dir / "objects" / osd::idText(object.id), object.size, object.hash,
                     "object " + osd::idText(object.id));
        out.objects.push_back(std::move(object));
    }
    return out;
}

}
