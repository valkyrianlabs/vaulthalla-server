#include "vault/opaque/Store.hpp"

#include "audit/Trail.hpp"
#include "config/Registry.hpp"
#include "crypto/id/Generator.hpp"
#include "crypto/util/hash.hpp"
#include "db/query/vault/Opaque.hpp"
#include "fs/ops/file.hpp"
#include "json/Bounded.hpp"
#include "log/Registry.hpp"
#include "platform/Durable.hpp"
#include "vault/opaque/Gate.hpp"
#include "vault/opaque/Ustar.hpp"
#include "vault/Retention.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <vl/keykit/uid.hpp>
#include <vl/vaultfmt/opaque/Persistence.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <condition_variable>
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

// Who holds a vault in this process: one owner write's short publish step at a time, a dump for its whole duration, or a
// claim (#554, mirror/opaque/Recover.hpp) for its whole duration. The row lock backs the writes across processes.
struct Turns {
    std::mutex mutex;
    std::condition_variable changed;
    bool writing{false};
    unsigned dumps{0};    // dumps waiting or running: owner writes are refused meanwhile, not queued
    bool dumping{false};
    bool claiming{false};   // a claim reads it into a vault and then removes it: everything else is refused meanwhile
};

Turns& turnsOf(const uint32_t vaultId) {
    static std::mutex mapMutex;
    static std::map<uint32_t, std::unique_ptr<Turns>> turns;
    std::scoped_lock lock(mapMutex);
    auto& slot = turns[vaultId];
    if (!slot) slot = std::make_unique<Turns>();
    return *slot;
}

Rejected busy(const uint32_t vaultId) {
    return Rejected(std::string(kBusy), fmt::format("vault {} is being dumped; retry once the dump has ended", vaultId));
}

Rejected beingClaimed(const uint32_t vaultId) {
    return Rejected(std::string(kBusy), fmt::format("vault {} is being claimed here (restored as a vault); retry once "
                                                    "the claim has ended",
                                                    vaultId));
}

// Refuses an owner write before it reads any byte while a dump waits or runs (or a claim runs).
void refuseWhileDumping(const uint32_t vaultId) {
    auto& t = turnsOf(vaultId);
    std::scoped_lock lock(t.mutex);
    if (t.dumps > 0) throw busy(vaultId);
    if (t.claiming) throw beingClaimed(vaultId);
}

// An owner write's publish step: waits for another write's, refused (kBusy) once a dump waits or runs, or a claim runs.
class WriteTurn {
public:
    explicit WriteTurn(const uint32_t vaultId) : turns_(turnsOf(vaultId)) {
        std::unique_lock lock(turns_.mutex);
        turns_.changed.wait(lock, [&] { return turns_.dumps > 0 || turns_.claiming || !turns_.writing; });
        if (turns_.dumps > 0) throw busy(vaultId);
        if (turns_.claiming) throw beingClaimed(vaultId);
        turns_.writing = true;
    }
    ~WriteTurn() {
        {
            std::scoped_lock lock(turns_.mutex);
            turns_.writing = false;
        }
        turns_.changed.notify_all();
    }
    WriteTurn(const WriteTurn&) = delete;
    WriteTurn& operator=(const WriteTurn&) = delete;

private:
    Turns& turns_;
};

// A dump's hold on the vault: from the moment it asks, owner writes are refused; it starts once the write in progress
// (and any earlier dump) has finished. Refused (kBusy) while a claim runs: the claim ends by removing the vault.
class DumpTurn {
public:
    explicit DumpTurn(const uint32_t vaultId) : turns_(turnsOf(vaultId)) {
        std::unique_lock lock(turns_.mutex);
        if (turns_.claiming) throw beingClaimed(vaultId);
        ++turns_.dumps;
        turns_.changed.wait(lock, [&] { return !turns_.writing && !turns_.dumping; });
        turns_.dumping = true;
    }
    ~DumpTurn() {
        {
            std::scoped_lock lock(turns_.mutex);
            turns_.dumping = false;
            --turns_.dumps;
        }
        turns_.changed.notify_all();
    }
    DumpTurn(const DumpTurn&) = delete;
    DumpTurn& operator=(const DumpTurn&) = delete;

private:
    Turns& turns_;
};

uint32_t ceiling() {
    return std::clamp(vh::config::Registry::get().vaults.opaque.max_retained_generations, kMinRetention, kMaxRetention);
}

void requireRetention(const uint32_t keep) {
    if (keep < kMinRetention || keep > kMaxRetention)
        throw vh::ops::Invalid(fmt::format("a retention is {} to {} manifest generations", kMinRetention, kMaxRetention));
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

// The record with its effective retention: min(the owner's number, this node's ceiling now), never stored.
Record withEffective(Record record) {
    record.retention.effective = std::min(record.retention.owner, ceiling());
    return record;
}

Record requireRecord(const uint32_t vaultId) {
    auto record = Query::get(vaultId);
    if (!record) throw vh::ops::NotFound(fmt::format("no opaque vault with ID {}", vaultId));
    return withEffective(std::move(*record));
}

void requireOwner(const Record& record, const std::string_view caller) {
    if (caller != record.owner.node_id)
        throw Rejected(std::string(kOwnerMismatch),
                       fmt::format("vault {} takes instructions from its key owner only", record.vault_id));
    // A closed vault (its link ended) takes nothing from anyone, its key owner included (#554 slice G1).
    if (record.closed())
        throw Rejected(std::string(kClosed), fmt::format("vault {} is closed: its link ended", record.vault_id));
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
        case GenerationRefused::Reason::Stale: return "stale";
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
    osd::requireRetention(request.retention);

    const auto uidText = vl::keykit::toBase32(request.vault_uid);
    const auto alias = vh::crypto::id::Generator({.namespace_token = uidText}).generate();
    const auto id = osd::Query::create(name, request.vault_uid, alias, request.owner, request.retention);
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
    osd::auditOwnerAction(record, "opaque.vault.create",
                          {{"vault_uid", uidText}, {"retention_owner", record.retention.owner},
                           {"retention_effective", record.retention.effective}},
                          fmt::format("[opaque] vault {} (uid {}) is hosted here as an opaque vault for key owner {}",
                                      *id, uidText, record.owner.node_id));
    return record;
}

namespace opaque_store_detail {

// What a put of an object already held here answers: AlreadyHeld for the same facts, kObjectConflict for others.
PutOutcome heldAnswer(const uint32_t vaultId, const Object& held, const PutObject& object) {
    if (held.seq == object.seq && held.size == object.size && held.hash == object.hash) return PutOutcome::AlreadyHeld;
    throw Rejected(std::string(kObjectConflict),
                   fmt::format("object {} of vault {} is held with other facts: an object never changes",
                               idText(object.id), vaultId));
}

}

PutOutcome putObject(const uint32_t vaultId, const std::string_view callerNodeId, const PutObject& object,
                     std::istream& ciphertext) {
    if (object.seq == 0) throw vh::ops::Invalid("an object's sequence number starts at 1");
    osd::requireHash(object.hash, "the object's hash");

    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    osd::refuseWhileDumping(vaultId);
    if (const auto held = osd::Query::object(vaultId, object.id)) return osd::heldAnswer(vaultId, *held, object);

    // The transfer: into staging and checked, holding nothing.
    const auto id = osd::idText(object.id);
    const auto staged = osd::receiveVerified(record, ciphertext, object.size, object.hash, "object " + id);
    osd::Leftover leftover(staged);

    // The publish step.
    const osd::WriteTurn turn(vaultId);
    (void)osd::requireRecord(vaultId);
    if (const auto held = osd::Query::object(vaultId, object.id))   // the same id arrived meanwhile
        return osd::heldAnswer(vaultId, *held, object);
    osd::placeFile(staged, objectPath(record, object.id));
    leftover.keep();
    if (!osd::Query::insertObject(vaultId, {.id = object.id, .seq = object.seq, .size = object.size,
                                            .hash = object.hash}))
        throw Rejected(std::string(kObjectConflict), fmt::format("object {} of vault {} arrived twice at once", id,
                                                                 vaultId));
    log::Registry::storage()->info("[opaque] vault {}: object {} stored (seq {}, {} bytes), staged", vaultId, id,
                                   object.seq, object.size);
    return PutOutcome::Stored;
}

namespace opaque_store_detail {

// Whether `request` follows the vault's head (GenerationRefused if not) and every object it introduces is staged
// (kObjectsNotStaged if not).
void requireFollows(const Record& record, const CommitGeneration& request) {
    using Reason = GenerationRefused::Reason;
    const auto vaultId = record.vault_id;
    const auto headGeneration = record.head ? Query::generation(vaultId, *record.head) : std::nullopt;
    const auto refuse = [&](const Reason why) {
        log::Registry::storage()->warn("[opaque] vault {}: manifest generation {} refused ({}), head {}", vaultId,
                                       request.generation, to_string(why),
                                       record.head ? std::to_string(*record.head) : std::string("none"));
        throw GenerationRefused(vaultId, request.generation, why, record.head,
                                headGeneration ? std::optional<std::string>(headGeneration->hash) : std::nullopt);
    };
    const auto held = record.head && request.generation <= *record.head
                          ? Query::generation(vaultId, request.generation)
                          : std::nullopt;
    const auto hashOf = [](const auto& generation) -> std::optional<std::string_view> {
        if (!generation) return std::nullopt;
        return generation->hash;
    };
    using Decision = vl::vaultfmt::opaque::Decision;
    switch (vl::vaultfmt::opaque::checkGeneration(record.head, hashOf(headGeneration), request.generation,
                                                  request.parent_hash, request.hash, hashOf(held))) {
        case Decision::Accept: break;
        case Decision::Replay: refuse(Reason::Replay); break;
        case Decision::Conflict: refuse(Reason::Conflict); break;
        case Decision::OutOfOrder: refuse(Reason::OutOfOrder); break;
        case Decision::Stale: refuse(Reason::Stale); break;
    }

    for (const auto& id : request.introduces) {
        const auto held = Query::object(vaultId, id);
        if (!held || held->generation)
            throw Rejected(std::string(kObjectsNotStaged),
                           fmt::format("generation {} of vault {} introduces object {}, which is {}",
                                       request.generation, vaultId, idText(id),
                                       held ? "in an earlier generation" : "not held here"));
    }
}

// The files of pruned generations (their rows are gone).
void removeManifests(const Record& record, const std::vector<uint64_t>& generations) {
    if (generations.empty()) return;
    for (const auto g : generations) {
        std::error_code ec;
        std::filesystem::remove(manifestPath(record, g), ec);
        if (ec)
            log::Registry::storage()->warn("[opaque] vault {}: manifest generation {} left on disk after pruning: {}",
                                           record.vault_id, g, ec.message());
    }
    try {
        vh::fs::ops::fsyncDirectory(manifestPath(record, generations.front()).parent_path());
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[opaque] vault {}: directory sync after pruning failed: {}", record.vault_id,
                                       e.what());
    }
}

std::string numberList(const std::vector<uint64_t>& numbers) {
    std::string out;
    for (const auto n : numbers) {
        if (!out.empty()) out += ' ';
        out += std::to_string(n);
    }
    return out.empty() ? "none" : out;
}

}

namespace opaque_store_detail {

// Everything a commit checks before it reads a byte; the vault's record.
Record checkBeforeBytes(const uint32_t vaultId, const std::string_view callerNodeId, const CommitGeneration& request) {
    if (request.generation == 0) throw vh::ops::Invalid("manifest generations are numbered from 1");
    requireHash(request.hash, "the manifest generation's hash");
    if (request.parent_hash) requireHash(*request.parent_hash, "the parent generation's hash");
    if (request.generation == 1 && request.parent_hash)
        throw vh::ops::Invalid("generation 1 follows nothing: it states no parent");
    if (unique(request.introduces).size() != request.introduces.size())
        throw vh::ops::Invalid("a generation names each object it introduces once");

    auto record = requireRecord(vaultId);
    requireOwner(record, callerNodeId);
    refuseWhileDumping(vaultId);
    requireFollows(record, request);
    return record;
}

}

void checkGeneration(const uint32_t vaultId, const std::string_view callerNodeId, const CommitGeneration& request) {
    (void)osd::checkBeforeBytes(vaultId, callerNodeId, request);
}

Generation commitGeneration(const uint32_t vaultId, const std::string_view callerNodeId,
                            const CommitGeneration& request, std::istream& manifest) {
    const auto record = osd::checkBeforeBytes(vaultId, callerNodeId, request);   // before any byte is read

    // The transfer: into staging and checked, holding nothing.
    const auto staged = osd::receiveVerified(record, manifest, request.size, request.hash,
                                             "manifest generation " + std::to_string(request.generation));
    osd::Leftover leftover(staged);

    // The publish step, against the head as it is now.
    const osd::WriteTurn turn(vaultId);
    const auto current = osd::requireRecord(vaultId);
    osd::requireFollows(current, request);
    const auto target = manifestPath(current, request.generation);
    osd::placeFile(staged, target);
    leftover.keep();

    const Generation generation{.generation = request.generation, .parent_hash = request.parent_hash,
                                .hash = request.hash, .size = request.size};
    const auto outcome = osd::Query::commit(vaultId, current.head, generation, request.introduces, osd::ceiling());
    if (outcome.result != osd::Query::CommitResult::Committed) {
        // Nothing recorded: the bytes go (the head is another process's, or an object went meanwhile).
        std::error_code ec;
        std::filesystem::remove(target, ec);
        if (outcome.result == osd::Query::CommitResult::NoVault)
            throw vh::ops::NotFound(fmt::format("no opaque vault with ID {}", vaultId));
        if (outcome.result == osd::Query::CommitResult::ObjectsNotStaged)
            throw Rejected(std::string(kObjectsNotStaged),
                           fmt::format("generation {} of vault {}: an object it introduces changed meanwhile",
                                       request.generation, vaultId));
        throw GenerationRefused(vaultId, request.generation, GenerationRefused::Reason::Conflict, current.head,
                                std::nullopt);
    }
    osd::removeManifests(current, outcome.pruned);
    log::Registry::storage()->info("[opaque] vault {}: manifest generation {} accepted ({} bytes), introducing {}; "
                                   "pruned generations: {}",
                                   vaultId, request.generation, request.size, osd::idList(request.introduces),
                                   osd::numberList(outcome.pruned));
    auto stored = osd::Query::generation(vaultId, request.generation);
    return stored ? *stored : generation;
}

DeletionResult applyDeletion(const uint32_t vaultId, const std::string_view callerNodeId,
                             const std::vector<ObjectId>& ids) {
    const auto named = osd::unique(ids);
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    const osd::WriteTurn turn(vaultId);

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

Retention setRetention(const uint32_t vaultId, const std::string_view callerNodeId, const uint32_t keep) {
    osd::requireRetention(keep);
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    const osd::WriteTurn turn(vaultId);
    const auto outcome = osd::Query::setRetention(vaultId, keep, osd::ceiling());
    if (!outcome) throw vh::ops::NotFound(fmt::format("no opaque vault with ID {}", vaultId));
    osd::removeManifests(record, outcome->pruned);
    osd::auditOwnerAction(record, "opaque.vault.retention",
                          {{"retention_owner", outcome->retention.owner},
                           {"retention_effective", outcome->retention.effective},
                           {"pruned", outcome->pruned.size()}},
                          fmt::format("[opaque] vault {}: key owner {} keeps {} manifest generations ({} here); pruned "
                                      "generations: {}",
                                      vaultId, record.owner.node_id, outcome->retention.owner,
                                      outcome->retention.effective, osd::numberList(outcome->pruned)));
    return outcome->retention;
}

// ---- the key owner's reads

namespace opaque_store_detail {

// The held file at `path`, opened, its size checked against the recorded `size`.
std::shared_ptr<const HeldFile> openHeld(const sfs::path& path, const uint64_t size, const std::string& what) {
    const int raw = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (raw < 0) {
        if (errno == ENOENT) throw vh::ops::NotFound(what + " is not held here");
        throw std::system_error(errno, std::generic_category(), "open " + path.filename().string());
    }
    auto file = std::make_shared<const HeldFile>(raw, size);
    struct stat st {};
    if (::fstat(raw, &st) != 0) throw std::system_error(errno, std::generic_category(), "stat");
    if (static_cast<uint64_t>(st.st_size) != size)
        throw Rejected(std::string(kBytesDamaged),
                       fmt::format("{} is damaged here: {} bytes are held, {} recorded", what, st.st_size, size));
    return file;
}

// Sends the held file at `path` (recorded `size` and `hash`), or the range of it, into `sink`.
ReadStart readHeld(const sfs::path& path, const uint64_t size, const std::string& hash,
                   const std::optional<ByteRange>& range, const ReadSink& sink, const std::string& what) {
    if (!sink.write) throw std::logic_error("an opaque vault read needs a sink");
    const auto file = openHeld(path, size, what);

    ReadStart start{.size = size, .hash = hash};
    if (range) {
        if (range->offset > size)
            throw Rejected(std::string(kRangeNotSatisfiable),
                           fmt::format("{} has {} bytes; a range can't start at {}", what, size, range->offset));
        start.offset = range->offset;
        start.length = std::min(range->length.value_or(size - range->offset), size - range->offset);
    } else {
        start.length = size;
    }
    if (sink.begin) sink.begin(start);

    std::array<uint8_t, kIoChunk> buffer{};
    uint64_t sent = 0;
    while (sent < start.length) {
        const auto want = static_cast<std::size_t>(std::min<uint64_t>(buffer.size(), start.length - sent));
        const auto n = file->read(start.offset + sent, std::span<uint8_t>(buffer.data(), want));
        sink.write(std::span<const uint8_t>(buffer.data(), n));
        sent += n;
    }
    return start;
}

}

HeldFile::~HeldFile() {
    if (fd_ >= 0) ::close(fd_);
}

std::size_t HeldFile::read(const uint64_t offset, const std::span<uint8_t> out) const {
    if (offset >= size_) return 0;
    const auto want = static_cast<std::size_t>(std::min<uint64_t>(out.size(), size_ - offset));
    std::size_t done = 0;
    while (done < want) {
        const auto n = ::pread(fd_, out.data() + done, want - done, static_cast<off_t>(offset + done));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw std::system_error(errno, std::generic_category(), "read held opaque bytes");
        if (n == 0) throw std::runtime_error("held opaque bytes ended early while they were read");
        done += static_cast<std::size_t>(n);
    }
    return done;
}

HeldObject openObject(const uint32_t vaultId, const std::string_view callerNodeId, const ObjectId& id) {
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    const auto what = fmt::format("object {} of vault {}", osd::idText(id), vaultId);
    const auto held = osd::Query::object(vaultId, id);
    if (!held) throw vh::ops::NotFound(what + " is not held here");
    return {.object = *held, .bytes = osd::openHeld(objectPath(record, id), held->size, what)};
}

HeldGeneration openGeneration(const uint32_t vaultId, const std::string_view callerNodeId, const uint64_t generation) {
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    const auto what = fmt::format("manifest generation {} of vault {}", generation, vaultId);
    const auto held = osd::Query::generation(vaultId, generation);
    if (!held) throw vh::ops::NotFound(what + " is not held here");
    return {.generation = *held, .bytes = osd::openHeld(manifestPath(record, generation), held->size, what)};
}

ReadStart readObject(const uint32_t vaultId, const std::string_view callerNodeId, const ObjectId& id,
                     const std::optional<ByteRange>& range, const ReadSink& sink) {
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    const auto what = fmt::format("object {} of vault {}", osd::idText(id), vaultId);
    const auto held = osd::Query::object(vaultId, id);
    if (!held) throw vh::ops::NotFound(what + " is not held here");
    return osd::readHeld(objectPath(record, id), held->size, held->hash, range, sink, what);
}

ReadStart readGeneration(const uint32_t vaultId, const std::string_view callerNodeId, const uint64_t generation,
                         const std::optional<ByteRange>& range, const ReadSink& sink) {
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    const auto what = fmt::format("manifest generation {} of vault {}", generation, vaultId);
    const auto held = osd::Query::generation(vaultId, generation);
    if (!held) throw vh::ops::NotFound(what + " is not held here");
    return osd::readHeld(manifestPath(record, generation), held->size, held->hash, range, sink, what);
}

ObjectPage listObjects(const uint32_t vaultId, const std::string_view callerNodeId,
                       const std::optional<ObjectCursor>& after, const uint32_t limit) {
    if (limit < 1 || limit > kMaxObjectPage)
        throw vh::ops::Invalid(fmt::format("a page holds 1 to {} objects", kMaxObjectPage));
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    ObjectPage page;
    std::optional<osd::Query::After> from;
    if (after) from = osd::Query::After{.seq = after->seq, .id = after->id};
    page.objects = osd::Query::objectsPage(vaultId, from, limit);
    if (page.objects.size() == limit)
        page.next = ObjectCursor{.seq = page.objects.back().seq, .id = page.objects.back().id};
    return page;
}

std::vector<Generation> listGenerations(const uint32_t vaultId, const std::string_view callerNodeId) {
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    return osd::Query::generations(vaultId);
}

void setClaimVerifier(const uint32_t vaultId, const std::string_view callerNodeId, const std::string& verifier,
                      const std::string& holderFingerprint, const std::vector<std::vector<uint8_t>>& envelopes) {
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    if (!osd::isHash(verifier)) throw vh::ops::Invalid("a claim verifier is a SHA-256 hash in lower-case hex");
    if (!osd::isHash(holderFingerprint))
        throw vh::ops::Invalid("a claim verifier's key fingerprint is a SHA-256 hash in lower-case hex");
    if (envelopes.size() > kMaxClaimEnvelopes)
        throw vh::ops::Invalid(fmt::format("at most {} claim envelopes are held for a copy", kMaxClaimEnvelopes));
    for (const auto& e : envelopes)
        if (e.size() != kClaimEnvelopeBytes)
            throw vh::ops::Invalid(fmt::format("a claim envelope is {} bytes", kClaimEnvelopeBytes));
    // Closed between the check and the write: the same refusal.
    if (!osd::Query::setClaimVerifier(vaultId, verifier, holderFingerprint, envelopes))
        throw Rejected(std::string(kClosed), fmt::format("vault {} is closed: its link ended", vaultId));
}

void clearClaimVerifier(const uint32_t vaultId, const std::string_view callerNodeId) {
    const auto record = osd::requireRecord(vaultId);
    osd::requireOwner(record, callerNodeId);
    if (!osd::Query::clearClaimVerifier(vaultId))
        throw Rejected(std::string(kClosed), fmt::format("vault {} is closed: its link ended", vaultId));
}

HeldObject openObjectForClaim(const uint32_t vaultId, const ObjectId& id) {
    const auto record = osd::requireRecord(vaultId);
    const auto what = fmt::format("object {} of vault {}", osd::idText(id), vaultId);
    const auto held = osd::Query::object(vaultId, id);
    if (!held) throw vh::ops::NotFound(what + " is not held here");
    return {.object = *held, .bytes = osd::openHeld(objectPath(record, id), held->size, what)};
}

HeldGeneration openGenerationForClaim(const uint32_t vaultId, const uint64_t generation) {
    const auto record = osd::requireRecord(vaultId);
    const auto what = fmt::format("manifest generation {} of vault {}", generation, vaultId);
    const auto held = osd::Query::generation(vaultId, generation);
    if (!held) throw vh::ops::NotFound(what + " is not held here");
    return {.generation = *held, .bytes = osd::openHeld(manifestPath(record, generation), held->size, what)};
}

ObjectPage objectsPageForClaim(const uint32_t vaultId, const std::optional<ObjectCursor>& after, const uint32_t limit) {
    if (limit < 1 || limit > kMaxObjectPage)
        throw vh::ops::Invalid(fmt::format("a page holds 1 to {} objects", kMaxObjectPage));
    (void)osd::requireRecord(vaultId);
    ObjectPage page;
    std::optional<osd::Query::After> from;
    if (after) from = osd::Query::After{.seq = after->seq, .id = after->id};
    page.objects = osd::Query::objectsPage(vaultId, from, limit);
    if (page.objects.size() == limit)
        page.next = ObjectCursor{.seq = page.objects.back().seq, .id = page.objects.back().id};
    return page;
}

std::optional<std::string> claimVerifier(const uint32_t vaultId) { return osd::Query::claimVerifier(vaultId); }

std::optional<std::string> claimHolderFingerprint(const uint32_t vaultId) {
    return osd::Query::claimHolderFingerprint(vaultId);
}

std::vector<std::vector<uint8_t>> claimEnvelopes(const uint32_t vaultId) { return osd::Query::claimEnvelopes(vaultId); }

std::size_t claimEnvelopeCount(const uint32_t vaultId) { return osd::Query::claimEnvelopeCount(vaultId); }

bool claimingInPlace(const uint32_t vaultId) {
    auto& t = osd::turnsOf(vaultId);
    std::scoped_lock lock(t.mutex);
    return t.claiming;
}

uint32_t retentionCeiling() { return osd::ceiling(); }

// ---- read-outs

Record record(const uint32_t vaultId) { return osd::requireRecord(vaultId); }

// ---- ending

void close(const uint32_t vaultId) {
    const auto record = osd::requireRecord(vaultId);
    if (!osd::Query::close(vaultId)) return;   // closed already
    vh::audit::record({.action = "opaque.vault.close", .actor = "this server", .vault_id = vaultId,
                       .details = {{"owner_node", record.owner.node_id}}},
                      fmt::format("[opaque] vault {} is closed: it takes no more instructions from its key owner {} and "
                                  "serves nothing; its ciphertext is kept for this server's operator",
                                  vaultId, record.owner.node_id));
}

RemoveResult remove(const uint32_t vaultId) {
    const auto record = osd::requireRecord(vaultId);
    std::optional<vh::db::query::vault::Opaque::Removed> removed;
    {
        // A write's publish step in progress finishes first; a dump refuses this (busy) rather than being cut short.
        osd::WriteTurn turn(vaultId);
        removed = osd::Query::remove(vaultId);
    }
    if (!removed) throw vh::ops::NotFound(fmt::format("no opaque vault with ID {}", vaultId));
    retired(vaultId);
    try {
        (void)vh::vault::retention::removeVaultDirectory(vh::paths::getBackingPath(), record.backing_alias);
    } catch (const std::exception& e) {
        // The rows are gone (nothing serves or counts the bytes); the directory is left and said.
        log::Registry::storage()->warn("[opaque] vault {}: its rows were removed but its backing directory was not: {}",
                                       vaultId, e.what());
    }
    RemoveResult out{.objects = removed->objects, .generations = removed->generations,
                     .bytes = removed->object_bytes + removed->manifest_bytes};
    vh::audit::record({.action = "opaque.vault.remove", .actor = "this server", .vault_id = vaultId,
                       .details = {{"owner_node", record.owner.node_id}, {"objects", out.objects},
                                   {"generations", out.generations}, {"bytes", out.bytes}}},
                      fmt::format("[opaque] vault {} was removed with its {} object(s) and {} manifest generation(s) "
                                  "({} bytes)",
                                  vaultId, out.objects, out.generations, out.bytes));
    return out;
}

// ---- claiming (#554)

struct ClaimTurn::Impl {
    osd::Turns& turns;
};

ClaimTurn::ClaimTurn(const uint32_t vaultId) {
    auto& t = osd::turnsOf(vaultId);
    std::unique_lock lock(t.mutex);
    if (t.dumps > 0) throw osd::busy(vaultId);
    if (t.claiming) throw osd::beingClaimed(vaultId);
    // A write's publish step in progress (none should run on a closed vault) finishes first.
    t.changed.wait(lock, [&] { return t.dumps > 0 || t.claiming || !t.writing; });
    if (t.dumps > 0) throw osd::busy(vaultId);
    if (t.claiming) throw osd::beingClaimed(vaultId);
    t.claiming = true;
    impl_ = std::make_unique<Impl>(Impl{t});
}

ClaimTurn::~ClaimTurn() {
    {
        std::scoped_lock lock(impl_->turns.mutex);
        impl_->turns.claiming = false;
    }
    impl_->turns.changed.notify_all();
}

std::optional<RemoveResult> removeRows(pqxx::transaction_base& txn, const uint32_t vaultId) {
    const auto removed = osd::Query::remove(txn, vaultId);
    if (!removed) return std::nullopt;
    return RemoveResult{.objects = removed->objects, .generations = removed->generations,
                        .bytes = removed->object_bytes + removed->manifest_bytes};
}

std::optional<bool> lockClosed(pqxx::transaction_base& txn, const uint32_t vaultId) {
    return osd::Query::lockClosed(txn, vaultId);
}

void claimed(const uint32_t vaultId, const std::string& ownerNode, const RemoveResult& removed,
             const uint32_t restoredVaultId) {
    retired(vaultId);
    vh::audit::record({.action = "opaque.vault.claim", .actor = "this server", .vault_id = vaultId,
                       .details = {{"owner_node", ownerNode}, {"restored_vault", restoredVaultId},
                                   {"objects", removed.objects}, {"generations", removed.generations},
                                   {"bytes", removed.bytes}}},
                      fmt::format("[opaque] vault {} was claimed here: restored as vault {} with its recovery material, "
                                  "its {} object(s) and {} manifest generation(s) ({} bytes) no longer held as an opaque "
                                  "copy",
                                  vaultId, restoredVaultId, removed.objects, removed.generations, removed.bytes));
}

std::optional<Record> find(const ObjectId& vaultUid) {
    const auto id = osd::Query::idByUid(vaultUid);
    if (!id) return std::nullopt;
    auto found = osd::Query::get(*id);
    if (!found) return std::nullopt;
    return osd::withEffective(std::move(*found));
}

namespace opaque_store_detail {
Readout readoutOf(const Record& record) {
    const auto usage = Query::usage(record.vault_id);
    Readout out{.vault_id = record.vault_id, .vault_uid = record.vault_uid, .display_name = record.display_name,
                .owner = record.owner, .storage_bytes = usage.object_bytes + usage.manifest_bytes,
                .object_count = usage.object_count, .staged_count = usage.staged_count,
                .retention = record.retention, .created_at = record.created_at, .closed_at = record.closed_at};
    if (record.head) out.last_generation = Query::generation(record.vault_id, *record.head);
    return out;
}
}

Readout readout(const uint32_t vaultId) { return osd::readoutOf(osd::requireRecord(vaultId)); }

std::vector<Readout> readouts() {
    std::vector<Readout> out;
    for (const auto& r : osd::Query::list()) out.push_back(osd::readoutOf(osd::withEffective(r)));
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

// The archive is POSIX ustar, written forward into a DumpSink (vault/opaque/Ustar.hpp).
constexpr std::size_t kBlock = kUstarBlock;

uint64_t padded(const uint64_t size) { return (size + kBlock - 1) / kBlock * kBlock; }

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
        const auto h = ustarHeader(name, 0, true, mtime);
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
    const auto h = ustarHeader(m.name, m.size, false, m.mtime);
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

    (void)osd::requireRecord(vaultId);   // NotFound before it holds anything
    const osd::DumpTurn turn(vaultId);
    const auto record = osd::requireRecord(vaultId);   // the head as of the cut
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
    w.bytes(ustarHeader(root + "/" + std::string(kDumpIndexName), indexBytes, false, dumpedAt));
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
    const auto index = vh::bounded_json::parse(text);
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
