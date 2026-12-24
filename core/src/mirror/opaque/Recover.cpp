#include "mirror/opaque/Recover.hpp"

#include "crypto/id/Generator.hpp"
#include "crypto/util/encrypt.hpp"
#include "crypto/util/hash.hpp"
#include "db/Transactions.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/peer/Peer.hpp"
#include "json/Bounded.hpp"
#include "log/Registry.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "peer/OpaqueClient.hpp"
#include "peer/Transfers.hpp"
#include "platform/Durable.hpp"
#include "vault/Content.hpp"
#include "vault/Retention.hpp"
#include "vault/opaque/Gate.hpp"
#include "vault/opaque/Store.hpp"
#include "vault/opaque/Ustar.hpp"

#include <paths.h>
#include <vl/keykit/kev1.hpp>
#include <vl/keykit/uid.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>
#include <vl/vaultfmt/manifest/Reader.hpp>

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <sodium.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace vh::mirror::opaque::recover {

namespace opaque_recover_detail {

namespace mf = vl::vaultfmt::manifest;
namespace lane = vh::peer::opaque;
namespace sfs = std::filesystem;
using json = nlohmann::json;

constexpr std::string_view kStagingPrefix = ".opaque-recover-";
constexpr std::chrono::seconds kWireTimeout{30};
constexpr unsigned kLaneAttempts = 3;   // a download that breaks off is resumed this often
constexpr uint64_t kMaxEnvelopeBytes = 1024;   // vault::recover's bound on an envelope

std::mutex& runMutex() {
    static std::mutex m;
    return m;
}

std::mutex& hookMutex() {
    static std::mutex m;
    return m;
}
std::function<void()>& beforeLane() {
    static std::function<void()> f;
    return f;
}

std::string idText(const ObjectId& id) { return vl::keykit::toBase32(id); }

[[noreturn]] void refuse(const std::string_view code, const std::string& message) {
    throw ops::Refused(std::string(code), message);
}

std::string randomHex(const std::size_t bytes) {
    std::vector<uint8_t> b(bytes);
    randombytes_buf(b.data(), b.size());
    std::string out(bytes * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), b.data(), b.size());
    out.pop_back();
    return out;
}

std::vector<uint8_t> readAll(const sfs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("a staged file can't be read back");
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

struct Fd {
    int v{-1};
    explicit Fd(const int fd) : v(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() {
        if (v >= 0) ::close(v);
    }
};

void writeAll(const int fd, std::span<const uint8_t> bytes) {
    while (!bytes.empty()) {
        const auto n = ::write(fd, bytes.data(), bytes.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("writing a staged file failed: ") + std::strerror(errno));
        }
        bytes = bytes.subspan(static_cast<std::size_t>(n));
    }
}

// ---- the sources read over the link: the key owner's own (LinkSource) and a verified claim's (ClaimSource)

class LaneSource : public Source {
public:
    LaneSource(vh::peer::Record peer, const ObjectId& vaultUid, std::unique_ptr<Staging> staging)
        : peer_(std::move(peer)), vaultUid_(vaultUid), staging_(std::move(staging)) {
        if (!mirror::opaque::publisher::laneOverridden())
            if (const auto links = vh::peer::linkService()) {
                // A person is waiting: the interactive priority, as an open through the mount.
                slot_ = links->transfers().acquire(peer_.id, vh::peer::TransferPriority::Interactive,
                                                   std::chrono::steady_clock::now() + std::chrono::seconds(60));
                if (!slot_) refuse(kSourceUnreachable, "no transfer slot to the server holding the copy came free");
            }
        lane_ = mirror::opaque::publisher::laneTo(peer_);
    }

    ObjectId vaultUid() const override { return vaultUid_; }
    Staging& staging() override { return *staging_; }

    const Held& held() override {
        if (read_) return held_;
        const auto gens = ask(wire::kGenerations, uid());
        for (const auto& g : gens.at("generations")) {
            replay::HostGeneration h{g.at("generation").get<uint64_t>(), g.at("hash").get<std::string>(), std::nullopt};
            if (g.contains("parent_hash")) h.parent_hash = g.at("parent_hash").get<std::string>();
            held_.generations.push_back(std::move(h));
        }
        json page = uid();
        page["limit"] = wire::kMaxListEntries;
        for (;;) {
            const auto a = ask(wire::kObjects, page);
            for (const auto& o : a.at("objects"))
                held_.objects[*vl::keykit::fromBase32(o.at("id").get<std::string>())] =
                    ObjectFacts{o.at("size").get<uint64_t>(), o.at("hash").get<std::string>()};
            if (!a.contains("next_seq")) break;
            page["after_seq"] = a.at("next_seq");
            page["after_id"] = a.at("next_id");
        }
        read_ = true;
        return held_;
    }

    void stageGeneration(const uint64_t generation) override {
        const auto path = staging_->manifestPath(generation);
        if (sfs::exists(path)) return;
        const auto& h = held();
        const auto it = std::ranges::find(h.generations, generation, &replay::HostGeneration::generation);
        if (it == h.generations.end())
            refuse(kGenerationNotHeld, fmt::format("the copy no longer holds manifest generation {}", generation));
        download(lane::generationAddress(vaultUid_, generation), {0, it->hash}, path, true,
                 fmt::format("manifest generation {}", generation));
    }

    void stageObject(const ObjectId& id) override {
        const auto path = staging_->objectPath(id);
        if (sfs::exists(path)) return;
        const auto& h = held();
        const auto it = h.objects.find(id);
        if (it == h.objects.end())
            refuse(kGenerationIncomplete, fmt::format("the copy does not hold object {}", idText(id)));
        download(lane::objectAddress(vaultUid_, id), it->second, path, false, "object " + idText(id));
    }

protected:
    // What a not_found from the holder means for this source.
    [[noreturn]] virtual void notServed() const = 0;
    // Whether the lane's not_found means the same (a claim that ended there); the key owner's reads keep slice F's
    // answer for it (host_unreachable naming the code).
    [[nodiscard]] virtual bool laneNotFoundIsNotServed() const { return false; }

    json uid() const { return {{"vault_uid", vl::keykit::toBase32(vaultUid_)}}; }

    json ask(const std::string_view command, const json& payload) const {
        const auto a = wire::request(peer_.id, command, payload, kWireTimeout);
        if (!a) refuse(kSourceUnreachable, fmt::format("{}: no answer from the server holding the copy", command));
        if (a->value("status", "") != "OK") {
            const auto code = a->contains("data") && a->at("data").is_object() ? a->at("data").value("code", "") : "";
            if (code == "not_found") notServed();
            if (code == vh::vault::opaque::kBusy)
                refuse(kSourceBusy, "the copy is busy on its server (a dump); try again");
            refuse(kSourceUnreachable, fmt::format("{}: the server holding the copy refused ({})", command,
                                                   a->value("error", code)));
        }
        const auto data = a->contains("data") && a->at("data").is_object() ? a->at("data") : json::object();
        try {
            return wire::parseReply(command, data);
        } catch (const ops::Invalid& e) {
            refuse(kSourceUnreachable, std::string("the copy's server answered out of protocol: ") + e.what());
        }
    }

    // `facts.size` 0 for a generation: its size comes from the listing's hash check alone (the GET states it).
    void download(const lane::Address& address, const ObjectFacts& facts, const sfs::path& path, const bool manifest,
                  const std::string& what) {
        const auto part = sfs::path(path.string() + ".part");
        std::error_code ec;
        sfs::remove(part, ec);
        Fd fd(::open(part.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        if (fd.v < 0) throw std::runtime_error(std::string("a staging file can't be created: ") + std::strerror(errno));
        crypto::hash::Blake2bStream hasher;
        uint64_t written = 0;
        std::optional<uint64_t> total;
        const auto damaged = manifest ? kManifestDamaged : kObjectDamaged;
        for (unsigned attempt = 1;; ++attempt) {
            {
                std::scoped_lock lock(hookMutex());
                if (beforeLane()) beforeLane()();
            }
            lane::GetOptions options{.offset = written, .expected_hash = facts.hash, .expected_size = total};
            if (!manifest) options.expected_size = facts.size;
            const auto r = lane::get(*lane_, address, options, [&](const std::span<const uint8_t> bytes) {
                writeAll(fd.v, bytes);
                hasher.update(bytes);
                written += bytes.size();
            });
            if (r.total) total = r.total;
            if (r.outcome == lane::Outcome::Complete) break;
            switch (r.outcome) {
                case lane::Outcome::Interrupted:
                    if (attempt < kLaneAttempts) continue;
                    refuse(kSourceUnreachable, fmt::format("{}: the transfer broke off {} times", what, attempt));
                case lane::Outcome::NotHeld:
                    refuse(kGenerationIncomplete, fmt::format("the copy no longer holds {}", what));
                case lane::Outcome::Damaged:
                    refuse(damaged, fmt::format("the copy's server holds {} damaged", what));
                case lane::Outcome::Busy: refuse(kSourceBusy, "the copy is busy on its server; try again");
                case lane::Outcome::Refused:
                    if (r.code == "etag_mismatch" || r.code == "size_mismatch" || r.code == "too_long")
                        refuse(damaged, fmt::format("the copy's server holds other bytes for {} than it lists", what));
                    if (r.code == lane::kNotFound && laneNotFoundIsNotServed()) notServed();
                    refuse(kSourceUnreachable, fmt::format("{}: refused ({})", what, r.code));
                default:
                    refuse(kSourceUnreachable, fmt::format("{}: {}", what, r.error.empty()
                                                                               ? std::string(lane::toString(r.outcome))
                                                                               : r.error));
            }
        }
        if (hasher.hexDigest() != facts.hash || (!manifest && written != facts.size) || (total && written != *total))
            refuse(damaged, fmt::format("the bytes the copy sent for {} are not the ones it lists", what));
        if (vh::platform::durable::sync(fd.v) != 0) throw std::runtime_error("a staging file can't be flushed");
        sfs::rename(part, path);
    }

    vh::peer::Record peer_;
    ObjectId vaultUid_;
    std::unique_ptr<Staging> staging_;
    vh::peer::Transfers::Slot slot_{};
    std::unique_ptr<lane::Transport> lane_;
    Held held_{};
    bool read_{false};
};

// The key owner reading its own copy back (slice F).
class LinkSource final : public LaneSource {
public:
    LinkSource(db::query::mirror::OpaqueLink link, vh::peer::Record peer, std::unique_ptr<Staging> staging)
        : LaneSource(std::move(peer), link.vault_uid, std::move(staging)), link_(std::move(link)),
          publish_(db::query::mirror::OpaqueLinkPublish::get(link_.id)) {}

    std::string_view kind() const override { return "link"; }
    std::optional<std::string> linkUid() const override { return link_.link_uid; }
    replay::Recorded recorded() const override { return {publish_.head_generation, publish_.head_hash}; }
    std::optional<uint64_t> incompleteThrough() const override { return publish_.incomplete_through; }
    replay::KeptHash kept() const override {
        if (!link_.vault_id) return {};
        return [vaultId = *link_.vault_id](const uint64_t g) -> std::optional<std::string> {
            const auto ours = db::query::mirror::OpaqueChain::generation(vaultId, g, false);
            return ours ? std::optional<std::string>(ours->hash) : std::nullopt;
        };
    }

private:
    [[noreturn]] void notServed() const override {
        refuse(kNotLinked, "the server holding the copy does not serve it to this server (it is not the key owner it "
                           "recorded: re-binding a rebuilt server to a copy is not built)");
    }

    db::query::mirror::OpaqueLink link_;
    db::query::mirror::LinkPublish publish_;
};

// A claimant reading an orphaned copy another server holds, after that server verified its claim token (Orphans.hpp).
// No record of the copy exists here: freshness unverified, as for a dump. The claim is ended there with this source.
class ClaimSource final : public LaneSource {
public:
    ClaimSource(vh::peer::Record holder, const uint32_t copy, orphans::Granted granted, std::unique_ptr<Staging> staging)
        : LaneSource(holder, granted.vault_uid, std::move(staging)), holder_(std::move(holder)), copy_(copy),
          claim_(std::move(granted.claim)) {}
    ~ClaimSource() override { orphans::endClaimOn(holder_, claim_); }
    ClaimSource(const ClaimSource&) = delete;
    ClaimSource& operator=(const ClaimSource&) = delete;

    std::string_view kind() const override { return "orphan"; }
    std::optional<OrphanRef> orphan() const override {
        return OrphanRef{.peer_id = holder_.id, .peer_name = holder_.name, .copy = copy_, .claim = claim_};
    }

private:
    [[nodiscard]] bool laneNotFoundIsNotServed() const override { return true; }
    [[noreturn]] void notServed() const override {
        refuse(orphans::kClaimEnded, "the server holding the copy no longer serves it to this server (the claim "
                                     "expired there, or its operator removed the copy); nothing was written");
    }

    vh::peer::Record holder_;
    uint32_t copy_{};
    std::string claim_;
};

// ---- the dump source

class DumpSource final : public Source {
public:
    DumpSource(std::unique_ptr<Staging> staging, const ObjectId& uid, Held held)
        : staging_(std::move(staging)), uid_(uid), held_(std::move(held)) {}

    std::string_view kind() const override { return "dump"; }
    ObjectId vaultUid() const override { return uid_; }
    const Held& held() override { return held_; }
    Staging& staging() override { return *staging_; }

    void stageGeneration(const uint64_t generation) override {
        if (held_.damaged_generations.contains(generation))
            refuse(kManifestDamaged, fmt::format("the dump holds manifest generation {} damaged", generation));
        if (!sfs::exists(staging_->manifestPath(generation)))
            refuse(kGenerationNotHeld, fmt::format("the dump does not hold manifest generation {}", generation));
    }

    void stageObject(const ObjectId& id) override {
        if (held_.damaged.contains(id))
            refuse(kObjectDamaged, fmt::format("the dump holds object {} damaged", idText(id)));
        if (!held_.objects.contains(id) || !sfs::exists(staging_->objectPath(id)))
            refuse(kGenerationIncomplete, fmt::format("the dump does not hold object {}", idText(id)));
    }

private:
    std::unique_ptr<Staging> staging_;
    ObjectId uid_;
    Held held_;
};

// ---- the held source (claiming a kept copy)

constexpr std::string_view kClaimPrefix = ".opaque-claim-";

std::function<void(std::string_view)>& claimHook() {
    static std::function<void(std::string_view)> f;
    return f;
}

class HeldSource final : public Source {
public:
    HeldSource(vh::vault::opaque::Record record, std::unique_ptr<Staging> staging)
        : record_(std::move(record)), staging_(std::move(staging)) {
        // Hard links take no space of their own: only when the held files and the staging share a filesystem.
        struct stat a {}, b {};
        inPlace_ = ::stat(vh::vault::opaque::vaultDirectory(record_).c_str(), &a) == 0 &&
                   ::stat(staging_->root().c_str(), &b) == 0 && a.st_dev == b.st_dev;
    }

    std::string_view kind() const override { return "held"; }
    ObjectId vaultUid() const override { return record_.vault_uid; }
    std::optional<uint32_t> heldVaultId() const override { return record_.vault_id; }
    bool stagesInPlace() const override { return inPlace_; }
    Staging& staging() override { return *staging_; }

    const Held& held() override {
        if (read_) return held_;
        namespace store = vh::vault::opaque;
        for (const auto& g : store::generations(record_.vault_id)) {
            held_.generations.push_back({g.generation, g.hash, g.parent_hash});
            generationSize_[g.generation] = g.size;
            if (!present(store::manifestPath(record_, g.generation), g.size))
                held_.damaged_generations.insert(g.generation);
        }
        for (const auto& o : store::objects(record_.vault_id)) {
            if (present(store::objectPath(record_, o.id), o.size)) held_.objects[o.id] = ObjectFacts{o.size, o.hash};
            else held_.damaged.insert(o.id);
        }
        if (!held_.damaged.empty() || !held_.damaged_generations.empty())
            log::Registry::storage()->warn("[opaque] Opaque vault {} holds {} object(s) and {} manifest generation(s) "
                                           "missing or of another size than recorded; they are not used",
                                           record_.vault_id, held_.damaged.size(), held_.damaged_generations.size());
        read_ = true;
        return held_;
    }

    void stageGeneration(const uint64_t generation) override {
        const auto path = staging_->manifestPath(generation);
        if (sfs::exists(path)) return;
        const auto& h = held();
        if (h.damaged_generations.contains(generation))
            refuse(kManifestDamaged, fmt::format("the copy holds manifest generation {} damaged", generation));
        const auto it = std::ranges::find(h.generations, generation, &replay::HostGeneration::generation);
        if (it == h.generations.end())
            refuse(kGenerationNotHeld, fmt::format("the copy does not hold manifest generation {}", generation));
        stage(vh::vault::opaque::manifestPath(record_, generation), path,
              ObjectFacts{generationSize_.at(generation), it->hash}, true,
              fmt::format("manifest generation {}", generation));
    }

    void stageObject(const ObjectId& id) override {
        const auto path = staging_->objectPath(id);
        if (sfs::exists(path)) return;
        const auto& h = held();
        if (h.damaged.contains(id)) refuse(kObjectDamaged, fmt::format("the copy holds object {} damaged", idText(id)));
        const auto it = h.objects.find(id);
        if (it == h.objects.end())
            refuse(kGenerationIncomplete, fmt::format("the copy does not hold object {}", idText(id)));
        stage(vh::vault::opaque::objectPath(record_, id), path, it->second, false, "object " + idText(id));
    }

private:
    static bool present(const sfs::path& path, const uint64_t size) {
        struct stat st {};
        return ::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && static_cast<uint64_t>(st.st_size) == size;
    }

    // `to` holds the held file's bytes, checked against the store's record: a hard link to it (a copy where the
    // filesystem can't link). The held file is only ever read, never moved, written or removed.
    void stage(const sfs::path& from, const sfs::path& to, const ObjectFacts& facts, const bool manifest,
               const std::string& what) {
        const auto damaged = manifest ? kManifestDamaged : kObjectDamaged;
        const auto part = sfs::path(to.string() + ".part");
        std::error_code ec;
        sfs::remove(part, ec);
        if (::link(from.c_str(), part.c_str()) != 0) {
            const int err = errno;
            if (err == ENOENT) refuse(damaged, fmt::format("the copy no longer holds {} on disk", what));
            if (err != EXDEV && err != EPERM && err != EMLINK && err != ENOTSUP)
                throw std::system_error(err, std::generic_category(), "link a held file into the staging");
            copyFile(from, part);
        }
        Fd fd(::open(part.c_str(), O_RDONLY | O_CLOEXEC));
        if (fd.v < 0) throw std::system_error(errno, std::generic_category(), "open a staged file");
        struct stat st {};
        if (::fstat(fd.v, &st) != 0) throw std::system_error(errno, std::generic_category(), "stat a staged file");
        if (static_cast<uint64_t>(st.st_size) != facts.size || crypto::hash::blake2bFd(fd.v) != facts.hash) {
            sfs::remove(part, ec);
            refuse(damaged, fmt::format("the copy holds other bytes for {} than it recorded", what));
        }
        sfs::rename(part, to);
    }

    static void copyFile(const sfs::path& from, const sfs::path& to) {
        Fd in(::open(from.c_str(), O_RDONLY | O_CLOEXEC));
        if (in.v < 0) throw std::system_error(errno, std::generic_category(), "open a held file");
        Fd out(::open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        if (out.v < 0) throw std::system_error(errno, std::generic_category(), "create a staging file");
        std::array<uint8_t, 64 * 1024> buffer{};
        for (;;) {
            const auto n = ::read(in.v, buffer.data(), buffer.size());
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) throw std::system_error(errno, std::generic_category(), "read a held file");
            if (n == 0) break;
            writeAll(out.v, std::span<const uint8_t>(buffer.data(), static_cast<std::size_t>(n)));
        }
        if (vh::platform::durable::sync(out.v) != 0) throw std::runtime_error("a staging file can't be flushed");
    }

    vh::vault::opaque::Record record_;
    std::unique_ptr<Staging> staging_;
    std::map<uint64_t, uint64_t> generationSize_{};
    Held held_{};
    bool read_{false};
    bool inPlace_{false};
};

// ---- the archive

std::optional<uint64_t> octal(const uint8_t* field, const std::size_t width) {
    uint64_t v = 0;
    std::size_t i = 0;
    while (i < width && field[i] == ' ') ++i;
    bool digits = false;
    for (; i < width && field[i] >= '0' && field[i] <= '7'; ++i) {
        if (v > (UINT64_MAX >> 3)) return std::nullopt;
        v = (v << 3) | static_cast<uint64_t>(field[i] - '0');
        digits = true;
    }
    for (; i < width; ++i)
        if (field[i] != '\0' && field[i] != ' ') return std::nullopt;
    if (!digits) return std::nullopt;
    return v;
}

std::optional<uint64_t> sizeOf(const uint8_t* field) {
    if (field[0] & 0x80) {   // base-256 (vault/opaque/Ustar.hpp): the rest big-endian
        uint64_t v = 0;
        for (std::size_t i = 1; i < 12; ++i) {
            if (v > (UINT64_MAX >> 8)) return std::nullopt;
            v = (v << 8) | field[i];
        }
        if ((field[0] & 0x7f) != 0) return std::nullopt;
        return v;
    }
    return octal(field, 12);
}

std::string fieldText(const uint8_t* field, const std::size_t width) {
    std::size_t n = 0;
    while (n < width && field[n] != '\0') ++n;
    return {reinterpret_cast<const char*>(field), n};
}

bool decimal(const std::string_view s, uint64_t& out) {
    if (s.empty() || s.size() > 19 || s[0] == '0') return false;
    out = 0;
    for (const auto c : s) {
        if (c < '0' || c > '9') return false;
        out = out * 10 + static_cast<uint64_t>(c - '0');
    }
    return out >= 1;
}

}

// ---- Staging

std::unique_ptr<Staging> Staging::create() {
    using namespace opaque_recover_detail;
    std::unique_lock lock(runMutex(), std::try_to_lock);
    if (!lock.owns_lock())
        refuse(kRecoveryRunning, "another recovery from an opaque copy is running on this server; try again once it "
                                 "has finished");
    const auto parent = vh::paths::getBackingPath();
    sfs::create_directories(parent);
    // What an interrupted claim left (none runs now: the lock above), then what an interrupted recovery left.
    (void)sweepClaims();
    std::error_code ec;
    for (const auto& e : sfs::directory_iterator(parent, ec))
        if (e.path().filename().string().starts_with(kStagingPrefix)) {
            std::error_code rm;
            sfs::remove_all(e.path(), rm);
            log::Registry::storage()->info("[opaque] Removed the staging an interrupted recovery left ({})",
                                           rm ? rm.message() : std::string("done"));
        }
    const auto root = parent / (std::string(kStagingPrefix) + randomHex(8));
    sfs::create_directory(root);
    sfs::permissions(root, sfs::perms::owner_all, sfs::perm_options::replace);
    sfs::create_directory(root / "objects");
    sfs::create_directory(root / "manifests");
    return std::unique_ptr<Staging>(new Staging(root, std::move(lock)));
}

Staging::Staging(std::filesystem::path root, std::unique_lock<std::mutex> lock)
    : root_(std::move(root)), lock_(std::move(lock)) {}

Staging::~Staging() {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
    if (ec)
        log::Registry::storage()->warn("[opaque] A recovery's staging could not be removed ({}); the next recovery "
                                       "removes it",
                                       ec.message());
}

std::filesystem::path Staging::objectPath(const ObjectId& id) const {
    return root_ / "objects" / opaque_recover_detail::idText(id);
}

std::filesystem::path Staging::manifestPath(const uint64_t generation) const {
    return root_ / "manifests" / std::to_string(generation);
}

uint64_t Staging::available() const {
    std::error_code ec;
    const auto s = std::filesystem::space(root_, ec);
    return ec ? 0 : s.available;
}

// ---- the link

std::unique_ptr<Source> linkSource(const std::string& linkRef, std::unique_ptr<Staging> staging) {
    using namespace opaque_recover_detail;
    using L = db::query::mirror::OpaqueLinks;
    std::optional<db::query::mirror::OpaqueLink> link;
    if (!linkRef.empty() && std::ranges::all_of(linkRef, [](const unsigned char c) { return std::isdigit(c); })) {
        if (linkRef.size() <= 9) link = L::byId(static_cast<uint32_t>(std::stoul(linkRef)));
    } else if (linkRef.size() == 36 && std::ranges::all_of(linkRef, [](const unsigned char c) {
                   return std::isxdigit(c) || c == '-';
               })) {
        link = L::byUid(linkRef, "core");
    }
    if (!link || link->side != "core")
        throw ops::NotFound("no opaque copy offered by this server has that id: " + linkRef);
    if (link->state != "linked")
        refuse(kNotLinked, fmt::format("opaque copy {} is {}, not an accepted copy: nothing can be read from it",
                                       link->link_uid, link->state));
    const auto peer = db::query::peer::Peers::byId(link->peer_id);
    if (!peer || peer->revoked())
        refuse(kNotLinked, fmt::format("the server holding opaque copy {} is no longer linked", link->link_uid));
    const auto t = wire::transport();
    if (!t.upSince || !t.upSince(peer->id)) refuse(kLinkDown, "the link to the server holding the copy is down");
    if (!t.supports || !t.supports(peer->id, vh::peer::kFeatureOpaqueCopy))
        refuse(kNotSupported, "the server holding the copy does not say it serves opaque copies");
    if (!staging) staging = Staging::create();
    return std::make_unique<LinkSource>(*link, *peer, std::move(staging));
}

std::unique_ptr<Source> orphanSource(const vh::peer::Record& holder, const uint32_t copy,
                                     const std::vector<std::string>& tokens,
                                     const std::vector<ObjectId>& derivedFor, std::unique_ptr<Staging> staging) {
    using namespace opaque_recover_detail;
    if (holder.revoked()) refuse(kNotLinked, "the server holding the copy is no longer linked");
    if (tokens.empty() || tokens.size() > wire::kMaxClaimTokens)
        throw std::logic_error("a claim presents 1 to wire::kMaxClaimTokens tokens");
    // Staging first: one recovery at a time here, before anything is asked of the holder.
    if (!staging) staging = Staging::create();
    auto granted = orphans::claimOn(holder, copy, tokens);
    // The holder verified a token derived under one of these uids; any other uid is not the vault the tokens prove.
    if (std::ranges::find(derivedFor, granted.vault_uid) == derivedFor.end()) {
        orphans::endClaimOn(holder, granted.claim);
        refuse(kSourceUnreachable, "the server holding the copy named a vault the claim tokens were not derived for");
    }
    const auto claim = granted.claim;
    try {
        return std::make_unique<ClaimSource>(holder, copy, std::move(granted), std::move(staging));
    } catch (...) {
        orphans::endClaimOn(holder, claim);   // no transfer slot came free: the claim ends there now, not by idling
        throw;
    }
}

// ---- the dump

struct DumpReader::State {
    std::unique_ptr<Staging> staging;
    uint64_t received{};
    enum class Phase { Header, Data, Pad, End } phase{Phase::Header};
    std::array<uint8_t, vh::vault::opaque::kUstarBlock> block{};
    std::size_t fill{};
    uint64_t remaining{}, pad{};
    unsigned zeros{};

    enum class Kind { None, Object, Manifest, Index } kind{Kind::None};
    ObjectId id{};
    uint64_t generation{};
    std::unique_ptr<opaque_recover_detail::Fd> fd{};
    std::unique_ptr<crypto::hash::Blake2bStream> hasher{};
    uint64_t size{};
    std::string index{};
    bool indexSeen{false};

    std::optional<std::string> root{};
    std::map<ObjectId, ObjectFacts> objects{};
    std::map<uint64_t, ObjectFacts> manifests{};
};

DumpReader::DumpReader(std::unique_ptr<Staging> staging) : state_(std::make_unique<State>()) {
    state_->staging = staging ? std::move(staging) : Staging::create();
}

DumpReader::~DumpReader() = default;

uint64_t DumpReader::received() const { return state_->received; }

void DumpReader::write(std::span<const uint8_t> bytes) {
    using namespace opaque_recover_detail;
    auto& s = *state_;
    using Phase = State::Phase;
    using Kind = State::Kind;
    const auto malformed = [](const std::string& why) { refuse(kDumpMalformed, "not an opaque vault dump this server "
                                                                               "can read: " + why); };

    const auto endMember = [&] {
        if (s.kind == Kind::Object || s.kind == Kind::Manifest) {
            if (vh::platform::durable::sync(s.fd->v) != 0) throw std::runtime_error("a staging file can't be flushed");
            s.fd.reset();
            const ObjectFacts facts{s.size, s.hasher->hexDigest()};
            if (s.kind == Kind::Object) s.objects[s.id] = facts;
            else s.manifests[s.generation] = facts;
            s.hasher.reset();
        }
        s.kind = Kind::None;
    };

    const auto header = [&] {
        const auto* h = s.block.data();
        if (std::all_of(s.block.begin(), s.block.end(), [](const uint8_t b) { return b == 0; })) {
            if (++s.zeros == 2) s.phase = Phase::End;
            return;
        }
        if (s.zeros) malformed("a member follows an end-of-archive block");
        unsigned sum = 0;
        for (std::size_t i = 0; i < s.block.size(); ++i) sum += (i >= 148 && i < 156) ? ' ' : h[i];
        const auto stated = octal(h + 148, 8);
        if (!stated || *stated != sum) malformed("a member header's checksum is wrong");
        if (std::memcmp(h + 257, "ustar", 5) != 0) malformed("a member header is not ustar");
        auto name = fieldText(h, 100);
        if (const auto prefix = fieldText(h + 345, 155); !prefix.empty()) name = prefix + "/" + name;
        const auto size = sizeOf(h + 124);
        if (!size) malformed("a member's size is unreadable");
        const auto type = h[156];
        const auto slash = name.find('/');
        const auto top = name.substr(0, slash);
        if (!top.starts_with(vh::vault::opaque::kDumpRootPrefix) ||
            !vl::keykit::fromBase32(top.substr(vh::vault::opaque::kDumpRootPrefix.size())))
            malformed("a member is outside the dump's top directory");
        if (s.root && *s.root != top) malformed("the archive holds more than one dump");
        s.root = top;
        const auto rest = slash == std::string::npos ? std::string() : name.substr(slash + 1);
        if (type == '5') {
            if (rest != "" && rest != "objects/" && rest != "manifests/" && rest != "objects" && rest != "manifests")
                malformed("a directory the dump does not have: " + rest);
            if (*size != 0) malformed("a directory member with a size");
            return;
        }
        if (type != '0' && type != '\0') malformed("a member that is not a plain file or directory: " + rest);
        s.size = *size;
        s.remaining = *size;
        s.pad = (vh::vault::opaque::kUstarBlock - (*size % vh::vault::opaque::kUstarBlock)) %
                vh::vault::opaque::kUstarBlock;
        if (rest == vh::vault::opaque::kDumpIndexName) {
            if (s.indexSeen) malformed("two indexes");
            if (*size > kMaxDumpIndexBytes) malformed("the index is too long");
            s.kind = Kind::Index;
            s.indexSeen = true;
            s.index.reserve(static_cast<std::size_t>(*size));
        } else if (rest.starts_with("objects/")) {
            const auto id = vl::keykit::fromBase32(rest.substr(8));
            if (!id || idText(*id) != rest.substr(8)) malformed("an object member's name is not an object id");
            if (s.objects.contains(*id)) malformed("an object appears twice");
            s.kind = Kind::Object;
            s.id = *id;
            s.fd = std::make_unique<Fd>(::open(s.staging->objectPath(*id).c_str(),
                                               O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        } else if (rest.starts_with("manifests/")) {
            uint64_t g = 0;
            if (!decimal(rest.substr(10), g)) malformed("a manifest member's name is not a generation number");
            if (s.manifests.contains(g)) malformed("a manifest generation appears twice");
            s.kind = Kind::Manifest;
            s.generation = g;
            s.fd = std::make_unique<Fd>(::open(s.staging->manifestPath(g).c_str(),
                                               O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        } else {
            malformed("a file the dump does not have: " + rest);
        }
        if (s.fd && s.fd->v < 0) throw std::runtime_error(std::string("a staging file can't be created: ") +
                                                          std::strerror(errno));
        if (s.kind != Kind::Index) s.hasher = std::make_unique<crypto::hash::Blake2bStream>();
        if (s.remaining == 0) {
            endMember();
            s.phase = s.pad ? Phase::Pad : Phase::Header;
        } else {
            s.phase = Phase::Data;
        }
    };

    s.received += bytes.size();
    while (!bytes.empty()) {
        switch (s.phase) {
            case Phase::Header: {
                const auto n = std::min(bytes.size(), s.block.size() - s.fill);
                std::memcpy(s.block.data() + s.fill, bytes.data(), n);
                s.fill += n;
                bytes = bytes.subspan(n);
                if (s.fill == s.block.size()) {
                    s.fill = 0;
                    header();
                }
                break;
            }
            case Phase::Data: {
                const auto n = static_cast<std::size_t>(std::min<uint64_t>(bytes.size(), s.remaining));
                const auto piece = bytes.first(n);
                if (s.kind == Kind::Index) s.index.append(reinterpret_cast<const char*>(piece.data()), piece.size());
                else {
                    writeAll(s.fd->v, piece);
                    s.hasher->update(piece);
                }
                s.remaining -= n;
                bytes = bytes.subspan(n);
                if (s.remaining == 0) {
                    endMember();
                    s.phase = s.pad ? Phase::Pad : Phase::Header;
                }
                break;
            }
            case Phase::Pad: {
                const auto n = static_cast<std::size_t>(std::min<uint64_t>(bytes.size(), s.pad));
                s.pad -= n;
                bytes = bytes.subspan(n);
                if (s.pad == 0) s.phase = Phase::Header;
                break;
            }
            case Phase::End:
                // Writers may pad the archive to a record size with more zeros; nothing else may follow.
                if (std::any_of(bytes.begin(), bytes.end(), [](const uint8_t b) { return b != 0; }))
                    malformed("bytes follow the end of the archive");
                bytes = {};
                break;
        }
    }
}

std::unique_ptr<Source> DumpReader::finish() {
    using namespace opaque_recover_detail;
    auto& s = *state_;
    const auto malformed = [](const std::string& why) { refuse(kDumpMalformed, "not an opaque vault dump this server "
                                                                               "can read: " + why); };
    if (s.phase != State::Phase::End) malformed("the archive ends before its end (truncated)");
    if (!s.indexSeen || !s.root) malformed("the archive has no index (vault.json)");
    json index;
    try {
        index = vh::bounded_json::parse(s.index);
    } catch (const std::exception&) {
        malformed("its index is not JSON");
    }
    if (!index.is_object() || index.value("type", "") != vh::vault::opaque::kDumpType ||
        index.value("v", 0) != vh::vault::opaque::kDumpVersion)
        malformed("its index is not a vh.opaque.dump v1 index");
    Held held;
    ObjectId uid{};
    try {
        const auto parsed = vl::keykit::fromBase32(index.at("vault_uid").get<std::string>());
        if (!parsed || vh::vault::opaque::dumpRootName(*parsed) != *s.root)
            malformed("its index names another vault than its top directory");
        uid = *parsed;
        for (const auto& g : index.at("generations")) {
            const auto number = g.at("generation").get<uint64_t>();
            const ObjectFacts facts{g.at("size").get<uint64_t>(), g.at("hash").get<std::string>()};
            replay::HostGeneration h{number, facts.hash, std::nullopt};
            if (g.contains("parent_hash") && !g.at("parent_hash").is_null())
                h.parent_hash = g.at("parent_hash").get<std::string>();
            const auto staged = s.manifests.find(number);
            if (g.value("damaged", false) || staged == s.manifests.end() || staged->second.size != facts.size ||
                staged->second.hash != facts.hash)
                held.damaged_generations.insert(number);
            held.generations.push_back(std::move(h));
        }
        for (const auto& o : index.at("objects")) {
            const auto id = vl::keykit::fromBase32(o.at("id").get<std::string>());
            if (!id) malformed("its index names a malformed object id");
            const ObjectFacts facts{o.at("size").get<uint64_t>(), o.at("hash").get<std::string>()};
            const auto staged = s.objects.find(*id);
            if (o.value("damaged", false) || staged == s.objects.end() || staged->second.size != facts.size ||
                staged->second.hash != facts.hash)
                held.damaged.insert(*id);
            else
                held.objects[*id] = facts;
        }
    } catch (const ops::Refused&) {
        throw;
    } catch (const std::exception& e) {
        malformed(std::string("its index is incomplete (") + e.what() + ")");
    }
    std::ranges::sort(held.generations, {}, &replay::HostGeneration::generation);
    // Members the index does not vouch for are not used.
    std::error_code ec;
    for (const auto& [id, _] : s.objects)
        if (!held.objects.contains(id)) sfs::remove(s.staging->objectPath(id), ec);
    for (const auto& [g, _] : s.manifests)
        if (held.damaged_generations.contains(g) ||
            std::ranges::find(held.generations, g, &replay::HostGeneration::generation) == held.generations.end())
            sfs::remove(s.staging->manifestPath(g), ec);
    if (!held.damaged.empty() || !held.damaged_generations.empty())
        log::Registry::storage()->warn("[opaque] The dump holds {} object(s) and {} manifest generation(s) damaged; "
                                       "they are not used",
                                       held.damaged.size(), held.damaged_generations.size());
    return std::make_unique<DumpSource>(std::move(s.staging), uid, std::move(held));
}

// ---- choosing

uint64_t choose(Source& source, const std::optional<uint64_t>& requested) {
    using namespace opaque_recover_detail;
    const auto& held = source.held();
    if (held.generations.empty())
        refuse(kCopyEmpty, "the copy holds no manifest generation yet: nothing can be recovered from it");
    if (const auto v = replay::check(source.recorded(), held.generations, source.kept()))
        refuse(v->reason, v->detail + ". Nothing was written; the copy is left as it is");
    const auto head = held.generations.back().generation;
    const auto g = requested.value_or(head);
    if (std::ranges::find(held.generations, g, &replay::HostGeneration::generation) == held.generations.end())
        refuse(kGenerationNotHeld, fmt::format("the copy retains manifest generations {} to {}, not {}",
                                               held.generations.front().generation, head, g));
    if (held.damaged_generations.contains(g))
        refuse(kManifestDamaged, fmt::format("the copy holds manifest generation {} damaged", g));
    return g;
}

// ---- the manifest's store

template <class F>
auto CopyStore::guarded(F&& f) -> decltype(f()) {
    try {
        return f();
    } catch (...) {
        if (!failed_) failed_ = std::current_exception();
        throw;
    }
}

void CopyStore::rethrowIfFailed() const {
    if (failed_) std::rethrow_exception(failed_);
}

std::optional<std::vector<uint8_t>> CopyStore::objectBytes(const ObjectId& id) {
    const auto& held = source_.held();
    const auto facts = held.objects.find(id);
    if (facts == held.objects.end() || facts->second.size > vl::vaultfmt::manifest::kMaxManifestObjectBytes)
        return std::nullopt;
    return guarded([&]() -> std::optional<std::vector<uint8_t>> {
        try {
            source_.stageObject(id);
        } catch (const ops::Refused& e) {
            if (e.code == kGenerationIncomplete) return std::nullopt;   // not held: the loader says what is missing
            throw;
        }
        return opaque_recover_detail::readAll(source_.staging().objectPath(id));
    });
}

std::optional<vl::vaultfmt::manifest::StoredObject> CopyStore::get(const std::string& key,
                                                                   const std::optional<std::string>& versionId) {
    namespace mf = vl::vaultfmt::manifest;
    if (versionId) return std::nullopt;
    if (key == mf::kRootKey) {
        auto bytes = guarded([&] {
            source_.stageGeneration(generation_);
            return opaque_recover_detail::readAll(source_.staging().manifestPath(generation_));
        });
        const auto etag = "\"" + mf::sha256Hex(bytes) + "\"";
        return mf::StoredObject{std::move(bytes), etag, std::nullopt};
    }
    std::optional<ObjectId> id;
    if (const auto sid = mf::sidOfKey(key)) id = vl::keykit::fromBase32(*sid);
    else if (key.starts_with(vl::keykit::kev1::kObjectPrefix)) {
        id = vl::keykit::fromBase32(key.substr(vl::keykit::kev1::kObjectPrefix.size()));
        (void)list(std::string(vl::keykit::kev1::kObjectPrefix));
        if (id && std::ranges::find(*envelopes_, *id) == envelopes_->end()) return std::nullopt;
    }
    if (!id) return std::nullopt;
    auto bytes = objectBytes(*id);
    if (!bytes) return std::nullopt;
    const auto etag = "\"" + mf::sha256Hex(*bytes) + "\"";
    return mf::StoredObject{std::move(*bytes), etag, std::nullopt};
}

std::optional<std::vector<uint8_t>> CopyStore::getRange(const std::string& key, const uint64_t offset,
                                                       const uint64_t length) {
    auto whole = get(key, std::nullopt);
    if (!whole) return std::nullopt;
    auto& b = whole->bytes;
    if (offset >= b.size()) return std::vector<uint8_t>{};
    const auto end = std::min<uint64_t>(b.size(), offset + length);
    return std::vector<uint8_t>(b.begin() + static_cast<std::ptrdiff_t>(offset),
                                b.begin() + static_cast<std::ptrdiff_t>(end));
}

std::string CopyStore::putIfAbsent(const std::string&, const std::vector<uint8_t>&) {
    throw std::logic_error("a recovery never writes to the copy it reads");
}

std::string CopyStore::putIfMatch(const std::string&, const std::vector<uint8_t>&, const std::string&) {
    throw std::logic_error("a recovery never writes to the copy it reads");
}

void CopyStore::remove(const std::string&) { throw std::logic_error("a recovery never writes to the copy it reads"); }

std::vector<vl::vaultfmt::manifest::ListedObject> CopyStore::list(const std::string& prefix) {
    namespace kev1 = vl::keykit::kev1;
    std::vector<vl::vaultfmt::manifest::ListedObject> out;
    if (prefix != kev1::kObjectPrefix) return out;   // content (o/) is addressed by generation here: see the header
    if (!envelopes_) {
        // The copy can't say which objects are envelopes: every small one is read, and kept when its bytes are a KEV1
        // envelope stored under its own content address (kid = base32 of SHA-256(envelope)[0..16)).
        envelopes_.emplace();
        const auto& held = source_.held();
        for (const auto& [id, facts] : held.objects) {
            if (facts.size > opaque_recover_detail::kMaxEnvelopeBytes || held.damaged.contains(id)) continue;
            const auto bytes = objectBytes(id);
            if (bytes && kev1::kid(*bytes) == vl::keykit::toBase32(id)) envelopes_->push_back(id);
        }
    }
    const auto& held = source_.held();
    for (const auto& id : *envelopes_)
        out.push_back(
            {kev1::objectKey(vl::keykit::toBase32(id)), held.objects.at(id).size, std::nullopt, std::nullopt});
    return out;
}

void verifyManifest(CopyStore& store, const ObjectId& vaultUid, const vl::vaultfmt::vhf1::KeyLookup& keys,
                    const uint64_t generation) {
    namespace mf = vl::vaultfmt::manifest;
    using opaque_recover_detail::refuse;
    mf::LoadOptions lo;
    lo.use_provider_versions = false;
    try {
        const auto loaded = mf::load(store, vaultUid, keys, lo);
        if (loaded.acceptance.epoch != generation)
            refuse(kManifestDamaged, fmt::format("the copy's generation {} holds the manifest of epoch {}: it is not "
                                                 "that generation's",
                                                 generation, loaded.acceptance.epoch));
        if (!loaded.issues.empty() || !loaded.blind_ranges.empty()) {
            std::string what;
            for (const auto& i : loaded.issues)
                what += fmt::format("{}segment {}: {}", what.empty() ? "" : "; ", i.sid, i.problem);
            if (what.empty()) what = "part of the tree is in no intact segment";
            refuse(kManifestDamaged,
                   fmt::format("manifest generation {} is not whole in the copy ({})", generation, what));
        }
    } catch (const ops::Refused&) {
        throw;
    } catch (const std::exception& e) {
        refuse(kManifestDamaged, fmt::format("manifest generation {} can't be read from the copy ({})", generation,
                                             e.what()));
    }
}

// ---- the content

std::vector<ContentFile> contentFiles(const vl::vaultfmt::manifest::Content& content,
                                      const std::set<std::string>& skip) {
    namespace mf = vl::vaultfmt::manifest;
    std::unordered_map<std::string, const mf::Entry*> byUid;
    for (const auto& e : content.entries)
        if (!e.trashed && e.kind != mf::EntryKind::Tombstone) byUid[e.uid] = &e;
    const auto pathOf = [&](const mf::Entry& e) {
        std::vector<std::string> parts{e.name};
        auto parent = e.parent;
        for (std::size_t depth = 0; parent && depth < 4096; ++depth) {
            const auto it = byUid.find(*parent);
            if (it == byUid.end() || !it->second->parent) break;
            parts.push_back(it->second->name);
            parent = it->second->parent;
        }
        std::string out;
        for (auto it = parts.rbegin(); it != parts.rend(); ++it) out += "/" + *it;
        return out;
    };
    std::vector<ContentFile> out;
    for (const auto& [uid, e] : byUid) {
        if (e->kind != mf::EntryKind::File || skip.contains(uid)) continue;
        ContentFile f{uid, pathOf(*e), e->size.value_or(0), std::nullopt, std::nullopt, e->key_version.value_or(0)};
        if (f.plaintext_size > 0 && e->generation) {
            f.object = chain::contentId(*e->generation);
            std::vector<uint8_t> salt(e->generation->size() / 2);
            std::size_t len = 0;
            if (sodium_hex2bin(salt.data(), salt.size(), e->generation->data(), e->generation->size(), nullptr, &len,
                               nullptr) == 0 &&
                len == salt.size())
                f.generation_b64 = crypto::util::b64_encode(salt);
        }
        out.push_back(std::move(f));
    }
    std::ranges::sort(out, {}, &ContentFile::path);
    return out;
}

Missing missing(Source& source, const std::vector<ContentFile>& files) {
    const auto& held = source.held();
    Missing out;
    for (const auto& f : files) {
        const bool lacking =
            f.plaintext_size > 0 && (!f.object || !f.generation_b64 || !held.objects.contains(*f.object));
        if (!lacking) continue;
        ++out.count;
        out.uids.push_back(f.uid);
        if (f.object && held.damaged.contains(*f.object)) ++out.damaged;
        if (out.paths.size() < kMissingNamed) out.paths.push_back(f.path);
    }
    return out;
}

Prepared prepare(Source& source, const vl::vaultfmt::manifest::Content& content, const std::string& rootUid,
                 const std::set<std::string>& skip, const KeyOf& keys) {
    using namespace opaque_recover_detail;
    namespace mf = vl::vaultfmt::manifest;
    std::unordered_map<std::string, std::vector<const mf::Entry*>> children;
    for (const auto& e : content.entries)
        if (!e.trashed && e.kind != mf::EntryKind::Tombstone && !skip.contains(e.uid) && e.parent)
            children[*e.parent].push_back(&e);
    std::unordered_map<std::string, ContentFile> files;
    for (auto& f : contentFiles(content, skip)) files.emplace(f.uid, std::move(f));

    Prepared out;
    auto& staging = source.staging();
    const auto tree = staging.tree();
    sfs::create_directory(tree);
    struct Todo {
        std::string uid;
        sfs::path dir;
    };
    std::vector<Todo> queue{{rootUid, tree}};
    const auto vaultUid = source.vaultUid();
    for (std::size_t qi = 0; qi < queue.size(); ++qi) {
        const auto todo = queue[qi];
        for (const auto* c : children[todo.uid]) {
            if (out.aliases.contains(c->uid)) continue;
            if (c->kind == mf::EntryKind::Symlink && (!c->target || c->target->empty() || c->target->starts_with("/")))
                continue;   // db::query::vault::Recover leaves it out too, with a note
            const auto alias = vh::crypto::id::Generator({.namespace_token = c->name}).generate();
            const auto path = todo.dir / alias;
            out.aliases[c->uid] = alias;
            if (c->kind == mf::EntryKind::Dir) {
                sfs::create_directory(path);
                queue.push_back({c->uid, path});
                ++out.dirs;
            } else if (c->kind == mf::EntryKind::Symlink) {
                sfs::create_symlink(*c->target, path);
                ++out.symlinks;
            } else if (c->kind == mf::EntryKind::File) {
                const auto& f = files.at(c->uid);
                if (f.plaintext_size == 0) {
                    Fd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
                    if (fd.v < 0)
                        throw std::runtime_error(std::string("a file can't be created: ") + std::strerror(errno));
                    ++out.files;
                    ++out.empty_files;
                    continue;
                }
                if (!f.object || !f.generation_b64)
                    refuse(kGenerationIncomplete, fmt::format("{} has content but names no object the copy could hold",
                                                              f.path));
                source.stageObject(*f.object);
                const auto staged = staging.objectPath(*f.object);
                const auto key = keys(f.key_version);
                if (!key)
                    refuse(kObjectDamaged, fmt::format("{} is sealed under key version {}, which no supplied material "
                                                       "holds",
                                                       f.path, f.key_version));
                const auto fileUid = vl::keykit::fromBase32(c->uid);
                const vh::vault::content::Binding binding{.vaultUid = vaultUid, .generation = *f.generation_b64,
                                                          .keyVersion = f.key_version, .objectUid = fileUid};
                bool authentic = false;
                try {
                    authentic = vh::vault::content::verifyFile(staged, f.plaintext_size, binding, *key);
                } catch (const std::exception&) {
                    authentic = false;
                }
                if (!authentic)
                    refuse(kObjectDamaged, fmt::format("the copy's content for {} (object {}) does not authenticate "
                                                       "against the manifest: it was altered or belongs elsewhere",
                                                       f.path, idText(*f.object)));
                out.bytes += sfs::file_size(staged);
                out.plaintext_bytes += f.plaintext_size;
                sfs::rename(staged, path);
                ++out.files;
            }
        }
    }
    return out;
}

void place(Staging& staging, const std::string& mountPoint) {
    const auto target = vh::paths::getBackingPath() / mountPoint;
    if (std::filesystem::exists(target)) throw ops::Conflict("the new vault's backing directory exists already");
    std::filesystem::rename(staging.tree(), target);
}

void unplace(const std::string& mountPoint) {
    std::error_code ec;
    std::filesystem::remove_all(vh::paths::getBackingPath() / mountPoint, ec);
}

void setBeforeLaneRequestForTesting(std::function<void()> hook) {
    std::scoped_lock lock(opaque_recover_detail::hookMutex());
    opaque_recover_detail::beforeLane() = std::move(hook);
}

// ---- claiming a kept copy

std::unique_ptr<Source> heldSource(const uint32_t opaqueVaultId, std::unique_ptr<Staging> staging) {
    auto record = vh::vault::opaque::record(opaqueVaultId);   // NotFound when it is not an opaque vault here
    if (!staging) staging = Staging::create();
    return std::make_unique<opaque_recover_detail::HeldSource>(std::move(record), std::move(staging));
}

namespace opaque_recover_detail {

// What ends a copy still in use, for a refusal.
[[noreturn]] void inUse(const uint32_t opaqueVaultId, const std::optional<db::query::mirror::OpaqueLink>& row) {
    if (row && row->state == "pending")
        refuse(kCopyInUse, fmt::format("opaque vault {} is offered by its owner, not accepted: there is no copy to "
                                       "claim",
                                       opaqueVaultId));
    refuse(kCopyInUse,
           fmt::format("opaque vault {} is still in use by its key owner{}: only a copy whose link has ended can be "
                       "claimed. The owner ends it keeping the copy here (vh mirror opaque end <link> --keep-copy on "
                       "its server), or unlinking the two servers ends it; then claim it",
                       opaqueVaultId, row ? fmt::format(" (link {})", row->id) : std::string()));
}

}

void requireClaimable(const uint32_t opaqueVaultId) {
    using namespace opaque_recover_detail;
    const auto record = vh::vault::opaque::record(opaqueVaultId);   // NotFound
    for (const auto& row : db::query::mirror::OpaqueLinks::forVault(opaqueVaultId, "host"))
        if (row.state == "linked" || row.state == "pending") inUse(opaqueVaultId, row);
    if (!record.closed()) inUse(opaqueVaultId, std::nullopt);
    // A linked server is reading it under a verified claim (Orphans.hpp): not while that runs.
    if (orphans::claimedOverTheLink(opaqueVaultId))
        throw ops::Refused(std::string(vh::vault::opaque::kBusy),
                           fmt::format("opaque vault {} is being claimed over the link by a linked server; retry once "
                                       "that claim has ended (it ends with the claimant's restore, or after its idle "
                                       "time)",
                                       opaqueVaultId));
}

ClaimedRows claimRows(pqxx::transaction_base& txn, const uint32_t opaqueVaultId,
                      const std::optional<uint32_t> decidedBy) {
    using namespace opaque_recover_detail;
    namespace store = vh::vault::opaque;
    using L = db::query::mirror::OpaqueLinks;
    // The copy's row lock, then its host rows locked: no offer step or removal crosses the claim.
    const auto closed = store::lockClosed(txn, opaqueVaultId);
    if (!closed) throw ops::NotFound(fmt::format("opaque vault {} is no longer held here", opaqueVaultId));
    for (const auto& row : L::hostRowsLocked(txn, opaqueVaultId))
        if (row.state == "linked" || row.state == "pending") inUse(opaqueVaultId, row);
    if (!*closed) inUse(opaqueVaultId, std::nullopt);
    ClaimedRows out;
    // The rows first: removing the vault sets their vault_id NULL.
    out.links = L::settleClaimed(txn, opaqueVaultId, kClaimed, decidedBy);
    const auto removed = store::removeRows(txn, opaqueVaultId);
    if (!removed) throw ops::NotFound(fmt::format("opaque vault {} is no longer held here", opaqueVaultId));
    out.objects = removed->objects;
    out.generations = removed->generations;
    out.bytes = removed->bytes;
    return out;
}

std::unique_ptr<ClaimMarker> ClaimMarker::write(const uint32_t copyVaultId, const std::string& copyAlias,
                                                const uint32_t vaultId, const std::string& mountPoint) {
    using namespace opaque_recover_detail;
    const auto parent = vh::paths::getBackingPath();
    const auto path = parent / (std::string(kClaimPrefix) + randomHex(8));
    const auto text = json{{"copy_vault_id", copyVaultId}, {"copy_alias", copyAlias}, {"vault_id", vaultId},
                           {"mount_point", mountPoint}}
                          .dump();
    {
        Fd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        if (fd.v < 0) throw std::system_error(errno, std::generic_category(), "create a claim marker");
        writeAll(fd.v, std::span(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
        if (vh::platform::durable::sync(fd.v) != 0) throw std::runtime_error("a claim marker can't be flushed");
    }
    {
        Fd dir(::open(parent.c_str(), O_RDONLY | O_CLOEXEC));
        if (dir.v >= 0) (void)vh::platform::durable::sync(dir.v);
    }
    return std::unique_ptr<ClaimMarker>(new ClaimMarker(path));
}

ClaimMarker::Outcome ClaimMarker::settle() {
    using namespace opaque_recover_detail;
    const auto marker = vh::bounded_json::parse(vh::bounded_json::asText(readAll(path_)));
    const auto copyId = marker.at("copy_vault_id").get<uint32_t>();
    const auto copyAlias = marker.at("copy_alias").get<std::string>();
    const auto vaultId = marker.at("vault_id").get<uint32_t>();
    const auto mountPoint = marker.at("mount_point").get<std::string>();
    struct Rows {
        bool committed{}, copyRow{}, treeRow{};
    };
    const auto rows = db::Transactions::exec("opaque claim settle", [&](pqxx::work& txn) {
        const auto r = txn.exec("SELECT EXISTS (SELECT 1 FROM vault WHERE id = $1 AND trim(mount_point) = $2), "
                                "  EXISTS (SELECT 1 FROM vault WHERE trim(mount_point) = $3), "
                                "  EXISTS (SELECT 1 FROM vault WHERE trim(mount_point) = $2)",
                                pqxx::params{vaultId, mountPoint, copyAlias});
        return Rows{r[0][0].as<bool>(), r[0][1].as<bool>(), r[0][2].as<bool>()};
    });
    const auto backing = vh::paths::getBackingPath();
    Outcome outcome;
    if (rows.committed) {
        // The restored vault owns the uid now: the copy's directory is what is left of it (never one a row names).
        if (!rows.copyRow) (void)vh::vault::retention::removeVaultDirectory(backing, copyAlias);
        vh::vault::opaque::retired(copyId);
        outcome = Outcome::Committed;
    } else {
        // Nothing committed: the copy is as it was; the tree placed for the vault that never was goes.
        if (!rows.treeRow) (void)vh::vault::retention::removeVaultDirectory(backing, mountPoint);
        outcome = Outcome::RolledBack;
    }
    sfs::remove(path_);
    Fd dir(::open(backing.c_str(), O_RDONLY | O_CLOEXEC));
    if (dir.v >= 0) (void)vh::platform::durable::sync(dir.v);
    return outcome;
}

std::size_t sweepClaims() {
    using namespace opaque_recover_detail;
    std::size_t settled = 0;
    std::error_code ec;
    for (const auto& e : sfs::directory_iterator(vh::paths::getBackingPath(), ec)) {
        if (!e.path().filename().string().starts_with(kClaimPrefix)) continue;
        try {
            ClaimMarker marker(e.path());
            const auto outcome = marker.settle();
            ++settled;
            log::Registry::storage()->info("[opaque] Settled what an interrupted claim left: {}",
                                           outcome == ClaimMarker::Outcome::Committed
                                               ? "it had committed, the copy's directory removed"
                                               : "it had not committed, the copy kept and the placed tree removed");
        } catch (const std::exception& ex) {
            log::Registry::storage()->warn("[opaque] An interrupted claim's marker could not be settled yet ({}); the "
                                           "next recovery or start-up tries again",
                                           ex.what());
        }
    }
    return settled;
}

void setClaimFaultForTesting(std::function<void(std::string_view)> hook) {
    std::scoped_lock lock(opaque_recover_detail::hookMutex());
    opaque_recover_detail::claimHook() = std::move(hook);
}

void claimFault(const std::string_view point) {
    std::function<void(std::string_view)> hook;
    {
        std::scoped_lock lock(opaque_recover_detail::hookMutex());
        hook = opaque_recover_detail::claimHook();
    }
    if (hook) hook(point);
}

}
