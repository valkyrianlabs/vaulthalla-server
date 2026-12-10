#include "mirror/opaque/Publisher.hpp"

#include "crypto/util/encrypt.hpp"
#include "crypto/util/hash.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/vault/RecoveryGrants.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "log/Registry.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/ClaimEnvelope.hpp"
#include "mirror/opaque/ClaimToken.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/Replay.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "peer/Transfers.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/kev1.hpp>
#include <vl/keykit/uid.hpp>

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>
#include <mutex>
#include <utility>

namespace vh::mirror::opaque::publisher {

namespace opaque_publisher_detail {

namespace lane = vh::peer::opaque;
using C = vh::db::query::mirror::OpaqueChain;
using P = vh::db::query::mirror::OpaqueLinkPublish;
using vh::db::query::mirror::ChainObject;
using vh::db::query::mirror::ChainObjectKind;
using vh::db::query::mirror::LinkObject;
using vh::db::query::mirror::LinkPublish;
using ObjectId = vh::crypto::id::ObjectUid;
using json = nlohmann::json;

constexpr std::chrono::seconds kWireTimeout{30};
constexpr std::chrono::hours kRequestDeadline{2};   // one object's request; stalls end sooner (ioTimeout)
constexpr unsigned kRereads = 1;                    // a refusal re-reads the head and retries once per call

std::mutex& seamMutex() {
    static std::mutex m;
    return m;
}
LaneFactory& laneFactory() {
    static LaneFactory f;
    return f;
}
std::size_t& introducesOverride() {
    static std::size_t n = 0;
    return n;
}
bool& inlineOnly() {
    static bool b = false;
    return b;
}

// The real lane: the link's pinned TLS (peer::object::exchange), each request its own deadline, every request of the
// delivery (or recovery) that owns it on one kept connection while the host keeps it, closed when the owner is done.
class LinkLane final : public lane::Transport {
public:
    explicit LinkLane(vh::peer::Record peer) : peer_(std::move(peer)) {}
    ~LinkLane() override {
        if (!http_) return;
        const auto& c = http_->connection();
        log::Registry::sync()->debug("[opaque] Object lane to server {}: {} request(s) over {} connection(s), {} resent",
                                     peer_.id, c.requests(), c.connections(), c.resent());
    }
    LinkLane(const LinkLane&) = delete;
    LinkLane& operator=(const LinkLane&) = delete;

    lane::Exchange exchange(const lane::Request& request, const vh::peer::object::HeaderSink& onHeader,
                            const vh::peer::object::BodySink& onBody) override {
        if (!http_) {
            const auto links = vh::peer::linkService();
            if (!links) return {};
            vh::peer::object::FetchOptions options;
            options.tls = links->clientTls();
            http_ = std::make_unique<lane::HttpTransport>(peer_, std::move(options), kRequestDeadline);
        }
        return http_->exchange(request, onHeader, onBody);
    }

private:
    vh::peer::Record peer_;
    std::unique_ptr<lane::HttpTransport> http_;
};

bool hasLaneForTesting() {
    std::scoped_lock lock(seamMutex());
    return static_cast<bool>(laneFactory());
}

std::unique_ptr<lane::Transport> laneFor(const vh::peer::Record& peer) {
    {
        std::scoped_lock lock(seamMutex());
        if (laneFactory()) return laneFactory()(peer);
    }
    return std::make_unique<LinkLane>(peer);
}

// Links ended in this process (#554 slice G1): a delivery under way stops before its next instruction or object.
std::mutex& endedMutex() {
    static std::mutex m;
    return m;
}
std::set<std::string>& endedLinks() {
    static std::set<std::string> s;
    return s;
}

// One delivery per link at a time.
std::shared_ptr<std::mutex> linkMutex(const uint32_t linkId) {
    static std::mutex m;
    static std::map<uint32_t, std::shared_ptr<std::mutex>> all;
    std::scoped_lock lock(m);
    auto& p = all[linkId];
    if (!p) p = std::make_shared<std::mutex>();
    return p;
}

std::string hexOf(const std::vector<uint8_t>& bytes) {
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) out += fmt::format("{:02x}", b);
    return out;
}

// Why a delivery stopped: the state and reason it leaves, with a sentence for the status.
struct Stop {
    std::string state;
    std::string reason;
    std::string detail;
    std::optional<std::time_t> not_before{};
};

// What a ws instruction answered, or why it stopped.
struct Answer {
    std::optional<json> data;
    std::optional<Stop> stop;
    std::string code{};   // the host's refusal code, when it refused
};

Stop endedStop() {
    return Stop{std::string(kFailed), std::string(kNotLinked), "the copy was ended: nothing more is sent to it"};
}

Answer ask(const OpaqueLink& link, const std::string_view command, const json& payload) {
    if (isEnded(link.link_uid)) return {std::nullopt, endedStop()};
    const auto a = wire::request(link.peer_id, command, payload, kWireTimeout);
    if (!a) return {std::nullopt, Stop{std::string(kBehind), std::string(kHostUnreachable),
                                       fmt::format("{}: no answer from the linked server", command)}};
    if (a->value("status", "") == "OK") {
        const auto data = a->contains("data") && a->at("data").is_object() ? a->at("data") : json::object();
        try {
            return Answer{std::optional<json>(json(wire::parseReply(command, data))), std::nullopt};
        } catch (const ops::Invalid& e) {
            return {std::nullopt, Stop{std::string(kFailed), std::string(kHostRefused), e.what()}};
        }
    }
    const auto code = a->contains("data") && a->at("data").is_object() ? a->at("data").value("code", "") : "";
    const auto error = a->value("error", code);
    if (code == vh::vault::opaque::kBusy)
        return {std::nullopt, Stop{std::string(kBehind), std::string(kHostBusy), error}};
    if (code == "not_found")   // the host answers alike for a copy it removed and one that is not ours
        return {std::nullopt, Stop{std::string(kFailed), std::string(kCopyMissing),
                                   fmt::format("{}: the server holds no copy of this vault for this server", command)}};
    return {std::nullopt, Stop{std::string(kFailed), std::string(kHostRefused), fmt::format("{}: {}", command, error)},
            code};
}

uint32_t wantedRetention(const OpaqueLink& link) {
    return link.retention_override ? link.retention : defaultRetention();
}

class Delivery {
public:
    Delivery(const OpaqueLink& link, const vh::peer::Record& peer, Report& report, const std::time_t now)
        : link_(link), vaultId_(*link.vault_id), report_(report), now_(now), lane_(laneFor(peer)),
          holderKeys_(peer.attest_public_keys) {}

    std::optional<Stop> run() {
        auto& s = report_.state;
        const bool reconciling = !s.reconciled;
        // Replay detection first, on every delivery: a copy that rolled back or diverged gets nothing.
        if (reconciling) {
            if (auto stop = reconcile()) return stop;
        } else if (auto stop = checkHost()) {
            return stop;
        }
        // The claim verifier before any generation: a copy never holds ciphertext it could not be claimed by.
        if (auto stop = verifier(reconciling)) return stop;
        if (auto stop = retention()) return stop;
        const auto head = C::head(vaultId_);
        if (!head) return Stop{std::string(kNever), std::string(kNothingPublished),
                               "the vault's opaque chain has no generation yet"};
        for (unsigned rereads = 0; s.head_generation != head;) {
            const auto from = s.head_generation ? *s.head_generation + 1 : *head;
            if (s.head_generation && *s.head_generation > *head)
                return Stop{std::string(kFailed), std::string(kHostDiverged),
                            fmt::format("the copy holds generation {}, past this server's head {}", *s.head_generation,
                                        *head)};
            auto stop = sendGeneration(from, *head);
            if (!stop) continue;
            if (stop->reason != "reread" || ++rereads > kRereads) return stop;
            s.reconciled = false;
            if (auto again = reconcile()) return again;
        }
        if (auto stop = completeHead(*head)) return stop;
        return deletions();
    }

    // The host's retained chain against what this server recorded there and the generations it keeps (Replay.hpp), and
    // its head one of this chain's generations. Nothing recorded changes here.
    std::optional<Stop> checkHost() {
        const auto gens = ask(link_, wire::kGenerations, uid());
        if (gens.stop) return gens.stop;
        // What the holder reports it will do with the copy once its link ends (Retention.hpp), kept for the owner's view.
        if (const auto report = vh::mirror::opaque::retention::reportFrom(*gens.data))
            vh::db::query::mirror::OpaqueLinks::recordReport(link_.id, *report);
        host_.clear();
        for (const auto& g : gens.data->at("generations")) {
            replay::HostGeneration h{g.at("generation").get<uint64_t>(), g.at("hash").get<std::string>(), std::nullopt};
            if (g.contains("parent_hash")) h.parent_hash = g.at("parent_hash").get<std::string>();
            host_.push_back(std::move(h));
        }
        const auto& s = report_.state;
        const auto verdict = replay::check({s.head_generation, s.head_hash}, host_, [&](const uint64_t g) {
            const auto ours = C::generation(vaultId_, g, false);
            return ours ? std::optional<std::string>(ours->hash) : std::nullopt;
        });
        if (verdict) {
            log::Registry::sync()->warn("[opaque] Opaque copy {} of vault {}: {} ({}); nothing is sent to it", link_.id,
                                        vaultId_, verdict->reason, verdict->detail);
            return Stop{std::string(kFailed), verdict->reason, verdict->detail};
        }
        if (!host_.empty()) {
            const auto& last = host_.back();
            const auto ours = C::generation(vaultId_, last.generation, false);
            if (!ours || ours->hash != last.hash)
                return Stop{std::string(kFailed), std::string(kHostDiverged),
                            fmt::format("the copy's head is generation {}, which is not this server's", last.generation)};
        }
        return std::nullopt;
    }

private:
    // What the host holds: its head (one of this chain's generations, or none) and its objects.
    std::optional<Stop> reconcile() {
        auto& s = report_.state;
        if (auto stop = checkHost()) return stop;
        const auto before = s.head_generation;
        s.head_generation.reset();
        s.head_hash.reset();
        if (!host_.empty()) {
            s.head_generation = host_.back().generation;
            s.head_hash = host_.back().hash;
        }
        json page = uid();
        page["limit"] = wire::kMaxListEntries;
        for (;;) {
            const auto a = ask(link_, wire::kObjects, page);
            if (a.stop) return a.stop;
            std::vector<LinkObject> held;
            for (const auto& o : a.data->at("objects"))
                held.push_back({*vl::keykit::fromBase32(o.at("id").get<std::string>()), o.at("seq").get<uint64_t>(),
                                o.at("size").get<uint64_t>(), o.at("hash").get<std::string>(), true,
                                o.contains("generation")});
            P::seed(link_.id, held);
            if (!a.data->contains("next_seq")) break;
            page["after_seq"] = a.data->at("next_seq");
            page["after_id"] = a.data->at("next_id");
        }
        // What the copy holds is now known; whether its generations were sent whole is not, unless this server sent the
        // head it holds itself: an older generation it retains that this server did not record is taken as incomplete,
        // and the head as complete only when it holds everything the head names.
        if (s.head_generation) {
            const auto h = *s.head_generation;
            const auto mark = [&](const uint64_t g) {
                s.incomplete_through = std::max(s.incomplete_through.value_or(0), g);
            };
            if (before != s.head_generation && host_.front().generation < h) mark(h - 1);
            if (!C::missingFor(vaultId_, h, link_.id).empty()) mark(h);
        }
        s.reconciled = true;
        P::save(s);
        return std::nullopt;
    }

    // The claim verifier (#554, ClaimToken.hpp) of the vault's current key version, when the host was not sent the one of
    // that version yet (a rotation makes a new one), and again whenever this delivery reconciled. Never logged. A host
    // whose hello does not name peer::kFeatureOpaqueClaim (an older server) is sent none: its copy can't be claimed over
    // the link, as a copy published before verifiers existed.
    //
    // With it, to a host whose hello names peer::kFeatureOpaqueClaimKit, the claim envelopes (ClaimEnvelope.hpp, spec 03
    // §5.10): the same token wrapped to each usable recovery recipient of the vault (at most claim::kMaxEnvelopes), so a
    // recovery kit alone can claim the copy. Sent again, with the verifier, when the recipients change (one added, one
    // revoked: its envelope is not sent again, and the host replaces the set as a whole) as well as on a new key version;
    // the host never keeps an envelope of a retired version or of a revoked recipient. The token is cleansed on scope
    // exit (claim::Token).
    //
    // The token is bound to the host (spec 03 §5.9): derived with the fingerprint (fingerprintOf, Offer.hpp) of the
    // host's newest attestation key pinned here (the last its card listed: the key it signed with when the pair was
    // made), and the envelopes authenticate the same fingerprint, so no other server holding a copy of the vault can use
    // them. Sent again when that pinned key changes (opaque_link_publish.claim_holder_fingerprint_sent). A host whose
    // current key is another one refuses it (orphans::kKeyStale) and drops what it held: the delivery goes on, the copy
    // can't be claimed over the link until this server pins the host's current key, and the refusal is not retried until
    // the key version, the recipients or the pinned key change (or a reconcile).
    std::optional<Stop> verifier(const bool again) {
        auto& s = report_.state;
        const auto t = wire::transport();
        if (!t.supports || !t.supports(link_.peer_id, vh::peer::kFeatureOpaqueClaim)) return std::nullopt;
        const bool kit = t.supports(link_.peer_id, vh::peer::kFeatureOpaqueClaimKit);
        const auto engine = runtime::Deps::get().storageManager ? runtime::Deps::get().storageManager->getEngine(vaultId_)
                                                                : nullptr;
        if (!engine || !engine->encryptionManager)
            return Stop{std::string(kBehind), std::string(chain::kKeysUnavailable),
                        "the vault's keys are not loaded yet: its claim verifier can't be made"};
        const auto current = engine->encryptionManager->currentKey();
        if (!current.key || current.version == 0)
            return Stop{std::string(kBehind), std::string(chain::kKeysUnavailable),
                        "the vault has no current key yet: its claim verifier can't be made"};
        std::vector<db::query::vault::RecoveryGrant> recipients;
        std::optional<std::string> digest;
        if (kit) {
            recipients = db::query::vault::RecoveryGrants::usable(vaultId_);
            std::ranges::sort(recipients, {}, &db::query::vault::RecoveryGrant::recipient_id);
            if (recipients.size() > claim::kMaxEnvelopes) recipients.resize(claim::kMaxEnvelopes);
            std::vector<std::string> ids;
            for (const auto& g : recipients) ids.push_back(g.recipient_id);
            digest = claim::recipientsDigest(std::move(ids));
        }
        // No attestation key of the host pinned here (a card may list none): nothing to bind a verifier to, so none is
        // sent, as to a host without the feature.
        if (holderKeys_.empty()) return std::nullopt;
        const auto holderFingerprint = fingerprintOf(holderKeys_.back());
        if (!again && s.claim_key_version_sent == current.version && s.claim_recipients_sent == digest &&
            s.claim_holder_fingerprint_sent == holderFingerprint)
            return std::nullopt;
        const auto holder = claim::fingerprintBytes(holderFingerprint);
        if (!holder) throw std::logic_error("a key fingerprint is 64 lower-case hex digits");
        const auto token = claim::derive(current.key->bytes(), link_.vault_uid, current.version, *holder);
        json p = uid();
        p["verifier"] = claim::verifierOf(token);
        p["holder_key_fingerprint"] = holderFingerprint;
        if (kit) {
            json envelopes = json::array();
            for (const auto& g : recipients) {
                try {
                    envelopes.push_back(
                        claim::envelopeHex(
                            claim::wrapToken(token, link_.vault_uid, current.version, *holder, g.public_key)));
                } catch (const std::exception& e) {
                    log::Registry::sync()->warn("[opaque] Opaque copy {} of vault {}: no claim envelope for recovery "
                                                "grant {} ({})",
                                                link_.id, vaultId_, g.grant_id, e.what());
                }
            }
            p["envelopes"] = std::move(envelopes);
        }
        const auto a = ask(link_, wire::kVerifier, p);
        if (a.stop && a.code == orphans::kKeyStale)
            log::Registry::sync()->warn("[opaque] Opaque copy {} of vault {}: the linked server's current attestation "
                                        "key is not the one pinned here, so it refused the claim verifier; the copy "
                                        "can't be claimed over the link until this server pins that key",
                                        link_.id, vaultId_);
        else if (a.stop)
            return a.stop;
        s.claim_key_version_sent = current.version;
        s.claim_recipients_sent = digest;
        s.claim_holder_fingerprint_sent = holderFingerprint;
        P::save(s);
        return std::nullopt;
    }

    // The owner's retention, when it is not the one the host was last told (the offer's, at first).
    std::optional<Stop> retention() {
        auto& s = report_.state;
        const auto want = wantedRetention(link_);
        if (want == s.retention_sent.value_or(link_.retention)) return std::nullopt;
        json p = uid();
        p["retention"] = want;
        const auto a = ask(link_, wire::kRetention, p);
        if (a.stop) return a.stop;
        s.retention_sent = want;
        P::save(s);
        return std::nullopt;
    }

    // A head the copy holds incomplete (it lacked objects when a reconcile found it): what it lacks is sent now, and once
    // nothing is missing the head is whole. Older generations stay recorded as incomplete (not known otherwise).
    std::optional<Stop> completeHead(const uint64_t head) {
        auto& s = report_.state;
        if (s.incomplete_through != head) return std::nullopt;
        skipped_ = false;
        for (const auto& o : C::missingFor(vaultId_, head, link_.id))
            if (auto stop = sendObject(o, head)) return stop;
        if (skipped_ || !C::missingFor(vaultId_, head, link_.id).empty()) return std::nullopt;
        s.incomplete_through = head > 1 ? std::optional<uint64_t>(head - 1) : std::nullopt;
        P::save(s);
        return std::nullopt;
    }

    std::optional<Stop> sendGeneration(const uint64_t g, const uint64_t chainHead) {
        auto& s = report_.state;
        const auto gen = C::generation(vaultId_, g, true);
        if (!gen)
            return Stop{std::string(kFailed), std::string(kPublishError),
                        fmt::format("generation {} of the vault's opaque chain is no longer kept here", g)};
        skipped_ = false;
        for (const auto& o : C::missingFor(vaultId_, g, link_.id))
            if (auto stop = sendObject(o, g)) return stop;
        // The chain's head is committed whole or not at all: what it names is what this server holds now, so a miss is a
        // file that changed (or an envelope unreadable) while it was read, and the next sync sends a newer generation.
        if (skipped_ && g == chainHead)
            return Stop{std::string(kBehind), std::string(kContentChanged),
                        fmt::format("generation {}: content changed or could not be read while it was sent; sync again",
                                    g)};
        // An intermediate generation (a copy catching up) that names objects this server no longer holds is committed
        // without them and recorded as such: it is never shown as restorable in full from the copy.
        const auto noteWhole = [&] {
            if (skipped_) s.incomplete_through = std::max(s.incomplete_through.value_or(0), g);
        };

        if (isEnded(link_.link_uid)) return endedStop();
        const auto introduces = P::heldNotIntroduced(link_.id, introducesLimit());
        std::size_t offset = 0;
        const auto& bytes = gen->bytes;
        const auto r = lane::putGeneration(
            *lane_, link_.vault_uid,
            {.generation = g, .parent_hash = gen->parent_hash, .size = gen->size, .hash = gen->hash,
             .introduces = introduces},
            [&](const std::span<uint8_t> out) {
                const auto n = std::min(out.size(), bytes.size() - offset);
                std::memcpy(out.data(), bytes.data() + offset, n);
                offset += n;
                return n;
            });
        switch (r.outcome) {
            case lane::Outcome::Committed:
                P::markIntroduced(link_.id, introduces);
                noteWhole();
                s.head_generation = g;
                s.head_hash = gen->hash;
                s.published_at = now_;
                ++report_.generations_sent;
                P::save(s);
                return std::nullopt;
            case lane::Outcome::GenerationRefused:
                if (r.refusal && r.refusal->reason == "replay") {   // held already: the same bytes
                    noteWhole();
                    s.head_generation = g;
                    s.head_hash = gen->hash;
                    P::save(s);
                    return std::nullopt;
                }
                return Stop{std::string(kFailed), "reread",
                            fmt::format("generation {} refused ({})", g, r.refusal ? r.refusal->reason : r.code)};
            case lane::Outcome::NotStaged:
                return Stop{std::string(kFailed), "reread", fmt::format("generation {}: objects not staged", g)};
            default: return laneStop(r, fmt::format("generation {}", g));
        }
    }

    Stop laneStop(const lane::Result& r, const std::string& what) {
        switch (r.outcome) {
            case lane::Outcome::Busy:
                return {std::string(kBehind), std::string(kHostBusy), what + ": the copy is busy (a dump)",
                        now_ + static_cast<std::time_t>(r.retry_after.value_or(
                                   std::chrono::seconds(lane::kRetryAfterSeconds)).count())};
            case lane::Outcome::Unreachable:
            case lane::Outcome::Interrupted:
            case lane::Outcome::Cancelled:
                return {std::string(kBehind), std::string(kHostUnreachable),
                        fmt::format("{}: {}", what, r.error.empty() ? std::string(lane::toString(r.outcome)) : r.error)};
            case lane::Outcome::Conflict:
                return {std::string(kFailed), std::string(kObjectConflict),
                        what + ": the copy holds that id with other facts"};
            case lane::Outcome::Refused:
                if (r.code == "not_found")
                    return {std::string(kFailed), std::string(kCopyMissing),
                            what + ": the server holds no copy of this vault for this server"};
                if (r.code == "peer_revoked")
                    return {std::string(kFailed), std::string(kPeerRevoked), what + ": the server revoked this link"};
                return {std::string(kFailed), std::string(kHostRefused), fmt::format("{}: {} {}", what, r.code, r.error)};
            default:
                return {std::string(kFailed), std::string(kHostRefused), fmt::format("{}: {} {}", what, r.code, r.error)};
        }
    }

    // One object's bytes, as they are at rest, or nullopt when this server no longer holds that generation.
    struct Fd {
        int v{-1};
        Fd() = default;
        explicit Fd(const int fd) : v(fd) {}
        Fd(Fd&& o) noexcept : v(std::exchange(o.v, -1)) {}
        Fd& operator=(Fd&& o) noexcept {
            std::swap(v, o.v);
            return *this;
        }
        Fd(const Fd&) = delete;
        Fd& operator=(const Fd&) = delete;
        ~Fd() {
            if (v >= 0) ::close(v);
        }
    };
    struct Bytes {
        std::vector<uint8_t> memory{};
        Fd fd{};
        uint64_t size{};
        std::string hash{};
    };

    std::optional<Bytes> content(const ChainObject& o) {
        if (!o.file_uid || !o.generation) return std::nullopt;
        const auto file = C::contentFile(vaultId_, *o.file_uid);
        if (!file || !vh::vault::content::isVhf1(file->generation_b64) ||
            hexOf(crypto::util::b64_decode(file->generation_b64)) != *o.generation)
            return std::nullopt;   // the file moved on to another generation (or is gone): not sent
        Bytes b;
        b.fd = Fd(::open(file->path.c_str(), O_RDONLY | O_CLOEXEC));
        if (b.fd.v < 0) return std::nullopt;
        struct stat st{};
        if (::fstat(b.fd.v, &st) != 0 || static_cast<uint64_t>(st.st_size) != o.size) return std::nullopt;
        // The header on this descriptor names the generation (vault, salt, key version, file): the bytes sent under the
        // id are that generation's even if the file is replaced meanwhile.
        std::array<uint8_t, vl::vaultfmt::vhf1::kHeaderSize> header{};
        if (::pread(b.fd.v, header.data(), header.size(), 0) != static_cast<ssize_t>(header.size())) return std::nullopt;
        if (!headerNames(header, *o.file_uid, file->generation_b64, file->key_version)) return std::nullopt;
        b.size = o.size;
        b.hash = o.hash ? *o.hash : crypto::hash::blake2bFd(b.fd.v);
        if (!o.hash) C::setObjectHash(vaultId_, o.id, b.hash);
        return b;
    }

    bool headerNames(const std::array<uint8_t, vl::vaultfmt::vhf1::kHeaderSize>& header, const ObjectId& file,
                     const std::string& generation, const uint32_t keyVersion) {
        const auto engine = runtime::Deps::get().storageManager ? runtime::Deps::get().storageManager->getEngine(vaultId_)
                                                                 : nullptr;
        if (!engine || !engine->encryptionManager) return false;
        try {
            const auto key = engine->encryptionManager->historicalKeySnapshot(keyVersion);
            (void)vh::vault::content::openHeader(header, {engine->encryptionManager->vaultUid(), generation, keyVersion,
                                                          file},
                                                 key);
            return true;
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[opaque] Vault {}: a backing file's header does not name its catalog generation; "
                                        "not sent: {}",
                                        vaultId_, e.what());
            return false;
        }
    }

    std::optional<Bytes> envelope(const ChainObject& o) {
        auto bytes = C::objectBytes(vaultId_, o.id);
        if (!bytes) {
            const auto kid = vl::keykit::toBase32(o.id);
            bytes = vh::db::query::vault::RemoteAttach::envelopeBytes(vaultId_, kid);
            if (!bytes || bytes->empty()) try {
                    // An encrypting S3 vault keeps its envelopes in its bucket only: read byte for byte from there.
                    if (const auto got = vh::vault::envelopes::storeFor(vaultId_)->get(vl::keykit::kev1::objectKey(kid)))
                        bytes = got->bytes;
                } catch (const std::exception& e) {
                    log::Registry::sync()->warn("[opaque] Vault {}: recovery envelope {} could not be read: {}", vaultId_,
                                                kid, e.what());
                }
            if (!bytes || bytes->empty() || vl::keykit::kev1::kid(*bytes) != kid) return std::nullopt;
            C::setObjectBytes(vaultId_, o.id, *bytes);
        }
        Bytes b;
        b.memory = std::move(*bytes);
        b.size = b.memory.size();
        b.hash = blake(b.memory);
        return b;
    }

    static std::string blake(const std::vector<uint8_t>& bytes) {
        crypto::hash::Blake2bStream h;
        h.update(bytes);
        return h.hexDigest();
    }

    std::optional<Stop> sendObject(const ChainObject& o, const uint64_t g) {
        if (isEnded(link_.link_uid)) return endedStop();
        std::optional<Bytes> b;
        switch (o.kind) {
            case ChainObjectKind::Content: b = content(o); break;
            case ChainObjectKind::Envelope: b = envelope(o); break;
            case ChainObjectKind::Segment:
                if (auto bytes = C::objectBytes(vaultId_, o.id)) {
                    b.emplace();
                    b->memory = std::move(*bytes);
                    b->size = b->memory.size();
                    b->hash = blake(b->memory);
                }
                break;
        }
        if (!b) {   // not held here any more: the generation names it, the copy goes without
            skipped_ = true;
            return std::nullopt;
        }
        // A retry resends with the facts it was first sent with (an answer lost after the host stored it).
        LinkObject facts{o.id, g, b->size, b->hash, false, false};
        if (const auto earlier = P::object(link_.id, o.id); earlier && earlier->size == b->size &&
                                                            earlier->hash == b->hash)
            facts.seq = earlier->seq;
        else if (earlier) P::forget(link_.id, {o.id});
        P::intend(link_.id, facts);
        uint64_t offset = 0;
        const auto r = lane::putObject(*lane_, link_.vault_uid, {.id = o.id, .seq = facts.seq, .size = b->size,
                                                                 .hash = b->hash},
                                       [&](const std::span<uint8_t> out) -> std::size_t {
                                           const auto want = std::min<uint64_t>(out.size(), b->size - offset);
                                           if (want == 0) return 0;
                                           std::size_t n = 0;
                                           if (b->fd.v >= 0) {
                                               const auto got = ::pread(b->fd.v, out.data(), want, static_cast<off_t>(offset));
                                               if (got <= 0) throw std::runtime_error("the backing file ended early");
                                               n = static_cast<std::size_t>(got);
                                           } else {
                                               std::memcpy(out.data(), b->memory.data() + offset, want);
                                               n = want;
                                           }
                                           offset += n;
                                           return n;
                                       });
        if (r.outcome == lane::Outcome::Stored || r.outcome == lane::Outcome::AlreadyHeld) {
            P::markHeld(link_.id, o.id);
            if (r.outcome == lane::Outcome::Stored) {
                ++report_.objects_sent;
                report_.bytes_sent += b->size;
                report_.state.objects_sent += 1;
                report_.state.bytes_sent += b->size;
            }
            return std::nullopt;
        }
        if (r.outcome == lane::Outcome::Mismatch && o.kind == ChainObjectKind::Content) {
            P::forget(link_.id, {o.id});   // the file changed while it was read: the next generation names the new one
            skipped_ = true;
            return std::nullopt;
        }
        return laneStop(r, fmt::format("object {}", vl::keykit::toBase32(o.id)));
    }

    // Objects no generation the host still retains names.
    std::optional<Stop> deletions() {
        const auto gens = ask(link_, wire::kGenerations, uid());
        if (gens.stop) return gens.stop;
        const auto& list = gens.data->at("generations");
        if (list.empty()) return std::nullopt;
        const auto oldest = list.front().at("generation").get<uint64_t>();
        if (auto& s = report_.state; s.incomplete_through && *s.incomplete_through < oldest) {
            s.incomplete_through.reset();   // the copy no longer retains any generation that was sent incomplete
            P::save(s);
        }
        const auto ids = P::deletable(link_.id, vaultId_, oldest);
        for (std::size_t i = 0; i < ids.size(); i += wire::kMaxListEntries) {
            const std::vector<ObjectId> batch(ids.begin() + static_cast<std::ptrdiff_t>(i),
                                              ids.begin() + static_cast<std::ptrdiff_t>(
                                                                std::min(ids.size(), i + wire::kMaxListEntries)));
            json p = uid();
            p["ids"] = json::array();
            for (const auto& id : batch) p["ids"].push_back(vl::keykit::toBase32(id));
            const auto a = ask(link_, wire::kDelete, p);
            if (a.stop) return a.stop;
            P::forget(link_.id, batch);
            report_.objects_deleted += a.data->at("deleted").get<uint64_t>();
        }
        return std::nullopt;
    }

    json uid() const { return {{"vault_uid", vl::keykit::toBase32(link_.vault_uid)}}; }

    const OpaqueLink& link_;
    uint32_t vaultId_;
    Report& report_;
    std::time_t now_;
    std::unique_ptr<lane::Transport> lane_;
    std::vector<vh::peer::Key32> holderKeys_;   // the host's attestation keys as pinned here, oldest first
    bool skipped_{false};   // the generation being sent names an object the copy goes without
    std::vector<replay::HostGeneration> host_{};   // the host's retained chain, as last read
};

// The state a stop leaves: never stays never; otherwise behind when the reason is retried, failed when it needs a person.
// behind_since is stamped when the copy stops being current and cleared when it is current again.
void finish(Report& report, const std::optional<Stop>& stop, const std::time_t now) {
    auto& s = report.state;
    if (!stop) {
        s.state = std::string(kCurrent);
        s.reason.reset();
        s.detail.reset();
        s.not_before.reset();
        s.behind_since.reset();
    } else {
        const auto reason = stop->reason == "reread" ? std::string(kGenerationRefused) : stop->reason;
        s.state = stop->state == kNever ? std::string(kNever) : std::string(retried(reason) ? kBehind : kFailed);
        s.reason = reason;
        s.detail = stop->detail;
        s.not_before = stop->not_before;
        if (s.state == kNever) s.behind_since.reset();
        else if (!s.behind_since) s.behind_since = now;
    }
    P::save(s);
}

}

bool retried(const std::string_view reason) {
    return reason == kHostBusy || reason == kLinkDown || reason == kHostUnreachable || reason == kContentChanged ||
           reason == kGenerationRefused || reason == kPublishError || reason == chain::kKeysUnavailable;
}

void setLaneForTesting(LaneFactory factory) {
    std::scoped_lock lock(opaque_publisher_detail::seamMutex());
    opaque_publisher_detail::laneFactory() = std::move(factory);
}

std::unique_ptr<vh::peer::opaque::Transport> laneTo(const vh::peer::Record& peer) {
    return opaque_publisher_detail::laneFor(peer);
}

bool laneOverridden() { return opaque_publisher_detail::hasLaneForTesting(); }

void setIntroducesLimitForTesting(const std::size_t limit) {
    std::scoped_lock lock(opaque_publisher_detail::seamMutex());
    opaque_publisher_detail::introducesOverride() = limit;
}

std::size_t introducesLimit() {
    {
        std::scoped_lock lock(opaque_publisher_detail::seamMutex());
        if (opaque_publisher_detail::introducesOverride()) return opaque_publisher_detail::introducesOverride();
    }
    // `["<26>","<26>",...]`: 29 bytes an id after the first, within the lane's bound on the list.
    return static_cast<std::size_t>((vh::peer::opaque::kMaxIntroducesBytes - 1) / 29);
}

void noteEnded(const std::string& linkUid) {
    std::scoped_lock lock(opaque_publisher_detail::endedMutex());
    opaque_publisher_detail::endedLinks().insert(linkUid);
}

bool isEnded(const std::string& linkUid) {
    std::scoped_lock lock(opaque_publisher_detail::endedMutex());
    return opaque_publisher_detail::endedLinks().contains(linkUid);
}

Report deliver(const OpaqueLink& link, const std::time_t now) {
    using namespace opaque_publisher_detail;
    Report report;
    const auto mutex = linkMutex(link.id);
    std::scoped_lock lock(*mutex);
    report.state = P::get(link.id);
    const auto peer = link.vault_id ? db::query::peer::Peers::byId(link.peer_id) : std::nullopt;
    if (peer && peer->revoked() && link.side == "core" && link.state == "linked") {
        finish(report, Stop{std::string(kFailed), std::string(kPeerRevoked), "the link to the server was revoked"}, now);
        return report;
    }
    if (link.side != "core" || link.state != "linked" || !link.vault_id || !peer) {
        finish(report, Stop{std::string(kFailed), std::string(kNotLinked),
                            "this is not an accepted opaque copy of a vault here"}, now);
        return report;
    }
    report.chain_head = C::head(*link.vault_id);
    if (report.state.not_before && now < *report.state.not_before) {   // a busy host's Retry-After: not asked again
        finish(report, Stop{std::string(kBehind), std::string(kHostBusy),
                            report.state.detail.value_or("the copy is busy"), report.state.not_before}, now);
        return report;
    }
    if (!wire::transport().upSince || !wire::transport().upSince(link.peer_id)) {
        finish(report, Stop{std::string(kBehind), std::string(kLinkDown), "the link to the server is down"}, now);
        return report;
    }
    // The real lane takes one of the link's transfer slots for the whole delivery, as every peer transfer does.
    vh::peer::Transfers::Slot slot;
    if (const auto links = vh::peer::linkService(); links && !hasLaneForTesting()) {
        slot = links->transfers().acquire(link.peer_id, vh::peer::TransferPriority::Background,
                                          std::chrono::steady_clock::now() + std::chrono::seconds(60));
        if (!slot) {
            finish(report, Stop{std::string(kBehind), std::string(kHostUnreachable),
                                "no transfer slot to the server came free"}, now);
            return report;
        }
    }
    std::optional<Stop> stop;
    try {
        report.state.state = std::string(kPublishing);
        if (!report.state.behind_since) report.state.behind_since = now;
        P::save(report.state);
        Delivery d(link, *peer, report, now);
        stop = d.run();
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[opaque] Opaque copy {} of vault {}: publishing failed: {}", link.id,
                                     link.vault_id.value_or(0), e.what());
        stop = Stop{std::string(kFailed), std::string(kPublishError), e.what()};
    }
    finish(report, stop, now);
    report.chain_head = C::head(*link.vault_id);
    try {
        chain::prune(*link.vault_id);
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[opaque] Vault {}: pruning the opaque chain failed: {}", *link.vault_id, e.what());
    }
    return report;
}

ChainReport publishChain(const uint32_t vaultId, const std::vector<OpaqueLink>& links, const std::time_t now) {
    using namespace opaque_publisher_detail;
    ChainReport out;
    std::optional<Stop> stop;
    try {
        const auto p = chain::publish(vaultId);
        out.head = p.head;
        out.fresh = p.fresh;
        return out;
    } catch (const ops::Refused& e) {
        stop = Stop{std::string(kFailed), e.code, e.what()};
    } catch (const std::exception& e) {
        log::Registry::sync()->error("[opaque] Vault {}: the opaque chain could not be published: {}", vaultId, e.what());
        stop = Stop{std::string(kFailed), std::string(kPublishError), e.what()};
    }
    out.refused = stop->reason;
    try {
        out.head = C::head(vaultId);
    } catch (const std::exception&) {
    }
    for (const auto& link : links) {
        // A link being delivered right now records its own outcome; the refusal reaches it at the next publish.
        const auto mutex = linkMutex(link.id);
        std::unique_lock lock(*mutex, std::try_to_lock);
        if (!lock.owns_lock()) continue;
        Report report;
        report.state = P::get(link.id);
        finish(report, stop, now);
    }
    return out;
}

void markPublishing(const uint32_t linkId, const std::time_t now) {
    using namespace opaque_publisher_detail;
    const auto mutex = linkMutex(linkId);
    std::unique_lock lock(*mutex, std::try_to_lock);
    if (!lock.owns_lock()) return;   // a delivery is under way: it is publishing already
    auto s = P::get(linkId);
    s.state = std::string(kPublishing);
    if (!s.behind_since) s.behind_since = now;
    P::save(s);
}

Report check(const OpaqueLink& link, const std::time_t now) {
    using namespace opaque_publisher_detail;
    Report report;
    const auto mutex = linkMutex(link.id);
    std::scoped_lock lock(*mutex);
    report.state = P::get(link.id);
    const auto peer = link.vault_id ? db::query::peer::Peers::byId(link.peer_id) : std::nullopt;
    if (link.side != "core" || link.state != "linked" || !link.vault_id || !peer || peer->revoked()) return report;
    if (!wire::transport().upSince || !wire::transport().upSince(link.peer_id)) return report;
    try {
        Delivery d(link, *peer, report, now);
        const auto stop = d.checkHost();
        if (stop && (stop->reason == kHostRolledBack || stop->reason == kHostDiverged)) finish(report, stop, now);
        log::Registry::sync()->debug("[opaque] Opaque copy {} of vault {}: replay check on link-up: {}", link.id,
                                     *link.vault_id, stop ? stop->reason : std::string("its chain follows the record"));
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[opaque] Opaque copy {} of vault {}: its chain could not be checked: {}", link.id,
                                    link.vault_id.value_or(0), e.what());
    }
    return report;
}

Report publish(const OpaqueLink& link, const std::time_t now) {
    using namespace opaque_publisher_detail;
    bool fresh = false;
    if (link.side == "core" && link.state == "linked" && link.vault_id) {
        const auto c = publishChain(*link.vault_id, {link}, now);
        if (c.refused) {
            Report report;
            report.state = P::get(link.id);
            report.chain_head = c.head;
            return report;
        }
        fresh = c.fresh;
    }
    auto report = deliver(link, now);
    report.chain_published = fresh;
    return report;
}

void setInlineForTesting(const bool only) {
    std::scoped_lock lock(opaque_publisher_detail::seamMutex());
    opaque_publisher_detail::inlineOnly() = only;
}

bool publishInBackground(const OpaqueLink& link) {
    using namespace opaque_publisher_detail;
    {
        std::scoped_lock lock(seamMutex());
        if (inlineOnly()) return false;
    }
    const auto links = vh::peer::linkService();
    if (!links || links->transfers().stopping()) return false;
    markPublishing(link.id, std::time(nullptr));
    return links->transfers().spawn([link] { (void)publish(link, std::time(nullptr)); });
}

nlohmann::json statusJson(const OpaqueLink& link) {
    using namespace opaque_publisher_detail;
    return statusJson(link, P::get(link.id), P::held(link.id), link.vault_id ? C::head(*link.vault_id) : std::nullopt);
}

nlohmann::json statusJson(const OpaqueLink& link, const db::query::mirror::LinkPublish& s,
                          const db::query::mirror::OpaqueLinkPublish::Held& held,
                          const std::optional<uint64_t>& chainHead) {
    using json = nlohmann::json;
    const auto opt = [](const auto& v) { return v ? json(*v) : json(nullptr); };
    const auto time = [](const std::optional<std::time_t>& t) {
        return t ? json(static_cast<int64_t>(*t)) : json(nullptr);
    };
    return {{"state", s.state},
            {"reason", opt(s.reason)},
            {"detail", opt(s.detail)},
            {"generation", opt(s.head_generation)},
            {"chain_generation", opt(chainHead)},
            {"published_at", time(s.published_at)},
            {"objects_sent", s.objects_sent},
            {"bytes_sent", s.bytes_sent},
            {"objects_held", held.objects},
            {"bytes_held", held.bytes},
            {"retention", s.retention_sent.value_or(link.retention)},
            {"incomplete_through", opt(s.incomplete_through)},
            {"not_before", time(s.not_before)},
            {"next_attempt_at", s.state == kBehind ? time(s.next_attempt_at) : json(nullptr)},
            {"attempts", s.attempts},
            {"behind_since", time(s.behind_since)},
            {"history", "not_included"}};
}

}
