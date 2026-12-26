#include "protocols/device/PeerOpaque.hpp"

#include "db/query/peer/Peer.hpp"
#include "json/Bounded.hpp"
#include "log/Registry.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "ops/Error.hpp"
#include "peer/OpaqueClient.hpp"
#include "peer/Peer.hpp"
#include "protocols/http/handler/Common.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/PlaintextReader.hpp"
#include "trash/Room.hpp"
#include "vault/opaque/Store.hpp"

#include <nlohmann/json.hpp>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <limits>
#include <memory>
#include <utility>
#include <variant>
#include <vector>

namespace vh::protocols::device::peer_opaque {

namespace peer_opaque_detail {

namespace lane = vh::peer::opaque;
namespace store = vh::vault::opaque;
using http::field;
using http::status;
using http::verb;
using Response = http::model::preview::Response;

// The fixed message of each code: the store's own texts name this node's vault ids and stay here.
std::string_view messageFor(const std::string_view code) {
    if (code == lane::kNotFound) return "Not found";
    if (code == lane::kNotHeld) return "Not held here";
    if (code == lane::kPeerRevoked) return "This server is no longer linked";
    if (code == lane::kInvalid) return "The request is malformed";
    if (code == lane::kTooLarge) return "The introduced objects' list is too long";
    if (code == lane::kMethodNotAllowed) return "GET, HEAD or PUT only";
    if (code == store::kSizeMismatch) return "The bytes are not the stated size";
    if (code == store::kHashMismatch) return "The bytes do not match the stated hash";
    if (code == store::kObjectConflict) return "The object is held with other facts: objects never change";
    if (code == store::kGenerationRefused) return "The generation does not follow the head";
    if (code == store::kObjectsNotStaged) return "An object the generation introduces is not staged here";
    if (code == store::kBusy) return "The vault is being dumped here; retry later";
    if (code == store::kRangeNotSatisfiable) return "The range starts past the end";
    if (code == store::kBytesDamaged) return "The bytes held here are damaged";
    return "Internal error";
}

// A refusal: the mapped status, {"error", "code"}, the code again in X-VH-Code (a HEAD answer has no body), and
// Retry-After when busy.
Response refusal(const http::request& req, const std::string_view code, const std::string_view message = {}) {
    auto res = http::handler::jsonError(req, static_cast<status>(lane::statusFor(code)), code,
                                        message.empty() ? messageFor(code) : message);
    auto& r = std::get<http::string_response>(res);
    r.set("X-VH-Code", code);
    if (code == store::kBusy) r.set(field::retry_after, std::to_string(lane::kRetryAfterSeconds));
    if (code == lane::kMethodNotAllowed) r.set(field::allow, "GET, HEAD, PUT");
    return res;
}

Response generationRefused(const http::request& req, const store::GenerationRefused& e) {
    auto res = refusal(req, store::kGenerationRefused);
    auto& r = std::get<http::string_response>(res);
    r.body() = nlohmann::json{{"error", messageFor(store::kGenerationRefused)},
                              {"code", store::kGenerationRefused},
                              {"reason", store::to_string(e.reason)},
                              {"head", e.head ? nlohmann::json(*e.head) : nlohmann::json(nullptr)},
                              {"head_hash", e.head_hash ? nlohmann::json(*e.head_hash) : nlohmann::json(nullptr)}}
                   .dump();
    r.prepare_payload();
    return res;
}

Response ok(const http::request& req, const status code, const nlohmann::json& body) {
    http::string_response res{code, req.version()};
    res.set(field::content_type, "application/json");
    res.set(field::cache_control, "no-store");
    res.body() = body.dump();
    res.prepare_payload();
    res.keep_alive(req.keep_alive());
    return res;
}

// A full disk waits like a busy vault: every version of the key owner tries again later.
constexpr std::string_view kNoSpace = "This server has no disk space for the copy now";

// What a failure of the store becomes on the lane.
Response refusalFor(const http::request& req, const std::exception& e) {
    if (const auto* g = dynamic_cast<const store::GenerationRefused*>(&e)) return generationRefused(req, *g);
    if (const auto* r = dynamic_cast<const vh::ops::Refused*>(&e)) {
        // The owner check failing here means the vault changed hands since the lane's own check: still not theirs.
        if (r->code == store::kOwnerMismatch || r->code == store::kClosed) return refusal(req, lane::kNotFound);
        for (const auto& m : lane::mappings())
            if (m.code == r->code) return refusal(req, r->code);
    }
    if (dynamic_cast<const vh::ops::NotFound*>(&e)) return refusal(req, lane::kNotHeld);
    // The store's validation texts name no vault: they say what is malformed.
    if (dynamic_cast<const vh::ops::Invalid*>(&e)) return refusal(req, lane::kInvalid, e.what());
    log::Registry::http()->error("[PeerOpaque] {} {} failed: {}", std::string(boost::beast::http::to_string(req.method())),
                                 std::string(req.target()), e.what());
    return refusal(req, lane::kInternal);
}

// The ciphertext of an object or generation, from the descriptor the store opened.
class HeldReader final : public vh::storage::PlaintextReader {
public:
    explicit HeldReader(std::shared_ptr<const store::HeldFile> bytes) : bytes_(std::move(bytes)) {}
    [[nodiscard]] uint64_t size() const override { return bytes_->size(); }
    [[nodiscard]] const vh::storage::Generation& generation() const override { return generation_; }
    std::size_t read(const uint64_t offset, const std::span<uint8_t> out) override { return bytes_->read(offset, out); }

private:
    std::shared_ptr<const store::HeldFile> bytes_;
    vh::storage::Generation generation_;
};

struct Resolved {
    std::optional<Response> refusal{};
    store::Record record{};
    std::string caller{};   // the key owner's node id, from the caller's peer row
    lane::Address address{};
    // A linked server whose claim of this orphaned copy was verified (mirror/opaque/Orphans.hpp): GET and HEAD only.
    bool claim{false};
};

// The caller, the address and the vault, before anything else.
Resolved resolve(const http::request& req, const vh::peer::Principal& caller) {
    Resolved out;
    // The link as it is now, not as it was at the handshake: unlinked since, or its key replaced.
    const auto row = db::query::peer::Peers::byId(caller.peer_id);
    if (!row || row->api_only || row->revoked() || row->spki_sha256 != caller.spki_hex) {
        out.refusal = refusal(req, lane::kPeerRevoked);
        return out;
    }
    const auto address = lane::parseTarget(std::string_view(req.target().data(), req.target().size()));
    if (!address) {
        out.refusal = refusal(req, lane::kInvalid, "Not an opaque object address");
        return out;
    }
    // A verified claim of an orphaned copy reads it as held (closed included), and nothing else.
    if (const auto claimed = vh::mirror::opaque::orphans::claimReader(row->id, address->vault)) {
        const auto held = store::find(address->vault);
        if (held && held->vault_id == *claimed) {
            out.record = *held;
            out.caller = row->node_id;
            out.address = *address;
            out.claim = true;
            return out;
        }
    }
    // One answer for every vault that is not this caller's: none with that uid, another kind of vault, another owner.
    const auto record = store::find(address->vault);
    // A closed copy (its link ended, #554 slice G1) serves nobody, its key owner included: the same answer.
    if (!record || record->closed() || record->owner.node_id != row->node_id) {
        out.refusal = refusal(req, lane::kNotFound);
        return out;
    }
    // The owner's node id from a key that is not the one the copy was accepted for (the offer handshake's check,
    // mirror/opaque/Offer.hpp): the same answer, and one line here.
    if (!vh::mirror::opaque::isPinnedFingerprint(*row, record->owner.key_fingerprint)) {
        log::Registry::http()->warn("[PeerOpaque] vault {}: refused linked server {}: its pinned attestation keys are "
                                    "not the key owner's", record->vault_id, row->id);
        out.refusal = refusal(req, lane::kNotFound);
        return out;
    }
    out.record = *record;
    out.caller = row->node_id;
    out.address = *address;
    return out;
}

std::string header(const http::request& req, const std::string_view name) {
    const auto it = req.find(boost::beast::string_view(name.data(), name.size()));
    return it == req.end() ? std::string() : std::string(it->value());
}

bool hasHeader(const http::request& req, const std::string_view name) {
    return req.find(boost::beast::string_view(name.data(), name.size())) != req.end();
}

// Decimal digits, no leading zero (but "0"), within uint64.
std::optional<uint64_t> number(const std::string& text) {
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text.front() == '0') ||
        !std::ranges::all_of(text, [](const char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    uint64_t value = 0;
    if (std::from_chars(text.data(), text.data() + text.size(), value).ec != std::errc{}) return std::nullopt;
    return value;
}

std::optional<std::vector<store::ObjectId>> parseIntroduces(const std::string& text) {
    try {
        const auto j = vh::bounded_json::parse(text);
        if (!j.is_array()) return std::nullopt;
        std::vector<store::ObjectId> ids;
        ids.reserve(j.size());
        for (const auto& item : j) {
            if (!item.is_string()) return std::nullopt;
            const auto& s = item.get_ref<const std::string&>();
            const auto id = vl::keykit::fromBase32(s);
            if (!id || vl::keykit::toBase32(*id) != s) return std::nullopt;
            ids.push_back(*id);
        }
        return ids;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

Response putObject(const http::request& req, const Resolved& v, const uint64_t contentLength, BodyStream& body) {
    const auto size = number(header(req, lane::kSizeHeader));
    const auto seq = number(header(req, lane::kSeqHeader));
    const auto hash = header(req, lane::kHashHeader);
    if (!size || !seq || hash.empty() || hash.size() > 128)
        return refusal(req, lane::kInvalid, "The object's facts are missing or malformed");
    if (contentLength != *size) return refusal(req, lane::kInvalid, "The body is not the stated size");
    const auto id = vl::keykit::toBase32(v.address.object);
    vh::trash::makeRoomOnDisk(contentLength);
    if (!vh::storage::disk::fits(contentLength)) return refusal(req, store::kBusy, kNoSpace);
    try {
        const auto outcome = store::putObject(v.record.vault_id, v.caller,
                                              {.id = v.address.object, .seq = *seq, .size = *size, .hash = hash}, body);
        const bool stored = outcome == store::PutOutcome::Stored;
        log::Registry::http()->debug("[PeerOpaque] vault {}: object {} {} from its key owner", v.record.vault_id, id,
                                     stored ? "stored" : "already held");
        return ok(req, stored ? status::created : status::ok, {{"outcome", stored ? "stored" : "already_held"}});
    } catch (const std::exception& e) {
        return refusalFor(req, e);
    }
}

Response putGeneration(const http::request& req, const Resolved& v, const uint64_t contentLength, BodyStream& body) {
    const auto size = number(header(req, lane::kSizeHeader));
    const auto introducesLength = number(header(req, lane::kIntroducesHeader));
    const auto hash = header(req, lane::kHashHeader);
    std::optional<std::string> parent;
    if (hasHeader(req, lane::kParentHashHeader)) parent = header(req, lane::kParentHashHeader);
    if (!size || !introducesLength || hash.empty() || hash.size() > 128 || (parent && parent->size() > 128))
        return refusal(req, lane::kInvalid, "The generation's facts are missing or malformed");
    if (*introducesLength > lane::kMaxIntroducesBytes) return refusal(req, lane::kTooLarge);
    if (*size > std::numeric_limits<uint64_t>::max() - *introducesLength || contentLength != *introducesLength + *size)
        return refusal(req, lane::kInvalid, "The body is not the introduced objects' list and the stated size");

    vh::trash::makeRoomOnDisk(contentLength);
    if (!vh::storage::disk::fits(contentLength)) return refusal(req, store::kBusy, kNoSpace);
    store::CommitGeneration request{.generation = v.address.generation, .parent_hash = parent, .size = *size,
                                    .hash = hash};
    try {
        // Everything but the introduced objects, before a byte of the body is read.
        store::checkGeneration(v.record.vault_id, v.caller, request);
        if (*introducesLength > 0) {
            std::string list(static_cast<std::size_t>(*introducesLength), '\0');
            body.read(list.data(), static_cast<std::streamsize>(list.size()));
            if (static_cast<uint64_t>(body.gcount()) != *introducesLength)
                return refusal(req, lane::kInvalid, "The body ended inside the introduced objects' list");
            auto ids = parseIntroduces(list);
            if (!ids) return refusal(req, lane::kInvalid, "The introduced objects' list is malformed");
            request.introduces = std::move(*ids);
        }
        const auto g = store::commitGeneration(v.record.vault_id, v.caller, request, body);
        log::Registry::http()->debug("[PeerOpaque] vault {}: manifest generation {} committed from its key owner",
                                     v.record.vault_id, g.generation);
        return ok(req, status::created, {{"generation", g.generation}, {"hash", g.hash}, {"size", g.size}});
    } catch (const std::exception& e) {
        return refusalFor(req, e);
    }
}

}

namespace pod = peer_opaque_detail;

BodyStream::BodyStream(Pull pull) : std::istream(nullptr), buf_(std::move(pull)) { rdbuf(&buf_); }

BodyStream::Buf::int_type BodyStream::Buf::underflow() {
    if (gptr() < egptr()) return traits_type::to_int_type(*gptr());
    if (failed || !pull) return traits_type::eof();
    std::size_t n = 0;
    try {
        n = pull(std::span<char>(buffer.data(), buffer.size()));
    } catch (const std::exception& e) {
        failed = true;
        failure = e.what();
        return traits_type::eof();
    }
    if (n == 0) return traits_type::eof();
    n = std::min(n, buffer.size());
    pulled += n;
    setg(buffer.data(), buffer.data(), buffer.data() + n);
    return traits_type::to_int_type(*gptr());
}

bool isTarget(const std::string_view target) noexcept {
    constexpr std::string_view prefix = "/peer/opaque";
    return target.starts_with(prefix) &&
           (target.size() == prefix.size() || target[prefix.size()] == '/' || target[prefix.size()] == '?');
}

http::model::preview::Response serve(const http::request& req, const vh::peer::Principal& caller) {
    if (req.method() != pod::verb::get && req.method() != pod::verb::head)
        return pod::refusal(req, pod::lane::kMethodNotAllowed);
    auto v = pod::resolve(req, caller);
    if (v.refusal) return std::move(*v.refusal);
    try {
        http::handler::ServeSpec spec;
        std::shared_ptr<const pod::store::HeldFile> bytes;
        if (v.address.kind == pod::lane::Address::Kind::Object) {
            auto held = v.claim ? pod::store::openObjectForClaim(v.record.vault_id, v.address.object)
                                : pod::store::openObject(v.record.vault_id, v.caller, v.address.object);
            bytes = std::move(held.bytes);
            spec.etag = pod::lane::etagOf(held.object.hash);
            spec.extraHeaders.emplace_back(std::string(pod::lane::kSeqHeader), std::to_string(held.object.seq));
        } else {
            auto held = v.claim ? pod::store::openGenerationForClaim(v.record.vault_id, v.address.generation)
                                : pod::store::openGeneration(v.record.vault_id, v.caller, v.address.generation);
            bytes = std::move(held.bytes);
            spec.etag = pod::lane::etagOf(held.generation.hash);
            if (held.generation.parent_hash)
                spec.extraHeaders.emplace_back(std::string(pod::lane::kParentHashHeader), *held.generation.parent_hash);
        }
        spec.size = bytes->size();
        spec.contentType = "application/octet-stream";
        spec.cacheControl = "no-store";
        spec.extraHeaders.emplace_back("X-Content-Type-Options", "nosniff");
        spec.open = [bytes] { return std::make_shared<pod::HeldReader>(bytes); };
        return http::handler::serve(req, std::move(spec));
    } catch (const std::exception& e) {
        return pod::refusalFor(req, e);
    }
}

http::model::preview::Response put(const http::request& req, const vh::peer::Principal& caller,
                                   const std::optional<uint64_t> contentLength, BodyStream& body) {
    if (req.method() != pod::verb::put) return pod::refusal(req, pod::lane::kMethodNotAllowed);
    auto v = pod::resolve(req, caller);
    if (v.refusal) return std::move(*v.refusal);
    // A claim reads; it never writes (the same answer as a copy that is not the caller's).
    if (v.claim) return pod::refusal(req, pod::lane::kNotFound);
    if (!contentLength) return pod::refusal(req, pod::lane::kInvalid, "The body needs a Content-Length");
    return v.address.kind == pod::lane::Address::Kind::Object ? pod::putObject(req, v, *contentLength, body)
                                                              : pod::putGeneration(req, v, *contentLength, body);
}

bool keepsConnection(const http::request& req, const http::model::preview::Response& res, const unsigned served,
                     const BodyStream* body, const std::optional<uint64_t> contentLength) {
    if (!req.keep_alive() || served >= kMaxRequestsPerConnection) return false;
    const bool answerKeeps = std::visit([](const auto& r) { return r.keep_alive(); }, res);
    if (!answerKeeps) return false;
    // A link revoked (or its key replaced) since the connection opened gets its answer and nothing more on it.
    const bool revoked = std::visit(
        [](const auto& r) {
            const auto it = r.find("X-VH-Code");
            return it != r.end() && std::string_view(it->value().data(), it->value().size()) == pod::lane::kPeerRevoked;
        },
        res);
    if (revoked) return false;
    if (req.method() != pod::verb::put) return true;
    // A PUT: only once its whole body was read, and nothing failed reading it.
    return body && contentLength && !body->failed() && body->pulled() == *contentLength;
}

namespace peer_opaque_detail {

std::atomic<uint64_t>& connectionsCounted() {
    static std::atomic<uint64_t> n{0};
    return n;
}
std::atomic<uint64_t>& requestsCounted() {
    static std::atomic<uint64_t> n{0};
    return n;
}

}

Counters counters() noexcept {
    return {.connections = pod::connectionsCounted().load(std::memory_order_relaxed),
            .requests = pod::requestsCounted().load(std::memory_order_relaxed)};
}

void countRequest(const bool firstOnConnection) noexcept {
    if (firstOnConnection) pod::connectionsCounted().fetch_add(1, std::memory_order_relaxed);
    pod::requestsCounted().fetch_add(1, std::memory_order_relaxed);
}

}
