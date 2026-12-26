#include "peer/OpaqueClient.hpp"

#include "json/Bounded.hpp"
#include "vault/opaque/Store.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <limits>
#include <utility>

namespace vh::peer::opaque {

namespace opaque_client_detail {

namespace store = vh::vault::opaque;

constexpr std::size_t kAnswerBodyLimit = 64 * 1024;
constexpr uint64_t kMaxGeneration = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());

constexpr std::array<Mapping, 15> kMappings{{
    {kNotFound, 404, Outcome::Refused},
    {kPeerRevoked, 403, Outcome::Refused},
    {kInvalid, 400, Outcome::Refused},
    {kMethodNotAllowed, 405, Outcome::Refused},
    {kTooLarge, 413, Outcome::Refused},
    {kInternal, 500, Outcome::Refused},
    {kNotHeld, 404, Outcome::NotHeld},
    {store::kSizeMismatch, 422, Outcome::Mismatch},
    {store::kHashMismatch, 422, Outcome::Mismatch},
    {store::kObjectConflict, 409, Outcome::Conflict},
    {store::kGenerationRefused, 409, Outcome::GenerationRefused},
    {store::kObjectsNotStaged, 409, Outcome::NotStaged},
    {store::kBusy, 503, Outcome::Busy},
    {store::kRangeNotSatisfiable, 416, Outcome::RangeNotSatisfiable},
    {store::kBytesDamaged, 500, Outcome::Damaged},
}};

// Decimal digits only, no sign, no leading zero (but "0" itself), within uint64.
std::optional<uint64_t> number(const std::string_view text) {
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text.front() == '0') ||
        !std::ranges::all_of(text, [](const char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    uint64_t value = 0;
    if (std::from_chars(text.data(), text.data() + text.size(), value).ec != std::errc{}) return std::nullopt;
    return value;
}

std::optional<ObjectId> canonicalId(const std::string_view text) {
    const auto id = vl::keykit::fromBase32(text);
    if (!id || vl::keykit::toBase32(*id) != text) return std::nullopt;
    return id;
}

bool isHash(const std::string_view value) {
    return value.size() == 64 &&
           std::ranges::all_of(value, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

// The hash an ETag names ("<64 hex>", quoted), or nullopt.
std::optional<std::string> hashOfEtag(const std::string_view etag) {
    if (etag.size() != 66 || etag.front() != '"' || etag.back() != '"') return std::nullopt;
    const auto hash = etag.substr(1, 64);
    if (!isHash(hash)) return std::nullopt;
    return std::string(hash);
}

// "bytes a-b/total": a and total.
std::optional<std::pair<uint64_t, uint64_t>> contentRange(const std::string_view v) {
    constexpr std::string_view unit = "bytes ";
    if (!v.starts_with(unit)) return std::nullopt;
    const auto dash = v.find('-', unit.size());
    const auto slash = v.find('/', unit.size());
    if (dash == std::string_view::npos || slash == std::string_view::npos || dash > slash) return std::nullopt;
    const auto first = number(v.substr(unit.size(), dash - unit.size()));
    const auto total = number(v.substr(slash + 1));
    if (!first || !total) return std::nullopt;
    return std::make_pair(*first, *total);
}

Result fromTransport(const Exchange& ex, Result r = {}) {
    switch (ex.status) {
        case vh::peer::object::FetchStatus::Interrupted: r.outcome = Outcome::Interrupted; break;
        case vh::peer::object::FetchStatus::Cancelled: r.outcome = Outcome::Cancelled; break;
        default: r.outcome = Outcome::Unreachable; break;
    }
    r.error = ex.error;
    r.address = ex.address;
    if (ex.http_status) r.http_status = ex.http_status;
    return r;
}

// An answer that is not a success: its code (the JSON body's, or X-VH-Code where a HEAD has no body), and what the
// client makes of it.
Result refusalFrom(const Header& header, const std::string& body, Result r = {}) {
    r.http_status = header.status;
    nlohmann::json j;
    try {
        j = vh::bounded_json::parse(body);
    } catch (const std::exception&) {
        j = nlohmann::json::object();
    }
    if (!j.is_object()) j = nlohmann::json::object();
    r.code = j.value("code", header.get("X-VH-Code"));
    r.error = j.value("error", std::string());
    r.outcome = outcomeFor(header.status, r.code);
    if (r.code.empty()) r.code = "http_" + std::to_string(header.status);
    if (r.error.empty()) r.error = fmt::format("HTTP {}", header.status);
    if (r.outcome == Outcome::Busy) {
        const auto after = number(header.get("Retry-After"));
        r.retry_after = std::chrono::seconds(after.value_or(kRetryAfterSeconds));
    }
    if (r.outcome == Outcome::GenerationRefused) {
        GenerationRefusal g;
        g.reason = j.value("reason", std::string());
        if (j.contains("head") && j["head"].is_number_unsigned()) g.head = j["head"].get<uint64_t>();
        if (j.contains("head_hash") && j["head_hash"].is_string()) g.head_hash = j["head_hash"].get<std::string>();
        r.refusal = std::move(g);
    }
    return r;
}

Result localRefusal(const std::string& code, const std::string& why, Result r = {}) {
    r.outcome = Outcome::Refused;
    r.code = code;
    r.error = why;
    return r;
}

// One exchange whose answer is small (a PUT's, a refusal's): the header and the body, bounded.
struct Answer {
    Exchange exchange{};
    Header header{};
    std::string body{};
};
Answer call(Transport& transport, const Request& request) {
    Answer a;
    a.exchange = transport.exchange(
        request,
        [&](const Header& h) {
            a.header = h;
            return true;
        },
        [&](const std::span<const uint8_t> bytes) {
            if (a.body.size() + bytes.size() > kAnswerBodyLimit) return false;
            a.body.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
            return true;
        });
    return a;
}

}

namespace ocd = opaque_client_detail;

Address objectAddress(const ObjectId& vault, const ObjectId& object) {
    return {.vault = vault, .kind = Address::Kind::Object, .object = object};
}

Address generationAddress(const ObjectId& vault, const uint64_t generation) {
    return {.vault = vault, .kind = Address::Kind::Generation, .generation = generation};
}

std::string target(const Address& a) {
    auto out = std::string(kPrefix) + vl::keykit::toBase32(a.vault);
    if (a.kind == Address::Kind::Object) return out + "/o/" + vl::keykit::toBase32(a.object);
    if (a.generation == 0 || a.generation > ocd::kMaxGeneration) throw std::invalid_argument("not a generation number");
    return out + "/m/" + std::to_string(a.generation);
}

std::optional<Address> parseTarget(const std::string_view target) {
    if (!target.starts_with(kPrefix)) return std::nullopt;
    const auto rest = target.substr(kPrefix.size());
    const auto first = rest.find('/');
    if (first == std::string_view::npos || first + 3 > rest.size() || rest[first + 2] != '/') return std::nullopt;
    const auto kind = rest[first + 1];
    const auto tail = rest.substr(first + 3);
    if (tail.find_first_of("/?#%") != std::string_view::npos) return std::nullopt;
    const auto vault = ocd::canonicalId(rest.substr(0, first));
    if (!vault) return std::nullopt;
    if (kind == 'o') {
        const auto object = ocd::canonicalId(tail);
        if (!object) return std::nullopt;
        return objectAddress(*vault, *object);
    }
    if (kind == 'm') {
        const auto generation = ocd::number(tail);
        if (!generation || *generation == 0 || *generation > ocd::kMaxGeneration) return std::nullopt;
        return generationAddress(*vault, *generation);
    }
    return std::nullopt;
}

std::string etagOf(const std::string_view hash) { return "\"" + std::string(hash) + "\""; }

std::string_view toString(const Outcome o) {
    switch (o) {
        case Outcome::Stored: return "stored";
        case Outcome::AlreadyHeld: return "already_held";
        case Outcome::Committed: return "committed";
        case Outcome::Complete: return "complete";
        case Outcome::Conflict: return "conflict";
        case Outcome::GenerationRefused: return "generation_refused";
        case Outcome::NotStaged: return "not_staged";
        case Outcome::Mismatch: return "mismatch";
        case Outcome::Busy: return "busy";
        case Outcome::NotHeld: return "not_held";
        case Outcome::Damaged: return "damaged";
        case Outcome::RangeNotSatisfiable: return "range_not_satisfiable";
        case Outcome::Refused: return "refused";
        case Outcome::Interrupted: return "interrupted";
        case Outcome::Unreachable: return "unreachable";
        case Outcome::Cancelled: return "cancelled";
    }
    return "unknown";
}

std::span<const Mapping> mappings() { return ocd::kMappings; }

unsigned statusFor(const std::string_view code) {
    for (const auto& m : ocd::kMappings)
        if (m.code == code) return m.status;
    return 500;
}

Outcome outcomeFor(const unsigned status, const std::string_view code) {
    for (const auto& m : ocd::kMappings)
        if (m.code == code) return m.outcome;
    return status == 416 ? Outcome::RangeNotSatisfiable : Outcome::Refused;
}

HttpTransport::HttpTransport(Record peer, vh::peer::object::FetchOptions options,
                             const std::optional<std::chrono::steady_clock::duration> perRequest)
    : peer_(std::move(peer)), options_(std::move(options)), perRequest_(perRequest) {}

Exchange HttpTransport::exchange(const Request& request, const vh::peer::object::HeaderSink& onHeader,
                                 const vh::peer::object::BodySink& onBody) {
    if (perRequest_) options_.deadline = std::chrono::steady_clock::now() + *perRequest_;
    return vh::peer::object::exchange(peer_, request, options_, onHeader, onBody, kept_);
}

Result putObject(Transport& transport, const ObjectId& vault, const ObjectFacts& facts, const Source& source) {
    const Request request{
        .method = "PUT",
        .target = target(objectAddress(vault, facts.id)),
        .headers = {{"Content-Type", "application/octet-stream"},
                    {std::string(kSizeHeader), std::to_string(facts.size)},
                    {std::string(kHashHeader), facts.hash},
                    {std::string(kSeqHeader), std::to_string(facts.seq)}},
        .bodyLength = facts.size,
        .body = source};
    const auto a = ocd::call(transport, request);
    if (a.exchange.status != vh::peer::object::FetchStatus::Complete) return ocd::fromTransport(a.exchange);
    Result r;
    r.address = a.exchange.address;
    r.http_status = a.header.status;
    if (a.header.status == 201) r.outcome = Outcome::Stored;
    else if (a.header.status == 200) r.outcome = Outcome::AlreadyHeld;
    else return ocd::refusalFrom(a.header, a.body, std::move(r));
    return r;
}

Result putGeneration(Transport& transport, const ObjectId& vault, const GenerationFacts& facts, const Source& source) {
    std::string preamble;
    if (!facts.introduces.empty()) {
        auto ids = nlohmann::json::array();
        for (const auto& id : facts.introduces) ids.push_back(vl::keykit::toBase32(id));
        preamble = ids.dump();
    }
    std::size_t sentPreamble = 0;
    const Source body = [&](const std::span<uint8_t> out) -> std::size_t {
        if (sentPreamble < preamble.size()) {
            const auto n = std::min(out.size(), preamble.size() - sentPreamble);
            std::memcpy(out.data(), preamble.data() + sentPreamble, n);
            sentPreamble += n;
            return n;
        }
        return source ? source(out) : 0;
    };
    Request request{.method = "PUT",
                    .target = target(generationAddress(vault, facts.generation)),
                    .headers = {{"Content-Type", "application/octet-stream"},
                                {std::string(kSizeHeader), std::to_string(facts.size)},
                                {std::string(kHashHeader), facts.hash},
                                {std::string(kIntroducesHeader), std::to_string(preamble.size())}},
                    .bodyLength = preamble.size() + facts.size,
                    .body = body};
    if (facts.parent_hash) request.headers.emplace_back(std::string(kParentHashHeader), *facts.parent_hash);
    const auto a = ocd::call(transport, request);
    if (a.exchange.status != vh::peer::object::FetchStatus::Complete) return ocd::fromTransport(a.exchange);
    Result r;
    r.address = a.exchange.address;
    r.http_status = a.header.status;
    if (a.header.status != 201) return ocd::refusalFrom(a.header, a.body, std::move(r));
    r.outcome = Outcome::Committed;
    try {
        const auto j = vh::bounded_json::parse(a.body);
        r.generation = j.at("generation").get<uint64_t>();
        r.hash = j.value("hash", std::string());
        r.total = j.value("size", uint64_t{0});
    } catch (const std::exception&) {
        r.generation = facts.generation;
    }
    return r;
}

namespace opaque_client_detail {

// The facts a 200/206 states (ETag, X-VH-Seq, X-VH-Parent-Hash) into `r`; false when the ETag is not a hash.
bool readFacts(const Header& header, Result& r) {
    const auto hash = hashOfEtag(header.get("ETag"));
    if (!hash) return false;
    r.hash = *hash;
    if (const auto seq = number(header.get(kSeqHeader))) r.seq = *seq;
    if (const auto parent = header.get(kParentHashHeader); isHash(parent)) r.parent_hash = parent;
    return true;
}

}

Result head(Transport& transport, const Address& what) {
    const Request request{.method = "HEAD", .target = target(what), .headers = {{"Accept", "application/octet-stream"}}};
    Header header;
    const auto ex = transport.exchange(
        request,
        [&](const Header& h) {
            header = h;
            return false;
        },
        [](std::span<const uint8_t>) { return false; });
    if (ex.status != vh::peer::object::FetchStatus::Complete) return ocd::fromTransport(ex);
    Result r;
    r.address = ex.address;
    r.http_status = header.status;
    if (header.status != 200) return ocd::refusalFrom(header, {}, std::move(r));
    if (!ocd::readFacts(header, r) || !header.contentLength)
        return ocd::localRefusal("bad_answer", "the answer states no hash or no length", std::move(r));
    r.total = *header.contentLength;
    r.outcome = Outcome::Complete;
    return r;
}

Result get(Transport& transport, const Address& what, const GetOptions& options, const Sink& sink) {
    if (options.offset > 0 && !options.expected_hash)
        return ocd::localRefusal("no_validator", "a resumed read needs the hash of the bytes it continues");
    if (options.expected_size && options.offset > *options.expected_size)
        return ocd::localRefusal("bad_offset", "the offset is past the expected size");
    if (options.expected_size && options.expected_hash && options.offset == *options.expected_size) {
        Result r;
        r.outcome = Outcome::Complete;
        r.total = *options.expected_size;
        r.hash = *options.expected_hash;
        return r;
    }

    Request request{.method = "GET", .target = target(what), .headers = {{"Accept", "application/octet-stream"}}};
    if (options.offset > 0) {
        request.headers.emplace_back("Range", "bytes=" + std::to_string(options.offset) + "-");
        request.headers.emplace_back("If-Range", etagOf(*options.expected_hash));
    }

    Result r;
    Header header;
    bool success = false;
    std::optional<Result> refused;   // decided from the header, before the body
    std::string answerBody;
    const auto ex = transport.exchange(
        request,
        [&](const Header& h) {
            header = h;
            r.http_status = h.status;
            if (h.status != 200 && h.status != 206) return true;   // its JSON body
            const auto refuse = [&](const std::string& code, const std::string& why) {
                refused = ocd::localRefusal(code, why, r);
                return false;
            };
            if (!ocd::readFacts(h, r)) return refuse("bad_answer", "the answer's ETag is not a hash");
            if (options.expected_hash && r.hash != *options.expected_hash)
                return refuse("etag_mismatch", "the host holds other bytes than the ones expected");
            if (h.status == 206) {
                const auto range = ocd::contentRange(h.get("Content-Range"));
                if (!range || range->first != options.offset)
                    return refuse("range_mismatch", "the answer does not start where this read resumes");
                r.total = range->second;
            } else {
                if (options.offset > 0) return refuse("range_ignored", "the host sent the whole of it to a resume");
                if (!h.contentLength) return refuse("no_length", "the answer has no length");
                r.total = *h.contentLength;
            }
            if (options.expected_size && r.total != *options.expected_size)
                return refuse("size_mismatch", fmt::format("the host holds {} bytes, {} were expected", r.total,
                                                           *options.expected_size));
            success = true;
            return true;
        },
        [&](const std::span<const uint8_t> bytes) {
            if (!success) {
                if (answerBody.size() + bytes.size() > ocd::kAnswerBodyLimit) return false;
                answerBody.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                return true;
            }
            if (options.offset + r.received + bytes.size() > r.total) {
                refused = ocd::localRefusal("too_long", "the answer is longer than it said", r);
                return false;
            }
            sink(bytes);
            r.received += bytes.size();
            return true;
        });
    if (refused) {
        refused->received = r.received;
        refused->address = ex.address;
        return *refused;
    }
    if (ex.status != vh::peer::object::FetchStatus::Complete) return ocd::fromTransport(ex, std::move(r));
    r.address = ex.address;
    if (!success) return ocd::refusalFrom(header, answerBody, std::move(r));
    if (options.offset + r.received != r.total) {
        r.outcome = Outcome::Interrupted;
        r.error = "the answer ended early";
        return r;
    }
    r.outcome = Outcome::Complete;
    return r;
}

}
