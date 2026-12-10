#include "mirror/opaque/Wire.hpp"

#include "ops/Error.hpp"
#include "peer/Links.hpp"

#include <vl/keykit/uid.hpp>

#include <fmt/format.h>

#include <algorithm>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace vh::mirror::opaque::wire {

namespace opaque_wire_detail {

using K = Kind;

// ---- the allowlists (one place; later slices add their commands here)

const std::vector<Member>& offerMembers() {
    static const std::vector<Member> m{{"link_uid", K::LinkUid},       {"vault_uid", K::VaultUid},
                                       {"display_name", K::DisplayName}, {"size_bytes", K::Count},
                                       {"retention", K::Retention},     {"key_fingerprint", K::Fingerprint},
                                       {"boundary", K::Code},
                                       // #554 retention: the days the owner asks the holder to keep the copy once its
                                       // link ends (0: off); only to a host whose hello names opaque_retention.
                                       {"retain_days", K::Days, false}};
    return m;
}
// What the holder will do with a copy once its link ends (#554, Retention.hpp), in the answers the key owner gets
// (peer.opaque.generations, .retention, .end), only when its hello names opaque_retention: whether it keeps the copy
// when the owner asks to remove it, the retention in days it will apply (absent: none, the copy is kept until someone
// removes it), and what happens at the end of it (discard | hold).
void withRetentionReport(std::vector<Member>& m) {
    m.push_back({"keep_removed", K::Flag, false});
    m.push_back({"retain_days", K::Days, false});
    m.push_back({"at_end", K::Code, false});
}
const std::vector<Member>& answerMembers() {
    static const std::vector<Member> m{{"link_uid", K::LinkUid}, {"decision", K::Code}, {"reason", K::Code, false}};
    return m;
}
const std::vector<Member>& cancelMembers() {
    static const std::vector<Member> m{{"link_uid", K::LinkUid}, {"vault_uid", K::VaultUid}, {"reason", K::Code, false}};
    return m;
}
const std::vector<Member>& offerReply() {
    static const std::vector<Member> m{{"link_uid", K::LinkUid}, {"state", K::Code}};
    return m;
}
const std::vector<Member>& answerReply() {
    static const std::vector<Member> m{{"state", K::Code}};
    return m;
}
const std::vector<Member>& cancelReply() {
    static const std::vector<Member> m{{"cancelled", K::Flag}, {"state", K::Code, false}};
    return m;
}

// The publisher's (#554 slice E).
const std::vector<Member>& objectsMembers() {
    static const std::vector<Member> m{{"vault_uid", K::VaultUid}, {"after_seq", K::Count, false},
                                       {"after_id", K::ObjectId, false}, {"limit", K::Count, false}};
    return m;
}
const std::vector<Member>& objectsReply() {
    static const std::vector<Member> m{{"objects", K::ObjectList}, {"next_seq", K::Count, false},
                                       {"next_id", K::ObjectId, false}};
    return m;
}
const std::vector<Member>& generationsMembers() {
    static const std::vector<Member> m{{"vault_uid", K::VaultUid}};
    return m;
}
const std::vector<Member>& generationsReply() {
    static const std::vector<Member> m = [] {
        std::vector<Member> v{{"generations", K::GenerationList}, {"retention", K::Retention},
                              {"effective", K::Retention}};
        withRetentionReport(v);
        return v;
    }();
    return m;
}
const std::vector<Member>& deleteMembers() {
    static const std::vector<Member> m{{"vault_uid", K::VaultUid}, {"ids", K::IdList}};
    return m;
}
const std::vector<Member>& deleteReply() {
    static const std::vector<Member> m{{"deleted", K::Count}, {"unknown", K::Count}};
    return m;
}
// The owner's retention instructions: the manifest generations to keep (the publisher's), and the days it asks the
// holder to keep the copy once its link ends (#554 retention; 0: off). At least one of the two.
const std::vector<Member>& retentionMembers() {
    static const std::vector<Member> m{{"vault_uid", K::VaultUid}, {"retention", K::Retention, false},
                                       {"retain_days", K::Days, false}};
    return m;
}
const std::vector<Member>& retentionReply() {
    static const std::vector<Member> m = [] {
        std::vector<Member> v{{"retention", K::Retention}, {"effective", K::Retention}};
        withRetentionReport(v);
        return v;
    }();
    return m;
}

// Ending a copy (#554 slice G1).
const std::vector<Member>& endMembers() {
    // retain_days: the owner's ask as it stands when it ends the copy (#554 retention; 0: off), to a host whose hello
    // names opaque_retention.
    static const std::vector<Member> m{{"link_uid", K::LinkUid}, {"vault_uid", K::VaultUid}, {"remove_copy", K::Flag},
                                       {"retain_days", K::Days, false}};
    return m;
}
const std::vector<Member>& endReply() {
    // discard_at: a kept copy's end of retention, when the holder discards it (epoch seconds); absent with the report,
    // it is held with no deadline.
    static const std::vector<Member> m = [] {
        std::vector<Member> v{{"state", K::Code}, {"copy", K::Code}};
        withRetentionReport(v);
        v.push_back({"discard_at", K::Count, false});
        return v;
    }();
    return m;
}
const std::vector<Member>& removedMembers() {
    static const std::vector<Member> m{{"link_uid", K::LinkUid}, {"vault_uid", K::VaultUid}};
    return m;
}
const std::vector<Member>& removedReply() {
    static const std::vector<Member> m{{"state", K::Code}};
    return m;
}

// Claiming an orphaned copy over the link (#554).
const std::vector<Member>& verifierMembers() {
    // holder_key_fingerprint: the fingerprint of the host's attestation key (as the core pinned it) the token, and so
    // the verifier and the envelopes, are bound to (ClaimToken.hpp); the host takes it only when it is its own current
    // key's. envelopes: the claim token wrapped to the vault's recovery recipients (ClaimEnvelope.hpp), sent with the
    // verifier only to a host whose hello names peer::kFeatureOpaqueClaimKit; absent or empty, the host holds none.
    static const std::vector<Member> m{{"vault_uid", K::VaultUid}, {"verifier", K::Hash},
                                       {"holder_key_fingerprint", K::Fingerprint},
                                       {"envelopes", K::ClaimEnvelopeList, false}};
    return m;
}
const std::vector<Member>& verifierReply() {
    static const std::vector<Member> m{{"state", K::Code}};
    return m;
}
const std::vector<Member>& orphansMembers() {
    static const std::vector<Member> m{};
    return m;
}
const std::vector<Member>& orphansReply() {
    static const std::vector<Member> m{{"orphans", K::OrphanList}};
    return m;
}
const std::vector<Member>& claimMembers() {
    static const std::vector<Member> m{{"copy", K::Count}, {"tokens", K::TokenList}};
    return m;
}
const std::vector<Member>& claimReply() {
    static const std::vector<Member> m{{"claim", K::LinkUid}, {"vault_uid", K::VaultUid}, {"idle_seconds", K::Count}};
    return m;
}
const std::vector<Member>& claimEndMembers() {
    static const std::vector<Member> m{{"claim", K::LinkUid}};
    return m;
}
const std::vector<Member>& claimEndReply() {
    static const std::vector<Member> m{{"state", K::Code}};
    return m;
}
const std::vector<Member>& claimEnvelopesMembers() {
    static const std::vector<Member> m{{"copy", K::Count}};
    return m;
}
const std::vector<Member>& claimEnvelopesReply() {
    static const std::vector<Member> m{{"envelopes", K::ClaimEnvelopeList}};
    return m;
}
// Keeping the holder as the claimant's copy (#554, Rebind.hpp).
const std::vector<Member>& rebindMembers() {
    static const std::vector<Member> m{{"claim", K::LinkUid},           {"link_uid", K::LinkUid},
                                       {"tokens", K::TokenList},        {"key_fingerprint", K::Fingerprint},
                                       {"retention", K::Retention}};
    return m;
}
const std::vector<Member>& rebindReply() {
    static const std::vector<Member> m{{"state", K::Code}, {"generation", K::Count}};
    return m;
}
const std::vector<Member>& rebindStateMembers() {
    static const std::vector<Member> m{{"link_uid", K::LinkUid}};
    return m;
}
const std::vector<Member>& rebindStateReply() {
    static const std::vector<Member> m{{"state", K::Code}};
    return m;
}

bool isCodeChar(const unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.'; }
bool isHexLower(const unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

std::optional<std::string> wrongKind(Kind kind, const json& v);

// Why `v` is not a list of records with exactly these members (each of its kind; `optional` may be absent).
std::optional<std::string> wrongRecords(const json& v, const std::size_t min,
                                        const std::vector<std::pair<std::string_view, Kind>>& required,
                                        const std::vector<std::pair<std::string_view, Kind>>& optional) {
    if (!v.is_array()) return "must be an array";
    if (v.size() < min || v.size() > kMaxListEntries)
        return fmt::format("must hold {} to {} entries", min, kMaxListEntries);
    for (const auto& e : v) {
        if (!e.is_object()) return "must hold objects";
        for (const auto& [key, value] : e.items()) {
            const auto find = [&](const auto& list) { return std::ranges::find_if(list, [&](const auto& m) { return m.first == key; }); };
            auto it = find(required);
            Kind k{};
            if (it != required.end()) k = it->second;
            else if (const auto o = find(optional); o != optional.end()) k = o->second;
            else return fmt::format("entries hold no '{}'", key);
            if (const auto why = wrongKind(k, value)) return fmt::format("entries' {} {}", key, *why);
        }
        for (const auto& [name, _] : required)
            if (!e.contains(std::string(name))) return fmt::format("entries need {}", name);
    }
    return std::nullopt;
}

// Why `v` is not a `kind`, or nullopt when it is one.
std::optional<std::string> wrongKind(const Kind kind, const json& v) {
    switch (kind) {
        case K::IdList:
            if (!v.is_array() || v.empty() || v.size() > kMaxListEntries)
                return fmt::format("must be an array of 1 to {} ids", kMaxListEntries);
            for (const auto& id : v)
                if (wrongKind(K::ObjectId, id)) return "must hold object ids (26 base32 symbols)";
            return std::nullopt;
        case K::ObjectList:
            return wrongRecords(v, 0, {{"id", K::ObjectId}, {"seq", K::Count}, {"size", K::Count}, {"hash", K::Hash}},
                                {{"generation", K::Count}});
        case K::GenerationList:
            return wrongRecords(v, 0, {{"generation", K::Count}, {"hash", K::Hash}, {"size", K::Count}},
                                {{"parent_hash", K::Hash}});
        case K::OrphanList:
            return wrongRecords(v, 0,
                                {{"copy", K::Count}, {"display_name", K::DisplayName}, {"size_bytes", K::Count},
                                 {"objects", K::Count}, {"generations", K::Count}, {"owner_node_id", K::NodeId},
                                 {"claimable", K::Flag}},
                                {{"kit_claimable", K::Flag}, {"holder_key_fingerprint", K::Fingerprint},
                                 {"discard_at", K::Count}});
        case K::TokenList:
            if (!v.is_array() || v.empty() || v.size() > kMaxClaimTokens)
                return fmt::format("must be an array of 1 to {} tokens", kMaxClaimTokens);
            for (const auto& t : v)
                if (wrongKind(K::Hash, t)) return "must hold tokens (64 lower-case hex digits)";
            return std::nullopt;
        case K::ClaimEnvelopeList:
            if (!v.is_array() || v.size() > kMaxClaimEnvelopes)
                return fmt::format("must be an array of at most {} envelopes", kMaxClaimEnvelopes);
            for (const auto& e : v)
                if (!e.is_string() || e.get_ref<const std::string&>().size() != kClaimEnvelopeHexSize ||
                    !std::ranges::all_of(e.get_ref<const std::string&>(), [](const unsigned char c) { return isHexLower(c); }))
                    return fmt::format("must hold envelopes ({} lower-case hex digits)", kClaimEnvelopeHexSize);
            return std::nullopt;
        case K::Flag:
            if (!v.is_boolean()) return "must be a boolean";
            return std::nullopt;
        case K::Count:
            if (!v.is_number_unsigned() && !(v.is_number_integer() && v.get<int64_t>() >= 0))
                return "must be a non-negative integer";
            if (v.get<uint64_t>() > (uint64_t{1} << 62)) return "is too large";
            return std::nullopt;
        case K::Retention: {
            if (!v.is_number_unsigned() && !(v.is_number_integer() && v.get<int64_t>() >= 0))
                return "must be a positive integer";
            const auto n = v.get<uint64_t>();
            if (n < 1 || n > kMaxRetention) return fmt::format("must be 1 to {}", kMaxRetention);
            return std::nullopt;
        }
        case K::Days:
            if (!v.is_number_unsigned() && !(v.is_number_integer() && v.get<int64_t>() >= 0))
                return "must be a non-negative integer";
            if (v.get<uint64_t>() > kMaxRetainDays) return fmt::format("must be 0 to {} days", kMaxRetainDays);
            return std::nullopt;
        default: break;
    }
    if (!v.is_string()) return "must be a string";
    const auto& s = v.get_ref<const std::string&>();
    switch (kind) {
        case K::LinkUid: {
            const bool shape = s.size() == 36 && std::ranges::all_of(s, [i = 0](const unsigned char c) mutable {
                                   const auto at = i++;
                                   if (at == 8 || at == 13 || at == 18 || at == 23) return c == '-';
                                   return isHexLower(c);
                               });
            if (!shape) return "must be a lower-case UUID";
            return std::nullopt;
        }
        case K::VaultUid:
        case K::ObjectId:
            if (s.size() != 26 || !vl::keykit::fromBase32(s)) return "must be a uid (26 base32 symbols)";
            return std::nullopt;
        case K::DisplayName:
            if (s.empty() || s.size() > kMaxDisplayName) return fmt::format("must be 1 to {} bytes", kMaxDisplayName);
            if (std::ranges::any_of(s, [](const unsigned char c) { return c < 0x20 || c == 0x7f; }))
                return "must not hold control characters";
            return std::nullopt;
        case K::Fingerprint:
        case K::Hash:
            if (s.size() != 64 || !std::ranges::all_of(s, [](const unsigned char c) { return isHexLower(c); }))
                return "must be 64 lower-case hex digits";
            return std::nullopt;
        case K::NodeId:
            if (s.empty() || s.size() > 64 ||
                !std::ranges::all_of(s, [](const unsigned char c) { return c > 0x20 && c < 0x7f; }))
                return "must be 1 to 64 printable ASCII characters without spaces";
            return std::nullopt;
        case K::Code:
            if (s.empty() || s.size() > 48 || !std::ranges::all_of(s, [](const unsigned char c) { return isCodeChar(c); }))
                return "must be 1 to 48 of a-z, 0-9, '_' and '.'";
            return std::nullopt;
        default: return "has an unknown kind";
    }
}

// The first problem with `payload` against `members`, or nullopt.
std::optional<std::string> problem(const std::string_view command, const std::vector<Member>& members,
                                   const json& payload) {
    if (!payload.is_object()) return fmt::format("{}: the payload must be an object", command);
    for (const auto& [key, value] : payload.items()) {
        const auto it = std::ranges::find_if(members, [&](const Member& m) { return m.name == key; });
        if (it == members.end()) return fmt::format("{}: '{}' is not a member of this message", command, key);
        if (const auto why = wrongKind(it->kind, value)) return fmt::format("{}: {} {}", command, key, *why);
    }
    for (const auto& m : members)
        if (m.required && !payload.contains(std::string(m.name)))
            return fmt::format("{}: {} is required", command, m.name);
    return std::nullopt;
}

std::mutex& seamMutex() {
    static std::mutex m;
    return m;
}
Transport& testTransport() {
    static Transport t;
    return t;
}
Capture& capture() {
    static Capture c;
    return c;
}

void captured(const Direction d, const std::string_view command, const json& payload) {
    Capture c;
    {
        std::scoped_lock lock(seamMutex());
        c = capture();
    }
    if (c) c(d, command, payload);
}

Transport linkTransport() {
    Transport t;
    t.request = [](const uint32_t peerId, const std::string& command, const json& payload,
                   const std::chrono::milliseconds timeout) -> std::optional<json> {
        const auto links = vh::peer::linkService();
        if (!links) return std::nullopt;
        return links->requestFrame(peerId, command, payload, timeout);
    };
    t.upSince = [](const uint32_t peerId) -> std::optional<std::time_t> {
        const auto links = vh::peer::linkService();
        if (!links) return std::nullopt;
        const auto h = links->health(peerId);
        if (!h.connected) return std::nullopt;
        return h.since.value_or(1);
    };
    t.supports = [](const uint32_t peerId, const std::string_view feature) {
        const auto links = vh::peer::linkService();
        if (!links) return false;
        const auto h = links->health(peerId);
        return h.connected && std::ranges::find(h.features, feature) != h.features.end();
    };
    return t;
}

}

const std::vector<Member>* allowlist(const std::string_view command) {
    using namespace opaque_wire_detail;
    if (command == kOffer) return &offerMembers();
    if (command == kAnswer) return &answerMembers();
    if (command == kCancel) return &cancelMembers();
    if (command == kObjects) return &objectsMembers();
    if (command == kGenerations) return &generationsMembers();
    if (command == kDelete) return &deleteMembers();
    if (command == kRetention) return &retentionMembers();
    if (command == kEnd) return &endMembers();
    if (command == kRemoved) return &removedMembers();
    if (command == kVerifier) return &verifierMembers();
    if (command == kOrphans) return &orphansMembers();
    if (command == kClaim) return &claimMembers();
    if (command == kClaimEnd) return &claimEndMembers();
    if (command == kClaimEnvelopes) return &claimEnvelopesMembers();
    if (command == kRebind) return &rebindMembers();
    if (command == kRebindState) return &rebindStateMembers();
    return nullptr;
}

const std::vector<Member>* replyAllowlist(const std::string_view command) {
    using namespace opaque_wire_detail;
    if (command == kOffer) return &offerReply();
    if (command == kAnswer) return &answerReply();
    if (command == kCancel) return &cancelReply();
    if (command == kObjects) return &objectsReply();
    if (command == kGenerations) return &generationsReply();
    if (command == kDelete) return &deleteReply();
    if (command == kRetention) return &retentionReply();
    if (command == kEnd) return &endReply();
    if (command == kRemoved) return &removedReply();
    if (command == kVerifier) return &verifierReply();
    if (command == kOrphans) return &orphansReply();
    if (command == kClaim) return &claimReply();
    if (command == kClaimEnd) return &claimEndReply();
    if (command == kClaimEnvelopes) return &claimEnvelopesReply();
    if (command == kRebind) return &rebindReply();
    if (command == kRebindState) return &rebindStateReply();
    return nullptr;
}

const std::vector<std::string_view>& commands() {
    static const std::vector<std::string_view> all{kOffer,     kAnswer,  kCancel, kObjects, kGenerations, kDelete,
                                                   kRetention, kEnd,     kRemoved, kVerifier, kOrphans,  kClaim,
                                                   kClaimEnd, kClaimEnvelopes, kRebind, kRebindState};
    return all;
}

json build(const std::string_view command, const json& members) {
    const auto* list = allowlist(command);
    if (!list) throw std::logic_error(fmt::format("{} is not an opaque link message", command));
    if (const auto why = opaque_wire_detail::problem(command, *list, members)) throw std::logic_error(*why);
    return members;
}

const json& parse(const std::string_view command, const json& payload) {
    const auto* list = allowlist(command);
    if (!list) throw ops::Invalid(fmt::format("{} is not an opaque link message", command));
    if (const auto why = opaque_wire_detail::problem(command, *list, payload)) throw ops::Invalid(*why);
    opaque_wire_detail::captured(Direction::Received, command, payload);
    return payload;
}

const json& parseReply(const std::string_view command, const json& data) {
    const auto* list = replyAllowlist(command);
    if (!list) throw ops::Invalid(fmt::format("{} is not an opaque link message", command));
    if (const auto why = opaque_wire_detail::problem(command, *list, data)) throw ops::Invalid("the answer to " + *why);
    return data;
}

json reply(const std::string_view command, const json& members) {
    const auto* list = replyAllowlist(command);
    if (!list) throw std::logic_error(fmt::format("{} is not an opaque link message", command));
    if (const auto why = opaque_wire_detail::problem(command, *list, members))
        throw std::logic_error("the answer to " + *why);
    opaque_wire_detail::captured(Direction::Replied, command, members);
    return members;
}

void setTransportForTesting(Transport t) {
    std::scoped_lock lock(opaque_wire_detail::seamMutex());
    opaque_wire_detail::testTransport() = std::move(t);
}

Transport transport() {
    {
        std::scoped_lock lock(opaque_wire_detail::seamMutex());
        if (opaque_wire_detail::testTransport().request) return opaque_wire_detail::testTransport();
    }
    return opaque_wire_detail::linkTransport();
}

std::optional<json> request(const uint32_t peerId, const std::string_view command, const json& payload,
                            const std::chrono::milliseconds timeout) {
    const auto checked = build(command, payload);
    const auto t = transport();
    if (!t.request) return std::nullopt;
    opaque_wire_detail::captured(Direction::Sent, command, checked);
    return t.request(peerId, std::string(command), checked, timeout);
}

void setCaptureForTesting(Capture c) {
    std::scoped_lock lock(opaque_wire_detail::seamMutex());
    opaque_wire_detail::capture() = std::move(c);
}

}
