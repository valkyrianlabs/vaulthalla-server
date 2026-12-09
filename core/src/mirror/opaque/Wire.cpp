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
                                       {"boundary", K::Code}};
    return m;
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

bool isCodeChar(const unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.'; }
bool isHexLower(const unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

// Why `v` is not a `kind`, or nullopt when it is one.
std::optional<std::string> wrongKind(const Kind kind, const json& v) {
    switch (kind) {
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
            if (s.size() != 26 || !vl::keykit::fromBase32(s)) return "must be a uid (26 base32 symbols)";
            return std::nullopt;
        case K::DisplayName:
            if (s.empty() || s.size() > kMaxDisplayName) return fmt::format("must be 1 to {} bytes", kMaxDisplayName);
            if (std::ranges::any_of(s, [](const unsigned char c) { return c < 0x20 || c == 0x7f; }))
                return "must not hold control characters";
            return std::nullopt;
        case K::Fingerprint:
            if (s.size() != 64 || !std::ranges::all_of(s, [](const unsigned char c) { return isHexLower(c); }))
                return "must be 64 lower-case hex digits";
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
    return nullptr;
}

const std::vector<Member>* replyAllowlist(const std::string_view command) {
    using namespace opaque_wire_detail;
    if (command == kOffer) return &offerReply();
    if (command == kAnswer) return &answerReply();
    if (command == kCancel) return &cancelReply();
    return nullptr;
}

const std::vector<std::string_view>& commands() {
    static const std::vector<std::string_view> all{kOffer, kAnswer, kCancel};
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
