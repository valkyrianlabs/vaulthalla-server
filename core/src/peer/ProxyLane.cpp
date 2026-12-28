#include "peer/ProxyLane.hpp"

#include <nlohmann/json.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <limits>

namespace vh::peer::proxy_lane {

namespace lane_detail {

constexpr std::size_t kRequestBytes = 16;

[[nodiscard]] bool among(const char c, const std::string_view extra) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || extra.contains(c);
}

[[nodiscard]] bool isEtag(const std::string& text) {
    return text.size() >= 3 && text.size() <= 130 && text.front() == '"' && text.back() == '"' &&
           std::all_of(text.begin() + 1, text.end() - 1, [](const char c) { return among(c, "-_."); });
}

[[nodiscard]] bool isContentType(const std::string& text) {
    const auto slash = text.find('/');
    return text.size() <= 127 && slash != std::string::npos && slash > 0 && slash + 1 < text.size() &&
           text.find('/', slash + 1) == std::string::npos &&
           std::ranges::all_of(text, [](const char c) { return among(c, "/.+-"); });
}

// UTF-8 of at most 1024 bytes, one line, no path.
[[nodiscard]] bool isFilename(const std::string& text) {
    if (text.empty() || text.size() > 1024 || text == "." || text == "..") return false;
    if (std::ranges::any_of(text, [](const char c) {
            const auto byte = static_cast<unsigned char>(c);
            return byte < 0x20 || byte == 0x7f || c == '/' || c == '\\';
        }))
        return false;
    try {
        (void)nlohmann::json(text).dump();  // strict: throws on what isn't UTF-8
        return true;
    } catch (const nlohmann::json::exception&) {
        return false;
    }
}

[[nodiscard]] std::optional<uint64_t> number(const nlohmann::json& j, const char* field) {
    const auto it = j.find(field);
    if (it == j.end() || !it->is_number_unsigned()) return std::nullopt;
    const auto value = it->get<uint64_t>();
    return value <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) ? std::make_optional(value) : std::nullopt;
}

[[nodiscard]] std::string text(const nlohmann::json& j, const char* field) {
    const auto it = j.find(field);
    return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

}

std::string newRequest() {
    std::array<unsigned char, lane_detail::kRequestBytes> raw{};
    randombytes_buf(raw.data(), raw.size());
    std::string out(raw.size() * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), raw.data(), raw.size());
    out.pop_back();
    return out;
}

std::string target(const std::string_view request) { return std::string(kPrefix) + std::string(request); }

std::optional<std::string> parseTarget(const std::string_view target) {
    if (!target.starts_with(kPrefix)) return std::nullopt;
    const auto request = target.substr(kPrefix.size());
    if (request.size() != lane_detail::kRequestBytes * 2 ||
        !std::ranges::all_of(request, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
        return std::nullopt;
    return std::string(request);
}

nlohmann::json toJson(const Head& head) {
    nlohmann::json out{{"status", head.status}};
    if (head.delivers() || head.status == 304) out["etag"] = head.etag;
    if (head.delivers() || head.status == 416) out["size"] = head.size;
    if (head.delivers()) {
        out["filename"] = head.filename;
        out["content_type"] = head.content_type;
        out["first"] = head.first;
        out["length"] = head.length;
        if (head.shown) out["shown"] = true;
        if (head.pages) out["pages"] = head.pages;
    }
    return out;
}

std::optional<Head> headFrom(const nlohmann::json& j) {
    if (!j.is_object()) return std::nullopt;
    const auto status = lane_detail::number(j, "status");
    constexpr std::array<uint64_t, 10> known{200, 206, 303, 304, 404, 409, 412, 416, 429, 503};
    if (!status || std::ranges::find(known, *status) == known.end()) return std::nullopt;
    Head head{.status = static_cast<unsigned>(*status)};
    if (head.delivers() || head.status == 304) {
        head.etag = lane_detail::text(j, "etag");
        if (!lane_detail::isEtag(head.etag)) return std::nullopt;
    }
    if (head.delivers() || head.status == 416) {
        const auto size = lane_detail::number(j, "size");
        if (!size) return std::nullopt;
        head.size = *size;
    }
    if (!head.delivers()) return head;

    head.filename = lane_detail::text(j, "filename");
    head.content_type = lane_detail::text(j, "content_type");
    const auto first = lane_detail::number(j, "first");
    const auto length = lane_detail::number(j, "length");
    if (!lane_detail::isFilename(head.filename) || !lane_detail::isContentType(head.content_type) || !first || !length)
        return std::nullopt;
    head.first = *first;
    head.length = *length;
    const auto shown = j.find("shown");
    head.shown = shown != j.end() && shown->is_boolean() && shown->get<bool>();
    head.pages = static_cast<uint32_t>(std::min<uint64_t>(lane_detail::number(j, "pages").value_or(0), 1'000'000));
    const bool whole = head.first == 0 && head.length == head.size;
    const bool within = head.length > 0 && head.first < head.size && head.length <= head.size - head.first;
    return (head.status == 200 ? whole : within) ? std::make_optional(head) : std::nullopt;
}

bool isLinkId(const std::string_view text) {
    if (text.size() != 36) return false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? text[i] != '-' : !((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f'))) return false;
    }
    return true;
}

nlohmann::json toJson(const LinkInfo& link) {
    nlohmann::json out{{"id", link.id}, {"kind", link.kind}, {"address", link.address}, {"expires_at", nullptr}};
    if (link.expires_at) out["expires_at"] = static_cast<int64_t>(*link.expires_at);
    if (!link.name.empty()) out["name"] = link.name;
    return out;
}

std::optional<LinkInfo> linkFrom(const nlohmann::json& j) {
    if (!j.is_object()) return std::nullopt;
    LinkInfo link{.id = lane_detail::text(j, "id"), .kind = lane_detail::text(j, "kind"), .name = lane_detail::text(j, "name")};
    constexpr std::array<std::string_view, 4> kinds{"download", "upload", "access", "package"};
    if (!isLinkId(link.id) || std::ranges::find(kinds, link.kind) == kinds.end()) return std::nullopt;
    // It is shown to somebody: one line, and not a long one.
    if (link.name.size() > 1024 || std::ranges::any_of(link.name, [](const char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }))
        link.name.clear();
    if (const auto it = j.find("address"); it != j.end() && it->is_string()) link.address = publicAddress(it->get_ref<const std::string&>());
    if (const auto it = j.find("expires_at"); it != j.end() && it->is_number_integer() && it->get<int64_t>() > 0)
        link.expires_at = static_cast<std::time_t>(std::min<int64_t>(it->get<int64_t>(), 253'402'300'799));  // the last second of 9999
    return link;
}

std::optional<Ask> askOf(const std::string_view method, const std::string_view path) {
    const bool get = method == "GET", head = method == "HEAD", post = method == "POST";
    if (path == "/download" || path == "/download/content") return get || head ? std::make_optional(Ask::Bytes) : std::nullopt;
    if (path == "/preview/derived") return get ? std::make_optional(Ask::Bytes) : std::nullopt;
    if (path == "/preview" || path == kList || path == kMetadata) return get ? std::make_optional(Ask::Little) : std::nullopt;
    if (path == "/preview/batch") return post ? std::make_optional(Ask::Little) : std::nullopt;
    constexpr std::string_view uploads = "/upload/sessions";
    if (!path.starts_with(uploads)) return std::nullopt;
    if (path == uploads) return post ? std::make_optional(Ask::Little) : std::nullopt;
    // /upload/sessions/<id>[/finish | /files/<file>]
    std::array<std::string_view, 4> parts{};
    std::size_t n = 0;
    for (auto rest = path.substr(uploads.size()); !rest.empty();) {
        if (n == parts.size() || rest.front() != '/') return std::nullopt;
        rest.remove_prefix(1);
        const auto part = rest.substr(0, rest.find('/'));
        if (part.empty() || part.size() > 128 || !std::ranges::all_of(part, [](const char c) { return lane_detail::among(c, "-_."); }))
            return std::nullopt;
        parts[n++] = part;
        rest.remove_prefix(part.size());
    }
    if (n == 1) return get || method == "DELETE" ? std::make_optional(Ask::Little) : std::nullopt;
    if (n == 2 && parts[1] == "finish") return post ? std::make_optional(Ask::Little) : std::nullopt;
    if (n == 3 && parts[1] == "files") return method == "PUT" ? std::make_optional(Ask::Part) : std::nullopt;
    return std::nullopt;
}

bool passesOn(const std::string_view param) {
    constexpr std::array<std::string_view, 8> known{"entry", "path", "size", "page", "kind", "variant", "disposition", "offset"};
    return std::ranges::find(known, param) != known.end();
}

std::optional<std::string> publicAddress(const std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char c : text) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    while (!out.empty() && std::isspace(static_cast<unsigned char>(out.front()))) out.erase(out.begin());
    while (!out.empty() && std::isspace(static_cast<unsigned char>(out.back()))) out.pop_back();
    if (out.ends_with('/')) out.pop_back();
    constexpr std::string_view scheme = "https://";
    if (!out.starts_with(scheme) || out.size() > 200) return std::nullopt;
    auto host = std::string_view(out).substr(scheme.size());
    if (const auto colon = host.rfind(':'); colon != std::string_view::npos) {
        const auto port = host.substr(colon + 1);
        uint32_t value = 0;
        const auto [end, ec] = std::from_chars(port.data(), port.data() + port.size(), value);
        if (port.empty() || port.front() == '0' || ec != std::errc{} || end != port.data() + port.size() || value > 65535)
            return std::nullopt;
        host = host.substr(0, colon);
    }
    // Labels of letters, digits and hyphens: a name as a certificate has it (an international one in its xn-- form).
    if (host.empty() || host.front() == '.' || host.back() == '.' || host.contains("..") ||
        !std::ranges::all_of(host, [](const char c) { return lane_detail::among(c, "-."); }))
        return std::nullopt;
    return out;
}

}
