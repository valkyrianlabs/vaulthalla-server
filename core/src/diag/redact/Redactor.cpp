#include "diag/redact/Redactor.hpp"

#include "diag/Catalog.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <functional>
#include <optional>

namespace vh::diag::redact {

namespace {

constexpr std::array<std::string_view, kKinds> kKindWords{"vault", "bucket", "account", "host", "address", "email", "path", "file", "name", "id"};

constexpr std::string_view kSecret = "[removed: secret]";
constexpr std::string_view kSignedLink = "[removed: signed link]";
constexpr std::string_view kKeyBlock = "[removed: key or certificate]";
constexpr std::string_view kEncodedText = "[removed: encoded text]";

bool isAlnum(const char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0; }
bool isAlpha(const char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; }
bool isDigit(const char c) { return c >= '0' && c <= '9'; }
bool isHex(const char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; }
bool isSpace(const char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; }
bool isWordByte(const char c) { return isAlnum(c) || static_cast<unsigned char>(c) >= 0x80; }

std::string lowered(const std::string_view s) {
    std::string out(s);
    std::ranges::transform(out, out.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

template <std::size_t N>
bool oneOf(const std::string_view word, const std::array<std::string_view, N>& words) {
    return std::ranges::find(words, word) != words.end();
}

int hexValue(const char c) { return isDigit(c) ? c - '0' : std::tolower(static_cast<unsigned char>(c)) - 'a' + 10; }

// Undoes percent-encoding, also where it was done twice. What it can't decode stays.
std::string percentDecoded(std::string s) {
    for (int pass = 0; pass < 4; ++pass) {
        std::string out;
        out.reserve(s.size());
        for (std::size_t i = 0; i < s.size(); ++i) {
            if (s[i] != '%' || i + 2 >= s.size() || !isHex(s[i + 1]) || !isHex(s[i + 2])) {
                out.push_back(s[i]);
                continue;
            }
            out.push_back(static_cast<char>(hexValue(s[i + 1]) * 16 + hexValue(s[i + 2])));
            i += 2;
        }
        if (out == s) break;
        s = std::move(out);
    }
    return s;
}

// The length of the UTF-8 character at `i`, 0 when there is none.
std::size_t utf8At(const std::string_view s, const std::size_t i) {
    const auto c = static_cast<unsigned char>(s[i]);
    const std::size_t n = c < 0x80 ? 1 : c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
    if (n == 0 || i + n > s.size()) return 0;
    for (std::size_t k = 1; k < n; ++k)
        if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) return 0;
    const auto second = n > 1 ? static_cast<unsigned char>(s[i + 1]) : 0;
    if ((c == 0xE0 && second < 0xA0) || (c == 0xED && second >= 0xA0) || (c == 0xF0 && second < 0x90) || (c == 0xF4 && second >= 0x90)) return 0;
    return n;
}

// Valid UTF-8 without control characters other than line breaks: a log line must not drive a terminal.
std::string cleaned(const std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size();) {
        const auto n = utf8At(s, i);
        const auto c = static_cast<unsigned char>(s[i]);
        if (n == 0) out += "\xEF\xBF\xBD";
        else if (n == 1 && (c < 0x20 || c == 0x7F)) out.push_back(c == '\n' ? '\n' : ' ');
        else if (n != 2 || c != 0xC2 || static_cast<unsigned char>(s[i + 1]) >= 0xA0) out.append(s.substr(i, n));
        i += std::max<std::size_t>(n, 1);
    }
    return out;
}

bool isText(const std::string_view bytes) {
    for (std::size_t i = 0; i < bytes.size();) {
        const auto n = utf8At(bytes, i);
        const auto c = static_cast<unsigned char>(bytes[i]);
        if (n == 0 || (n == 1 && (c == 0x7F || (c < 0x20 && c != '\n' && c != '\r' && c != '\t')))) return false;
        i += n;
    }
    return !bytes.empty();
}

int base64Value(const char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (isDigit(c)) return c - '0' + 52;
    return c == '+' || c == '-' ? 62 : c == '/' || c == '_' ? 63 : -1;
}
bool isBase64(const char c) { return base64Value(c) >= 0; }

std::optional<std::string> base64Decoded(const std::string_view run) {
    if (run.size() % 4 == 1) return std::nullopt;
    std::string out;
    std::uint32_t bits = 0;
    int have = 0;
    for (const char c : run) {
        bits = bits << 6 | static_cast<std::uint32_t>(base64Value(c));
        if ((have += 6) >= 8) {
            have -= 8;
            out.push_back(static_cast<char>(bits >> have & 0xFF));
        }
    }
    return out;
}

// Without padding, in the alphabet of URLs or the other one.
std::string base64Of(const std::string_view bytes, const bool url) {
    static constexpr std::string_view kDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::string out;
    std::uint32_t bits = 0;
    int have = 0;
    const auto put = [&](const std::uint32_t v) { out.push_back(v < 62 ? kDigits[v] : v == 62 ? (url ? '-' : '+') : (url ? '_' : '/')); };
    for (const char c : bytes) {
        bits = bits << 8 | static_cast<unsigned char>(c);
        for (have += 8; have >= 6; have -= 6) put(bits >> (have - 6) & 63);
    }
    if (have > 0) put(bits << (6 - have) & 63);
    return out;
}

bool isUuid(const std::string_view s) {
    if (s.size() != 36) return false;
    for (std::size_t i = 0; i < s.size(); ++i)
        if (const bool dash = i == 8 || i == 13 || i == 18 || i == 23; dash ? s[i] != '-' : !isHex(s[i])) return false;
    return true;
}

// Names of fields whose value is a secret. Not "code": a provider's answer has one.
bool namesSecret(const std::string& word) {
    static constexpr std::array<std::string_view, 26> kParts{
        "password", "passwd", "passphrase", "passcode", "secret", "token", "apikey", "api_key", "api-key", "access_key", "access-key",
        "accesskey", "private_key", "private-key", "privatekey", "credential", "signature", "authorization", "cookie", "otpauth",
        "recovery_code", "assertion", "attestation", "client_data", "authenticator_data", "user_handle"};
    static constexpr std::array<std::string_view, 12> kWords{"key", "pwd", "otp", "totp", "pin", "jwt", "pepper", "salt", "seed", "nonce", "sig", "auth"};
    return std::ranges::any_of(kParts, [&](const auto part) { return word.find(part) != std::string::npos; }) || oneOf(word, kWords) ||
           word.ends_with("_key") || word.ends_with("-key");
}
// Those a person types: with anything in them, blanks and commas too.
bool namesPassword(const std::string& word) {
    static constexpr std::array<std::string_view, 7> kParts{"password", "passwd", "passphrase", "passcode", "secret", "pwd", "pass"};
    return std::ranges::any_of(kParts, [&](const auto part) { return word.ends_with(part); });
}

// Fields that hold a name, and the words that stand before one.
std::optional<Kind> namesKind(const std::string& word) {
    static const std::map<std::string, Kind, std::less<>> kinds{
        {"vault", Kind::Vault}, {"vault_name", Kind::Vault}, {"bucket", Kind::Bucket}, {"bucket_name", Kind::Bucket},
        {"user", Kind::Account}, {"username", Kind::Account}, {"user_name", Kind::Account}, {"account", Kind::Account}, {"owner", Kind::Account},
        {"actor", Kind::Account}, {"host", Kind::Host}, {"hostname", Kind::Host}, {"peer", Kind::Host}, {"server", Kind::Host},
        {"endpoint", Kind::Host}, {"device", Kind::Name}, {"group", Kind::Name}, {"name", Kind::Name}, {"label", Kind::Name},
        {"title", Kind::Name}, {"filename", Kind::File}, {"file", Kind::File}, {"path", Kind::Path}, {"prefix", Kind::Path}, {"object", Kind::Path}};
    const auto it = kinds.find(word);
    return it == kinds.end() ? std::nullopt : std::optional(it->second);
}

// What may follow "user" or "bucket" in a sentence without being its name.
bool isOrdinary(const std::string& word) {
    static const std::set<std::string, std::less<>> words{
        "a", "about", "access", "account", "accounts", "after", "again", "already", "an", "and", "answer", "answered", "are", "as", "at", "attach",
        "be", "because", "before", "behind", "being", "but", "by", "can", "cannot", "changed", "changes", "check", "closed", "could",
        "created", "creation", "credentials", "data", "deleted", "deletion", "denied", "did", "disabled", "does",
        "enabled", "error", "exists", "failed", "failure", "for", "from", "gone", "had", "has", "have", "holds", "id", "ids", "in", "info", "into", "is",
        "aren", "couldn", "didn", "doesn", "hadn", "hasn", "haven", "isn", "wasn", "weren", "won", "wouldn",   // "'t"
        "it", "its", "key", "keys", "knew", "knows", "left", "limit", "listing", "lookup", "may", "missing", "mounted", "must", "name", "names", "needs", "no",
        "not", "now", "of", "on", "or", "permission", "permissions", "policy", "probe", "quota", "reached", "refused", "remains", "removed",
        "request", "requests", "role", "roles", "s", "session", "sessions", "settings", "size", "state", "stats", "sync", "than", "that", "the",
        "their", "this", "to", "too", "under", "unknown", "until", "updated", "was", "were", "when", "where", "which", "while", "will",
        "with", "without", "would", "yet"};
    return words.contains(word);
}

// Keys of the JSON Vaulthalla logs, in quotes.
bool isJsonKey(const std::string& word) {
    static const std::set<std::string, std::less<>> words{"action", "at", "cause", "code", "command", "count", "data", "details", "effect",
        "enabled", "error", "event", "id", "kind", "level", "message", "operation", "outcome", "payload", "provider", "reason", "remote_id",
        "request", "response", "scope", "severity", "size", "stage", "state", "status", "type", "user_id", "vault_id", "version"};
    return words.contains(word) || namesKind(word).has_value() || namesSecret(word);
}

bool isSlashWord(const std::string& word) {
    static constexpr std::array<std::string_view, 27> kWords{
        "http/1.0", "http/1.1", "http/2", "http/2.0", "http/3", "and/or", "n/a", "read/write", "i/o", "b/s", "kb/s", "mb/s", "gb/s", "kib/s", "mib/s",
        "gib/s", "tls/ssl", "ssl/tls", "tcp/ip", "application/json", "application/octet-stream", "application/xml", "text/plain", "text/html",
        "text/xml", "multipart/form-data", "r2/s3"};
    if (oneOf(word, kWords)) return true;
    return std::ranges::all_of(word, [](const char c) { return isDigit(c) || c == '.' || c == '/'; });   // 3/5
}

// Top-level domains that are more likely the end of a host's name than a file's extension.
bool isDomainEnd(const std::string& label) {
    static const std::set<std::string, std::less<>> ends{
        "ai", "app", "arpa", "at", "be", "biz", "ca", "ch", "cloud", "cn", "co", "com", "corp", "cz", "de", "dev", "dk", "edu", "es", "eu", "example",
        "fi", "fr", "gov", "home", "host", "ie", "in", "info", "int", "internal", "invalid", "io", "it", "jp", "kr", "lan", "local", "localdomain",
        "localhost", "me", "net", "network", "nl", "no", "nz", "online", "org", "pl", "pt", "ru", "se", "site", "store", "tech", "test", "tv", "uk", "us",
        "xyz"};
    return ends.contains(label);
}

bool isLoopback(const std::string& host) { return host == "localhost" || host == "::1" || host == "::" || host == "0.0.0.0" || host.starts_with("127."); }

bool isAddress(const std::string& s) {
    unsigned char buffer[sizeof(in6_addr)];
    return inet_pton(AF_INET, s.c_str(), buffer) == 1 || inet_pton(AF_INET6, s.c_str(), buffer) == 1;
}

// Where a clause ends at `i`: a name that isn't in quotes can't be told from the words after it, so it is taken to end here.
bool endsClause(const std::string_view s, const std::size_t i) {
    const auto at = [&](const std::size_t k) { return k < s.size() ? s[k] : '\n'; };
    const char c = s[i];
    if (c == '\n' || c == ')' || c == '|' || c == '<' || c == '>' || c == '{' || c == '}') return true;
    if (c == ':' || c == ',' || c == ';') return isSpace(at(i + 1));
    if (c == '"' || c == '\'' || c == '`') return !isWordByte(at(i + 1));
    if (c == ' ') return at(i + 1) == '(' || at(i + 1) == '[' || s.substr(i).starts_with(" -> ");
    return false;
}

std::size_t clauseEnd(const std::string_view s, std::size_t i) {
    while (i < s.size() && !endsClause(s, i)) ++i;
    return i;
}

std::size_t clauseStart(const std::string_view s, std::size_t i) {
    while (i > 0) {
        const char c = s[i - 1];
        if (c == '(' || c == '[' || c == ']' || c == '=' || (c != ' ' && endsClause(s, i - 1)) ||
            (c == ' ' && i >= 4 && s.substr(i - 4, 4) == " -> "))
            break;
        --i;
    }
    while (i < s.size() && s[i] == ' ') ++i;
    return i;
}

constexpr std::size_t kLongWord = 64;   // longer than any word with a slash that is no path

std::pair<std::size_t, std::size_t> wordAround(const std::string_view s, const std::size_t i) {
    const auto inside = [](const char c) { return !isSpace(c) && std::string_view{"()[]{}<>\"'`,;=|"}.find(c) == std::string_view::npos; };
    auto a = i, b = i;
    while (a > 0 && i - a < kLongWord && inside(s[a - 1])) --a;
    while (b < s.size() && b - i < kLongWord && inside(s[b])) ++b;
    while (b > i && (s[b - 1] == '.' || s[b - 1] == ':')) --b;
    return {a, b};
}

// A slash that separates the parts of a path: "/srv/x", "photos/a.jpg", not "3/5" or "HTTP/1.1".
bool isPathSlash(const std::string_view s, const std::size_t i) {
    if (s[i] != '/' || i + 1 >= s.size() || isSpace(s[i + 1]) || std::string_view{"()\"'`,;"}.find(s[i + 1]) != std::string_view::npos) return false;
    const auto [a, b] = wordAround(s, i);
    return !isSlashWord(lowered(s.substr(a, b - a)));
}

// From a path's first slash to where it has surely ended: a later slash in the line may belong to the same name.
std::size_t pathEnd(const std::string_view s, const std::size_t from) {
    auto end = clauseEnd(s, from);
    for (auto i = std::max<std::size_t>(end, 1); i < s.size() && s[i] != '\n'; ++i)
        if (!isSpace(s[i - 1]) && std::string_view{"([{<>\"`=:,;|"}.find(s[i - 1]) == std::string_view::npos && isPathSlash(s, i)) i = end = clauseEnd(s, i);
    while (end > from && s[end - 1] == ' ') --end;
    return end;
}

// The same path with and without the words after it ("/a/b failed") is one path to the reader.
std::string_view pathKey(const std::string_view path) {
    auto key = path;
    for (auto i = path.rfind('/'); i < path.size(); ++i) {
        if (path[i] != ' ') continue;
        const auto next = path.substr(i + 1, path.find(' ', i + 1) - i - 1);
        if (!isOrdinary(lowered(next))) continue;
        key = path.substr(0, i);
        break;
    }
    while (key.size() > 1 && (key.back() == '/' || key.back() == '.' || key.back() == ' ')) key.remove_suffix(1);
    return key;
}

}

std::string_view word(const Kind kind) { return kKindWords.at(static_cast<std::size_t>(kind)); }

Redactor::Redactor(Known known) : known_(std::move(known)) {
    std::erase_if(known_.names, [](const auto& n) { return n.second.empty() || n.second.find_first_not_of(" \t") == std::string::npos; });
    std::ranges::stable_sort(known_.names, [](const auto& a, const auto& b) { return a.second.size() > b.second.size(); });
    for (const auto& [kind, name] : known_.names)
        for (const bool url : {false, true}) encoded_.insert(base64Of(name, url));
    for (const auto& entry : catalog()) known_.vocabulary.emplace(entry.id);
    known_.vocabulary.insert({"config.yaml", "config.yml"});
}

std::string Redactor::token(const Kind kind, const std::string_view name) {
    auto& token = tokens_[lowered(name)];
    if (token.empty()) token = std::string(word(kind)) + "-" + std::to_string(++counts_.at(static_cast<std::size_t>(kind)));
    return token;
}

std::map<std::string, std::uint64_t> Redactor::replaced() const {
    std::map<std::string, std::uint64_t> out;
    for (std::size_t i = 0; i < kKinds; ++i)
        if (counts_[i] > 0) out.emplace(kKindWords[i], counts_[i]);
    return out;
}

// One text on its way through the rules. What a rule has settled is out of reach of the ones after it.
struct Redactor::Pass {
    struct Piece {
        std::string text;
        bool settled = false;
    };
    struct Match {
        std::size_t begin{}, end{};
        std::string instead;
    };
    using Rule = std::optional<Match> (Pass::*)(const std::string&, std::size_t);

    Redactor& r;
    std::vector<Piece> pieces;
    bool inTag = false;   // "[VaultEncryptionManager]" is long, and no key

    // `rule` finds the first match from a position on.
    void run(const Rule rule) {
        std::vector<Piece> out;
        for (auto& piece : pieces) {
            if (piece.settled) {
                out.push_back(std::move(piece));
                continue;
            }
            std::size_t from = 0;
            while (from < piece.text.size()) {
                const auto match = (this->*rule)(piece.text, from);
                if (!match || match->end <= match->begin) break;
                if (match->begin > from) out.push_back({piece.text.substr(from, match->begin - from)});
                out.push_back({match->instead, true});
                from = match->end;
            }
            if (from < piece.text.size()) out.push_back({piece.text.substr(from)});
        }
        pieces = std::move(out);
    }

    std::string removedAs(const std::string_view what) {
        ++r.removed_;
        return std::string(what);
    }

    [[nodiscard]] const std::pair<Kind, std::string>* knownName(const std::string_view name) const {
        const auto wanted = lowered(name);
        const auto it = std::ranges::find_if(r.known_.names, [&](const auto& n) { return lowered(n.second) == wanted; });
        return it == r.known_.names.end() ? nullptr : &*it;
    }
    std::string tokenOf(const Kind shape, const std::string_view name) {
        const auto* known = knownName(name);
        return r.token(known ? known->first : shape, name);
    }
    [[nodiscard]] bool isOwnWord(const std::string_view word) const { return r.known_.vocabulary.contains(lowered(word)); }

    // -----BEGIN … END-----, also one that the text cuts off at either side.
    std::optional<Match> block(const std::string& s, const std::size_t from) {
        const auto begin = s.find("-----BEGIN", from), end = s.find("-----END", from);
        if (begin == std::string::npos && end == std::string::npos) return std::nullopt;
        if (end != std::string::npos && (begin == std::string::npos || end < begin)) {
            const auto close = s.find("-----", end + 8);
            return Match{from, close == std::string::npos ? s.size() : close + 5, removedAs(kKeyBlock)};
        }
        const auto close = end == std::string::npos ? std::string::npos : s.find("-----", end + 8);
        return Match{begin, close == std::string::npos ? s.size() : close + 5, removedAs(kKeyBlock)};
    }

    std::optional<Match> link(const std::string& s, const std::size_t from) {
        auto colon = s.find("://", from);
        if (colon == std::string::npos) return std::nullopt;
        auto begin = colon;
        while (begin > from && (isAlnum(s[begin - 1]) || s[begin - 1] == '+' || s[begin - 1] == '.' || s[begin - 1] == '-')) --begin;
        const auto scheme = lowered(std::string_view(s).substr(begin, colon - begin));
        const auto start = colon + 3;
        auto end = start;
        while (end < s.size() && !isSpace(s[end]) && std::string_view{"\"'`<>"}.find(s[end]) == std::string_view::npos) ++end;
        while (end > start && std::string_view{".,;:)]}"}.find(s[end - 1]) != std::string_view::npos) --end;
        const auto slash = std::min(s.find_first_of("/?#", start), end);
        const auto query = std::min(s.find_first_of("?#", start), end);
        if (scheme == "otpauth") return Match{begin, lineEnd(s, end), removedAs(kSecret)};
        if (query < end && isSigned(lowered(std::string_view(s).substr(query, end - query)))) return Match{begin, end, removedAs(kSignedLink)};

        auto authority = s.substr(start, slash - start);
        std::string out = scheme + "://";
        if (const auto at = authority.rfind('@'); at != std::string::npos) {
            out += removedAs(kSecret) + "@";
            authority.erase(0, at + 1);
        }
        std::string port;
        if (const auto p = authority.rfind(':'); p != std::string::npos && p + 1 < authority.size() && authority.find(']', p) == std::string::npos &&
                                                 std::all_of(authority.begin() + static_cast<std::ptrdiff_t>(p) + 1, authority.end(), isDigit)) {
            port = authority.substr(p);
            authority.erase(p);
        }
        auto host = authority;
        if (host.size() > 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
        const bool bucket = scheme == "s3" || scheme == "r2" || scheme == "gs" || scheme == "b2";
        if (!host.empty()) out += isLoopback(lowered(host)) ? authority : tokenOf(bucket ? Kind::Bucket : isAddress(host) ? Kind::Address : Kind::Host, host);
        out += port;
        if (query < end) {
            if (query > slash + 1) out += "/" + tokenOf(Kind::Path, pathKey(std::string_view(s).substr(slash, query - slash)));
            return Match{begin, end, out + removedAs("?[removed]")};
        }
        if (slash + 1 < end) {   // its last name may go on after a blank
            end = std::max(end, pathEnd(s, slash));
            out += "/" + tokenOf(Kind::Path, pathKey(std::string_view(s).substr(slash, end - slash)));
        }
        return Match{begin, end, out};
    }
    static bool isSigned(const std::string& query) {
        static constexpr std::array<std::string_view, 9> kMarks{"x-amz-", "x-goog-", "signature", "sig=", "token", "awsaccesskeyid", "credential", "key=", "auth"};
        return std::ranges::any_of(kMarks, [&](const auto mark) { return query.find(mark) != std::string::npos; });
    }
    static std::size_t lineEnd(const std::string& s, const std::size_t from) { return std::min(s.find('\n', from), s.size()); }

    // "Authorization: …", "password=…", "--secret …", "Bearer …", "the password is …"
    std::optional<Match> secret(const std::string& s, const std::size_t from) {
        for (auto i = from; i < s.size(); ++i) {
            if (!isAlnum(s[i]) || (i > 0 && (isAlnum(s[i - 1]) || s[i - 1] == '_' || (i > from && s[i - 1] == '-' && i > 1 && isAlnum(s[i - 2]))))) continue;
            auto end = i;
            while (end < s.size() && (isAlnum(s[end]) || s[end] == '_' || s[end] == '-')) ++end;
            const auto name = lowered(std::string_view(s).substr(i, end - i));
            const auto restIsSecret = [&](const std::size_t value) -> std::optional<Match> {
                if (value >= lineEnd(s, value)) return std::nullopt;
                return Match{value, lineEnd(s, value), removedAs(kSecret)};
            };
            if (name.starts_with("aws4-hmac") || name == "bearer")
                if (auto match = restIsSecret(end)) return match->instead.insert(0, " "), match;
            if (name == "basic" || name == "digest" || name == "negotiate") {
                auto value = end, stop = end;
                while (value < s.size() && s[value] == ' ') ++value;
                for (stop = value; stop < s.size() && !isSpace(s[stop]); ++stop) {}
                const auto given = std::string_view(s).substr(value, stop - value);
                if (given.size() >= 6 && !std::ranges::all_of(given, [](const char c) { return c >= 'a' && c <= 'z'; }))
                    return Match{value, lineEnd(s, value), removedAs(kSecret)};
            }
            // "the first pass: …" is a sync's.
            const bool pass = (name == "pass" || name.ends_with("_pass")) && end < s.size() && s[end] == '=';
            if (!pass && !namesSecret(name)) {
                i = end;
                continue;
            }
            const bool header = name.find("authorization") != std::string::npos || name.find("cookie") != std::string::npos;
            auto value = end;
            if (value < s.size() && s[value] == '\\') ++value;
            if (value < s.size() && (s[value] == '"' || s[value] == '\'' || s[value] == ']')) ++value;
            while (value < s.size() && s[value] == ' ') ++value;
            const auto rest = std::string_view(s).substr(value);
            const bool assigned = (rest.starts_with(":") && !rest.starts_with("::")) || rest.starts_with("=");
            const bool option = i >= 1 && s[i - 1] == '-' && value > end && !rest.starts_with("-");
            const bool said = namesPassword(name) && (rest.starts_with("is ") || rest.starts_with("was "));
            if (!assigned && !option && !said) {
                i = end;
                continue;
            }
            if (assigned) value += rest.starts_with("=>") ? 2 : 1;
            else if (said) value += rest.find(' ') + 1;
            while (value < s.size() && (s[value] == ' ' || s[value] == '\\')) ++value;
            if (value >= s.size() || s[value] == '\n') {
                i = end;
                continue;
            }
            if (header) return restIsSecret(value);
            if (s[value] == '"' || s[value] == '\'') {
                const char quote = s[value];
                auto stop = value + 1;
                while (stop < s.size() && s[stop] != '\n' && !(s[stop] == quote && s[stop - 1] != '\\')) ++stop;
                if (stop > value + 1 && stop < s.size() && s[stop] == quote) return Match{value + 1, stop, removedAs(kSecret)};
                if (stop == value + 1) {   // empty
                    i = stop;
                    continue;
                }
                return restIsSecret(value);
            }
            if (namesPassword(name) && !option) return restIsSecret(value);
            auto stop = value;
            while (stop < s.size() && s[stop] != '\n' &&
                   !(option && s[stop] == ' ') && !((s[stop] == ',' || s[stop] == ';') && (stop + 1 == s.size() || isSpace(s[stop + 1]))))
                ++stop;
            return Match{value, stop, removedAs(kSecret)};
        }
        return std::nullopt;
    }

    // Runs of letters and digits that look like nothing a person wrote.
    std::optional<Match> run64(const std::string& s, const std::size_t from) {
        for (auto i = from; i < s.size(); ++i) {
            if (!isBase64(s[i]) || (i > from && isBase64(s[i - 1]))) continue;
            auto end = i;
            while (end < s.size() && isBase64(s[end])) ++end;
            const auto run = std::string_view(s).substr(i, end - i);
            auto padded = end;
            while (padded < s.size() && s[padded] == '=' && padded < end + 2) ++padded;
            // "CURL=7": padding fills a group of four, and nothing goes on after it.
            if (padded < s.size() && (isAlnum(s[padded]) || s[padded] == '=')) padded = end;
            const auto isPadded = [&](const std::size_t length) { return padded > end && (length + padded - end) % 4 == 0; };

            if (run.starts_with("eyJ")) {   // a JSON web token goes on after its dots
                auto stop = end;
                while (stop < s.size() && (isBase64(s[stop]) || s[stop] == '.')) ++stop;
                if (stop > end + 1) return Match{i, stop, removedAs(kSecret)};
            }
            if (const auto id = std::string(run.substr(0, 36)); isUuid(id) && (run.size() == 36)) return Match{i, end, r.token(Kind::Id, id)};
            if (looksSecret(run)) return Match{i, padded, removedAs(kSecret)};
            if (isEncodedText(run, isPadded(run.size()))) return Match{i, padded, removedAs(kEncodedText)};
            // "backup_cGhvdG9z_old": what joins words may be of the alphabet or not.
            for (auto part = i; part < end;) {
                const auto stop = std::min(s.find_first_of("-_+/", part), end);
                const auto piece = std::string_view(s).substr(part, stop - part);
                const bool last = stop == end;
                if (!piece.empty() && piece.size() < run.size()) {
                    if (looksSecret(piece)) return Match{part, last ? padded : stop, removedAs(kSecret)};
                    if (isEncodedText(piece, last && isPadded(piece.size()))) return Match{part, last ? padded : stop, removedAs(kEncodedText)};
                }
                part = stop + 1;
            }
            i = end;
        }
        return std::nullopt;
    }
    [[nodiscard]] bool looksSecret(const std::string_view run) const {
        if (inTag || run == "XAmzContentSHA256Mismatch") return false;   // the one code of S3 that looks like a key
        static constexpr std::array<std::string_view, 16> kStarts{"AKIA", "ASIA", "AROA", "AIDA", "AGPA", "ghp_", "gho_", "ghs_", "github_pat_", "glpat-",
                                                                  "sk-", "sk_", "rk_", "xox", "re_", "whsec_"};
        if (run.size() >= 16 && std::ranges::any_of(kStarts, [&](const auto start) { return run.starts_with(start); })) return true;
        const auto count = [&](const auto& is) { return static_cast<std::size_t>(std::ranges::count_if(run, is)); };
        if (run.size() >= 32 && count(isHex) == run.size()) return true;
        if (run.find('/') != std::string_view::npos) return false;   // the path rule takes it, secret or not
        const bool digits = count(isDigit) > 0;
        const bool upper = count([](const char c) { return c >= 'A' && c <= 'Z'; }) > 0;
        const bool lower = count([](const char c) { return c >= 'a' && c <= 'z'; }) > 0;
        if (run.size() >= 20 && digits && upper && lower) return true;
        if (run.size() >= 24 && digits && (upper || lower) && run.find_first_of("-_+") == std::string_view::npos) return true;
        return run.size() >= 32 && upper && lower;
    }
    [[nodiscard]] bool isEncodedText(const std::string_view run, const bool padded) const {
        if (r.encoded_.contains(std::string(run)) && !knownName(run)) return true;
        if (run.size() >= 12 && run.size() % 2 == 0 && std::ranges::all_of(run, isHex)) {
            std::string bytes;
            for (std::size_t i = 0; i < run.size(); i += 2) bytes.push_back(static_cast<char>(hexValue(run[i]) * 16 + hexValue(run[i + 1])));
            if (isText(bytes)) return true;
        }
        if (run.size() < 8 && !padded) return false;
        if (!padded && std::ranges::all_of(run, [](const char c) { return !isAlnum(c) || (c >= 'a' && c <= 'z') || isDigit(c); }) &&
            std::ranges::none_of(run, isDigit))
            return false;   // a word
        if (std::ranges::all_of(run, isDigit)) return false;
        const auto bytes = base64Decoded(run);
        return bytes && isText(*bytes);
    }

    // The objects of its own that Vaulthalla keeps in every bucket: the same words everywhere, and most lines about a bucket that
    // can't be reached name one. Only where they stand alone: in a longer path it is that path.
    std::optional<Match> ownObject(const std::string& s, const std::size_t from) {
        static constexpr std::array<std::string_view, 2> kOwn{".vaulthalla/index-v1.json", ".vaulthalla/root"};
        for (auto at = s.find(".vaulthalla/", from); at != std::string::npos; at = s.find(".vaulthalla/", at + 1)) {
            if (at > 0 && (isWordByte(s[at - 1]) || std::string_view{"/.-_~\\"}.find(s[at - 1]) != std::string_view::npos)) continue;
            for (const auto own : kOwn) {
                if (!std::string_view(s).substr(at).starts_with(own)) continue;
                const auto end = at + own.size();
                const auto next = end < s.size() ? s[end] : ' ';
                if (isWordByte(next) || next == '/' || next == '-' || next == '_' || (next == '.' && end + 1 < s.size() && isWordByte(s[end + 1]))) continue;
                return Match{at, end, std::string(own)};
            }
        }
        return std::nullopt;
    }

    // What stands in quotes is a name or a value, and its end is known.
    std::optional<Match> quoted(const std::string& s, const std::size_t from) {
        static constexpr std::array<std::pair<std::string_view, std::string_view>, 6> kQuotes{{
            {"'", "'"}, {"\"", "\""}, {"`", "`"}, {"\u201c", "\u201d"}, {"\u2018", "\u2019"}, {"\u00ab", "\u00bb"}}};
        for (auto i = from; i < s.size(); ++i)
            for (const auto& [open, close] : kQuotes) {
                if (!std::string_view(s).substr(i).starts_with(open) || (i > 0 && isAlnum(s[i - 1]))) continue;
                const auto begin = i + open.size();
                auto end = s.find(close, begin);
                while (end != std::string::npos && end + close.size() < s.size() && isAlnum(s[end + close.size()])) end = s.find(close, end + 1);
                const bool closed = end != std::string::npos && end <= lineEnd(s, begin);
                if (!closed) end = lineEnd(s, begin);
                while (end > begin && s[end - 1] == '\\') --end;
                const auto content = std::string_view(s).substr(begin, end - begin);
                const auto after = s.find_first_not_of("\\\" ", end);
                const bool key = after != std::string::npos && s[after] == ':' && isJsonKey(lowered(content));
                if (content.empty() || key || isOwnWord(content) || std::ranges::none_of(content, isWordByte) ||
                    std::ranges::all_of(content, [](const char c) { return isDigit(c) || c == '.' || c == ' '; })) {
                    i = closed ? end + close.size() - 1 : end;
                    break;
                }
                const auto kind = content.find('/') != std::string_view::npos ? Kind::Path
                                  : content.find('@') != std::string_view::npos ? Kind::Email : Kind::Name;
                return Match{begin, end, tokenOf(kind, kind == Kind::Path ? pathKey(content) : content)};
            }
        return std::nullopt;
    }

    std::optional<Match> path(const std::string& s, const std::size_t from) {
        // The tags log::path writes, which are already opaque and stay the same while the server runs.
        const auto tag = s.find("path#", from);
        for (auto i = from; i < s.size(); ++i) {
            if (i == tag) {
                auto end = i + 5;
                while (end < s.size() && isHex(s[end])) ++end;
                return Match{i, end, r.token(Kind::Path, s.substr(i, end - i))};
            }
            const bool home = s[i] == '~' && i + 1 < s.size() && s[i + 1] == '/';
            if (!home && !isPathSlash(s, i)) continue;
            const bool inside = i > from && !isSpace(s[i - 1]) && std::string_view{"()[]{}<>\"'`,;=|:"}.find(s[i - 1]) == std::string_view::npos;
            const auto begin = inside ? std::max(from, clauseStart(s, i)) : i;
            const auto end = pathEnd(s, i);
            if (end <= i) continue;
            return Match{begin, end, tokenOf(Kind::Path, pathKey(std::string_view(s).substr(begin, end - begin)))};
        }
        return std::nullopt;
    }

    std::optional<Match> email(const std::string& s, const std::size_t from) {
        for (auto i = s.find('@', from); i != std::string::npos; i = s.find('@', i + 1)) {
            const auto [a, b] = wordAround(s, i);
            const auto begin = std::max(a, from);
            if (begin == i || b <= i + 1) continue;
            auto start = begin;
            if (const auto colon = s.rfind(':', i); colon != std::string::npos && colon >= begin) start = colon + 1;
            if (start == i) continue;
            return Match{start, b, tokenOf(Kind::Email, std::string_view(s).substr(start, b - start))};
        }
        return std::nullopt;
    }

    std::optional<Match> known(const std::string& s, const std::size_t from) {
        const auto low = lowered(s);
        std::optional<Match> first;
        const std::string* name = nullptr;
        Kind kind{};
        for (const auto& [k, n] : r.known_.names) {
            auto wanted = lowered(n);
            auto spaced = wanted;
            std::ranges::replace(spaced, ' ', '+');   // as a form has it
            for (const auto& form : {wanted, spaced}) {
                for (auto at = low.find(form, from); at != std::string::npos; at = low.find(form, at + 1)) {
                    const auto end = at + form.size();
                    // Inside a longer word it is that word. Other scripts don't end words with a blank: there it is taken.
                    if ((isAlnum(form.front()) && at > 0 && isAlnum(s[at - 1])) || (isAlnum(form.back()) && end < s.size() && isAlnum(s[end]))) continue;
                    if (!first || at < first->begin || (at == first->begin && end > first->end)) {
                        first = Match{at, end, {}};
                        name = &n;
                        kind = k;
                    }
                    break;
                }
                if (form == spaced) break;
            }
        }
        if (first) first->instead = r.token(kind, *name);
        return first;
    }

    std::optional<Match> address(const std::string& s, const std::size_t from) {
        const auto part = [](const char c) { return isHex(c) || c == ':' || c == '.'; };
        for (auto i = from; i < s.size(); ++i) {
            if (!part(s[i]) || (i > from && (isAlnum(s[i - 1]) || s[i - 1] == '_'))) continue;
            auto end = i;
            while (end < s.size() && end - i < INET6_ADDRSTRLEN && part(s[end])) ++end;
            // "10.0.0.1:443", "fe80::1.", "::ffff:10.0.0.1": the longest start that is one.
            auto stop = end;
            while (stop > i + 1 && (!isAddress(s.substr(i, stop - i)) || (stop < s.size() && isAlnum(s[stop]) && isAlnum(s[stop - 1])))) --stop;
            if (stop <= i + 1) continue;
            const auto given = s.substr(i, stop - i);
            if (!isLoopback(given)) return Match{i, stop, tokenOf(Kind::Address, given)};
            i = stop - 1;
        }
        return std::nullopt;
    }

    // "nas.home.arpa" is a host; "scan.dcm" a file, whose name may have begun before the blank.
    std::optional<Match> dotted(const std::string& s, const std::size_t from) {
        const auto inside = [](const char c) { return isWordByte(c) || c == '-' || c == '_' || c == '.'; };
        for (auto i = from; i < s.size(); ++i) {
            if (!inside(s[i])) continue;
            const auto begin = i;
            while (i < s.size() && inside(s[i])) ++i;
            auto end = i;
            while (end > begin && (s[end - 1] == '.' || s[end - 1] == '-')) --end;
            const auto name = std::string_view(s).substr(begin, end - begin);
            const auto dot = name.rfind('.');
            if (dot == std::string_view::npos || dot == 0) continue;
            const auto last = lowered(name.substr(dot + 1));
            if (last.size() < 2 || !isWordByte(last.front()) || isDigit(last.front()) || isOwnWord(name)) continue;
            if (isDomainEnd(last) || (last.size() > 5 && name.find('_') == std::string_view::npos)) return Match{begin, end, tokenOf(Kind::Host, name)};
            const auto start = std::max(from, clauseStart(s, begin));
            return Match{start, end, tokenOf(Kind::File, std::string_view(s).substr(start, end - start))};
        }
        return std::nullopt;
    }

    // "user=bob", "bucket old-photos": names this server doesn't have any more.
    std::optional<Match> named(const std::string& s, const std::size_t from) {
        for (auto i = from; i < s.size(); ++i) {
            if (!isAlpha(s[i]) || (i > 0 && (isAlnum(s[i - 1]) || s[i - 1] == '_'))) continue;
            auto end = i;
            while (end < s.size() && (isAlnum(s[end]) || s[end] == '_')) ++end;
            const auto word = lowered(std::string_view(s).substr(i, end - i));
            const auto kind = namesKind(word);
            i = end;
            if (!kind || end >= s.size()) continue;
            const bool assigned = s[end] == '=';
            // "the server started": only these stand before a name.
            if (!assigned && (s[end] != ' ' || (word != "user" && word != "account" && word != "owner" && word != "bucket" && word != "vault"))) continue;
            const auto begin = end + 1;
            auto stop = begin;
            while (stop < s.size() && !isSpace(s[stop]) && std::string_view{"()[]{}<>\"'`,;=|&:"}.find(s[stop]) == std::string_view::npos) ++stop;
            while (stop > begin && s[stop - 1] == '.') --stop;
            const auto name = std::string_view(s).substr(begin, stop - begin);
            const auto low = lowered(name);
            if (name.empty() || std::ranges::all_of(name, isDigit) || std::ranges::none_of(name, isWordByte) || low == "true" || low == "false" ||
                low == "null" || low == "none" || (!assigned && (isOrdinary(low) || (stop < s.size() && s[stop] == '=')))) {
                i = begin > 0 ? begin - 1 : begin;
                continue;
            }
            return Match{begin, stop, tokenOf(*kind, name)};
        }
        return std::nullopt;
    }
};

std::string Redactor::text(const std::string_view raw) {
    auto clean = cleaned(percentDecoded(std::string(raw)));
    Pass pass{.r = *this, .pieces = {}};
    // "[CloudEngine] …": which part of the server wrote the line. Only a name this server knows can be in it.
    if (clean.starts_with('[')) {
        const auto end = clean.find(']');
        if (end != std::string::npos && end <= 48 && std::all_of(clean.begin() + 1, clean.begin() + static_cast<std::ptrdiff_t>(end), [](const char c) {
                return isAlpha(c) || c == ':' || c == '_' || c == ' ';
            })) {
            pass.pieces.push_back({clean.substr(0, end + 1)});
            pass.inTag = true;
            pass.run(&Pass::run64);
            pass.run(&Pass::known);
            pass.inTag = false;
            for (auto& piece : pass.pieces) piece.settled = true;
            clean.erase(0, end + 1);
        }
    }
    pass.pieces.push_back({std::move(clean)});
    // Secrets before names; what has a known end before what hasn't.
    for (const auto rule : {&Pass::block, &Pass::link, &Pass::secret, &Pass::run64, &Pass::ownObject, &Pass::quoted, &Pass::path, &Pass::email, &Pass::known,
                            &Pass::address, &Pass::dotted, &Pass::named})
        pass.run(rule);
    std::string out;
    for (const auto& piece : pass.pieces) out += piece.text;
    return out;
}

}
