#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <istream>
#include <iterator>
#include <span>
#include <string>
#include <string_view>

// Parsing JSON text with a limit on how deeply it nests, checked where text becomes a document, so that the code
// behind it deals with documents of a known shape. Outside core/src/db (columns the daemon wrote, in types PostgreSQL
// has parsed) the daemon and the client parse JSON text only through this header
// (tools/contracts/test_bounded_json_contract.py). Header-only: the client doesn't link the daemon's library.
namespace vh::bounded_json {

// Containers inside each other, the outermost one included. The ws contract, the providers' answers and our own files
// stay well below it.
inline constexpr std::size_t kMaxDepth = 64;

// Text nested deeper than kMaxDepth. A json::exception, so whatever handles malformed text handles this too.
class TooDeep final : public nlohmann::json::exception {
public:
    TooDeep() : exception(599, ("nested deeper than " + std::to_string(kMaxDepth) + " levels").c_str()) {}
};

// Whether `text` never opens more than kMaxDepth containers inside each other. One pass over the bytes, before anything
// is built. It reads brackets and strings as the parser does up to the first malformed token, where the parser stops,
// so text this accepts never becomes a deeper document. (The parser's own callback knows the depth too, but
// nlohmann 3.12 then walks the whole parent container at the end of every object in it.)
[[nodiscard]] inline bool withinDepth(const std::string_view text) {
    std::size_t depth = 0;
    bool inString = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (inString) {
            if (c == '\\') ++i;  // the escaped character is never the closing quote
            else if (c == '"') inString = false;
        } else if (c == '"') {
            inString = true;
        } else if (c == '[' || c == '{') {
            if (++depth > kMaxDepth) return false;
        } else if ((c == ']' || c == '}') && depth > 0) {
            --depth;
        }
    }
    return true;
}

// The document, or throws nlohmann::json::exception: malformed text, or nested deeper than kMaxDepth (TooDeep).
[[nodiscard]] inline nlohmann::json parse(const std::string_view text) {
    if (!withinDepth(text)) throw TooDeep();
    return nlohmann::json::parse(text.begin(), text.end());
}

// As parse(), but a discarded value (is_discarded()) instead of an exception.
[[nodiscard]] inline nlohmann::json tryParse(const std::string_view text) {
    if (!withinDepth(text)) return nlohmann::json(nlohmann::json::value_t::discarded);
    return nlohmann::json::parse(text.begin(), text.end(), nullptr, /*allow_exceptions=*/false);
}

[[nodiscard]] inline std::string_view asText(const std::span<const uint8_t> bytes) {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

// The rest of a stream, read whole first.
[[nodiscard]] inline nlohmann::json parse(std::istream& in) {
    return parse(std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()));
}

}
