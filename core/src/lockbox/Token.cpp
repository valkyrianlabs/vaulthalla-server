#include "lockbox/Token.hpp"

#include "share/Token.hpp"

#include <stdexcept>

namespace vh::lockbox {

IssuedToken issueToken() {
    auto t = share::Token::generate(share::TokenKind::Lockbox);
    return {.raw = std::move(t.raw), .lookup_id = std::move(t.lookup_id), .hash = std::move(t.hash)};
}

std::optional<ParsedToken> parseToken(const std::string_view raw) {
    try {
        auto parsed = share::Token::parse(raw);
        if (parsed.kind != share::TokenKind::Lockbox) return std::nullopt;
        return ParsedToken{.lookup_id = std::move(parsed.lookup_id), .secret = std::move(parsed.secret)};
    } catch (const std::invalid_argument&) {
        return std::nullopt;
    }
}

bool verifyToken(const std::vector<uint8_t>& expectedHash, const std::string_view secret) {
    return share::Token::verify(expectedHash, share::TokenKind::Lockbox, secret);
}

}
