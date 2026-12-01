#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The public token (design/core/lockbox.md "Link and token"): vhl_<uuid>_<secret>, generated and hashed by
// share::Token (TokenKind::Lockbox: the same sealed pepper, hash domain vh/lockbox-token/v1). The plaintext is returned
// once, by lockbox.create; the node keeps the lookup id and the peppered hash.
namespace vh::lockbox {

struct IssuedToken {
    std::string raw{};
    std::string lookup_id{};
    std::vector<uint8_t> hash{};
};

struct ParsedToken {
    std::string lookup_id{};
    std::string secret{};
};

[[nodiscard]] IssuedToken issueToken();
// nullopt for anything but a well-formed vhl_ token (a share token included).
[[nodiscard]] std::optional<ParsedToken> parseToken(std::string_view raw);
// Constant-time compare of the secret's peppered hash.
[[nodiscard]] bool verifyToken(const std::vector<uint8_t>& expectedHash, std::string_view secret);

}
