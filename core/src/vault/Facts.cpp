#include "vault/Facts.hpp"

#include <sodium.h>

#include <stdexcept>

namespace vh::vault::facts {

namespace facts_detail {

static_assert(std::tuple_size_v<Digest> == crypto_generichash_BYTES);

constexpr std::string_view kKeyLabel = "vaulthalla/content-fingerprint/v1";

const unsigned char* bytesOf(const std::string_view text) { return reinterpret_cast<const unsigned char*>(text.data()); }

}

struct Hash::State {
    crypto_generichash_state hash{};
    ~State() { sodium_memzero(&hash, sizeof hash); }
};

Hash::Hash() : state_(std::make_unique<State>()) {
    crypto_generichash_init(&state_->hash, nullptr, 0, crypto_generichash_BYTES);
}
Hash::~Hash() = default;
Hash::Hash(Hash&&) noexcept = default;
Hash& Hash::operator=(Hash&&) noexcept = default;

void Hash::update(const std::span<const uint8_t> content) {
    crypto_generichash_update(&state_->hash, content.data(), content.size());
}

Digest Hash::digest() const {
    State ended = *state_;
    Digest out{};
    crypto_generichash_final(&ended.hash, out.data(), out.size());
    return out;
}

Digest digestOf(const std::span<const uint8_t> content) {
    Digest out{};
    crypto_generichash(out.data(), out.size(), content.data(), content.size(), nullptr, 0);
    return out;
}

Fingerprint fingerprint(const crypto::SecretKey& vaultKey, const std::string_view generation, const Digest& digest) {
    const auto raw = vaultKey.bytes();
    std::array<uint8_t, crypto_generichash_KEYBYTES> key{};
    if (crypto_generichash(key.data(), key.size(), facts_detail::bytesOf(facts_detail::kKeyLabel), facts_detail::kKeyLabel.size(),
                           raw.data(), raw.size()) != 0)
        throw std::runtime_error("a content fingerprint's key could not be derived");
    crypto_generichash_state state;
    Fingerprint out{};
    crypto_generichash_init(&state, key.data(), key.size(), out.size());
    sodium_memzero(key.data(), key.size());
    crypto_generichash_update(&state, facts_detail::bytesOf(generation), generation.size());
    crypto_generichash_update(&state, digest.data(), digest.size());
    crypto_generichash_final(&state, out.data(), out.size());
    sodium_memzero(&state, sizeof state);
    return out;
}

std::shared_ptr<const Facts> known(const crypto::SecretKey& vaultKey, const std::string& generation, const Digest& digest,
                                   const std::string& resealedFrom) {
    return std::make_shared<const Facts>(Facts{.generation = generation, .fingerprint = fingerprint(vaultKey, generation, digest),
                                               .modified_at = std::nullopt, .resealed_from = resealedFrom, .digest = digest});
}

std::shared_ptr<const Facts> dated(const std::shared_ptr<const Facts>& facts, const std::string& generation,
                                   const std::optional<std::time_t> modifiedAt) {
    if (!modifiedAt || generation.empty()) return facts;
    auto out = std::make_shared<Facts>(facts ? *facts : Facts{.generation = generation});
    out->modified_at = modifiedAt;
    return out;
}

bool equal(const Fingerprint& a, const Fingerprint& b) { return sodium_memcmp(a.data(), b.data(), a.size()) == 0; }

std::optional<Digest> digestFromHex(const std::string_view hex) {
    Digest out{};
    if (hex.size() != out.size() * 2) return std::nullopt;
    const auto nibble = [](const char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto high = nibble(hex[2 * i]), low = nibble(hex[2 * i + 1]);
        if (high < 0 || low < 0) return std::nullopt;
        out[i] = static_cast<uint8_t>(high << 4 | low);
    }
    return out;
}

}
