#include "mirror/opaque/ClaimToken.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <stdexcept>
#include <vector>

namespace vh::mirror::opaque::claim {

namespace claim_token_detail {

struct KdfDeleter {
    void operator()(EVP_KDF* p) const noexcept { EVP_KDF_free(p); }
};
struct KdfCtxDeleter {
    void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); }
};

// HKDF-SHA-256 (RFC 5869), extract then expand, as vl-keykit derives KEV1's wrapping key and the recovery seed's keys.
void hkdfSha256(const std::span<const uint8_t> ikm, const std::span<const uint8_t> salt,
                const std::span<const uint8_t> info, const std::span<uint8_t> out) {
    const std::unique_ptr<EVP_KDF, KdfDeleter> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kdf) throw std::runtime_error("OpenSSL HKDF is unavailable");
    const std::unique_ptr<EVP_KDF_CTX, KdfCtxDeleter> ctx(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) throw std::runtime_error("an OpenSSL HKDF context could not be allocated");
    char digest[] = "SHA256";
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    // OSSL_PARAM octet strings take a mutable pointer they never write through.
    std::array<OSSL_PARAM, 6> params{
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm.data()), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<uint8_t*>(info.data()), info.size()),
        OSSL_PARAM_construct_end()};
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params.data()) != 1)
        throw std::runtime_error("HKDF-SHA-256 derivation failed");
}

std::array<uint8_t, 32> sha256(const std::span<const uint8_t> bytes) {
    std::array<uint8_t, 32> out{};
    unsigned len = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), out.data(), &len, EVP_sha256(), nullptr) != 1 || len != out.size())
        throw std::runtime_error("SHA-256 failed");
    return out;
}

constexpr char kHex[] = "0123456789abcdef";

std::string hexOf(const std::span<const uint8_t> bytes) {
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) {
        out += kHex[b >> 4];
        out += kHex[b & 0x0f];
    }
    return out;
}

// 64 lower-case hex digits into 32 bytes; false for anything else.
bool parseHex32(const std::string_view text, std::array<uint8_t, 32>& out) {
    if (text.size() != 64) return false;
    const auto nibble = [](const char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = nibble(text[2 * i]);
        const int lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

}

Token::~Token() { OPENSSL_cleanse(bytes_.data(), bytes_.size()); }

std::string Token::hex() const { return claim_token_detail::hexOf(bytes_); }

std::optional<Fingerprint> fingerprintBytes(const std::string_view hex) {
    Fingerprint out{};
    if (!claim_token_detail::parseHex32(hex, out)) return std::nullopt;
    return out;
}

Token derive(const std::span<const uint8_t> key, const crypto::id::ObjectUid& vaultUid, const uint32_t keyVersion,
             const Fingerprint& holder) {
    if (key.size() != 32) throw std::invalid_argument("a claim token is derived from a 32-byte vault key");
    if (keyVersion == 0) throw std::invalid_argument("a claim token names a key version of at least 1");
    const std::span<const uint8_t> label(reinterpret_cast<const uint8_t*>(kLabel.data()), kLabel.size());
    std::vector<uint8_t> info(label.begin(), label.end());
    info.insert(info.end(), vaultUid.begin(), vaultUid.end());
    info.push_back(static_cast<uint8_t>(keyVersion >> 24));
    info.push_back(static_cast<uint8_t>(keyVersion >> 16));
    info.push_back(static_cast<uint8_t>(keyVersion >> 8));
    info.push_back(static_cast<uint8_t>(keyVersion));
    info.insert(info.end(), holder.begin(), holder.end());
    Token token;
    claim_token_detail::hkdfSha256(key, label, info, token.mutableBytes());
    return token;
}

std::string verifierOf(const Token& token) {
    return claim_token_detail::hexOf(claim_token_detail::sha256(token.bytes()));
}

std::string verifierFor(const std::span<const uint8_t> key, const crypto::id::ObjectUid& vaultUid,
                        const uint32_t keyVersion, const Fingerprint& holder) {
    return verifierOf(derive(key, vaultUid, keyVersion, holder));
}

bool matches(const std::string_view presentedHex, const std::string_view verifierHex) {
    std::array<uint8_t, 32> presented{};
    std::array<uint8_t, 32> stored{};
    const bool wellFormed =
        claim_token_detail::parseHex32(presentedHex, presented) && claim_token_detail::parseHex32(verifierHex, stored);
    const auto hashed = claim_token_detail::sha256(presented);
    OPENSSL_cleanse(presented.data(), presented.size());
    // The hashes compared in constant time; a malformed input still costs the comparison and never matches.
    const bool same = CRYPTO_memcmp(hashed.data(), stored.data(), hashed.size()) == 0;
    return wellFormed && same;
}

}
