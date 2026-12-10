#include "mirror/opaque/ClaimEnvelope.hpp"

#include <vl/keykit/kev1.hpp>
#include <vl/keykit/secret.hpp>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <stdexcept>

namespace vh::mirror::opaque::claim {

namespace claim_envelope_detail {

namespace kev1 = vl::keykit::kev1;
using kev1::Error;
using kev1::ErrorCode;

// KEV1's layout (design/encryption/03-metadata-recovery.md §5.2), suite 1 only.
constexpr std::size_t kOffVersion = 8, kOffSuite = 10, kOffPurpose = 12, kOffClass = 13, kOffReserved = 14,
                      kOffKeyVersion = 16, kOffVaultUid = 20, kOffRecipient = 36, kOffEpkLen = 68;
constexpr std::size_t kKeySize = kev1::kX25519KeySize;
constexpr std::size_t kPrefixSize = kev1::kFixedPrefixSize + kKeySize;
constexpr std::size_t kTag = 16;
constexpr uint16_t kSuiteX25519 = static_cast<uint16_t>(kev1::Suite::X25519);
static_assert(kPrefixSize + kev1::kWrappedSize == kEnvelopeSize);

struct PkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct PkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct CipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* p) const noexcept { EVP_CIPHER_CTX_free(p); }
};
struct KdfDeleter {
    void operator()(EVP_KDF* p) const noexcept { EVP_KDF_free(p); }
};
struct KdfCtxDeleter {
    void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

// Wipes a fixed buffer on every path out of its scope.
template <std::size_t N>
struct Wiped {
    std::array<uint8_t, N> bytes{};
    ~Wiped() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]); }
uint32_t be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
void putBe16(std::vector<uint8_t>& out, const uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}
void putBe32(std::vector<uint8_t>& out, const uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (24 - 8 * i)));
}

Pkey x25519(const std::span<const uint8_t> bytes, const bool secret) {
    if (bytes.size() != kKeySize) return nullptr;
    return Pkey(secret ? EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, bytes.data(), bytes.size())
                       : EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, bytes.data(), bytes.size()));
}

std::array<uint8_t, 32> publicOf(const std::span<const uint8_t> secret) {
    const auto key = x25519(secret, true);
    std::array<uint8_t, 32> out{};
    std::size_t len = out.size();
    if (!key || EVP_PKEY_get_raw_public_key(key.get(), out.data(), &len) != 1 || len != out.size())
        throw std::invalid_argument("not an X25519 secret key");
    return out;
}

std::array<uint8_t, 32> sha256(const std::span<const uint8_t> bytes) {
    std::array<uint8_t, 32> out{};
    unsigned len = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), out.data(), &len, EVP_sha256(), nullptr) != 1 || len != out.size())
        throw std::runtime_error("SHA-256 failed");
    return out;
}

// Z = X25519(mine, peer) into `z`; false for a refused key or an all-zero Z (a low-order point), as KEV1's reader
// rejects.
bool agree(EVP_PKEY* mine, EVP_PKEY* peer, Wiped<32>& z) {
    if (!mine || !peer) return false;
    const std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, mine, nullptr));
    std::size_t len = 0;
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peer) != 1 ||
        EVP_PKEY_derive(ctx.get(), nullptr, &len) != 1 || len != z.bytes.size())
        return false;
    if (EVP_PKEY_derive(ctx.get(), z.bytes.data(), &len) != 1 || len != z.bytes.size()) return false;
    uint8_t acc = 0;
    for (const auto b : z.bytes) acc = static_cast<uint8_t>(acc | b);
    return acc != 0;
}

// K_wrap = HKDF-SHA-256(salt = epk ‖ rpk, IKM = Z, info = label ‖ context ‖ prefix), 32 bytes: KEV1's derivation
// (§5.2), whose context is empty; a claim envelope's is the holder's fingerprint.
void deriveKey(const std::span<const uint8_t> z, const std::span<const uint8_t> epk, const std::span<const uint8_t> rpk,
               const std::string_view label, const std::span<const uint8_t> context,
               const std::span<const uint8_t> prefix, const std::span<uint8_t> out) {
    std::vector<uint8_t> salt(epk.begin(), epk.end());
    salt.insert(salt.end(), rpk.begin(), rpk.end());
    std::vector<uint8_t> info(label.begin(), label.end());
    info.insert(info.end(), context.begin(), context.end());
    info.insert(info.end(), prefix.begin(), prefix.end());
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
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(z.data()), z.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info.data(), info.size()),
        OSSL_PARAM_construct_end()};
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params.data()) != 1)
        throw std::runtime_error("HKDF-SHA-256 derivation failed");
}

// AES-256-GCM under the single-use K_wrap with the zero nonce (KEV1's), the prefix as AAD: ciphertext ‖ tag.
std::vector<uint8_t> aeadSeal(const std::span<const uint8_t> key, const std::span<const uint8_t> plaintext,
                              const std::span<const uint8_t> aad) {
    const std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter> ctx(EVP_CIPHER_CTX_new());
    const std::array<uint8_t, 12> nonce{};
    std::vector<uint8_t> out(plaintext.size() + kTag);
    int len = 0;
    int total = 0;
    const bool ok =
        ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce.data()) == 1 &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) == 1 &&
        EVP_EncryptUpdate(ctx.get(), out.data(), &len, plaintext.data(), static_cast<int>(plaintext.size())) == 1 &&
        (total = len, EVP_EncryptFinal_ex(ctx.get(), out.data() + total, &len) == 1) &&
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTag), out.data() + plaintext.size()) == 1;
    if (!ok) {
        OPENSSL_cleanse(out.data(), out.size());
        throw std::runtime_error("AES-256-GCM encryption failed");
    }
    return out;
}

// The 32-byte payload, or false when the tag does not authenticate.
bool aeadOpen(const std::span<const uint8_t> key, const std::span<const uint8_t> sealed,
              const std::span<const uint8_t> aad, const std::span<uint8_t, 32> out) {
    if (sealed.size() != out.size() + kTag) return false;
    const std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter> ctx(EVP_CIPHER_CTX_new());
    const std::array<uint8_t, 12> nonce{};
    std::array<uint8_t, kTag> tag{};
    std::copy_n(sealed.begin() + static_cast<std::ptrdiff_t>(out.size()), kTag, tag.begin());
    int len = 0;
    int total = 0;
    const bool ok = ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce.data()) == 1 &&
                    EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) == 1 &&
                    EVP_DecryptUpdate(ctx.get(), out.data(), &len, sealed.data(), static_cast<int>(out.size())) == 1 &&
                    (total = len, true) &&
                    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTag), tag.data()) == 1 &&
                    EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &len) == 1;
    if (!ok) OPENSSL_cleanse(out.data(), out.size());
    return ok;
}

// The prefix checks of the reader, in §5.2's order, up to the reserved bytes, for `purpose`.
void checkPrefix(const std::span<const uint8_t> env, const uint8_t purpose) {
    if (env.size() < kev1::kFixedPrefixSize || !std::equal(kev1::kMagic.begin(), kev1::kMagic.end(), env.begin()))
        throw Error(ErrorCode::BadMagic);
    if (be16(env.data() + kOffVersion) != kev1::kVersion) throw Error(ErrorCode::UnsupportedVersion);
    if (be16(env.data() + kOffSuite) != kSuiteX25519) throw Error(ErrorCode::UnsupportedSuite);
    if (env[kOffPurpose] != purpose) throw Error(ErrorCode::BadPurpose);
    if (env[kOffClass] != kev1::kClassCustomer) throw Error(ErrorCode::UnsupportedRecipientClass);
    if (env[kOffReserved] != 0 || env[kOffReserved + 1] != 0) throw Error(ErrorCode::ReservedNonzero);
}

void checkLength(const std::span<const uint8_t> env) {
    if (be16(env.data() + kOffEpkLen) != kKeySize || env.size() != kEnvelopeSize) throw Error(ErrorCode::BadLength);
}

std::vector<uint8_t> seal(const uint8_t purpose, const std::string_view label, const std::span<const uint8_t> payload,
                          const uint32_t keyVersion, const crypto::id::ObjectUid& vaultUid,
                          const std::span<const uint8_t> recipientPublicKey,
                          const std::span<const uint8_t> ephemeralSecret, const std::span<const uint8_t> context) {
    if (payload.size() != 32) throw std::invalid_argument("a KEV1 payload is 32 bytes");
    if (keyVersion == 0) throw std::invalid_argument("KEV1 key versions start at 1");
    const auto peer = x25519(recipientPublicKey, false);
    if (!peer) throw std::invalid_argument("the recipient public key is not an X25519 key");
    std::optional<vl::keykit::SecretBytes> fresh;
    if (ephemeralSecret.empty()) fresh.emplace(vl::keykit::SecretBytes::random(kKeySize));
    const auto esk = fresh ? fresh->bytes() : ephemeralSecret;
    const auto mine = x25519(esk, true);
    if (!mine) throw std::invalid_argument("the ephemeral secret key is not an X25519 key");
    const auto epk = publicOf(esk);
    Wiped<32> z;
    if (!agree(mine.get(), peer.get(), z)) throw Error(ErrorCode::BadEphemeral);

    std::vector<uint8_t> env(kev1::kMagic.begin(), kev1::kMagic.end());
    putBe16(env, kev1::kVersion);
    putBe16(env, kSuiteX25519);
    env.push_back(purpose);
    env.push_back(kev1::kClassCustomer);
    putBe16(env, 0);
    putBe32(env, keyVersion);
    env.insert(env.end(), vaultUid.begin(), vaultUid.end());
    const auto rid = sha256(recipientPublicKey);
    env.insert(env.end(), rid.begin(), rid.end());
    putBe16(env, static_cast<uint16_t>(epk.size()));
    env.insert(env.end(), epk.begin(), epk.end());

    Wiped<32> kWrap;
    deriveKey(z.bytes, epk, recipientPublicKey, label, context, env, kWrap.bytes);
    const auto wrapped = aeadSeal(kWrap.bytes, payload, env);
    env.insert(env.end(), wrapped.begin(), wrapped.end());
    return env;
}

struct Opened {
    uint32_t key_version{};
    crypto::id::ObjectUid vault_uid{};
};

Opened open(const uint8_t purpose, const std::string_view label, const std::span<const uint8_t> env,
            const std::span<const uint8_t> recipientSecretKey, const std::span<const uint8_t> context,
            const std::span<uint8_t, 32> payload) {
    checkPrefix(env, purpose);
    Opened out;
    out.key_version = be32(env.data() + kOffKeyVersion);
    std::copy_n(env.begin() + kOffVaultUid, out.vault_uid.size(), out.vault_uid.begin());
    std::array<uint8_t, 32> rpk{};
    try {
        rpk = publicOf(recipientSecretKey);
    } catch (const std::invalid_argument&) {
        throw Error(ErrorCode::RecipientMismatch);   // not an X25519 key: it can't be the recipient
    }
    const auto rid = sha256(rpk);
    if (CRYPTO_memcmp(env.data() + kOffRecipient, rid.data(), rid.size()) != 0) throw Error(ErrorCode::RecipientMismatch);
    checkLength(env);
    const auto prefix = env.first(kPrefixSize);
    const auto epk = env.subspan(kev1::kFixedPrefixSize, kKeySize);
    const auto mine = x25519(recipientSecretKey, true);
    const auto peer = x25519(epk, false);
    if (!peer) throw Error(ErrorCode::BadEphemeral);
    Wiped<32> z;
    if (!agree(mine.get(), peer.get(), z)) throw Error(ErrorCode::BadEphemeral);
    Wiped<32> kWrap;
    deriveKey(z.bytes, epk, rpk, label, context, prefix, kWrap.bytes);
    if (!aeadOpen(kWrap.bytes, env.subspan(kPrefixSize), prefix, payload)) throw Error(ErrorCode::WrapAuthFailed);
    if (out.key_version == 0) {
        OPENSSL_cleanse(payload.data(), payload.size());
        throw Error(ErrorCode::BadKeyVersion);
    }
    return out;
}

}

namespace ced = claim_envelope_detail;

std::vector<uint8_t> wrapToken(const Token& token, const crypto::id::ObjectUid& vaultUid, const uint32_t keyVersion,
                               const Fingerprint& holder, const std::span<const uint8_t> recipientPublicKey,
                               const std::span<const uint8_t> ephemeralSecretForTesting) {
    return ced::seal(kEnvelopePurpose, kEnvelopeLabel, token.bytes(), keyVersion, vaultUid, recipientPublicKey,
                     ephemeralSecretForTesting, holder);
}

EnvelopeHeader inspectEnvelope(const std::span<const uint8_t> envelope) {
    ced::checkPrefix(envelope, kEnvelopePurpose);
    ced::checkLength(envelope);
    EnvelopeHeader h;
    h.key_version = ced::be32(envelope.data() + ced::kOffKeyVersion);
    std::copy_n(envelope.begin() + ced::kOffVaultUid, h.vault_uid.size(), h.vault_uid.begin());
    std::copy_n(envelope.begin() + ced::kOffRecipient, h.recipient_id.size(), h.recipient_id.begin());
    return h;
}

OpenedToken unwrapToken(const std::span<const uint8_t> envelope, const Fingerprint& holder,
                        const std::span<const uint8_t> recipientSecretKey) {
    OpenedToken out;
    const auto opened =
        ced::open(kEnvelopePurpose, kEnvelopeLabel, envelope, recipientSecretKey, holder, out.token.mutableBytes());
    out.key_version = opened.key_version;
    out.vault_uid = opened.vault_uid;
    return out;
}

std::string envelopeHex(const std::span<const uint8_t> envelope) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(envelope.size() * 2);
    for (const auto b : envelope) {
        out += kHex[b >> 4];
        out += kHex[b & 0x0f];
    }
    return out;
}

std::vector<uint8_t> envelopeFromHex(const std::string_view hex) {
    if (hex.size() % 2 != 0) throw std::invalid_argument("hex of an odd length");
    const auto nibble = [](const char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        throw std::invalid_argument("not lower-case hex");
    };
    std::vector<uint8_t> out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<uint8_t>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
    return out;
}

std::string recipientsDigest(std::vector<std::string> recipientIdsHex) {
    std::ranges::sort(recipientIdsHex);
    std::string joined;
    for (const auto& id : recipientIdsHex) {
        if (!joined.empty()) joined += '\n';
        joined += id;
    }
    const auto digest =
        ced::sha256(std::span(reinterpret_cast<const uint8_t*>(joined.data()), joined.size()));
    return envelopeHex(digest);
}

namespace envelope_testing {

std::vector<uint8_t> seal(const uint8_t purpose, const std::string_view label, const std::span<const uint8_t> payload,
                          const uint32_t keyVersion, const crypto::id::ObjectUid& vaultUid,
                          const std::span<const uint8_t> recipientPublicKey,
                          const std::span<const uint8_t> ephemeralSecret, const std::span<const uint8_t> context) {
    return ced::seal(purpose, label, payload, keyVersion, vaultUid, recipientPublicKey, ephemeralSecret, context);
}

std::array<uint8_t, 32> open(const uint8_t purpose, const std::string_view label, const std::span<const uint8_t> envelope,
                             const std::span<const uint8_t> recipientSecretKey,
                             const std::span<const uint8_t> context) {
    std::array<uint8_t, 32> payload{};
    (void)ced::open(purpose, label, envelope, recipientSecretKey, context, payload);
    return payload;
}

}

}
