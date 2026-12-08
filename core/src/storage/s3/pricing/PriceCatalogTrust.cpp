#include "storage/s3/pricing/PriceCatalogTrust.hpp"

#include <fstream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sodium.h>
#include <sstream>
#include <utility>

namespace vh::storage::s3::pricing {
namespace {

std::string priceTrustTrimmed(std::string value) {
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' ' || value.back() == '\t'))
        value.pop_back();
    return value;
}

// One PEM key: verify `signature` over `payload`. false with `error` set when the key or the signature is unusable.
bool priceTrustVerifyOne(const std::string& keyPem,
                         const std::string& payload,
                         const std::vector<unsigned char>& signature,
                         std::string& error) {
    BIO* bio = BIO_new_mem_buf(keyPem.data(), static_cast<int>(keyPem.size()));
    if (!bio) {
        error = "unable to read Ed25519 public key";
        return false;
    }
    EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!key) {
        error = "unable to parse Ed25519 public key";
        return false;
    }
    if (EVP_PKEY_id(key) != EVP_PKEY_ED25519) {
        EVP_PKEY_free(key);
        error = "public key is not an Ed25519 key";
        return false;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(key);
        error = "unable to allocate OpenSSL verification context";
        return false;
    }

    bool ok = false;
    if (EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, key) != 1) {
        error = "unable to initialize Ed25519 verifier";
    } else if (EVP_DigestVerify(ctx, signature.data(), signature.size(),
                                reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) == 1) {
        ok = true;
    } else {
        error = "Ed25519 signature verification failed";
    }

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

} // namespace

PriceCatalogTrust priceCatalogTrustFromPem(std::vector<std::string> keysPem, std::string origin) {
    PriceCatalogTrust trust;
    trust.keys_pem = std::move(keysPem);
    trust.origin = std::move(origin);
    if (trust.keys_pem.empty()) trust.error = "no price catalog signing key";
    return trust;
}

PriceCatalogTrust priceCatalogTrustFor(const config::StorageRatesApiConfig& config,
                                       const std::span<const std::string_view> pinned) {
    if (config.signature_public_key_path) {
        const auto& path = *config.signature_public_key_path;
        PriceCatalogTrust trust;
        trust.origin = "configured key " + path.string();
        std::ifstream input(path, std::ios::binary);
        std::ostringstream pem;
        if (input) pem << input.rdbuf();
        if (!input || pem.str().empty()) {
            trust.error = "the configured price catalog key (pricing.storage_rates_api.signature_public_key_path = " +
                          path.string() + ") cannot be read";
            return trust;
        }
        trust.keys_pem.push_back(pem.str());
        return trust;
    }

    PriceCatalogTrust trust;
    trust.origin = "pinned key";
    for (const auto line : pinned)
        trust.keys_pem.push_back("-----BEGIN PUBLIC KEY-----\n" + std::string(line) + "\n-----END PUBLIC KEY-----\n");
    if (trust.keys_pem.empty())
        trust.error = "this build pins no price catalog signing key, so the hosted catalog cannot be verified; a "
                      "self-hosted source needs pricing.storage_rates_api.signature_public_key_path";
    return trust;
}

bool verifyPriceArtifact(const PriceCatalogTrust& trust,
                         const std::string& payload,
                         const std::string& signatureBase64,
                         std::string& error) {
    if (!trust.usable()) {
        error = trust.error.empty() ? "no price catalog signing key" : trust.error;
        return false;
    }
    if (sodium_init() < 0) {
        error = "libsodium initialization failed";
        return false;
    }

    const auto encoded = priceTrustTrimmed(signatureBase64);
    std::vector<unsigned char> signature(crypto_sign_BYTES);
    size_t signatureLen = 0;
    if (encoded.empty() ||
        sodium_base642bin(signature.data(), signature.size(), encoded.c_str(), encoded.size(), nullptr, &signatureLen,
                          nullptr, sodium_base64_VARIANT_ORIGINAL) != 0 ||
        signatureLen != crypto_sign_BYTES) {
        error = "invalid Ed25519 signature encoding";
        return false;
    }
    signature.resize(signatureLen);

    for (const auto& key : trust.keys_pem) {
        std::string keyError;
        if (priceTrustVerifyOne(key, payload, signature, keyError)) return true;
        error = keyError;
    }
    error = "no " + trust.origin + " verifies the signature (" + error + ")";
    return false;
}

} // namespace vh::storage::s3::pricing
