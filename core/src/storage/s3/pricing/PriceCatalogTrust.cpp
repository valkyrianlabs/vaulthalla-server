#include "storage/s3/pricing/PriceCatalogTrust.hpp"

#include "storage/s3/curl/helpers.hpp"

#include <paths.h>
#include <algorithm>
#include <fstream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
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

bool PriceCatalogTrust::hasKey(const std::string& keyId) const {
    return !keyId.empty() && std::ranges::find(key_ids, keyId) != key_ids.end();
}

std::string priceKeyId(const std::string& keyPem) {
    BIO* bio = BIO_new_mem_buf(keyPem.data(), static_cast<int>(keyPem.size()));
    if (!bio) return {};
    EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!key) return {};
    unsigned char* der = nullptr;
    const int len = i2d_PUBKEY(key, &der);
    EVP_PKEY_free(key);
    if (len <= 0 || !der) return {};
    const std::string bytes(reinterpret_cast<const char*>(der), static_cast<std::size_t>(len));
    OPENSSL_free(der);
    return vh::storage::s3::curl::sha256Hex(bytes);
}

PriceCatalogTrust priceCatalogTrustFromPem(std::vector<std::string> keysPem, std::string origin) {
    PriceCatalogTrust trust;
    trust.keys_pem = std::move(keysPem);
    for (const auto& pem : trust.keys_pem) trust.key_ids.push_back(priceKeyId(pem));
    trust.origin = std::move(origin);
    if (trust.keys_pem.empty()) trust.error = "no price catalog signing key";
    return trust;
}

PriceCatalogTrust pinnedPriceCatalogTrust() {
    const auto path = paths::testMode ? paths::psqlTestSchemaPath.parent_path() / "cloud-publisher.pem"
                                      : std::filesystem::path(VH_CLOUD_PUBLISHER_PATH);
    std::ifstream in(path, std::ios::binary);
    std::string header, key, footer;
    if (!std::getline(in, header) || !std::getline(in, key) || !std::getline(in, footer) ||
        header != "-----BEGIN PUBLIC KEY-----" || footer != "-----END PUBLIC KEY-----" ||
        key.size() != 60 || !key.starts_with("MCowBQYDK2VwAyEA") || in.peek() != EOF ||
        priceKeyId(header + "\n" + key + "\n" + footer + "\n").empty()) {
        PriceCatalogTrust refused;
        refused.error = "missing or invalid packaged Cloud publisher key at " + path.string();
        return refused;
    }
    const std::string_view line = key;
    return pinnedPriceCatalogTrust({&line, 1});
}

PriceCatalogTrust priceCatalogTrustFor(const config::StorageRatesApiConfig& config) {
    return config.signature_public_key_path ? configuredPriceCatalogTrust(config) : pinnedPriceCatalogTrust();
}

PriceCatalogTrust pinnedPriceCatalogTrust(const std::span<const std::string_view> pinned) {
    std::vector<std::string> pems;
    for (const auto line : pinned)
        pems.push_back("-----BEGIN PUBLIC KEY-----\n" + std::string(line) + "\n-----END PUBLIC KEY-----\n");
    auto trust = priceCatalogTrustFromPem(std::move(pems), "pinned key");
    if (!trust.usable())
        trust.error = "this build pins no price catalog signing key, so the hosted catalog cannot be verified; an "
                      "independent source needs pricing.storage_rates_api.signature_public_key_path";
    return trust;
}

PriceCatalogTrust configuredPriceCatalogTrust(const config::StorageRatesApiConfig& config) {
    PriceCatalogTrust trust;
    if (!config.signature_public_key_path) {
        trust.error = "no independent price catalog key is configured (pricing.storage_rates_api.signature_public_key_path)";
        return trust;
    }
    const auto& path = *config.signature_public_key_path;
    std::ifstream input(path, std::ios::binary);
    std::ostringstream pem;
    if (input) pem << input.rdbuf();
    if (!input || pem.str().empty()) {
        trust.origin = "configured key " + path.string();
        trust.error = "the configured price catalog key (pricing.storage_rates_api.signature_public_key_path = " +
                      path.string() + ") cannot be read";
        return trust;
    }
    return priceCatalogTrustFromPem({pem.str()}, "configured key " + path.string());
}

PriceCatalogTrust priceCatalogTrustFor(const config::StorageRatesApiConfig& config,
                                       const std::span<const std::string_view> pinned) {
    if (config.signature_public_key_path) return configuredPriceCatalogTrust(config);
    return pinnedPriceCatalogTrust(pinned);
}

std::optional<std::string> verifyPriceArtifactKey(const PriceCatalogTrust& trust,
                                                  const std::string& payload,
                                                  const std::string& signatureBase64,
                                                  std::string& error) {
    if (!trust.usable()) {
        error = trust.error.empty() ? "no price catalog signing key" : trust.error;
        return std::nullopt;
    }
    if (sodium_init() < 0) {
        error = "libsodium initialization failed";
        return std::nullopt;
    }

    const auto encoded = priceTrustTrimmed(signatureBase64);
    std::vector<unsigned char> signature(crypto_sign_BYTES);
    size_t signatureLen = 0;
    if (encoded.empty() ||
        sodium_base642bin(signature.data(), signature.size(), encoded.c_str(), encoded.size(), nullptr, &signatureLen,
                          nullptr, sodium_base64_VARIANT_ORIGINAL) != 0 ||
        signatureLen != crypto_sign_BYTES) {
        error = "invalid Ed25519 signature encoding";
        return std::nullopt;
    }
    signature.resize(signatureLen);

    for (std::size_t i = 0; i < trust.keys_pem.size(); ++i) {
        std::string keyError;
        if (priceTrustVerifyOne(trust.keys_pem[i], payload, signature, keyError))
            return i < trust.key_ids.size() ? trust.key_ids[i] : priceKeyId(trust.keys_pem[i]);
        error = keyError;
    }
    error = "no " + trust.origin + " verifies the signature (" + error + ")";
    return std::nullopt;
}

bool verifyPriceArtifact(const PriceCatalogTrust& trust,
                         const std::string& payload,
                         const std::string& signatureBase64,
                         std::string& error) {
    return verifyPriceArtifactKey(trust, payload, signatureBase64, error).has_value();
}

} // namespace vh::storage::s3::pricing
