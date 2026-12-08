#pragma once

// A throwaway Ed25519 key for tests that publish their own price catalog artifacts (detached base64 signatures over
// the exact bytes, as the price bot writes them). Generated per process, never written anywhere but where a test puts
// its public half.

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sodium.h>

#include <stdexcept>
#include <string>
#include <vector>

namespace vh::test_support::price_signing {

class TestSigner {
public:
    TestSigner() {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
        if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &key_) != 1) {
            EVP_PKEY_CTX_free(ctx);
            throw std::runtime_error("Ed25519 test key generation failed");
        }
        EVP_PKEY_CTX_free(ctx);
    }
    ~TestSigner() { EVP_PKEY_free(key_); }
    TestSigner(const TestSigner&) = delete;
    TestSigner& operator=(const TestSigner&) = delete;

    [[nodiscard]] std::string publicPem() const {
        BIO* bio = BIO_new(BIO_s_mem());
        PEM_write_bio_PUBKEY(bio, key_);
        char* data = nullptr;
        const auto len = BIO_get_mem_data(bio, &data);
        std::string pem(data, static_cast<std::size_t>(len));
        BIO_free(bio);
        return pem;
    }

    [[nodiscard]] std::string sign(const std::string& payload) const {
        if (sodium_init() < 0) throw std::runtime_error("libsodium initialization failed");
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        std::size_t len = 0;
        std::vector<unsigned char> sig;
        const auto* bytes = reinterpret_cast<const unsigned char*>(payload.data());
        if (!ctx || EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key_) != 1 ||
            EVP_DigestSign(ctx, nullptr, &len, bytes, payload.size()) != 1 ||
            (sig.resize(len), EVP_DigestSign(ctx, sig.data(), &len, bytes, payload.size()) != 1)) {
            EVP_MD_CTX_free(ctx);
            throw std::runtime_error("Ed25519 test signing failed");
        }
        EVP_MD_CTX_free(ctx);
        std::string out(sodium_base64_encoded_len(len, sodium_base64_VARIANT_ORIGINAL), '\0');
        sodium_bin2base64(out.data(), out.size(), sig.data(), len, sodium_base64_VARIANT_ORIGINAL);
        out.resize(out.find('\0'));
        return out;
    }

private:
    EVP_PKEY* key_{nullptr};
};

}
