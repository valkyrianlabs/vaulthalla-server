#include "storage/s3/pricing/NodePublisherKey.hpp"

#include "crypto/secrets/KeyProvider.hpp"

#include <paths.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <array>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace vh::storage::s3::pricing {

// Named, not anonymous: the unity build joins this file with the rest of pricing.
namespace node_publisher_key_detail {

constexpr std::size_t kSeedBytes = 32;

struct PkeyFree { void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); } };
struct BioFree { void operator()(BIO* p) const noexcept { BIO_free(p); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Bio = std::unique_ptr<BIO, BioFree>;

[[noreturn]] void fail(const std::string& what) { throw std::runtime_error("node price catalog publisher key: " + what); }

Pkey keyOf(const std::span<const uint8_t> seed) {
    if (seed.size() != kSeedBytes) fail("the sealed key is not a 32-byte Ed25519 private key");
    Pkey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
    if (!key) fail("cannot load the Ed25519 private key");
    return key;
}

std::mutex gTrustMutex;
PriceCatalogTrust& trustSlot() {
    static PriceCatalogTrust trust;
    return trust;
}

} // namespace node_publisher_key_detail

std::shared_ptr<const NodePublisherKey> NodePublisherKey::fromSeed(const std::span<const uint8_t> seed) {
    namespace d = node_publisher_key_detail;
    const auto key = d::keyOf(seed);
    const d::Bio bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_PUBKEY(bio.get(), key.get()) != 1) d::fail("cannot encode the public key");
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data) d::fail("cannot encode the public key");

    std::shared_ptr<NodePublisherKey> self(new NodePublisherKey());
    self->seed_ = vl::keykit::SecretBytes(seed);
    self->publicPem_.assign(data, static_cast<std::size_t>(len));
    self->keyId_ = priceKeyId(self->publicPem_);
    if (self->keyId_.empty()) d::fail("cannot identify the public key");
    return self;
}

vl::keykit::SecretBytes NodePublisherKey::generateSeed() {
    namespace d = node_publisher_key_detail;
    const d::Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
    if (!key) d::fail("cannot generate an Ed25519 key");
    std::array<uint8_t, d::kSeedBytes> raw{};
    std::size_t len = raw.size();
    if (EVP_PKEY_get_raw_private_key(key.get(), raw.data(), &len) != 1 || len != raw.size()) {
        OPENSSL_cleanse(raw.data(), raw.size());
        d::fail("cannot read the generated private key");
    }
    vl::keykit::SecretBytes seed(raw);
    OPENSSL_cleanse(raw.data(), raw.size());
    return seed;
}

vl::keykit::SecretBytes NodePublisherKey::privatePem() const {
    namespace d = node_publisher_key_detail;
    const auto key = d::keyOf(seed_.bytes());
    // A secure-heap memory BIO: its buffer is cleansed when it is freed.
    const d::Bio bio(BIO_new(BIO_s_secmem()));
    if (!bio || PEM_write_bio_PrivateKey(bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
        d::fail("cannot encode the private key");
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data) d::fail("cannot encode the private key");
    vl::keykit::SecretBytes pem(std::span(reinterpret_cast<const uint8_t*>(data), static_cast<std::size_t>(len)));
    OPENSSL_cleanse(data, static_cast<std::size_t>(len));
    return pem;
}

PriceCatalogTrust NodePublisherKey::trust() const {
    return priceCatalogTrustFromPem({publicPem_}, "node publisher key");
}

std::string nodePublisherKeySlot() {
    return paths::testMode ? "test_price_catalog_publisher" : "price_catalog_publisher";
}

std::shared_ptr<const NodePublisherKey> loadNodePublisherKey(const bool create) {
    crypto::secrets::KeyProvider provider(nodePublisherKeySlot());
    if (!create && !provider.sealedExists()) return nullptr;
    // init() unseals the sealed key when there is one (throwing when it cannot: never replaced) and seals the
    // candidate only when there is none.
    const auto candidate = create ? NodePublisherKey::generateSeed() : vl::keykit::SecretBytes{};
    provider.init(candidate.bytes());
    return NodePublisherKey::fromSeed(provider.getMasterKey());
}

void setNodePublisherTrust(PriceCatalogTrust trust) {
    std::scoped_lock lock(node_publisher_key_detail::gTrustMutex);
    node_publisher_key_detail::trustSlot() = std::move(trust);
}

PriceCatalogTrust nodePublisherTrust() {
    std::scoped_lock lock(node_publisher_key_detail::gTrustMutex);
    return node_publisher_key_detail::trustSlot();
}

} // namespace vh::storage::s3::pricing
