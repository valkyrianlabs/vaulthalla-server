#pragma once

#include "crypto/SecretBytes.hpp"
#include "storage/s3/pricing/PriceCatalogTrust.hpp"

#include <cstdint>
#include <memory>
#include <span>
#include <string>

// This node's own price catalog publisher key (#547 change 4): the Ed25519 key the managed price bot signs the node's
// catalogs with. Ed25519 is what every price catalog is signed with already; nothing new is introduced. The private key
// (its 32-byte seed) is generated with OpenSSL on first need and sealed like the server's other node-local secrets
// (crypto::secrets::KeyProvider: TPM2 or swtpm on Linux, the Secure Enclave on macOS), slot
// "price_catalog_publisher". It never leaves the node: it reaches the price bot only through an inherited pipe, and no
// command exports it. Its public half is trusted on this node only, as an `independent` publisher (PriceCatalogStore
// verifies the node's own catalogs under it); no other node trusts it implicitly.
namespace vh::storage::s3::pricing {

class NodePublisherKey final {
public:
    // From the 32-byte Ed25519 private key. Throws std::runtime_error for anything else.
    [[nodiscard]] static std::shared_ptr<const NodePublisherKey> fromSeed(std::span<const uint8_t> seed);
    // A fresh Ed25519 private key from OpenSSL's key generation.
    [[nodiscard]] static vl::keykit::SecretBytes generateSeed();

    [[nodiscard]] const std::string& publicPem() const noexcept { return publicPem_; }
    [[nodiscard]] const std::string& keyId() const noexcept { return keyId_; }  // priceKeyId(publicPem())
    // The private key as unencrypted PKCS#8 PEM, for the price bot's descriptor (runtime contract §2).
    [[nodiscard]] vl::keykit::SecretBytes privatePem() const;
    // Trust in exactly this key, origin "node publisher key".
    [[nodiscard]] PriceCatalogTrust trust() const;

private:
    NodePublisherKey() = default;

    vl::keykit::SecretBytes seed_;
    std::string publicPem_;
    std::string keyId_;
};

// The sealed slot's name ("test_price_catalog_publisher" in test mode).
[[nodiscard]] std::string nodePublisherKeySlot();

// The sealed key. nullptr when none is sealed and `create` is false; generated and sealed when `create` and none is.
// Throws when a sealed key exists but cannot be unsealed or is not a key: it is never replaced on its own.
[[nodiscard]] std::shared_ptr<const NodePublisherKey> loadNodePublisherKey(bool create);

// The node publisher key's trust for this process's catalog store (empty until PriceBotService has loaded the key).
void setNodePublisherTrust(PriceCatalogTrust trust);
[[nodiscard]] PriceCatalogTrust nodePublisherTrust();

} // namespace vh::storage::s3::pricing
