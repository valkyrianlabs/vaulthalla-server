#pragma once

#include "config/Config.hpp"

#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace vh::storage::s3::pricing {

// The Ed25519 public keys the hosted price catalog is trusted through, compiled into the server (PinnedKeys.cpp): each
// the base64 SubjectPublicKeyInfo line of the key's PEM. More than one may be pinned, so the next key ships before a
// rotation. Nothing fetched (GET /v1/public-key included) ever adds to this set: there is no trust on first use.
[[nodiscard]] std::span<const std::string_view> pinnedPriceCatalogKeys();

// Who a catalog source is trusted through. No key means nothing from the source is accepted (fails closed).
struct PriceCatalogTrust {
    std::vector<std::string> keys_pem;  // Ed25519 public keys, PEM (SubjectPublicKeyInfo)
    std::string origin;                 // "pinned key" | "configured key <path>": for logs and errors
    std::string error;                  // why keys_pem is empty

    [[nodiscard]] bool usable() const noexcept { return !keys_pem.empty(); }
};

// pricing.storage_rates_api.signature_public_key_path, when set, is the only key trusted (a self-hosted source);
// otherwise the pinned set is. An unreadable configured key or an empty pinned set yields no key and a reason.
[[nodiscard]] PriceCatalogTrust priceCatalogTrustFor(
    const config::StorageRatesApiConfig& config,
    std::span<const std::string_view> pinned = pinnedPriceCatalogKeys());

// Trust in exactly these PEM keys (tests: the price bot's TEST-ONLY public key).
[[nodiscard]] PriceCatalogTrust priceCatalogTrustFromPem(std::vector<std::string> keysPem, std::string origin);

// Ed25519 verification of a detached, base64 signature over the exact bytes, under any key of `trust`.
[[nodiscard]] bool verifyPriceArtifact(
    const PriceCatalogTrust& trust,
    const std::string& payload,
    const std::string& signatureBase64,
    std::string& error);

} // namespace vh::storage::s3::pricing
