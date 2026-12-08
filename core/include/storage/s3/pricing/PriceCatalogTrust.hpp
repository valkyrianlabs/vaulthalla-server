#pragma once

#include "config/Config.hpp"

#include <optional>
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
    std::vector<std::string> key_ids;   // priceKeyId of each, in the same order
    std::string origin;                 // "pinned key" | "configured key <path>": for logs and errors
    std::string error;                  // why keys_pem is empty

    [[nodiscard]] bool usable() const noexcept { return !keys_pem.empty(); }
    [[nodiscard]] bool hasKey(const std::string& keyId) const;
};

// A publisher's stable id: the lowercase hex SHA-256 of its public key's DER SubjectPublicKeyInfo. "" for a PEM that
// is not a public key.
[[nodiscard]] std::string priceKeyId(const std::string& keyPem);

// The pinned set (the hosted catalog's keys). Empty with a reason when this build pins none.
[[nodiscard]] PriceCatalogTrust pinnedPriceCatalogTrust(std::span<const std::string_view> pinned = pinnedPriceCatalogKeys());

// The key at pricing.storage_rates_api.signature_public_key_path (an independent publisher of the operator's own).
// Empty when none is configured; empty with a reason when it cannot be read.
[[nodiscard]] PriceCatalogTrust configuredPriceCatalogTrust(const config::StorageRatesApiConfig& config);

// The trust of the configured remote source: the configured key when one is set (it is then the only key that source
// is trusted through), otherwise the pinned set.
[[nodiscard]] PriceCatalogTrust priceCatalogTrustFor(
    const config::StorageRatesApiConfig& config,
    std::span<const std::string_view> pinned = pinnedPriceCatalogKeys());

// Trust in exactly these PEM keys (tests: the price bot's TEST-ONLY public key).
[[nodiscard]] PriceCatalogTrust priceCatalogTrustFromPem(std::vector<std::string> keysPem, std::string origin);

// Ed25519 verification of a detached, base64 signature over the exact bytes, under any key of `trust`: the id of the
// key that verified it, or nullopt with `error` set.
[[nodiscard]] std::optional<std::string> verifyPriceArtifactKey(
    const PriceCatalogTrust& trust,
    const std::string& payload,
    const std::string& signatureBase64,
    std::string& error);

// The same, as a yes or no.
[[nodiscard]] bool verifyPriceArtifact(
    const PriceCatalogTrust& trust,
    const std::string& payload,
    const std::string& signatureBase64,
    std::string& error);

} // namespace vh::storage::s3::pricing
