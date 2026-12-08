#pragma once

#include "storage/s3/pricing/PriceCatalog.hpp"
#include "storage/s3/pricing/PriceCatalogTrust.hpp"

#include <map>
#include <string>

// The hosted catalog as one artifact (#547): GET {base_url}/v1/catalog.bundle.json, the same bytes for every
// installation, so a request reveals nothing about the node's providers.
//   {"kind": "vaulthalla.price_catalog_bundle", "schema_version": "1.0",
//    "files": {"manifest.json": "<exact bytes>", "manifest.json.sig": "<exact bytes>",
//              "profiles/<provider>/<region>/<class>.json": "<exact bytes>", "profiles/….json.sig": "…", …}}
// A container, not a trust object: it carries no signature of its own. What it holds is verified exactly as the
// per-file artifacts always were (the manifest under the trusted keys, every profile's signature and sha256 against the
// manifest), and additionally it must hold every profile the manifest lists and nothing it doesn't.
namespace vh::storage::s3::pricing {

inline constexpr const char* kPriceCatalogBundlePath = "v1/catalog.bundle.json";
inline constexpr const char* kPriceCatalogBundleKind = "vaulthalla.price_catalog_bundle";

// The signed files of one catalog, by their manifest path ("manifest.json", "profiles/…json.sig", …): exact bytes.
using PriceCatalogFiles = std::map<std::string, std::string>;

// The bundle's files. Throws std::runtime_error for anything but a well-formed bundle of schema 1.x whose paths are
// safe relative paths ('/'-separated segments of [A-Za-z0-9._-], none "." or "..").
[[nodiscard]] PriceCatalogFiles unpackPriceCatalogBundle(const std::string& bundleBytes);

// The bundle that holds exactly `files` (stable key order): what a relay forwards and tests build.
[[nodiscard]] std::string packPriceCatalogBundle(const PriceCatalogFiles& files);

// `files` verified as one catalog under `trust`: the manifest's signature (its key becomes the catalog's publisher_id),
// then every listed profile's signature, sha256 and identity. Every listed profile must be present and nothing
// unlisted may be. The catalog's origin and source are the caller's to set. Throws std::runtime_error with the reason.
[[nodiscard]] PriceCatalog verifyPriceCatalogFiles(const PriceCatalogFiles& files, const PriceCatalogTrust& trust);

// Whether `path` is a safe artifact path (see unpackPriceCatalogBundle).
[[nodiscard]] bool priceArtifactPathAllowed(const std::string& path);

} // namespace vh::storage::s3::pricing
