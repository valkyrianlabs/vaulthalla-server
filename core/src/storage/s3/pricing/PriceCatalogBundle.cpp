#include "storage/s3/pricing/PriceCatalogBundle.hpp"
#include "json/Bounded.hpp"

#include "storage/s3/curl/helpers.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>
#include <set>
#include <stdexcept>

namespace vh::storage::s3::pricing {
namespace {

struct PcbManifestEntry {
    std::string href;
    std::string sha256;
};

} // namespace

bool priceArtifactPathAllowed(const std::string& path) {
    if (path.empty() || path.front() == '/') return false;
    const auto segmentOk = [](const std::string& value) {
        if (value.empty() || value == "." || value == "..") return false;
        return std::ranges::all_of(value, [](const char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                ch == '-' || ch == '_' || ch == '.';
        });
    };
    std::string segment;
    for (const auto ch : path) {
        if (ch == '/') {
            if (!segmentOk(segment)) return false;
            segment.clear();
        } else {
            segment.push_back(ch);
        }
    }
    return segmentOk(segment);
}

PriceCatalogFiles unpackPriceCatalogBundle(const std::string& bundleBytes) {
    nlohmann::json bundle;
    try {
        bundle = vh::bounded_json::parse(bundleBytes);
    } catch (const std::exception&) {
        throw std::runtime_error("the price catalog bundle is not JSON");
    }
    if (!bundle.is_object() || !bundle.contains("kind") || !bundle.at("kind").is_string() ||
        bundle.at("kind").get<std::string>() != kPriceCatalogBundleKind)
        throw std::runtime_error("not a price catalog bundle (kind)");
    const auto version = bundle.contains("schema_version") && bundle.at("schema_version").is_string()
        ? bundle.at("schema_version").get<std::string>() : std::string{};
    if (version != "1" && !version.starts_with("1."))
        throw std::runtime_error("unsupported price catalog bundle schema_version '" + version + "'");
    const auto files = bundle.find("files");
    if (files == bundle.end() || !files->is_object()) throw std::runtime_error("the price catalog bundle has no files");

    PriceCatalogFiles out;
    for (const auto& [path, bytes] : files->items()) {
        if (!priceArtifactPathAllowed(path)) throw std::runtime_error("the price catalog bundle has an unsafe path: " + path);
        if (!bytes.is_string()) throw std::runtime_error("the price catalog bundle's " + path + " is not a string");
        out.emplace(path, bytes.get<std::string>());
    }
    return out;
}

std::string packPriceCatalogBundle(const PriceCatalogFiles& files) {
    nlohmann::json bundle = {{"kind", kPriceCatalogBundleKind}, {"schema_version", "1.0"}, {"files", nlohmann::json::object()}};
    for (const auto& [path, bytes] : files) bundle["files"][path] = bytes;
    return bundle.dump();
}

PriceCatalog verifyPriceCatalogFiles(const PriceCatalogFiles& files, const PriceCatalogTrust& trust) {
    const auto file = [&](const std::string& path) -> const std::string& {
        const auto it = files.find(path);
        if (it == files.end()) throw std::runtime_error(path + " is missing");
        return it->second;
    };

    const auto& manifestBytes = file("manifest.json");
    const auto& manifestSig = file("manifest.json.sig");
    std::string error;
    const auto publisher = verifyPriceArtifactKey(trust, manifestBytes, manifestSig, error);
    if (!publisher) throw std::runtime_error("manifest.json signature verification failed: " + error);

    nlohmann::json manifest;
    try {
        manifest = vh::bounded_json::parse(manifestBytes);
    } catch (const std::exception&) {
        throw std::runtime_error("manifest.json is not JSON");
    }
    if (!manifest.is_object() || manifest.value("kind", "") != "vaulthalla.price_manifest")
        throw std::runtime_error("invalid price manifest kind");

    // The issuer authenticates this generation's profile key and exact payload hashes together.
    // Never add a release key to publisher trust or try other keys when it is present.
    PriceCatalogTrust profileTrust;
    if (manifest.contains("profile_signing_key")) {
        const auto pem = manifest.at("profile_signing_key").get<std::string>();
        if (pem.size() != 113 || !pem.starts_with("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA") ||
            !pem.ends_with("=\n-----END PUBLIC KEY-----\n") || priceKeyId(pem).empty())
            throw std::runtime_error("invalid profile signing key");
        profileTrust = priceCatalogTrustFromPem({pem}, "signed manifest");
    } else {
        for (const auto& pem : trust.keys_pem)
            if (priceKeyId(pem) == *publisher) profileTrust = priceCatalogTrustFromPem({pem}, trust.origin);
    }

    PriceCatalog catalog;
    catalog.publisher_id = *publisher;
    catalog.catalog_version = manifest.value("catalog_version", "");
    catalog.generated_at = manifest.value("generated_at", "");
    if (!parsePriceCatalogTime(catalog.generated_at))
        throw std::runtime_error("the price manifest states no valid generated_at");

    const auto profiles = manifest.find("profiles");
    if (profiles == manifest.end() || !profiles->is_array()) throw std::runtime_error("price manifest lists no profiles");
    std::map<std::string, PcbManifestEntry> entries;
    std::set<std::string> expected{"manifest.json", "manifest.json.sig"};
    for (const auto& ref : *profiles) {
        if (!ref.is_object()) throw std::runtime_error("malformed price manifest profile entry");
        const auto id = ref.value("profile_id", "");
        const auto href = ref.value("href", "");
        const auto sha = ref.value("sha256", "");
        if (id.empty() || href.empty() || sha.empty())
            throw std::runtime_error("price manifest profile entry lacks profile_id, href or sha256");
        if (!priceArtifactPathAllowed(href)) throw std::runtime_error("price manifest profile entry has unsafe href: " + href);
        if (!entries.emplace(id, PcbManifestEntry{.href = href, .sha256 = sha}).second)
            throw std::runtime_error("price manifest lists " + id + " twice");
        expected.insert(href);
        expected.insert(href + ".sig");
    }

    for (const auto& [path, _] : files)
        if (!expected.contains(path)) throw std::runtime_error("unlisted file in the price catalog: " + path);

    for (const auto& [id, entry] : entries) {
        const auto& payload = file(entry.href);
        const auto& signature = file(entry.href + ".sig");
        if (!verifyPriceArtifactKey(profileTrust, payload, signature, error))
            throw std::runtime_error(entry.href + " signature verification failed: " + error);
        if (vh::storage::s3::curl::sha256Hex(payload) != entry.sha256)
            throw std::runtime_error("profile hash mismatch: " + entry.href);
        RatingProfile profile;
        try {
            profile = RatingProfile::parse(vh::bounded_json::parse(payload));
        } catch (const std::exception& e) {
            throw std::runtime_error("profile " + entry.href + " is malformed: " + e.what());
        }
        if (profile.profile_id != id) throw std::runtime_error("profile " + entry.href + " is not " + id);
        catalog.listed.insert(id);
        catalog.put(std::move(profile));
    }
    if (catalog.catalog_version.empty()) catalog.catalog_version = manifest.value("catalog_version", "");
    return catalog;
}

} // namespace vh::storage::s3::pricing
