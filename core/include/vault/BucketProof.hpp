#pragma once

#include "storage/Fwd.hpp"
#include "storage/s3/Controller.hpp"

#include <vl/vaultfmt/manifest/Session.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

// How a bucket is proven to hold a vault before it counts: an attach asks this before its cutover (vault/RemoteAttach.hpp),
// a further bucket before it turns active (vault/RemoteFill.hpp).
namespace vh::vault::bucket_proof {

// A complete listing: every page or an exception. `versioned`: every version, else the current objects without a
// version id (Cloudflare R2 can't list versions). `pages` counts the requests.
[[nodiscard]] std::vector<storage::s3::ObjectVersionInfo> listAll(const storage::s3::Controller& bucket, bool versioned,
                                                                  uint64_t& pages);

// How many of `objects` are read back: one in a hundred, and at least `minimum`.
[[nodiscard]] uint64_t sampleSize(uint64_t objects, unsigned int minimum);
// That many of the indices 0 .. objects-1, drawn at random.
[[nodiscard]] std::vector<std::size_t> sample(std::size_t objects, unsigned int minimum);

// A file's object as it was stored.
struct StoredObject {
    uint32_t file_id{};
    std::string object_key;               // o/<uid>
    std::string generation;               // as files.encryption_iv; empty: not known
    std::optional<std::string> etag;
};
// What a manifest names, for asking about one object after the other.
class ManifestNames {
public:
    explicit ManifestNames(vl::vaultfmt::manifest::Content manifest);
    // Whether it names this object as it was stored: the file's generation, and the ETag the bucket gave it.
    [[nodiscard]] bool names(const StoredObject& object) const;
    [[nodiscard]] bool knows(const StoredObject& object) const;   // the file, whatever object it names for it

private:
    vl::vaultfmt::manifest::Content manifest_;
    std::unordered_map<std::string, std::size_t> byUid_;
};
// Why the manifest doesn't name one of these objects as it was stored; a file deleted since is left out. nullopt: it
// names them all.
[[nodiscard]] std::optional<std::string> manifestMismatch(const vl::vaultfmt::manifest::Content& manifest,
                                                          const std::vector<StoredObject>& objects);

}
