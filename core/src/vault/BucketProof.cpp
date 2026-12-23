#include "vault/BucketProof.hpp"

#include "crypto/util/encrypt.hpp"
#include "db/query/fs/File.hpp"
#include "fs/model/File.hpp"

#include <vl/keykit/uid.hpp>
#include <vl/vaultfmt/ObjectKeys.hpp>

#include <fmt/format.h>
#include <sodium.h>

#include <algorithm>
#include <map>
#include <numeric>
#include <utility>

namespace vh::vault::bucket_proof {

namespace {

std::string hexOf(const std::string& generation) {
    std::string hex;
    for (const auto b : crypto::util::b64_decode(generation)) hex += fmt::format("{:02x}", b);
    return hex;
}

}

std::vector<storage::s3::ObjectVersionInfo> listAll(const storage::s3::Controller& bucket, const bool versioned,
                                                    uint64_t& pages) {
    std::vector<storage::s3::ObjectVersionInfo> out;
    if (!versioned) {
        std::string token;
        do {
            const auto page = bucket.listObjectKeysPage(token, 1000);
            ++pages;
            for (auto info : page.objects) {
                info.version_id.clear();
                out.push_back(std::move(info));
            }
            token = page.next_continuation_token;
        } while (!token.empty());
        return out;
    }
    std::string keyMarker, versionMarker;
    for (;;) {
        const auto page = bucket.listObjectVersionsPage("", keyMarker, versionMarker, 1000);
        ++pages;
        out.insert(out.end(), page.versions.begin(), page.versions.end());
        if (!page.truncated) break;
        keyMarker = page.next_key_marker;
        versionMarker = page.next_version_id_marker;
    }
    return out;
}

uint64_t sampleSize(const uint64_t objects, const unsigned int minimum) {
    return std::min<uint64_t>(objects, std::max<uint64_t>(minimum, (objects + 99) / 100));
}

std::vector<std::size_t> sample(const std::size_t objects, const unsigned int minimum) {
    std::vector<std::size_t> order(objects);
    std::iota(order.begin(), order.end(), std::size_t{0});
    for (std::size_t i = order.size(); i > 1; --i)   // Fisher-Yates with libsodium's uniform draw
        std::swap(order[i - 1], order[randombytes_uniform(static_cast<uint32_t>(i))]);
    order.resize(sampleSize(objects, minimum));
    return order;
}

std::optional<std::string> manifestMismatch(const vl::vaultfmt::manifest::Content& manifest,
                                            const std::vector<StoredObject>& objects) {
    std::map<std::string, const vl::vaultfmt::manifest::Entry*> byUid;
    for (const auto& e : manifest.entries) byUid[e.uid] = &e;
    for (const auto& o : objects) {
        const auto uid = vl::vaultfmt::keys::uidOfContentKey(o.object_key);
        const auto it = uid ? byUid.find(vl::keykit::toBase32(*uid)) : byUid.end();
        if (it == byUid.end()) {
            if (!db::query::fs::File::getFileById(o.file_id)) continue;   // deleted since it was sent: an orphan
            return fmt::format("the bucket's manifest does not name file {}", o.file_id);
        }
        const auto& entry = *it->second;
        const auto generation = o.generation.empty() ? std::nullopt : std::make_optional(hexOf(o.generation));
        if (entry.generation != generation || !entry.object || entry.object->etag != o.etag)
            return fmt::format("the bucket's manifest names another object for file {}", o.file_id);
    }
    return std::nullopt;
}

}
