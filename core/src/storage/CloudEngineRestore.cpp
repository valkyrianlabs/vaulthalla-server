// File recovery: the provider-version primitives of CloudEngine (listing, HEAD/GET of one version, CopyObject of a
// version as Vaulthalla's own write). The restore protocol that uses them is recovery::provider (Restore.cpp); see
// .claude/context/recovery.md, "Provider versioning".

#include "storage/CloudEngine.hpp"

#include "fs/model/File.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Controller.hpp"
#include "vault/model/Vault.hpp"

#include <stdexcept>

namespace vh::storage {

s3::CopyResult CloudEngine::copyObjectVersionAsOwnWrite(const Remote& remote, const std::string& sourceKey,
                                                        const std::string& versionId, const std::string& destKey,
                                                        const uint64_t objectSize, const std::string& sourceEtag,
                                                        const std::shared_ptr<vh::fs::model::File>& generation) const {
    if (!remote.controller()) throw std::runtime_error("Cloud engine has no S3 controller");
    // CopyObjectRewrite carries the file's storage class (x-amz-storage-class) and never replacement metadata: the
    // version's vh-iv / vh-key-version / content-hash travel with directive COPY.
    const auto options = remote.requestOptionsFor(s3::provider::RequestOperation::CopyObjectRewrite, destKey,
                                                  generation ? generation->path : std::filesystem::path("/") / destKey);
    auto own = remote.noteOwnWrite(destKey, false, objectSize, generation);
    auto result = remote.controller()->copyObjectVersion(sourceKey, versionId, destKey, objectSize, options,
                                                          sourceEtag.empty() ? std::nullopt
                                                              : std::make_optional(sourceEtag));
    own.done();
    return result;
}

s3::CopyResult CloudEngine::rewriteForTier(const Remote& remote, const std::shared_ptr<vh::fs::model::File>& generation,
                                           const uint64_t objectSize, const std::string& ifMatchEtag) const {
    if (!remote.controller()) throw std::runtime_error("Cloud engine has no S3 controller");
    remote.requireWrite("storage tier rewrite");
    const auto key = objectKeyOf(*generation);
    auto options = remote.requestOptionsFor(s3::provider::RequestOperation::CopyObjectRewrite, key, generation->path);
    // The provider's default has to be named here: a copy onto itself that asks for nothing new is refused.
    options.system_headers.try_emplace("x-amz-storage-class", "STANDARD");
    auto own = remote.noteOwnWrite(key, false, objectSize, generation);
    auto result = remote.controller()->rewriteObject(key, objectSize, options, ifMatchEtag);
    own.done();
    return result;
}

}
