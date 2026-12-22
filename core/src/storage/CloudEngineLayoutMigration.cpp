// What the bucket layout migration path_v0 -> opaque_v1 (vault/LayoutMigration.hpp, #373) needs from CloudEngine: its
// writes of re-sealed objects as Vaulthalla's own writes, and the switch of the in-memory layout after the cutover
// transaction.

#include "storage/CloudEngine.hpp"

#include "fs/model/File.hpp"
#include <vl/vaultfmt/ObjectKeys.hpp>
#include "storage/Remote.hpp"
#include "storage/s3/Controller.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>

#include <stdexcept>

namespace vh::storage {

s3::PutOutcome CloudEngine::putMigratedObject(const Remote& remote, const std::string& key,
                                              const std::filesystem::path& source, const uint64_t size,
                                              const std::shared_ptr<vh::fs::model::File>& generation) const {
    if (vl::vaultfmt::keys::classify(key) != vl::vaultfmt::keys::KeyClass::Content)
        throw std::invalid_argument("a migrated object is written to o/<uid> only");
    const bool single = size < s3::Controller::MIN_PART_SIZE;
    // The provider's mutation (storage class) and nothing else: no x-amz-meta-*, whatever the vault's layout is now.
    const auto options = remote.requestOptionsFor(single ? s3::provider::RequestOperation::PutObject
                                                         : s3::provider::RequestOperation::CreateMultipartUpload, key,
                                                  generation ? generation->path : std::filesystem::path{});
    auto own = remote.noteOwnWrite(key, false, size, generation);
    if (single) remote.controller()->uploadObjectWithMetadata(key, source, options);
    else remote.controller()->uploadLargeObject(key, source, vl::vaultfmt::keys::partSizeFor(size), options);
    own.done();
    return s3::Controller::lastPutOutcome();
}

void CloudEngine::deleteMigratedObject(const Remote& remote, const std::string& key) const {
    if (vl::vaultfmt::keys::classify(key) != vl::vaultfmt::keys::KeyClass::Content)
        throw std::invalid_argument("a migrated delete marker goes on o/<uid> only");
    auto own = remote.noteOwnWrite(key, true, std::nullopt);
    remote.controller()->deleteObject(key);
    own.done();
}

void CloudEngine::adoptStorageLayout(const vault::model::StorageLayout layout) {
    const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault);
    if (!s3) throw std::logic_error("only an S3 vault has a storage layout");
    s3->storage_layout = layout;
    for (const auto& remote : remotes_) remote->applyLayout();
}

}
