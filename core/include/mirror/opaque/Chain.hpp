#pragma once

#include "crypto/id/ObjectUid.hpp"

#include <vl/vaultfmt/manifest/Store.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// A vault's opaque manifest chain (#554 slice E; .claude/context/opaque-mirror.md "The publisher"): the encrypted
// manifest every opaque copy of the vault holds, one chain per vault shared by all of its opaque links and separate from
// any bucket's chain (remote_manifest_state). No new cryptography and no new format: it is vl::vaultfmt::manifest's
// publish protocol (root = VHF1 kind 3, segments = kind 2, epoch = the generation number), run over ChainStore, which
// keeps the chain in this server's database (migration 187) instead of a bucket, against what the vault's own files
// hold (db::query::sync::Manifest::collect with CollectOptions::local_files: no version or snapshot history). The core
// is the chain's only writer: generation g + 1 is committed only on g, under the chain row's lock.
//
// Each generation records the objects it names (opaque_chain_object): every sealed content generation of a file (id =
// the first 16 bytes of its VHF1 salt; empty files name none), every manifest segment (id = its sid) and every KEV1
// recovery envelope (id = its kid). The publisher (Publisher.hpp) sends each link what it lacks, oldest generation
// first.
namespace vh::mirror::opaque::chain {

using ObjectId = vh::crypto::id::ObjectUid;

// The typed refusals a vault's chain can't be published past (ops::Refused codes).
inline constexpr std::string_view kLegacyContent = "legacy_content";            // gcm0 or non-empty plain files
inline constexpr std::string_view kBucketOnlyFiles = "opaque_bucket_only_files";  // a cache vault: bytes in the bucket
inline constexpr std::string_view kKeysUnavailable = "opaque_keys_unavailable";   // no engine or keys for the vault

// The id of the opaque object that holds a sealed content generation: the first 16 bytes of its VHF1 salt (hex).
[[nodiscard]] ObjectId contentId(std::string_view saltHex);

// The manifest's ObjectStore over the chain's tables: the root (`.vaulthalla/root`) is the head generation's, a PUT of
// it commits the next generation (If-Match on the head's ETag, the quoted root SHA-256; If-None-Match on an empty
// chain); segments (`.vaulthalla/seg/<sid>`) are staged until a commit names them. The layout hint is not kept.
class ChainStore final : public vl::vaultfmt::manifest::ObjectStore {
public:
    explicit ChainStore(uint32_t vaultId) : vaultId_(vaultId) {}

    [[nodiscard]] std::optional<vl::vaultfmt::manifest::StoredObject> get(
        const std::string& key, const std::optional<std::string>& versionId) override;
    [[nodiscard]] std::optional<std::vector<uint8_t>> getRange(const std::string& key, uint64_t offset,
                                                              uint64_t length) override;
    std::string putIfAbsent(const std::string& key, const std::vector<uint8_t>& bytes) override;
    std::string putIfMatch(const std::string& key, const std::vector<uint8_t>& bytes, const std::string& etag) override;
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::ListedObject> list(const std::string& prefix) override;
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::StoredVersion> versions(const std::string&) override { return {}; }
    void remove(const std::string& key) override;
    [[nodiscard]] vl::vaultfmt::manifest::WriteCapability mode() const override {
        return vl::vaultfmt::manifest::WriteCapability::Conditional;
    }

    // The ETag of a generation's root.
    [[nodiscard]] static std::string etagOf(const std::string& rootSha256) { return "\"" + rootSha256 + "\""; }

private:
    uint32_t vaultId_;
};

// The refusals above, checked before anything is collected (the offer's preconditions, again at publish time).
void checkPublishable(uint32_t vaultId);

struct Published {
    std::optional<uint64_t> head{};   // the chain's head after the call (nullopt: nothing to publish yet)
    bool fresh{false};                // a new generation was committed by this call
};
// Collects the vault's own files, and commits a new generation when it differs from the head (or there is none). One
// publish per vault at a time.
Published publish(uint32_t vaultId);

// Keeps the generations and objects some linked core link may still need (OpaqueChain::keepFrom), drops the rest.
void prune(uint32_t vaultId);

// The last copy of the vault is no longer linked (#554 slice G1): its chain is dropped (OpaqueChain::dropUnlessLinked),
// with the publisher's in-memory cache, under the vault's publish lock. A copy offered later starts a new chain at
// generation 1: a host with no head takes any first generation, and no live copy holds the old chain. Nothing when a
// copy of the vault is linked meanwhile. True when it was dropped.
bool forget(uint32_t vaultId);

}
