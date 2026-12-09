#include "mirror/opaque/Chain.hpp"

#include "db/query/device/Device.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "sync/vault_manifest/Service.hpp"
#include "vault/model/Vault.hpp"

#include <vl/keykit/uid.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>
#include <vl/vaultfmt/manifest/Publisher.hpp>
#include <vl/vaultfmt/manifest/Reader.hpp>
#include <vl/vaultfmt/manifest/Session.hpp>

#include <fmt/format.h>

#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>

namespace vh::mirror::opaque::chain {

namespace opaque_chain_detail {

namespace mf = vl::vaultfmt::manifest;
using Q = vh::db::query::mirror::OpaqueChain;
using vh::db::query::mirror::ChainObjectKind;

std::mutex& mapMutex() {
    static std::mutex m;
    return m;
}

// One publish per vault at a time, and the publisher's cache of its last publish (in memory: a restart loads the head
// from the chain's tables).
struct VaultState {
    std::mutex mutex;
    mf::PublisherCache cache;
};

std::shared_ptr<VaultState> stateOf(const uint32_t vaultId) {
    std::scoped_lock lock(mapMutex());
    static std::map<uint32_t, std::shared_ptr<VaultState>> states;
    auto& s = states[vaultId];
    if (!s) s = std::make_shared<VaultState>();
    return s;
}

std::optional<ObjectId> uidOf(const std::string& text) { return vl::keykit::fromBase32(text); }

}

ObjectId contentId(const std::string_view saltHex) {
    if (saltHex.size() < 32) throw std::invalid_argument("a VHF1 salt is 32 bytes");
    ObjectId id{};
    for (std::size_t i = 0; i < id.size(); ++i) id[i] = static_cast<uint8_t>(std::stoul(std::string(saltHex.substr(i * 2, 2)), nullptr, 16));
    return id;
}

// ---- the store

std::optional<vl::vaultfmt::manifest::StoredObject> ChainStore::get(const std::string& key,
                                                                    const std::optional<std::string>& versionId) {
    using namespace opaque_chain_detail;
    if (versionId) return std::nullopt;   // no versions here
    if (key == mf::kRootKey) {
        const auto head = Q::head(vaultId_);
        if (!head) return std::nullopt;
        auto g = Q::generation(vaultId_, *head, true);
        if (!g) return std::nullopt;
        return mf::StoredObject{std::move(g->bytes), etagOf(g->root_sha256), std::nullopt};
    }
    if (const auto sid = mf::sidOfKey(key))
        if (auto bytes = Q::objectBytes(vaultId_, *uidOf(*sid)))
            return mf::StoredObject{std::move(*bytes), "\"" + mf::sha256Hex(*bytes) + "\"", std::nullopt};
    return std::nullopt;
}

std::optional<std::vector<uint8_t>> ChainStore::getRange(const std::string& key, const uint64_t offset,
                                                        const uint64_t length) {
    auto whole = get(key, std::nullopt);
    if (!whole) return std::nullopt;
    auto& b = whole->bytes;
    if (offset >= b.size()) return std::vector<uint8_t>{};
    const auto end = std::min<uint64_t>(b.size(), offset + length);
    return std::vector<uint8_t>(b.begin() + static_cast<std::ptrdiff_t>(offset), b.begin() + static_cast<std::ptrdiff_t>(end));
}

std::string ChainStore::putIfAbsent(const std::string& key, const std::vector<uint8_t>& bytes) {
    using namespace opaque_chain_detail;
    if (key == mf::kRootKey) {
        const auto g = Q::commitRoot(vaultId_, std::nullopt, bytes);
        if (!g) throw mf::PreconditionFailed("the opaque chain has a head already");
        return etagOf(g->root_sha256);
    }
    if (const auto sid = mf::sidOfKey(key)) {
        Q::stageSegment(vaultId_, *uidOf(*sid), bytes);
        return "\"" + mf::sha256Hex(bytes) + "\"";
    }
    return "\"\"";   // the cleartext layout hint: a bucket's discovery aid, nothing an opaque copy needs
}

std::string ChainStore::putIfMatch(const std::string& key, const std::vector<uint8_t>& bytes, const std::string& etag) {
    using namespace opaque_chain_detail;
    if (key != mf::kRootKey) throw std::logic_error("only the opaque chain's root is written conditionally");
    const auto head = Q::head(vaultId_);
    const auto current = head ? Q::generation(vaultId_, *head, false) : std::nullopt;
    if (!current || etagOf(current->root_sha256) != etag)
        throw mf::PreconditionFailed("the opaque chain's head is not the root this publish built on");
    const auto g = Q::commitRoot(vaultId_, head, bytes);
    if (!g) throw mf::PreconditionFailed("the opaque chain's head moved");
    return etagOf(g->root_sha256);
}

std::vector<vl::vaultfmt::manifest::ListedObject> ChainStore::list(const std::string& prefix) {
    using namespace opaque_chain_detail;
    std::vector<mf::ListedObject> out;
    if (!std::string(mf::kSegmentPrefix).starts_with(prefix) && !prefix.starts_with(mf::kSegmentPrefix)) return out;
    for (const auto& sid : Q::segments(vaultId_)) {
        auto key = mf::segmentKey(vl::keykit::toBase32(sid));
        if (key.starts_with(prefix)) out.push_back({std::move(key), 0, std::nullopt, std::nullopt});
    }
    return out;
}

void ChainStore::remove(const std::string& key) {
    using namespace opaque_chain_detail;
    if (const auto sid = mf::sidOfKey(key)) Q::removeObject(vaultId_, *uidOf(*sid));
}

// ---- publishing

void checkPublishable(const uint32_t vaultId) {
    const auto legacy = vh::db::query::vault::RemoteAttach::legacyContent(vaultId);
    if (legacy.any())
        throw ops::Refused(std::string(kLegacyContent),
                           fmt::format("vault {} still holds content in a legacy format ({} file(s) and {} recovery "
                                       "blob(s) in gcm0, {} plaintext file(s)): an opaque copy holds only VHF1 "
                                       "ciphertext, so the format conversion finishes first (vh vault format status {})",
                                       vaultId, legacy.gcm0_files, legacy.gcm0_blobs, legacy.plain_files, vaultId));
    if (vh::db::query::mirror::OpaqueChain::bucketOnlyFiles(vaultId))
        throw ops::Refused(std::string(kBucketOnlyFiles),
                           fmt::format("vault {} keeps its files in its bucket and only caches them here (sync strategy "
                                       "cache): an opaque copy is published from the files this server holds, so the "
                                       "vault needs the sync or mirror strategy first",
                                       vaultId));
}

Published publish(const uint32_t vaultId) {
    using namespace opaque_chain_detail;
    checkPublishable(vaultId);
    const auto engine = runtime::Deps::get().storageManager ? runtime::Deps::get().storageManager->getEngine(vaultId)
                                                             : nullptr;
    if (!engine || !engine->encryptionManager || !engine->vault || !engine->vault->uid)
        throw ops::Refused(std::string(kKeysUnavailable),
                           fmt::format("vault {} has no keys loaded on this server right now", vaultId));
    const auto keys = engine->encryptionManager;
    const auto lookup = sync::vault_manifest::keyLookupOf(keys);
    const auto vaultUid = *engine->vault->uid;

    const auto state = stateOf(vaultId);
    std::scoped_lock lock(state->mutex);
    ChainStore store(vaultId);
    db::query::sync::Manifest::CollectOptions collect;
    collect.local_files = true;
    const auto produced = db::query::sync::Manifest::collect(vaultId, collect);

    std::optional<mf::Known> known;
    const auto head = Q::head(vaultId);
    if (head)
        if (const auto g = Q::generation(vaultId, *head, false)) known = mf::Known{*head, g->root_sha256, std::nullopt};
    if (known) {
        // A pass that changed nothing writes nothing: compared with the head's content (the cache's, or read back).
        std::optional<mf::Content> recorded;
        if (state->cache.base && state->cache.base->known == *known) recorded = state->cache.base->content;
        else {
            mf::LoadOptions lo;
            lo.known = known;
            lo.use_provider_versions = false;
            recorded = mf::load(store, vaultUid, lookup, lo).content;
        }
        if (mf::differsFromRecorded(produced, *recorded).empty()) return {head, false};
    }

    mf::PublishOptions options;
    options.now = mf::isoTime(std::time(nullptr));
    options.max_attempts = 1;   // the only writer: a moved head is a fault, not a race
    options.self_node = db::query::device::Devices::nodeId();
    options.own_epoch = head;
    options.self_vault_id = vaultId;
    const auto report = mf::publish(store, vaultUid, lookup, sync::vault_manifest::sealingKeyOf(*keys), produced, known,
                                    state->cache, options);
    const auto generation = report.published.known.epoch;
    if (Q::head(vaultId) != generation)
        throw std::logic_error(fmt::format("opaque chain of vault {}: the publish committed epoch {} out of step with the "
                                           "chain",
                                           vaultId, generation));

    // What this generation names: content generations, segments, recovery envelopes.
    std::vector<db::query::mirror::NamedObject> named;
    for (const auto& e : report.published.content.entries)
        if (e.kind == mf::EntryKind::File && e.generation && e.object)
            if (const auto file = uidOf(e.uid))
                named.push_back(db::query::mirror::NamedObject{contentId(*e.generation), ChainObjectKind::Content,
                                                               e.object->size, e.generation, file});
    for (const auto& sid : report.published.sids())
        if (const auto id = uidOf(sid))
            named.push_back(db::query::mirror::NamedObject{*id, ChainObjectKind::Segment, 0, std::nullopt, std::nullopt});
    for (const auto& k : report.published.content.keys)
        if (k.envelopes)
            for (const auto& kid : *k.envelopes)
                if (const auto id = uidOf(kid))
                    named.push_back(
                        db::query::mirror::NamedObject{*id, ChainObjectKind::Envelope, 0, std::nullopt, std::nullopt});
    Q::recordNamed(vaultId, generation, named);
    log::Registry::sync()->info("[opaque] Vault {}: opaque chain generation {} ({} object(s) named, {} segment(s) "
                                "written)",
                                vaultId, generation, named.size(), report.segments_written);
    return {generation, true};
}

void prune(const uint32_t vaultId) {
    using Q = vh::db::query::mirror::OpaqueChain;
    if (const auto from = Q::keepFrom(vaultId)) Q::prune(vaultId, *from);
}

bool forget(const uint32_t vaultId) {
    using namespace opaque_chain_detail;
    const auto state = stateOf(vaultId);
    std::scoped_lock lock(state->mutex);
    if (!Q::dropUnlessLinked(vaultId)) return false;
    state->cache = mf::PublisherCache{};
    log::Registry::sync()->info("[opaque] Vault {}: its last opaque copy ended; its opaque chain was dropped", vaultId);
    return true;
}

}
