#include "storage/s3/ManifestStore.hpp"
#include "vault/RecoveryEnvelopes.hpp"

#include <vl/keykit/kev1.hpp>
#include "cloud/AccountPin.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "db/query/vault/Vault.hpp"
#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "storage/BucketCapability.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Controller.hpp"
#include <vl/vaultfmt/manifest/Store.hpp>
#include "vault/APIKeyManager.hpp"
#include "vault/model/Key.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <algorithm>
#include <exception>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace vh::vault::envelopes {

namespace envelopes_detail {

std::mutex factoryMutex;
StoreFactory factory;

std::string versionList(const std::vector<uint32_t>& versions) {
    std::string out;
    for (const auto v : versions) out += (out.empty() ? "" : ", ") + std::to_string(v);
    return out;
}

// A local vault's envelopes (design/storage/attach-remote.md, open question 2): it has no bucket, so the database
// holds their bytes (vault_key_envelope.envelope, written by record() in the transaction that records them). They are
// ciphertext to the customer's own recipient key. An attach copies them into the bucket; the cutover clears them here.
class DatabaseStore final : public vl::vaultfmt::manifest::ObjectStore {
public:
    explicit DatabaseStore(const uint32_t vaultId) : vaultId_(vaultId) {}

    [[nodiscard]] std::optional<vl::vaultfmt::manifest::StoredObject> get(const std::string& key,
                                                                  const std::optional<std::string>&) override {
        const auto kid = kidOf(key);
        if (!kid) return std::nullopt;
        auto bytes = db::query::vault::RemoteAttach::envelopeBytes(vaultId_, *kid);
        if (!bytes) return std::nullopt;
        return vl::vaultfmt::manifest::StoredObject{.bytes = std::move(*bytes), .etag = std::nullopt, .version_id = std::nullopt};
    }
    [[nodiscard]] std::optional<std::vector<uint8_t>> getRange(const std::string& key, const uint64_t offset,
                                                               const uint64_t length) override {
        const auto object = get(key, std::nullopt);
        if (!object) return std::nullopt;
        const auto from = std::min<uint64_t>(offset, object->bytes.size());
        const auto to = std::min<uint64_t>(from + length, object->bytes.size());
        return std::vector<uint8_t>(object->bytes.begin() + static_cast<std::ptrdiff_t>(from),
                                    object->bytes.begin() + static_cast<std::ptrdiff_t>(to));
    }
    // The bytes are stored with the envelope's record (record()): nothing is written before the version is recorded,
    // so a version that never came to be leaves nothing behind.
    std::string putIfAbsent(const std::string&, const std::vector<uint8_t>&) override { return {}; }
    std::string putIfMatch(const std::string& key, const std::vector<uint8_t>&, const std::string&) override {
        throw std::logic_error("a database-held envelope is written once: " + key);
    }
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::ListedObject> list(const std::string& prefix) override {
        std::vector<vl::vaultfmt::manifest::ListedObject> out;
        for (const auto& e : db::query::vault::RemoteAttach::envelopes(vaultId_)) {
            auto key = vl::keykit::kev1::objectKey(e.kid);
            if (e.bytes.empty() || !key.starts_with(prefix)) continue;
            out.push_back({.key = std::move(key), .size = e.bytes.size(), .last_modified = std::nullopt,
                           .etag = std::nullopt});
        }
        return out;
    }
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::StoredVersion> versions(const std::string&) override { return {}; }
    void remove(const std::string&) override {}
    [[nodiscard]] vl::vaultfmt::manifest::WriteCapability mode() const override { return vl::vaultfmt::manifest::WriteCapability::Conditional; }

private:
    static std::optional<std::string> kidOf(const std::string& key) {
        const auto prefix = vl::keykit::kev1::kObjectPrefix;
        if (!key.starts_with(prefix)) return std::nullopt;
        return key.substr(prefix.size());
    }

    uint32_t vaultId_;
};

// The wrap guard (design/cloud/key-manager.md, "The account key as a recovery recipient"): an account-managed grant
// is wrapped to only while its key is what the MAC-verified pin says: the pinned account key of its generation, or a
// recipient of the recovery policy the pinned row accepted. A database writer who planted or changed such a grant
// gets nothing; the grant is skipped (and logged) until the pin agrees again.
bool wrapAllowed(const db::query::vault::RecoveryGrant& g) {
    if (g.account_key_generation) {
        if (cloud::pin::isPinnedKey(*g.account_key_generation, g.public_key)) return true;
        log::Registry::crypto()->warn("[vault::envelopes] Vault {}: grant {} names account key generation {}, which "
                                      "isn't the pinned key; nothing is wrapped to it",
                                      g.vault_id, g.grant_id, *g.account_key_generation);
        return false;
    }
    if (g.account_policy_sequence) {
        if (cloud::pin::isPolicyRecipient(g.public_key)) return true;
        log::Registry::crypto()->warn("[vault::envelopes] Vault {}: grant {} isn't a recipient of the accepted account "
                                      "recovery policy; nothing is wrapped to it", g.vault_id, g.grant_id);
        return false;
    }
    return true;
}

// The envelopes of a vault with several buckets, read from the first one that answers.
class AnyBucketStore final : public vl::vaultfmt::manifest::ObjectStore {
    // The first bucket's answer that has something; else the first failure; else an answer that has nothing.
    template <typename Ask, typename Has>
    auto first(const Ask& ask, const Has& has) {
        using Answer = std::invoke_result_t<const Ask&, ObjectStore&>;
        std::exception_ptr failure;
        std::optional<Answer> nothing;
        for (const auto& bucket : buckets_) {
            if (!storage::remote_access::allowsReads(storage::remote_access::mode(bucket))) continue;
            try {
                auto answer = ask(*storeFor(bucket));
                if (has(answer)) return answer;
                nothing = std::move(answer);
            } catch (const std::exception&) {
                if (!failure) failure = std::current_exception();
            }
        }
        if (failure) std::rethrow_exception(failure);
        if (!nothing) throw std::runtime_error("none of the vault's buckets can be read now");
        return *std::move(nothing);
    }

public:
    explicit AnyBucketStore(std::vector<model::RemoteRef> buckets) : buckets_(std::move(buckets)) {}

    [[nodiscard]] std::optional<vl::vaultfmt::manifest::StoredObject> get(
        const std::string& key, const std::optional<std::string>& versionId) override {
        return first([&](ObjectStore& s) { return s.get(key, versionId); },
                     [](const auto& found) { return found.has_value(); });
    }
    [[nodiscard]] std::optional<std::vector<uint8_t>> getRange(const std::string& key, const uint64_t offset,
                                                               const uint64_t length) override {
        return first([&](ObjectStore& s) { return s.getRange(key, offset, length); },
                     [](const auto& found) { return found.has_value(); });
    }
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::ListedObject> list(const std::string& prefix) override {
        return first([&](ObjectStore& s) { return s.list(prefix); }, [](const auto& found) { return !found.empty(); });
    }
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::StoredVersion> versions(const std::string& key) override {
        return first([&](ObjectStore& s) { return s.versions(key); }, [](const auto& found) { return !found.empty(); });
    }
    std::string putIfAbsent(const std::string& key, const std::vector<uint8_t>&) override { refuse(key); }
    std::string putIfMatch(const std::string& key, const std::vector<uint8_t>&, const std::string&) override { refuse(key); }
    void remove(const std::string& key) override { refuse(key); }
    [[nodiscard]] vl::vaultfmt::manifest::WriteCapability mode() const override {
        return vl::vaultfmt::manifest::WriteCapability::Insufficient;
    }

private:
    [[noreturn]] static void refuse(const std::string& key) {
        throw std::logic_error("an envelope is written to one bucket, never to any: " + key);
    }

    std::vector<model::RemoteRef> buckets_;
};

// Where put() writes: the bucket named, else the vault's own, in the order it has them. Empty: the database.
std::vector<model::RemoteRef> targetsOf(const uint32_t vaultId, const std::optional<model::RemoteRef> bucket) {
    if (bucket) return {*bucket};
    if (const auto vault = db::query::vault::Vault::getVault(vaultId); vault && vault->type == model::VaultType::Local) return {};
    auto all = db::query::vault::Remote::list(vaultId);
    if (all.empty()) all.push_back({.vault_id = vaultId, .id = 0});
    return all;
}

vl::keykit::kev1::VaultUid vaultUidOf(const uint32_t vaultId) {
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    if (!vault || !vault->uid) throw std::runtime_error("vault " + std::to_string(vaultId) + " has no uid");
    return *vault->uid;
}

}

void setStoreFactoryForTesting(StoreFactory f) {
    std::scoped_lock lock(envelopes_detail::factoryMutex);
    envelopes_detail::factory = std::move(f);
}

std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> storeFor(const uint32_t vaultId) {
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    if (vault && vault->type == model::VaultType::Local) return std::make_shared<envelopes_detail::DatabaseStore>(vaultId);
    const auto buckets = db::query::vault::Remote::list(vaultId);
    if (buckets.size() > 1) return std::make_shared<envelopes_detail::AnyBucketStore>(buckets);
    return storeFor(buckets.empty() ? model::RemoteRef{.vault_id = vaultId, .id = 0} : buckets.front());
}

std::shared_ptr<vl::vaultfmt::manifest::ObjectStore> storeFor(const model::RemoteRef bucket) {
    const auto vaultId = bucket.vault_id;
    {
        std::scoped_lock lock(envelopes_detail::factoryMutex);
        if (envelopes_detail::factory) return envelopes_detail::factory(bucket);
    }
    const auto s3 = std::dynamic_pointer_cast<model::S3Vault>(db::query::vault::Vault::getVault(vaultId));
    const auto found = s3 ? std::ranges::find(s3->remotes, bucket.id, &model::VaultRemote::id)
                          : std::vector<model::VaultRemote>::iterator{};
    if (!s3 || found == s3->remotes.end() || found->bucket.empty() || found->api_key_id == 0)
        throw std::runtime_error("vault " + std::to_string(vaultId) + " has no bucket to hold recovery envelopes");
    const auto& remote = *found;
    const auto& keys = runtime::Deps::get().apiKeyManager;
    if (!keys) throw std::runtime_error("the API key manager is not available");
    const auto key = keys->getAPIKey(remote.api_key_id);
    if (!key) throw std::runtime_error("the API key of vault " + std::to_string(vaultId) + " no longer exists");
    auto controller = std::make_shared<storage::s3::Controller>(key, remote.bucket);
    controller->setUsageRemote(s3->refOf(remote));
    // opaque_v1: the request rules hold for envelopes too (spec 01 §4.3; s3::Controller::enforceRequestPolicy).
    controller->setOpaqueLayout(s3->storage_layout == model::StorageLayout::OpaqueV1);
    // An envelope's name is its hash (kid): If-None-Match bought only idempotence, so a bucket without conditional
    // writes takes a plain PUT (design/encryption/06-publish-without-preconditions.md §7). A bucket probed as
    // conditional that started refusing conditions writes nothing until it is probed again.
    const auto capability = storage::bucket_capability::resolve(s3->refOf(remote), *controller);
    if (capability.changed)
        throw std::runtime_error("vault " + std::to_string(vaultId) + ": the bucket refused a conditional write since its "
                                 "probe; run vh vault storage probe " + std::to_string(vaultId));
    return std::make_shared<storage::s3::ManifestStore>(std::move(controller), capability.capability);
}

namespace envelopes_detail {

Pending putInto(const uint32_t vaultId, const uint32_t version, const crypto::SecretKey& key,
                const std::vector<db::query::vault::RecoveryGrant>& grants, const std::optional<model::RemoteRef> bucket) {
    Pending out;
    out.vault_id = vaultId;
    out.version = version;
    out.bucket = bucket;
    const auto uid = vaultUidOf(vaultId);
    out.store = bucket ? storeFor(*bucket) : storeFor(vaultId);
    try {
        for (const auto& g : grants) {
            if (!g.usable() || g.suite != static_cast<uint16_t>(vl::keykit::kev1::Suite::X25519)) continue;
            const auto env = vl::keykit::kev1::wrap(key.bytes(), vl::keykit::kev1::Suite::X25519, version, uid, g.public_key);
            const auto kid = vl::keykit::kev1::kid(env);
            try {
                (void)out.store->putOnce(vl::keykit::kev1::objectKey(kid), env);
            } catch (const vl::vaultfmt::manifest::PreconditionFailed&) {
                // kid is the envelope's hash: an object under it already holds these exact bytes.
            } catch (const vl::vaultfmt::manifest::ConditionsUnsupported& e) {
                if (!bucket) throw;
                throw std::runtime_error(storage::bucket_capability::noteChanged(*bucket, e.what()));
            }
            // A local vault's envelope travels with its record (the database is where it lives).
            out.envelopes.push_back({g.grant_id, version, kid, bucket ? std::vector<uint8_t>{} : env});
        }
    } catch (...) {
        discard(out);
        throw;
    }
    return out;
}

}

Pending put(const uint32_t vaultId, const uint32_t version, const crypto::SecretKey& key,
            const std::optional<model::RemoteRef> bucket) {
    auto grants = db::query::vault::RecoveryGrants::missingFor(vaultId, version);
    std::erase_if(grants, [](const db::query::vault::RecoveryGrant& g) { return !envelopes_detail::wrapAllowed(g); });
    if (grants.empty()) {
        Pending none;
        none.vault_id = vaultId;
        none.version = version;
        return none;
    }
    const auto targets = envelopes_detail::targetsOf(vaultId, bucket);
    if (targets.empty()) return envelopes_detail::putInto(vaultId, version, key, grants, std::nullopt);
    std::exception_ptr failure;
    for (const auto& target : targets) {
        try {
            if (targets.size() > 1) storage::remote_access::requireWrite(target, "recovery envelope PUT");
            return envelopes_detail::putInto(vaultId, version, key, grants, target);
        } catch (const std::exception&) {
            if (!failure) failure = std::current_exception();
        }
    }
    std::rethrow_exception(failure);
}

unsigned copyMissing(const model::RemoteRef bucket) {
    using db::query::vault::RecoveryGrants;
    const auto kids = RecoveryGrants::missingIn(bucket);
    if (kids.empty()) return 0;
    const auto into = storeFor(bucket);
    for (const auto& kid : kids) {
        const auto key = vl::keykit::kev1::objectKey(kid);
        const auto found = envelopes_detail::AnyBucketStore(RecoveryGrants::holdersOf(bucket.vault_id, kid)).get(key, std::nullopt);
        if (!found || vl::keykit::kev1::kid(found->bytes) != kid)
            throw std::runtime_error("no other bucket of vault " + std::to_string(bucket.vault_id) +
                                     " holds the recovery envelope " + kid + " as it was written");
        try {
            (void)into->putOnce(key, found->bytes);
        } catch (const vl::vaultfmt::manifest::PreconditionFailed&) {
            // There already: its name is its hash.
        } catch (const vl::vaultfmt::manifest::ConditionsUnsupported& e) {
            throw std::runtime_error(storage::bucket_capability::noteChanged(bucket, e.what()));
        }
        RecoveryGrants::noteStored(bucket, kid);
    }
    log::Registry::crypto()->info("[vault::envelopes] Vault {}: copied {} recovery envelope(s) into another of its buckets",
                                  bucket.vault_id, kids.size());
    return static_cast<unsigned>(kids.size());
}

void record(const Pending& pending) {
    if (pending.empty()) return;
    db::query::vault::RecoveryGrants::recordEnvelopes(pending.vault_id, pending.version, pending.envelopes,
                                                      pending.bucket);
    log::Registry::crypto()->info("[vault::envelopes] Vault {}: wrote {} recovery envelope(s) for key version {}",
                                  pending.vault_id, pending.envelopes.size(), pending.version);
}

void discard(const Pending& pending) noexcept {
    if (!pending.store) return;
    for (const auto& e : pending.envelopes) {
        try {
            pending.store->remove(vl::keykit::kev1::objectKey(e.kid));
        } catch (const std::exception& ex) {
            log::Registry::crypto()->warn("[vault::envelopes] Vault {}: could not remove the unused envelope {}: {}",
                                          pending.vault_id, e.kid, ex.what());
        }
    }
}

unsigned wrapIntoDatabase(const uint32_t vaultId, const uint32_t version, const crypto::SecretKey& key) {
    std::set<std::string> heldFor;
    for (const auto& e : db::query::vault::RemoteAttach::envelopes(vaultId))
        if (e.key_version == version && !e.bytes.empty()) heldFor.insert(e.grant_id);
    const auto uid = envelopes_detail::vaultUidOf(vaultId);
    std::vector<db::query::vault::KeyEnvelope> written;
    for (const auto& g : db::query::vault::RecoveryGrants::usable(vaultId)) {
        if (heldFor.contains(g.grant_id) || !envelopes_detail::wrapAllowed(g) ||
            g.suite != static_cast<uint16_t>(vl::keykit::kev1::Suite::X25519))
            continue;
        auto env = vl::keykit::kev1::wrap(key.bytes(), vl::keykit::kev1::Suite::X25519, version, uid, g.public_key);
        const auto kid = vl::keykit::kev1::kid(env);
        written.push_back({g.grant_id, version, kid, std::move(env)});
    }
    if (written.empty()) return 0;
    for (const auto& e : written) db::query::vault::RecoveryGrants::holdEnvelope(vaultId, e);
    log::Registry::crypto()->info("[vault::envelopes] Vault {}: wrapped {} recovery envelope(s) of key version {} into "
                                  "the database", vaultId, written.size(), version);
    return static_cast<unsigned>(written.size());
}

unsigned writeFor(const uint32_t vaultId, const uint32_t version, const crypto::SecretKey& key,
                  const std::optional<model::RemoteRef> bucket) {
    const auto pending = put(vaultId, version, key, bucket);
    record(pending);
    return static_cast<unsigned>(pending.envelopes.size());
}

unsigned ensure(const uint32_t vaultId, const std::vector<uint32_t>& versions,
                const std::function<crypto::SecretKeyPtr(uint32_t)>& keyOf,
                const std::optional<model::RemoteRef> bucket) {
    if (db::query::vault::RecoveryGrants::usable(vaultId).empty()) return 0;
    unsigned written = 0;
    for (const auto v : versions) {
        if (v == 0) continue;
        auto missing = db::query::vault::RecoveryGrants::missingFor(vaultId, v);
        std::erase_if(missing, [](const db::query::vault::RecoveryGrant& g) { return !envelopes_detail::wrapAllowed(g); });
        if (missing.empty()) continue;
        const auto key = keyOf(v);
        if (!key) continue;
        written += writeFor(vaultId, v, *key, bucket);
    }
    return written;
}

namespace envelopes_detail {

// The versions the vault itself needs: the current one, an unfinished rotation's, and those of live files and of recovery
// data.
std::vector<uint32_t> versionsInUse(const uint32_t vaultId, const uint32_t current) {
    using KeyQ = db::query::vault::Key;
    std::vector<uint32_t> out;
    const auto add = [&](const uint32_t v) {
        if (v != 0 && std::ranges::find(out, v) == out.end()) out.push_back(v);
    };
    add(current);
    for (const auto v : KeyQ::rotationPendingKeyVersions(vaultId)) add(v);
    const auto salvaged = KeyQ::salvageVersions(vaultId);
    for (const auto v : KeyQ::liveFileKeyVersions(vaultId))
        if (v < current && std::ranges::find(salvaged, v) == salvaged.end()) add(v);
    for (const auto v : KeyQ::recoveryReferencedKeyVersions(vaultId)) add(v);
    return out;
}

std::vector<uint32_t> onlyInBuckets(const uint32_t vaultId, const std::vector<uint32_t>& needed, const uint32_t current) {
    auto out = needed;
    for (const auto v : versionsInUse(vaultId, current)) std::erase(out, v);
    return out;
}

}

Material material(const uint32_t vaultId, const std::vector<uint32_t>& needed, const uint32_t current) {
    using db::query::vault::RecoveryGrants;
    Material m;
    const auto s3 = std::dynamic_pointer_cast<model::S3Vault>(db::query::vault::Vault::getVault(vaultId));
    m.required = s3 && s3->encrypt_upstream;
    m.recipients = static_cast<unsigned>(RecoveryGrants::usable(vaultId).size());
    if (m.recipients > 0) m.uncovered = RecoveryGrants::uncovered(vaultId, needed);
    // Not for a version only a bucket still names: the part of a manifest that never changes keeps its key, and another
    // rotation wouldn't take it from anyone.
    auto inUse = needed;
    for (const auto v : envelopes_detail::onlyInBuckets(vaultId, needed, current)) std::erase(inUse, v);
    m.rotation_needed = RecoveryGrants::revokedWithAccess(vaultId, inUse);
    const auto exported = db::query::vault::Key::exportRecord(vaultId);
    m.export_current = current != 0 && exported.version && *exported.version == current;

    if (m.recipients > 0 && m.uncovered.empty()) m.state = kMaterialRecipient;
    else if (m.export_current) m.state = kMaterialExport;
    else if (m.required) m.state = kMaterialMissing;
    else m.state = kMaterialNotRequired;

    if (m.state == kMaterialMissing) {
        const std::string exports = exported.version ? "the last key export is not of the current key version"
                                                     : "its keys were never exported";
        if (m.recipients > 0)
            m.detail = "recovery envelopes are missing for key version(s) " + envelopes_detail::versionList(m.uncovered) +
                       " (the next sync pass writes them once the bucket is reachable), and " +
                       exports;
        else
            m.detail = "no recovery recipient is enrolled and " + exports + ": "
                       "if this host's database or TPM is lost, the vault can't be decrypted. Enroll a recovery "
                       "recipient (vh vault keys recipient add) or export the keys (vh vault keys export)";
    }
    if (m.rotation_needed) {
        if (!m.detail.empty()) m.detail += ". ";
        m.detail += "A revoked recovery recipient still holds envelopes of key versions the vault uses: rotate the key "
                    "(vh vault keys rotate) to cut its access to new data off";
    }
    return m;
}

Material material(const uint32_t vaultId) {
    using KeyQ = db::query::vault::Key;
    uint32_t current = 0;
    if (const auto rec = KeyQ::getVaultKey(vaultId)) current = rec->version;
    else if (const auto refs = KeyQ::referencedKeyVersions(vaultId); !refs.empty()) current = refs.back();
    auto needed = envelopes_detail::versionsInUse(vaultId, current);
    for (const auto v : KeyQ::bucketKeyVersions(vaultId))
        if (std::ranges::find(needed, v) == needed.end()) needed.push_back(v);
    return material(vaultId, needed, current);
}

}
