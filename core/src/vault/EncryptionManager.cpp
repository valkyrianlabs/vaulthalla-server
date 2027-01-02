#include "vault/EncryptionManager.hpp"

#include "db/query/mirror/MirrorVault.hpp"
#include "mirror/rotate/Rotate.hpp"
#include "mirror/start/Guard.hpp"
#include "vault/Content.hpp"
#include "vault/Facts.hpp"
#include "crypto/SecretBytes.hpp"
#include "db/query/vault/Vault.hpp"
#include "vault/model/Vault.hpp"
#include "crypto/util/encrypt.hpp"
#include "crypto/util/Gcm.hpp"
#include "log/Registry.hpp"
#include "db/query/vault/Key.hpp"
#include "vault/model/Key.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/Master.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "fs/model/File.hpp"
#include "fs/PlaintextSource.hpp"
#include "sync/vault_manifest/Replicas.hpp"

#include <sodium.h>
#include <openssl/evp.h>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <system_error>
#include <paths.h>
#include <ranges>
#include <iterator>
#include <fmt/format.h>

using namespace vh::vault;
using namespace vh::crypto;
using namespace vh::crypto::util;
using namespace vh::fs::model;

namespace vh::vault::encryption_manager_envelopes {

// Commits key version `expected` of the vault through `commit` (which returns the version the database assigned) with
// the version's recovery envelopes already in the bucket (vault/RecoveryEnvelopes.hpp, #370): a version never seals a
// file before its envelopes exist. A failed PUT throws before anything is committed.
unsigned int commitWithEnvelopes(const unsigned int vaultId, const unsigned int expected, const SecretKey& key,
                                 const std::function<unsigned int()>& commit) {
    const auto pending = envelopes::put(vaultId, expected, key);
    unsigned int version = 0;
    try {
        version = commit();
    } catch (...) {
        envelopes::discard(pending);
        throw;
    }
    try {
        if (version == expected) {
            envelopes::record(pending);
        } else {
            envelopes::discard(pending);
            (void)envelopes::writeFor(vaultId, version, key);
        }
    } catch (const std::exception& e) {
        // The version is committed; the next sync pass writes what is missing (status reports it until then).
        log::Registry::crypto()->error("[VaultEncryptionManager] Vault {}: recovery envelopes of key version {} were "
                                       "not recorded: {}", vaultId, version, e.what());
    }
    return version;
}

}

KeyVersionUnavailable::KeyVersionUnavailable(const unsigned int vaultId, const unsigned int version)
    : std::runtime_error(fmt::format("Vault {} does not hold key version {}", vaultId, version)), Reasoned(diag::Code::KeyMissing),
      vaultId_(vaultId), version_(version) {}

KeyUnavailable::KeyUnavailable(const unsigned int vaultId, std::string code, const std::string& what)
    : std::runtime_error(what), Reasoned(diag::Code::KeyMissing), vaultId_(vaultId), code_(std::move(code)) {}

namespace {
std::string keyImportHint(const unsigned int vaultId) {
    return fmt::format("Restore it from a key export or backup: vh vault keys import {} --file <export.json>", vaultId);
}

// The row's key in locked memory; the unwrapped bytes are wiped on every path.
// The vault master that wraps the row (its master_version) is opened first and outside the try: a lost master is
// MasterSecretLost, never a damaged row.
SecretKeyPtr unsealKeyRowOrThrow(const unsigned int vaultId, const vh::vault::model::Key& rec) {
    const auto master = vh::vault::master::provider(rec.master_version);
    const WipedKeyCopy raw([&] {
        try {
            return decrypt_aes256_gcm(rec.encrypted_key, master->getMasterKey(), rec.iv);
        } catch (const std::exception& e) {
            throw KeyUnavailable(vaultId, "key_unsealable",
                                 fmt::format("Key version {} of vault {} does not unseal under this host's vault "
                                             "master ({}): the master key changed or the key row is damaged. {}",
                                             rec.version, vaultId, e.what(), keyImportHint(vaultId)));
        }
    }());
    if (raw.bytes.size() != AES_KEY_SIZE)
        throw KeyUnavailable(vaultId, "key_unsealable",
                             fmt::format("Key version {} of vault {} is not a 32-byte AES key. {}", rec.version,
                                         vaultId, keyImportHint(vaultId)));
    return std::make_shared<const SecretKey>(raw.bytes);
}
}

EncryptionManager::EncryptionManager(const unsigned int vault_id, const std::optional<vh::crypto::id::ObjectUid> vaultUid)
    : sealed_(true), vault_id_(vault_id) {
    (void)master::provider(master::currentVersion());  // MasterSecretLost here, as before, when the master is gone
    if (vaultUid) {
        vaultUid_ = *vaultUid;
    } else {
        const auto vault = db::query::vault::Vault::getVault(vault_id);
        if (!vault || !vault->uid)
            throw diag::Error({.code = diag::Code::KeyMissing}, fmt::format("Vault {} has no uid: its content can't be sealed", vault_id));
        vaultUid_ = *vault->uid;
    }
    load_key();
}

EncryptionManager::EncryptionManager(ForTesting, const unsigned int vault_id, const std::span<const uint8_t> key,
                                     const unsigned int version, const std::span<const uint8_t> oldKey)
    : vault_id_(vault_id), vaultUid_(testVaultUid(vault_id)), version_(version),
      key_(std::make_shared<const SecretKey>(key)) {
    if (!oldKey.empty()) {
        old_key_ = std::make_shared<const SecretKey>(oldKey);
        rotation_in_progress_.store(true);
    }
}

vh::crypto::id::ObjectUid EncryptionManager::testVaultUid(const unsigned int vault_id) {
    vh::crypto::id::ObjectUid uid{};
    uid.fill(0x5a);
    uid[0] = static_cast<uint8_t>(vault_id >> 24);
    uid[1] = static_cast<uint8_t>(vault_id >> 16);
    uid[2] = static_cast<uint8_t>(vault_id >> 8);
    uid[3] = static_cast<uint8_t>(vault_id);
    return uid;
}

vh::crypto::id::ObjectUid EncryptionManager::objectUidFor(const std::shared_ptr<File>& f) {
    if (!f->object_uid) f->object_uid = vh::crypto::id::newObjectUid();
    return *f->object_uid;
}

void EncryptionManager::addHistoricalKeyForTesting(const unsigned int version, const std::span<const uint8_t> key) {
    if (sealed_) throw std::logic_error("addHistoricalKeyForTesting is for ForTesting managers only");
    std::scoped_lock lock(historicalMutex_);
    testHistorical_[version] = std::make_shared<const SecretKey>(key);
}

unsigned int EncryptionManager::get_key_version() const {
    std::shared_lock lock(keyMutex_);
    return version_;
}

bool EncryptionManager::rotation_in_progress() const { return rotation_in_progress_.load(); }

EncryptionManager::CurrentKey EncryptionManager::currentKey() const {
    std::shared_lock lock(keyMutex_);
    if (!key_) throw diag::Error({.code = diag::Code::KeyMissing}, "Vault key is not initialized");
    return {key_, version_};
}

void EncryptionManager::load_key() {
    if (!sealed_) throw std::logic_error("load_key requires a TPM-backed EncryptionManager");
    const bool rotating = db::query::vault::Key::keyRotationInProgress(vault_id_);
    const auto rec = db::query::vault::Key::getVaultKey(vault_id_);

    if (!rec) {
        // Never mint a key for a vault whose data is sealed under one: the new key could decrypt none of it, and an
        // import of the real key would then be refused as replacing a working key.
        if (const auto sealed = db::query::vault::Key::sealedContentSummary(vault_id_)) {
            const auto msg = fmt::format("Vault {} has sealed content ({}) but no key record; refusing to create a new "
                                         "key that could never decrypt it. {}", vault_id_, *sealed, keyImportHint(vault_id_));
            log::Registry::crypto()->error("[VaultEncryptionManager] {}", msg);
            throw KeyUnavailable(vault_id_, "key_missing", msg);
        }

        // First time: generate and seal new vault key
        const auto vaultKey = SecretKey::random();
        const auto provenance = attestation::provenanceOf(vault_id_, 1, vaultKey->bytes());

        const auto key = std::make_shared<vault::model::Key>();
        key->vaultId = vault_id_;
        {
            const master::Writer writer;  // the row is written under the master it was wrapped with
            auto wrapped = writer.wrap(vaultKey->bytes());
            key->encrypted_key = std::move(wrapped.encrypted_key);
            key->iv = std::move(wrapped.iv);
            key->master_version = wrapped.master_version;
            key->version = encryption_manager_envelopes::commitWithEnvelopes(
                vault_id_, 1, *vaultKey, [&] { return db::query::vault::Key::addVaultKey(key, provenance); });
        }

        {
            std::unique_lock lock(keyMutex_);
            version_ = key->version;
            key_ = vaultKey;
            old_key_.reset();
        }
        rotation_in_progress_.store(false);
        const auto msg = fmt::format("[VaultEncryptionManager] Created new sealed AES256-GCM key for vault {} with version {}",
                                     vault_id_, key->version);
        log::Registry::audit()->info(msg);
        log::Registry::crypto()->info(msg);
        return;
    }

    auto current = unsealKeyRowOrThrow(vault_id_, *rec);
    attestation::backfill(*rec, current->bytes());

    SecretKeyPtr previous;
    if (rotating) {
        std::shared_ptr<vault::model::Key> oldKey;
        try {
            oldKey = db::query::vault::Key::getRotationInProgressOldKey(vault_id_);
        } catch (const std::exception&) {}
        if (!oldKey)
            throw KeyUnavailable(vault_id_, "version_missing",
                                 fmt::format("Vault {} is rotating its key but the outgoing key is missing. {}",
                                             vault_id_, keyImportHint(vault_id_)));
        previous = unsealKeyRowOrThrow(vault_id_, *oldKey);
        attestation::backfill(*oldKey, previous->bytes());
        log::Registry::crypto()->debug("[VaultEncryptionManager] Loaded old key for vault {} during rotation", vault_id_);
    }

    // Live files sealed under a version this vault no longer holds (a database restored from before a rotation lost
    // its row): starting would serve undecryptable files, so the vault waits for an import. A version a key salvage
    // names doesn't wait: its files were re-keyed by the salvage or are unrecoverable (key-backup.md "Salvage").
    const auto salvaged = db::query::vault::Key::salvageVersions(vault_id_);
    for (const auto v : db::query::vault::Key::liveFileKeyVersions(vault_id_)) {
        if (v == rec->version || (rotating && v + 1 == rec->version)) continue;
        if (std::ranges::find(salvaged, v) != salvaged.end()) continue;
        if (!db::query::vault::Key::hasRetiredKeyVersion(vault_id_, v))
            throw KeyUnavailable(vault_id_, "version_missing",
                                 fmt::format("Files of vault {} are sealed under key version {}, which this host no "
                                             "longer holds. {}", vault_id_, v, keyImportHint(vault_id_)));
    }

    {
        std::unique_lock lock(keyMutex_);
        version_ = rec->version;
        key_ = std::move(current);
        old_key_ = std::move(previous);
    }
    rotation_in_progress_.store(rotating);
}

void EncryptionManager::prepare_key_rotation() {
    if (!sealed_) throw std::logic_error("prepare_key_rotation requires a TPM-backed EncryptionManager");
    // Only a solo vault mints key versions (design/cloud/mirrors.md, as amended: no replica keys yet).
    sync::replicas::refuseIfReplicated(vault_id_, "a key rotation", sync::replicas::kRotateHow);
    // A copy of another server's vault never rotates here; a mirrored core delivers the new version to its mirror
    // before committing it (below).
    if (const auto row = db::query::mirror::MirrorVaults::get(vault_id_); row && row->role != "core")
        vh::mirror::start::refuseIfMirrored(vault_id_, "a key rotation");
    if (db::query::vault::Key::keyRotationInProgress(vault_id_)) {
        log::Registry::crypto()->warn("[VaultEncryptionManager] Key rotation already in progress for vault {}", vault_id_);
        return;
    }

    log::Registry::crypto()->debug("[VaultEncryptionManager] Preparing key rotation for vault {}", vault_id_);

    const auto next = SecretKey::random();

    const auto key = std::make_shared<vault::model::Key>();
    key->vaultId = vault_id_;
    // Provenance of both versions (signing reads the database, so before the rotation's transaction).
    const auto [outgoingKey, outgoingVersion] = currentKey();
    const db::query::vault::Key::NewVersion expected{
        .version = outgoingVersion + 1,
        .provenance = attestation::provenanceOf(vault_id_, outgoingVersion + 1, next->bytes())};
    const db::query::vault::Key::Outgoing outgoing{
        .version = outgoingVersion,
        .provenance = attestation::provenanceOf(vault_id_, outgoingVersion, outgoingKey->bytes())};
    // A mirrored vault: the mirror holds the new version before anything is sealed under it (or nothing happens).
    vh::mirror::rotate::deliverBeforeRotation(vault_id_, expected.version, next->bytes(),
                                              expected.provenance.value_or(db::query::vault::Key::Provenance{}));
    // Persist first: if this throws, the in-memory keys are untouched.
    {
        const master::Writer writer;
        auto wrapped = writer.wrap(next->bytes());
        key->encrypted_key = std::move(wrapped.encrypted_key);
        key->iv = std::move(wrapped.iv);
        key->master_version = wrapped.master_version;
        key->version = encryption_manager_envelopes::commitWithEnvelopes(
            vault_id_, expected.version, *next,
            [&] { return db::query::vault::Key::rotateVaultKey(key, expected, outgoing); });
    }

    {
        std::unique_lock lock(keyMutex_);
        old_key_ = key_;
        key_ = next;
        version_ = key->version;
        rotation_in_progress_.store(true);
    }

    const auto msg = fmt::format("[VaultEncryptionManager] Prepared key rotation for vault {} with new version {}",
                                         vault_id_, key->version);
    log::Registry::audit()->info(msg);
    log::Registry::crypto()->info(msg);
}

unsigned int EncryptionManager::mintSalvageKey(const unsigned int vaultId, const unsigned int expectedVersion,
                                               const bool outgoingHeld) {
    sync::replicas::refuseIfReplicated(vaultId, "a key salvage (it mints a key version)", sync::replicas::kRotateHow);
    vh::mirror::start::refuseIfMirrored(vaultId, "a key salvage (it mints a key version)");
    const auto next = SecretKey::random();
    const auto key = std::make_shared<vault::model::Key>();
    key->vaultId = vaultId;
    const db::query::vault::Key::NewVersion expected{
        .version = expectedVersion, .provenance = attestation::provenanceOf(vaultId, expectedVersion, next->bytes())};
    {
        const master::Writer writer;
        auto wrapped = writer.wrap(next->bytes());
        key->encrypted_key = std::move(wrapped.encrypted_key);
        key->iv = std::move(wrapped.iv);
        key->master_version = wrapped.master_version;
        key->version = encryption_manager_envelopes::commitWithEnvelopes(
            vaultId, expectedVersion, *next,
            [&] { return db::query::vault::Key::rotateVaultKey(key, expected, std::nullopt, true, !outgoingHeld); });
    }

    const auto msg = fmt::format("[VaultEncryptionManager] Created salvage key version {} for vault {}", key->version,
                                 vaultId);
    log::Registry::audit()->info(msg);
    log::Registry::crypto()->info(msg);
    return key->version;
}

void EncryptionManager::finish_key_rotation() {
    if (!db::query::vault::Key::keyRotationInProgress(vault_id_)) {
        log::Registry::crypto()->warn("[VaultEncryptionManager] No key rotation in progress for vault {}", vault_id_);
        return;
    }

    db::query::vault::Key::markKeyRotationFinished(vault_id_);
    unsigned int version = 0;
    {
        std::unique_lock lock(keyMutex_);
        old_key_.reset();  // wiped once the last in-flight snapshot is released
        rotation_in_progress_.store(false);
        version = version_;
    }

    const auto msg = fmt::format("[VaultEncryptionManager] Finished key rotation for vault {} with version {}",
                                         vault_id_, version);
    log::Registry::audit()->info(msg);
    log::Registry::crypto()->info(msg);
}

std::vector<uint8_t> EncryptionManager::rotateDecryptEncrypt(const std::vector<uint8_t>& ciphertext, const std::shared_ptr<File>& f) const {
    try {
        SecretKeyPtr oldKey, newKey;
        unsigned int version = 0;
        {
            std::shared_lock lock(keyMutex_);
            oldKey = old_key_;
            newKey = key_;
            version = version_;
        }

        if (f->encrypted_with_key_version == version) {
            log::Registry::crypto()->debug("[VaultEncryptionManager] Key version {} is current for vault {}, no rotation needed",
                                         f->encrypted_with_key_version, vault_id_);
            return ciphertext;
        }

        if (!rotation_in_progress_.load() || !oldKey) {
            const auto msg = fmt::format(
                "[VaultEncryptionManager] Key rotation not in progress for vault {}, but key version {} is not current",
                vault_id_, f->encrypted_with_key_version);
            log::Registry::audit()->warn(msg);
            log::Registry::crypto()->warn(msg);
            throw std::runtime_error("Key rotation not in progress, cannot rotate key");
        }

        if (f->encrypted_with_key_version != version - 1)
            log::Registry::crypto()->warn("[VaultEncryptionManager] Key version {} is not the previous version {}, using the previous key",
                                        f->encrypted_with_key_version, version - 1);

        const WipedKeyCopy decrypted(content::openBuffer(
            ciphertext, {.vaultUid = vaultUid_, .generation = f->encryption_iv, .keyVersion = f->encrypted_with_key_version},
            *oldKey));
        auto sealed = content::sealBuffer(decrypted.bytes, *newKey, version, vaultUid_, objectUidFor(f));
        if (sealed.bytes.size() != content::newSealedSize(decrypted.bytes.size())) {
            log::Registry::crypto()->error("[VaultEncryptionManager] Encrypted data size mismatch after key rotation");
            throw std::runtime_error("Encrypted data size mismatch after key rotation");
        }

        const auto before = f->encryption_iv;
        f->encryption_iv = std::move(sealed.generation);
        f->encrypted_with_key_version = version;
        f->facts = facts::known(*newKey, f->encryption_iv, facts::digestOf(decrypted.bytes), before);
        auto encrypted = std::move(sealed.bytes);

        return encrypted;
    } catch (const std::exception& e) {
        log::Registry::crypto()->error("[VaultEncryptionManager] Exception during key rotation: {}", e.what());
        throw std::runtime_error("Key rotation failed: " + std::string(e.what()));
    }
}

std::vector<uint8_t> EncryptionManager::encrypt(const std::vector<uint8_t>& plaintext, const std::shared_ptr<File>& f) const {
    if (!f) throw std::invalid_argument("Cannot encrypt without file metadata");
    const auto [key, version] = currentKey();
    auto sealed = content::sealBuffer(plaintext, *key, version, vaultUid_, objectUidFor(f));
    f->encryption_iv = std::move(sealed.generation);
    f->encrypted_with_key_version = version;
    f->facts = facts::known(*key, f->encryption_iv, facts::digestOf(plaintext));
    return std::move(sealed.bytes);
}

void EncryptionManager::encryptToFile(
    const vh::fs::PlaintextSource& source,
    const std::filesystem::path& ciphertextPath,
    const std::shared_ptr<File>& f) const {
    if (!f) throw std::invalid_argument("Cannot encrypt file without file metadata");
    const auto [key, version] = currentKey();
    facts::Hash hash;
    f->encryption_iv = content::sealSourceToFile(source, ciphertextPath, *key, version, vaultUid_, objectUidFor(f), &hash);
    f->encrypted_with_key_version = version;
    f->facts = facts::known(*key, f->encryption_iv, hash.digest());
}

void EncryptionManager::encryptFileToFile(
    const std::filesystem::path& plaintextPath,
    const std::filesystem::path& ciphertextPath,
    const std::shared_ptr<File>& f) const {
    encryptToFile(vh::fs::sourceOf(plaintextPath), ciphertextPath, f);
}

SecretKeyPtr EncryptionManager::keySnapshot(const unsigned int keyVersion) const {
    unsigned int current = 0;
    {
        std::shared_lock lock(keyMutex_);
        if (!key_) throw diag::Error({.code = diag::Code::KeyMissing}, "Vault key is not initialized");

        if (rotation_in_progress_.load()) {
            if (!old_key_) throw diag::Error({.code = diag::Code::KeyMissing}, "Key rotation in progress but keys are not set");
            if (keyVersion == version_) return key_;
            if (keyVersion + 1 == version_) return old_key_;
        } else if (keyVersion == version_) {
            return key_;
        }
        current = version_;
    }

    // A mirrored vault (design/peers/mirror.md "Key rotation"): the core rotates, and this server holds the outgoing
    // version (and a version the core delivered ahead of its rotation) while the re-sealed files arrive; they stay
    // readable under the version they were sealed with. Any other vault reads its current key only.
    if (sealed_ && keyVersion != 0 && db::query::mirror::MirrorVaults::get(vault_id_))
        if (hasKeyVersion(keyVersion)) return historicalKeySnapshot(keyVersion);

    log::Registry::crypto()->warn("[VaultEncryptionManager] Key version mismatch: expected {}, got {} for vault {}",
                                  current, keyVersion, vault_id_);
    throw diag::Error({.code = diag::Code::KeyMissing}, "Key version mismatch");
}

SecretKeyPtr EncryptionManager::liveKeyFor(const unsigned int keyVersion) const {
    std::shared_lock lock(keyMutex_);
    if (key_ && keyVersion == version_) return key_;
    if (old_key_ && keyVersion + 1 == version_) return old_key_;
    return nullptr;
}

SecretKeyPtr EncryptionManager::cachedHistoricalKey(const unsigned int keyVersion) const {
    std::scoped_lock lock(historicalMutex_);
    if (const auto it = testHistorical_.find(keyVersion); it != testHistorical_.end()) return it->second;

    const auto now = std::chrono::steady_clock::now();
    evictIdleLocked(now);
    const auto it = historicalCache_.find(keyVersion);
    if (it == historicalCache_.end()) return nullptr;
    it->second.lastUsed = now;
    return it->second.key;
}

std::size_t EncryptionManager::evictIdleLocked(const std::chrono::steady_clock::time_point now) const {
    return std::erase_if(historicalCache_, [&](const auto& kv) { return now - kv.second.lastUsed > kHistoricalCacheIdle; });
}

std::size_t EncryptionManager::evictIdleHistoricalKeys(const std::chrono::steady_clock::time_point now) const {
    std::scoped_lock lock(historicalMutex_);
    return evictIdleLocked(now);
}

void EncryptionManager::cacheHistoricalKeyForTesting(const unsigned int version, const std::span<const uint8_t> key,
                                                     const std::chrono::steady_clock::time_point lastUsed) {
    std::scoped_lock lock(historicalMutex_);
    historicalCache_[version] = {std::make_shared<const SecretKey>(key), lastUsed};
}

std::size_t EncryptionManager::cachedHistoricalKeyCount() const {
    std::scoped_lock lock(historicalMutex_);
    return historicalCache_.size();
}

void EncryptionManager::cacheHistoricalKey(const unsigned int keyVersion, const SecretKeyPtr& key) const {
    std::scoped_lock lock(historicalMutex_);
    historicalCache_[keyVersion] = {key, std::chrono::steady_clock::now()};
    while (historicalCache_.size() > kHistoricalCacheSize) {
        const auto lru = std::ranges::min_element(historicalCache_, {}, [](const auto& kv) { return kv.second.lastUsed; });
        historicalCache_.erase(lru);  // outstanding snapshots keep their key until released, then it is wiped
    }
}

SecretKeyPtr EncryptionManager::historicalKeySnapshot(const unsigned int keyVersion) const {
    if (auto live = liveKeyFor(keyVersion)) return live;
    if (auto cached = cachedHistoricalKey(keyVersion)) return cached;
    if (keyVersion == 0 || !sealed_) throw KeyVersionUnavailable(vault_id_, keyVersion);

    const auto rec = db::query::vault::Key::getRetiredVaultKey(vault_id_, keyVersion);
    if (!rec) {
        // A rotation may have moved the version between the two lookups; it is in memory then.
        if (auto live = liveKeyFor(keyVersion)) return live;
        throw KeyVersionUnavailable(vault_id_, keyVersion);
    }

    const WipedKeyCopy raw(master::unwrap(rec->encrypted_key, rec->iv, rec->master_version));
    if (raw.bytes.size() != AES_KEY_SIZE)
        throw diag::Error({.code = diag::Code::KeyMissing}, fmt::format("Retired key version {} of vault {} is not 32 bytes", keyVersion, vault_id_));
    attestation::backfill(*rec, raw.bytes);
    auto key = std::make_shared<const SecretKey>(raw.bytes);
    cacheHistoricalKey(keyVersion, key);
    log::Registry::crypto()->info("[VaultEncryptionManager] Unsealed retired key version {} of vault {} for recovery",
                                  keyVersion, vault_id_);
    return key;
}

std::vector<unsigned int> EncryptionManager::retainedKeyVersions() const {
    std::vector<unsigned int> out;
    {
        std::shared_lock lock(keyMutex_);
        if (key_) out.push_back(version_);
        if (old_key_ && version_ > 0) out.push_back(version_ - 1);
    }
    {
        std::scoped_lock lock(historicalMutex_);
        for (const auto& version : testHistorical_ | std::views::keys) out.push_back(version);
    }
    if (sealed_) std::ranges::copy(db::query::vault::Key::retiredKeyVersions(vault_id_), std::back_inserter(out));
    std::ranges::sort(out);
    const auto dup = std::ranges::unique(out);
    out.erase(dup.begin(), dup.end());
    return out;
}

bool EncryptionManager::hasKeyVersion(const unsigned int keyVersion) const {
    if (keyVersion == 0) return false;
    if (liveKeyFor(keyVersion)) return true;
    {
        std::scoped_lock lock(historicalMutex_);
        if (testHistorical_.contains(keyVersion) || historicalCache_.contains(keyVersion)) return true;
    }
    return sealed_ && db::query::vault::Key::hasRetiredKeyVersion(vault_id_, keyVersion);
}

EncryptionManager::ReferencedHistoricalKeys EncryptionManager::referencedHistoricalKeys() const {
    ReferencedHistoricalKeys out;
    if (!sealed_) return out;
    const auto current = get_key_version();
    for (const auto version : db::query::vault::Key::recoveryReferencedKeyVersions(vault_id_)) {
        if (version == current) continue;
        const auto record = db::query::vault::Key::getRetiredVaultKey(vault_id_, version);
        if (!record) {
            out.missing.push_back(version);
            continue;
        }
        out.keys.push_back({version, historicalKeySnapshot(version), record->created_at, record->updated_at});
    }
    return out;
}

void EncryptionManager::resealFileToCurrent(const std::filesystem::path& src, const std::string& srcGeneration,
                                            const unsigned int srcKeyVersion, const std::filesystem::path& dst,
                                            const std::shared_ptr<File>& f) const {
    if (!f) throw std::invalid_argument("Cannot re-seal a file without file metadata");

    if (srcGeneration.empty()) {
        // Every empty file is stored unencrypted (no generation, version 0, zero bytes); anything else is plaintext.
        if (std::filesystem::file_size(src) != 0)
            throw std::invalid_argument("Refusing to re-seal an unencrypted generation: " + src.string());
        if (dst.has_parent_path()) std::filesystem::create_directories(dst.parent_path());
        const int fd = ::open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) throw std::system_error(errno, std::generic_category(), "open " + dst.string());
        ::close(fd);
        f->encryption_iv.clear();
        f->encrypted_with_key_version = 0;
        return;
    }

    const auto oldKey = historicalKeySnapshot(srcKeyVersion);
    const auto [newKey, version] = currentKey();
    facts::Hash hash;
    f->encryption_iv = content::resealFile(
        src, {.vaultUid = vaultUid_, .generation = srcGeneration, .keyVersion = srcKeyVersion}, *oldKey, dst, *newKey,
        version, objectUidFor(f), &hash);
    f->encrypted_with_key_version = version;
    f->facts = facts::known(*newKey, f->encryption_iv, hash.digest(), srcGeneration);
}

std::vector<uint8_t> EncryptionManager::resealToCurrent(const std::vector<uint8_t>& ciphertext,
                                                        const std::string& srcGeneration, const unsigned int srcKeyVersion,
                                                        const std::shared_ptr<File>& f) const {
    if (!f) throw std::invalid_argument("Cannot re-seal a file without file metadata");

    if (srcGeneration.empty()) {
        if (!ciphertext.empty()) throw std::invalid_argument("Refusing to re-seal an unencrypted generation");
        f->encryption_iv.clear();
        f->encrypted_with_key_version = 0;
        return {};
    }

    const auto oldKey = historicalKeySnapshot(srcKeyVersion);
    const auto [newKey, version] = currentKey();
    const WipedKeyCopy plain(content::openBuffer(
        ciphertext, {.vaultUid = vaultUid_, .generation = srcGeneration, .keyVersion = srcKeyVersion}, *oldKey));
    auto sealed = content::sealBuffer(plain.bytes, *newKey, version, vaultUid_, objectUidFor(f));
    f->encryption_iv = std::move(sealed.generation);
    f->encrypted_with_key_version = version;
    f->facts = facts::known(*newKey, f->encryption_iv, facts::digestOf(plain.bytes), srcGeneration);
    return std::move(sealed.bytes);
}

std::vector<uint8_t> EncryptionManager::decrypt(const std::vector<uint8_t>& ciphertext, const std::string& generation,
                                                const unsigned int keyVersion) const {
    const auto key = keySnapshot(keyVersion);
    return content::openBuffer(ciphertext, {.vaultUid = vaultUid_, .generation = generation, .keyVersion = keyVersion},
                               *key);
}

void EncryptionManager::decryptFileTo(
    const std::filesystem::path& ciphertextPath,
    const std::function<void(std::span<const uint8_t>)>& sink,
    const std::string& generation,
    const unsigned int keyVersion) const {
    const auto key = keySnapshot(keyVersion);
    content::openFileTo(ciphertextPath, {.vaultUid = vaultUid_, .generation = generation, .keyVersion = keyVersion},
                        *key, sink);
}

bool EncryptionManager::verifyFile(const std::filesystem::path& path, const uint64_t plaintextSize,
                                   const std::string& generation, const unsigned int keyVersion) const {
    const auto key = keySnapshot(keyVersion);
    return content::verifyFile(path, plaintextSize,
                               {.vaultUid = vaultUid_, .generation = generation, .keyVersion = keyVersion}, *key);
}

std::vector<uint8_t> EncryptionManager::get_key(const std::string& callingFunctionName) const {
    const auto key = currentKey().key;

    const auto msg = fmt::format("[VaultEncryptionManager] Returning key for vault {} in function: {}",
                           vault_id_, callingFunctionName);
    log::Registry::crypto()->debug(msg);
    log::Registry::audit()->debug(msg);

    return {key->bytes().begin(), key->bytes().end()};
}
