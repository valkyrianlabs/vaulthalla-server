#include "ops/VaultRecover.hpp"

#include "cloud/AccountPin.hpp"
#include "db/query/vault/Remote.hpp"
#include "ops/CloudKeys.hpp"

#include "audit/Trail.hpp"
#include "auth/stepup/StepUp.hpp"
#include "crypto/SecretKey.hpp"
#include "crypto/id/Generator.hpp"
#include <vl/keykit/kev1.hpp>
#include "db/query/device/Device.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/Transactions.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/Recover.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Path.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "mirror/opaque/ClaimEnvelope.hpp"
#include "mirror/opaque/ClaimToken.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Rebind.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "peer/Links.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/PeerPolicy.hpp"
#include "ops/Peers.hpp"
#include "ops/Vaults.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/BucketCapability.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ManifestStore.hpp"
#include <vl/keykit/uid.hpp>
#include <vl/vaultfmt/manifest/Objects.hpp>
#include <vl/vaultfmt/manifest/Store.hpp>
#include "vault/APIKeyManager.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/KeyCheck.hpp"
#include "vault/Master.hpp"
#include "vault/Recover.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/opaque/Store.hpp"

#include <fmt/format.h>
#include <paths.h>
#include <fmt/ranges.h>
#include <sodium.h>

#include <algorithm>
#include <filesystem>
#include <functional>
#include <mutex>
#include <set>

namespace vh::ops::vault_recover {

namespace vault_recover_detail {

namespace mf = vl::vaultfmt::manifest;
namespace rec = vault::recover;
using vault_keys::Channel;

std::mutex seamMutex;
StoreFactory storeFactory;
EngineHook engineHook;

std::string versionList(const std::vector<uint32_t>& v) {
    if (v.empty()) return "none";
    std::string out;
    for (const auto x : v) out += (out.empty() ? "" : ", ") + std::to_string(x);
    return out;
}

std::shared_ptr<mf::ObjectStore> storeFor(const unsigned int apiKeyId, const std::string& bucket) {
    {
        std::scoped_lock lock(seamMutex);
        if (storeFactory) return storeFactory(apiKeyId, bucket);
    }
    const auto& keys = runtime::Deps::get().apiKeyManager;
    if (!keys) throw Conflict("the API key manager is not available");
    const auto key = keys->getAPIKey(apiKeyId);
    if (!key) throw NotFound("API key not found: " + std::to_string(apiKeyId));
    auto controller = std::make_shared<storage::s3::Controller>(key, bucket);
    // The opaque_v1 request rules (spec 01 §4.3): a restore names nothing but o/, .vaulthalla/ and no metadata.
    controller->setOpaqueLayout(true);
    // No probe here (a dry run writes nothing): a root published on a bucket without conditional writes says so
    // (`publish: version_log`), and vl::vaultfmt::manifest::load then reads the canonical head by rule C1 (spec 06 §5.3).
    return std::make_shared<storage::s3::ManifestStore>(std::move(controller));
}

std::vector<std::vector<uint8_t>> selfKeys() {
    std::vector<std::vector<uint8_t>> out;
    for (const auto& k : db::query::vault::Key::attestationKeys()) out.push_back(k.public_key);
    return out;
}

std::string hexOf(std::span<const uint8_t> bytes) {
    std::string out;
    for (const auto b : bytes) out += fmt::format("{:02x}", b);
    return out;
}

std::optional<std::vector<uint8_t>> b64(const std::string& text) {
    std::vector<uint8_t> out(text.size());
    std::size_t len = 0;
    if (sodium_base642bin(out.data(), out.size(), text.data(), text.size(), nullptr, &len, nullptr,
                          sodium_base64_VARIANT_ORIGINAL) != 0)
        return std::nullopt;
    out.resize(len);
    return out;
}

// The grants the root lists that this node can re-enroll: class customer, suite 1, with a public key the root or the
// kit supplies (the kit's own recipient: its seed derives the key).
std::vector<db::query::vault::RecoverGrant> grantsOf(const rec::Plan& plan, const rec::Material& material) {
    std::vector<db::query::vault::RecoverGrant> out;
    if (!plan.recovery_policy || !plan.recovery_policy->understood) return out;
    std::optional<std::vector<uint8_t>> kitKey;
    if (material.kit) kitKey = material.kit->seed.x25519PublicKey();
    for (const auto& g : plan.recovery_policy->grants) {
        if (g.recipient_class != mf::kCustomerClass || g.suite != 1) continue;
        std::optional<std::vector<uint8_t>> pk;
        if (g.public_key) pk = b64(*g.public_key);
        if ((!pk || pk->size() != vl::keykit::kev1::kX25519KeySize) && kitKey &&
            hexOf(vl::keykit::kev1::recipientId(*kitKey)) == g.recipient_id)
            pk = kitKey;
        if (!pk || pk->size() != vl::keykit::kev1::kX25519KeySize || hexOf(vl::keykit::kev1::recipientId(*pk)) != g.recipient_id)
            continue;
        db::query::vault::RecoverGrant rg{g.grant_id, g.recipient_id, *pk, 1, g.label, g.added_at, g.authorized_by, g.revoked_at};
        // A restored account-key grant stays one only if its key is this server's own pin of that generation
        // (design/cloud/key-manager.md, "Restore onto a new server"); otherwise it is an ordinary customer grant.
        if (g.account_key_generation) {
            if (vh::cloud::pin::isPinnedKey(*g.account_key_generation, *pk)) rg.account_key_generation = g.account_key_generation;
            else rg.account_key_unmatched = true;
        }
        out.push_back(std::move(rg));
    }
    return out;
}

// A join (Request::join) refuses what would make the replicas differ or the vault unsafe (design/cloud/mirrors.md, as
// amended for the first version): see Request::join.
void requireJoinable(const rec::Plan& plan, const rec::Material& material, const Request& req) {
    if (!plan.epoch || plan.blind)
        throw Refused("join_no_manifest", "the bucket has no usable manifest root to join; a join needs the vault's "
                                          "current root");
    // Its server alone decides what is in the bucket (.claude/context/hybrid-vaults.md).
    if (plan.content.vault && plan.content.vault->sync_strategy == "hybrid")
        throw Refused("join_hybrid", "the vault's sync strategy is hybrid, where one server alone decides what is in the bucket: a "
                                     "second one can't join it. Set it to cache or mirror on that server first");
    if (req.into) throw Invalid("a join keeps the vault's name (the root's); --into is for a restore");
    if (req.salvage) throw Invalid("a join takes no salvage: every key version must be proven");
    const auto self = db::query::device::Devices::nodeId();
    const auto writers = plan.writers.value_or(std::vector<std::string>{});
    if (std::ranges::find(writers, self) != writers.end())
        throw Refused("join_already_writer", "this server is already one of the vault's writers");
    if (writers.size() >= vl::vaultfmt::manifest::kMaxWriters)
        throw Refused("replica_limit", fmt::format("the vault has {} writers already; a replicated vault has at most {}",
                                                   writers.size(), vl::vaultfmt::manifest::kMaxWriters));
    if (const auto blocking = plan.blocking(); !blocking.empty())
        throw Refused("join_key_unproven",
                      fmt::format("key version(s) {} are not proven by an attestation key your material pins; a join "
                                  "delivers every version canonically (--dry-run shows why per version)",
                                  versionList(blocking)));
    // Several writers on a version_log bucket are refused (spec 06 §4, §11): Backblaze orders a key's versions by when
    // their upload started (measured 2026-11-16), so another writer's slow root can land below one this server
    // settled, which the protocol can't make safe for several writers. The library refuses such a root too
    // (PublishOptions::version_log_writers); refusing here writes nothing.
    if (plan.publish_mode && *plan.publish_mode == "version_log")
        throw Refused("join_version_log",
                      "the vault's bucket publishes its manifest without conditional writes (version_log), where the "
                      "provider orders versions by upload start (Backblaze): a second writer there could have its root "
                      "land below one the first already settled, so replicas need a bucket with conditional PUT");
    if (const auto probe = storage::bucket_capability::probeBinding(req.api_key_id, req.bucket, true)) {
        if (probe->capability != mf::WriteCapability::Conditional)
            throw Refused(probe->capability == mf::WriteCapability::VersionLog ? "join_version_log" : "join_publish_mode",
                          fmt::format("the bucket's probe found {} ({}); replicas need conditional PUT: on a bucket "
                                      "without it (version_log) the provider orders versions by upload start, and a "
                                      "second writer's root could land below one the first already settled",
                                      mf::to_string(probe->capability), probe->reason));
    }
    // Every recovery grant must be one this server holds too (re-enrolled from the root): a grant one replica has
    // and another can't would make their roots differ.
    const auto enrolled = grantsOf(plan, material);
    if (plan.recovery_policy)
        for (const auto& g : plan.recovery_policy->grants) {
            if (g.revoked_at) continue;
            const auto it = std::ranges::find_if(enrolled, [&](const auto& e) { return e.grant_id == g.grant_id; });
            if (it == enrolled.end() || it->account_key_unmatched)
                throw Refused("join_grant_local_only",
                              fmt::format("recovery recipient {} ({}) can't be held by this server too{}; remove it "
                                          "on the vault's server, or link this server to the same account, then join",
                                          g.grant_id, g.label.value_or("no label"),
                                          it != enrolled.end() ? " (an account key this server does not pin)" : ""));
        }
}

std::string defaultName(const rec::Plan& plan) {
    if (plan.vault_name && !plan.vault_name->empty()) return *plan.vault_name;
    return "recovered-" + mf::uidText(plan.vault_uid).substr(0, 8);
}

}  // namespace vault_recover_detail

void setStoreFactoryForTesting(StoreFactory factory) {
    std::scoped_lock lock(vault_recover_detail::seamMutex);
    vault_recover_detail::storeFactory = std::move(factory);
}

void setEngineHookForTesting(EngineHook hook) {
    std::scoped_lock lock(vault_recover_detail::seamMutex);
    vault_recover_detail::engineHook = std::move(hook);
}

namespace vault_recover_detail {

rec::Material materialOf(const Request& req) {
    rec::Material material;
    if (req.kit) {
        try {
            material.kit.emplace(vl::keykit::parseKit(*req.kit));
        } catch (const vl::keykit::KitError& e) {
            throw Invalid(std::string("the recovery kit is not usable: ") + e.what());
        }
    }
    if (req.exported) {
        try {
            material.exports = rec::parseExport(*req.exported);
        } catch (const std::invalid_argument& e) {
            throw Invalid(std::string("the key export is not usable: ") + e.what());
        }
    }
    material.checkpoint = req.checkpoint;
    return material;
}

void requireUidFree(const crypto::id::ObjectUid& uid, const bool join,
                    const std::optional<uint32_t> claimed = std::nullopt) {
    // A vault uid is unique on a server: a second copy is refused (but the opaque copy being claimed, which gives it up
    // in the restored vault's transaction).
    if (const auto held = db::Transactions::exec("vault_recover uid", [&](pqxx::work& txn) {
            return txn.exec("SELECT id FROM vault WHERE uid = $1::uuid AND ($2::integer IS NULL OR id <> $2)",
                            pqxx::params{crypto::id::toUuid(uid), claimed});
        });
        !held.empty())
        throw Refused("vault_uid_exists",
                      fmt::format("this server already holds vault {} (vault {}); a {} would make a second copy of it",
                                  mf::uidText(uid), held[0][0].as<unsigned int>(), join ? "join" : "restore"));
}

// What the plan's key versions allow: canonical, or salvage of what unproven versions decrypt, and the files no
// material can open (left out).
struct Decision {
    std::vector<uint32_t> blocking, salvageable, unrecoverable;
    bool salvage{false};
    std::set<std::string> skip;
};

Decision decide(const rec::Plan& plan) {
    Decision d;
    d.blocking = plan.blocking();
    d.salvageable = plan.salvageable();
    for (const auto v : d.blocking)
        if (std::ranges::find(d.salvageable, v) == d.salvageable.end()) d.unrecoverable.push_back(v);
    d.salvage = !d.blocking.empty();
    for (const auto& e : plan.content.entries)
        if (e.kind == mf::EntryKind::File && !e.trashed && e.key_version &&
            std::ranges::find(d.unrecoverable, *e.key_version) != d.unrecoverable.end())
            d.skip.insert(e.uid);
    return d;
}

// The refusal without --salvage, and the confirmation it then needs (by typing the vault's name). `from` names the
// source ("bucket 'x'", "its opaque copy").
void requireSalvageConsent(const Request& req, const Result& result, const rec::Plan& plan, const Decision& d,
                           const std::string& from) {
    if (!d.salvage) return;
    if (!req.salvage)
        throw Refused("salvage_required",
                      fmt::format("vault '{}' can't be restored canonically: key version(s) {} are not proven by an "
                                  "attestation key your material pins (or no material holds them). Nothing was written. "
                                  "--dry-run shows why per version; --salvage re-encrypts what the supplied keys decrypt "
                                  "under a fresh key this node creates (the supplied keys are never stored){}",
                                  result.vault_name, versionList(d.blocking),
                                  d.unrecoverable.empty() ? ""
                                                          : fmt::format("; version(s) {} can't be salvaged either: {} "
                                                                        "file(s) sealed under them stay unrecoverable",
                                                                        versionList(d.unrecoverable), d.skip.size())));
    if (!req.confirm_name || *req.confirm_name != result.vault_name)
        throw NeedsConfirmation(
            RECOVER_SALVAGE,
            fmt::format("Restoring vault '{}' from {} with salvage creates a fresh key on this node and "
                        "re-encrypts every file sealed under key version(s) {} that the supplied key decrypts; the "
                        "supplied keys are never stored. Canonical versions: {}. {} file(s) sealed under version(s) {} "
                        "are unrecoverable. Confirm by typing the vault's name.",
                        result.vault_name, from, versionList(d.salvageable), versionList(plan.canonical()),
                        d.skip.size(), versionList(d.unrecoverable)));
}

// The key rows (sealed under this host's vault master, attested by this node, their proven origin), the fresh salvage
// key's when salvaging, the recovery grants this node can re-enroll and their envelope rows. Computed before the
// transaction (sealing and signing read the database).
crypto::SecretKeyPtr keysInto(db::query::vault::RecoverInput& in, const rec::Plan& plan, const rec::Material& material,
                              const Decision& d, const unsigned int actorId, uint32_t& freshVersion) {
    const vault::master::Writer writer(true);
    crypto::SecretKeyPtr freshKey;
    if (d.salvage) {
        uint32_t base = plan.highest_seen;
        for (const auto v : plan.canonical()) base = std::max(base, v);
        freshVersion = base + 1;
        freshKey = crypto::SecretKey::random();
    }
    const auto canonical = plan.canonical();
    for (const auto v : canonical) {
        const auto* vp = plan.version(v);
        db::query::vault::RecoverKeyRow row;
        row.version = v;
        row.current = !d.salvage && vp->current;
        const auto wrapped = writer.wrap(vp->key->bytes());
        row.encrypted_key = wrapped.encrypted_key;
        row.iv = wrapped.iv;
        row.master_version = wrapped.master_version;
        row.provenance = vault::attestation::provenanceOf(in.vault_id, v, vp->key->bytes());
        row.created_at = vp->created_at;
        row.retired_at = vp->retired_at;
        row.rotation_pending = !row.current && vp->needed;
        const auto& ev = *vp->proof.evidence;
        row.origin = db::query::vault::RecoverKeyRow::Origin{
            .node_id = ev.node_id,
            .vault_id = ev.vault_id,
            .key_check = vault::keyCheck(vp->key->bytes(), static_cast<unsigned>(ev.vault_id), v),
            .attestation_key_id = ev.attestation->key_id,
            .attestation_public_key = vp->proof.anchor->public_key,
            .attestation = ev.attestation->signature,
            .anchor = vp->proof.anchor->source};
        in.keys.push_back(std::move(row));
    }
    if (d.salvage) {
        db::query::vault::RecoverKeyRow row;
        row.version = freshVersion;
        row.current = true;
        const auto wrapped = writer.wrap(freshKey->bytes());
        row.encrypted_key = wrapped.encrypted_key;
        row.iv = wrapped.iv;
        row.master_version = wrapped.master_version;
        row.provenance = vault::attestation::provenanceOf(in.vault_id, freshVersion, freshKey->bytes());
        in.keys.push_back(std::move(row));
        in.salvage = db::query::vault::RecoverInput::Salvage{
            .versions = d.salvageable, .new_version = freshVersion, .started_by = actorId};
    }
    if (in.keys.empty()) throw Conflict("nothing to restore: no key version of the vault can be recovered");

    in.grants = grantsOf(plan, material);
    std::map<std::string, std::string> grantByRecipient;
    for (const auto& g : in.grants)
        if (!g.revoked_at) grantByRecipient[g.recipient_id] = g.grant_id;
    for (const auto& g : in.grants) grantByRecipient.try_emplace(g.recipient_id, g.grant_id);
    for (const auto& [kid, rv] : plan.envelope_index) {
        if (std::ranges::find(canonical, rv.second) == canonical.end()) continue;
        if (const auto g = grantByRecipient.find(rv.first); g != grantByRecipient.end())
            in.envelopes.push_back({g->second, rv.second, kid});
    }
    return freshKey;
}

void inodesInto(db::query::vault::RecoverInput& in) {
    if (const auto cache = runtime::Deps::get().fsCache)
        in.inode_for = [cache, mount = in.mount_point](const std::string& fuseName,
                                                       const std::string& vaultPath) -> std::optional<uint64_t> {
            const vh::fs::model::Path paths(vh::fs::model::makeAbsolute(fuseName), mount);
            return cache->assignInode(paths.absRelToAbsRel(vaultPath, vh::fs::model::PathType::VAULT_ROOT,
                                                           vh::fs::model::PathType::FUSE_ROOT));
        };
}

void writeFreshEnvelopes(const uint32_t vaultId, const uint32_t freshVersion, const crypto::SecretKeyPtr& freshKey) {
    // The fresh key's envelopes before anything is sealed under it (the next pass writes whatever is still missing).
    if (!freshKey) return;
    try {
        (void)vault::envelopes::writeFor(vaultId, freshVersion, *freshKey);
    } catch (const std::exception& e) {
        log::Registry::crypto()->warn("[ops::vault_recover] vault {}: the fresh key's recovery envelopes were not "
                                      "written yet ({}); the next sync pass writes them", vaultId, e.what());
    }
}

// Starts the restored vault's engine (the test hook sees it) and runs a confirmed salvage. False when it doesn't start
// (result.note says why).
bool startAndSalvage(const Actor& actor, Result& result, const rec::Plan& plan, const Decision& d,
                     const uint32_t vaultId, const vault_keys::Channel channel, std::shared_ptr<storage::Engine>& engine) {
    try {
        (void)runtime::Deps::get().storageManager->reinstateVault(vaultId);
        engine = runtime::Deps::get().storageManager->getEngine(vaultId);
    } catch (const std::exception& e) {
        result.note = std::string("the vault was restored, but it does not start yet: ") + e.what();
        return false;
    }
    EngineHook hook;
    {
        std::scoped_lock lock(seamMutex);
        hook = engineHook;
    }
    if (hook && engine) hook(engine);
    result.key_available = engine != nullptr;

    if (d.salvage && !d.salvageable.empty()) {
        std::map<unsigned int, crypto::SecretKeyPtr> supplied;
        for (const auto v : d.salvageable) supplied[v] = plan.version(v)->key;
        try {
            result.salvage = vault_keys::salvageRecoveredVault(actor, vaultId, std::move(supplied), channel);
        } catch (const std::exception& e) {
            result.note = std::string("the vault was restored, but its salvage pass did not run: ") + e.what() +
                          "; run vh vault keys import with --salvage and the key export to resume it";
        }
    }
    return true;
}

void auditRecovery(const Actor& actor, const Request& req, const Result& result, const rec::Plan& plan,
                   const Decision& d, const uint32_t vaultId, const uint32_t freshVersion,
                   const vault_keys::Channel channel, nlohmann::json details, const std::string& from) {
    details["mode"] = result.mode;
    details["canonical"] = versionList(plan.canonical());
    details["salvage"] = versionList(d.salvageable);
    details["blind"] = plan.blind;
    details["freshness"] = std::string(mf::to_string(plan.freshness));
    details["channel"] = channel == Channel::Device ? "device" : "cli";
    details["join"] = req.join;
    vh::audit::record({.action = req.join ? "vault.join" : "vault.recover", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vaultId, .details = std::move(details)},
                      fmt::format("[ops::vault_recover] {} restored vault {} from {} through {}: key version(s) "
                                  "{} recovered (attested by the original node, verified with the customer's pinned "
                                  "keys){}", actor->name(), vaultId, from, channel == Channel::Device ? "a paired device" : "the CLI",
                                  versionList(plan.canonical()),
                                  d.salvage ? fmt::format(", version(s) {} salvaged into fresh version {}",
                                                          versionList(d.salvageable), freshVersion)
                                            : ""),
                      spdlog::level::warn);
}

void requireMaterial(const Request& req) {
    if (!req.kit && !req.exported)
        throw Invalid("a restore needs customer recovery material: a recovery kit (--kit) and/or a key export (--export)");
}

std::string opaqueStepUp(const Request& req) {
    if (req.opaque && req.opaque->held) return "vault.recover:opaque:held:" + std::to_string(*req.opaque->held);
    if (req.opaque && req.opaque->orphan)
        return "vault.recover:opaque:orphan:" + req.opaque->orphan->peer + ":" + std::to_string(req.opaque->orphan->copy);
    return "vault.recover:opaque:" + (req.opaque && req.opaque->link ? *req.opaque->link : std::string("dump"));
}

Result recoverFromCopy(const Actor& actor, const Request& req, vault_keys::Channel channel);

}  // namespace vault_recover_detail

void authorizeOpaque(const Actor& actor, const Request& req, const vault_keys::Channel channel) {
    using namespace vault_recover_detail;
    vault_keys::requireKeyMaterialAccess(actor, channel, "recover_requires_device");
    requireMaterial(req);
    if (!req.opaque) throw Invalid("not a recovery from an opaque copy");
    if ((req.opaque->link ? 1 : 0) + (req.opaque->source ? 1 : 0) + (req.opaque->held ? 1 : 0) +
            (req.opaque->orphan ? 1 : 0) >
        1)
        throw Invalid("a recovery reads one opaque copy: over the link, from a dump, held here, or orphaned on a linked "
                      "server");
    if (req.opaque->keep_copy && !req.opaque->orphan)
        throw Invalid("keeping the copy is for an orphaned copy claimed over the link (--from-orphan)");
    if (req.opaque->orphan && (req.opaque->orphan->peer.empty() || req.opaque->orphan->copy == 0))
        throw Invalid("an orphaned copy is named <server>:<copy>, the copy's number as vh mirror opaque orphans "
                      "<server> lists it");
    if (req.api_key_id != 0 || !req.bucket.empty())
        throw Invalid("a recovery from an opaque copy reads no bucket: --api-key and --bucket are for a bucket");
    if (req.join) throw Invalid("a join adds a writer to a bucket's vault; an opaque copy is restored, never joined");
    if (req.accept_rollback)
        throw Invalid("--accept-rollback answers a kit's checkpoint, which describes a bucket's chain; a copy is "
                      "checked against this server's own record of it");
    // Reading another server's copy over the link is this server's own act: super admins (as accepting a copy is).
    if (req.opaque->link) {
        peer_policy::requirePerson(actor, "recover a vault from its opaque copy");
        if (!actor->isSuperAdmin())
            throw Denied(peer_policy::refusalFor(actor, "this is for super admins of this server",
                                                 "recover a vault from its opaque copy"));
    }
    // Claiming another server's orphaned copy over the link is this server's own act, as reading its own copy back is.
    if (req.opaque->orphan) {
        peer_policy::requirePerson(actor, "claim an orphaned opaque copy over the link");
        if (!actor->isSuperAdmin())
            throw Denied(peer_policy::refusalFor(actor, "this is for super admins of this server",
                                                 "claim an orphaned opaque copy over the link"));
    }
    // Claiming a copy held here turns this server's ciphertext into a vault it holds the keys of: the people who accept,
    // decline and remove held copies (super admins), and a person.
    if (req.opaque->held) {
        peer_policy::requirePerson(actor, "claim an opaque copy held here");
        if (!actor->isSuperAdmin())
            throw Denied(peer_policy::refusalFor(actor, "this is for super admins of this server",
                                                 "claim an opaque copy held here"));
    }
    vaults::requireCanRecoverLocalInto(actor, req.owner_id.value_or(actor->id), req.into);
    // #361: key material is unwrapped here, bound to the copy; the host CLI is exempt by design.
    auth::stepup::require(auth::stepup::Family::Keys, opaqueStepUp(req));
}

Result recover(const Actor& actor, const Request& req, const vault_keys::Channel channel) {
    using namespace vault_recover_detail;
    if (req.opaque) return recoverFromCopy(actor, req, channel);
    vault_keys::requireKeyMaterialAccess(actor, channel, "recover_requires_device");
    requireMaterial(req);
    if (req.api_key_id == 0) throw Invalid("api key is required");
    if (req.bucket.empty()) throw Invalid("bucket is required");
    const auto ownerId = req.owner_id.value_or(actor->id);
    // The name is known once the manifest is read; everything else create() would check is checked first.
    vaults::requireCanRecoverInto(actor, ownerId, req.api_key_id, req.bucket, req.into);
    // #361: key material is unwrapped here, bound to the bucket; the host CLI is exempt by design.
    auth::stepup::require(auth::stepup::Family::Keys, "vault.recover:" + req.bucket);

    auto material = materialOf(req);
    rec::Options options;
    options.accept_rollback = req.accept_rollback;
    options.self_keys = selfKeys();
    options.join = req.join;
    // Which of the kit's checkpoints is about this bucket.
    if (const auto& keys = runtime::Deps::get().apiKeyManager)
        if (const auto key = keys->getAPIKey(req.api_key_id))
            options.source = rec::BucketAt{.bucket = req.bucket, .endpoint = key->endpoint};
    if (req.vault_uid) {
        options.vault_uid = vl::keykit::fromBase32(*req.vault_uid);
        if (!options.vault_uid) throw Invalid("vault uid is not a vault uid (26 base32 symbols)");
    }

    const auto store = storeFor(req.api_key_id, req.bucket);
    rec::Plan plan;
    try {
        plan = rec::plan(*store, material, options);
    } catch (const rec::Refusal& e) {
        throw Refused(e.code(), e.what());
    } catch (const ops::Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Conflict(std::string("the bucket can't be read for a restore (") + e.what() +
                       "); check the API key and bucket, then try again");
    }

    requireUidFree(plan.vault_uid, req.join);
    if (req.join) requireJoinable(plan, material, req);
    else if (plan.writers && plan.writers->size() > 1 && !req.dry_run)
        log::Registry::crypto()->warn("[ops::vault_recover] the restored vault's root names {} writers: this restore "
                                      "takes it over, and the other servers stop publishing (superseded)",
                                      plan.writers->size());

    Result result;
    result.dry_run = req.dry_run;
    result.report = rec::toJson(plan);
    result.vault_name = req.into.value_or(defaultName(plan));
    if (req.join) result.report["join"] = {{"writers", plan.writers.value_or(std::vector<std::string>{})}};
    vaults::requireCanRecoverInto(actor, ownerId, req.api_key_id, req.bucket, result.vault_name);

    const auto d = decide(plan);
    result.mode = d.salvage ? "salvage" : "canonical";
    result.report["mode"] = result.mode;
    result.report["unrecoverable_files"] = d.skip.size();

    if (req.dry_run) {
        result.note = d.salvage ? fmt::format("a restore would need salvage for key version(s) {} ({} unrecoverable); "
                                              "nothing was written", versionList(d.blocking), versionList(d.unrecoverable))
                                : std::string("a restore would recover every needed key version canonically; nothing was "
                                              "written");
        return result;
    }
    requireSalvageConsent(req, result, plan, d, "bucket '" + req.bucket + "'");

    // ---- the key rows, computed before the transaction (sealing and signing read the database)
    const auto vaultId = db::query::vault::Recover::reserveVaultId();
    db::query::vault::RecoverInput in;
    in.vault_id = vaultId;
    in.vault_uid = plan.vault_uid;
    in.name = result.vault_name;
    in.owner_id = ownerId;
    in.api_key_id = req.api_key_id;
    in.bucket = req.bucket;
    in.mount_point = crypto::id::Generator({.namespace_token = result.vault_name}).generate();
    in.content = &plan.content;
    in.root_uid = plan.root_uid;
    in.skip_uids = d.skip;
    in.created_by = ownerId;
    inodesInto(in);
    if (plan.content.vault && plan.content.vault->quota_bytes) in.quota = *plan.content.vault->quota_bytes;
    in.description = "Recovered from bucket " + req.bucket;
    in.epoch = plan.epoch;
    in.root_sha256 = plan.root_sha256;
    in.root_etag = plan.root_etag;
    in.root_version_id = plan.root_version_id;
    // A join records the writers it joins; a restore takes the vault over (its first root names this node only).
    if (req.join) {
        in.writers = plan.writers.value_or(std::vector<std::string>{});
        in.join_node = db::query::device::Devices::nodeId();
    }

    uint32_t freshVersion = 0;
    const auto freshKey = keysInto(in, plan, material, d, actor->id, freshVersion);
    if (plan.epoch) {
        // The sids of the loaded root (garbage collection keeps them while it is one of the last three).
        if (const auto root = store->get(std::string(mf::kRootKey), plan.root_version_id); root && plan.root_sha256)
            if (mf::sha256Hex(root->bytes) == *plan.root_sha256) {
                const vl::vaultfmt::vhf1::KeyLookup lookup = [&](const uint32_t v) -> crypto::SecretKeyPtr {
                    const auto* vp = plan.version(v);
                    return vp ? vp->key : nullptr;
                };
                try {
                    const auto doc = mf::openRoot(root->bytes, plan.vault_uid, lookup);
                    for (const auto& s : doc.segments) in.root_sids.push_back(s.sid);
                    for (const auto& s : doc.snapshots) in.root_sids.push_back(s.sid);
                } catch (const std::exception&) {}
            }
    }

    const auto written = db::query::vault::Recover::apply(in);
    result.written = true;
    result.vault_id = vaultId;
    result.report["restored"] = {{"vault_id", vaultId}, {"files", written.files}, {"folders", written.dirs},
                                 {"symlinks", written.symlinks}, {"trashed", written.trashed},
                                 {"index_rows", written.index_rows}, {"provider_versions", written.provider_versions},
                                 {"snapshots", written.snapshots}, {"snapshot_members", written.snapshot_members},
                                 {"left_out", written.skipped}, {"notes", written.notes}};
    if (d.salvage) result.report["restored"]["fresh_version"] = freshVersion;

    auditRecovery(actor, req, result, plan, d, vaultId, freshVersion, channel, nlohmann::json::object(),
                  "its bucket");
    if (d.salvage) writeFreshEnvelopes(vaultId, freshVersion, freshKey);

    // What the bucket can do for the manifest's writes (spec 06 §7), before the vault's first publish uses it. A probe
    // that can't run leaves it to the first sync pass; a bucket without conditional writes still restores (the files
    // are readable), and its first publish says why the manifest isn't written.
    try {
        (void)storage::bucket_capability::probeRemote(db::query::vault::Remote::only(vaultId));
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn("[ops::vault_recover] vault {}: the bucket could not be probed ({}); the first "
                                     "sync pass probes it", vaultId, e.what());
    }

    // The account's signed recovery policy the root carried (key-manager.md, "Where it travels"): verified against this
    // server's own pin and floor, and accepted only if newer than what the service served.
    if (plan.recovery_policy && plan.recovery_policy->account_policy)
        (void)ops::cloud_keys::offerPolicy(plan.recovery_policy->account_policy->policy,
                                           plan.recovery_policy->account_policy->signature, "the restored manifest root");

    // Start the vault (cache strategy) and publish its first root on top of the loaded one.
    std::shared_ptr<storage::Engine> engine;
    if (!startAndSalvage(actor, result, plan, d, vaultId, channel, engine)) return result;

    if (const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(engine)) {
        try {
            cloud->onlyRemote().letRootBeWritten();   // the one it was read from may lie below a delete marker
            cloud->onlyRemote().publishRemoteIndexManifest();
            result.published_epoch = db::query::sync::Manifest::state(cloud->onlyRemote().ref()).epoch;
        } catch (const std::exception& e) {
            if (!result.note)
                result.note = std::string("the vault was restored; its first manifest publish failed (") + e.what() +
                              "), the next sync pass retries it";
        }
    }
    return result;
}

namespace vault_recover_detail {

// What a copy can't tell after total loss: nothing recorded what was committed there.
constexpr std::string_view kCopyFreshnessUnverified =
    "freshness unverified: this server has no record of what was committed to the copy (a recovery kit's checkpoint "
    "describes a bucket's chain, not the opaque chain), so a copy that serves an older generation it still retains "
    "can't be told from its latest";

// The one sentence a claim's answer, usage and docs say about what it makes of this server.
constexpr std::string_view kClaimKeyHolder =
    "this server now holds the vault's keys: you gave them to it with this claim";

// The claim tokens the material can derive (mirror/opaque/ClaimToken.hpp): every key version of every exported vault
// with a uid (narrowed to the kit's vaults when it names any), newest first, at most wire::kMaxClaimTokens; and the uids
// they were derived under. Without such a key, a recovery kit opens the copy's claim envelopes (ClaimEnvelope.hpp, spec
// 03 §5.10), which `envelopes` asks the holder for: the one thing it releases before a proof. Each envelope addressed to
// the kit's seed (and, when the kit names vaults, of one of them) yields one token. kKeyMissing when there is no kit
// either, or the holder holds no envelope (a copy published without them, or a holder without kit claims), saying a key
// export still works; kKitMismatch when none is addressed to this kit.
//
// Every token is bound to the holder (spec 03 §5.9): derived, and every envelope opened, with the fingerprint `bound`
// gives (orphans::boundFingerprintOn: what the holder states, only when it is of a key this server pinned for that
// holder, kKeyUnpinned otherwise), asked once the material can prove a key at all. An envelope another holder was
// given fails its authentication here (kKitMismatch), and a token derived here proves nothing at another holder. The
// copy's vault uid is not known before the claim (its answer states it), so a key export still presents a token per
// exported vault and key version; bound to this holder, none of them is of use anywhere else.
struct ClaimTokens {
    std::vector<std::string> tokens;
    std::vector<crypto::id::ObjectUid> uids;
    ~ClaimTokens() {
        for (auto& t : tokens) sodium_memzero(t.data(), t.size());
    }
};
constexpr std::string_view kKitMismatch = "opaque_claim_kit_mismatch";
void claimTokensOf(const rec::Material& material, const std::function<mirror::opaque::claim::Fingerprint()>& bound,
                   const std::function<std::vector<std::vector<uint8_t>>()>& envelopes, ClaimTokens& out) {
    struct Candidate {
        crypto::id::ObjectUid uid;
        uint32_t version;
        crypto::SecretKeyPtr key;
    };
    const auto kitNames = [&](const crypto::id::ObjectUid& uid) {
        return !material.kit || material.kit->vaults.empty() ||
               std::ranges::any_of(material.kit->vaults, [&](const auto& k) { return k.vault_uid == uid; });
    };
    std::vector<Candidate> all;
    for (const auto& v : material.exports) {
        if (!v.vault_uid || !kitNames(*v.vault_uid)) continue;
        for (const auto& version : v.versions)
            if (version.key && version.version > 0) all.push_back({*v.vault_uid, version.version, version.key});
    }
    if (!all.empty()) {
        std::ranges::sort(all, [](const Candidate& a, const Candidate& b) { return a.version > b.version; });
        if (all.size() > mirror::opaque::wire::kMaxClaimTokens) all.resize(mirror::opaque::wire::kMaxClaimTokens);
        const auto holder = bound();
        for (const auto& c : all) {
            out.tokens.push_back(mirror::opaque::claim::derive(c.key->bytes(), c.uid, c.version, holder).hex());
            if (std::ranges::find(out.uids, c.uid) == out.uids.end()) out.uids.push_back(c.uid);
        }
        return;
    }
    constexpr std::string_view kExportStillWorks =
        "a key export of the vault still works (--export: its current key version proves the claim); without one, a "
        "super admin of the server holding the copy can claim it in place (vh vault recover --from-held) or dump it "
        "for you (vh vault opaque dump)";
    if (!material.kit)
        throw Refused(std::string(mirror::opaque::orphans::kKeyMissing),
                      fmt::format("a claim over the link proves the vault's key with a claim token, and the material "
                                  "holds no key of a vault it names: {}",
                                  kExportStillWorks));
    std::vector<std::vector<uint8_t>> held;
    try {
        held = envelopes();
    } catch (const Refused& e) {
        if (e.code != "opaque_not_supported") throw;
        throw Refused(std::string(mirror::opaque::orphans::kKeyMissing),
                      fmt::format("the server holding the copy does not hand out claim envelopes (its Vaulthalla is "
                                  "older), so a recovery kit alone can't prove the key: {}",
                                  kExportStillWorks));
    }
    if (held.empty())
        throw Refused(std::string(mirror::opaque::orphans::kKeyMissing),
                      fmt::format("the copy holds no claim envelope (it was published by a server without kit claims, "
                                  "or the vault had no recovery recipient then), so a recovery kit alone can't prove "
                                  "the key: {}",
                                  kExportStillWorks));
    const auto holder = bound();
    const auto sk = material.kit->seed.x25519SecretKey();
    for (const auto& e : held) {
        if (out.tokens.size() >= mirror::opaque::wire::kMaxClaimTokens) break;
        try {
            const auto opened = mirror::opaque::claim::unwrapToken(e, holder, sk.bytes());
            if (!kitNames(opened.vault_uid)) continue;
            out.tokens.push_back(opened.token.hex());
            if (std::ranges::find(out.uids, opened.vault_uid) == out.uids.end()) out.uids.push_back(opened.vault_uid);
        } catch (const std::exception&) {
            // Another recipient's envelope (or one this kit can't open): not this kit's.
        }
    }
    if (out.tokens.empty())
        throw Refused(std::string(kKitMismatch),
                      fmt::format("none of the copy's {} claim envelope(s) opens with this recovery kit for that "
                                  "server (a wrong kit, another vault's, a recipient enrolled after the copy was last "
                                  "published, or an envelope made for another server): nothing was presented and "
                                  "nothing of the copy was released; {}",
                                  held.size(), kExportStillWorks));
}

Result recoverFromCopy(const Actor& actor, const Request& req, const vault_keys::Channel channel) {
    namespace oc = mirror::opaque::recover;
    namespace held_store = vh::vault::opaque;
    authorizeOpaque(actor, req, channel);
    if (!req.opaque->link && !req.opaque->source && !req.opaque->held && !req.opaque->orphan)
        throw Invalid("a recovery from an opaque copy names the copy's link, brings its dump, names a copy held here, "
                      "or names an orphaned copy on a linked server");
    const auto ownerId = req.owner_id.value_or(actor->id);
    auto material = materialOf(req);

    // A claim (held): only a copy whose link has ended, and nothing else touches it while the claim runs (a dump
    // running refuses it with opaque_vault_busy).
    const auto heldId = req.opaque->held;
    std::unique_ptr<held_store::ClaimTurn> claimTurn;
    std::shared_ptr<oc::Source> source = req.opaque->source;
    // The claim tokens live until the end: a kept copy presents them again (rebind::finish). Cleansed on destruction.
    ClaimTokens tokens;
    std::optional<vh::peer::Record> holder;
    const bool keep = req.opaque->orphan && req.opaque->keep_copy;
    if (heldId) {
        oc::requireClaimable(*heldId);
        claimTurn = std::make_unique<held_store::ClaimTurn>(*heldId);
        oc::requireClaimable(*heldId);   // again, now that nothing else can move it
        source = oc::heldSource(*heldId, nullptr);
    }
    if (!source && req.opaque->orphan) {
        // The holder is asked nothing before the material can prove the key, but its orphan listing (the key its proof
        // is bound to) and, for a kit alone, the copy's claim envelopes: the one thing it releases before a proof.
        holder = peers::resolveRef(req.opaque->orphan->peer);
        const auto copy = req.opaque->orphan->copy;
        if (keep) {
            const auto t = mirror::opaque::wire::transport();
            if (t.upSince && t.upSince(holder->id) &&
                (!t.supports || !t.supports(holder->id, vh::peer::kFeatureOpaqueKeepCopy)))
                throw Refused("opaque_not_supported", "the server holding the copy can't keep it as this server's "
                                                      "opaque copy (its Vaulthalla is older): restore it without "
                                                      "--keep-copy and offer the vault to it afresh");
        }
        claimTokensOf(
            material, [&] { return mirror::opaque::orphans::boundFingerprintOn(*holder, copy); },
            [&] { return mirror::opaque::orphans::envelopesOn(*holder, copy); }, tokens);
        source = oc::orphanSource(*holder, copy, tokens.tokens, tokens.uids, nullptr);
    }
    if (!source) source = oc::linkSource(*req.opaque->link, nullptr);
    const auto uid = source->vaultUid();
    requireUidFree(uid, false, heldId);
    const auto generation = oc::choose(*source, req.opaque->generation);
    const auto& held = source->held();
    const auto head = held.generations.back().generation;
    // Keeping the copy (mirror/opaque/Rebind.hpp, step 1): refused before anything is written.
    if (keep) {
        if (db::query::mirror::OpaqueLinks::open(uid, holder->id, "core") ||
            db::query::mirror::OpaqueRebinds::pending(uid, holder->id))
            throw Refused("opaque_already_held",
                          "this server already has an opaque copy (or a re-bind) of that vault with that server: "
                          "restore it without --keep-copy, or end that copy first");
        if (generation != head)
            throw Refused(std::string(mirror::opaque::rebind::kNotHead),
                          fmt::format("a kept copy continues from its head (generation {}); generation {} can be "
                                      "restored without --keep-copy",
                                      head, generation));
    }

    // A kit's (or the cloud's) checkpoints are positions on the chains of the vault's buckets (remote_manifest_state),
    // never on its opaque chain: applied here they would refuse every copy of a vault that also has a bucket. The copy is
    // held to this server's own record of it instead (choose()).
    if (material.kit)
        for (auto& v : material.kit->vaults) {
            v.checkpoint.reset();
            v.bucket_checkpoints.clear();
        }
    material.checkpoint.reset();
    rec::Options options;
    options.self_keys = selfKeys();
    options.vault_uid = uid;

    oc::CopyStore store(*source, generation);
    rec::Plan plan;
    try {
        plan = rec::plan(store, material, options);
        store.rethrowIfFailed();   // a failed read some reader swallowed: never a smaller tree
    } catch (const rec::Refusal& e) {
        throw Refused(e.code(), e.what());
    } catch (const ops::Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Refused(std::string(oc::kManifestDamaged),
                      std::string("the copy can't be read for a restore (") + e.what() + "); nothing was written");
    }
    if (plan.blind)
        throw Refused(std::string(oc::kManifestDamaged),
                      fmt::format("manifest generation {} of the copy does not open with the supplied material: "
                                  "nothing can be restored from it; nothing was written",
                                  generation));
    // The manifest must have loaded whole: a fallback (a segment missing or not as pinned) would restore less than the
    // generation names.
    if (!plan.issues.empty())
        throw Refused(std::string(oc::kManifestDamaged),
                      fmt::format("manifest generation {} is not whole in the copy ({}); nothing was written",
                                  generation, fmt::join(plan.issues, "; ")));
    const vl::vaultfmt::vhf1::KeyLookup lookup = [&](const uint32_t v) -> crypto::SecretKeyPtr {
        const auto* vp = plan.version(v);
        return vp ? vp->key : nullptr;
    };
    oc::verifyManifest(store, uid, lookup, generation);
    store.rethrowIfFailed();

    const auto recorded = source->recorded();
    if (recorded.generation) {
        plan.freshness = mf::Freshness::Verified;
        plan.freshness_report = fmt::format("verified: the copy's chain holds generation {} this server committed "
                                            "there, or newer",
                                            *recorded.generation);
    } else {
        plan.freshness_report = std::string(kCopyFreshnessUnverified);
    }

    Result result;
    result.dry_run = req.dry_run;
    result.report = rec::toJson(plan);
    result.vault_name = req.into.value_or(defaultName(plan));
    vaults::requireCanRecoverLocalInto(actor, ownerId, result.vault_name);
    const auto d = decide(plan);
    result.mode = d.salvage ? "salvage" : "canonical";
    result.report["mode"] = result.mode;
    result.report["unrecoverable_files"] = d.skip.size();
    // A salvage mints a fresh key version and re-seals under it (startAndSalvage): the held objects are not under the
    // restored vault's keys, so the copy can't continue its chain. Refused before anything is downloaded or written.
    if (keep && d.salvage)
        throw Refused(std::string(mirror::opaque::rebind::kSalvage),
                      fmt::format("this restore is a salvage (key version(s) {} are not proven by your material): it "
                                  "re-keys the vault under a fresh key, which the held copy is not under, so the copy "
                                  "can't be kept. Restore without --keep-copy, then offer the vault to that server "
                                  "afresh once its operator has removed the orphan; nothing was written",
                                  versionList(d.blocking)));

    // Before anything is downloaded: the copy holds every object the generation names, and this server did not record
    // it as sent incomplete.
    const auto files = oc::contentFiles(plan.content, d.skip);
    const auto lacking = oc::missing(*source, files);
    const auto incomplete = source->incompleteThrough();
    const bool recordedIncomplete = incomplete && generation <= *incomplete;
    result.report["missing_objects"] = lacking.uids;
    nlohmann::json opaque{
        {"source", std::string(source->kind())},
        {"link", source->linkUid() ? nlohmann::json(*source->linkUid()) : nlohmann::json(nullptr)},
        {"opaque_vault", heldId ? nlohmann::json(*heldId) : nlohmann::json(nullptr)},
        {"orphan", source->orphan() ? nlohmann::json{{"peer_id", source->orphan()->peer_id},
                                                     {"peer", source->orphan()->peer_name},
                                                     {"copy", source->orphan()->copy}}
                                    : nlohmann::json(nullptr)},
        {"generation", generation},
        {"head", head},
        {"oldest_retained", held.generations.front().generation},
        {"recorded_generation", recorded.generation ? nlohmann::json(*recorded.generation) : nlohmann::json(nullptr)},
        {"incomplete_through", incomplete ? nlohmann::json(*incomplete) : nlohmann::json(nullptr)},
        {"missing", {{"count", lacking.count}, {"damaged", lacking.damaged}, {"paths", lacking.paths}}},
        {"history", "not_included"}};
    result.report["opaque"] = opaque;

    const auto incompleteText = [&] {
        std::string out;
        if (lacking.count)
            out = fmt::format("manifest generation {} names {} file(s) whose content the copy does not hold{}: {}{}",
                              generation, lacking.count,
                              lacking.damaged ? fmt::format(" ({} of them held damaged)", lacking.damaged) : "",
                              fmt::join(lacking.paths, ", "),
                              lacking.count > lacking.paths.size()
                                  ? fmt::format(" and {} more", lacking.count - lacking.paths.size())
                                  : "");
        if (recordedIncomplete)
            out += fmt::format("{}this server recorded generation {} as sent to the copy incomplete (only generation {} "
                               "and later are restorable in full)",
                               out.empty() ? "" : "; ", generation, *incomplete + 1);
        return out;
    };
    if (req.dry_run) {
        result.note = lacking.count || recordedIncomplete
                          ? incompleteText() + "; a restore of it would be refused; nothing was written"
                      : d.salvage ? fmt::format("a restore would need salvage for key version(s) {} ({} unrecoverable); "
                                                "nothing was written",
                                                versionList(d.blocking), versionList(d.unrecoverable))
                                  : std::string("a restore would recover every needed key version canonically and "
                                                "every file; nothing was written");
        return result;
    }
    if (lacking.count || recordedIncomplete)
        throw Refused(std::string(lacking.damaged ? oc::kObjectDamaged : oc::kGenerationIncomplete),
                      incompleteText() + ". Nothing was written; no file is restored empty or left out");
    requireSalvageConsent(req, result, plan, d, heldId ? "the opaque copy held here" : "its opaque copy");

    // Keeping the copy (Rebind.hpp, step 2's material): the head generation as this recovery authenticated it (its
    // sealed root, the segments it pins and the objects it names), read from the staging before anything moves.
    mirror::opaque::rebind::Seed seed;
    if (keep) {
        const auto& top = held.generations.back();
        const auto root = store.get(std::string(mf::kRootKey), std::nullopt);
        if (!root || top.generation != generation)
            throw Refused(std::string(oc::kManifestDamaged), "the copy's head can't be read again to keep the copy");
        seed.generation = generation;
        seed.root = root->bytes;
        seed.hash = top.hash;
        seed.parent_hash = top.parent_hash;
        const auto doc = mf::openRoot(seed.root, uid, lookup);
        const auto factsOf = [&](const crypto::id::ObjectUid& id) -> const oc::ObjectFacts* {
            const auto it = held.objects.find(id);
            return it == held.objects.end() ? nullptr : &it->second;
        };
        for (const auto& s : doc.segments) {
            const auto sid = vl::keykit::fromBase32(s.sid);
            const auto bytes = sid ? store.get(mf::segmentKey(s.sid), std::nullopt) : std::nullopt;
            if (!sid || !bytes) throw Refused(std::string(oc::kManifestDamaged), "a segment of the copy's head is gone");
            const auto* f = factsOf(*sid);
            seed.objects.push_back({.id = *sid, .kind = "segment", .size = bytes->bytes.size(),
                                    .hash = f ? std::optional<std::string>(f->hash) : std::nullopt,
                                    .generation = std::nullopt, .file_uid = std::nullopt, .bytes = bytes->bytes});
        }
        for (const auto& k : doc.keys)
            if (k.envelopes)
                for (const auto& kid : *k.envelopes)
                    if (const auto id = vl::keykit::fromBase32(kid)) {
                        const auto* f = factsOf(*id);
                        seed.objects.push_back({.id = *id, .kind = "envelope", .size = f ? f->size : 0,
                                                .hash = f ? std::optional<std::string>(f->hash) : std::nullopt,
                                                .generation = std::nullopt, .file_uid = std::nullopt,
                                                .bytes = std::nullopt});
                    }
        for (const auto& e : plan.content.entries)
            if (e.kind == mf::EntryKind::File && !e.trashed && e.generation && e.object)
                if (const auto file = vl::keykit::fromBase32(e.uid)) {
                    const auto id = mirror::opaque::chain::contentId(*e.generation);
                    const auto* f = factsOf(id);
                    seed.objects.push_back({.id = id, .kind = "content", .size = e.object->size,
                                            .hash = f ? std::optional<std::string>(f->hash) : std::nullopt,
                                            .generation = e.generation, .file_uid = *file, .bytes = std::nullopt});
                }
    }

    // Everything downloaded (or, held here, linked) and authenticated, laid out as the vault's backing tree in staging.
    uint64_t needed = 0;
    for (const auto& f : files)
        if (f.object && !std::filesystem::exists(source->staging().objectPath(*f.object)))
            needed += held.objects.at(*f.object).size;
    if (needed > 0 && !source->stagesInPlace() &&
        source->staging().available() < needed + needed / 20 + (64ull << 20))
        throw Refused(std::string(oc::kNoSpace),
                      fmt::format("the copy's {} byte(s) of content do not fit this server's free space; nothing was "
                                  "written",
                                  needed));
    const oc::KeyOf keyOf = [&](const uint32_t v) -> crypto::SecretKeyPtr {
        const auto* vp = plan.version(v);
        return vp ? vp->key : nullptr;
    };
    const auto prepared = oc::prepare(*source, plan.content, plan.root_uid, d.skip, keyOf);
    if (heldId) oc::claimFault("after_staging");

    const auto vaultId = db::query::vault::Recover::reserveVaultId();
    db::query::vault::RecoverInput in;
    in.target = db::query::vault::RecoverInput::Target::Local;
    in.aliases = prepared.aliases;
    in.vault_id = vaultId;
    in.vault_uid = uid;
    in.name = result.vault_name;
    in.owner_id = ownerId;
    in.mount_point = crypto::id::Generator({.namespace_token = result.vault_name}).generate();
    in.content = &plan.content;
    in.root_uid = plan.root_uid;
    in.skip_uids = d.skip;
    in.created_by = ownerId;
    inodesInto(in);
    if (plan.content.vault && plan.content.vault->quota_bytes) in.quota = *plan.content.vault->quota_bytes;
    in.description = heldId               ? std::string("Claimed from the opaque copy held here")
                     : source->orphan()   ? "Claimed over the link from an orphaned opaque copy (linked server " +
                                              std::to_string(source->orphan()->peer_id) + ", copy " +
                                              std::to_string(source->orphan()->copy) + ")"
                     : source->linkUid() ? "Recovered from its opaque copy (link " + *source->linkUid() + ")"
                                         : std::string("Recovered from a dump of its opaque copy");
    uint32_t freshVersion = 0;
    const auto freshKey = keysInto(in, plan, material, d, actor->id, freshVersion);

    // A claim's swap (mirror/opaque/Recover.hpp, "Claiming a kept copy"): the marker before the tree is placed; the
    // copy's rows removed and its host rows settled in the restored vault's own transaction; its backing directory
    // removed only after that commit. Until the commit the copy is exactly as it was.
    std::unique_ptr<oc::ClaimMarker> marker;
    std::optional<oc::ClaimedRows> claimedRows;
    std::string copyOwner;
    if (heldId) {
        const auto record = held_store::record(*heldId);
        copyOwner = record.owner.node_id;
        // Before the marker: settling a marker that never committed removes the directory at this mount point, so it
        // must be one this claim placed, never one that was there already (the name is random per attempt; a guard).
        if (std::filesystem::exists(vh::paths::getBackingPath() / in.mount_point))
            throw Conflict("the new vault's backing directory exists already");
        marker = oc::ClaimMarker::write(*heldId, record.backing_alias, vaultId, in.mount_point);
        in.in_transaction = [&](pqxx::transaction_base& txn) { claimedRows = oc::claimRows(txn, *heldId, actor->id); };
        in.before_commit = [](pqxx::transaction_base&) { oc::claimFault("database"); };
    }
    // Keeping the copy (Rebind.hpp, step 2): the chain seeded and the intent recorded in the vault's own transaction;
    // the offer service's settle() leaves it alone until finish() below has returned.
    mirror::opaque::rebind::Intent intent;
    std::optional<mirror::opaque::rebind::InFlight> finishing;
    if (keep) {
        intent.link_uid = crypto::id::toUuid(crypto::id::newObjectUid());
        finishing.emplace(intent.link_uid);
        intent.peer_id = holder->id;
        intent.vault_id = vaultId;
        intent.vault_uid = uid;
        intent.copy = req.opaque->orphan->copy;
        intent.display_name = result.vault_name.substr(0, mirror::opaque::wire::kMaxDisplayName);
        for (const auto& [id, f] : held.objects) intent.size_bytes += f.size;
        intent.retention = mirror::opaque::defaultRetention();
        intent.head_generation = generation;
        intent.head_hash = seed.hash;
        // Older generations the copy retains were not authenticated here and their content is not named by this
        // chain: they are recorded as incomplete (never restorable in full from it), as a reconcile records a head it
        // did not send.
        if (held.generations.front().generation < generation) intent.incomplete_through = generation - 1;
        intent.started_by = actor->id;
        in.before_commit = [&](pqxx::transaction_base& txn) {
            mirror::opaque::rebind::record(txn, intent, seed);
            mirror::opaque::rebind::fault("database");
        };
    }

    // The files appear at once (one rename), then the rows; rows that can't be written take the files back out.
    try {
        oc::place(source->staging(), in.mount_point);
    } catch (...) {
        if (marker) {
            try {
                (void)marker->settle();
            } catch (const std::exception& e) {
                log::Registry::storage()->warn("[ops::vault_recover] a failed claim's marker stays for the next sweep "
                                               "({})",
                                               e.what());
            }
        }
        throw;
    }
    db::query::vault::RecoverResult written;
    bool lostAnswer = false;
    try {
        if (heldId) oc::claimFault("after_rename");
        written = db::query::vault::Recover::apply(in);
    } catch (...) {
        if (!marker) {
            oc::unplace(in.mount_point);
            throw;
        }
        // The database decides: a commit whose answer was lost is a claim that happened.
        oc::ClaimMarker::Outcome outcome = oc::ClaimMarker::Outcome::RolledBack;
        try {
            outcome = marker->settle();
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[ops::vault_recover] a failed claim's marker stays for the next sweep ({})",
                                           e.what());
            throw;
        }
        if (outcome == oc::ClaimMarker::Outcome::RolledBack) throw;
        lostAnswer = true;
        marker.reset();
    }
    result.written = true;
    result.vault_id = vaultId;
    result.report["restored"] = {{"vault_id", vaultId},
                                 {"files", written.files},
                                 {"folders", written.dirs},
                                 {"symlinks", written.symlinks},
                                 {"trashed", written.trashed},
                                 {"index_rows", written.index_rows},
                                 {"provider_versions", written.provider_versions},
                                 {"snapshots", written.snapshots},
                                 {"snapshot_members", written.snapshot_members},
                                 {"empty_files", prepared.empty_files},
                                 {"bytes", prepared.bytes},
                                 {"plaintext_bytes", prepared.plaintext_bytes},
                                 {"left_out", written.skipped},
                                 {"notes", written.notes}};
    if (d.salvage) result.report["restored"]["fresh_version"] = freshVersion;

    nlohmann::json details{{"source", std::string(source->kind())}, {"generation", generation},
                           {"link", source->linkUid() ? nlohmann::json(*source->linkUid()) : nlohmann::json(nullptr)}};
    if (const auto o = source->orphan()) {
        details["peer_id"] = o->peer_id;
        details["copy"] = o->copy;
    }
    if (heldId) {
        oc::claimFault("after_commit");
        const held_store::RemoveResult removed{.objects = claimedRows ? claimedRows->objects : 0,
                                               .generations = claimedRows ? claimedRows->generations : 0,
                                               .bytes = claimedRows ? claimedRows->bytes : 0};
        held_store::claimed(*heldId, copyOwner, removed, vaultId);
        if (marker) {
            try {
                (void)marker->settle();
            } catch (const std::exception& e) {
                log::Registry::storage()->warn("[ops::vault_recover] vault {} was claimed; the copy's directory is "
                                               "removed by the next sweep ({})",
                                               vaultId, e.what());
            }
        }
        details["opaque_vault"] = *heldId;
        details["links_settled"] = claimedRows ? claimedRows->links : std::vector<uint32_t>{};
        details["objects"] = removed.objects;
        details["generations"] = removed.generations;
        details["bytes"] = removed.bytes;
        result.report["opaque"]["claimed"] = {{"objects", removed.objects}, {"generations", removed.generations},
                                              {"bytes", removed.bytes},
                                              {"links_settled", claimedRows ? claimedRows->links.size() : std::size_t{0}}};
        result.report["opaque"]["key_holder"] = std::string(kClaimKeyHolder);
        if (lostAnswer)
            result.note = "the claim was committed, but the database's answer to it was lost; the restored vault is "
                          "complete";
    }
    const auto from = heldId              ? fmt::format("the opaque copy held here (opaque vault {})", *heldId)
                      : source->orphan()  ? fmt::format("an orphaned opaque copy on linked server {} (copy {})",
                                                        source->orphan()->peer_id, source->orphan()->copy)
                      : source->linkUid() ? "its opaque copy (link " + *source->linkUid() + ")"
                                          : std::string("a dump of its opaque copy");
    auditRecovery(actor, req, result, plan, d, vaultId, freshVersion, channel, std::move(details), from);
    if (d.salvage) writeFreshEnvelopes(vaultId, freshVersion, freshKey);
    if (plan.recovery_policy && plan.recovery_policy->account_policy)
        (void)ops::cloud_keys::offerPolicy(plan.recovery_policy->account_policy->policy,
                                           plan.recovery_policy->account_policy->signature, "the restored manifest root");
    std::shared_ptr<storage::Engine> engine;
    (void)startAndSalvage(actor, result, plan, d, vaultId, channel, engine);
    // Keeping the copy (Rebind.hpp, steps 3 to 6): the token presented again in the same claim; the outcome reported.
    if (keep) {
        const auto o = mirror::opaque::rebind::finish(*holder, intent.link_uid, source->orphan()->claim, tokens.tokens,
                                                      mirror::opaque::ownFingerprint());
        result.report["opaque"]["kept"] = {{"state", o.state},
                                           {"link", o.link_id ? nlohmann::json(*o.link_id) : nlohmann::json(nullptr)},
                                           {"link_uid", o.link_uid},
                                           {"reason", o.reason ? nlohmann::json(*o.reason) : nlohmann::json(nullptr)},
                                           {"detail", o.detail ? nlohmann::json(*o.detail) : nlohmann::json(nullptr)}};
    }
    return result;
}

}  // namespace vault_recover_detail

nlohmann::json toJson(const Result& r) {
    nlohmann::json j = r.report;
    j["dry_run"] = r.dry_run;
    j["written"] = r.written;
    j["vault_id"] = r.vault_id ? nlohmann::json(*r.vault_id) : nlohmann::json(nullptr);
    j["vault_name"] = r.vault_name;
    j["mode"] = r.mode;
    j["key_available"] = r.key_available;
    j["published_epoch"] = r.published_epoch ? nlohmann::json(*r.published_epoch) : nlohmann::json(nullptr);
    j["salvage"] = r.salvage ? vault_keys::toJson(*r.salvage) : nlohmann::json(nullptr);
    j["note"] = r.note ? nlohmann::json(*r.note) : nlohmann::json(nullptr);
    return j;
}

}
