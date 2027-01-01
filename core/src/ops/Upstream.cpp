#include "ops/Upstream.hpp"
#include "ops/Recovery.hpp"
#include "auth/stepup/StepUp.hpp"
#include "storage/upstream/Names.hpp"
#include "sync/events/Subscriptions.hpp"
#include "ops/UpstreamJson.hpp"

#include "db/query/upstream/Audit.hpp"
#include "db/query/upstream/Binding.hpp"
#include "db/query/upstream/Bucket.hpp"
#include "db/query/upstream/Subscription.hpp"
#include "db/query/recovery/Policy.hpp"
#include "db/query/vault/APIKey.hpp"
#include "json/Bounded.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "rbac/permission/admin/Upstream.hpp"
#include "rbac/permission/admin/keys/API.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "recovery/Model.hpp"
#include "runtime/Deps.hpp"
#include "storage/s3/provider/admin/Admin.hpp"
#include "storage/upstream/Cleanup.hpp"
#include "storage/upstream/Guard.hpp"
#include "storage/upstream/Inventory.hpp"
#include "storage/upstream/Lifecycle.hpp"
#include "storage/upstream/Provisioner.hpp"
#include "storage/upstream/model/Subscription.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "units/Size.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/APIKey.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <functional>
#include <map>
#include <set>
#include <unordered_map>

namespace vh::ops::upstream {

namespace {

using UpPerm = rbac::permission::admin::UpstreamPermissions;
using KeyPerm = rbac::permission::admin::keys::APIPermissions;
using BucketQuery = db::query::upstream::Bucket;
using BucketModel = storage::upstream::model::Bucket;
using storage::upstream::BucketIdentity;
using storage::upstream::BucketProtected;
namespace bmodel = storage::upstream::model;
namespace lifecycle = storage::upstream::lifecycle;
namespace provision = storage::upstream::provision;
namespace cleanupx = storage::upstream::cleanup;

const char* permName(const UpPerm p) {
    switch (p) {
    case UpPerm::View: return "admin.upstream.view";
    case UpPerm::Configure: return "admin.upstream.configure";
    case UpPerm::Provision: return "admin.upstream.provision";
    case UpPerm::Protect: return "admin.upstream.protect";
    case UpPerm::Unprotect: return "admin.upstream.unprotect";
    case UpPerm::Destroy: return "admin.upstream.destroy";
    default: return "admin.upstream";
    }
}

const char* keyPermName(const KeyPerm p) {
    switch (p) {
    case KeyPerm::View: return "view";
    case KeyPerm::Edit: return "edit";
    case KeyPerm::Consume: return "consume";
    default: return "use";
    }
}

void requireUpstream(const Actor& actor, const UpPerm p) {
    if (!rbac::resolver::Admin::has<UpPerm>({.user = actor, .permission = p}))
        throw Denied(std::string("this needs the ") + permName(p) + " permission");
}

api_keys::APIKeyPtr findKey(const KeyRef& ref) {
    api_keys::APIKeyPtr key;
    if (const auto* id = std::get_if<unsigned int>(&ref)) {
        if (*id == 0) throw Invalid("API key ID must be a positive integer");
        key = db::query::vault::APIKey::getAPIKey(*id);
        if (!key) throw NotFound("API key not found: " + std::to_string(*id));
    } else {
        key = db::query::vault::APIKey::getAPIKey(std::get<std::string>(ref));
        if (!key) throw NotFound("API key not found: " + std::get<std::string>(ref));
    }
    return key;
}

// The key (metadata) after both checks: the upstream permission and the key's own keys.api permission.
api_keys::APIKeyPtr authorize(const Actor& actor, const KeyRef& ref, const UpPerm up, const KeyPerm keyPerm) {
    requireActor(actor);
    requireUpstream(actor, up);
    auto key = findKey(ref);
    if (!rbac::resolver::Admin::has<KeyPerm>({.user = actor, .permission = keyPerm, .api_key_id = key->id}))
        throw Denied("you do not have permission to " + std::string(keyPermName(keyPerm)) + " API key '" + key->name + "'");
    return key;
}

api_keys::APIKeyPtr withSecrets(const api_keys::APIKeyPtr& key) {
    const auto& manager = runtime::Deps::get().apiKeyManager;
    if (!manager) throw std::runtime_error("the API key manager is not available");
    return manager->getAPIKey(key->id);
}

std::string unsupportedReason(const vault::model::APIKey& key) {
    if (const auto why = padmin::adminUnsupportedReason(key); !why.empty()) return why;
    if (!key.admin_enabled)
        return "API key '" + key.name + "' is not enabled for provider administration (vh upstream admin enable " +
               key.name + ")";
    return {};
}

std::unique_ptr<padmin::AdminClient> adminClient(const api_keys::APIKeyPtr& key) {
    if (const auto why = unsupportedReason(*key); !why.empty()) throw Invalid(why);
    auto client = padmin::adminFor(withSecrets(key));
    if (!client) throw Invalid("provider administration is not available for this API key");
    return client;
}

// The same, told the bucket's region as Vaulthalla last recorded it (upstream_bucket.region): AWS then sends one HEAD
// to that region instead of probing the global endpoint first (#247). A wrong record costs one redirect, never a
// wrong answer.
std::unique_ptr<padmin::AdminClient> adminClient(const api_keys::APIKeyPtr& key, const BucketIdentity& id) {
    auto client = adminClient(key);
    if (id.account_ref)
        if (const auto row = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket); row && row->region)
            client->setKnownRegion(id.bucket, *row->region);
    return client;
}

// What Backblaze B2's S3-compatible API can't do for this key's buckets (nullptr: the provider has lifecycle rules).
const char* lifecycleGap(const vault::model::APIKey& key) {
    return key.provider == vault::model::S3Provider::BackblazeB2 ? padmin::kB2LifecycleUnsupported : nullptr;
}

// A provisioning region becomes part of a host name (AWS) or a CreateBucket body: only real values.
void requireValidRegion(const vault::model::APIKey& key, const std::string& region) {
    if (key.provider == vault::model::S3Provider::BackblazeB2) {
        // A B2 account lives in one region, the one its endpoint names: nothing else can be asked for.
        const auto own = padmin::b2EndpointRegion(key);
        if (!storage::upstream::validB2Region(region) || !own || region != *own)
            throw Invalid("a Backblaze B2 account keeps its buckets in one region" +
                          (own ? ": this key creates them in " + *own : std::string{}) + ", not '" + region + "'");
        return;
    }
    if (key.provider == vault::model::S3Provider::CloudflareR2) {
        if (!storage::upstream::validR2LocationHint(region))
            throw Invalid("unknown R2 location hint '" + region + "' (wnam, enam, weur, eeur, apac, oc or auto)");
        return;
    }
    if (!storage::upstream::validAwsRegion(region)) throw Invalid("invalid AWS region '" + region + "'");
}

// Strict (default): the name will reach provider requests, so it must be a valid S3 bucket name. Relaxed (locks only,
// which never call the provider): legacy names AWS once allowed (upper case, '_') can still be locked, but nothing that
// could change a URL's meaning ('/', '?', '#', '%', spaces, control characters).
BucketIdentity identityOf(const api_keys::APIKeyPtr& key, const std::string& bucket, const bool strict = true) {
    if (bucket.empty()) throw Invalid("bucket name is required");
    if (strict) {
        // The provider's own rules (Backblaze B2: 6 characters or more, never "b2-…"), before any request names it.
        std::string why;
        if (!storage::upstream::validBucketNameFor(padmin::providerIdentity(*key), bucket, why))
            throw Invalid("invalid bucket name '" + bucket + "': " + why);
    } else if (bucket.size() > 255 || std::ranges::any_of(bucket, [](const unsigned char c) {
                   return c <= 0x20 || c == 0x7f || c == '/' || c == '?' || c == '#' || c == '%' || c == '\\';
               })) {
        throw Invalid("invalid bucket name '" + bucket + "'");
    }
    try {
        return storage::upstream::resolvedIdentity(withSecrets(key), bucket);
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Invalid(std::string("can't resolve the provider account of this API key: ") + e.what());
    }
}

void auditRecord(const Actor& actor, const std::string& action, const BucketIdentity& id, const std::optional<uint32_t> keyId,
                 const std::optional<uint32_t> vaultId, const bmodel::AuditOutcome outcome, nlohmann::json detail = {}) {
    bmodel::AuditRecord r;
    if (actor) {
        r.user_id = actor->id;
        r.user_name = actor->name();
    }
    r.action = action;
    r.provider = id.provider;
    r.account_ref = id.account_ref.value_or("");
    r.bucket = id.bucket;
    r.api_key_id = keyId;
    r.vault_id = vaultId;
    r.outcome = outcome;
    r.detail_json = detail.is_object() ? detail.dump() : std::string("{}");
    db::query::upstream::Audit::appendNoThrow(r);
}

// Protected → Denied (with the lock's reason), audited as a refusal.
void requireUnprotected(const Actor& actor, const BucketIdentity& id, const std::string& action,
                        const std::optional<uint32_t> keyId) {
    if (!storage::upstream::guard::isProtected(id)) return;
    std::string reason;
    if (id.account_ref)
        if (const auto row = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
            row && row->protection_reason && !row->protection_reason->empty())
            reason = " (" + *row->protection_reason + ")";
    auditRecord(actor, action, id, keyId, std::nullopt, bmodel::AuditOutcome::Refused, {{"reason", "bucket protected"}});
    throw Denied("bucket '" + id.bucket + "' is protected" + reason + ": Vaulthalla will not touch it until it is unprotected");
}

// Adapter and primitive failures as ops refusals; anything else stays a fault.
template <typename Fn>
auto mapped(Fn&& fn) -> decltype(fn()) {
    try {
        return fn();
    } catch (const Error&) {
        throw;
    } catch (const BucketProtected& e) {
        throw Denied(e.what());
    } catch (const provision::ProvisionConflict& e) {
        throw Conflict(e.what());
    } catch (const provision::BucketMissing& e) {
        throw NotFound(e.what());
    } catch (const lifecycle::UnmodeledOwnedRule& e) {
        throw Conflict(e.what());
    } catch (const padmin::CapabilityMissing& e) {
        throw Invalid(e.what());
    } catch (const padmin::ProviderError& e) {
        if (e.accessDenied()) throw Denied(std::string("the provider refused: ") + e.what());
        if (e.notFound()) throw NotFound(e.what());
        throw;
    } catch (const std::invalid_argument& e) {
        throw Invalid(e.what());
    }
}

std::string eventsStateFor(const std::optional<uint32_t> vaultId) {
    if (!vaultId) return {};
    if (const auto sub = db::query::upstream::Subscription::getLiveForVault(*vaultId)) return bmodel::to_string(sub->state);
    return {};
}

BucketState stateOf(const std::optional<BucketModel>& row) {
    if (!row) return BucketState::Unmanaged;
    if (row->is_protected) return BucketState::Protected;
    if (row->ownership == bmodel::Ownership::Managed) return BucketState::Managed;
    if (row->ownership == bmodel::Ownership::Adopted) return BucketState::Adopted;
    return BucketState::Unmanaged;
}

BucketRow makeRow(const std::string& name, const std::optional<BucketModel>& row,
                  const std::vector<db::query::upstream::VaultBinding>& bindings, const std::optional<std::string>& region,
                  const bool listed) {
    BucketRow out;
    out.name = name;
    out.region = region;
    out.listed = listed;
    out.state = stateOf(row);
    out.ownership = row ? bmodel::to_string(row->ownership) : "unmanaged";
    out.provisioning_state = row ? bmodel::to_string(row->provisioning_state) : "none";
    if (row) {
        if (!out.region) out.region = row->region;
        out.is_protected = row->is_protected;
        out.protection_reason = row->protection_reason;
        out.protected_by = row->protected_by_name;
        out.protected_at = row->protected_at;
        out.vault_id = row->vault_id;
        out.last_seen_at = row->last_seen_at;
    }
    if (!out.vault_id) {
        for (const auto& b : bindings)
            if (!b.deleted) {
                out.vault_id = b.vault_id;
                out.vault_name = b.vault_name;
                break;
            }
        if (!out.vault_id && !bindings.empty()) {
            out.vault_id = bindings.front().vault_id;
            out.vault_name = bindings.front().vault_name;
        }
    } else {
        for (const auto& b : bindings)
            if (b.vault_id == *out.vault_id) out.vault_name = b.vault_name;
    }
    if (const auto ev = eventsStateFor(out.vault_id); !ev.empty()) out.events_state = ev;
    return out;
}

BucketRow rowFor(const BucketIdentity& id, const std::optional<std::string>& region = std::nullopt) {
    const auto row = id.account_ref ? BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket) : std::nullopt;
    return makeRow(id.bucket, row, storage::upstream::bindingsFor(id), region, true);
}

std::vector<std::string> lifecycleFields(const vault::model::APIKey& key) {
    if (lifecycleGap(key)) return {};
    std::vector<std::string> out{"abort_incomplete_multipart_days", "expire_current_days"};
    if (key.provider == vault::model::S3Provider::AWS) out.emplace_back("expire_noncurrent_days");
    out.emplace_back("prefix");
    return out;
}

lifecycle::OwnedRuleChange toChange(const LifecyclePatch& p) {
    return {.abort_incomplete_multipart_days = p.abort_incomplete_multipart_days,
            .expire_current_days = p.expire_current_days,
            .expire_noncurrent_days = p.expire_noncurrent_days,
            .prefix = p.prefix,
            .clear = p.clear};
}

std::string destructiveText(const std::string& bucket, const std::optional<bmodel::Ownership>& ownership) {
    (void)ownership;
    return "This lifecycle rule makes the provider delete objects in bucket '" + bucket +
           "' automatically once they reach the configured age, including vault data that exists nowhere else. "
           "Accept to apply it.";
}

// Every rule Vaulthalla ever writes is named vaulthalla-* (the owned rule, the manifest-versions rule).
bool ownedLifecycleRuleId(const std::string& id) {
    return lifecycle::isVaulthallaRule(id) || id.starts_with("vaulthalla-");
}

// Applies our lifecycle rule (GET-merge-PUT); returns whether anything was written. `dropEveryOwnedRule` (detach)
// also removes the other vaulthalla-* rules (the manifest-versions rule file recovery writes), not only ours.
// `beforeDestructiveWrite` runs once a destructive rule is accepted, right before it is written (setLifecycle: the
// data.destroy step-up, #359).
bool applyLifecycle(padmin::AdminClient& admin, const vault::model::APIKey& key, const std::string& bucket,
                    const LifecyclePatch& patch, const bool dropEveryOwnedRule = false,
                    const std::function<void()>& beforeDestructiveWrite = {}) {
    const auto config = admin.inspect(bucket);
    if (!config.lifecycle_readable)
        throw Invalid("the lifecycle configuration of bucket '" + bucket + "' can't be read with this credential");
    auto merged = lifecycle::mergeOwnedRule(config.lifecycle, toChange(patch),
                                            key.provider == vault::model::S3Provider::AWS);
    if (merged.destructive && !patch.accept_destructive)
        throw NeedsConfirmation(DESTRUCTIVE_LIFECYCLE, destructiveText(bucket, std::nullopt));
    if (merged.destructive && beforeDestructiveWrite) beforeDestructiveWrite();
    if (dropEveryOwnedRule) {
        const auto before = merged.rules.size();
        std::erase_if(merged.rules, [](const padmin::LifecycleRule& r) { return ownedLifecycleRuleId(r.id); });
        merged.changed = merged.changed || merged.rules.size() != before;
    }
    if (!merged.changed) return false;
    admin.putLifecycle(bucket, merged.rules);

    // A lifecycle PUT replaces the whole document: re-read and check that every rule that isn't ours came back exactly
    // as it was (the provider normalizes nothing we pass through raw, so a difference means something went wrong).
    const auto after = admin.inspect(bucket);
    if (after.lifecycle_readable) {
        const auto foreignXml = [&](const std::vector<padmin::LifecycleRule>& rules) {
            std::vector<std::string> out;
            for (const auto& r : rules)
                if (r.id != lifecycle::kOwnedRuleId && !(dropEveryOwnedRule && ownedLifecycleRuleId(r.id)))
                    out.push_back(r.id);
            std::ranges::sort(out);
            return out;
        };
        if (foreignXml(after.lifecycle) != foreignXml(config.lifecycle))
            throw std::runtime_error("the lifecycle configuration of bucket '" + bucket + "' no longer holds the other "
                                     "rules it had before Vaulthalla's write; check it with the provider");
        if (dropEveryOwnedRule && std::ranges::any_of(after.lifecycle, [](const padmin::LifecycleRule& r) {
                return ownedLifecycleRuleId(r.id);
            }))
            throw std::runtime_error("bucket '" + bucket + "' still holds a Vaulthalla lifecycle rule after removing them");
    }
    return true;
}

nlohmann::json patchJson(const LifecyclePatch& p) {
    nlohmann::json j = nlohmann::json::object();
    if (p.abort_incomplete_multipart_days) j["abort_incomplete_multipart_days"] = *p.abort_incomplete_multipart_days;
    if (p.expire_current_days) j["expire_current_days"] = *p.expire_current_days;
    if (p.expire_noncurrent_days) j["expire_noncurrent_days"] = *p.expire_noncurrent_days;
    if (p.prefix) j["prefix"] = *p.prefix;
    if (p.clear) j["clear"] = true;
    return j;
}

std::optional<std::string> headerValue(const std::unordered_map<std::string, std::string>& headers, std::string name) {
    std::ranges::transform(name, name.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (const auto& [k, v] : headers) {
        auto lower = k;
        std::ranges::transform(lower, lower.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (lower == name) return v;
    }
    return std::nullopt;
}

std::string defaultRegion(const vault::model::APIKey& key) {
    auto region = key.region;
    if (key.provider == vault::model::S3Provider::AWS && (region.empty() || region == "auto")) return "us-east-1";
    if (key.provider == vault::model::S3Provider::CloudflareR2 && (region.empty() || region == "auto")) return {};
    if (key.provider == vault::model::S3Provider::BackblazeB2) return padmin::b2EndpointRegion(key).value_or(std::string{});
    return region;
}

std::optional<padmin::Capabilities> storedCapabilities(const vault::model::APIKey& key) {
    if (!key.admin_capabilities_json) return std::nullopt;
    try {
        return vh::bounded_json::parse(*key.admin_capabilities_json).get<padmin::Capabilities>();
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

AdminStatus statusOf(const api_keys::APIKeyPtr& key, std::optional<padmin::Capabilities> caps = std::nullopt) {
    AdminStatus s;
    s.key = key;
    s.supported = padmin::supportsAdmin(*key);
    s.enabled = key->admin_enabled;
    s.has_provider_token = key->hasProviderToken();
    s.account_ref = padmin::staticAccountRef(*key);
    s.capabilities = caps ? std::move(caps) : storedCapabilities(*key);
    if (!s.supported) s.unsupported_reason = unsupportedReason(*key);
    return s;
}

bool authFailure(const padmin::ProviderError& e) {
    return e.code == "InvalidAccessKeyId" || e.code == "SignatureDoesNotMatch" || e.code == "InvalidClientTokenId" ||
           e.code == "AuthFailure" || e.http_status == 401;
}

std::string reportSummary(const AdmissionReport& r) {
    std::string out = "Adopt bucket '" + r.bucket.name + "' into a new vault? Nothing in it is deleted, overwritten or "
                      "converted. Scanned " + std::to_string(r.objects_scanned) + (r.truncated ? "+" : "") +
                      " objects (" + units::sizeText(r.bytes_scanned) + ")";
    if (r.sampled)
        out += "; of " + std::to_string(r.sampled) + " sampled, " + std::to_string(r.sampled_vaulthalla_encrypted) +
               " are Vaulthalla-encrypted and " + std::to_string(r.sampled_plaintext) +
               " are plain objects, which the vault will show as files as they are";
    out += ".";
    for (const auto& w : r.warnings) out += " " + w;
    return out;
}

}

// ---- strings -------------------------------------------------------------------------------------------------------

std::string to_string(const BucketState s) {
    switch (s) {
    case BucketState::Managed: return "managed";
    case BucketState::Adopted: return "adopted";
    case BucketState::Protected: return "protected";
    case BucketState::Unmanaged: break;
    }
    return "unmanaged";
}

BucketState bucketStateFromString(const std::string& s) {
    if (s == "managed") return BucketState::Managed;
    if (s == "adopted") return BucketState::Adopted;
    if (s == "unmanaged") return BucketState::Unmanaged;
    if (s == "protected") return BucketState::Protected;
    throw Invalid("bucket state must be managed, adopted, unmanaged or protected");
}

BucketMode bucketModeFromString(const std::string& s) {
    if (s.empty() || s == "existing") return BucketMode::Existing;
    if (s == "create") return BucketMode::Create;
    if (s == "adopt") return BucketMode::Adopt;
    throw Invalid("bucket mode must be existing, create or adopt");
}

// ---- administrative credentials ------------------------------------------------------------------------------------

AdminStatus enableAdmin(const Actor& actor, const KeyRef& ref, const AdminEnable& req) {
    auto key = authorize(actor, ref, UpPerm::Configure, KeyPerm::Edit);
    if (!padmin::supportsAdmin(*key)) throw Invalid(unsupportedReason(*key));
    const auto& manager = runtime::Deps::get().apiKeyManager;

    const bool newToken = req.provider_token && !req.provider_token->empty();
    if (newToken && key->provider != vault::model::S3Provider::CloudflareR2)
        throw Invalid("a provider token is only used by Cloudflare R2 keys (Queues and event notifications)");
    if (newToken && req.clear_provider_token) throw Invalid("give a provider token or clear it, not both");

    auth::stepup::require(auth::stepup::Family::Secrets);
    if (newToken) manager->setProviderToken(key->id, *req.provider_token);
    else if (req.clear_provider_token) manager->setProviderToken(key->id, std::nullopt);

    const auto full = manager->getAPIKey(key->id);
    padmin::Capabilities caps;
    std::string account;
    try {
        auto client = padmin::adminFor(full);
        if (!client) throw Invalid("provider administration is not available for this API key");
        const auto identity = client->identity();
        account = identity.account_ref;
        caps = client->probe();
        if (caps.identity.account_ref.empty()) caps.identity = identity;
        if (!caps.checked_at) caps.checked_at = std::time(nullptr);
    } catch (const padmin::ProviderError& e) {
        if (authFailure(e)) throw Invalid(std::string("the provider rejected this credential: ") + e.what());
        throw;
    }
    if (account.empty()) account = caps.identity.account_ref;
    if (account.empty()) throw Invalid("the provider did not report an account for this credential");

    manager->setAdmin(key->id, true, account, nlohmann::json(caps).dump(), caps.checked_at);
    // On already: this was a check of the credential and changed nothing.
    if (!key->admin_enabled || newToken || req.clear_provider_token)
        auditRecord(actor, "admin.enable", {.provider = padmin::providerIdentity(key->provider), .account_ref = account, .bucket = ""},
                    key->id, std::nullopt, bmodel::AuditOutcome::Ok,
                    {{"provider_token", newToken ? "stored" : (req.clear_provider_token ? "cleared" : "unchanged")}});
    return statusOf(findKey(key->id), caps);
}

AdminStatus disableAdmin(const Actor& actor, const KeyRef& ref) {
    auto key = authorize(actor, ref, UpPerm::Configure, KeyPerm::Edit);
    if (const auto n = db::query::upstream::Subscription::countActiveUsingKey(key->id); n > 0)
        throw Conflict("API key '" + key->name + "' operates " + std::to_string(n) +
                       " event subscription(s); turn event-driven sync off for those vaults first");
    if (!key->admin_enabled) return statusOf(key);
    runtime::Deps::get().apiKeyManager->setAdmin(key->id, false, std::nullopt, std::nullopt, std::nullopt);
    auditRecord(actor, "admin.disable",
                {.provider = padmin::providerIdentity(key->provider), .account_ref = padmin::staticAccountRef(*key), .bucket = ""},
                key->id, std::nullopt, bmodel::AuditOutcome::Ok);
    return statusOf(findKey(key->id));
}

AdminStatus adminStatus(const Actor& actor, const KeyRef& ref, const bool probe) {
    if (!probe) return statusOf(authorize(actor, ref, UpPerm::View, KeyPerm::View));
    auto key = authorize(actor, ref, UpPerm::Configure, KeyPerm::Edit);
    auto client = adminClient(key);
    const auto caps = mapped([&] {
        auto c = client->probe();
        if (!c.checked_at) c.checked_at = std::time(nullptr);
        return c;
    });
    runtime::Deps::get().apiKeyManager->setAdmin(key->id, true,
                                                 caps.identity.account_ref.empty() ? std::nullopt
                                                                                   : std::make_optional(caps.identity.account_ref),
                                                 nlohmann::json(caps).dump(), caps.checked_at);
    return statusOf(findKey(key->id), caps);
}

// ---- inventory and locks -------------------------------------------------------------------------------------------

Inventory inventory(const Actor& actor, const KeyRef& ref, const InventoryQuery& query) {
    auto key = authorize(actor, ref, UpPerm::View, KeyPerm::View);
    auto client = adminClient(key);
    const auto provider = padmin::providerIdentity(key->provider);
    const auto account = mapped([&] { return storage::upstream::resolveAccount(withSecrets(key)); });
    const auto page = mapped([&] { return client->listBuckets(query.token, std::clamp(query.max, 1u, 1000u)); });

    std::vector<db::query::upstream::SeenBucket> seen;
    seen.reserve(page.buckets.size());
    for (const auto& b : page.buckets) seen.push_back({.bucket = b.name, .region = b.region});
    BucketQuery::recordSeen(provider, account, key->id, seen);

    std::map<std::string, BucketModel> known;
    for (auto& row : BucketQuery::listForAccount(provider, account)) known.emplace(row.bucket, row);

    const auto keep = [&](const BucketRow& row) {
        if (query.state && row.state != *query.state) return false;
        if (query.filter && !query.filter->empty() && row.name.find(*query.filter) == std::string::npos) return false;
        return true;
    };

    Inventory out;
    out.key = key;
    out.provider = provider;
    out.account_ref = account;
    out.next_token = page.next_token;
    std::set<std::string> listed;
    for (const auto& b : page.buckets) {
        listed.insert(b.name);
        const BucketIdentity id{.provider = provider, .account_ref = account, .bucket = b.name};
        const auto it = known.find(b.name);
        auto row = makeRow(b.name, it == known.end() ? std::nullopt : std::make_optional(it->second),
                           storage::upstream::bindingsFor(id), b.region, true);
        if (keep(row)) out.buckets.push_back(std::move(row));
    }
    // What Vaulthalla knows but the provider didn't list (deleted, or beyond this credential), on the last page.
    if (page.next_token.empty())
        for (const auto& [name, row] : known) {
            if (listed.contains(name)) continue;
            const BucketIdentity id{.provider = provider, .account_ref = account, .bucket = name};
            auto r = makeRow(name, row, storage::upstream::bindingsFor(id), std::nullopt, false);
            if (keep(r)) out.buckets.push_back(std::move(r));
        }
    return out;
}

BucketRow protect(const Actor& actor, const KeyRef& ref, const std::string& bucket, const std::string& reason) {
    auto key = authorize(actor, ref, UpPerm::Protect, KeyPerm::View);
    if (reason.empty()) throw Invalid("give a reason for the protection (it is shown to everyone who sees the bucket)");
    const auto id = identityOf(key, bucket, /*strict=*/false);
    if (id.account_ref)
        if (const auto current = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
            current && current->is_protected && current->protection_reason == reason)
            return rowFor(id);
    (void)BucketQuery::protect(id, std::nullopt, actor->id, actor->name(), reason);
    storage::upstream::guard::reload();
    sync::events::subscriptions::onBucketProtected(id);
    sync::events::subscriptions::invalidateCache();
    auditRecord(actor, "protect", id, key->id, std::nullopt, bmodel::AuditOutcome::Ok, {{"reason", reason}});
    log::Registry::audit()->info("[ops::upstream] {} protected bucket '{}' ({})", actor->name(), bucket, id.toString());
    return rowFor(id);
}

BucketRow unprotect(const Actor& actor, const KeyRef& ref, const std::string& bucket, const bool confirm) {
    auto key = authorize(actor, ref, UpPerm::Unprotect, KeyPerm::Consume);
    const auto id = identityOf(key, bucket, /*strict=*/false);
    const auto current = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
    if (!current || !current->is_protected) return rowFor(id);
    if (!confirm)
        throw NeedsConfirmation(UNPROTECT_CONFIRM,
            "Unprotect bucket '" + bucket + "'? Vaulthalla may then inventory, configure, sync, adopt and (when explicitly "
            "asked) delete it again. It was protected" +
            (current->protected_by_name ? " by " + *current->protected_by_name : std::string{}) +
            (current->protection_reason ? ": " + *current->protection_reason : std::string{}) + ".");
    auth::stepup::require(auth::stepup::Family::DataDestroy, "upstream.bucket.unprotect:" + std::to_string(current->id));
    (void)BucketQuery::unprotect(id);
    storage::upstream::guard::reload();
    sync::events::subscriptions::onBucketUnprotected(id);
    sync::events::subscriptions::invalidateCache();
    auditRecord(actor, "unprotect", id, key->id, std::nullopt, bmodel::AuditOutcome::Ok,
                {{"previous_reason", current->protection_reason.value_or("")}});
    log::Registry::audit()->warn("[ops::upstream] {} unprotected bucket '{}' ({})", actor->name(), bucket, id.toString());
    return rowFor(id);
}

// ---- configuration -------------------------------------------------------------------------------------------------

Inspection inspect(const Actor& actor, const KeyRef& ref, const std::string& bucket) {
    auto key = authorize(actor, ref, UpPerm::View, KeyPerm::View);
    const auto id = identityOf(key, bucket);
    requireUnprotected(actor, id, "inspect", key->id);
    auto client = adminClient(key, id);
    Inspection out;
    out.config = mapped([&] { return client->inspect(bucket); });
    out.bucket = rowFor(id, out.config.region);
    out.supported_lifecycle_fields = lifecycleFields(*key);
    return out;
}

Inspection setLifecycle(const Actor& actor, const KeyRef& ref, const std::string& bucket, const LifecyclePatch& patch) {
    auto key = authorize(actor, ref, UpPerm::Configure, KeyPerm::Consume);
    if (const auto* gap = lifecycleGap(*key)) throw Invalid(gap);
    const auto id = identityOf(key, bucket);
    requireUnprotected(actor, id, "lifecycle", key->id);
    const auto row = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
    if (!row || row->ownership == bmodel::Ownership::Unmanaged)
        throw Invalid("Vaulthalla manages lifecycle rules only on buckets it created or adopted; bucket '" + bucket +
                      "' is unmanaged");
    // File recovery keeps its noncurrent retention in this same owned rule (NoncurrentDays) and records it on the
    // bucket. A noncurrent change here is that retention: shortening it needs the same acceptance (measured against
    // what recovery recorded, whatever the rule says now), and the record follows the write.
    const auto recorded = BucketQuery::getVersioning(row->id);
    const bool recoveryRetention = recorded && recorded->retention_mode != "unset";
    std::optional<vh::recovery::ProviderRetention> retentionTarget;
    bool shortensRetention = false;
    if (recoveryRetention && (patch.clear || patch.expire_noncurrent_days)) {
        retentionTarget = patch.clear || *patch.expire_noncurrent_days == 0
            ? vh::recovery::ProviderRetention{.indefinite = true, .days = 0}
            : vh::recovery::ProviderRetention{.indefinite = false, .days = *patch.expire_noncurrent_days};
        const bool fromIndefinite = recorded->retention_mode == "indefinite" || !recorded->retention_days;
        const bool shortens = !retentionTarget->indefinite &&
                              (fromIndefinite || retentionTarget->days < *recorded->retention_days);
        shortensRetention = shortens;
        if (shortens && !patch.accept_destructive)
            throw NeedsConfirmation(DESTRUCTIVE_LIFECYCLE,
                "Bucket '" + bucket + "' keeps the vault's recovery history (noncurrent versions) for " +
                (fromIndefinite ? std::string("as long as it exists") : std::to_string(*recorded->retention_days) + " days") +
                ". Expiring noncurrent versions after " + std::to_string(retentionTarget->days) + " days makes the "
                "provider permanently delete older versions sooner, including history that exists now. Accept to apply it.");
    }
    if (recoveryRetention && recorded->retention_mode == "days" && patch.prefix && !patch.prefix->empty() && !patch.clear)
        throw Invalid("bucket '" + bucket + "' keeps the vault's recovery retention in Vaulthalla's lifecycle rule; "
                      "narrowing its prefix would leave part of the vault without it. Change the retention with "
                      "vh vault recovery set instead");

    // A vault's bucket carries the vault's unfinished upload cleanup (#537): a change here is that setting, so it has the
    // setting's range and the vault's policy follows the write (the maintenance pass would otherwise put it back).
    const auto cleanupDays = row->vault_id && (patch.clear || patch.abort_incomplete_multipart_days)
                                 ? std::make_optional(patch.clear ? 0u : *patch.abort_incomplete_multipart_days)
                                 : std::nullopt;
    if (cleanupDays && *cleanupDays > vh::recovery::kMaxAbortIncompleteMultipartDays)
        throw Invalid("bucket '" + bucket + "' belongs to a vault: its unfinished multipart upload cleanup must be 1..365 "
                      "days or 0 to turn it off");

    // #359: a rule that makes the provider delete data (or shortens recovery history) is data.destroy, bound to this
    // bucket, after its acceptance and right before it is written.
    const auto stepUpTarget = "upstream.bucket.lifecycle.set:" + std::to_string(row->id);
    if (shortensRetention) auth::stepup::require(auth::stepup::Family::DataDestroy, stepUpTarget);
    auto client = adminClient(key, id);
    const bool written = mapped([&] {
        return applyLifecycle(*client, *key, bucket, patch, false,
                              [&] { auth::stepup::require(auth::stepup::Family::DataDestroy, stepUpTarget); });
    });
    if (retentionTarget)
        BucketQuery::recordRetention(row->id, retentionTarget->indefinite ? "indefinite" : "days",
                                     retentionTarget->indefinite ? std::nullopt : std::make_optional(retentionTarget->days),
                                     actor->id);
    if (cleanupDays) {
        try {
            // A mirror copy's policy is its core's: only what the bucket now carries is recorded.
            if (!vh::mirror::access::held(*row->vault_id)) {
                auto policy = db::query::recovery::Policy::get(*row->vault_id);
                if (policy.abort_incomplete_multipart_days != *cleanupDays) {
                    policy.vault_id = *row->vault_id;
                    policy.abort_incomplete_multipart_days = *cleanupDays;
                    policy.updated_by = actor->id;
                    db::query::recovery::Policy::upsert(policy);
                }
            }
            BucketQuery::recordMultipartCleanupApplied(row->id, *cleanupDays);
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[ops::upstream] bucket '{}': the vault's unfinished upload cleanup was not "
                                           "recorded: {}", bucket, e.what());
        }
    }
    auditRecord(actor, "lifecycle.set", id, key->id, row->vault_id, bmodel::AuditOutcome::Ok,
                {{"patch", patchJson(patch)}, {"written", written},
                 {"recovery_retention", retentionTarget ? nlohmann::json(retentionTarget->str()) : nlohmann::json(nullptr)}});
    Inspection out;
    out.config = mapped([&] { return client->inspect(bucket); });
    out.bucket = rowFor(id, out.config.region);
    out.supported_lifecycle_fields = lifecycleFields(*key);
    return out;
}

// ---- adoption and provisioning -------------------------------------------------------------------------------------

AdmissionReport adoptPreflight(const Actor& actor, const KeyRef& ref, const std::string& bucket,
                               const unsigned int maxObjects, const unsigned int sampleHeads) {
    auto key = authorize(actor, ref, UpPerm::Provision, KeyPerm::Consume);
    const auto id = identityOf(key, bucket);
    requireUnprotected(actor, id, "adopt.preflight", key->id);
    auto client = adminClient(key, id);
    const auto full = withSecrets(key);

    AdmissionReport r;
    const auto region = mapped([&] { return client->headBucket(bucket); });
    if (!region) throw NotFound("bucket '" + bucket + "' does not exist");
    r.bucket = rowFor(id, region);

    const auto limit = std::clamp(maxObjects, 1u, 100'000u);
    std::vector<std::string> sampleCandidates;
    std::string token;
    mapped([&] {
        do {
            const auto page = client->listObjects(bucket, token, 1000);
            for (const auto& o : page.objects) {
                if (r.objects_scanned >= limit) {
                    r.truncated = true;
                    return 0;
                }
                ++r.objects_scanned;
                r.bytes_scanned += o.size;
                if (sync::model::remote_manifest::isVaulthallaManifestKey(o.key)) {
                    r.has_vaulthalla_manifest = true;
                    continue;
                }
                if (r.sample_keys.size() < 10) r.sample_keys.push_back(o.key);
                if (sampleCandidates.size() < sampleHeads) sampleCandidates.push_back(o.key);
            }
            token = page.next_token;
        } while (!token.empty());
        return 0;
    });

    for (const auto& objectKey : sampleCandidates) {
        const auto head = mapped([&] { return provision::headObject(full, bucket, objectKey); });
        if (!head) continue;
        ++r.sampled;
        const auto flag = headerValue(*head, "x-amz-meta-vh-encrypted");
        if (flag && (*flag == "true" || *flag == "1")) ++r.sampled_vaulthalla_encrypted;
        else ++r.sampled_plaintext;
    }

    if (const auto config = mapped([&] { return client->inspect(bucket); }); true) {
        r.versioning = config.versioning;
        r.object_lock = config.object_lock;
        for (const auto& w : config.warnings) r.warnings.push_back(w);
    }

    for (const auto& b : storage::upstream::bindingsFor(id))
        r.blockers.push_back("already used by vault '" + b.vault_name + "' (ID " + std::to_string(b.vault_id) + ")" +
                             (b.deleted ? ", pending deletion" : ""));
    if (const auto row = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
        row && (row->provisioning_state == bmodel::ProvisioningState::Creating ||
                row->provisioning_state == bmodel::ProvisioningState::Configuring) && !row->vault_id)
        r.warnings.push_back("another provisioning attempt may be working on this bucket");
    if (r.has_vaulthalla_manifest)
        r.warnings.push_back("The bucket holds another Vaulthalla vault's index: objects that vault encrypted can only be "
                             "read with that vault's key.");
    if (r.truncated) r.warnings.push_back("Only the first " + std::to_string(limit) + " objects were scanned.");
    if (r.sampled_plaintext > 0 && r.sampled_vaulthalla_encrypted == 0) {
        r.recommended_encrypt_upstream = false;
        r.warnings.push_back("The bucket holds plain objects: keep upstream encryption off if other applications read them; "
                             "turn it on and new uploads are encrypted while existing objects stay as they are.");
    } else {
        r.recommended_encrypt_upstream = true;
    }
    return r;
}

ProvisionTicket beginProvision(const Actor& actor, const unsigned int apiKeyId, const std::string& vaultName,
                               const std::string& requestedBucket, const Provision& req) {
    ProvisionTicket ticket;
    ticket.mode = req.mode;
    ticket.bucket = requestedBucket;
    ticket.api_key_id = apiKeyId;
    if (req.mode == BucketMode::Existing) return ticket;

    auto key = authorize(actor, KeyRef{apiKeyId}, UpPerm::Provision, KeyPerm::Consume);
    // A lifecycle rule or an event subscription set up with the bucket are configuration: the same authority the
    // dedicated operations (setLifecycle, enableEvents) need.
    if (req.lifecycle || req.events) requireUpstream(actor, UpPerm::Configure);
    auto client = adminClient(key);
    const bool aws = key->provider == vault::model::S3Provider::AWS;

    // Refuse what would fail later before anything exists upstream.
    if (req.lifecycle)
        if (const auto* gap = lifecycleGap(*key)) throw Invalid(gap);
    if (req.events && !padmin::supportsEvents(*key))
        throw Invalid(key->provider == vault::model::S3Provider::BackblazeB2
                          ? std::string(padmin::kB2EventsUnsupported)
                          : "event-driven sync supports AWS S3 and Cloudflare R2 vaults only");
    if (req.lifecycle) {
        if (req.lifecycle->abort_incomplete_multipart_days.value_or(0) > vh::recovery::kMaxAbortIncompleteMultipartDays)
            throw Invalid("unfinished multipart upload cleanup must be 1..365 days or 0 to turn it off");
        if (req.lifecycle->expire_noncurrent_days && *req.lifecycle->expire_noncurrent_days > 0 && !aws)
            throw Invalid("this provider has no object versions: noncurrent-version expiration is not supported");
        const auto preview = mapped([&] { return lifecycle::mergeOwnedRule({}, toChange(*req.lifecycle), aws); });
        if (preview.destructive && !req.lifecycle->accept_destructive)
            throw NeedsConfirmation(DESTRUCTIVE_LIFECYCLE, destructiveText(requestedBucket.empty() ? "(new)" : requestedBucket,
                                                                           std::nullopt));
    }

    if (req.mode == BucketMode::Create || req.mode == BucketMode::CreateOrAdoptEmpty) {
        const bool adoptEmpty = req.mode == BucketMode::CreateOrAdoptEmpty;
        auto bucket = requestedBucket;
        if (adoptEmpty && bucket.empty()) throw Invalid("name the bucket to create");
        if (bucket.empty() || req.generate_name)
            bucket = mapped([&] { return provision::generateBucketName(vaultName, *client); });
        const auto id = identityOf(key, bucket);
        requireUnprotected(actor, id, "bucket.create", key->id);
        const auto region = req.region && !req.region->empty() ? req.region : std::optional<std::string>(defaultRegion(*key));
        if (region && !region->empty()) requireValidRegion(*key, *region);
        try {
            bool adopted = false;
            const auto lease = mapped([&] {
                try {
                    return provision::createManaged(*client, id, region && !region->empty() ? region : std::nullopt, key->id);
                } catch (const provision::BucketExists&) {
                    if (!adoptEmpty) throw;
                }
                // This account's own bucket: taken only while it holds nothing. A mirror would delete what it holds,
                // and an encrypting vault would leave it unreadable to whoever wrote it.
                if (!provision::listsEmpty(*client, bucket))
                    throw Conflict("bucket '" + bucket + "' already exists in this provider account and holds objects; "
                                   "it is only used while empty. Bind it deliberately instead: create a vault that adopts "
                                   "it (vh vault create --s3 --bucket-mode adopt), then vh s3-gateway bucket bind");
                adopted = true;
                return provision::beginAdopt(*client, id, key->id);
            });
            ticket.mode = adopted ? BucketMode::Adopt : BucketMode::Create;
            ticket.bucket = bucket;
            ticket.upstream_bucket_id = lease.row.id;
            ticket.operation_token = lease.token;
            ticket.created = lease.created;
            auditRecord(actor, adopted ? "bucket.adopt" : "bucket.create", id, key->id, std::nullopt, bmodel::AuditOutcome::Ok,
                        {{"region", region.value_or("")}, {"vault", vaultName}, {"adopted_empty", adopted}});
            return ticket;
        } catch (const Conflict& e) {
            auditRecord(actor, "bucket.create", id, key->id, std::nullopt, bmodel::AuditOutcome::Refused, {{"reason", e.what()}});
            throw;
        } catch (const std::exception& e) {
            auditRecord(actor, "bucket.create", id, key->id, std::nullopt, bmodel::AuditOutcome::Failed, {{"error", e.what()}});
            throw;
        }
    }

    // Adopt.
    if (requestedBucket.empty()) throw Invalid("name the bucket to adopt");
    const auto id = identityOf(key, requestedBucket);
    requireUnprotected(actor, id, "bucket.adopt", key->id);
    if (!req.accept_adoption) {
        const auto report = adoptPreflight(actor, KeyRef{apiKeyId}, requestedBucket);
        if (!report.blockers.empty()) throw Conflict("bucket '" + requestedBucket + "' can't be adopted: " + report.blockers.front());
        throw NeedsConfirmation(ADOPTION_CONFIRM, reportSummary(report));
    }
    const auto lease = mapped([&] { return provision::beginAdopt(*client, id, key->id); });
    ticket.upstream_bucket_id = lease.row.id;
    ticket.operation_token = lease.token;
    auditRecord(actor, "bucket.adopt", id, key->id, std::nullopt, bmodel::AuditOutcome::Ok, {{"vault", vaultName}});
    return ticket;
}

api_keys::APIKeyPtr requireProvisioner(const Actor& actor, const KeyRef& ref) {
    auto key = authorize(actor, ref, UpPerm::Provision, KeyPerm::Consume);
    if (const auto why = unsupportedReason(*key); !why.empty()) throw Invalid(why);
    return key;
}

std::vector<std::string> finishProvision(const Actor& actor, const ProvisionTicket& ticket, const unsigned int vaultId,
                                         const Provision& req) {
    std::vector<std::string> warnings;
    if (!ticket.active()) return warnings;
    const auto row = BucketQuery::get(ticket.upstream_bucket_id);
    if (!row) {
        warnings.emplace_back("the bucket's provisioning record disappeared");
        return warnings;
    }
    const provision::Lease lease{.row = *row, .token = ticket.operation_token, .created = ticket.created};
    if (!provision::complete(lease, vaultId)) {
        warnings.emplace_back("another provisioning attempt took the bucket over");
        return warnings;
    }

    const auto id = row->identity();
    const bool newBucket = ticket.created || req.mode == BucketMode::CreateOrAdoptEmpty;
    auto lifecycle = req.lifecycle;
    if (newBucket && (id.provider == "aws-s3" || id.provider == "cloudflare-r2") &&
        rbac::resolver::Admin::has<UpPerm>({.user = actor, .permission = UpPerm::Configure})) {
        if (!lifecycle) lifecycle.emplace();
        if (!lifecycle->abort_incomplete_multipart_days)
            lifecycle->abort_incomplete_multipart_days = vh::recovery::kDefaultAbortIncompleteMultipartDays;
    }
    if (lifecycle) {
        try {
            auto key = findKey(ticket.api_key_id);
            auto client = adminClient(key);
            (void)applyLifecycle(*client, *key, row->bucket, *lifecycle);
            if (lifecycle->abort_incomplete_multipart_days &&
                *lifecycle->abort_incomplete_multipart_days != vh::recovery::kDefaultAbortIncompleteMultipartDays) {
                auto policy = db::query::recovery::Policy::get(vaultId);
                policy.abort_incomplete_multipart_days = *lifecycle->abort_incomplete_multipart_days;
                policy.updated_by = actor->id;
                db::query::recovery::Policy::upsert(policy);
            }
            if (lifecycle->abort_incomplete_multipart_days)
                BucketQuery::recordMultipartCleanupApplied(row->id, *lifecycle->abort_incomplete_multipart_days);
            auditRecord(actor, "lifecycle.set", id, ticket.api_key_id, vaultId, bmodel::AuditOutcome::Ok,
                        {{"patch", patchJson(*lifecycle)}});
        } catch (const std::exception& e) {
            warnings.push_back(std::string("the lifecycle rule was not applied: ") + e.what());
            auditRecord(actor, "lifecycle.set", id, ticket.api_key_id, vaultId, bmodel::AuditOutcome::Failed, {{"error", e.what()}});
        }
    }
    // Backblaze B2 keeps every version unless a rule says otherwise: a bucket Vaulthalla created (or the empty one
    // the gateway adopted) starts with what its creator chose, by default only the latest version.
    if (id.provider == "backblaze-b2") {
        if (ticket.mode == BucketMode::Create || req.mode == BucketMode::CreateOrAdoptEmpty) {
            for (auto& w : ops::recovery::detail::applyNewBucketHistory(actor, vaultId, req.keep_history))
                warnings.push_back(std::move(w));
        } else {
            warnings.push_back("bucket '" + row->bucket + "' was adopted with its lifecycle rules as they are: Backblaze B2 "
                               "keeps every old version until a rule removes them (vh vault recovery set " +
                               std::to_string(vaultId) + " --mode off keeps only the latest version)");
        }
    }
    if (req.events)
        if (const auto w = detail::subscribeNewVault(actor, vaultId, req.events_prefix, ticket.mode == BucketMode::Adopt))
            warnings.push_back(*w);
    for (const auto& w : warnings)
        log::Registry::storage()->warn("[ops::upstream] vault {} on bucket '{}': {}", vaultId, row->bucket, w);
    return warnings;
}

void detail::adoptBoundBucket(const Actor& actor, const unsigned int apiKeyId, const unsigned int vaultId,
                              const std::string& bucket) {
    requireActor(actor);
    const auto key = findKey(KeyRef{apiKeyId});
    const auto id = identityOf(key, bucket);
    requireUnprotected(actor, id, "bucket.adopt", key->id);
    for (const auto& b : storage::upstream::bindingsFor(id))
        if (b.vault_id != vaultId)
            throw Conflict("bucket '" + bucket + "' is also used by vault '" + b.vault_name + "' (ID " +
                           std::to_string(b.vault_id) + "); Vaulthalla adopts a bucket for one vault only");
    auto client = adminClient(key, id);
    const auto region = mapped([&] { return client->headBucket(bucket); });
    if (!region) throw NotFound("bucket '" + bucket + "' does not exist");

    const auto current = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
    if (current && current->vault_id && *current->vault_id != vaultId)
        throw Conflict("bucket '" + bucket + "' is recorded for vault " + std::to_string(*current->vault_id));
    if (current && current->ownership != bmodel::Ownership::Unmanaged) return;   // already managed or adopted

    std::optional<int64_t> rowId;
    if (current && current->vault_id) {
        // Recorded for this vault but unmanaged: adopt in place (the vault keeps its binding).
        rowId = current->id;
    } else {
        const auto token = provision::newOperationToken();
        const auto outcome = BucketQuery::upsertAdopted(id, region, key->id, token);
        switch (outcome.result) {
        case db::query::upstream::AdoptResult::Adopted: break;
        case db::query::upstream::AdoptResult::Protected: throw Denied("bucket '" + bucket + "' is protected");
        case db::query::upstream::AdoptResult::BoundElsewhere:
            throw Conflict("bucket '" + bucket + "' is already bound to another vault");
        case db::query::upstream::AdoptResult::Busy:
            throw Conflict("another operation is working on bucket '" + bucket + "'; try again when it has finished");
        }
        if (!outcome.bucket) throw std::runtime_error("adoption returned no bucket row");
        rowId = outcome.bucket->id;
        if (!BucketQuery::setProvisioningState(*rowId, bmodel::ProvisioningState::Ready, token))
            throw Conflict("bucket '" + bucket + "' was taken by another operation while it was being adopted");
    }
    BucketQuery::bindVault(*rowId, vaultId, bmodel::Ownership::Adopted);
    auditRecord(actor, "bucket.adopt", id, key->id, vaultId, bmodel::AuditOutcome::Ok,
                {{"vault_id", vaultId}, {"bound", true}, {"via", "recovery"}});
    log::Registry::audit()->info("[ops::upstream] {} adopted bucket '{}' for vault {} ({})", actor->name(), bucket, vaultId,
                                 id.toString());
}

void abortProvision(const ProvisionTicket& ticket, const std::string& reason) noexcept {
    if (!ticket.active()) return;
    try {
        const auto row = BucketQuery::get(ticket.upstream_bucket_id);
        if (!row) return;
        std::unique_ptr<padmin::AdminClient> client;
        try {
            if (const auto key = db::query::vault::APIKey::getAPIKey(ticket.api_key_id)) client = adminClient(key);
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[ops::upstream] no admin client to roll back '{}': {}", row->bucket, e.what());
        }
        provision::compensate(client.get(), {.row = *row, .token = ticket.operation_token, .created = ticket.created}, reason);
        auditRecord(nullptr, ticket.mode == BucketMode::Create ? "bucket.create.rollback" : "bucket.adopt.rollback",
                    row->identity(), ticket.api_key_id, std::nullopt, bmodel::AuditOutcome::Ok, {{"reason", reason}});
    } catch (const std::exception& e) {
        log::Registry::storage()->error("[ops::upstream] rollback of bucket provisioning failed: {}", e.what());
    }
}

// ---- detach and cleanup --------------------------------------------------------------------------------------------

BucketRow detach(const Actor& actor, const KeyRef& ref, const std::string& bucket) {
    auto key = authorize(actor, ref, UpPerm::Destroy, KeyPerm::Consume);
    const auto id = identityOf(key, bucket);
    requireUnprotected(actor, id, "detach", key->id);
    const auto row = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
    if (!row || row->ownership == bmodel::Ownership::Unmanaged)
        throw Invalid("bucket '" + bucket + "' isn't managed or adopted by Vaulthalla");
    if (const auto bound = storage::upstream::bindingsFor(id); !bound.empty())
        throw Conflict("bucket '" + bucket + "' is still used by vault '" + bound.front().vault_name + "' (ID " +
                       std::to_string(bound.front().vault_id) + (bound.front().deleted ? ", pending deletion" : "") +
                       "); detach it after that vault is gone");
    if (!db::query::upstream::Subscription::listLiveForBucket(id.provider, *id.account_ref, id.bucket).empty())
        throw Conflict("bucket '" + bucket + "' still has a live event subscription; turn it off first");
    if (row->provisioning_state == bmodel::ProvisioningState::Creating ||
        row->provisioning_state == bmodel::ProvisioningState::Configuring ||
        row->provisioning_state == bmodel::ProvisioningState::Deleting)
        throw Conflict("bucket '" + bucket + "' is being " +
                       std::string(row->provisioning_state == bmodel::ProvisioningState::Deleting ? "cleaned up" : "provisioned") +
                       " right now; try again when that has finished");

    auto client = adminClient(key, id);
    bool lifecycleRemoved = false;
    try {
        LifecyclePatch clear;
        clear.clear = true;
        // Every vaulthalla-* rule goes: the owned rule and the manifest-versions rule file recovery manages (on
        // Backblaze B2 too, through its native API: the bucket then keeps every version again, as B2 does).
        if (client->supportsLifecycle()) lifecycleRemoved = applyLifecycle(*client, *key, bucket, clear, true);
    } catch (const NeedsConfirmation&) {
        throw;
    } catch (const std::exception& e) {
        auditRecord(actor, "detach", id, key->id, std::nullopt, bmodel::AuditOutcome::Failed, {{"error", e.what()}});
        throw Invalid(std::string("our lifecycle rule could not be removed, nothing was changed: ") + e.what());
    }
    if (!BucketQuery::setOwnership(row->id, bmodel::Ownership::Unmanaged, bmodel::ProvisioningState::Detached,
                                   row->operation_token))
        throw Conflict("bucket '" + bucket + "' changed while it was being detached (another operation took it); "
                       "run the detach again");
    // The recovery retention lived in the rules just removed: the record says so too.
    try {
        if (const auto v = BucketQuery::getVersioning(row->id); v && v->retention_mode != "unset")
            BucketQuery::recordRetention(row->id, "unset", std::nullopt, actor->id);
        BucketQuery::clearMultipartCleanup(row->id);   // so was the unfinished upload cleanup (#537)
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[ops::upstream] bucket '{}': recovery retention record not cleared: {}", bucket,
                                       e.what());
    }
    auditRecord(actor, "detach", id, key->id, std::nullopt, bmodel::AuditOutcome::Ok,
                {{"previous_ownership", bmodel::to_string(row->ownership)}, {"lifecycle_rule_removed", lifecycleRemoved}});
    return rowFor(id);
}

namespace {

// Everything that forbids a cleanup (empty: allowed). Checked at preflight and again right before deleting.
std::vector<std::string> cleanupBlockers(const BucketIdentity& id, const std::optional<BucketModel>& row) {
    std::vector<std::string> out;
    if (!row || row->ownership != bmodel::Ownership::Managed || !row->created_by_vaulthalla)
        out.emplace_back("Vaulthalla only deletes buckets it created; this one is " +
                         std::string(row ? bmodel::to_string(row->ownership) : "unmanaged"));
    else if (row->provisioning_state == bmodel::ProvisioningState::Creating ||
             row->provisioning_state == bmodel::ProvisioningState::Configuring)
        out.emplace_back("a provisioning attempt is still working on this bucket");
    else if (row->provisioning_state == bmodel::ProvisioningState::Deleting)
        out.emplace_back("another cleanup is running on this bucket");
    else if (row->provisioning_state != bmodel::ProvisioningState::Ready &&
             row->provisioning_state != bmodel::ProvisioningState::Failed &&
             row->provisioning_state != bmodel::ProvisioningState::Detached)
        out.emplace_back("the bucket's record is " + bmodel::to_string(row->provisioning_state) +
                         ", not a settled bucket Vaulthalla created");
    for (const auto& b : storage::upstream::bindingsFor(id))
        out.push_back("used by vault '" + b.vault_name + "' (ID " + std::to_string(b.vault_id) + ")" +
                      (b.deleted ? ", pending deletion: purge or restore it first" : ""));
    if (id.account_ref && !db::query::upstream::Subscription::listLiveForBucket(id.provider, *id.account_ref, id.bucket).empty())
        out.emplace_back("an event subscription is still live on this bucket");
    return out;
}

}

CleanupPlan cleanupPreflight(const Actor& actor, const KeyRef& ref, const std::string& bucket) {
    auto key = authorize(actor, ref, UpPerm::Destroy, KeyPerm::Consume);
    const auto id = identityOf(key, bucket);
    requireUnprotected(actor, id, "cleanup.preflight", key->id);
    const auto row = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);

    CleanupPlan plan;
    plan.bucket = rowFor(id);
    plan.blockers = cleanupBlockers(id, row);
    if (!plan.blockers.empty()) return plan;   // nothing is listed for a bucket we may not delete

    auto client = adminClient(key, id);
    const auto config = mapped([&] { return client->inspect(bucket); });
    plan.versioning = config.versioning;
    plan.object_lock = config.object_lock;
    if (config.object_lock && *config.object_lock)
        plan.blockers.emplace_back("object lock is enabled: Vaulthalla never bypasses retention or legal holds");
    else if (!config.object_lock)
        plan.warnings.emplace_back("object lock could not be checked with this credential; locked objects would fail to delete");
    if (!plan.blockers.empty()) return plan;

    const auto counted = mapped([&] { return cleanupx::count(*client, bucket); });
    plan.objects = counted.objects;
    plan.versions = counted.versions;
    plan.delete_markers = counted.delete_markers;
    plan.bytes = counted.bytes;
    plan.truncated = counted.truncated;
    plan.sample_keys = counted.sample_keys;
    const auto issued = cleanupx::issueToken(id, counted, actor->id);
    plan.confirm_token = issued.token;
    plan.expires_at = issued.expires_at;
    auditRecord(actor, "cleanup.preflight", id, key->id, std::nullopt, bmodel::AuditOutcome::Ok,
                {{"objects", plan.objects}, {"versions", plan.versions}, {"delete_markers", plan.delete_markers},
                 {"bytes", plan.bytes}, {"truncated", plan.truncated}});
    return plan;
}

CleanupResult cleanup(const Actor& actor, const KeyRef& ref, const std::string& bucket, const std::string& confirmToken,
                      const bool deleteBucket) {
    auto key = authorize(actor, ref, UpPerm::Destroy, KeyPerm::Consume);
    const auto id = identityOf(key, bucket);
    requireUnprotected(actor, id, "cleanup", key->id);
    // #359: data.destroy, bound to this bucket and whether the bucket goes too. Asked before the preflight's
    // confirmation token is spent, so the resend after the step-up still carries a live one.
    if (!confirmToken.empty())
        if (const auto bound = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket))
            auth::stepup::require(auth::stepup::Family::DataDestroy,
                                  "upstream.bucket.cleanup:" + std::to_string(bound->id) +
                                      (deleteBucket ? ":delete_bucket" : ""));
    const auto seen = cleanupx::consumeToken(confirmToken, id, actor->id);
    if (!seen)
        throw NeedsConfirmation(CLEANUP_CONFIRM, "Run the cleanup preflight for bucket '" + bucket + "' and confirm what it "
                                "shows: this confirmation is missing, expired or for another bucket.");

    // Everything again, right before anything is deleted.
    const auto row = BucketQuery::getByIdentity(id.provider, *id.account_ref, id.bucket);
    if (const auto blockers = cleanupBlockers(id, row); !blockers.empty()) {
        auditRecord(actor, "cleanup", id, key->id, std::nullopt, bmodel::AuditOutcome::Refused, {{"blockers", blockers}});
        throw Conflict("bucket '" + bucket + "' can't be cleaned up: " + blockers.front());
    }
    auto client = adminClient(key, id);
    const auto now = mapped([&] { return cleanupx::count(*client, bucket); });
    if (!cleanupx::sameAs(*seen, now)) {
        auditRecord(actor, "cleanup", id, key->id, std::nullopt, bmodel::AuditOutcome::Refused,
                    {{"reason", "bucket changed since the preflight"}});
        throw NeedsConfirmation(CLEANUP_CONFIRM, "Bucket '" + bucket + "' changed since the preflight (" +
                                std::to_string(now.objects) + " objects, " + std::to_string(now.versions) +
                                " old versions now). Run the preflight again and confirm the new counts.");
    }
    requireUnprotected(actor, id, "cleanup", key->id);   // a lock set while counting still wins

    // The cleanup's own lease (fresh token, CAS from a settled state): adoption, create retries, detach and other
    // cleanups see the bucket as in flight until it ends, and the run re-checks the lease before every round.
    const auto leaseToken = provision::newOperationToken();
    const auto leased = BucketQuery::beginCleanup(row->id, leaseToken);
    if (!leased) {
        auditRecord(actor, "cleanup", id, key->id, std::nullopt, bmodel::AuditOutcome::Refused,
                    {{"reason", "another operation holds the bucket"}});
        throw Conflict("bucket '" + bucket + "' is held by another operation (provisioning, adoption or another cleanup); "
                       "try again when it has finished");
    }
    const auto run = cleanupx::execute(*client, bucket, deleteBucket, {},
                                       [&] { return BucketQuery::heartbeat(row->id, leaseToken); });

    CleanupResult out;
    out.deleted = run.deleted;
    out.failed = run.failed;
    out.bucket_deleted = run.bucket_deleted;
    out.errors = run.errors;
    if (!run.error.empty()) out.errors.insert(out.errors.begin(), run.error);
    if (run.bucket_deleted) out.outcome = "deleted";
    else if (run.emptied && !deleteBucket && !run.interrupted && !run.lease_lost) out.outcome = "emptied";
    else out.outcome = "partial";

    // Settle the row, but only while the lease is still ours; a partial or interrupted run leaves it failed with the
    // reason, which a new preflight + cleanup accepts again.
    const bool done = out.outcome != "partial";
    const auto lastError = done ? std::optional<std::string>{}
                                : std::make_optional<std::string>(
                                      "cleanup incomplete: " + std::to_string(run.deleted) + " deleted, " +
                                      std::to_string(run.failed) + " failed" +
                                      (run.error.empty() ? std::string{} : "; " + run.error));
    (void)BucketQuery::setProvisioningState(row->id,
                                            run.bucket_deleted ? bmodel::ProvisioningState::Deleted
                                                               : (done ? bmodel::ProvisioningState::Ready
                                                                       : bmodel::ProvisioningState::Failed),
                                            leaseToken, lastError);
    auditRecord(actor, "cleanup", id, key->id, std::nullopt, done ? bmodel::AuditOutcome::Ok : bmodel::AuditOutcome::Partial,
                {{"outcome", out.outcome}, {"deleted", out.deleted}, {"failed", out.failed},
                 {"bucket_deleted", out.bucket_deleted}, {"interrupted", run.interrupted}, {"lease_lost", run.lease_lost},
                 {"error", run.error}});
    log::Registry::audit()->warn("[ops::upstream] {} cleaned up bucket '{}': {} ({} deleted, {} failed)", actor->name(), bucket,
                                 out.outcome, out.deleted, out.failed);
    return out;
}

// ---- audit ---------------------------------------------------------------------------------------------------------

std::vector<AuditEntry> audit(const Actor& actor, const AuditQuery& query) {
    requireActor(actor);
    requireUpstream(actor, UpPerm::View);
    const auto limit = std::clamp(query.limit, 1u, 1000u);
    std::vector<AuditEntry> out;
    std::unordered_map<uint32_t, bool> keyVisible;
    const auto visible = [&](const std::optional<uint32_t>& keyId) {
        // Rows without a key (its credential was deleted, or a system action) only for full administrators; every
        // other row only for those who may view that key: accounts, buckets and errors of keys you can't see stay hidden.
        if (!keyId) return actor->isAdmin();
        if (const auto it = keyVisible.find(*keyId); it != keyVisible.end()) return it->second;
        const bool ok = rbac::resolver::Admin::has<KeyPerm>({.user = actor, .permission = KeyPerm::View, .api_key_id = *keyId});
        keyVisible.emplace(*keyId, ok);
        return ok;
    };
    // Fetch more than asked: rows the actor can't see are dropped before the limit applies.
    for (const auto& r : db::query::upstream::Audit::list(query.bucket, std::min(limit * 4u, 4000u))) {
        if (!visible(r.api_key_id)) continue;
        out.push_back({.id = r.id, .at = r.at, .user_name = r.user_name, .action = r.action, .provider = r.provider,
                       .account_ref = r.account_ref, .bucket = r.bucket, .outcome = bmodel::to_string(r.outcome),
                       .api_key_id = r.api_key_id, .vault_id = r.vault_id, .detail_json = r.detail_json});
        if (out.size() >= limit) break;
    }
    return out;
}

}
