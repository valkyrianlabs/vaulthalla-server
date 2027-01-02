#include "ops/APIKeys.hpp"
#include "audit/Trail.hpp"
#include "db/query/vault/ReadGrants.hpp"
#include "auth/stepup/StepUp.hpp"
#include "aws/Sessions.hpp"
#include "db/query/device/Device.hpp"

#include "db/query/identities/User.hpp"
#include "db/query/s3/Gateway.hpp"
#include "db/query/upstream/Subscription.hpp"
#include "db/query/vault/APIKey.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/Manager.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/provider/admin/Admin.hpp"
#include "storage/upstream/Names.hpp"
#include "sync/Controller.hpp"
#include "vault/APIKeyManager.hpp"

#include <paths.h>
#include <pqxx/except>

#include <algorithm>
#include <utility>

namespace vh::ops::api_keys {

namespace {

using KeyPerm = rbac::permission::admin::keys::APIPermissions;

bool canOnKey(const Actor& actor, const KeyPerm permission, const unsigned int keyId) {
    return rbac::resolver::Admin::has<KeyPerm>({.user = actor, .permission = permission, .api_key_id = keyId});
}

std::string describe(const Ref& ref) {
    if (const auto* id = std::get_if<unsigned int>(&ref)) return std::to_string(*id);
    return std::get<std::string>(ref);
}

APIKeyPtr requireKey(const Ref& ref) {
    APIKeyPtr key;
    if (const auto* id = std::get_if<unsigned int>(&ref)) {
        if (*id == 0) throw Invalid("API key ID must be a positive integer");
        key = db::query::vault::APIKey::getAPIKey(*id);
    } else {
        key = db::query::vault::APIKey::getAPIKey(std::get<std::string>(ref));
    }
    if (!key) throw NotFound("API key not found: " + describe(ref));
    return key;
}

std::shared_ptr<rbac::identities::User> requireOwner(const Actor& actor, const std::optional<Ref>& ref) {
    if (!ref) return actor;
    std::shared_ptr<rbac::identities::User> user;
    if (const auto* id = std::get_if<unsigned int>(&*ref)) user = vh::identities::manager().user(*id);
    else user = vh::identities::manager().userByName(std::get<std::string>(*ref));
    if (!user) throw NotFound("owner not found: " + describe(*ref));
    return user;
}

void refuseMissing(const std::vector<std::string>& missing) {
    if (missing.empty()) return;
    std::string msg = "missing required";
    for (const auto& m : missing) msg += " " + m + (m == missing.back() ? "" : ",");
    throw Invalid(msg);
}

std::string sessionLabel(const vault::model::APIKey& key) { return "API key '" + key.name + "'"; }

// Makes `key` a Roles Anywhere key with `config`: the parts the server decides (the common name, the region and
// endpoint left out) and every rule that needs no request.
void applyRolesAnywhere(const Actor& actor, vault::model::APIKey& key, aws::RolesAnywhere config) {
    const auto previous = key.roles_anywhere;
    if (key.provider != vault::model::S3Provider::AWS)
        throw Invalid("IAM Roles Anywhere is an AWS feature: a " + vault::model::to_string(key.provider) +
                      " key signs with an access key and secret");
    if (const auto problem = aws::problemWith(config)) throw Invalid(*problem);
    if (config.source == aws::CertificateSource::Files) {
        config.subject.clear();
        if (previous != config && !actor->isSuperAdmin())
            throw Denied("only super admins may use certificate files: they are read by the server's own account");
    } else {
        // The common name an existing managed configuration has stays (its role's trust policy pins it), renames included.
        config.subject = previous && !previous->subject.empty()
                             ? previous->subject
                             : aws::subjectForKey(db::query::device::Devices::nodeId(), key.user_id, key.name);
    }
    key.auth = aws::AuthMode::RolesAnywhere;
    key.access_key.clear();
    key.secret_access_key.clear();
    if (key.region.empty() || key.region == "auto") key.region = config.sessionRegion();
    if (!storage::upstream::validAwsRegion(key.region)) throw Invalid("invalid AWS region '" + key.region + "'");
    if (key.endpoint.empty())
        key.endpoint = "https://s3." + key.region +
                       (config.trust_anchor_arn.starts_with("arn:aws-cn:") ? ".amazonaws.com.cn" : ".amazonaws.com");
    // Its requests carry a session token: they go to AWS and nowhere else.
    if (!aws::isS3Endpoint(key.endpoint))
        throw Invalid("a Roles Anywhere key needs an AWS S3 endpoint such as https://s3." + key.region +
                      ".amazonaws.com");
    key.roles_anywhere = std::move(config);
}

// The checks every key gets, plus, for a Roles Anywhere key, a real session. An AWS key that is new to Roles Anywhere or
// signs in another way is asked who it is (STS); `buckets` must answer. The account AWS named, when it was asked.
std::optional<std::string> requireWorkingKey(const APIKeyPtr& key, const bool signInChanged,
                                             const std::vector<std::string>& buckets) {
    // Test mode sends nothing, unless the test brought its own sessions (and the provider it asks).
    if (paths::testMode && !(key->rolesAnywhere() && aws::sessionsReplacedForTesting())) return std::nullopt;
    std::optional<std::string> account;
    if (key->rolesAnywhere()) {
        try {
            aws::sessions().establish(*key->roles_anywhere, sessionLabel(*key));
        } catch (const aws::SessionError& e) {
            throw Invalid(e.what());
        }
    }
    try {
        if (key->provider == vault::model::S3Provider::AWS && (key->rolesAnywhere() || signInChanged)) {
            const auto admin = storage::s3::provider::admin::adminFor(key);
            if (!admin) throw Invalid("provider administration is not available for this key");
            account = admin->identity().account_ref;
        }
        if (paths::testMode) return account;
        const auto [valid, errors] = storage::s3::Controller(key, "").validateAPICredentials();
        if (!valid) throw Invalid("API key validation failed:\n" + errors);
        for (const auto& bucket : buckets) {
            try {
                (void)storage::s3::Controller(key, bucket).isBucketEmpty();
            } catch (const std::exception& e) {
                throw Invalid("the new credentials can't list bucket '" + bucket + "', which a vault uses: " + e.what());
            }
        }
    } catch (const std::exception& e) {
        if (key->rolesAnywhere()) aws::sessions().forget(*key->roles_anywhere);
        if (dynamic_cast<const Error*>(&e)) throw;
        throw Invalid(std::string("API key validation failed: ") + e.what());
    }
    return account;
}

}

APIKeyPtr create(const Actor& actor, const Create& req) {
    requireActor(actor);
    const auto owner = requireOwner(actor, req.owner);
    if (!rbac::resolver::Admin::has<KeyPerm>({.user = actor, .permission = KeyPerm::Create, .target_user_id = owner->id}))
        throw Denied("you do not have permission to create API keys for this owner");

    std::vector<std::string> missing;
    if (req.name.empty()) missing.emplace_back("name");
    if (req.roles_anywhere) {
        if (!req.access_key.empty() || !req.secret_access_key.empty())
            throw Invalid("a key uses either IAM Roles Anywhere or an access key, not both");
    } else {
        if (req.access_key.empty()) missing.emplace_back("access key");
        if (req.secret_access_key.empty()) missing.emplace_back("secret key");
        if (req.endpoint.empty()) missing.emplace_back("endpoint");
    }
    refuseMissing(missing);

    auto key = std::make_shared<vault::model::APIKey>(owner->id, req.name, req.provider, req.access_key,
                                                      req.secret_access_key, req.region.empty() ? "auto" : req.region,
                                                      req.endpoint);
    if (req.roles_anywhere) {
        applyRolesAnywhere(actor, *key, *req.roles_anywhere);
        // An access key with the same name and id is replaced (the same credential again); a Roles Anywhere key has no
        // id to tell a repeat from another configuration.
        for (const auto& other : db::query::vault::APIKey::listAPIKeys(owner->id))
            if (other && other->rolesAnywhere() && other->name == key->name)
                throw Conflict("this owner already has a Roles Anywhere key named '" + key->name +
                               "'; change it instead (vh api-key update)");
    }
    // The identity (and protection locks) of the buckets a key reaches follows its endpoint; a label that contradicts
    // it would split one bucket into two identities.
    if (const auto mismatch = storage::s3::provider::admin::providerEndpointMismatch(*key)) throw Invalid(*mismatch);
    const auto account = requireWorkingKey(key, false, {});

    auth::stepup::require(auth::stepup::Family::Secrets);
    key->id = runtime::Deps::get().apiKeyManager->addAPIKey(key);
    if (account && !account->empty()) runtime::Deps::get().apiKeyManager->setAccountRef(key->id, *account);
    return requireKey(key->id);
}

bool mayEdit(const Actor& actor, const unsigned int keyId) { return actor && canOnKey(actor, KeyPerm::Edit, keyId); }

APIKeyPtr update(const Actor& actor, const Ref& ref, const Update& req) {
    requireActor(actor);
    auto key = requireKey(ref);
    if (!canOnKey(actor, KeyPerm::Edit, key->id)) throw Denied("you do not have permission to edit this API key");
    // A managed bucket's key is the managed-storage service's to rotate (design/cloud/managed-remotes.md): people see
    // it, never change it. After an ejection it is an ordinary customer key again.
    if (key->cloudIssued())
        throw Conflict("API key '" + key->name + "' was issued by managed storage for a vault's bucket and is read-only; "
                       "`vh cloud storage rotate <vault>` replaces it");
    const auto previousProvider = key->provider;
    const auto previousEndpoint = key->endpoint;
    const auto previousAccessKey = key->access_key;
    const auto previousRegion = key->region;
    const auto previousAuth = key->auth;
    const auto previousConfig = key->roles_anywhere;

    if (req.name) key->name = *req.name;
    if (req.provider) key->provider = *req.provider;
    if (req.endpoint) key->endpoint = *req.endpoint;
    if (req.region) key->region = req.region->empty() ? "auto" : *req.region;
    const bool newSecret = req.secret_access_key && !req.secret_access_key->empty();
    const bool newAccessKey = req.access_key && !req.access_key->empty();
    if (req.roles_anywhere) {
        if (newAccessKey || newSecret) throw Invalid("a key uses either IAM Roles Anywhere or an access key, not both");
        applyRolesAnywhere(actor, *key, *req.roles_anywhere);
    } else if (key->rolesAnywhere() && (newAccessKey || newSecret)) {
        if (!newAccessKey || !newSecret)
            throw Invalid("turning this key into an access key needs both the access key and its secret key");
        key->auth = aws::AuthMode::AccessKey;
        key->roles_anywhere.reset();
        key->access_key = *req.access_key;
    } else if (key->rolesAnywhere()) {
        applyRolesAnywhere(actor, *key, aws::RolesAnywhere(*key->roles_anywhere));   // provider, endpoint, region rules
    } else if (req.access_key) {
        key->access_key = *req.access_key;
    }
    if (const auto mismatch = storage::s3::provider::admin::providerEndpointMismatch(*key)) throw Invalid(*mismatch);

    std::vector<std::string> missing;
    if (key->name.empty()) missing.emplace_back("name");
    if (!key->rolesAnywhere() && key->access_key.empty()) missing.emplace_back("access key");
    if (key->endpoint.empty()) missing.emplace_back("endpoint");
    refuseMissing(missing);

    // Checked before anything is judged or written: which account the new credentials reach decides what a changed way
    // of signing in means. A change of credentials must also still reach every bucket a vault has on this key.
    const bool signInChanged = key->auth != previousAuth || key->roles_anywhere != previousConfig;
    auto probe = std::make_shared<vault::model::APIKey>(*key);
    if (newSecret) probe->secret_access_key = *req.secret_access_key;
    else if (!paths::testMode && !key->rolesAnywhere())
        probe->secret_access_key = runtime::Deps::get().apiKeyManager->getAPIKey(key->id)->secret_access_key;
    const auto probedAccount =
        requireWorkingKey(probe, signInChanged,
                          signInChanged ? db::query::vault::APIKey::listBucketsUsingKey(key->id)
                                        : std::vector<std::string>{});
    const auto account = probedAccount ? probedAccount
                         : key->rolesAnywhere() ? std::make_optional(key->roles_anywhere->accountId()) : std::nullopt;

    // An administrative key repointed at another account (#237) must not stay "administrative" there on authority
    // nobody with admin.upstream.configure granted for it; while event channels run on it, it can't move at all.
    // Another way to sign in to the same AWS account moves nothing.
    const bool sameAccount = signInChanged && account && key->provider_account_id == account;
    const bool repointed = key->provider != previousProvider || key->endpoint != previousEndpoint ||
                           (!sameAccount && (signInChanged || key->access_key != previousAccessKey));
    if (repointed && key->admin_enabled)
        if (const auto n = db::query::upstream::Subscription::countActiveUsingKey(key->id); n > 0)
            throw Conflict("API key '" + key->name + "' operates " + std::to_string(n) + " active event subscription" +
                           (n == 1 ? "" : "s") + "; turn them off (vh upstream events disable) before changing its "
                           "provider, endpoint or credentials");

    auth::stepup::require(auth::stepup::Family::Secrets);
    if (newSecret) key->secret_access_key = *req.secret_access_key;

    try {
        runtime::Deps::get().apiKeyManager->updateAPIKey(key);
    } catch (const pqxx::unique_violation&) {
        throw Conflict("another API key of this owner already has this name and access key");
    }

    // What the buckets are signed in with decides whether syncs work, so a change of it is one of the server's events.
    if (newSecret || newAccessKey || key->auth != previousAuth || key->roles_anywhere != previousConfig || key->endpoint != previousEndpoint ||
        key->region != previousRegion || key->provider != previousProvider) {
        std::string what;
        const auto changed = [&](const bool is, const char* name) {
            if (is) what += (what.empty() ? "" : ",") + std::string(name);
        };
        changed(newAccessKey && key->access_key != previousAccessKey, "access_key");
        changed(newSecret, "secret_access_key");
        changed(key->auth != previousAuth || key->roles_anywhere != previousConfig, "sign_in");
        changed(key->endpoint != previousEndpoint, "endpoint");
        changed(key->region != previousRegion, "region");
        changed(key->provider != previousProvider, "provider");
        if (!what.empty())
            vh::audit::record({.action = "api_key.update", .actor_id = actor->id, .actor = actor->name(),
                               .details = {{"api_key_id", key->id}, {"changed", what}}},
                              "[ops::api_keys] " + actor->name() + " changed the API key '" + key->name + "': " + what);
    }

    // The account a key belongs to (#237: bucket identity, protection locks) follows its provider, endpoint and access
    // key; a change means it must be resolved again.
    if (repointed) {
        if (key->admin_enabled) {
            db::query::vault::APIKey::resetAdmin(key->id);
            log::Registry::audit()->warn("[ops::api_keys] {} repointed administrative API key {} ('{}'): provider "
                                         "administration turned off until it is enabled again", actor->name(), key->id,
                                         key->name);
        } else {
            runtime::Deps::get().apiKeyManager->setAccountRef(key->id, std::nullopt);
        }
    }
    if (previousConfig && previousConfig != key->roles_anywhere) aws::sessions().forget(*previousConfig);
    if (key->auth != previousAuth)
        log::Registry::audit()->info("[ops::api_keys] {} changed API key {} ('{}') from {} to {}", actor->name(), key->id,
                                     key->name, aws::to_string(previousAuth), aws::to_string(key->auth));

    // Another provider or endpoint is another service: what its buckets can do is probed again on first use
    // (design/encryption/06-publish-without-preconditions.md §7).
    if (key->provider != previousProvider || key->endpoint != previousEndpoint)
        db::query::vault::BucketCapability::clearForKey(key->id);

    // Vaults bound to the key keep their binding (same id); their live engines pick up the new credentials.
    if (const auto& storage = runtime::Deps::get().storageManager) {
        for (const auto& [vaultId, vaultName] : db::query::vault::APIKey::listVaultsUsingKey(key->id)) {
            try {
                storage->reloadEngine(vaultId);
            } catch (const std::exception& e) {
                log::Registry::storage()->warn("[ops::api_keys] API key {} updated, but reloading vault {} ({}) failed: {}",
                                               key->id, vaultName, vaultId, e.what());
            }
        }
        // The next sync is the one that shows whether the new key works: never one of a task that still has the old engine.
        if (const auto& sync = runtime::Deps::get().syncController) sync->refreshEngines();
    }
    return requireKey(key->id);
}

APIKeyPtr remove(const Actor& actor, const Ref& ref) {
    requireActor(actor);
    auto key = requireKey(ref);
    if (!canOnKey(actor, KeyPerm::Remove, key->id)) throw Denied("you do not have permission to remove this API key");
    if (key->cloudIssued())
        throw Conflict("API key '" + key->name + "' was issued by managed storage for a vault's bucket and is read-only; "
                       "switching the vault's managed storage off removes it");

    // Removing a key used to cascade into every vault's s3 row (bucket binding gone, silently). Refuse instead;
    // the vault_remote.api_key_id foreign key is ON DELETE RESTRICT for anything racing this check.
    const auto refuseInUse = [&](const std::vector<std::pair<unsigned int, std::string>>& vaults) {
        std::string names;
        for (const auto& [id, name] : vaults) names += (names.empty() ? "" : ", ") + name;
        throw Invalid("API key '" + key->name + "' is in use by " + std::to_string(vaults.size()) +
                      (vaults.size() == 1 ? " vault: " : " vaults: ") + names +
                      ". Move or remove those vaults first.");
    };
    if (const auto vaults = db::query::vault::APIKey::listVaultsUsingKey(key->id); !vaults.empty()) refuseInUse(vaults);
    // An event channel (#96) polls its queue with this key.
    if (const auto n = db::query::upstream::Subscription::countActiveUsingKey(key->id); n > 0)
        throw Conflict("API key '" + key->name + "' operates " + std::to_string(n) +
                       " event subscription(s); turn event-driven sync off for those vaults first");

    // An S3 gateway upstream profile creates buckets with this key (migration 154, ON DELETE RESTRICT): without it the
    // profile's credentials would go back to creating local vaults, silently.
    if (const auto profiles = db::query::s3::Gateway::listUpstreamProfilesUsingKey(key->id); !profiles.empty()) {
        std::string names;
        for (const auto& profile : profiles) names += (names.empty() ? "" : ", ") + profile.name;
        throw Conflict("API key '" + key->name + "' is used by S3 gateway upstream profile" +
                       (profiles.size() == 1 ? " " : "s ") + names + "; delete or repoint " +
                       (profiles.size() == 1 ? "it" : "them") + " first (vh s3-gateway upstream)");
    }

    // Vault read grants (migration 155) minted provider keys with it: without it they could never be deleted.
    if (const auto n = db::query::vault::ReadGrants::liveCountForApiKey(key->id); n > 0)
        throw Conflict("API key '" + key->name + "' created the upstream keys of " + std::to_string(n) +
                       " vault read grant(s) that are not revoked; revoke them first (vh vault read-grant list)");

    auth::stepup::require(auth::stepup::Family::Secrets);
    try {
        runtime::Deps::get().apiKeyManager->removeAPIKey(key->id);
    } catch (const pqxx::foreign_key_violation&) {
        refuseInUse(db::query::vault::APIKey::listVaultsUsingKey(key->id));
        throw;
    }
    if (key->roles_anywhere) aws::sessions().forget(*key->roles_anywhere);
    return key;
}

APIKeyPtr get(const Actor& actor, const Ref& ref) {
    requireActor(actor);
    auto key = requireKey(ref);
    if (!canOnKey(actor, KeyPerm::View, key->id)) throw Denied("you do not have permission to view this API key");
    return key;
}

std::vector<APIKeyPtr> list(const Actor& actor, db::model::ListQueryParams params) {
    requireActor(actor);
    const auto& perms = actor->apiKeysPerms();
    auto keys = perms.self.canView() && !(perms.admin.canView() || perms.user.canView())
        ? runtime::Deps::get().apiKeyManager->listUserAPIKeys(actor->id)
        : runtime::Deps::get().apiKeyManager->listAPIKeys();
    std::erase_if(keys, [&](const APIKeyPtr& key) { return !key || !canOnKey(actor, KeyPerm::View, key->id); });

    // The visibility filter runs per key, so --filter/--sort/--limit/--page apply here, after it.
    if (params.filter)
        std::erase_if(keys, [&](const APIKeyPtr& key) { return key->name.find(*params.filter) == std::string::npos; });
    if (params.sort && *params.sort != "name" && *params.sort != "id")
        throw Invalid("API keys can be sorted by 'name' or 'id'");
    const bool byName = params.sort && *params.sort == "name";
    const bool desc = params.direction && *params.direction == db::model::SortDirection::DESC;
    std::ranges::sort(keys, [&](const APIKeyPtr& a, const APIKeyPtr& b) {
        const bool less = byName ? a->name < b->name : a->id < b->id;
        const bool greater = byName ? b->name < a->name : b->id < a->id;
        return desc ? greater : less;
    });
    if (params.limit) {
        const auto page = params.page.value_or(1);
        const auto start = std::min<std::size_t>(keys.size(), (page > 0 ? page - 1 : 0) * *params.limit);
        const auto end = std::min<std::size_t>(keys.size(), start + *params.limit);
        keys = std::vector<APIKeyPtr>(keys.begin() + static_cast<std::ptrdiff_t>(start),
                                      keys.begin() + static_cast<std::ptrdiff_t>(end));
    }
    return keys;
}

}
