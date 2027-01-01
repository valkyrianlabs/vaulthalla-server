// ops::recovery policy, provider versioning and costs (.claude/context/recovery.md, "Provider versioning" and "Costs"):
// status, update, versioningDisclosure, suspendVersioning, costs. The only authorizing boundary for these; the
// primitives beneath (recovery::provider::policy, recovery::cost, db::query) never authorize.

#include "ops/Recovery.hpp"
#include "vault/Remotes.hpp"
#include "mirror/access/Access.hpp"
#include "auth/stepup/StepUp.hpp"

#include "db/query/recovery/Generation.hpp"
#include "db/query/recovery/Policy.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/upstream/Audit.hpp"
#include "db/query/upstream/Bucket.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/Remote.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "ops/Stats.hpp"
#include "ops/Upstream.hpp"
#include "ops/VaultSettings.hpp"
#include "rbac/permission/admin/Upstream.hpp"
#include "rbac/permission/admin/keys/API.hpp"
#include "rbac/permission/vault/sync/Config.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "recovery/cost/Alerts.hpp"
#include "recovery/cost/Estimator.hpp"
#include "recovery/cost/Report.hpp"
#include "recovery/local/Versions.hpp"
#include "recovery/provider/Policy.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/s3/provider/admin/Admin.hpp"
#include "storage/upstream/Guard.hpp"
#include "storage/upstream/Inventory.hpp"
#include "storage/upstream/Lifecycle.hpp"
#include "storage/upstream/model/Audit.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "units/Size.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/except>

#include <algorithm>
#include <chrono>
#include <ctime>
#include <regex>
#include <unordered_set>

namespace vh::ops::recovery {

namespace {

namespace pol = vh::recovery::provider::policy;
namespace rcost = vh::recovery::cost;
namespace padmin = storage::s3::provider::admin;
namespace rq = db::query::recovery;
using PolUpPerm = rbac::permission::admin::UpstreamPermissions;
using PolKeyPerm = rbac::permission::admin::keys::APIPermissions;
using PolSyncPerm = rbac::permission::vault::sync::SyncConfigPermissions;
using PolOutcome = storage::upstream::model::AuditOutcome;

std::time_t polNow() { return std::time(nullptr); }

std::shared_ptr<vault::model::Vault> polRequireVault(const uint32_t vaultId) {
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    const auto& deps = runtime::Deps::get();
    const auto vault = deps.storageManager ? deps.storageManager->getVault(vaultId) : nullptr;
    if (!vault) throw NotFound("vault not found: " + std::to_string(vaultId));
    return vault;
}

void polRequireSync(const Actor& actor, const uint32_t vaultId, const PolSyncPerm perm, const std::string& vaultName) {
    if (rbac::resolver::Vault::has<PolSyncPerm>({.user = actor, .permission = perm, .vault_id = vaultId})) return;
    throw Denied(perm == PolSyncPerm::Edit
                     ? "changing the recovery settings of vault '" + vaultName + "' needs vault sync.config.edit"
                     : "you do not have permission to view the recovery settings of vault '" + vaultName + "'");
}

// costs and the disclosure: what reads the vault's sync settings, and its pricing statistics (stats.vault.pricing:
// the owner, or an admin role with view + view_stats on the vault).
void polRequireCosts(const Actor& actor, const uint32_t vaultId, const std::string& vaultName) {
    polRequireSync(actor, vaultId, PolSyncPerm::View, vaultName);
    if (!ops::stats::canViewVault(actor, vaultId))
        throw Denied("the recovery costs of vault '" + vaultName + "' are pricing statistics: they need the vault's owner, "
                     "or an admin role with view and view_stats on it");
}

// Adapter and primitive failures as ops refusals; anything else stays a fault.
template <typename Fn>
auto polMapped(Fn&& fn) -> decltype(fn()) {
    try {
        return fn();
    } catch (const Error&) {
        throw;
    } catch (const storage::upstream::BucketProtected& e) {
        throw Denied(e.what());
    } catch (const storage::upstream::lifecycle::UnmodeledOwnedRule& e) {
        throw Conflict(e.what());
    } catch (const padmin::CapabilityMissing& e) {
        throw Invalid(e.what());
    } catch (const padmin::ProviderError& e) {
        if (e.accessDenied()) throw Denied(std::string("the provider refused: ") + e.what());
        if (e.notFound()) throw NotFound(e.what());
        if (e.http_status == 409) throw Conflict(std::string("the provider refused: ") + e.what());
        throw;
    } catch (const std::invalid_argument& e) {
        throw Invalid(e.what());
    }
}

void polAudit(const Actor& actor, const std::string& action, const pol::VaultBucket& vb, const PolOutcome outcome,
              nlohmann::json detail = nlohmann::json::object()) {
    storage::upstream::model::AuditRecord r;
    if (actor) {
        r.user_id = actor->id;
        r.user_name = actor->name();
    }
    r.action = action;
    r.provider = vb.identity.provider;
    r.account_ref = vb.identity.account_ref.value_or("");
    r.bucket = vb.bucket;
    r.api_key_id = vb.api_key_id;
    r.vault_id = vb.vault_id;
    r.outcome = outcome;
    r.detail_json = detail.is_object() ? detail.dump() : std::string("{}");
    db::query::upstream::Audit::appendNoThrow(r);
}

// Why provider versioning can't be used with this vault's provider at all, without a request ("" = it can).
std::string polProviderGap(const pol::VaultBucket& vb) {
    if (!vb.key) return "the vault's API key no longer exists";
    return vh::recovery::provider::unsupportedReason(vb.identity.provider);
}

// Backblaze B2: every bucket keeps versions, lifecycle rules decide for how long (recovery/provider/Capabilities.hpp).
bool polIsB2(const pol::VaultBucket& vb) { return vb.identity.provider == "backblaze-b2"; }

vault::model::StorageLayout polLayout(const uint32_t vaultId) {
    const auto& deps = runtime::Deps::get();
    if (deps.storageManager)
        if (const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(deps.storageManager->getVault(vaultId)))
            return s3->storage_layout;
    return vault::model::StorageLayout::PathV0;
}

// Where Vaulthalla's rules go on the vault's bucket, and how the bucket is read for it. AWS: as before (the owned
// rule where it is, the manifest rule, the whole bucket); B2: scoped by the vault's layout (opaque_v1: "o/", never
// a rule under .vaulthalla/).
vh::recovery::provider::RuleScope polScope(const pol::VaultBucket& vb) {
    return vh::recovery::provider::ruleScopeFor(vb.identity.provider, polLayout(vb.vault_id));
}

pol::VaultView polView(const pol::VaultBucket& vb) {
    if (!polIsB2(vb)) return {};
    const auto layout = polLayout(vb.vault_id);
    return {.data_prefix = vh::recovery::provider::dataPrefixFor(layout),
            .protect_metadata = layout == vault::model::StorageLayout::OpaqueV1,
            .warn_current_expiry = true};
}

struct PolProvider {
    pol::VaultBucket vb;
    std::unique_ptr<padmin::AdminClient> admin;
};

// Provider changes: admin.upstream.configure + Consume on the vault's key, an administrative key, a provider that
// versions, and a bucket that isn't protected. Nothing is sent to the provider before all of that holds.
// changes = false: the disclosure (read-only, authorized like costs by the caller): no upstream/key bits.
PolProvider polAuthorizeProvider(const Actor& actor, const uint32_t vaultId, const std::string& action,
                                 const bool changes = true, const bool requireVersioning = true) {
    auto vb = pol::bucketForVault(vaultId);
    if (!vb) throw Invalid("provider recovery settings apply to S3 vaults only");
    if (changes && !rbac::resolver::Admin::has<PolUpPerm>({.user = actor, .permission = PolUpPerm::Configure}))
        throw Denied("provider versioning needs the admin.upstream.configure permission");
    if (!vb->key) throw Invalid("the vault's API key no longer exists");
    if (changes &&
        !rbac::resolver::Admin::has<PolKeyPerm>({.user = actor, .permission = PolKeyPerm::Consume, .api_key_id = vb->api_key_id}))
        throw Denied("you do not have permission to use the API key of this vault");
    if (requireVersioning) {
        if (const auto gap = polProviderGap(*vb); !gap.empty()) throw Invalid(gap);
    } else if (!vh::recovery::provider::supportsMultipartCleanup(vb->identity.provider)) {
        throw Invalid("this provider does not support unfinished multipart upload cleanup");
    }
    if (!padmin::supportsAdmin(*vb->key) || !vb->key->admin_enabled)
        throw Invalid("API key '" + vb->key->name + "' is not enabled for provider administration (vh upstream admin enable " +
                      vb->key->name + ")");
    if (vb->isProtected()) {
        polAudit(actor, action, *vb, PolOutcome::Refused, {{"reason", "bucket protected"}});
        std::string reason;
        if (vb->row && vb->row->protection_reason && !vb->row->protection_reason->empty())
            reason = " (" + *vb->row->protection_reason + ")";
        throw Denied("bucket '" + vb->bucket + "' is protected" + reason +
                     ": Vaulthalla will not touch it until it is unprotected");
    }
    const auto& manager = runtime::Deps::get().apiKeyManager;
    if (!manager) throw std::runtime_error("the API key manager is not available");
    auto admin = padmin::adminFor(manager->getAPIKey(vb->api_key_id));
    if (!admin) throw Invalid("provider administration is not available for this API key");
    // The recorded region routes the first HEAD straight to the bucket's endpoint (#247).
    if (vb->row && vb->row->region) admin->setKnownRegion(vb->bucket, *vb->row->region);
    if (requireVersioning && !admin->supportsVersioning())
        throw Invalid(vb->identity.provider == "cloudflare-r2" ? std::string(padmin::kR2VersioningUnsupported)
                                                               : "this provider has no object versioning");
    return {.vb = std::move(*vb), .admin = std::move(admin)};
}

// Reading the bucket's configuration (versioning, object lock, MFA delete, other applications' lifecycle rules) is
// what status(refresh) needs: admin.upstream.view and View on the vault's API key.
bool polMayReadBucketConfig(const Actor& actor, const pol::VaultBucket& vb) {
    return rbac::resolver::Admin::has<PolUpPerm>({.user = actor, .permission = PolUpPerm::View}) &&
           rbac::resolver::Admin::has<PolKeyPerm>({.user = actor, .permission = PolKeyPerm::View, .api_key_id = vb.api_key_id});
}

// The bucket's versioning as Vaulthalla last recorded it (no request).
padmin::Versioning polRecordedVersioning(const pol::VaultBucket& vb) {
    const auto status = vb.versioning ? vb.versioning->status.value_or("") : std::string{};
    if (status == "enabled") return padmin::Versioning::Enabled;
    if (status == "suspended") return padmin::Versioning::Suspended;
    if (status == "unversioned") return padmin::Versioning::Unversioned;
    return padmin::Versioning::Unknown;
}

// The provider retention Vaulthalla recorded for provider versioning (days or indefinite). "latest" (B2 history off)
// is not a retention to carry into provider versioning: it is never a hidden default.
std::optional<vh::recovery::ProviderRetention> polRecordedRetention(const pol::VaultBucket& vb) {
    if (!vb.versioning) return std::nullopt;
    if (vb.versioning->retention_mode == "days" && vb.versioning->retention_days)
        return vh::recovery::ProviderRetention{.indefinite = false, .days = *vb.versioning->retention_days};
    if (vb.versioning->retention_mode == "indefinite") return vh::recovery::ProviderRetention{.indefinite = true, .days = 0};
    return std::nullopt;
}

bool polKeepsOnlyLatest(const pol::VaultBucket& vb) { return vb.versioning && vb.versioning->retention_mode == "latest"; }

// What history is kept now: Vaulthalla's retention (B2 history off: a day), or, on a bucket that already keeps
// versions without one (every B2 bucket), all of it.
std::optional<vh::recovery::ProviderRetention> polCurrentRetention(const pol::VaultBucket& vb, const padmin::Versioning status) {
    if (const auto r = polRecordedRetention(vb)) return r;
    if (polKeepsOnlyLatest(vb)) return vh::recovery::ProviderRetention{.indefinite = false, .days = pol::kLatestOnlyDays};
    if (polIsB2(vb) || status == padmin::Versioning::Enabled || status == padmin::Versioning::Suspended)
        return vh::recovery::ProviderRetention{.indefinite = true, .days = 0};
    return std::nullopt;
}

bool polShortens(const std::optional<vh::recovery::ProviderRetention>& from, const vh::recovery::ProviderRetention& to) {
    if (!from || to.indefinite) return false;
    return from->indefinite || to.days < from->days;
}

// Local versioning: what in a change deletes retained local versions sooner ("" = nothing). Retention runs only while
// local versioning is on (db::Janitor, keep_last right after a capture): turning it off deletes nothing and keeps
// every version; turning it on (again) applies its limits to everything kept meanwhile. Tighter = a limit added where
// there was none (or none was applied because versioning was off), or lowered. A vault without retained local versions
// has no history to lose. The message says how much the next retention run would delete (one retention query; the
// part the previous limits would have deleted anyway is not counted).
std::string polLocalShortening(const uint32_t vaultId, const std::string& vaultName,
                               const vh::recovery::LocalVersioningPolicy& from, const vh::recovery::LocalVersioningPolicy& to) {
    if (!to.enabled) return {};
    std::vector<std::string> cuts;
    const auto limit = [&](const std::string& name, const auto& before, const auto& after) {
        if (!after) return;
        const bool applied = from.enabled && before;
        if (applied && *after >= *before) return;
        cuts.push_back(name + " " + (applied ? std::to_string(*before) : std::string(from.enabled ? "no limit" : "off")) +
                       " -> " + std::to_string(*after));
    };
    limit("keep_last", from.keep_last, to.keep_last);
    limit("max_age_days", from.max_age_days, to.max_age_days);
    limit("quota_bytes", from.quota_bytes, to.quota_bytes);
    if (cuts.empty()) return {};
    if (rq::Generation::usage(vaultId).versions.count == 0) return {};

    std::string cutText;
    for (const auto& c : cuts) cutText += (cutText.empty() ? "" : ", ") + c;
    std::string now;
    try {
        const auto t = polNow();
        const auto rule = [](const vh::recovery::LocalVersioningPolicy& p) {
            return rq::RetentionRule{.keep_last = p.keep_last, .max_age_days = p.max_age_days, .quota_bytes = p.quota_bytes};
        };
        std::unordered_set<int64_t> anyway;
        if (from.enabled)
            for (const auto& g : rq::Generation::listPrunable(vaultId, rule(from), t)) anyway.insert(g.id);
        uint64_t versions = 0, bytes = 0;
        for (const auto& g : rq::Generation::listPrunable(vaultId, rule(to), t))
            if (!anyway.contains(g.id)) {
                ++versions;
                bytes += g.size_bytes;
            }
        now = versions ? "The next retention run (within 15 minutes) permanently deletes " + std::to_string(versions) +
                             " local version(s) that exist now (" + units::sizeText(bytes) + " of file content)"
                       : "Nothing that exists now is deleted at once";
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[ops::recovery] vault {}: local versions a retention change deletes not counted: {}",
                                       vaultId, e.what());
        now = "Existing local versions may be deleted at the next retention run (within 15 minutes)";
    }
    return "This local versioning change for vault '" + vaultName + "' deletes retained history sooner (" + cutText +
           "). " + now + ", and from then on old versions are deleted sooner than before. Deleted versions can't be "
           "recovered. Accept to apply it.";
}

std::optional<std::string> polRetentionChange(const std::string& from, const std::string& to) {
    return from == to ? std::nullopt : std::optional("from " + from + " to " + to);
}

vault_settings::Event polEvent() { return {.action = "vault.recovery.set", .tag = "ops::recovery"}; }

// What an update asks to change, by the names of vault_settings::fields(), for the event of one that is refused.
std::string polAsked(const uint32_t vaultId, const Update& req) {
    const auto row = rq::Policy::get(vaultId);
    std::string names;
    const auto add = [&](const char* name, const bool asked) {
        if (asked) names += (names.empty() ? "" : ",") + std::string("recovery.") + name;
    };
    // 0 clears a limit.
    const auto limit = [&](const char* name, const auto& wanted, const auto& is) { add(name, wanted && *wanted != is.value_or(0)); };
    add("mode", req.mode && *req.mode != row.mode);
    add("provider_retention", req.provider_retention.has_value());
    limit("snapshot_quota", req.snapshot_quota_bytes, row.snapshot_quota_bytes);
    add("cost_alert_monthly", req.cost_alert_monthly && *req.cost_alert_monthly != row.cost_alert_monthly.value_or(""));
    if (req.local_versioning) {
        add("local_versioning", req.local_versioning->enabled && *req.local_versioning->enabled != row.local_versioning.enabled);
        limit("keep_last", req.local_versioning->keep_last, row.local_versioning.keep_last);
        limit("max_age_days", req.local_versioning->max_age_days, row.local_versioning.max_age_days);
        limit("version_quota", req.local_versioning->quota_bytes, row.local_versioning.quota_bytes);
    }
    add("abort_incomplete_multipart_days",
        req.abort_incomplete_multipart_days && *req.abort_incomplete_multipart_days != row.abort_incomplete_multipart_days);
    return names;
}

void polRecordCheck(const pol::VaultBucket& vb, const std::string& status, const std::optional<bool> mfa,
                    const std::optional<bool> lock) {
    if (!vb.row) return;
    try {
        db::query::upstream::Bucket::recordVersioningCheck(vb.row->id, status, mfa, lock);
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[ops::recovery] bucket '{}': versioning state not recorded: {}", vb.bucket, e.what());
    }
}

// Unfinished multipart upload cleanup (#537): what the bucket was confirmed to carry. Best effort: a missing record only
// means the maintenance pass reads the bucket once more.
void polRecordCleanupApplied(const pol::VaultBucket& vb, const unsigned int days) {
    if (!vb.row) return;
    try {
        db::query::upstream::Bucket::recordMultipartCleanupApplied(vb.row->id, days);
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[ops::recovery] bucket '{}': unfinished upload cleanup not recorded: {}", vb.bucket,
                                       e.what());
    }
}

// Why the vault's unfinished upload cleanup can't be put on its bucket now, by anyone ("" = it can). The maintenance
// pass skips such a vault without a request; status shows the reason.
std::string polCleanupGap(const pol::VaultBucket& vb) {
    if (!vb.key) return "the vault's API key no longer exists";
    if (!vh::recovery::provider::supportsMultipartCleanup(vb.identity.provider))
        return "this provider does not support unfinished multipart upload cleanup";
    if (vb.isProtected())
        return "bucket '" + vb.bucket + "' is protected: Vaulthalla will not change it until it is unprotected";
    if (vb.state() == "unmanaged")
        return "bucket '" + vb.bucket + "' is not managed or adopted by Vaulthalla: adopt it to apply the setting";
    if (!vb.row->vault_id || *vb.row->vault_id != vb.vault_id)
        return "bucket '" + vb.bucket + "' is not bound to this vault in Vaulthalla's records";
    if (!padmin::supportsAdmin(*vb.key) || !vb.key->admin_enabled)
        return "API key '" + vb.key->name + "' is not enabled for provider administration (vh upstream admin enable " +
               vb.key->name + ")";
    return {};
}

// Status: is the configured cleanup on the bucket, and if not, why (#537).
void polFillCleanupState(vh::recovery::ProviderVersioningState& p, const pol::VaultBucket& vb, const unsigned int configured) {
    const auto& v = vb.versioning;
    if (v && v->multipart_cleanup_applied_days && *v->multipart_cleanup_applied_days == configured) {
        p.abort_incomplete_multipart_applied = true;
        return;
    }
    p.abort_incomplete_multipart_applied = false;
    if (auto gap = polCleanupGap(vb); !gap.empty()) {
        p.abort_incomplete_multipart_reason = std::move(gap);
    } else if (v && v->multipart_cleanup_error) {
        // Status is computed when asked, so the wait is said as a duration: a client can't tell the server's time zone.
        const auto now = polNow();
        const auto retry = v->multipart_cleanup_attempted_at.value_or(now) +
                           std::chrono::duration_cast<std::chrono::seconds>(kMultipartCleanupRetry).count();
        const auto left = retry - now;
        std::string when = "at its next maintenance pass";
        if (left >= 5400) when = "in about " + std::to_string((left + 1800) / 3600) + " hours";
        else if (left >= 3600) when = "in about an hour";
        else if (left >= 120) when = "in about " + std::to_string((left + 30) / 60) + " minutes";
        p.abort_incomplete_multipart_reason = "the last attempt failed (" + *v->multipart_cleanup_error +
                                              "); Vaulthalla tries again " + when;
    } else {
        p.abort_incomplete_multipart_reason = "Vaulthalla applies it at its next maintenance pass (within 15 minutes)";
    }
}

const std::regex& polMoneyPattern() {
    static const std::regex re(R"(^[0-9]{1,12}(\.[0-9]{1,8})?$)");
    return re;
}

std::string polRetentionText(const std::optional<vh::recovery::ProviderRetention>& r) {
    if (!r) return "none";
    return r->indefinite ? "kept indefinitely" : std::to_string(r->days) + " days";
}

std::string polRetentionText(const pol::VaultBucket& vb, const std::optional<vh::recovery::ProviderRetention>& r) {
    if (polKeepsOnlyLatest(vb)) return "only the latest version (old ones deleted after a day)";
    return polRetentionText(r);
}

void polFillProviderState(vh::recovery::Status& st, const pol::VaultBucket& vb, const vh::recovery::Mode mode,
                          const std::optional<pol::RetentionResult>& lifecycleView) {
    auto& p = st.provider;
    p.provider = vb.identity.provider;
    p.bucket = vb.bucket;
    if (vb.row && vb.row->region) p.region = vb.row->region;
    else if (vb.key && !vb.key->region.empty()) p.region = vb.key->region;
    if (const auto engine = std::dynamic_pointer_cast<storage::CloudEngine>(
            runtime::Deps::get().storageManager->getEngine(vb.vault_id)))
        if (const auto tier = engine->onlyRemote().storageTier()) p.storage_class = tier->id;
    p.unsupported_reason = polProviderGap(vb);
    p.supported = p.unsupported_reason.empty();
    p.capabilities = vh::recovery::provider::capabilitiesOf(vb.identity.provider);
    p.bucket_state = vb.state();
    if (vb.versioning) {
        const auto& v = *vb.versioning;
        p.status = v.status.value_or("unknown");
        p.enabled_by_vaulthalla = v.enabled_by_vaulthalla;
        p.enabled_at = v.enabled_at;
        p.settles_at = v.settles_at;
        p.checked_at = v.checked_at;
        p.object_lock = v.object_lock;
        p.mfa_delete = v.mfa_delete;
        p.retention_mode = v.retention_mode;
        p.retention_days = v.retention_days;
    }
    // Every Backblaze B2 bucket is versioned, whether or not Vaulthalla has read it yet.
    if (p.capabilities.always_versioned && (p.status == "unknown" || p.status == "unversioned")) p.status = "enabled";
    const auto now = polNow();
    p.settled = p.status == "enabled" && (!p.settles_at || now >= *p.settles_at);
    if (lifecycleView) {
        p.foreign_noncurrent_rules = lifecycleView->foreign_rules;
        p.effective_noncurrent_days = lifecycleView->effective_days;
        p.vaulthalla_rules = lifecycleView->vaulthalla_rules;
        for (const auto& w : lifecycleView->warnings) p.warnings.push_back(w);
    } else if (p.retention_mode == "days") {
        p.effective_noncurrent_days = p.retention_days;
    } else if (p.retention_mode == "latest") {
        p.effective_noncurrent_days = pol::kLatestOnlyDays;
    }

    if (!p.supported) return;
    const bool b2 = polIsB2(vb);
    if (p.status == "enabled" && !p.settled && p.settles_at)
        p.warnings.push_back("versioning was turned on recently and is still propagating: until " +
                             std::to_string(*p.settles_at) + " (epoch) the provider may not version every write");
    if (b2) {
        const bool pv = mode == vh::recovery::Mode::ProviderVersioning;
        if (!pv && p.retention_mode != "latest")
            p.warnings.push_back("Backblaze B2 keeps every old version and deleted file of this bucket although this "
                                 "vault's recovery mode is " + vh::recovery::to_string(mode) +
                                 ": they accrue storage costs until a lifecycle rule removes them (vh vault recovery "
                                 "set " + std::to_string(vb.vault_id) + " --mode " +
                                 (mode == vh::recovery::Mode::LocalSnapshots ? "local-snapshots" : "off") +
                                 " keeps only the latest version)");
        if (pv && (p.retention_mode == "unset" || p.retention_mode == "latest"))
            p.warnings.emplace_back("provider versioning has no retention recorded for this Backblaze B2 bucket: set "
                                    "one with vh vault recovery set --retention");
        if (lifecycleView && p.retention_mode != "unset" && p.retention_mode != "indefinite" &&
            lifecycleView->vaulthalla_rules.empty())
            p.warnings.push_back("Vaulthalla's lifecycle rule is not on the bucket as Vaulthalla wrote it (changed or "
                                 "removed in the Backblaze console?): run vh vault recovery set " +
                                 std::to_string(vb.vault_id) + " --mode " +
                                 (pv ? std::string("provider-versioning --retention ") +
                                           (p.retention_days ? std::to_string(*p.retention_days) + "d" : "indefinite")
                                     : std::string(mode == vh::recovery::Mode::LocalSnapshots ? "local-snapshots" : "off")) +
                                 " to write it again");
    } else if ((p.status == "enabled" || p.status == "suspended") && mode != vh::recovery::Mode::ProviderVersioning) {
        p.warnings.push_back("the bucket keeps object versions although this vault's recovery mode is " +
                             vh::recovery::to_string(mode) +
                             ": old versions still accrue storage costs (suspend versioning to stop new ones)");
    }
    if (p.status == "suspended")
        p.warnings.emplace_back("versioning is suspended: existing versions are kept (and billed), new writes are not "
                                "versioned");
    if (p.object_lock && *p.object_lock)
        p.warnings.emplace_back("object lock is enabled on the bucket: versioning can't be suspended and locked versions "
                                "can't be removed before their retention ends");
    if (p.mfa_delete && *p.mfa_delete)
        p.warnings.emplace_back("MFA delete is enabled: Vaulthalla's lifecycle expirations still apply, but versions can "
                                "only be deleted by the root account with an MFA device");
    if (p.effective_noncurrent_days &&
        (p.retention_mode != "days" || !p.retention_days || *p.effective_noncurrent_days < *p.retention_days) &&
        lifecycleView && lifecycleView->foreign_whole_days &&
        *lifecycleView->foreign_whole_days == *p.effective_noncurrent_days)
        p.warnings.push_back("another application's lifecycle rule deletes noncurrent versions after " +
                             std::to_string(*p.effective_noncurrent_days) + " days, sooner than Vaulthalla's retention (" +
                             (p.retention_mode == "days" && p.retention_days ? std::to_string(*p.retention_days) + " days"
                                                                             : p.retention_mode) + ")");
}

}

// ---- status --------------------------------------------------------------------------------------------------------

namespace {

// The status after the caller's authorization (status needs sync.config.view; update and suspend report it back).
Status polBuildStatus(const Actor& actor, const uint32_t vaultId, const bool refreshProvider) {
    Status st;
    st.vault_id = vaultId;
    const auto policy = rq::Policy::get(vaultId);
    st.mode = policy.mode;
    st.snapshot_quota_bytes = policy.snapshot_quota_bytes;
    if (policy.cost_alert_monthly)
        st.cost_alert_monthly = vh::recovery::Money{.amount = *policy.cost_alert_monthly,
                                                    .currency = policy.cost_alert_currency.value_or("USD")};
    st.local_versioning = policy.local_versioning;

    const auto usage = rq::Generation::usage(vaultId);
    st.snapshots = usage.snapshots;
    st.versions = usage.versions;
    const auto backlog = rq::Generation::backlog(vaultId);
    st.backlog = {.pending_versions = backlog.pending, .pending_bytes = backlog.pending_bytes,
                  .oldest_pending_at = backlog.oldest_pending_at, .failing = backlog.failing,
                  .last_error = backlog.last_error};
    st.retained_key_versions = db::query::vault::Key::recoveryReferencedKeyVersions(vaultId);

    if (vault::remotes::several(vaultId)) {
        st.provider.supported = false;
        st.provider.unsupported_reason = vault::remotes::Several(vaultId, "provider versioning").what();
        return st;
    }
    auto vb = pol::bucketForVault(vaultId);
    if (!vb) {
        st.provider.supported = false;
        st.provider.unsupported_reason = "provider versioning applies to S3 vaults only";
        return st;
    }

    std::optional<pol::RetentionResult> lifecycleView;
    const auto view = polView(*vb);
    if (refreshProvider && polProviderGap(*vb).empty()) {
        if (!polMayReadBucketConfig(actor, *vb))
            throw Denied("re-reading the bucket needs admin.upstream.view and view on the vault's API key");
        if (vb->isProtected()) {
            st.provider.warnings.emplace_back("the bucket is protected: its state was not re-read");
        } else if (!vb->key->admin_enabled) {
            st.provider.warnings.push_back("API key '" + vb->key->name + "' is not enabled for provider administration: "
                                           "the bucket's state can't be read");
        } else {
            auto admin = padmin::adminFor(runtime::Deps::get().apiKeyManager->getAPIKey(vb->api_key_id));
            if (admin) {
                if (vb->row && vb->row->region) admin->setKnownRegion(vb->bucket, *vb->row->region);
                const auto config = polMapped([&] { return admin->inspect(vb->bucket); });
                polRecordCheck(*vb, pol::to_string(config.versioning), config.mfa_delete, config.object_lock);
                if (config.lifecycle_readable) lifecycleView = pol::describeRetention(config.lifecycle, view);
                else st.provider.warnings.emplace_back("the bucket's lifecycle rules can't be read with this credential");
                vb = pol::bucketForVault(vaultId);
            }
        }
    }
    polFillProviderState(st, *vb, st.mode, lifecycleView);
    if (vb->key && vh::recovery::provider::supportsMultipartCleanup(vb->identity.provider)) {
        st.provider.abort_incomplete_multipart_days = policy.abort_incomplete_multipart_days;
        polFillCleanupState(st.provider, *vb, policy.abort_incomplete_multipart_days);
    }

    // Costs can't be estimated / the catalog isn't verified: worth knowing before (and after) turning versioning on.
    // A B2 bucket that keeps only the latest version (mode off) has no versioning costs to estimate.
    const bool keepsHistory = polIsB2(*vb) ? st.provider.retention_mode != "latest"
                                           : (st.provider.status == "enabled" || st.provider.status == "suspended");
    if (st.provider.supported && (st.mode == vh::recovery::Mode::ProviderVersioning || keepsHistory)) {
        try {
            const auto report = rcost::reportForVault(vaultId, {}, polNow());
            if (!report.priced)
                st.provider.warnings.push_back("versioning costs can't be estimated: " +
                                               report.unpriced_reason.value_or("no price profile"));
            else if (!report.catalog.verified)
                st.provider.warnings.emplace_back("the price catalog's signature is not verified: cost figures are "
                                                  "unverified estimates");
        } catch (const std::exception& e) {
            st.provider.warnings.push_back(std::string("versioning costs could not be computed: ") + e.what());
        }
    }
    if (st.backlog.failing > 0)
        st.warnings.push_back(std::to_string(st.backlog.failing) + " local version(s) failed to upload to the provider" +
                              (st.backlog.last_error ? ": " + *st.backlog.last_error : std::string{}));
    for (const auto& w : st.provider.warnings) st.warnings.push_back(w);
    return st;
}

}

Status status(const Actor& actor, const uint32_t vaultId, const bool refreshProvider) {
    requireActor(actor);
    const auto vault = polRequireVault(vaultId);
    polRequireSync(actor, vaultId, PolSyncPerm::View, vault->name);
    return polBuildStatus(actor, vaultId, refreshProvider);
}

namespace {

// Adopts the vault's own unmanaged bucket (accept_adoption given): the admission preflight (provision + key Consume),
// no other vault on it and no other vault's index in it, then the record. vb is re-read.
void polAdopt(const Actor& actor, const uint32_t vaultId, pol::VaultBucket& vb, std::vector<std::string>& warnings) {
    const auto admission = upstream::adoptPreflight(actor, upstream::KeyRef{vb.api_key_id}, vb.bucket);
    for (const auto& b : storage::upstream::bindingsFor(vb.identity))
        if (b.vault_id != vaultId)
            throw Conflict("bucket '" + vb.bucket + "' can't be adopted: it is also used by vault '" + b.vault_name +
                           "' (ID " + std::to_string(b.vault_id) + ")");
    if (admission.has_vaulthalla_manifest &&
        !(admission.manifest_vault_id && *admission.manifest_vault_id == vaultId) &&
        !db::query::sync::RemoteObjectIndex::getManifestETag(db::query::vault::Remote::only(vaultId),
                                                             sync::model::remote_manifest::INDEX_V1_KEY))
        throw Conflict("bucket '" + vb.bucket + "' can't be adopted: it holds another Vaulthalla vault's index");
    upstream::detail::adoptBoundBucket(actor, vb.api_key_id, vaultId, vb.bucket);
    for (const auto& w : admission.warnings) warnings.push_back(w);
    auto refreshed = pol::bucketForVault(vaultId);
    if (!refreshed || !refreshed->row) throw std::runtime_error("the adopted bucket's record is missing");
    vb = std::move(*refreshed);
}

// Backblaze B2 history off: what an update to a mode other than provider_versioning does to the bucket.
struct PolHistoryOff {
    bool shortens{false};       // history that exists now is deleted sooner (always, unless it already was a day)
    std::string question;       // the RETENTION_SHORTEN text
};

// nullopt: nothing to send (not B2, or the bucket already keeps only the latest version), or Vaulthalla may not change
// the bucket here; then the vault's preference still changes and a warning says why the bucket didn't (status keeps
// saying it). Only a bucket Vaulthalla manages or adopted, or the vault's own unmanaged bucket with accept_adoption,
// is written, never a protected one, and only by someone who could change its lifecycle rule. No request is made.
std::optional<PolHistoryOff> polPlanHistoryOff(const Actor& actor, const uint32_t vaultId, const Update& req,
                                               std::vector<std::string>& warnings) {
    if (vault::remotes::several(vaultId)) return std::nullopt;
    const auto vb = pol::bucketForVault(vaultId);
    if (!vb || !vb->key || !polIsB2(*vb) || polKeepsOnlyLatest(*vb)) return std::nullopt;
    const auto skip = [&](const std::string& why) -> std::optional<PolHistoryOff> {
        warnings.push_back("bucket '" + vb->bucket + "' still keeps every old version (Backblaze B2): " + why);
        return std::nullopt;
    };
    if (!padmin::supportsAdmin(*vb->key) || !vb->key->admin_enabled)
        return skip("API key '" + vb->key->name + "' is not enabled for provider administration, so Vaulthalla can't set "
                    "its lifecycle rule (vh upstream admin enable " + vb->key->name + ")");
    if (vb->isProtected()) return skip("the bucket is protected, so Vaulthalla leaves it as it is");
    if (!rbac::resolver::Admin::has<PolUpPerm>({.user = actor, .permission = PolUpPerm::Configure}) ||
        !rbac::resolver::Admin::has<PolKeyPerm>({.user = actor, .permission = PolKeyPerm::Consume, .api_key_id = vb->api_key_id}))
        return skip("keeping only the latest version needs admin.upstream.configure and use of the vault's API key");
    if (vb->state() == "unmanaged" && !req.accept_adoption)
        return skip("the bucket isn't managed by Vaulthalla; adopt it in the same step (--adopt-bucket) to keep only the "
                    "latest version there");
    PolHistoryOff plan;
    const auto current = polCurrentRetention(*vb, padmin::Versioning::Enabled);
    plan.shortens = polShortens(current, {.indefinite = false, .days = pol::kLatestOnlyDays});
    plan.question = "With recovery mode " + vh::recovery::to_string(req.mode.value_or(vh::recovery::Mode::Off)) +
                    ", Backblaze B2 bucket '" + vb->bucket + "' keeps only the latest version of each file: every old "
                    "version, and every version of a deleted file, is permanently deleted a day after it is replaced or "
                    "deleted, including the history that exists now (kept now: " + polRetentionText(*vb, current) +
                    "). Accept to apply it.";
    return plan;
}

// ---- update --------------------------------------------------------------------------------------------------------

Status polUpdate(const Actor& actor, const uint32_t vaultId, const Update& req) {
    requireActor(actor);
    const auto vault = polRequireVault(vaultId);
    polRequireSync(actor, vaultId, PolSyncPerm::Edit, vault->name);
    vh::mirror::access::refuseIfHeld(vaultId, "vault.recovery.update");   // a copy's recovery policy is its core's

    auto row = rq::Policy::get(vaultId);
    const auto previousMode = row.mode;
    const auto newMode = req.mode.value_or(row.mode);
    const auto abortDays = req.abort_incomplete_multipart_days.value_or(row.abort_incomplete_multipart_days);

    // ---- validation (nothing is changed until all of it passes) ----
    if (req.provider_retention && newMode != vh::recovery::Mode::ProviderVersioning)
        throw Invalid("a provider retention applies to provider versioning (mode provider_versioning)");
    if (req.provider_retention && !req.provider_retention->indefinite &&
        (req.provider_retention->days < 1 || req.provider_retention->days > 36500))
        throw Invalid("provider retention must be 1..36500 days or indefinite");
    if (abortDays > vh::recovery::kMaxAbortIncompleteMultipartDays)
        throw Invalid("unfinished multipart upload cleanup must be 1..365 days or 0 to turn it off");
    if (req.cost_alert_monthly && !req.cost_alert_monthly->empty() &&
        !std::regex_match(*req.cost_alert_monthly, polMoneyPattern()))
        throw Invalid("the cost alert is a decimal amount (up to 12 integer and 8 fraction digits), e.g. 25.00");
    if (req.local_versioning) {
        const auto& lv = *req.local_versioning;   // 0 clears a limit
        if (lv.keep_last && *lv.keep_last > 10000) throw Invalid("local versioning keep_last must be 1..10000 (0 = no limit)");
        if (lv.max_age_days && *lv.max_age_days > 36500)
            throw Invalid("local versioning max_age_days must be 1..36500 (0 = no limit)");
    }
    auto nextLocal = row.local_versioning;
    if (req.local_versioning) {
        const auto& patch = *req.local_versioning;
        if (patch.enabled) nextLocal.enabled = *patch.enabled;
        if (patch.keep_last) nextLocal.keep_last = *patch.keep_last == 0 ? std::nullopt : patch.keep_last;
        if (patch.max_age_days) nextLocal.max_age_days = *patch.max_age_days == 0 ? std::nullopt : patch.max_age_days;
        if (patch.quota_bytes) nextLocal.quota_bytes = *patch.quota_bytes == 0 ? std::nullopt : patch.quota_bytes;
    }
    // Deleting local history sooner needs the same explicit acceptance as a shorter provider retention.
    const auto localCut = polLocalShortening(vaultId, vault->name, row.local_versioning, nextLocal);

    std::vector<std::string> warnings;
    std::optional<std::string> catalogCurrency;
    const bool entering = newMode == vh::recovery::Mode::ProviderVersioning &&
                          previousMode != vh::recovery::Mode::ProviderVersioning;
    const bool retentionChange = newMode == vh::recovery::Mode::ProviderVersioning && req.provider_retention.has_value();
    std::optional<std::string> providerRetentionSet;

    // Backblaze B2 keeps every version unless a rule removes them: a mode other than provider_versioning, asked for
    // in this update, means the provider keeps only the latest version (planned here, written below).
    const auto offPlan = req.mode && newMode != vh::recovery::Mode::ProviderVersioning
                             ? polPlanHistoryOff(actor, vaultId, req, warnings)
                             : std::optional<PolHistoryOff>{};
    const bool offCut = offPlan && offPlan->shortens;

    // With a provider change the provider's shortening question (below, before anything is sent) carries this one too,
    // so one acceptance never covers a consequence that wasn't shown.
    if (!(entering || retentionChange) && (offCut || !localCut.empty()) && !req.accept_retention_shortening) {
        std::string text = offCut ? offPlan->question : std::string{};
        if (!localCut.empty()) text += (text.empty() ? "" : " ") + localCut;
        throw NeedsConfirmation(RETENTION_SHORTEN, text);
    }

    if (offPlan) {
        // #359: history the provider deletes sooner is data.destroy, after its acceptance and right before the write.
        if (offCut) auth::stepup::require(auth::stepup::Family::DataDestroy, "vault.recovery.update:" + std::to_string(vaultId));
        auto ctx = polAuthorizeProvider(actor, vaultId, "recovery.history.off");
        auto& vb = ctx.vb;
        if (vb.state() == "unmanaged") polAdopt(actor, vaultId, vb, warnings);
        if (!vb.row) throw Conflict("bucket '" + vb.bucket + "' has no Vaulthalla record; adopt it first");
        const auto previous = polCurrentRetention(vb, padmin::Versioning::Enabled);
        try {
            const auto applied = polMapped([&] {
                return pol::applyLatestOnly(*ctx.admin, vb.bucket, polScope(vb), polView(vb), abortDays);
            });
            polRecordCheck(vb, "enabled", std::nullopt, std::nullopt);
            db::query::upstream::Bucket::recordRetention(vb.row->id, "latest", std::nullopt, actor->id);
            polRecordCleanupApplied(vb, abortDays);
            for (const auto& w : applied.warnings) warnings.push_back(w);
            providerRetentionSet = polRetentionChange(previous ? previous->str() : "not set", "latest");
            polAudit(actor, "recovery.history.off", vb, PolOutcome::Ok,
                     {{"previous", previous ? previous->str() : std::string("unset")}, {"written", applied.written},
                      {"prefix", polScope(vb).prefix.value_or("")}, {"foreign_rules", applied.foreign_rules}});
        } catch (const std::exception& e) {
            polAudit(actor, "recovery.history.off", vb, PolOutcome::Failed, {{"error", e.what()}});
            throw;
        }
    }

    if (entering || retentionChange) {
        auto ctx = polAuthorizeProvider(actor, vaultId, "recovery.versioning.enable");
        auto& vb = ctx.vb;
        const auto caps = vh::recovery::provider::capabilitiesOf(vb.identity.provider);
        const bool unmanaged = vb.state() == "unmanaged";
        if (unmanaged && !req.accept_adoption)
            throw NeedsConfirmation(BUCKET_ADOPTION,
                "Bucket '" + vb.bucket + "' isn't managed by Vaulthalla. Provider versioning changes the bucket's "
                "configuration, so Vaulthalla must adopt it first: an admission check lists and samples it (nothing in it "
                "is deleted, overwritten or converted), then the bucket is recorded as adopted for vault '" + vault->name +
                "'. Accept the adoption to continue (it needs admin.upstream.provision).");

        const auto target = req.provider_retention ? req.provider_retention : polRecordedRetention(vb);
        if (!target)
            throw Invalid("choose how long the provider keeps old versions: a retention of 30d, 90d, 365d (any 1..36500 "
                          "days) or indefinite");

        // One read of the bucket's versioning (the disclosure may be minutes old).
        const auto state = polMapped([&] { return ctx.admin->versioning(vb.bucket); });
        polRecordCheck(vb, pol::to_string(state.status), state.mfa_delete, std::nullopt);

        const auto now = polNow();
        const auto report = rcost::reportForVault(
            vaultId, {.retention = target, .foreign_noncurrent_days = std::nullopt,
                      .versioning_status = pol::to_string(state.status)}, now);
        catalogCurrency = report.currency;
        const pol::TokenBinding binding{.vault_id = vaultId, .bucket = vb.identity, .retention = target->str(),
                                        .actor_id = actor->id, .estimate_digest = rcost::pricingDigest(report)};
        if (!req.disclosure_token || !pol::verifyToken(*req.disclosure_token, binding, now))
            throw NeedsConfirmation(VERSIONING_DISCLOSURE,
                "Review the provider versioning cost disclosure for bucket '" + vb.bucket + "' with a retention of " +
                polRetentionText(target) + " (vh vault recovery disclosure) and confirm with its token: the token given "
                "is missing, expired, or was issued for another bucket, retention, price catalog or person.");
        if (!report.priced && !req.accept_unpriced)
            throw NeedsConfirmation(VERSIONING_UNPRICED,
                "Vaulthalla can't estimate what versioning will cost on bucket '" + vb.bucket + "' (" +
                report.unpriced_reason.value_or("no price profile") + "). Accept to enable it without an estimate.");
        const auto current = polCurrentRetention(vb, state.status);
        const bool providerCut = polShortens(current, *target);
        if ((providerCut || !localCut.empty()) && !req.accept_retention_shortening) {
            std::string text = providerCut
                ? "Shortening the retention of bucket '" + vb.bucket + "' from " + polRetentionText(vb, current) + " to " +
                      polRetentionText(target) + " makes the provider permanently delete older noncurrent versions "
                      "sooner, including history that exists now. Accept to shorten it."
                : std::string{};
            if (!localCut.empty()) text += (text.empty() ? "" : " ") + localCut;
            throw NeedsConfirmation(RETENTION_SHORTEN, text);
        }
        // #359: a retention that makes the provider delete history sooner is data.destroy, after its acceptance and
        // right before anything is written.
        if (providerCut)
            auth::stepup::require(auth::stepup::Family::DataDestroy, "vault.recovery.update:" + std::to_string(vaultId));

        if (unmanaged) polAdopt(actor, vaultId, vb, warnings);
        if (!vb.row) throw Conflict("bucket '" + vb.bucket + "' has no Vaulthalla record; adopt it first");
        const auto rowId = vb.row->id;

        // Enable only when it isn't on already (never a second PutBucketVersioning), then read it back. A provider
        // whose buckets are always versioned (B2) is never asked.
        bool put = false;
        pol::ReadBack readBack;
        if (!caps.always_versioned && state.status != padmin::Versioning::Enabled) {
            try {
                readBack = polMapped([&] { return pol::putAndConfirm(*ctx.admin, vb.bucket, padmin::Versioning::Enabled); });
            } catch (const std::exception& e) {
                polAudit(actor, "recovery.versioning.enable", vb, PolOutcome::Failed, {{"error", e.what()}});
                throw;
            }
            put = true;
            if (!readBack.confirmed)
                warnings.push_back("the provider accepted versioning for bucket '" + vb.bucket + "' but hasn't confirmed it "
                                   "after " + std::to_string(readBack.reads) + " read(s); it will show once it propagates");
        }
        const auto settles = polNow() + static_cast<std::time_t>(caps.propagation_minutes) * 60;
        db::query::upstream::Bucket::recordVersioningEnabled(rowId, put ? std::make_optional(actor->id) : std::nullopt, put,
                                                             settles);
        if (state.mfa_delete) polRecordCheck(vb, "enabled", state.mfa_delete, std::nullopt);
        polAudit(actor, "recovery.versioning.enable", vb, PolOutcome::Ok,
                 {{"put", put}, {"confirmed", put ? readBack.confirmed : true}, {"reads", readBack.reads},
                  {"previous", pol::to_string(state.status)}, {"retention", target->str()},
                  {"priced", report.priced}, {"accepted_unpriced", !report.priced}});

        // Retention: Vaulthalla's lifecycle rule (+ the manifest-versions rule where the layout allows one); every
        // foreign rule stays as it was.
        try {
            const auto applied = polMapped([&] {
                return pol::applyRetention(*ctx.admin, vb.bucket, *target, true, polScope(vb), polView(vb), abortDays);
            });
            db::query::upstream::Bucket::recordRetention(rowId, target->indefinite ? "indefinite" : "days",
                                                         target->indefinite ? std::nullopt : std::make_optional(target->days),
                                                         actor->id);
            polRecordCleanupApplied(vb, abortDays);
            for (const auto& w : applied.warnings) warnings.push_back(w);
            if (applied.foreign_whole_days && (target->indefinite || *applied.foreign_whole_days < target->days))
                warnings.push_back("another application's lifecycle rule deletes noncurrent versions after " +
                                   std::to_string(*applied.foreign_whole_days) + " days, sooner than the retention chosen");
            providerRetentionSet = polRetentionChange(current ? current->str() : "not set", target->str());
            polAudit(actor, "recovery.retention.set", vb, PolOutcome::Ok,
                     {{"retention", target->str()}, {"previous", current ? current->str() : std::string("unset")},
                      {"written", applied.written}, {"effective_days", applied.effective_days ? nlohmann::json(*applied.effective_days)
                                                                                          : nlohmann::json(nullptr)},
                      {"foreign_rules", applied.foreign_rules}});
        } catch (const std::exception& e) {
            polAudit(actor, "recovery.retention.set", vb, PolOutcome::Failed, {{"retention", target->str()}, {"error", e.what()}});
            throw;
        }
    }

    if (req.abort_incomplete_multipart_days && !(entering || retentionChange || offPlan)) {
        auto ctx = polAuthorizeProvider(actor, vaultId, "recovery.multipart_cleanup.set",
                                        /*changes=*/true, /*requireVersioning=*/false);
        const auto& vb = ctx.vb;
        if (vb.state() == "unmanaged" || (vb.row->vault_id && *vb.row->vault_id != vaultId))
            throw Invalid("unfinished upload cleanup requires a managed or adopted bucket bound to this vault");
        try {
            const auto prefix = vh::recovery::provider::dataPrefixFor(polLayout(vaultId));
            const auto written = polMapped([&] { return pol::applyMultipartCleanup(*ctx.admin, vb.bucket, abortDays, prefix); });
            polRecordCleanupApplied(vb, abortDays);
            polAudit(actor, "recovery.multipart_cleanup.set", vb, PolOutcome::Ok, {{"days", abortDays}, {"written", written}});
        } catch (const std::exception& e) {
            polAudit(actor, "recovery.multipart_cleanup.set", vb, PolOutcome::Failed, {{"error", e.what()}});
            throw;
        }
    }

    // ---- the vault's preference (never suspends anything; suspendVersioning does) ----
    row.vault_id = vaultId;
    row.mode = newMode;
    if (req.snapshot_quota_bytes)
        row.snapshot_quota_bytes = *req.snapshot_quota_bytes == 0 ? std::nullopt : req.snapshot_quota_bytes;
    if (req.cost_alert_monthly) {
        if (req.cost_alert_monthly->empty()) {
            row.cost_alert_monthly.reset();
            row.cost_alert_currency.reset();
        } else {
            row.cost_alert_monthly = *req.cost_alert_monthly;
            if (!catalogCurrency) {
                try {
                    catalogCurrency = rcost::reportForVault(vaultId, {}, polNow()).currency;
                } catch (const std::exception&) {
                }
            }
            row.cost_alert_currency = catalogCurrency.value_or(row.cost_alert_currency.value_or("USD"));
        }
    }
    row.local_versioning = nextLocal;
    row.abort_incomplete_multipart_days = abortDays;
    row.updated_by = actor->id;
    // Bucket-affecting steps are also in upstream_audit, above.
    auto event = polEvent();
    if (providerRetentionSet) event.more.emplace_back("recovery.provider_retention", *providerRetentionSet);
    if (!localCut.empty()) {
        event.level = spdlog::level::warn;
        event.note = " (accepted: local versions are deleted sooner)";
    }
    vault_settings::record(actor, vaultId, [&](vault_settings::Event&) {
        try {
            rq::Policy::upsert(row);
        } catch (const pqxx::check_violation& e) {
            throw Invalid(std::string("the recovery settings are out of range: ") + e.what());
        }
        vh::recovery::local::invalidatePolicy(vaultId);   // the local versioning harness re-reads the policy
    }, std::move(event));

    auto st = polBuildStatus(actor, vaultId, false);
    for (auto& w : warnings) st.warnings.push_back(std::move(w));
    return st;
}

}

Status update(const Actor& actor, const uint32_t vaultId, const Update& req) {
    Status out;
    vault_settings::refusals(actor, vaultId, [&] { return polAsked(vaultId, req); }, [&] { out = polUpdate(actor, vaultId, req); },
                             polEvent());
    return out;
}

// ---- a new bucket's history (Backblaze B2) ---------------------------------------------------------------------------

std::vector<std::string> detail::applyNewBucketHistory(const Actor& actor, const uint32_t vaultId,
                                                       const std::optional<ProviderRetention>& keep) {
    std::vector<std::string> warnings;
    std::optional<pol::VaultBucket> vb;
    try {
        vb = pol::bucketForVault(vaultId);
    } catch (const std::exception& e) {
        warnings.push_back(std::string("the new bucket's history setting could not be applied: ") + e.what());
        return warnings;
    }
    if (!vb || !vb->key || !vb->row || !polIsB2(*vb)) return warnings;
    const auto what = keep ? "provider versioning with a retention of " + polRetentionText(keep)
                           : std::string("keeping only the latest version");
    const auto failed = [&](const std::string& why) {
        warnings.push_back("bucket '" + vb->bucket + "' was created, but " + what + " was not set up (" + why +
                           "): Backblaze B2 keeps every old version until it is; see vh vault recovery status " +
                           std::to_string(vaultId) + " --refresh");
        polAudit(actor, keep ? "recovery.retention.set" : "recovery.history.off", *vb, PolOutcome::Failed,
                 {{"error", why}, {"new_bucket", true}});
        return warnings;
    };
    if (vb->isProtected()) return failed("the bucket is protected");
    try {
        const auto& manager = runtime::Deps::get().apiKeyManager;
        if (!manager) return failed("the API key manager is not available");
        auto admin = padmin::adminFor(manager->getAPIKey(vb->api_key_id));
        if (!admin) return failed("provider administration is not available for this API key");
        const auto scope = polScope(*vb);
        const auto view = polView(*vb);
        const auto rowId = vb->row->id;
        const auto abortDays = rbac::resolver::Admin::has<PolUpPerm>({.user = actor, .permission = PolUpPerm::Configure})
            ? std::make_optional(vh::recovery::kDefaultAbortIncompleteMultipartDays) : std::nullopt;
        pol::RetentionResult applied;
        if (!keep) {
            applied = pol::applyLatestOnly(*admin, vb->bucket, scope, view, abortDays);
            polRecordCheck(*vb, "enabled", std::nullopt, std::nullopt);
            db::query::upstream::Bucket::recordRetention(rowId, "latest", std::nullopt, actor ? std::make_optional(actor->id)
                                                                                                : std::nullopt);
        } else {
            applied = pol::applyRetention(*admin, vb->bucket, *keep, true, scope, view, abortDays);
            db::query::upstream::Bucket::recordVersioningEnabled(rowId, std::nullopt, false, polNow());
            db::query::upstream::Bucket::recordRetention(rowId, keep->indefinite ? "indefinite" : "days",
                                                         keep->indefinite ? std::nullopt : std::make_optional(keep->days),
                                                         actor ? std::make_optional(actor->id) : std::nullopt);
            auto policy = rq::Policy::get(vaultId);
            policy.vault_id = vaultId;
            policy.mode = vh::recovery::Mode::ProviderVersioning;
            if (actor) policy.updated_by = actor->id;
            rq::Policy::upsert(policy);
            vh::recovery::local::invalidatePolicy(vaultId);
        }
        if (abortDays) polRecordCleanupApplied(*vb, *abortDays);
        for (const auto& w : applied.warnings) warnings.push_back(w);
        polAudit(actor, keep ? "recovery.retention.set" : "recovery.history.off", *vb, PolOutcome::Ok,
                 {{"retention", keep ? keep->str() : std::string("latest")}, {"written", applied.written},
                  {"prefix", scope.prefix.value_or("")}, {"new_bucket", true}});
        log::Registry::audit()->info("[ops::recovery] new Backblaze B2 bucket '{}' of vault {}: {}", vb->bucket, vaultId,
                                     keep ? "provider versioning, " + keep->str() : std::string("only the latest version kept"));
    } catch (const std::exception& e) {
        return failed(e.what());
    }
    return warnings;
}

// ---- unfinished multipart upload cleanup: the maintenance pass (#537) ----------------------------------------------

MultipartCleanupPass reconcileMultipartCleanup(const std::time_t now) {
    namespace uq = db::query::upstream;
    MultipartCleanupPass pass;
    std::vector<uq::MultipartCleanupCandidate> candidates;
    try {
        candidates = uq::Bucket::listMultipartCleanupCandidates(vh::recovery::kDefaultAbortIncompleteMultipartDays);
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[ops::recovery] unfinished upload cleanup: buckets not listed: {}", e.what());
        return pass;
    }
    const auto retry = std::chrono::duration_cast<std::chrono::seconds>(kMultipartCleanupRetry).count();
    for (const auto& c : candidates) {
        // A failed attempt waits for its retry interval: never a request on every pass.
        if (c.error && c.attempted_at && now < *c.attempted_at + retry) {
            ++pass.skipped;
            continue;
        }
        std::optional<pol::VaultBucket> vb;
        try {
            vb = pol::bucketForVault(c.vault_id);
        } catch (const vault::remotes::Several&) {
            ++pass.skipped;
            continue;
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[ops::recovery] vault {}: unfinished upload cleanup skipped: {}", c.vault_id,
                                           e.what());
            ++pass.skipped;
            continue;
        }
        // Not eligible (no key, a key without administration, another provider, the record not this vault's): skipped
        // without a request; status says why.
        if (!vb || !vb->row || vb->row->id != c.bucket_id || !polCleanupGap(*vb).empty()) {
            ++pass.skipped;
            continue;
        }
        const nlohmann::json previous = c.applied_days ? nlohmann::json(*c.applied_days) : nlohmann::json(nullptr);
        try {
            const auto& manager = runtime::Deps::get().apiKeyManager;
            if (!manager) throw std::runtime_error("the API key manager is not available");
            auto admin = padmin::adminFor(manager->getAPIKey(vb->api_key_id));
            if (!admin) throw std::runtime_error("provider administration is not available for this API key");
            if (vb->row->region) admin->setKnownRegion(vb->bucket, *vb->row->region);
            // First confirmation only: a cleanup already on the owned rule (vh upstream lifecycle --abort-multipart-days)
            // is kept while the vault's policy still has the default, and becomes the vault's setting, with no
            // lifecycle write. A policy someone changed from the default wins and is applied below.
            if (!c.applied_days && c.configured_days == vh::recovery::kDefaultAbortIncompleteMultipartDays) {
                const auto config = polMapped([&] { return admin->inspect(vb->bucket); });
                const auto owned = std::ranges::find_if(config.lifecycle, [](const padmin::LifecycleRule& r) {
                    return r.id == storage::upstream::lifecycle::kOwnedRuleId && !r.foreign && r.enabled;
                });
                const auto existing = config.lifecycle_readable && owned != config.lifecycle.end()
                    ? owned->abort_incomplete_multipart_days : std::nullopt;
                auto policy = rq::Policy::get(c.vault_id);   // re-read: a change since the listing wins
                if (existing && *existing >= 1 && *existing <= 365 && *existing != c.configured_days &&
                    policy.abort_incomplete_multipart_days == c.configured_days) {
                    policy.vault_id = c.vault_id;
                    policy.abort_incomplete_multipart_days = *existing;
                    policy.updated_by = std::nullopt;   // the system
                    rq::Policy::upsert(policy);
                    vh::recovery::local::invalidatePolicy(c.vault_id);
                    uq::Bucket::recordMultipartCleanupApplied(c.bucket_id, *existing);
                    ++pass.applied;
                    polAudit(nullptr, "recovery.multipart_cleanup.reconcile", *vb, PolOutcome::Ok,
                             {{"days", *existing}, {"previous", previous}, {"written", false},
                              {"adopted_from_bucket", true}});
                    log::Registry::audit()->info("[ops::recovery] bucket '{}' of vault {}: kept the bucket's unfinished "
                                                 "upload cleanup of {} days as the vault's setting", vb->bucket, c.vault_id,
                                                 *existing);
                    continue;
                }
            }
            const auto prefix = vh::recovery::provider::dataPrefixFor(polLayout(c.vault_id));
            const bool written = polMapped([&] {
                return pol::applyMultipartCleanup(*admin, vb->bucket, c.configured_days, prefix);
            });
            uq::Bucket::recordMultipartCleanupApplied(c.bucket_id, c.configured_days);
            ++pass.applied;
            polAudit(nullptr, "recovery.multipart_cleanup.reconcile", *vb, PolOutcome::Ok,
                     {{"days", c.configured_days}, {"previous", previous}, {"written", written}});
            if (written)
                log::Registry::audit()->info("[ops::recovery] bucket '{}' of vault {}: unfinished uploads are now cancelled "
                                             "after {} days (the vault's setting)", vb->bucket, c.vault_id, c.configured_days);
        } catch (const std::exception& e) {
            ++pass.failed;
            const std::string error = e.what();
            try {
                uq::Bucket::recordMultipartCleanupFailed(c.bucket_id, error);
            } catch (const std::exception& recordError) {
                log::Registry::storage()->warn("[ops::recovery] bucket '{}': failed cleanup attempt not recorded: {}",
                                               vb->bucket, recordError.what());
            }
            // One audit row and one warning per distinct failure, not one per retry.
            if (c.error != error) {
                polAudit(nullptr, "recovery.multipart_cleanup.reconcile", *vb, PolOutcome::Failed,
                         {{"days", c.configured_days}, {"previous", previous}, {"error", error}});
                log::Registry::storage()->warn("[ops::recovery] bucket '{}' of vault {}: unfinished upload cleanup not "
                                               "applied (tried again in {} h): {}", vb->bucket, c.vault_id,
                                               kMultipartCleanupRetry.count(), error);
            }
        }
    }
    return pass;
}

// ---- disclosure ----------------------------------------------------------------------------------------------------

Disclosure versioningDisclosure(const Actor& actor, const uint32_t vaultId,
                                const std::optional<ProviderRetention>& retention) {
    requireActor(actor);
    const auto vault = polRequireVault(vaultId);
    polRequireCosts(actor, vaultId, vault->name);
    if (retention && !retention->indefinite && (retention->days < 1 || retention->days > 36500))
        throw Invalid("provider retention must be 1..36500 days or indefinite");
    // Read-only: the enable re-checks admin.upstream.configure and the key; the token is bound to this person.
    auto ctx = polAuthorizeProvider(actor, vaultId, "recovery.disclosure", /*changes=*/false);
    const auto& vb = ctx.vb;

    // Costs are pricing statistics (sync view + pricing). The bucket's configuration is what status(refresh) shows:
    // only with admin.upstream.view + key View is the bucket inspected (the one admin request: versioning, object lock,
    // MFA delete and lifecycle) and its details disclosed; otherwise the figures use the recorded versioning state and
    // no request is made.
    const bool bucketDetails = polMayReadBucketConfig(actor, vb);
    const bool b2 = polIsB2(vb);
    const auto scope = polScope(vb);
    std::optional<padmin::BucketConfiguration> config;
    std::optional<pol::RetentionResult> described;
    if (bucketDetails) {
        config = polMapped([&] { return ctx.admin->inspect(vb.bucket); });
        polRecordCheck(vb, pol::to_string(config->versioning), config->mfa_delete, config->object_lock);
        if (config->lifecycle_readable) described = pol::describeRetention(config->lifecycle, polView(vb));
    }
    const auto versioning = config ? config->versioning : polRecordedVersioning(vb);

    const auto target = retention ? retention : polRecordedRetention(vb);
    const auto now = polNow();
    Disclosure d;
    rcost::GatherOptions gather{.retention = target,
                                .foreign_noncurrent_days = described ? described->foreign_whole_days : std::nullopt,
                                .versioning_status = std::nullopt};
    if (config) gather.versioning_status = pol::to_string(config->versioning);
    d.report = rcost::reportForVault(vaultId, gather, now);
    rcost::noteAlert(d.report, now);

    auto& c = d.consequences;
    const std::string where = scope.prefix && !scope.prefix->empty() ? " under '" + *scope.prefix + "' (the vault's files)"
                                                                     : std::string{};
    if (b2) {
        c.push_back("Backblaze B2 bucket '" + vb.bucket + "' keeps object versions already (every B2 bucket does, and "
                    "that can't be switched off): Vaulthalla only sets how long, with a Backblaze lifecycle rule" + where +
                    ". Choosing mode off later keeps only the latest version again.");
        c.emplace_back("Nothing has to propagate on B2: old versions count as recovery history from now on.");
    } else {
        if (versioning == padmin::Versioning::Enabled)
            c.push_back("Bucket '" + vb.bucket + "' already keeps versions: Vaulthalla will not change that, only record it "
                        "and set the retention.");
        else
            c.push_back("Turning versioning on for bucket '" + vb.bucket + "' can't be undone: AWS can only suspend it "
                        "later, and versions that exist keep being billed until they expire or are deleted.");
        c.emplace_back("AWS takes up to 15 minutes before every write is versioned; until then Vaulthalla shows the bucket "
                       "as propagating and doesn't rely on versions for recovery.");
    }
    if (!target)
        c.emplace_back("No retention chosen yet: choose one (30d, 90d, 365d or indefinite) to enable versioning.");
    else if (target->indefinite)
        c.emplace_back("Old versions are kept indefinitely: storage grows with every overwrite and delete until a retention "
                       "is set.");
    else
        c.push_back("The provider permanently deletes each old version " + std::to_string(target->days) +
                    " days after it stops being current" + where + " (lifecycle rule '" +
                    std::string(storage::upstream::lifecycle::kOwnedRuleId) + "'); history older than that can't be "
                    "recovered." + (b2 ? " A deleted file's versions go the same way, then its hide marker." : ""));
    c.emplace_back("Every old version is a full copy billed at the storage class rate; storage classes with a minimum "
                   "storage duration or object size bill at least that much per version.");
    if (scope.manifest_rule)
        c.push_back("Vaulthalla also expires old copies of its own index (" +
                    std::string(storage::upstream::lifecycle::kManifestRulePrefix) + ", rule '" +
                    std::string(storage::upstream::lifecycle::kManifestRuleId) + "') after 1 day.");
    else
        c.push_back("No rule touches " + std::string(storage::upstream::lifecycle::kManifestRulePrefix) +
                    ": this vault's encrypted manifest keeps its older roots there as versions and removes the ones it "
                    "no longer needs itself.");
    if (!bucketDetails)
        c.emplace_back("The bucket's configuration (object lock, MFA delete, other applications' lifecycle rules) was not "
                       "read: it needs admin.upstream.view and view on the vault's API key. The figures assume no other "
                       "lifecycle rule expires old versions sooner.");
    if (described && !described->foreign_rules.empty())
        c.push_back("Other lifecycle rules on the bucket already expire noncurrent versions (" +
                    [&] {
                        std::string s;
                        for (const auto& r : described->foreign_rules) s += (s.empty() ? "" : ", ") + r;
                        return s;
                    }() + "); Vaulthalla keeps them unchanged, and the shortest one wins.");
    if (b2 && described)
        for (const auto& w : described->warnings) c.push_back("Warning: " + w);
    if (config && config->object_lock && *config->object_lock)
        c.emplace_back("Object lock is enabled on this bucket: versioning can never be suspended and locked versions can't "
                       "be removed early.");
    if (config && config->mfa_delete && *config->mfa_delete)
        c.emplace_back("MFA delete is enabled: only the root account with an MFA device can delete versions.");
    c.emplace_back("The figures are estimates computed on this host from the price catalog and this vault's own measured "
                   "usage, not an invoice: taxes, discounts and account-wide free tiers are not included.");

    d.required_acknowledgements.emplace_back(VERSIONING_DISCLOSURE);
    if (!d.report.priced) d.required_acknowledgements.emplace_back(VERSIONING_UNPRICED);
    if (vb.state() == "unmanaged") d.required_acknowledgements.emplace_back(BUCKET_ADOPTION);
    if (target && polShortens(polCurrentRetention(vb, versioning), *target))
        d.required_acknowledgements.emplace_back(RETENTION_SHORTEN);

    d.expires_at = now + std::chrono::duration_cast<std::chrono::seconds>(pol::kDisclosureLifetime).count();
    d.token = pol::issueToken({.vault_id = vaultId, .bucket = vb.identity, .retention = target ? target->str() : "unset",
                               .actor_id = actor->id, .estimate_digest = rcost::pricingDigest(d.report)},
                              d.expires_at);
    polAudit(actor, "recovery.disclosure", vb, PolOutcome::Ok,
             {{"retention", target ? target->str() : std::string("unset")}, {"priced", d.report.priced},
              {"versioning", pol::to_string(versioning)}, {"bucket_details", bucketDetails}});
    return d;
}

// ---- suspend -------------------------------------------------------------------------------------------------------

Status suspendVersioning(const Actor& actor, const uint32_t vaultId, const bool confirm) {
    requireActor(actor);
    const auto vault = polRequireVault(vaultId);
    polRequireSync(actor, vaultId, PolSyncPerm::Edit, vault->name);
    // Backblaze B2 can't suspend: refused before anything else, with what to do instead.
    if (const auto known = pol::bucketForVault(vaultId); known && polIsB2(*known))
        throw Invalid(vh::recovery::provider::kB2SuspendUnsupported);
    auto ctx = polAuthorizeProvider(actor, vaultId, "recovery.versioning.suspend");
    const auto& vb = ctx.vb;
    if (vb.state() == "unmanaged" || !vb.row)
        throw Invalid("Vaulthalla changes versioning only on buckets it manages or adopted; bucket '" + vb.bucket +
                      "' is unmanaged");
    if (!confirm)
        throw NeedsConfirmation(VERSIONING_SUSPEND,
            "Suspend versioning on bucket '" + vb.bucket + "'? New writes stop creating versions. Existing versions are "
            "kept (and billed) until the retention expires them; nothing is deleted.");

    const auto state = polMapped([&] { return ctx.admin->versioning(vb.bucket); });
    if (state.status == padmin::Versioning::Unversioned)
        throw Invalid("bucket '" + vb.bucket + "' has never been versioned: there is nothing to suspend");
    if (vb.versioning && vb.versioning->object_lock && *vb.versioning->object_lock)
        throw Conflict("bucket '" + vb.bucket + "' has object lock enabled: its versioning can't be suspended");
    auth::stepup::require(auth::stepup::Family::DataDestroy, "vault.recovery.suspend:" + std::to_string(vaultId));
    pol::ReadBack readBack;
    bool put = false;
    if (state.status != padmin::Versioning::Suspended) {
        try {
            readBack = polMapped([&] { return pol::putAndConfirm(*ctx.admin, vb.bucket, padmin::Versioning::Suspended); });
        } catch (const std::exception& e) {
            polAudit(actor, "recovery.versioning.suspend", vb, PolOutcome::Failed, {{"error", e.what()}});
            throw;
        }
        put = true;
    }
    polRecordCheck(vb, put && !readBack.confirmed ? pol::to_string(readBack.state.status) : "suspended", state.mfa_delete,
                   std::nullopt);
    polAudit(actor, "recovery.versioning.suspend", vb, PolOutcome::Ok,
             {{"put", put}, {"confirmed", put ? readBack.confirmed : true}, {"previous", pol::to_string(state.status)}});
    log::Registry::audit()->warn("[ops::recovery] {} suspended versioning on bucket '{}' (vault {})", actor->name(), vb.bucket,
                                 vaultId);
    auto st = polBuildStatus(actor, vaultId, false);
    if (put && !readBack.confirmed)
        st.warnings.push_back("the provider accepted the suspension but hasn't confirmed it yet");
    return st;
}

// ---- costs ---------------------------------------------------------------------------------------------------------

CostReport costs(const Actor& actor, const uint32_t vaultId) {
    requireActor(actor);
    const auto vault = polRequireVault(vaultId);
    polRequireCosts(actor, vaultId, vault->name);
    const auto now = polNow();
    auto report = rcost::reportForVault(vaultId, {}, now);
    rcost::noteAlert(report, now);
    return report;
}

}
