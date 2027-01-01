#include "ops/VaultRemote.hpp"

#include "vault/Remotes.hpp"
#include "audit/Trail.hpp"
#include "mirror/access/Access.hpp"
#include "auth/stepup/StepUp.hpp"
#include "db/Transactions.hpp"
#include "db/query/cloud/Storage.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/APIKey.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "db/query/vault/RemoteDetach.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/model/File.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "ops/Pricing.hpp"
#include "ops/VaultSettings.hpp"
#include "log/Registry.hpp"
#include "rbac/permission/admin/Keys.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Controller.hpp"
#include "vault/model/S3Vault.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "storage/upstream/Names.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Policy.hpp"
#include "sync/vault_manifest/Service.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <pqxx/except>

#include <algorithm>
#include <set>

namespace vh::ops::vault_remote {

namespace vault_remote_detail {

using Q = db::query::vault::RemoteAttach;
using DQ = db::query::vault::RemoteDetach;
namespace ra = vault::remote;
namespace rd = vault::remote::detach;
using VaultPerm = rbac::permission::admin::VaultPermissions;
using KeyPerm = rbac::permission::admin::keys::APIPermissions;
using SyncConfigPerm = rbac::permission::vault::sync::SyncConfigPermissions;

std::shared_ptr<vault::model::Vault> liveVault(const unsigned int vaultId) {
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    auto vault = db::query::vault::Vault::getVault(vaultId);
    if (!vault) throw NotFound("no vault with ID " + std::to_string(vaultId));
    return vault;
}

bool canView(const Actor& actor, const std::shared_ptr<vault::model::Vault>& vault) {
    return rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = VaultPerm::View, .vault = vault});
}

// What binding a bucket to the vault asks for, and the encryption-key Rotate permission.
void requireAttach(const Actor& actor, const std::shared_ptr<vault::model::Vault>& vault,
                   const std::optional<unsigned int> apiKeyId) {
    requireActor(actor);
    if (!rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = VaultPerm::Edit, .vault = vault}))
        throw Denied("you do not have permission to edit vault " + vault->name);
    if (!rbac::resolver::Vault::has<SyncConfigPerm>(
            {.user = actor, .permission = SyncConfigPerm::Edit, .vault_id = vault->id}))
        throw Denied("you do not have permission to edit the sync configuration of vault " + vault->name);
    if (!actor->isSuperAdmin() && !actor->encryptionKeysPerms().canRotate())
        throw Denied("only super admins or users with the rotate encryption keys permission can attach or detach a "
                     "vault's remote storage");
    if (!apiKeyId) return;
    if (!db::query::vault::APIKey::getAPIKey(*apiKeyId)) throw NotFound("API key not found: " + std::to_string(*apiKeyId));
    if (!rbac::resolver::Admin::has<KeyPerm>({.user = actor, .permission = KeyPerm::Consume, .api_key_id = *apiKeyId}))
        throw Denied("you do not have permission to use api-key " + std::to_string(*apiKeyId) + " for this vault");
}

// A vault in managed storage is run by its switch (ops::cloud_storage), never by an operator's attach, detach, abort
// or access change.
void refuseManaged(const vault::model::Vault& vault) {
    if (db::query::cloud::CloudStorage::managed(vault.id))
        throw Refused("managed_storage", "vault '" + vault.name + "' is in managed storage: its switch decides where it "
                      "is stored (vh cloud storage enable|disable), and its access follows the account");
}

// A detach (or attach) that ended (done or aborted) says nothing more than the vault's type does.
bool unfinished(const std::optional<rd::Row>& row) {
    return row && row->state != rd::State::Done && row->state != rd::State::Aborted;
}

std::string summaryOf(const bool s3Vault, const std::optional<ra::Row>& row, const std::optional<rd::Row>& detach) {
    if (unfinished(detach))
        return (detach->removal() ? "removing:" : "detaching:") + std::string(rd::to_string(detach->state));
    if (row && row->state != ra::State::Done && row->state != ra::State::Aborted)
        return "attaching:" + std::string(ra::to_string(row->state));
    return s3Vault ? "attached" : "none";
}

Status statusOf(const vault::model::Vault& v, const vault::remotes::Selector& which = {}) {
    const bool s3 = v.type == vault::model::VaultType::S3;
    Status s{.vault_id = v.id, .vault_name = v.name, .type = s3 ? "s3" : "local", .remote = {}, .attach = Q::get(v.id),
             .detach = DQ::get(v.id), .progress = std::nullopt, .items = {}, .detach_items = {},
             .access = std::nullopt, .remotes = {}};
    s.remote = summaryOf(s3, s.attach, s.detach);
    if (const auto* vault = dynamic_cast<const vault::model::S3Vault*>(&v)) {
        const auto* only = std::holds_alternative<std::monostate>(which) ? nullptr : &vault::remotes::resolve(*vault, which);
        for (const auto& r : vault->remotes)
            if (!only || only->id == r.id)
                s.remotes.push_back({.remote = r, .access = storage::remote_access::state(vault->refOf(r))});
        if (!s.remotes.empty()) s.access = s.remotes.front().access;
    }
    if (s.detach) {
        const auto detachItems = DQ::items(v.id);
        for (const auto& it : detachItems) {
            if (it.kind == rd::ItemKind::Envelope) {
                ++s.detach_items.envelopes;
                if (it.hydrated) ++s.detach_items.envelopes_copied;
                continue;
            }
            if (it.state == rd::ItemState::Pending) ++s.detach_items.files_pending;
            else if (it.state == rd::ItemState::Failed) ++s.detach_items.files_failed;
            else ++s.detach_items.files_verified;
            if (it.hydrated) ++s.detach_items.files_fetched;
        }
        if (unfinished(s.detach) || !s.attach) s.progress = rd::progressOf(*s.detach, detachItems);
    }
    if (!s.attach) return s;
    const auto items = Q::items(v.id);
    if (!s.progress) s.progress = ra::progressOf(*s.attach, items);
    for (const auto& it : items) {
        if (it.state == ra::ItemState::Deleted || it.state == ra::ItemState::Stale) continue;
        switch (it.kind) {
        case ra::ItemKind::Content:
            if (it.state == ra::ItemState::Pending) ++s.items.files_pending;
            else if (it.state == ra::ItemState::Failed) ++s.items.files_failed;
            else ++s.items.files_sent;
            break;
        case ra::ItemKind::Envelope: ++s.items.envelopes; break;
        case ra::ItemKind::Metadata: ++s.items.metadata_objects; break;
        case ra::ItemKind::Orphan: ++s.items.orphans; break;
        }
    }
    return s;
}

nlohmann::json optTime(const std::optional<std::time_t>& t) { return t ? nlohmann::json(*t) : nlohmann::json(nullptr); }

template <class T>
nlohmann::json opt(const std::optional<T>& v) {
    return v ? nlohmann::json(*v) : nlohmann::json(nullptr);
}

nlohmann::json accessJson(const storage::remote_access::State& access) {
    return {{"mode", std::string(storage::remote_access::to_string(access.mode))},
            {"reason", opt(access.reason)},
            {"set_by", opt(access.set_by)},
            {"set_at", optTime(access.set_at)}};
}

nlohmann::json removalJson(const rd::Row& row) {
    const auto removal = row.removal();
    return removal ? rd::toJson(*removal) : nlohmann::json(nullptr);
}

// A removal or a detach that runs: neither starts beside it.
void refuseWhileDetaching(const vault::model::Vault& vault) {
    const auto existing = DQ::get(vault.id);
    if (!existing || !rd::running(existing->state)) return;
    if (const auto removal = existing->removal())
        throw Conflict(fmt::format("remote {} of vault '{}' is being removed ({})", removal->name, vault.name,
                                   rd::to_string(existing->state)));
    throw Conflict(fmt::format("vault '{}' already has a remote detach ({})", vault.name, rd::to_string(existing->state)));
}

// A detach is for the last bucket.
void requireOneToDetach(const vault::model::Vault& vault) {
    const auto* s3 = dynamic_cast<const vault::model::S3Vault*>(&vault);
    if (s3 && s3->remotes.size() > 1)
        throw Refused(std::string(vault::remotes::kSeveralCode),
                      fmt::format("vault '{}' has several remotes ({}): remove all but one first (vh vault remote remove), "
                                  "then detach the last", vault.name, s3->bucketNames()));
}

nlohmann::json partJson(const vault::remotes::FillEstimate::Part& part) {
    return {{"files", part.files}, {"bytes", part.bytes}, {"estimated_cost", opt(part.cost)}};
}

// The bucket isn't the vault's any more (sync::Cloud::stopSyncing), so the vault leaves it in place, without a request: what it
// lost is listed and goes. A file that is still there and only there would go with it.
void requireNothingLeftToFetch(const storage::CloudEngine& engine) {
    std::set<uint32_t> lost;
    for (const auto& f : db::query::fs::LocalSpace::lost(engine.vault->id)) lost.insert(f.file_id);
    const auto files = db::query::fs::File::listFilesInDir(engine.vault->id);
    const auto left = std::ranges::count_if(files, [&](const std::shared_ptr<vh::fs::model::File>& f) {
        return f && f->size_bytes && !lost.contains(f->id) && !engine.onDisk(f);
    });
    if (left)
        throw Refused("files_in_bucket", fmt::format(
            "{} file(s) of vault '{}' are still in the bucket and not on this server, while others are gone from it. Upload everything "
            "again first (vh vault sync bucket {} --upload-again): that finds them there, and the vault can leave the bucket then",
            left, engine.vault->name, engine.vault->id));
}

// An engine refusal as the ops error a client acts on: its own code where the caller can do something about it.
[[noreturn]] void rethrow(const ra::Refusal& e, const std::string& vaultName, const std::string_view what = "attach a remote") {
    const auto text = fmt::format("vault '{}' can't {} now: {}", vaultName, what, e.what());
    const auto& code = e.code();
    if (code == "bucket_protected") throw Denied(e.what());
    if (code == "api_key_missing") throw NotFound(e.what());
    if (code == "bucket_in_use" || code == "not_local" || code == "vault_unavailable") throw Conflict(text);
    throw Refused(code, text);
}

}

std::string remoteSummary(const unsigned int vaultId, const bool s3Vault) {
    namespace d = vault_remote_detail;
    return d::summaryOf(s3Vault, d::Q::get(vaultId), d::DQ::get(vaultId));
}

std::vector<Status> status(const Actor& actor, const std::optional<unsigned int> vaultId,
                           const vault::remotes::Selector& remote) {
    namespace d = vault_remote_detail;
    requireActor(actor);
    std::vector<Status> out;
    if (vaultId) {
        const auto vault = d::liveVault(*vaultId);
        if (!d::canView(actor, vault)) throw Denied("you do not have permission to view vault " + vault->name);
        out.push_back(d::statusOf(*vault, remote));
        return out;
    }
    if (!std::holds_alternative<std::monostate>(remote)) throw Invalid("a remote is one vault's: name the vault too");
    std::set<unsigned int> withRow;
    for (const auto& [id, state] : d::Q::states()) withRow.insert(id);
    for (const auto& [id, state] : d::DQ::states()) withRow.insert(id);
    for (const auto& vault : db::query::vault::Vault::listLiveVaults())
        if (withRow.contains(vault->id) && d::canView(actor, vault)) out.push_back(d::statusOf(*vault));
    return out;
}

nlohmann::json toJson(const Status& s) {
    namespace d = vault_remote_detail;
    nlohmann::json attach = nullptr;
    if (s.attach) {
        const auto& a = *s.attach;
        attach = {{"state", std::string(vault::remote::to_string(a.state))},
                  {"origin", a.origin},
                  {"api_key_id", d::opt(a.api_key_id)},
                  {"bucket", a.bucket},
                  {"storage_tier", d::opt(a.storage_tier_id)},
                  {"manifest_publish", d::opt(a.manifest_publish)},
                  {"versioned", d::opt(a.versioned)},
                  {"started_at", a.started_at},
                  {"started_by", d::opt(a.started_by)},
                  {"attempts", a.attempts},
                  {"accept_unpriced", a.accept_unpriced},
                  {"verified_at", d::optTime(a.verified_at)},
                  {"cutover_at", d::optTime(a.cutover_at)},
                  {"done_at", d::optTime(a.done_at)},
                  {"aborted_at", d::optTime(a.aborted_at)},
                  {"abort_requested_at", d::optTime(a.abort_requested_at)},
                  {"rotation_queued", a.rotation_queued_at.has_value()},
                  {"estimate", a.estimate ? vault::remote::toJson(vault::remote::estimateFromJson(*a.estimate))
                                          : nlohmann::json(nullptr)},
                  {"usage", a.usage ? *a.usage : nlohmann::json(nullptr)},
                  {"first_pass", a.first_pass ? *a.first_pass : nlohmann::json(nullptr)},
                  {"last_error", d::opt(a.last_error)}};
    }
    nlohmann::json detach = nullptr;
    if (s.detach) {
        const auto& r = *s.detach;
        detach = {{"state", std::string(vault::remote::detach::to_string(r.state))},
                  {"mode", std::string(vault::remote::detach::to_string(r.mode))},
                  {"removal", d::removalJson(r)},
                  {"lost", r.lost ? *r.lost : nlohmann::json(nullptr)},
                  {"api_key_id", d::opt(r.api_key_id)},
                  {"bucket", r.bucket},
                  {"started_at", r.started_at},
                  {"started_by", d::opt(r.started_by)},
                  {"attempts", r.attempts},
                  {"verified_at", d::optTime(r.verified_at)},
                  {"cutover_at", d::optTime(r.cutover_at)},
                  {"done_at", d::optTime(r.done_at)},
                  {"aborted_at", d::optTime(r.aborted_at)},
                  {"abort_requested_at", d::optTime(r.abort_requested_at)},
                  {"estimate", r.estimate ? vault::remote::detach::toJson(vault::remote::detach::estimateFromJson(*r.estimate))
                                          : nlohmann::json(nullptr)},
                  {"items", {{"files_pending", s.detach_items.files_pending},
                             {"files_verified", s.detach_items.files_verified},
                             {"files_failed", s.detach_items.files_failed},
                             {"files_fetched", s.detach_items.files_fetched},
                             {"envelopes", s.detach_items.envelopes},
                             {"envelopes_copied", s.detach_items.envelopes_copied}}},
                  {"last_error", d::opt(r.last_error)}};
    }
    auto remotes = nlohmann::json::array();
    for (const auto& r : s.remotes)
        remotes.push_back({{"id", r.remote.id},
                           {"name", r.remote.name},
                           {"bucket", r.remote.bucket},
                           {"state", std::string(vault::model::to_string(r.remote.state))},
                           {"access", d::accessJson(r.access)}});
    return {{"vault_id", s.vault_id},
            {"vault_name", s.vault_name},
            {"type", s.type},
            {"remote", s.remote},
            {"access", s.access ? d::accessJson(*s.access) : nlohmann::json(nullptr)},
            {"remotes", std::move(remotes)},
            {"attach", attach},
            {"detach", detach},
            {"progress", s.progress ? vault::remote::toJson(*s.progress) : nlohmann::json(nullptr)},
            {"items", {{"files_pending", s.items.files_pending}, {"files_sent", s.items.files_sent},
                       {"files_failed", s.items.files_failed}, {"envelopes", s.items.envelopes},
                       {"metadata_objects", s.items.metadata_objects}, {"orphans", s.items.orphans}}}};
}

Status attach(const Actor& actor, const AttachRequest& request) {
    namespace d = vault_remote_detail;
    namespace ra = vault::remote;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    if (request.api_key_id == 0) throw Invalid("an API key is required (--api-key)");
    if (request.bucket.empty()) throw Invalid("a bucket is required (--bucket)");
    d::requireAttach(actor, vault, request.api_key_id);
    ops::pricing::checkFirstUpstreamChoice(actor, request.pricing_source);
    vh::mirror::access::refuseIfHeld(vault->id, "vault.remote.attach");   // remote sync runs on the core only
    d::refuseManaged(*vault);
    std::string why;
    if (!storage::upstream::validBucketName(request.bucket, why))
        throw Invalid("invalid bucket name '" + request.bucket + "': " + why);
    const auto key = db::query::vault::APIKey::getAPIKey(request.api_key_id);
    if (!key) throw NotFound("API key not found: " + std::to_string(request.api_key_id));
    const auto tier = storage::s3::provider::resolve(key->provider)->normalizeStorageTier(request.storage_tier);
    if (!tier.ok) throw Invalid(tier.error);

    if (vault->type != vault::model::VaultType::Local)
        throw Conflict("vault '" + vault->name + "' already has remote storage: only a local vault attaches a remote");
    if (const auto detaching = d::DQ::get(vault->id); d::unfinished(detaching))
        throw Conflict(fmt::format("vault '{}' has an unfinished remote detach ({}): abort or finish it first",
                                   vault->name, d::rd::to_string(detaching->state)));
    if (const auto existing = d::Q::get(vault->id); existing && existing->state != ra::State::Failed &&
                                                    existing->state != ra::State::Aborted)
        throw Conflict(fmt::format("vault '{}' already has a remote attach ({})", vault->name,
                                   ra::to_string(existing->state)));
    else if (existing && existing->state == ra::State::Failed &&
             (existing->api_key_id != std::optional<uint32_t>(request.api_key_id) || existing->bucket != request.bucket))
        throw Conflict(fmt::format("vault '{}' has a failed attach to bucket '{}': start it again with that API key and "
                                   "bucket to resume it, or abort it first (vh vault remote abort)", vault->name,
                                   existing->bucket));

    const auto& manager = runtime::Deps::get().storageManager;
    const auto engine = manager ? manager->getEngine(vault->id) : nullptr;
    if (!engine) throw Conflict("vault '" + vault->name + "' is not loaded on this host");
    std::optional<ra::BucketCheck> check;
    try {
        ra::requireVaultReady(*engine);
        const auto controller = ra::controllerFor(vault->id, request.api_key_id, request.bucket);
        // The capability as the bucket answers now, and the proof that it holds nothing (spec 06 §7; precondition 4).
        check = ra::requireBucketUsable(vault->id, request.api_key_id, request.bucket, *controller, std::nullopt);
    } catch (const ra::Refusal& e) {
        d::rethrow(e, vault->name);
    }
    auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.attach:" + std::to_string(vault->id));

    d::Q::Started started;
    try {
        started = d::Q::start({.vault_id = vault->id, .origin = "byos", .api_key_id = request.api_key_id,
                               .bucket = request.bucket, .storage_tier_id = tier.normalized_id,
                               .started_by = actor->id, .accept_unpriced = request.accept_unpriced});
    } catch (const pqxx::unique_violation&) {
        throw Conflict("bucket '" + request.bucket + "' was reserved by another attach meanwhile");
    }
    switch (started.outcome) {
    case d::Q::StartOutcome::Started:
    case d::Q::StartOutcome::Resumed:
        break;
    case d::Q::StartOutcome::BucketReserved:
        throw Conflict(fmt::format("bucket '{}' is already the storage of vault {} (or reserved by its attach) with "
                                   "this API key", request.bucket, started.reserved_by.value_or(0)));
    case d::Q::StartOutcome::BindingDiffers:
        throw Conflict("vault '" + vault->name + "' has a failed attach to another bucket: resume or abort it first");
    case d::Q::StartOutcome::Busy:
        throw Conflict("vault '" + vault->name + "' already has a remote attach");
    }
    const auto publish = check->probe.capability == vl::vaultfmt::manifest::WriteCapability::Conditional ? "conditional" : "version_log";
    d::Q::setProbe(vault->id, std::string(publish), storage::s3::toJson(check->probe), check->versioned);

    const bool resumed = started.outcome == d::Q::StartOutcome::Resumed;
    vh::audit::record({.action = "vault.remote.attach", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vault->id,
                       .details = {{"api_key_id", static_cast<int64_t>(request.api_key_id)},
                                   {"publish", std::string(publish)},
                                   {"resumed", resumed},
                                   {"accept_unpriced", request.accept_unpriced}}},
                      fmt::format("[ops::vault_remote] {} {} attaching a remote to vault {} (API key {}, manifest "
                                  "publish {}); the vault stays local until the cutover",
                                  actor->name(), resumed ? "resumed" : "started", vault->id, request.api_key_id,
                                  publish));
    try {
        (void)ops::pricing::applyFirstUpstreamChoice(actor, request.pricing_source);
    } catch (const std::exception& e) {
        log::Registry::audit()->warn("[ops::vault_remote] attach of vault {} started; its pricing source answer was "
                                     "not recorded: {}", vault->id, e.what());
    }
    return d::statusOf(*vault);
}

Status detach(const Actor& actor, const DetachRequest& request) {
    namespace d = vault_remote_detail;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    d::requireAttach(actor, vault, std::nullopt);
    d::refuseManaged(*vault);
    if (vault->type != vault::model::VaultType::S3)
        throw Conflict("vault '" + vault->name + "' is a local vault: only an S3 vault detaches its remote");
    d::refuseWhileDetaching(*vault);
    d::requireOneToDetach(*vault);
    if (request.confirm != vault->name)
        throw Invalid("the confirmation must be the vault's name exactly ('" + vault->name + "')");

    const auto& manager = runtime::Deps::get().storageManager;
    const auto engine = manager ? manager->getEngine(vault->id) : nullptr;
    if (!engine) throw Conflict("vault '" + vault->name + "' is not loaded on this host");
    try {
        d::rd::requireVaultReady(*engine);
    } catch (const vault::remote::Refusal& e) {
        const auto text = fmt::format("vault '{}' can't detach its remote now: {}", vault->name, e.what());
        if (e.code() == "not_s3" || e.code() == "vault_unavailable") throw Conflict(text);
        throw Refused(e.code(), text);
    }
    const auto s3 = std::static_pointer_cast<vault::model::S3Vault>(vault);
    const auto& remote = s3->onlyRemote();
    const bool gone = db::query::sync::BucketRule::bucket(s3->refOf(remote)).stopped_at.has_value();
    if (gone) d::requireNothingLeftToFetch(static_cast<const storage::CloudEngine&>(*engine));
    auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.detach:" + std::to_string(vault->id));

    const auto started = d::DQ::start({.vault_id = vault->id,
                                       .api_key_id = remote.api_key_id ? std::make_optional(remote.api_key_id)
                                           : std::nullopt,
                                       .bucket = remote.bucket, .started_by = actor->id,
                                       .mode = gone ? d::rd::Mode::InPlace : d::rd::Mode::Hydrate});
    if (started.outcome == d::DQ::StartOutcome::Busy)
        throw Conflict("vault '" + vault->name + "' already has a remote detach");
    const bool resumed = started.outcome == d::DQ::StartOutcome::Resumed;
    vh::audit::record({.action = "vault.remote.detach", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vault->id,
                       .details = {{"bucket", remote.bucket}, {"resumed", resumed}}},
                      fmt::format("[ops::vault_remote] {} {} detaching the remote of vault {}; the vault stays an S3 "
                                  "vault until every file is held and verified locally, and its bucket is left in place",
                                  actor->name(), resumed ? "resumed" : "started", vault->id));
    return d::statusOf(*vault);
}

Status setAccess(const Actor& actor, const AccessRequest& request) {
    namespace d = vault_remote_detail;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    d::requireAttach(actor, vault, std::nullopt);
    d::refuseManaged(*vault);
    if (vault->type != vault::model::VaultType::S3)
        throw Conflict("vault '" + vault->name + "' is a local vault: it has no remote storage whose access to set");
    if (request.reason && request.reason->size() > 500) throw Invalid("the reason is longer than 500 characters");
    const auto& s3 = static_cast<const vault::model::S3Vault&>(*vault);
    const bool named = !std::holds_alternative<std::monostate>(request.remote);
    if (request.all && named) throw Invalid("name one remote or all of them, not both");
    if (!request.all && !named && s3.remotes.size() > 1)
        vault::remotes::refuseUnnamed(s3, "Name one (--remote) or set it for every one (--all)");
    std::vector<vault::model::RemoteRef> refs;
    if (!request.all) refs.push_back(s3.refOf(vault::remotes::resolve(s3, request.remote)));
    else for (const auto& remote : s3.remotes) refs.push_back(s3.refOf(remote));
    for (const auto& ref : refs) (void)storage::remote_access::set(ref, request.mode, request.reason, "user:" + actor->name());
    return d::statusOf(*vault, request.remote);
}

Status abort(const Actor& actor, const AbortRequest& request) {
    namespace d = vault_remote_detail;
    namespace ra = vault::remote;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    d::requireAttach(actor, vault, std::nullopt);
    d::refuseManaged(*vault);

    // A detach before its cutover is what runs on an S3 vault; an attach before its cutover on a local one.
    if (const auto detaching = d::DQ::get(vault->id); detaching && d::rd::beforeCutover(detaching->state)) {
        if (request.confirm != vault->name)
            throw Invalid("the confirmation must be the vault's name exactly ('" + vault->name + "')");
        auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.abort:" + std::to_string(vault->id));
        if (!d::DQ::requestAbort(vault->id, actor->id))
            throw Conflict("vault '" + vault->name + "' cut over meanwhile: nothing was aborted");
        vh::audit::record({.action = "vault.remote.abort", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                           .actor = actor->name(), .vault_id = vault->id,
                           .details = {{"operation", detaching->removal() ? "remove" : "detach"},
                                       {"state", std::string(d::rd::to_string(detaching->state))}}},
                          fmt::format("[ops::vault_remote] {} asked to abort the {} of vault {} ({}); the vault keeps its "
                                      "bucket", actor->name(),
                                      detaching->removal() ? "removal of a bucket" : "remote detach", vault->id,
                                      d::rd::to_string(detaching->state)));
        return d::statusOf(*vault);
    }

    const auto row = d::Q::get(vault->id);
    if (!row || row->state == ra::State::Aborted)
        throw Conflict("vault '" + vault->name + "' has no remote attach or detach to abort");
    if (!ra::beforeCutover(row->state))
        throw Conflict("vault '" + vault->name + "' has cut over to its bucket: an attach is aborted before the cutover "
                       "only");
    if (request.confirm != vault->name)
        throw Invalid("the confirmation must be the vault's name exactly ('" + vault->name + "')");
    auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.abort:" + std::to_string(vault->id));
    if (!d::Q::requestAbort(vault->id, actor->id))
        throw Conflict("vault '" + vault->name + "' cut over meanwhile: nothing was aborted");
    vh::audit::record({.action = "vault.remote.abort", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vault->id,
                       .details = {{"operation", "attach"}, {"state", std::string(ra::to_string(row->state))}}},
                      fmt::format("[ops::vault_remote] {} asked to abort the remote attach of vault {} ({}); the "
                                  "objects it recorded are deleted from the bucket, the vault was never changed",
                                  actor->name(), vault->id, ra::to_string(row->state)));
    return d::statusOf(*vault);
}

// ---- several buckets ----------------------------------------------------------------------------------------------------

namespace vault_remote_detail {

using RemoteQ = db::query::vault::Remote;

RemoteInfo infoOf(const vault::model::S3Vault& vault, const vault::model::VaultRemote& remote,
                  const storage::CloudEngine* engine) {
    const auto ref = vault.refOf(remote);
    RemoteInfo out{.remote = remote, .provider = {}, .publish = {}, .access = storage::remote_access::state(ref),
                   .last_pass = db::query::sync::Event::lastPass(ref), .fill = {}};
    if (const auto key = db::query::vault::APIKey::getAPIKey(remote.api_key_id))
        out.provider = vault::model::to_string(key->provider);
    using vl::vaultfmt::manifest::WriteCapability;
    if (const auto stored = db::query::vault::BucketCapability::get(ref); stored.capability != WriteCapability::Unknown)
        out.publish = vl::vaultfmt::manifest::to_string(stored.capability);
    if (!engine || engine->remotes().size() < 2) return out;
    for (const auto& live : engine->remotes())
        if (live->ref() == ref) {
            out.remote.state = live->state();
            out.fill = vault::remotes::fillStatus(*engine, *live);
        }
    return out;
}

std::shared_ptr<storage::CloudEngine> engineOf(const unsigned int vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    return manager ? std::dynamic_pointer_cast<storage::CloudEngine>(manager->getEngine(vaultId)) : nullptr;
}

// Lower-case letters, digits, '-' and '_' (vault_remote's CHECK), and never a number: a remote is named by its id too.
void requireRemoteName(const std::string& name) {
    const auto plain = [](const char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (name.empty() || name.size() > 32 || !plain(name.front()) ||
        !std::ranges::all_of(name, [&](const char c) { return plain(c) || c == '-' || c == '_'; }) ||
        std::ranges::all_of(name, [](const char c) { return c >= '0' && c <= '9'; }))
        throw Invalid("a remote's name is 1 to 32 lower-case letters, digits, '-' or '_', starts with a letter or digit "
                      "and is no number: '" + name + "'");
}

}

nlohmann::json toJson(const RemoteInfo& info) {
    namespace d = vault_remote_detail;
    nlohmann::json pass = nullptr, fill = nullptr;
    if (const auto& p = info.last_pass)
        pass = {{"status", p->status}, {"started_at", p->started_at}, {"finished_at", d::optTime(p->finished_at)},
                {"error", d::opt(p->error)}};
    if (const auto& f = info.fill)
        fill = {{"files", f->files}, {"bytes", f->bytes}, {"pending_files", f->pending_files},
                {"pending_bytes", f->pending_bytes}, {"waiting_for_restore", f->waiting_for_restore},
                {"waiting_bytes", f->waiting_bytes}, {"source_unavailable", f->source_unavailable},
                {"missing", f->missing}};
    nlohmann::json out = info.remote;
    out.update({{"provider", info.provider},
                {"publish", d::opt(info.publish)},
                {"access", d::accessJson(info.access)},
                {"last_pass", std::move(pass)},
                {"fill", std::move(fill)},
                {"last_error", d::opt(info.fill ? info.fill->last_error : std::nullopt)}});
    return out;
}

std::vector<RemoteInfo> remotesOf(const vault::model::S3Vault& vault) {
    const auto engine = vault_remote_detail::engineOf(vault.id);
    std::vector<RemoteInfo> out;
    for (const auto& remote : vault.remotes) out.push_back(vault_remote_detail::infoOf(vault, remote, engine.get()));
    return out;
}

RemoteList list(const Actor& actor, const unsigned int vaultId) {
    namespace d = vault_remote_detail;
    requireActor(actor);
    const auto vault = d::liveVault(vaultId);
    if (!d::canView(actor, vault)) throw Denied("you do not have permission to view vault " + vault->name);
    RemoteList out{.vault_id = vault->id, .vault_name = vault->name, .remotes = {}};
    if (const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault)) out.remotes = remotesOf(*s3);
    return out;
}

nlohmann::json toJson(const RemoteList& list) {
    auto remotes = nlohmann::json::array();
    for (const auto& r : list.remotes) remotes.push_back(toJson(r));
    return {{"vault_id", list.vault_id}, {"vault_name", list.vault_name}, {"remotes", std::move(remotes)}};
}

AddResult add(const Actor& actor, const AddRequest& request) {
    namespace d = vault_remote_detail;
    namespace ra = vault::remote;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    if (request.api_key_id == 0) throw Invalid("an API key is required (--api-key)");
    if (request.bucket.empty()) throw Invalid("a bucket is required (--bucket)");
    d::requireAttach(actor, vault, request.api_key_id);
    vh::mirror::access::refuseIfHeld(vault->id, "vault.remote.add");
    d::refuseManaged(*vault);
    std::string why;
    if (!storage::upstream::validBucketName(request.bucket, why))
        throw Invalid("invalid bucket name '" + request.bucket + "': " + why);
    const auto key = db::query::vault::APIKey::getAPIKey(request.api_key_id);
    if (!key) throw NotFound("API key not found: " + std::to_string(request.api_key_id));
    const auto profile = storage::s3::provider::resolve(key->provider);
    const auto tier = profile->normalizeStorageTier(request.storage_tier);
    if (!tier.ok) throw Invalid(tier.error);
    if (request.name) {
        d::requireRemoteName(*request.name);
        if (const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault);
            s3 && std::ranges::contains(s3->remotes, *request.name, &vault::model::VaultRemote::name))
            throw Conflict(fmt::format("vault '{}' already has a remote named '{}'", vault->name, *request.name));
    }

    vault::remotes::requireAddable(vault->id, *key, request.bucket);
    const auto engine = d::engineOf(vault->id);
    if (!engine) throw Conflict("vault '" + vault->name + "' is not loaded on this host");
    const auto controller = ra::controllerFor(vault->id, request.api_key_id, request.bucket);
    try {
        ra::requireBucketEmpty(vault->id, *key, *controller);
    } catch (const ra::Refusal& e) {
        d::rethrow(e, vault->name, "add this bucket");
    }

    const auto policy = db::query::sync::Policy::getSync(vault->id);
    AddResult out{.vault_id = vault->id, .vault_name = vault->name, .bucket = request.bucket,
                  .provider = profile->displayName(), .storage_tier = tier.normalized_id,
                  .estimate = vault::remotes::estimateFill(*engine, {.profile = profile, .key = key, .tier = tier.resolved}),
                  .sync_enabled = policy && policy->enabled, .added = std::nullopt};
    if (!request.start) return out;

    storage::s3::ProbeResult probe;
    try {
        probe = ra::requireCapable(*controller);
    } catch (const ra::Refusal& e) {
        d::rethrow(e, vault->name, "add this bucket");
    }
    auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.add:" + std::to_string(vault->id));

    vault::remotes::requireAddable(vault->id, *key, request.bucket);   // the listing and the probe took their time
    std::optional<vault::model::RemoteRef> ref;
    try {
        ref = d::RemoteQ::add(vault->id, {.id = 0, .api_key_id = request.api_key_id, .bucket = request.bucket,
                                          .storage_tier_id = tier.normalized_id, .name = request.name.value_or(""),
                                          .state = vault::model::RemoteState::Filling},
                              vault::remotes::kMaxRemotes);
    } catch (const pqxx::unique_violation&) {
        throw Conflict("the bucket or the remote's name was taken meanwhile");
    }
    if (!ref) throw Conflict("the vault's remotes changed meanwhile; try again");
    db::query::vault::BucketCapability::record(*ref, probe);
    runtime::Deps::get().storageManager->swapEngine(vault->id);
    if (const auto& sync = runtime::Deps::get().syncController) (void)sync->runNow(*ref);

    const auto now = std::static_pointer_cast<vault::model::S3Vault>(d::liveVault(vault->id));
    const vault::remotes::Selector added{ref->id};
    out.added = d::infoOf(*now, vault::remotes::resolve(*now, added), d::engineOf(vault->id).get());
    vh::audit::record({.action = "vault.remote.add", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vault->id,
                       .details = {{"remote_id", static_cast<int64_t>(ref->id)},
                                   {"api_key_id", static_cast<int64_t>(request.api_key_id)},
                                   {"publish", out.added->publish.value_or("")}}},
                      fmt::format("[ops::vault_remote] {} added remote {} (API key {}, manifest publish {}) to vault {}; its "
                                  "sync passes fill it", actor->name(), ref->id, request.api_key_id,
                                  out.added->publish.value_or("?"), vault->id));
    return out;
}

nlohmann::json toJson(const AddResult& r) {
    namespace d = vault_remote_detail;
    const auto& e = r.estimate;
    auto fetched = nlohmann::json::array();
    for (const auto& s : e.fetched) {
        auto from = d::partJson(s.part);
        from["remote_id"] = s.remote_id;
        from["remote"] = s.name;
        from["bucket"] = s.bucket;
        fetched.push_back(std::move(from));
    }
    return {{"vault_id", r.vault_id},
            {"vault_name", r.vault_name},
            {"bucket", r.bucket},
            {"provider", r.provider},
            {"storage_tier", d::opt(r.storage_tier)},
            {"started", r.added.has_value()},
            {"sync_enabled", r.sync_enabled},
            {"estimate", {{"files", e.files}, {"bytes", e.bytes},
                          {"disk_files", e.disk.files}, {"disk_bytes", e.disk.bytes},
                          {"fetched", std::move(fetched)},
                          {"upload", d::partJson(e.upload)},
                          {"check_files", e.check.files}, {"check_bytes", e.check.bytes},
                          {"waiting_for_restore", e.waiting_for_restore.files},
                          {"waiting_bytes", e.waiting_for_restore.bytes},
                          {"source_unavailable", e.source_unavailable}, {"missing", e.missing},
                          {"currency", e.currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(e.currency)},
                          {"unpriced", d::opt(e.unpriced)}}},
            {"remote", r.added ? toJson(*r.added) : nlohmann::json(nullptr)}};
}

namespace vault_remote_detail {

vault_settings::Event setEvent() { return {.action = "vault.remote.set", .tag = "ops::vault_remote"}; }

RemoteInfo setAllowed(const Actor& actor, const SetRequest& request) {
    namespace d = vault_remote_detail;
    using vault::model::RemoteState;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    d::requireAttach(actor, vault, std::nullopt);
    vh::mirror::access::refuseIfHeld(vault->id, "vault.remote.set");
    d::refuseManaged(*vault);
    const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault);
    if (!s3) throw Conflict("vault '" + vault->name + "' is a local vault: it has no remote");
    if (!request.read_rank && !request.paused && !request.storage_tier) throw Invalid("no setting to change");
    const auto& remote = vault::remotes::resolve(*s3, request.remote);
    const auto ref = s3->refOf(remote);
    if (const auto detaching = d::DQ::get(vault->id); detaching && d::rd::running(detaching->state))
        if (const auto removal = detaching->removal(); removal && removal->remote_id == remote.id)
            throw Conflict("remote " + remote.name + " is being removed");

    // Everything is checked before the first change.
    if (request.read_rank && *request.read_rank && (**request.read_rank < 0 || **request.read_rank > 1000))
        throw Invalid("a read rank is 0 to 1000, the lowest read first");
    storage::s3::provider::TierResolution tier;
    if (request.storage_tier) {
        const auto key = db::query::vault::APIKey::getAPIKey(remote.api_key_id);
        if (!key) throw NotFound("API key not found: " + std::to_string(remote.api_key_id));
        tier = storage::s3::provider::resolve(key->provider)->normalizeStorageTier(request.storage_tier);
        if (!tier.ok) throw Invalid(tier.error);
    }

    vault_settings::record(actor, vault->id, [&](vault_settings::Event& event) {
        event.details["remote_id"] = static_cast<int64_t>(ref.id);
        if (request.paused) {
            const auto wanted = *request.paused       ? RemoteState::Paused
                                : remote.active_at    ? RemoteState::Active
                                                      : RemoteState::Filling;
            const bool changes = *request.paused != (remote.state == RemoteState::Paused);
            // On the running engine first: a pass under way stops asking the bucket.
            const auto engine = d::engineOf(vault->id);
            if (changes && engine) vault::remotes::resolve(*engine, ref.id).setState(wanted);
            else if (changes) d::RemoteQ::setState(ref, wanted);
        }
        if (request.read_rank) d::RemoteQ::setReadRank(ref, *request.read_rank);
        if (request.storage_tier)
            db::Transactions::exec("ops::vault_remote::set", [&](pqxx::work& txn) {
                d::RemoteQ::update(txn, ref, remote.api_key_id, remote.bucket, tier.normalized_id);
            });
        if (request.read_rank || request.storage_tier) runtime::Deps::get().storageManager->swapEngine(vault->id);
    }, setEvent());
    if (request.paused && !*request.paused)
        if (const auto& sync = runtime::Deps::get().syncController) (void)sync->runNow(ref);

    const auto now = std::static_pointer_cast<vault::model::S3Vault>(d::liveVault(vault->id));
    const vault::remotes::Selector which{ref.id};
    const auto& after = vault::remotes::resolve(*now, which);
    return d::infoOf(*now, after, d::engineOf(vault->id).get());
}

}

RemoteInfo set(const Actor& actor, const SetRequest& request) {
    namespace d = vault_remote_detail;
    RemoteInfo out;
    vault_settings::refusals(actor, request.vault_id, [&] {
        std::string names;
        const auto add = [&](const char* name, const bool asked) {
            if (asked) names += (names.empty() ? "" : ",") + std::string(name);
        };
        add("state", request.paused.has_value());
        add("read_rank", request.read_rank.has_value());
        add("storage_tier", request.storage_tier.has_value());
        return names;
    }, [&] { out = d::setAllowed(actor, request); }, d::setEvent());
    return out;
}

namespace vault_remote_detail {

nlohmann::json partJson(const vault::remotes::RemovalPlan::Part& part) {
    return {{"files", part.files}, {"bytes", part.bytes}, {"paths", part.paths}};
}

}

RemoveResult remove(const Actor& actor, const RemoveRequest& request) {
    namespace d = vault_remote_detail;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    d::requireAttach(actor, vault, std::nullopt);
    vh::mirror::access::refuseIfHeld(vault->id, "vault.remote.remove");
    d::refuseManaged(*vault);
    const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault);
    if (!s3) throw Conflict("vault '" + vault->name + "' is a local vault: it has no remote");
    const auto& remote = vault::remotes::resolve(*s3, request.remote);
    if (s3->remotes.size() == 1)
        throw Refused("last_remote", fmt::format(
            "remote {} is the only bucket of vault '{}': detach it, which makes the vault a local one (vh vault remote "
            "detach)", remote.name, vault->name));
    d::refuseWhileDetaching(*vault);
    const auto engine = d::engineOf(vault->id);
    if (!engine) throw Conflict("vault '" + vault->name + "' is not loaded on this host");

    const vault::remotes::RemovalChoices choices{.fetch_first = request.fetch_first, .archived_ok = request.archived_ok};
    const vault::remotes::Selector which{remote.id};
    const auto& live = vault::remotes::resolve(*engine, which);
    RemoveResult out{.vault_id = vault->id, .vault_name = vault->name, .remote = remote,
                     .plan = vault::remotes::planRemoval(*engine, live)};
    out.blockers = vault::remotes::removalBlockers(out.plan, remote, choices);
    if (!request.confirm) return out;
    if (*request.confirm != vault->name)
        throw Invalid("the confirmation must be the vault's name exactly ('" + vault->name + "')");
    if (!out.blockers.empty()) throw Refused(out.blockers.front().code, out.blockers.front().text);
    auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.remove:" + std::to_string(vault->id));

    const auto started = d::DQ::start({.vault_id = vault->id, .api_key_id = remote.api_key_id, .bucket = remote.bucket,
                                       .started_by = actor->id,
                                       .removal = d::rd::Removal{.remote_id = remote.id, .name = remote.name,
                                                                 .fetch_first = request.fetch_first,
                                                                 .archived_ok = request.archived_ok}});
    if (started.outcome == d::DQ::StartOutcome::Busy)
        throw Conflict("vault '" + vault->name + "' already has a remote detach or removal");
    if (live.syncs()) live.setState(vault::model::RemoteState::Removing);   // a pass under way stops writing now
    out.started = true;
    const bool resumed = started.outcome == d::DQ::StartOutcome::Resumed;
    vh::audit::record({.action = "vault.remote.remove", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vault->id,
                       .details = {{"remote_id", static_cast<int64_t>(remote.id)}, {"bucket", remote.bucket},
                                   {"fetch_first", request.fetch_first}, {"archived_ok", request.archived_ok},
                                   {"resumed", resumed}}},
                      fmt::format("[ops::vault_remote] {} {} removing remote {} (bucket '{}') from vault {}; the bucket is left "
                                  "in place", actor->name(), resumed ? "resumed" : "started", remote.id, remote.bucket,
                                  vault->id));
    return out;
}

nlohmann::json toJson(const RemoveResult& r) {
    namespace d = vault_remote_detail;
    const auto& p = r.plan;
    auto blockers = nlohmann::json::array();
    for (const auto& b : r.blockers) blockers.push_back({{"code", b.code}, {"message", b.text}});
    return {{"vault_id", r.vault_id},
            {"vault_name", r.vault_name},
            {"remote_id", r.remote.id},
            {"remote", r.remote.name},
            {"bucket", r.remote.bucket},
            {"started", r.started},
            {"blockers", std::move(blockers)},
            {"plan", {{"files", p.files}, {"bytes", p.bytes}, {"held", p.held},
                      {"disk_only", d::partJson(p.disk_only)},
                      {"only_copy", d::partJson(p.only_copy)},
                      {"unreadable", p.unreadable},
                      {"only_archived", d::partJson(p.only_archived)},
                      {"trash", d::partJson(p.trash)},
                      {"versions", p.versions},
                      {"fetch_cost", d::opt(p.fetch_cost)},
                      {"currency", p.currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(p.currency)},
                      {"unpriced", d::opt(p.unpriced)}}}};
}

namespace vault_remote_detail {

// Which of the vault's buckets (`wanted`; 0: all) are ahead of this server, asked now. Conflict and Refused as catchUp's.
CatchUpResult aheadOf(const std::shared_ptr<vault::model::Vault>& vault, const std::shared_ptr<storage::CloudEngine>& engine,
                      const unsigned int wanted, const bool otherServerOff) {
    namespace manifest = vh::sync::vault_manifest;
    namespace access = storage::remote_access;
    const bool syncs = [&] {
        std::shared_lock lock(engine->mutex);
        return engine->sync && engine->sync->enabled;
    }();
    CatchUpResult out{.vault_id = vault->id, .vault_name = vault->name, .buckets = {}};
    for (const auto& remote : engine->remotes()) {
        if ((wanted != 0 && remote->ref().id != wanted) || !remote->syncs()) continue;   // a paused one gets no request
        const auto name = "bucket '" + remote->row().bucket + "' of vault '" + vault->name + "'";
        const auto gate = remote->access();
        const auto giveBack = fmt::format("give the vault its bucket back first: vh vault remote access {} --set full", vault->id);
        if (gate.mode == access::Mode::None)
            throw Refused("remote_access_limited", name + " may not be asked, as its access is set to none; " + giveBack);
        std::optional<manifest::AheadReport> report;
        try {
            report = remote->previewAhead();
        } catch (const manifest::ApplyStopped& e) {
            throw Conflict(e.what());
        } catch (const vl::vaultfmt::manifest::ChainRejected& e) {
            throw Conflict(name + " holds a record this server refuses: " + e.what());
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[ops::vault_remote] Vault {}: remote {} was not asked what it holds: {}", vault->id,
                                        remote->ref().id, e.what());
            throw Conflict(name + " could not be asked what it holds; nothing was changed: " + e.what());
        }
        if (!report) continue;
        CatchUpResult::Bucket bucket{.remote = remote->row(), .found = std::move(report->row),
                                     .plan = std::move(report->preview)};
        if (bucket.found.moved() && !bucket.found.accepted() && !otherServerOff)
            bucket.blockers.push_back({"bucket_still_changing",
                                       "the bucket changed while this server only watched: another server writes to it with a "
                                       "copy of this server's database. Switch that one off first, then say so "
                                       "(--other-server-off)"});
        if (bucket.plan.stop) bucket.blockers.push_back({bucket.plan.stop->code, bucket.plan.stop->why});
        // A sync pass takes the state in, and none would.
        if (gate.mode != access::Mode::Full)
            bucket.blockers.push_back({"remote_access_limited", name + " is set to read-only, so no sync runs; " + giveBack});
        if (!syncs) bucket.blockers.push_back({"sync_disabled", "syncing is switched off for vault '" + vault->name + "'"});
        out.buckets.push_back(std::move(bucket));
    }
    return out;
}

const vault::remotes::Blocker* firstBlocker(const CatchUpResult& r) {
    for (const auto& b : r.buckets)
        if (!b.blockers.empty()) return &b.blockers.front();
    return nullptr;
}

// Records the decision for exactly the states that were found, and starts the pass that takes them in.
// Conflict when a bucket changed since; what was accepted before it goes on (`started`).
void startCatchUp(const Actor& actor, CatchUpResult& r, const bool otherServerOff) {
    const auto run = [&] {
        if (const auto& controller = runtime::Deps::get().syncController; controller && r.started)
            (void)controller->runNow(r.vault_id);
    };
    for (const auto& b : r.buckets) {
        if (!db::query::vault::RemoteAhead::accept({.vault_id = r.vault_id, .id = b.remote.id}, b.found.seen, actor->name())) {
            run();
            throw Conflict("the bucket '" + b.remote.bucket + "' of vault '" + r.vault_name + "' changed meanwhile: look again");
        }
        r.started = true;
        vh::audit::record({.action = "vault.remote.catch_up", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                           .actor = actor->name(), .vault_id = r.vault_id,
                           .details = {{"remote_id", static_cast<int64_t>(b.remote.id)},
                                       {"epoch", static_cast<int64_t>(b.found.epoch.value_or(0))}, {"root_sha256", b.found.seen},
                                       {"known_epoch", static_cast<int64_t>(b.found.known_epoch.value_or(0))},
                                       {"other_server_off", otherServerOff},
                                       {"files_new", static_cast<int64_t>(b.plan.files_new)},
                                       {"files_changed", static_cast<int64_t>(b.plan.files_changed)},
                                       {"files_deleted", static_cast<int64_t>(b.plan.files_deleted)}}},
                          fmt::format("[ops::vault_remote] {} decided that this server takes in the newer state of remote {} of "
                                      "vault {}: epoch {}{}", actor->name(), b.remote.id, r.vault_id, b.found.epoch.value_or(0),
                                      otherServerOff ? " (the other server is said to be off)" : ""));
    }
    run();
}

}

CatchUpResult catchUp(const Actor& actor, const CatchUpRequest& request) {
    namespace d = vault_remote_detail;
    requireActor(actor);
    const auto vault = d::liveVault(request.vault_id);
    d::requireAttach(actor, vault, std::nullopt);
    vh::mirror::access::refuseIfHeld(vault->id, "vault.remote.catch_up");
    const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault);
    if (!s3) throw Conflict("vault '" + vault->name + "' is a local vault: it has no remote");
    const auto engine = d::engineOf(vault->id);
    if (!engine) throw Conflict("vault '" + vault->name + "' is not loaded on this host");
    if (!engine->opaqueLayout())
        throw Conflict("vault '" + vault->name + "' stores its files under their names, so its bucket has no record of who "
                       "published last: this server can't tell whether it is ahead (see Backup And Recovery, Buckets That "
                       "Have Moved On)");
    const bool named = !std::holds_alternative<std::monostate>(request.remote);
    auto out = d::aheadOf(vault, engine, named ? vault::remotes::resolve(*s3, request.remote).id : 0, request.other_server_off);
    if (!request.confirm) return out;
    if (*request.confirm != vault->name)
        throw Invalid("the confirmation must be the vault's name exactly ('" + vault->name + "')");
    if (out.buckets.empty())
        throw Refused("bucket_not_ahead", "no bucket of vault '" + vault->name + "' holds a state newer than this server "
                      "remembers under its own name: there is nothing to decide");
    if (const auto* b = d::firstBlocker(out)) throw Refused(b->code, b->text);
    auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.catch_up:" + std::to_string(vault->id));
    d::startCatchUp(actor, out, request.other_server_off);
    return out;
}

CatchUpAllResult catchUpAll(const Actor& actor, const CatchUpAllRequest& request) {
    namespace d = vault_remote_detail;
    requireActor(actor);
    const auto& manager = runtime::Deps::get().storageManager;
    CatchUpAllResult out;
    std::string denied;
    bool allowed = false;
    for (const auto& any : manager ? manager->getEngines() : std::vector<std::shared_ptr<storage::Engine>>{}) {
        const auto engine = std::dynamic_pointer_cast<storage::CloudEngine>(any);
        if (!engine || !engine->vault || !engine->opaqueLayout()) continue;
        const auto vault = engine->vault;
        try {
            d::requireAttach(actor, vault, std::nullopt);
        } catch (const Denied& e) {
            denied = e.what();
            continue;
        }
        allowed = true;
        if (vh::mirror::access::held(vault->id)) continue;   // its bucket is another server's business
        try {
            auto found = d::aheadOf(vault, engine, 0, request.other_server_off);
            if (!found.buckets.empty()) out.vaults.push_back(std::move(found));
        } catch (const Error& e) {
            out.unasked.push_back({.vault_id = vault->id, .vault_name = vault->name, .why = e.what()});
        }
    }
    if (!allowed && !denied.empty()) throw Denied(denied);
    std::ranges::sort(out.vaults, {}, &CatchUpResult::vault_id);
    std::ranges::sort(out.unasked, {}, &CatchUpAllResult::Unasked::vault_id);
    // Also of a bucket that can't be asked now: it was seen changing, and nobody has said since that the other one is off.
    out.second_server = std::ranges::any_of(db::query::vault::RemoteAhead::waiting(),
                                            [](const auto& row) { return row.moved() && !row.accepted(); });
    if (!request.confirm) return out;

    if (out.second_server && !request.other_server_off)
        throw Refused("bucket_still_changing", "a bucket changed while this server only watched: another server writes with a "
                                               "copy of this server's database. Switch that one off first, then say so "
                                               "(--other-server-off)");
    if (out.vaults.empty())
        throw Refused("bucket_not_ahead", "no bucket that could be asked holds a state newer than this server remembers under "
                                          "its own name: there is nothing to decide");
    const vault::remotes::Blocker* blocker = nullptr;
    bool any = false;
    for (const auto& v : out.vaults) {
        const auto* b = d::firstBlocker(v);
        if (!b) any = true;
        else if (!blocker) blocker = b;
    }
    if (!any) throw Refused(blocker->code, blocker->text);
    auth::stepup::require(auth::stepup::Family::Keys, "vault.remote.catch_up_all");
    for (auto& v : out.vaults) {
        if (d::firstBlocker(v)) continue;
        try {
            d::startCatchUp(actor, v, request.other_server_off);
        } catch (const Conflict& e) {   // changed since it was asked a moment ago: the others go on
            out.unasked.push_back({.vault_id = v.vault_id, .vault_name = v.vault_name, .why = e.what()});
        }
        out.started |= v.started;
    }
    return out;
}

nlohmann::json toJson(const CatchUpAllResult& r) {
    auto vaults = nlohmann::json::array(), unasked = nlohmann::json::array();
    for (const auto& v : r.vaults) vaults.push_back(toJson(v));
    for (const auto& u : r.unasked)
        unasked.push_back({{"vault_id", u.vault_id}, {"vault_name", u.vault_name}, {"message", u.why}});
    return {{"started", r.started}, {"second_server", r.second_server}, {"vaults", std::move(vaults)},
            {"unasked", std::move(unasked)}};
}

nlohmann::json toJson(const CatchUpResult& r) {
    namespace d = vault_remote_detail;
    auto buckets = nlohmann::json::array();
    for (const auto& b : r.buckets) {
        auto blockers = nlohmann::json::array();
        for (const auto& x : b.blockers) blockers.push_back({{"code", x.code}, {"message", x.text}});
        const auto& p = b.plan;
        buckets.push_back({{"remote_id", b.remote.id},
                           {"remote", b.remote.name},
                           {"bucket", b.remote.bucket},
                           {"epoch", d::opt(b.found.epoch)},
                           {"published_at", d::opt(b.found.published_at)},
                           {"known_epoch", d::opt(b.found.known_epoch)},
                           {"known_at", d::opt(b.found.known_at)},
                           {"found_at", b.found.found_at},
                           {"moved_at", d::optTime(b.found.moved_at)},
                           {"blockers", std::move(blockers)},
                           {"plan", p.stop ? nlohmann::json(nullptr)
                                           : nlohmann::json{{"files_new", p.files_new}, {"bytes_new", p.bytes_new},
                                                            {"files_changed", p.files_changed},
                                                            {"files_deleted", p.files_deleted}, {"moved", p.moved},
                                                            {"folders_new", p.folders_new},
                                                            {"folders_deleted", p.folders_deleted},
                                                            {"conflicts", p.conflicts}, {"nothing_deleted", p.union_base}}}});
    }
    return {{"vault_id", r.vault_id}, {"vault_name", r.vault_name}, {"started", r.started}, {"buckets", std::move(buckets)}};
}

void attachForCloud(const unsigned int vaultId, const unsigned int apiKeyId, const std::string& bucket) {
    namespace d = vault_remote_detail;
    namespace ra = vault::remote;
    const auto vault = d::liveVault(vaultId);
    if (vault->type != vault::model::VaultType::Local)
        throw Conflict("vault '" + vault->name + "' already has remote storage");
    if (const auto detaching = d::DQ::get(vault->id); d::unfinished(detaching))
        throw Conflict("vault '" + vault->name + "' has an unfinished remote detach");
    const auto existing = d::Q::get(vault->id);
    if (existing && existing->state != ra::State::Failed && existing->state != ra::State::Aborted) return;   // runs
    const auto& manager = runtime::Deps::get().storageManager;
    const auto engine = manager ? manager->getEngine(vault->id) : nullptr;
    if (!engine) throw Conflict("vault '" + vault->name + "' is not loaded on this host");
    ra::requireManagedReady(vault->id, std::nullopt);   // the account key's grant: precondition 6
    ra::requireVaultReady(*engine);
    const auto controller = ra::controllerFor(vault->id, apiKeyId, bucket);
    const auto check = ra::requireBucketUsable(vault->id, apiKeyId, bucket, *controller, std::nullopt);
    d::Q::Started started;
    try {
        started = d::Q::start({.vault_id = vault->id, .origin = "cloud", .api_key_id = apiKeyId, .bucket = bucket,
                               .storage_tier_id = std::nullopt, .started_by = std::nullopt, .accept_unpriced = true});
    } catch (const pqxx::unique_violation&) {
        throw Conflict("bucket '" + bucket + "' was reserved by another attach meanwhile");
    }
    if (started.outcome != d::Q::StartOutcome::Started && started.outcome != d::Q::StartOutcome::Resumed)
        throw Conflict("vault '" + vault->name + "' can't start an attach to its managed bucket now");
    const auto publish = check.probe.capability == vl::vaultfmt::manifest::WriteCapability::Conditional ? "conditional" : "version_log";
    d::Q::setProbe(vault->id, std::string(publish), storage::s3::toJson(check.probe), check.versioned);
    vh::audit::record({.action = "vault.remote.attach", .outcome = vh::audit::Outcome::Success, .actor_id = std::nullopt,
                       .actor = "system:cloud", .vault_id = vault->id,
                       .details = {{"api_key_id", static_cast<int64_t>(apiKeyId)}, {"publish", std::string(publish)},
                                   {"resumed", started.outcome == d::Q::StartOutcome::Resumed}, {"origin", "cloud"}}},
                      fmt::format("[ops::vault_remote] system:cloud started attaching vault {} to its managed bucket "
                                  "(manifest publish {}); the vault stays local until the cutover", vault->id, publish));
}

void detachForCloud(const unsigned int vaultId, const bool inPlace) {
    namespace d = vault_remote_detail;
    const auto vault = d::liveVault(vaultId);
    if (vault->type != vault::model::VaultType::S3) throw Conflict("vault '" + vault->name + "' is a local vault");
    d::requireOneToDetach(*vault);
    if (const auto existing = d::DQ::get(vault->id); existing && d::rd::running(existing->state)) return;   // runs
    const auto& manager = runtime::Deps::get().storageManager;
    const auto engine = manager ? manager->getEngine(vault->id) : nullptr;
    if (!engine) throw Conflict("vault '" + vault->name + "' is not loaded on this host");
    d::rd::requireVaultReady(*engine);
    const auto& remote = std::static_pointer_cast<vault::model::S3Vault>(vault)->onlyRemote();
    const auto started = d::DQ::start({.vault_id = vault->id,
                                       .api_key_id = remote.api_key_id ? std::make_optional(remote.api_key_id)
                                           : std::nullopt,
                                       .bucket = remote.bucket, .started_by = std::nullopt,
                                       .mode = inPlace ? d::rd::Mode::InPlace : d::rd::Mode::Hydrate});
    if (started.outcome == d::DQ::StartOutcome::Busy) throw Conflict("vault '" + vault->name + "' already has a remote detach");
    vh::audit::record({.action = "vault.remote.detach", .outcome = vh::audit::Outcome::Success, .actor_id = std::nullopt,
                       .actor = "system:cloud", .vault_id = vault->id,
                       .details = {{"bucket", remote.bucket}, {"in_place", inPlace}, {"origin", "cloud"}}},
                      fmt::format("[ops::vault_remote] system:cloud started detaching vault {} from its managed bucket{}",
                                  vault->id, inPlace ? " in place (no request to the bucket)" : ""));
}

bool abortForCloud(const unsigned int vaultId) {
    namespace d = vault_remote_detail;
    const auto row = d::Q::get(vaultId);
    if (!row || !vault::remote::beforeCutover(row->state) || row->state == vault::remote::State::Aborted) return false;
    return d::Q::requestAbort(vaultId, std::nullopt);
}

}
