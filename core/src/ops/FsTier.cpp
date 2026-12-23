#include "ops/FsTier.hpp"

#include "audit/Trail.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "rbac/fs/CacheTree.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/permission/vault/sync/Action.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "recovery/provider/Versions.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/ScopedS3RequestUsageCapture.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/tasks/Baseline.hpp"
#include "vault/Content.hpp"
#include "vault/model/Vault.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <unordered_map>
#include <utility>

namespace vh::ops::fs::tier {

namespace fs_tier_detail {

namespace archive = vh::storage::s3::archive;
namespace provider = vh::storage::s3::provider;
using vh::fs::model::File;
using Action = vh::rbac::permission::vault::FilesystemAction;
using SyncPerm = vh::rbac::permission::vault::sync::SyncActionPermissions;
using VaultPerm = vh::rbac::permission::admin::VaultPermissions;
using Setting = vh::db::query::fs::DirectoryTier;
using Index = vh::db::query::sync::RemoteObjectIndex;
using EnginePtr = std::shared_ptr<vh::storage::CloudEngine>;
using EntryPtr = std::shared_ptr<vh::fs::model::Entry>;

constexpr std::size_t kTierFailuresShown = 5;
// What a write without a class gets, and how a listing names it.
constexpr const char* kDefaultClass = "STANDARD";

std::string classOf(const std::optional<std::string>& storageClass) {
    if (!storageClass || storageClass->empty()) return kDefaultClass;
    auto out = *storageClass;
    std::ranges::transform(out, out.begin(), [](const unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return out;
}

std::string classOf(const std::optional<provider::StorageTier>& tier) {
    return classOf(tier ? tier->wire_class : std::nullopt);
}

struct Target {
    EnginePtr engine;
    const vh::storage::Remote* remote;   // of the engine
    EntryPtr entry;
};

// The cloud vault's engine and the entry at the path, for an actor who can see it.
Target target(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path,
              const vh::vault::remotes::Selector& which) {
    requireActor(actor);
    const auto& deps = vh::runtime::Deps::get();
    const auto any = deps.storageManager ? deps.storageManager->getEngine(vaultId) : nullptr;
    if (!any || !any->vault) throw NotFound("no storage engine for vault " + std::to_string(vaultId));
    switch (check(actor, vaultId, path, Action::Lookup)) {
    case Access::Allowed: break;
    case Access::Denied: throw Denied("Permission denied: " + path.string());
    case Access::Missing: throw NotFound("no such entry: " + path.string());
    }
    auto entry = deps.fsCache->getEntry(any->vaultPathToFusePath(path));
    if (!entry) throw NotFound("no such entry: " + path.string());
    if (entry->isSymlink()) throw Invalid("a link has no storage tier: " + path.string());
    auto engine = std::dynamic_pointer_cast<vh::storage::CloudEngine>(any);
    const auto* remote = engine && !engine->remotes().empty() ? &vh::vault::remotes::resolveForTiers(*engine, which)
                                                              : nullptr;
    if (!remote || !remote->providerProfile())
        throw Invalid("this vault has no S3 bucket on this server: storage tiers apply to S3 vaults only");
    return {.engine = std::move(engine), .remote = remote, .entry = std::move(entry)};
}

// As ops::vaults::update, which changes the vault's own tier.
void requireEdit(const Actor& actor, const uint32_t vaultId) {
    vh::mirror::access::refuseIfHeld(vaultId, "fs.tier");
    if (!vh::rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = VaultPerm::Edit, .vault_id = vaultId}))
        throw Denied("you do not have permission to edit this vault");
}

std::optional<std::string> nameIfSeveral(const Target& t) {
    return t.engine->remotes().size() > 1 ? std::make_optional(t.remote->row().name) : std::nullopt;
}

View viewOf(const Actor& actor, const Target& t, const std::filesystem::path& path) {
    View view{.path = path, .folder = t.entry->isDirectory(), .remote = nameIfSeveral(t)};
    try {
        const auto found = t.remote->contentTierAt(path);
        view.tier = found.tier;
        view.from = found.directory;
    } catch (const std::runtime_error& e) {
        view.problem = e.what();
    }
    if (view.folder) {
        namespace rules = vh::rbac::fs::cache_tree;
        const auto judge = rules::forAccount(actor, t.engine->vault->id);
        const auto top = rules::pathOf(path);
        for (const auto& row : Setting::list(t.remote->ref()))
            if (const auto name = rules::pathOf(row.path);
                name != top && name.starts_with(top == "/" ? top : top + "/") && judge.allows(Action::Lookup, name, true, true))
                view.below.push_back({.path = name, .tier = row.tier_id});
        return view;
    }
    const auto file = vh::db::query::fs::File::getFileByPath(t.engine->vault->id, path);
    const auto row = file ? Index::getFile(t.remote->ref(), t.engine->objectKeyOf(*file)) : nullptr;
    if (!row) return view;
    view.object_class = classOf(row->remote_storage_class);
    view.differs = !view.problem && *view.object_class != classOf(view.tier);
    return view;
}

void auditSetting(const Actor& actor, const Target& t, const char* action, const std::optional<std::string>& before,
                  const std::optional<std::string>& after) {
    const auto text = [](const std::optional<std::string>& v) { return v.value_or("none"); };
    vh::audit::record({.action = action, .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = t.engine->vault->id, .entry_id = t.entry->id,
                       .details = {{"tier", text(after)}, {"previous", text(before)}}},
                      fmt::format("[fs] {} changed the storage tier of directory {} in vault {}: {} -> {}", actor->name(),
                                  t.entry->id, t.engine->vault->id, text(before), text(after)));
}

std::optional<std::string> settingOf(const Target& t) {
    for (const auto& row : Setting::list(t.remote->ref()))
        if (row.directory_id == t.entry->id) return row.tier_id;
    return std::nullopt;
}

void add(RestoreGroup& group, const uint64_t bytes) {
    ++group.files;
    group.bytes += bytes;
}

struct Candidate {
    std::shared_ptr<File> file;   // the vault's
    std::shared_ptr<File> row;    // its object, as the index has it
    std::string key;
    std::string wanted;
};

// The vault's sync pass, held while objects are rewritten under it.
struct Pass {
    uint32_t vault{};
    std::shared_ptr<vh::sync::Controller> controller;
    explicit Pass(const uint32_t vaultId) : vault(vaultId), controller(vh::runtime::Deps::get().syncController) {
        if (controller && !controller->tryAcquirePass(vault))
            throw Conflict("a sync pass is running for this vault; retry shortly");
    }
    ~Pass() {
        if (controller) controller->releasePass(vault);
    }
    Pass(const Pass&) = delete;
    Pass& operator=(const Pass&) = delete;
};

// Whether the object is still the one the index row describes: by ETag where the row has one, else by what a HEAD tells
// (Vaulthalla's metadata; under opaque_v1 there is none, and the size).
bool holds(const vh::storage::CloudEngine& engine, const vh::storage::Remote::ObjectHead& head, const File& row) {
    const auto unquoted = [](std::string etag) {
        std::erase(etag, '"');
        return etag;
    };
    if (row.remote_etag && !row.remote_etag->empty()) return unquoted(*row.remote_etag) == unquoted(head.etag);
    if (!engine.opaqueLayout() && head.iv_b64 != row.encryption_iv) return false;
    if (head.content_hash && row.content_hash && *head.content_hash != *row.content_hash) return false;
    return !head.content_length || *head.content_length == row.size_bytes ||
           *head.content_length == vh::vault::content::sealedSizeOf(row.size_bytes, row.encryption_iv);
}

enum class Rewritten { Copied, AlreadyThere, Archived };

// One object: HEAD, CopyObject onto itself while it is still what the HEAD saw, then the index row and the baseline.
Rewritten rewrite(const EnginePtr& engine, const vh::storage::Remote& remote, const Candidate& c,
                  const std::unordered_map<uint32_t, vh::sync::model::Baseline>& baselines,
                  std::vector<vh::sync::model::Action>& written) {
    const auto head = remote.headObjectKeyStrict(c.key);
    if (!head) throw std::runtime_error("the bucket has no object for it");
    if (head->archive.blocksRead()) {
        engine->noteArchiveState(remote, c.key, head->archive);
        return Rewritten::Archived;
    }
    if (!holds(*engine, *head, *c.row))
        throw std::runtime_error("its object changed in the bucket; the next sync settles that first");

    // The object as the index has it, at the file's path: recordOwnUpload keys it and gives it the class of its tier.
    auto object = std::make_shared<File>(*c.row);
    object->id = c.file->id;
    object->path = c.file->path;
    object->name = c.file->name;
    object->object_uid = c.file->object_uid;
    object->remote_restore_status.reset();
    const bool copy = classOf(head->archive.storage_class) != c.wanted;
    if (copy) {
        const auto result = engine->rewriteForTier(remote, object, head->content_length.value_or(c.row->size_bytes),
                                                   head->etag);
        object->remote_etag = result.etag;
        object->remote_version_id = result.version_id && *result.version_id != "null" ? result.version_id : std::nullopt;
        if (const auto base = baselines.find(c.file->id); base != baselines.end() && base->second.remote_etag) {
            auto moved = base->second;   // the same content on both sides as before, under its new ETag
            moved.remote_etag = result.etag;
            vh::sync::tasks::recordBaseline(remote.ref(), moved);
        }
    }
    remote.recordOwnUpload(object);
    written.push_back({vh::sync::model::ActionType::Upload, {object->path.u8string()}, object, nullptr});
    return copy ? Rewritten::Copied : Rewritten::AlreadyThere;
}

}

RestoreGroup ApplyReport::toRewrite() const {
    RestoreGroup all;
    for (const auto& [cls, group] : rewrite) {
        all.files += group.files;
        all.bytes += group.bytes;
    }
    return all;
}

View show(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path,
          const vault::remotes::Selector& remote) {
    return fs_tier_detail::viewOf(actor, fs_tier_detail::target(actor, vaultId, path, remote), path);
}

View set(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const std::string& tier,
         const vault::remotes::Selector& remote) {
    namespace d = fs_tier_detail;
    const auto t = d::target(actor, vaultId, path, remote);
    d::requireEdit(actor, vaultId);
    if (!t.entry->isDirectory()) throw Invalid("a storage tier is set on a directory, not on a file: " + path.string());
    const auto resolution = t.remote->providerProfile()->normalizeStorageTier(tier);
    if (!resolution.ok) throw Invalid(resolution.error);
    if (!resolution.resolved) throw Invalid("name a storage tier; vh fs tier clear removes a directory's setting");
    const auto before = d::settingOf(t);
    if (!d::Setting::set(t.remote->ref(), t.entry->id, resolution.resolved->id))
        throw NotFound("no such entry: " + path.string());
    d::auditSetting(actor, t, "fs.tier.set", before, resolution.resolved->id);
    return d::viewOf(actor, t, path);
}

View clear(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path,
           const vault::remotes::Selector& remote) {
    namespace d = fs_tier_detail;
    const auto t = d::target(actor, vaultId, path, remote);
    d::requireEdit(actor, vaultId);
    if (!t.entry->isDirectory()) throw Invalid("a storage tier is set on a directory, not on a file: " + path.string());
    if (const auto before = d::settingOf(t)) {
        d::Setting::clear(t.remote->ref(), t.entry->id);
        d::auditSetting(actor, t, "fs.tier.clear", before, std::nullopt);
    }
    return d::viewOf(actor, t, path);
}

ApplyReport apply(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool send,
                  const vault::remotes::Selector& which) {
    namespace d = fs_tier_detail;
    const auto t = d::target(actor, vaultId, path, which);
    d::requireEdit(actor, vaultId);
    if (send && !vh::rbac::resolver::Vault::has<d::SyncPerm>(
                    {.user = actor, .permission = d::SyncPerm::Trigger, .vault_id = vaultId}))
        throw Denied("Permission denied: rewriting objects spends money on the vault's bucket and needs the vault's sync "
                     "trigger permission");
    const auto& engine = t.engine;
    const auto& remote = *t.remote;
    const auto tiers = remote.providerProfile()->storageTiers();
    if (tiers.empty()) throw Invalid("the vault's provider has no storage tiers");
    std::optional<d::Pass> pass;
    if (send) {
        if (!remote.controller() || !remote.allowsWrites())
            throw Conflict(remote.state() == vault::model::RemoteState::Paused
                               ? "remote " + remote.row().name + " is paused: it gets no request until it is resumed"
                               : std::string("the vault's remote storage can't be written now"));
        pass.emplace(vaultId);   // before the index is read: no pass changes it below
    }

    std::vector<std::shared_ptr<d::File>> files;
    if (t.entry->isDirectory()) files = vh::db::query::fs::File::listFilesInDir(vaultId, path, true);
    else files.push_back(vh::db::query::fs::File::getFileByPath(vaultId, path));

    std::unordered_map<std::string, std::shared_ptr<d::File>> index;
    for (auto& row : d::Index::listFiles(remote.ref()))
        if (row) {
            auto key = row->path.string();
            key.erase(0, key.find_first_not_of('/'));
            index.emplace(std::move(key), row);
        }

    ApplyReport report;
    report.keeps_versions = remote.keepsVersions();
    report.tiers = tiers;
    report.remote = d::nameIfSeveral(t);
    std::vector<d::Candidate> candidates;
    for (const auto& file : files) {
        if (!file) continue;
        ++report.files;
        const auto key = engine->objectKeyOf(*file);
        const auto row = index.find(key);
        if (row == index.end()) {
            ++report.not_uploaded;
            continue;
        }
        std::string wanted;
        try {
            wanted = d::classOf(remote.contentTierFor(file->path));
        } catch (const std::runtime_error& e) {
            throw Invalid(e.what());
        }
        const auto bytes = row->second->size_bytes;
        const auto now = d::classOf(row->second->remote_storage_class);
        const auto status = d::archive::fromIndex(row->second->remote_storage_class, row->second->remote_restore_status);
        if (now == wanted) ++report.matching;
        else if (status.state == d::archive::State::Archived) d::add(report.archived, bytes);
        else if (bytes > vh::storage::s3::Controller::MAX_SINGLE_COPY_BYTES) d::add(report.too_large, bytes);
        else {
            d::add(report.rewrite[wanted], bytes);
            for (const auto& tier : tiers)
                if (tier.wire_class == now && tier.minimum_storage_duration_days) {
                    auto& early = report.early[now];
                    d::add(early.group, bytes);
                    early.days = *tier.minimum_storage_duration_days;
                }
            candidates.push_back({.file = file, .row = row->second, .key = key, .wanted = std::move(wanted)});
        }
    }
    if (!send || candidates.empty()) return report;

    const auto batch = std::min(candidates.size(), kMaxRewritesPerCall);
    vh::sync::model::S3CostEstimate planned;
    planned.head_requests = batch;
    planned.copy_requests = batch;
    planned.put_requests = 2;   // the vault's manifest
    std::optional<vh::recovery::provider::metering::PriceReservation> price;
    try {
        price.emplace(remote, planned, "fs.tier.apply", path.string());
    } catch (const vh::storage::ContentUnavailable& e) {
        throw Refused("price_budget", e.what());
    }

    const auto judge = vh::rbac::fs::cache_tree::forAccount(actor, vaultId);
    const auto shownName = [&](const std::filesystem::path& file) {   // path rules may hide a file below the directory
        const auto name = vh::rbac::fs::cache_tree::pathOf(file);
        return judge.allows(d::Action::Lookup, name, true, false) ? name : std::string("a file you can't see");
    };
    const auto baselines = vh::db::query::sync::Conflict::baselines(remote.ref());
    std::vector<vh::sync::model::Action> written;
    report.left = candidates.size();
    {
        const auto policy = engine->remote_policy();
        const vh::storage::ScopedS3RequestUsageCapture budget(
            *engine, policy ? std::make_optional(policy->s3_request_budget) : std::nullopt);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kMaxApplySeconds);
        for (std::size_t i = 0; i < batch && !report.stopped && std::chrono::steady_clock::now() < deadline; ++i) {
            const auto& c = candidates[i];
            const auto bytes = c.row->size_bytes;
            try {
                switch (d::rewrite(engine, remote, c, baselines, written)) {
                case d::Rewritten::Copied: d::add(report.rewritten, bytes); break;
                case d::Rewritten::AlreadyThere: ++report.matching; break;
                case d::Rewritten::Archived: d::add(report.archived, bytes); break;
                }
                --report.left;
            } catch (const vh::storage::s3::RequestBudgetExceeded& e) {
                report.stopped = e.what();
            } catch (const vh::storage::remote_access::Restricted& e) {
                report.stopped = e.what();
            } catch (const std::exception& e) {
                ++report.failed;
                --report.left;
                if (report.failures.size() < d::kTierFailuresShown)
                    report.failures.push_back(shownName(c.file->path) + ": " + e.what());
            }
        }
    }
    if (!written.empty()) {
        try {
            remote.applyRemoteIndexMutation(written);   // the manifest names the objects the bucket holds now
        } catch (const std::exception& e) {
            remote.requestManifestPublish();
            vh::log::Registry::cloud()->warn("[ops::fs] tier apply: vault {}'s manifest was not published ({}); the next "
                                             "sync pass does it", vaultId, e.what());
        }
    }
    price->commit();

    vh::audit::record({.action = "fs.tier.apply",
                       .outcome = report.rewritten.files == 0 && (report.stopped || report.failed)
                                      ? vh::audit::Outcome::Failure
                                      : vh::audit::Outcome::Success,
                       .actor_id = actor->id, .actor = actor->name(), .vault_id = vaultId, .entry_id = t.entry->id,
                       .details = {{"rewritten", report.rewritten.files}, {"bytes", report.rewritten.bytes},
                                   {"failed", report.failed}, {"left", report.left}}},
                      fmt::format("[fs] {} rewrote {} object(s) ({} bytes) below entry {} in vault {} to their storage tier",
                                  actor->name(), report.rewritten.files, report.rewritten.bytes, t.entry->id, vaultId));
    return report;
}

}
