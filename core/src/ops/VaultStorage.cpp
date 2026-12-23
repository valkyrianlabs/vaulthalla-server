#include "ops/VaultStorage.hpp"

#include "audit/Trail.hpp"
#include "db/query/vault/APIKey.hpp"
#include "db/query/vault/BucketCapability.hpp"
#include "db/query/vault/Vault.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/BucketCapability.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/upstream/Guard.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

namespace vh::ops::vault_storage {

namespace vault_storage_detail {

using VaultPerm = rbac::permission::admin::VaultPermissions;
using vl::vaultfmt::manifest::WriteCapability;

bool publishable(const vault::model::StorageLayout layout, const WriteCapability capability) {
    // opaque_v1's manifest root is arbitrated by conditional writes or by the root's provider versions
    // (design/encryption/06-publish-without-preconditions.md §5); a bucket with neither can't carry it. The path_v0 /
    // transparent index is PUT plainly anywhere (one writer, rebuilt from a listing).
    if (layout == vault::model::StorageLayout::OpaqueV1) return capability != WriteCapability::Insufficient;
    return true;
}

}

ProbeAnswer probe(const Actor& actor, const unsigned int vaultId, const vault::remotes::Selector& remote) {
    namespace d = vault_storage_detail;
    requireActor(actor);
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    if (!vault) throw NotFound("no vault with ID " + std::to_string(vaultId));
    // The vault as stored (its owner from the row): the probe also serves a vault whose engine doesn't run.
    if (!rbac::resolver::Admin::has<d::VaultPerm>({.user = actor, .permission = d::VaultPerm::Edit, .vault = vault}))
        throw Denied("you do not have permission to edit vault " + vault->name);
    const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault);
    if (!s3) throw Invalid("vault '" + vault->name + "' is a local vault: it has no bucket to probe");
    const auto& row = vault::remotes::resolve(*s3, remote);
    const auto ref = s3->refOf(row);
    if (const auto key = db::query::vault::APIKey::getAPIKey(row.api_key_id);
        key && storage::upstream::guard::isProtected(storage::upstream::identityFor(*key, row.bucket)))
        throw Denied("bucket '" + row.bucket + "' is protected: Vaulthalla sends it no request until it is unprotected");
    if (row.state == vault::model::RemoteState::Paused)
        throw Conflict("remote " + row.name + " is paused: it gets no request until it is resumed (vh vault remote set)");

    ProbeAnswer answer{.vault_id = vaultId, .vault_name = vault->name,
                       .layout = std::string(vault::model::to_string(s3->storage_layout)), .remote_id = row.id,
                       .remote = row.name, .several = s3->remotes.size() > 1, .previous = {},
                       .previously_changed = false, .probe = {}, .manifest_publishable = false};
    const auto before = db::query::vault::BucketCapability::get(ref);
    answer.previous = before.capability;
    answer.previously_changed = before.changed_at.has_value();

    try {
        // The live engine's controller when the vault runs (metered, budgeted, the opaque_v1 request rules), else one
        // for the vault's binding.
        const auto& manager = runtime::Deps::get().storageManager;
        const auto engine = manager ? std::dynamic_pointer_cast<storage::CloudEngine>(manager->getEngine(vaultId))
                                    : nullptr;
        const auto live = engine ? vault::remotes::resolve(*engine, ref.id).controller() : nullptr;
        if (live) {
            answer.probe = storage::bucket_capability::probeAndRecord(ref, *live);
        } else if (auto probed = storage::bucket_capability::probeRemote(ref)) {
            answer.probe = std::move(*probed);
        } else {
            throw storage::s3::ProbeFailed("no controller for the vault's bucket (test mode)");
        }
    } catch (const storage::s3::ProbeFailed& e) {
        throw Refused("bucket_probe_failed", std::string("the bucket could not be probed: ") + e.what());
    }
    answer.manifest_publishable = d::publishable(s3->storage_layout, answer.probe.capability);

    vh::audit::record({.action = "vault.storage.probe", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vaultId,
                       .details = {{"remote_id", static_cast<int64_t>(ref.id)},
                                   {"capability", std::string(vl::vaultfmt::manifest::to_string(answer.probe.capability))},
                                   {"previous", std::string(vl::vaultfmt::manifest::to_string(answer.previous))},
                                   {"previously_changed", answer.previously_changed},
                                   {"conditional_put", answer.probe.conditional_put},
                                   {"versioning", answer.probe.versioning},
                                   {"get_if_match", answer.probe.get_if_match}}},
                      fmt::format("[ops::vault_storage] {} probed the bucket of vault {}: {} ({})", actor->name(),
                                  vaultId, vl::vaultfmt::manifest::to_string(answer.probe.capability), answer.probe.reason));
    return answer;
}

nlohmann::json toJson(const ProbeAnswer& a) {
    auto probe = storage::s3::toJson(a.probe);
    probe.erase("v");
    return {{"vault_id", a.vault_id},
            {"vault_name", a.vault_name},
            {"layout", a.layout},
            {"remote_id", a.remote_id},
            {"remote", a.remote},
            {"previous", std::string(vl::vaultfmt::manifest::to_string(a.previous))},
            {"previously_changed", a.previously_changed},
            {"manifest_publishable", a.manifest_publishable},
            {"probe", std::move(probe)}};
}

}
