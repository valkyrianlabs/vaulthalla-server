#include "ops/OpaqueVaults.hpp"

#include "audit/Trail.hpp"
#include "auth/stepup/StepUp.hpp"
#include "rbac/identities/User.hpp"
#include "mirror/opaque/Retention.hpp"
#include "ops/Error.hpp"
#include "rbac/permission/admin/Mirror.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

namespace vh::ops::opaque_vaults {

namespace opaque_ops_detail {

// This node's super admins, or an admin whose role holds "Dump opaque vaults" (admin.mirror.dump_opaque, #554).
void requireHolderAdmin(const Actor& actor, const std::string& what) {
    requireActor(actor);
    if (actor->systemOnly() || !actor->authorizing() ||
        (!actor->isSuperAdmin() && !actor->mirrorPerms().canDumpOpaque()))
        throw Denied("opaque vaults are for this node's super admins and admins with \"Dump opaque vaults\" "
                     "(admin.mirror.dump_opaque): you can't " + what);
}

// A closed copy's discard date, when its retention ends in discard (#554, mirror/opaque/Retention.hpp).
void withDiscardDate(vh::vault::opaque::Readout& r) {
    if (!r.closed_at) return;
    try {
        r.discard_at = vh::mirror::opaque::retention::policyOf(r.vault_id).discard_at;
    } catch (const vh::ops::NotFound&) {
    }
}

void requirePerson(const std::string& what) {
    const auto* scope = auth::stepup::Scope::current();
    if (scope && scope->channel() == auth::stepup::Channel::Agent)
        throw Denied("an agent can't " + what + ": that is a person's decision");
}

}

std::vector<vh::vault::opaque::Readout> list(const Actor& actor) {
    opaque_ops_detail::requireHolderAdmin(actor, "list opaque vaults");
    auto rows = vh::vault::opaque::readouts();
    for (auto& r : rows) opaque_ops_detail::withDiscardDate(r);
    return rows;
}

vh::vault::opaque::Readout get(const Actor& actor, const uint32_t vaultId) {
    opaque_ops_detail::requireHolderAdmin(actor, "read an opaque vault's read-outs");
    auto r = vh::vault::opaque::readout(vaultId);
    opaque_ops_detail::withDiscardDate(r);
    return r;
}

vh::vault::opaque::DumpResult dump(const Actor& actor, const uint32_t vaultId,
                                   const vh::vault::opaque::DumpSink& sink) {
    opaque_ops_detail::requireHolderAdmin(actor, "dump an opaque vault");
    opaque_ops_detail::requirePerson("dump an opaque vault");
    const auto trail = [&](const nlohmann::json& details, const std::string& message) {
        vh::audit::record({.action = "opaque.vault.dump", .actor_id = actor->id, .actor = actor->name(),
                           .vault_id = vaultId, .details = details},
                          message);
    };
    vh::vault::opaque::DumpResult result;
    try {
        result = vh::vault::opaque::dump(vaultId, sink);
    } catch (const vh::ops::NotFound&) {
        throw;
    } catch (const std::exception& e) {
        // Some of it may have left: the attempt is on the record too.
        trail({{"completed", false}},
              fmt::format("[opaque] {} started a dump of opaque vault {} that did not finish: {}", actor->name(),
                          vaultId, e.what()));
        throw;
    }
    trail({{"completed", true}, {"objects", result.objects}, {"generations", result.generations},
           {"bytes", result.bytes}, {"archive_bytes", result.archive_bytes},
           {"damaged", result.damaged_objects.size() + result.damaged_generations.size()}},
          fmt::format("[opaque] {} dumped opaque vault {}: {} objects, {} manifest generations", actor->name(),
                      vaultId, result.objects, result.generations));
    return result;
}

}
