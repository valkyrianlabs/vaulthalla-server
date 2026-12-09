#include "ops/OpaqueVaults.hpp"

#include "audit/Trail.hpp"
#include "auth/stepup/StepUp.hpp"
#include "identities/User.hpp"

#include <fmt/format.h>

namespace vh::ops::opaque_vaults {

namespace opaque_ops_detail {

void requireSuperAdmin(const Actor& actor, const std::string& what) {
    requireActor(actor);
    if (actor->systemOnly() || !actor->authorizing() || !actor->isSuperAdmin())
        throw Denied("opaque vaults are for this node's super admins: you can't " + what);
}

void requirePerson(const std::string& what) {
    const auto* scope = auth::stepup::Scope::current();
    if (scope && scope->channel() == auth::stepup::Channel::Agent)
        throw Denied("an agent can't " + what + ": that is a person's decision");
}

}

std::vector<vh::vault::opaque::Readout> list(const Actor& actor) {
    opaque_ops_detail::requireSuperAdmin(actor, "list opaque vaults");
    return vh::vault::opaque::readouts();
}

vh::vault::opaque::Readout get(const Actor& actor, const uint32_t vaultId) {
    opaque_ops_detail::requireSuperAdmin(actor, "read an opaque vault's read-outs");
    return vh::vault::opaque::readout(vaultId);
}

vh::vault::opaque::DumpResult dump(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& dir) {
    opaque_ops_detail::requireSuperAdmin(actor, "dump an opaque vault");
    opaque_ops_detail::requirePerson("dump an opaque vault");
    const auto result = vh::vault::opaque::dump(vaultId, dir);
    vh::audit::record({.action = "opaque.vault.dump", .actor_id = actor->id, .actor = actor->name(),
                       .vault_id = vaultId,
                       .details = {{"objects", result.objects}, {"generations", result.generations},
                                   {"bytes", result.bytes},
                                   {"damaged", result.damaged_objects.size() + result.damaged_generations.size()}}},
                      fmt::format("[opaque] {} dumped opaque vault {}: {} objects, {} manifest generations",
                                  actor->name(), vaultId, result.objects, result.generations));
    return result;
}

}
