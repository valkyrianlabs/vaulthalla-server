#include "protocols/ws/handler/vault/Opaque.hpp"

#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "ops/OpaqueVaults.hpp"
#include "protocols/ws/Session.hpp"

#include <nlohmann/json.hpp>

#include <limits>

namespace vh::protocols::ws::handler {

namespace {

// Unity build: every handler shares this anonymous namespace, so the helpers carry the area's name.
uint32_t opaqueHandlerVaultId(const json& payload) {
    if (payload.is_object())
        if (const auto it = payload.find("vault_id"); it != payload.end() && it->is_number_integer()) {
            const auto id = it->get<int64_t>();
            if (id > 0 && id <= std::numeric_limits<uint32_t>::max()) return static_cast<uint32_t>(id);
        }
    throw ops::Invalid("vault_id is required (a positive integer)");
}

ops::Actor opaqueHandlerActor(const std::shared_ptr<Session>& session) { return session ? session->user : nullptr; }

}

json OpaqueVaults::list(const std::shared_ptr<Session>& session) {
    return {{"opaque_vaults", ops::opaque_vaults::list(opaqueHandlerActor(session))}};
}

json OpaqueVaults::get(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"opaque_vault", ops::opaque_vaults::get(opaqueHandlerActor(session), opaqueHandlerVaultId(payload))}};
}

}
