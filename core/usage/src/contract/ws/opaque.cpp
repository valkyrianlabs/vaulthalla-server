// ws book: vault.opaque.* (core/src/protocols/ws/handler/vault/Opaque.cpp → ops::opaque_vaults, #553). Shapes:
// vault::opaque::to_json (core/src/vault/opaque/Model.cpp). The dump has no ws command: its archive leaves this server
// only through `vh vault opaque dump`.

#include "fields.hpp"

namespace vh::contract::ws::detail {

std::vector<WsCommandUsage> opaqueVaultCommands() {
    std::vector<WsCommandUsage> out;

    out.push_back({
        .command = "vault.opaque.list",
        .description = "The opaque vaults this server hosts (ciphertext only, for a key owner elsewhere), each with its "
                       "read-outs: display name, storage used, object count, key owner, last manifest generation. "
                       "They are in no other vault list and every other vault command refuses one (opaque_vault). "
                       "Super admins only.",
        .input = "none",
        .response = {objectArray("opaque_vaults", "OpaqueVaultReadout")},
        .refusal_codes = {"unauthorized", "denied"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "vault.opaque.get",
        .description = "One opaque vault's read-outs. Refused (not_found) when vault_id is not an opaque vault hosted "
                       "here. Super admins only.",
        .payload = {uinteger("vault_id").min(1).gen(gen::pattern("{9}")).desc("The opaque vault's number here.")},
        .response = {object("opaque_vault", "OpaqueVaultReadout")},
        .refusal_codes = {"unauthorized", "denied", "invalid", "not_found"},
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
