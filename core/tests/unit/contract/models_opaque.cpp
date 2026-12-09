// Contract models: opaque vaults (#553, #554) against their serializer (see model_suites.hpp): a vault with a head (and so
// every generation field, a parent hash included) and one before its first generation.

#include "model_suites.hpp"

#include "vault/opaque/Model.hpp"

#include <nlohmann/json.hpp>

namespace vh::test::contract_models {

void checkOpaqueVaultModels(Checker& c) {
    namespace opq = vh::vault::opaque;
    const std::string hash(64, 'a');
    opq::Readout withHead{.vault_id = 12, .vault_uid = {}, .display_name = "Finance",
                          .owner = {.node_id = "node-a", .key_fingerprint = "fp-a"}, .storage_bytes = 4096,
                          .object_count = 3, .staged_count = 1,
                          .last_generation = opq::Generation{.generation = 2, .parent_hash = std::string(64, 'b'),
                                                             .hash = hash, .size = 512, .received_at = 1800000000},
                          .retention = {.owner = 8, .effective = 5}, .created_at = 1799990000};
    c.check(nlohmann::json(withHead), "OpaqueVaultReadout", "vault.opaque.get (with a head)");
    c.check(nlohmann::json(withHead.owner), "OpaqueVaultKeyOwner", "the key owner");
    c.check(nlohmann::json(*withHead.last_generation), "OpaqueVaultGeneration", "a later generation");
    c.check(nlohmann::json(opq::Generation{.generation = 1, .hash = hash, .size = 10, .received_at = 1}),
            "OpaqueVaultGeneration", "generation 1 (no parent)");
    c.check(nlohmann::json(withHead.retention), "OpaqueVaultRetention", "the retention");
    c.check(nlohmann::json(opq::Readout{.vault_id = 13, .display_name = "Empty", .owner = {"n", "f"},
                                        .retention = {.owner = 1, .effective = 1}}),
            "OpaqueVaultReadout", "vault.opaque.list opaque_vaults[] (no generation yet)");
}

}
