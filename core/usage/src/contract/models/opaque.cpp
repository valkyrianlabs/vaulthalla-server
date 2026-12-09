// ws models: opaque vaults (#553; .claude/context/opaque-vaults.md). The read-outs of a vault this server hosts as
// ciphertext only: vault::opaque::to_json (core/src/vault/opaque/Model.cpp). Nothing in them is a name, a path or key
// material; hashes are BLAKE2b-256 of ciphertext.

#include "models.hpp"

namespace vh::contract::ws::detail {

std::vector<WsModel> opaqueVaultModels() {
    std::vector<WsModel> out;

    out.push_back(model("OpaqueVaultKeyOwner",
        "Who holds an opaque vault's keys, as that owner stated it (vault::opaque::KeyOwner to_json).",
        {str("node_id").desc("The key owner's node id."),
         str("key_fingerprint").desc("The fingerprint of the key owner's key.")}));

    out.push_back(model("OpaqueVaultGeneration",
        "One encrypted manifest generation of an opaque vault (vault::opaque::Generation to_json).",
        {uinteger("generation").desc("Numbered by the key owner from 1."),
         str("parent_hash").nullable().desc("The hash of the generation it follows; null for generation 1, and for "
                                            "the first generation this server held when the owner stated none (a "
                                            "first generation's parent is recorded unverified)."),
         str("hash").desc("BLAKE2b-256 of the encrypted manifest, lower-case hex."),
         uinteger("size").desc("Bytes."),
         integer("received_at").desc("When this server accepted it (epoch seconds).")}));

    out.push_back(model("OpaqueVaultRetention",
        "How many manifest generations of an opaque vault are kept (vault::opaque::Retention to_json).",
        {uinteger("owner").min(1).max(1000).desc("The number the key owner stated."),
         uinteger("effective").min(1).max(1000).desc("The number this server keeps: the smaller of the owner's and its own ceiling "
                                    "(config.yaml vaults.opaque.max_retained_generations).")}));

    out.push_back(model("OpaqueVaultReadout",
        "Everything this server can say about an opaque vault it hosts (vault::opaque::Readout to_json).",
        {uinteger("vault_id").desc("The vault's number on this server."),
         str("vault_uid").desc("The key owner's uid for the vault (base32)."),
         str("display_name").desc("The vault's public display name, as its key owner gave it."),
         object("key_owner", "OpaqueVaultKeyOwner"),
         uinteger("storage_bytes").desc("Bytes its objects and manifest generations take here, as recorded."),
         uinteger("object_count").desc("Objects held, staged ones included."),
         uinteger("staged_count").desc("Objects no manifest generation names yet."),
         object("last_generation", "OpaqueVaultGeneration").nullable().desc("The head; null before the first."),
         object("retention", "OpaqueVaultRetention"),
         integer("created_at").desc("When this server started hosting it (epoch seconds).")}));

    return out;
}

}
