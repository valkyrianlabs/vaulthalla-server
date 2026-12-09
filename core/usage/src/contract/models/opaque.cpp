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

    out.push_back(model("OpaqueCopyBoundary",
        "What an opaque copy's host holds and never gets, as every offer states it (ops::opaque_mirrors::boundaryJson; "
        "mirror/opaque/Wire.hpp kBoundary).",
        {str("version").desc("The boundary's name on the wire (opaque.v1)."),
         strArray("holds").desc("ciphertext, sizes, hashes, display_name, owner_node_id, key_fingerprint."),
         strArray("never").desc("keys, names, paths.")}));

    out.push_back(model("OpaqueMirrorLink",
        "An offer of a vault as an opaque copy, or the link once accepted, as one server records it (#554; "
        "ops::opaque_mirrors::toJson). Side core on the server that owns the vault's keys, host on the server that "
        "holds it as ciphertext only. No data flows to an opaque copy yet.",
        {uinteger("id").desc("The row's number on this server."),
         str("link_uid").desc("The offer's id, the same on both servers (UUID)."),
         str("side").oneOf({"core", "host"}).desc("This server's part in it."),
         uinteger("peer_id"),
         object("peer", "", {uinteger("id"), str("node_id"), str("name"), boolean("revoked")}).nullable(),
         str("vault_uid").desc("26 base32 symbols, the same on both servers."),
         integer("vault_id").nullable().desc("core: the vault offered; host: the opaque vault created on accept."),
         str("display_name").desc("The vault's public name, as the core gives it (at most 100 bytes)."),
         uinteger("size_bytes").desc("What the vault held when it was offered."),
         uinteger("retention").desc("The manifest generations the core asks the host to keep (1-1000)."),
         boolean("retention_override").desc("core: the offer named its own number (else the core's default)."),
         str("owner_node_id").desc("The key owner's node id. On the host: the linked server's, from its peer row."),
         str("owner_key_fingerprint").desc("SHA-256 of the key owner's attestation public key (hex). On the host: "
                                           "checked against the keys pinned for that server."),
         str("state").oneOf({"offered", "pending", "linked", "declined", "cancelled", "expired", "failed"}),
         boolean("told").desc("The other server was told this state."),
         str("reason").nullable().desc("A decline's, cancel's or failure's code."), str("detail").nullable(),
         uinteger("attempts"), str("last_error").nullable(), integer("created_at"), integer("updated_at"),
         integer("expires_at").desc("An offer nobody answered expires (7 days)."),
         integer("linked_at").nullable(), integer("finished_at").nullable(),
         object("boundary", "OpaqueCopyBoundary")}));

    return out;
}

}
