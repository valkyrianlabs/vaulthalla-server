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
         integer("created_at").desc("When this server started hosting it (epoch seconds)."),
         integer("closed_at").nullable().desc("Its link ended and it is kept here, closed: it takes no instruction "
                                              "and serves nothing (dump or remove it). Null while its key owner "
                                              "publishes to it."),
         integer("discard_at").nullable().desc("#554: closed, with a retention that ends in discard: when the "
                                               "retention sweeper discards it (epoch seconds). Null otherwise: held "
                                               "with no deadline, or still linked.")}));

    out.push_back(model("OpaqueCopyBoundary",
        "What an opaque copy's host holds and never gets, as every offer states it (ops::opaque_mirrors::boundaryJson; "
        "mirror/opaque/Wire.hpp kBoundary).",
        {str("version").desc("The boundary's name on the wire (opaque.v1)."),
         strArray("holds").desc("ciphertext, sizes, hashes, display_name, owner_node_id, key_fingerprint."),
         strArray("never").desc("keys, names, paths.")}));

    out.push_back(model("OpaqueCopyPublish",
        "How publishing to an accepted opaque copy goes, on its core (#554 slice E; mirror::opaque::publisher::"
        "statusJson). The copy holds the vault's current files only: version and snapshot history are not sent, and a "
        "generation is restorable in full from the copy only past incomplete_through.",
        {str("state").oneOf({"never", "publishing", "current", "behind", "failed"})
             .desc("never: nothing published yet; behind: the copy lacks generations and the publisher service "
                   "tries again at next_attempt_at (reason says why: host_busy, peer_link_down, host_unreachable, "
                   "content_changed, generation_refused, publish_error); failed: a typed reason that needs a person, "
                   "not retried until a manual sync."),
         str("reason").nullable().desc("The typed reason (legacy_content, opaque_bucket_only_files, peer_revoked, "
                                       "host_copy_missing, host_chain_diverged, object_conflict, ...)."),
         str("detail").nullable(),
         integer("generation").nullable().desc("The last manifest generation the copy holds."),
         integer("chain_generation").nullable().desc("The vault's newest opaque manifest generation."),
         integer("published_at").nullable().desc("When a generation was last committed there."),
         uinteger("objects_sent"), uinteger("bytes_sent"),
         uinteger("objects_held").desc("Objects the copy holds, as this server recorded them."), uinteger("bytes_held"),
         uinteger("retention").desc("The manifest generations the copy was last told to keep."),
         integer("incomplete_through").nullable().desc(
             "The newest generation the copy holds that names objects it was not sent (a copy that caught up gets "
             "intermediate generations whose overwritten content this server no longer had; the head is sent whole or "
             "not at all). Generations after it are restorable in full from the copy; null when every generation it "
             "retains was sent whole."),
         integer("not_before").nullable().desc("A busy copy is not asked again before this time."),
         integer("next_attempt_at").nullable().desc(
             "behind: when the publisher service tries again (exponential backoff, never before not_before); null "
             "otherwise."),
         uinteger("attempts").desc("Failed attempts in a row since the copy was last current."),
         integer("behind_since").nullable().desc(
             "When the copy stopped being current (null while current or never published); a day of it raises the "
             "health finding system.storage.opaque_copy_behind."),
         str("history").oneOf({"not_included"}).desc("Version and snapshot history: never sent in this version.")}));

    out.push_back(model("OpaqueCopyPolicy",
        "How long this server keeps a copy it holds once its link ends, and where each part comes from (#554; "
        "mirror::opaque::retention::policyJson).",
        {uinteger("copy").desc("The opaque vault's number here."),
         integer("owner_ask_days").nullable().desc("The days its key owner asks (null: off)."),
         boolean("keep_removed").desc("Kept when its owner asks to remove it (closed, with the retention clock)."),
         integer("own_days").nullable().desc("This server's own retention in days (null: none)."),
         str("at_end").oneOf({"discard", "hold"}).desc("When the retention ends: discard, or hold with no deadline."),
         integer("days").nullable().desc("The retention that applies: the longer of the owner's ask and this "
                                         "server's own; null: none (kept until someone removes it)."),
         object("sources", "", {str("keep_removed").oneOf({"copy", "server", "default"}),
                                str("own_days").oneOf({"copy", "server", "default"}),
                                str("at_end").oneOf({"copy", "server", "default"})})
             .desc("Where each setting comes from: this copy's own, its linked server's, or the default."),
         integer("closed_at").nullable().desc("When the copy closed (the retention's clock starts)."),
         integer("discard_at").nullable().desc("When the sweeper discards it; null while open or held."),
         boolean("held").desc("Closed with no deadline: kept until a claim or an operator removes it.")}));

    out.push_back(model("OpaqueCopyRetention",
        "An opaque copy's retention once its link ends, as one server sees it (#554; "
        "mirror::opaque::retention::linkJson). Key owner (core): the ask and what the holder reported; holder (host): "
        "the owner's ask and this server's policy.",
        {integer("ask_days").nullable().desc("core: the days asked of the holder (null: off)."),
         str("ask_source").nullable().oneOf({"copy", "server", "default"}).desc(
             "core: this copy's own ask, its linked server's, or none."),
         boolean("told").nullable().desc("core: the holder was told the ask in effect."),
         object("holder", "", {boolean("keep_removed"), integer("days").nullable(),
                               str("at_end").nullable().oneOf({"discard", "hold"}), integer("reported_at").nullable()})
             .nullable()
             .desc("core: what the holder last reported it will do once the link ends; null: nothing reported yet (or "
                   "a holder without the feature)."),
         integer("owner_ask_days").nullable().desc("host: the days the key owner asks (null: off)."),
         object("policy", "OpaqueCopyPolicy").nullable().desc("host: this server's policy for the copy; null "
                                                              "without one held here."),
         integer("discard_at").nullable().desc("A copy whose link ended: when the holder discards it (core: as it "
                                               "reported at the end)."),
         boolean("held").desc("A copy whose link ended, kept with no deadline.")}));

    out.push_back(model("OpaqueServerRetention",
        "This server's opaque copy retention settings for one linked server (#554; "
        "ops::opaque_mirrors::toJson(OpaquePeerRetention)). A copy's own setting overrides each.",
        {object("peer", "", {uinteger("id"), str("node_id"), str("name")}),
         integer("ask_days").nullable().desc("As key owner: the days asked of that server for its copies (null: off)."),
         boolean("keep_removed").desc("As holder: keep that server's copies it asks to remove."),
         integer("own_days").nullable().desc("As holder: this server's own retention in days (null: none)."),
         str("at_end").oneOf({"discard", "hold"}).desc("As holder: what happens when a copy's retention ends."),
         integer("set_by").nullable(), integer("set_at").nullable()}));

    out.push_back(model("OpaqueMirrorLink",
        "An offer of a vault as an opaque copy, or the link once accepted, as one server records it (#554; "
        "ops::opaque_mirrors::toJson). Side core on the server that owns the vault's keys, host on the server that "
        "holds it as ciphertext only.",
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
         str("state").oneOf({"offered", "pending", "linked", "ending", "ended", "removed", "declined", "cancelled",
                             "expired", "failed"})
             .desc("ending (core): the copy was ended, the other server not told yet; ended: the copy's link is over "
                   "(on the host: its ciphertext kept here, closed, until removed); removed (host): deleted here."),
         boolean("told").desc("The other server was told this state."),
         str("reason").nullable().desc("A decline's, cancel's or failure's code."), str("detail").nullable(),
         uinteger("attempts"), str("last_error").nullable(), integer("created_at"), integer("updated_at"),
         integer("expires_at").desc("An offer nobody answered expires (7 days)."),
         integer("linked_at").nullable(), integer("finished_at").nullable(),
         boolean("remove_copy").nullable().desc("The owner's choice when it ended the copy."),
         str("copy").nullable().oneOf({"removed", "kept", "missing"}).desc(
             "What became of the copy on the server that holds it (missing: it held no such copy)."),
         str("purge_copy").nullable().oneOf({"remove", "keep"}).desc(
             "core: the vault is being deleted, and this is what its purge does to the copy."),
         object("boundary", "OpaqueCopyBoundary"),
         object("retain", "OpaqueCopyRetention").nullable().desc("#554: how long the copy is kept once its link ends."),
         object("publish", "OpaqueCopyPublish").nullable().desc("core, linked: how publishing goes; null on the host.")}));

    return out;
}

}
