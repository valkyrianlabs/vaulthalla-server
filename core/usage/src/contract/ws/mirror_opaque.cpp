// ws book: mirror.opaque.* and peer.opaque.* (core/src/protocols/ws/handler/OpaqueMirrors.cpp -> ops::opaque_mirrors,
// mirror::opaque; #554 slices B+C and E, .claude/context/opaque-mirror.md). The offer handshake, and the publisher that
// sends an accepted copy the vault's ciphertext and encrypted manifest (mirror.opaque.sync; the bytes on the object
// lane, the instructions here). Shapes: ops::opaque_mirrors::toJson (model OpaqueMirrorLink). The peer.opaque.* payloads are exactly
// the members mirror/opaque/Wire.hpp allows; anything else is refused (invalid).
//
// Auth levels: the management commands are "human" (a signed-in person, or a full-access paired device's session:
// never a scoped device, a relayed one, an agent or a share session; ops answers peer_forbidden, the router and the
// MCP catalog refuse first). "peer": only on a linked server's own Peer session.

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

std::vector<std::string> omRefusals(const std::vector<std::string>& extra = {}) {
    auto out = opsRefusals();
    out.emplace_back("peer_forbidden");
    for (const auto& e : extra) out.push_back(e);
    return out;
}

std::vector<std::string> omWireRefusals() {
    return {"denied", "invalid", "not_found", "conflict", "unauthorized", "peer_revoked"};
}

WsField omLinkRef() {
    return anyOf("link", {"integer", "string"})
        .alternatives({alt({"integer"}).desc("The row's number here."), alt({"string"}).desc("Its link uid.")})
        .gen(gen::ref("mirror.opaque.link", {"id"}))
        .desc("An opaque copy offer or link (vh mirror opaque list).");
}

// What the holder reports it will do with a copy once its link ends (#554 retention; mirror/opaque/Retention.hpp), in
// answers to the key owner, only between servers whose hello names opaque_retention.
std::vector<WsField> omReport(std::vector<WsField> fields) {
    fields.push_back(boolean("keep_removed").opt().desc("The holder keeps the copy when its owner asks to remove it."));
    fields.push_back(uinteger("retain_days").opt().max(36500).desc(
        "The retention in days the holder applies once the link ends (the longer of the owner's ask and its own); "
        "absent: none, the copy is kept until someone removes it."));
    fields.push_back(str("at_end").opt().oneOf({"discard", "hold"}).desc(
        "What happens when that retention ends: discard, or hold (kept with no deadline, waiting for a claim)."));
    return fields;
}

// The members of mirror.opaque.retain and .retain_default.set: what a person changes (absent: left as it is).
std::vector<WsField> omRetainFields() {
    return {anyOf("ask_days", {"integer", "string"})
                .opt()
                .alternatives({alt({"integer"}).desc("Days, 1 to 36500 (0: off)."),
                               alt({"string"}).desc("off, or default (a copy: its linked server's ask).")})
                .gen(gen::oneOf({"30", "off", "default"}))
                .desc("As key owner: the days the server holding the copy is asked to keep it once its link ends."),
            anyOf("keep_removed", {"boolean", "string"})
                .opt()
                .alternatives({alt({"boolean"}).desc("Keep (true) or follow (false) the owner's removal."),
                               alt({"string"}).desc("default (a copy: its linked server's setting; a server: off).")})
                .gen(gen::boolean())
                .desc("As holder: keep a copy its owner asks to remove, closed, with its retention clock."),
            anyOf("days", {"integer", "string"})
                .opt()
                .alternatives({alt({"integer"}).desc("Days, 0 to 36500 (0: a zero-length period)."),
                               alt({"string"}).desc("none (the owner's ask decides), or default.")})
                .gen(gen::oneOf({"30", "none", "default"}))
                .desc("As holder: this server's own retention in days; the longer of it and the owner's ask applies."),
            str("at_end").opt().oneOf({"discard", "hold", "default"}).gen(gen::oneOf({"hold", "default"})).desc(
                "As holder: when the retention ends, discard the copy or hold it with no deadline (the default).")};
}

std::vector<WsField> omGenerated(const std::string& scope, std::vector<WsField> fields) {
    for (auto& f : fields)
        if (!f.generator && f.enum_values.empty()) f = f.gen(gen::ref(scope, {f.name}));
    return fields;
}

}

std::vector<WsCommandUsage> opaqueMirrorCommands() {
    std::vector<WsCommandUsage> out;

    // ---- a person (ops/OpaqueMirrors.hpp)

    out.push_back({
        .command = "mirror.opaque.offer",
        .description = "Offer one of this server's vaults to a linked server as an opaque copy: the other server will "
                       "hold its ciphertext, sizes, hashes, display name and this server's node id and key "
                       "fingerprint, never its keys, names or paths. An accepted offer leaves an empty opaque vault "
                       "there, which this server then publishes to (at once and after every change). Every precondition refuses with its "
                       "own code: opaque_not_key_owner, vault_pending_deletion, vault_unavailable, opaque_already_held, "
                       "legacy_content, opaque_bucket_only_files (a cache vault: its files may exist only in its bucket), "
                       "peer_not_linked, peer_link_down, opaque_not_supported. A super admin there accepts it; nothing "
                       "accepts it on its own. The vault's owner, a super admin, or a holder of "
                       "admin.mirror.offer_opaque with the vault's admin Edit and vault.roles.assign for that server. "
                       "The console asks the keys step-up, bound to the vault (mirror.opaque.offer:<vault>), as "
                       "vault.remote.attach does; a full-access paired device connected directly (Vaulthalla Desktop) "
                       "confirms it with its own session, no approval (the recovery cooldown still applies).",
        .payload = {vaultId(), str("peer").gen(gen::ref("peer", {"id"})).desc("The linked server."),
                    uinteger("retention").opt().min(1).max(1000).gen(gen::intRange(1, 1000)).desc(
                        "The manifest generations the copy is asked to keep; default: vaults.opaque"
                        ".retained_generations in config.yaml.")},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_not_key_owner", "vault_pending_deletion",
                                     "vault_unavailable", "opaque_already_held", "legacy_content", "peer_not_linked",
                                     "peer_link_down", "opaque_not_supported", "opaque_bucket_only_files"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.cancel",
        .description = "On the core: end an opaque copy offer the other server has not accepted yet; it is removed "
                       "there too once told. An accepted copy is refused (opaque_copy_held): end it with "
                       "mirror.opaque.end. The same people as mirror.opaque.offer.",
        .payload = {omLinkRef()},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_copy_held", "opaque_offer_finished"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.get",
        .description = "One vault's opaque copies on the core: every offer and link, newest first. The same people as "
                       "mirror.opaque.offer.",
        .payload = {vaultId()},
        .response = {objectArray("links", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.list",
        .description = "Every opaque copy offer and link on this server, either side, newest first (finished ones "
                       "included). Super admins.",
        .input = "none",
        .response = {objectArray("links", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.pending",
        .description = "Opaque copies linked servers offer this server that wait for a super admin's answer. Super "
                       "admins.",
        .input = "none",
        .response = {objectArray("offers", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.accept",
        .description = "Accept an opaque copy (super admins): checked again (opaque_fingerprint_mismatch, "
                       "opaque_vault_exists, opaque_no_space, peer_not_linked), then an empty opaque vault is created "
                       "here, its key owner the linked server's node id and checked key fingerprint, and the core is "
                       "told; the core then publishes to it (at once and after every change).",
        .payload = {omLinkRef()},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_offer_not_pending", "opaque_fingerprint_mismatch", "opaque_vault_exists",
                                     "opaque_no_space", "peer_not_linked"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.decline",
        .description = "Decline an opaque copy (super admins); the core is told.",
        .payload = {omLinkRef()},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_offer_not_pending"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.sync",
        .description = "Sync now, on the core: the vault's opaque manifest chain takes a new generation when the vault "
                       "changed, then the accepted copy gets every generation it lacks, oldest first, each after the "
                       "objects it names (the vault's VHF1 files as they are at rest, manifest segments, KEV1 recovery "
                       "envelopes); retention reaches it and objects no generation it keeps names are deleted there. "
                       "Only ids, sizes, hashes, numbers and ciphertext cross. What happened is the row's `publish` "
                       "(current, behind with a retried reason and next_attempt_at, failed with a reason that needs a "
                       "person): a host or link that is down is a state, not an error. The publisher service does the "
                       "same after every change; this runs it now (after a publish of the copy already under way, "
                       "never beside it), skips its backoff and retries a failed copy. It runs in the background: the "
                       "answer is the row with publish.state publishing; mirror.opaque.get shows how it ended. No "
                       "version or snapshot history is sent. The same people as mirror.opaque.offer.",
        .payload = {omLinkRef()},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_not_linked"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.end",
        .description = "On the core: end an accepted opaque copy, whatever its publish state (a copy that rolled back "
                       "or diverged included) and whether or not its vault still exists. remove_copy is required: true, "
                       "the other server deletes the copy; false, it keeps the ciphertext, closed (nothing reads or "
                       "writes it), until its operator removes it. Publishing stops at once; the row is ending until "
                       "the other server is told (retried while it is unreachable), then ended with what became of the "
                       "copy (copy: removed, kept, or missing when it held none). Repeating it with the same choice "
                       "answers the row; another choice is refused (opaque_copy_ending, opaque_copy_ended); an offer "
                       "not accepted is refused opaque_offer_open (cancel it). The same people as mirror.opaque.offer "
                       "(super admins once the vault is gone). remove_copy asks the data-destroy step-up in the "
                       "console, bound to the link (mirror.opaque.end:<link>); a full-access paired device connected "
                       "directly confirms it with its own session, no approval.",
        .payload = {omLinkRef(), boolean("remove_copy").gen(gen::boolean()).desc("Delete the copy on the server that holds it (true) or "
                                                             "leave it there, closed (false).")},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_offer_open", "opaque_offer_finished", "opaque_copy_ending",
                                     "opaque_copy_ended"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.remove",
        .description = "On the server that holds an opaque copy: delete it and everything of it (objects, manifest "
                       "generations, staged objects), whatever its state: linked, ended and kept, or left behind by an "
                       "unlink. The key owner is told (peer.opaque.removed) when it still publishes to it; nobody's "
                       "consent is waited for. Repeating it answers the removed row. Refused for an offer not accepted "
                       "(opaque_offer_open: decline it), a row that holds no copy (opaque_copy_not_held) and while the "
                       "copy is being dumped (opaque_vault_busy). Super admins; the console asks the data-destroy "
                       "step-up, bound to the link (mirror.opaque.remove:<link>); a full-access paired device "
                       "connected directly confirms it with its own session, no approval.",
        .payload = {omLinkRef()},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_offer_open", "opaque_copy_not_held", "opaque_vault_busy"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.orphans",
        .description = "#554: the orphaned opaque copies a linked server holds (copies whose link ended: their key owner "
                       "ended them keeping the copy, or the servers were unlinked), as that server shows them to this "
                       "one: only when it lets this server share vaults with it (its accept-all setting for this "
                       "server; opaque_orphans_not_shared otherwise). Each is its number there, display name, size, "
                       "object and manifest generation counts, the former key owner's node id, claimable (it holds "
                       "a claim verifier: vault.recover with opaque_orphan restores it here) and kit_claimable (it "
                       "holds claim envelopes too, so a recovery kit alone can claim it; absent from a server without "
                       "kit claims). Nothing else of a copy, "
                       "and none of its ciphertext. Super admins, a person.",
        .payload = {str("peer").gen(gen::ref("peer", {"id"})).desc("The linked server (id, node id, key or name).")},
        .response = {objectArray("orphans", "", {uinteger("copy"), str("display_name"), uinteger("size_bytes"), uinteger("objects"),
                                         uinteger("generations"), str("owner_node_id"), boolean("claimable"),
                                         boolean("kit_claimable").opt(), str("holder_key_fingerprint").opt(),
                                         integer("discard_at").nullable().desc(
                                             "When that server discards it at the end of its retention (epoch "
                                             "seconds); null: held with no deadline, or a server that does not "
                                             "say.")})},
        .refusal_codes = omRefusals({"peer_not_linked", "peer_link_down", "opaque_not_supported", "host_unreachable",
                                     "opaque_orphans_not_shared"}),
        .client_timeout = kDefaultTimeout,
    });

    // How long a copy whose link has ended is kept (#554; mirror/opaque/Retention.hpp).
    out.push_back({
        .command = "mirror.opaque.retain",
        .description = "#554: how long one opaque copy is kept once its link ends. On the key owner's row only "
                       "ask_days (the days the server holding it is asked to keep it; default: that server's ask from "
                       "mirror.opaque.retain_default.set; told to it by the offer service). On the holding server's "
                       "row only its own policy for the copy, each overriding the linked server's: keep_removed (keep it "
                       "when its owner asks to remove it), days (its own retention; the longer of it and the owner's "
                       "ask applies, counted from when the copy closes) and at_end (discard, or hold with no "
                       "deadline). With nothing set nothing changes: removals are followed and a kept copy stays until "
                       "someone removes it. Answers the row, whose retain shows the ask and what the holder reported "
                       "(key owner) or the policy and discard date (holder). Super admins, a person; turning at_end to "
                       "discard asks the data-destroy step-up in the console, bound to the link "
                       "(mirror.opaque.retain:<link>).",
        .payload = [] {
            auto f = omRetainFields();
            f.insert(f.begin(), omLinkRef());
            return f;
        }(),
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_copy_not_held"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.retain_default",
        .description = "#554: this server's opaque copy retention settings for one linked server: what it asks that "
                       "server to keep its copies for (ask_days) and, for the copies it holds for that server, whether "
                       "it keeps those that server asks to remove (keep_removed), its own retention (own_days) and what "
                       "happens at its end (at_end). Defaults when nothing was set: no ask, removals followed, no own "
                       "retention, hold. Super admins, a person.",
        .payload = {str("peer").gen(gen::ref("peer", {"id"})).desc("The linked server (id, node id, key or name).")},
        .response = {object("settings", "OpaqueServerRetention")},
        .refusal_codes = omRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.retain_default.set",
        .description = "#554: change this server's opaque copy retention settings for one linked server (the default "
                       "for each copy, which a copy's own setting overrides: mirror.opaque.retain); absent members are "
                       "left as they are, default restores one. The ask reaches that server's copies at the offer "
                       "service's next pass. Audited opaque.retention.server. Super admins, a person; turning at_end to "
                       "discard asks the data-destroy step-up in the console, bound to the linked server "
                       "(mirror.opaque.retain_default:<peer id>).",
        .payload = [] {
            auto f = omRetainFields();
            f.insert(f.begin(), str("peer").gen(gen::ref("peer", {"id"})).desc("The linked server."));
            return f;
        }(),
        .response = {object("settings", "OpaqueServerRetention")},
        .refusal_codes = omRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- a linked server's session (mirror/opaque/Wire.hpp's allowlist)

    out.push_back({
        .command = "peer.opaque.offer",
        .description = "The core offers a vault as an opaque copy: the link's id, the vault's uid, its display name, "
                       "size, the manifest generations to keep, the SHA-256 of the core's attestation key and the "
                       "boundary (opaque.v1: ciphertext, sizes, hashes, display name, owner node id and key "
                       "fingerprint; never keys, names or paths). The receiver takes the owner's node id from the "
                       "link's peer row, checks the fingerprint against the keys it pinned for that server, stores "
                       "the offer (pending, or declined at once with a reason; never accepted on its own) and "
                       "answers its state. The decision follows as peer.opaque.answer.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.offer",
                               {str("link_uid"), str("vault_uid"), str("display_name"), uinteger("size_bytes"),
                                uinteger("retention").min(1).max(1000), str("key_fingerprint"), str("boundary"),
                                uinteger("retain_days").opt().max(36500).desc(
                                    "The days the owner asks the receiver to keep the copy once its link ends (0: "
                                    "off); only to a server whose hello names opaque_retention.")}),
        .response = {str("link_uid"), str("state").oneOf({"pending", "linked", "declined", "cancelled", "expired",
                                                          "failed"})},
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.opaque.answer",
        .description = "The host's decision on an opaque copy offer: accepted (the empty opaque vault exists there) or "
                       "declined with a reason code. Answers the core's state of the offer.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.answer", {str("link_uid"), str("decision").oneOf({"accepted", "declined"}),
                                                      str("reason").opt()}),
        .response = {str("state")},
        .refusal_codes = [] {
            // The core cancelled the offer as it was accepted: the host removes the empty copy it just created.
            auto r = omWireRefusals();
            r.emplace_back("opaque_offer_withdrawn");
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.opaque.cancel",
        .description = "Either server ends an opaque copy offer before it was accepted (cancelled, or expired: reason "
                       "offer_expired); the other removes its pending row. An accepted copy is left as it is "
                       "(cancelled false).",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.cancel", {str("link_uid"), str("vault_uid"), str("reason").opt()}),
        .response = {boolean("cancelled"), str("state").opt()},
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // The publisher's instructions (#554 slice E; mirror/opaque/Hosted.hpp), for the opaque vault of `vault_uid`, owned
    // by the calling server (its peer row's node id and a pinned key's fingerprint) or not_found.
    const auto objectList = objectArray("objects", "", {str("id"), uinteger("seq"), uinteger("size"), str("hash"),
                                                        uinteger("generation").opt()})
                                .desc("Ids base32, hashes BLAKE2b-256 hex; generation once a generation introduced it.");
    out.push_back({
        .command = "peer.opaque.objects",
        .description = "The core lists what its opaque copy holds, by sequence number then id, at most 1000 a page "
                       "(after_seq with after_id: the page after that one). next_seq and next_id when there is more.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.objects", {str("vault_uid"), uinteger("after_seq").opt(),
                                                       str("after_id").opt(), uinteger("limit").opt().min(1).max(1000)}),
        .response = {objectList, uinteger("next_seq").opt(), str("next_id").opt()},
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.generations",
        .description = "The core lists the manifest generations its opaque copy retains, oldest first (the last is the "
                       "head), with the retention the owner stated and the one in effect there; to its key owner, when "
                       "both hellos name opaque_retention, what the holder will do with the copy once its link ends.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.generations", {str("vault_uid")}),
        .response = omReport({objectArray("generations", "", {uinteger("generation"), str("hash"), uinteger("size"),
                                                              str("parent_hash").opt()}),
                              uinteger("retention"), uinteger("effective")}),
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.delete",
        .description = "The core deletes objects of its opaque copy by id (1 to 1000), only ones no generation the copy "
                       "retains names; answers how many went and how many were not held.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.delete",
                               {str("vault_uid"), strArray("ids").desc("Object ids, base32 (1 to 1000).")}),
        .response = {uinteger("deleted"), uinteger("unknown")},
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.retention",
        .description = "The core states how many manifest generations its opaque copy keeps (1 to 1000); the copy keeps "
                       "the smaller of that and its own ceiling, prunes at once, and answers both. opaque_vault_busy "
                       "while it is being dumped. retain_days (#554, to a server whose hello names opaque_retention): "
                       "the days the owner asks the holder to keep the copy once its link ends (0: off), recorded on "
                       "the copy; the answer then reports what the holder will do. At least one of the two.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.retention", {str("vault_uid"), uinteger("retention").opt().min(1).max(1000),
                                                         uinteger("retain_days").opt().max(36500)}),
        .response = omReport({uinteger("retention"), uinteger("effective")}),
        .refusal_codes = [] {
            auto r = omWireRefusals();
            r.emplace_back("opaque_vault_busy");
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    // Ending a copy (#554 slice G1; mirror/opaque/Teardown.hpp).
    out.push_back({
        .command = "peer.opaque.end",
        .description = "The key owner ends its opaque copy: remove_copy true deletes it here (objects, generations, "
                       "staged objects, rows), false keeps the ciphertext, closed (no instruction, no object lane read, "
                       "for anyone). Either way the link is over here. Answers the row's state and what became of the "
                       "copy (removed, kept; missing for a row that holds none); repeated, the settled state. not_found "
                       "when no such copy is held here for the caller (the core takes that as missing). "
                       "opaque_vault_busy while it is being dumped. With opaque_retention in both hellos (#554): "
                       "retain_days is the owner's ask as it stands; a removal is kept instead when this server keeps "
                       "that server's removed copies; and the answer reports what this server does with a kept copy "
                       "(its discard date, or held).",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.end", {str("link_uid"), str("vault_uid"), boolean("remove_copy"),
                                                   uinteger("retain_days").opt().max(36500)}),
        .response = [] {
            auto f = omReport({str("state"), str("copy").oneOf({"removed", "kept", "missing"})});
            f.push_back(uinteger("discard_at").opt().desc(
                "A kept copy's end of retention, when the holder discards it (epoch seconds); absent with the report: "
                "held with no deadline."));
            return f;
        }(),
        .refusal_codes = [] {
            auto r = omWireRefusals();
            r.emplace_back("opaque_vault_busy");
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.removed",
        .description = "The server that held an opaque copy tells its key owner its operator removed it: the owner's "
                       "row ends (host_removed), nothing is published to it any more, and a health finding says so. "
                       "Answers the row's state.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.removed", {str("link_uid"), str("vault_uid")}),
        .response = {str("state")},
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // Claiming an orphaned copy over the link (#554; mirror/opaque/Orphans.hpp, ClaimToken.hpp).
    out.push_back({
        .command = "peer.opaque.verifier",
        .description = "The key owner sends its opaque copy's claim verifier: SHA-256 of the claim token derived from "
                       "the vault's current key version and bound to this server (HKDF-SHA-256, label "
                       "vh.opaque.claim.v1, with holder_key_fingerprint: the fingerprint of this server's attestation "
                       "key as the key owner pinned it). Sent before the copy's first generation, again after a key "
                       "rotation and when that pinned key changes; recorded, never logged or shown. Refused "
                       "opaque_claim_key_stale when holder_key_fingerprint is not of this server's current attestation "
                       "key (the owner's pin is stale): the verifier and envelopes held so far are dropped. To a server "
                       "whose hello names opaque_claim_kit, with envelopes: the token wrapped to each of the vault's "
                       "recovery recipients (KEV1, purpose 3, label vh.kev1.claim, the same fingerprint authenticated; "
                       "at most 16, 150 bytes each, hex), replacing the ones held, so a recovery kit alone can claim the "
                       "copy. Answers recorded.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.verifier",
                               {str("vault_uid"), str("verifier"), str("holder_key_fingerprint"),
                                strArray("envelopes").opt().desc("Claim envelopes, 300 lower-case hex digits each.")}),
        .response = {str("state").oneOf({"recorded"})},
        .refusal_codes = [] {
            auto r = omWireRefusals();
            r.emplace_back("opaque_claim_key_stale");
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.orphans",
        .description = "A linked server asks which orphaned opaque copies this server holds (closed, link ended, not "
                       "being claimed). Answered only when this server lets it share vaults with it (accept_vaults); "
                       "opaque_orphans_not_shared otherwise. Facts only: number, display name, sizes, counts, the "
                       "former key owner's node id, whether a claim can be verified and, when it can, the fingerprint "
                       "of this server's attestation key the claim's proof is bound to.",
        .auth = "peer",
        .payload = {},
        .response = {objectArray("orphans", "", {uinteger("copy"), str("display_name"), uinteger("size_bytes"), uinteger("objects"),
                                         uinteger("generations"), str("owner_node_id"), boolean("claimable"),
                                         boolean("kit_claimable").opt(), str("holder_key_fingerprint").opt(),
                                         uinteger("discard_at").opt()})},
        .refusal_codes = [] {
            auto r = omWireRefusals();
            r.emplace_back("opaque_orphans_not_shared");
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.claim",
        .description = "A linked server that may see this server's orphans claims one: 1 to 16 claim tokens (one per "
                       "key version it holds), compared in constant time with the copy's verifier as one attempt. "
                       "Wrong attempts are limited per copy and per server, then refused for a cool-down "
                       "(opaque_claim_cooling_down); a copy with no verifier is opaque_claim_unverifiable; another "
                       "claim under way opaque_copy_being_claimed. A match answers the claim's uid, the copy's vault "
                       "uid and how long the claim stays open unused; the copy's generations and objects are then "
                       "served to that server, read-only (peer.opaque.objects, .generations, the object lane's GET). "
                       "Audited with ids only.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.claim",
                               {uinteger("copy"), strArray("tokens").desc("Claim tokens, 64 lower-case hex digits.")}),
        .response = {str("claim"), str("vault_uid"), uinteger("idle_seconds")},
        .refusal_codes = [] {
            auto r = omWireRefusals();
            for (const auto* c : {"opaque_orphans_not_shared", "opaque_claim_refused", "opaque_claim_cooling_down",
                                  "opaque_claim_unverifiable", "opaque_copy_being_claimed"})
                r.emplace_back(c);
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.claim.end",
        .description = "The claimant ends its claim (its restore finished or failed): nothing more of the copy is "
                       "served to it. ended, or unknown for a claim that is not this server's or expired already.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.claim.end", {str("claim")}),
        .response = {str("state").oneOf({"ended", "unknown"})},
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.claim.envelopes",
        .description = "A linked server that may see this server's orphans asks for one's claim envelopes: the claim "
                       "token its key owner wrapped to the vault's recovery recipients (KEV1, purpose 3), which only "
                       "the holder of a recipient's recovery kit can open. The one thing released before a proof: at "
                       "most 16, 150 bytes each (hex), empty when the copy holds none; audited with ids and a count. "
                       "The same not_found as a claim for a number that is no orphan here; another claim under way "
                       "opaque_copy_being_claimed.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.claim.envelopes", {uinteger("copy")}),
        .response = {strArray("envelopes").desc("Claim envelopes, 300 lower-case hex digits each.")},
        .refusal_codes = [] {
            auto r = omWireRefusals();
            for (const auto* c : {"opaque_orphans_not_shared", "opaque_copy_being_claimed"}) r.emplace_back(c);
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.rebind",
        .description = "The claimant of an orphan, having restored the vault, keeps the copy as its own opaque copy: in "
                       "the same claim it presents the claim tokens again with a fresh link uid, its attestation key "
                       "fingerprint and the retention it asks for. This server checks the claim (live, the caller's), "
                       "the tokens against the verifier (budgeted as a claim), the fingerprint against the caller's "
                       "pinned keys and that the link uid was never answered unknown, then in one transaction pins the "
                       "caller as the copy's key owner, opens the copy, settles the old link's ended row removed "
                       "(reason rebound) and links the new one; the claim ends. Answers the row's state (linked) and "
                       "the copy's head generation; asked again with the same uid, the same answer.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.rebind",
                               {str("claim"), str("link_uid"),
                                strArray("tokens").desc("Claim tokens, 64 lower-case hex digits."),
                                str("key_fingerprint"), uinteger("retention").min(1).max(1000)}),
        .response = {str("state"), uinteger("generation")},
        .refusal_codes = [] {
            auto r = omWireRefusals();
            for (const auto* c : {"opaque_orphans_not_shared", "opaque_claim_ended", "opaque_claim_refused",
                                  "opaque_claim_cooling_down", "opaque_rebind_abandoned", "opaque_fingerprint_mismatch",
                                  "opaque_copy_in_use"})
                r.emplace_back(c);
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "peer.opaque.rebind.state",
        .description = "The claimant asks what became of a re-bind whose answer it did not get: the state of this "
                       "server's row for that link uid and caller (linked, or what it became since), or unknown, after "
                       "which this server never takes a re-bind with that uid.",
        .auth = "peer",
        .payload = omGenerated("peer.opaque.rebind.state", {str("link_uid")}),
        .response = {str("state")},
        .refusal_codes = omWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
