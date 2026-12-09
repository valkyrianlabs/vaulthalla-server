// ws book: mirror.opaque.* and peer.opaque.* (core/src/protocols/ws/handler/OpaqueMirrors.cpp -> ops::opaque_mirrors,
// mirror::opaque; #554 slice B+C, .claude/context/opaque-mirror.md). The offer handshake only: no data flows to an
// opaque copy yet. Shapes: ops::opaque_mirrors::toJson (model OpaqueMirrorLink). The peer.opaque.* payloads are exactly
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
                       "fingerprint, never its keys, names or paths. No data flows yet: an accepted offer leaves an "
                       "empty opaque vault there. Every precondition refuses with its own code: opaque_not_key_owner, "
                       "vault_pending_deletion, vault_unavailable, opaque_already_held, legacy_content, "
                       "peer_not_linked, peer_link_down, opaque_not_supported. A super admin there accepts it; nothing "
                       "accepts it on its own. The vault's owner, a super admin, or a holder of "
                       "admin.mirror.offer_opaque with the vault's admin Edit and vault.roles.assign for that server. "
                       "The console asks the keys step-up, bound to the vault (mirror.opaque.offer:<vault>), as "
                       "vault.remote.attach does.",
        .payload = {vaultId(), str("peer").gen(gen::ref("peer", {"id"})).desc("The linked server."),
                    uinteger("retention").opt().min(1).max(1000).gen(gen::intRange(1, 1000)).desc(
                        "The manifest generations the copy is asked to keep; default: vaults.opaque"
                        ".retained_generations in config.yaml.")},
        .response = {object("link", "OpaqueMirrorLink")},
        .refusal_codes = omRefusals({"opaque_not_key_owner", "vault_pending_deletion",
                                     "vault_unavailable", "opaque_already_held", "legacy_content", "peer_not_linked",
                                     "peer_link_down", "opaque_not_supported"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "mirror.opaque.cancel",
        .description = "On the core: end an opaque copy offer the other server has not accepted yet; it is removed "
                       "there too once told. An accepted copy is refused (opaque_copy_held): removing one is not "
                       "available yet. The same people as mirror.opaque.offer.",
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
                       "told. No data flows to it yet.",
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
                                uinteger("retention").min(1).max(1000), str("key_fingerprint"), str("boundary")}),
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
        .refusal_codes = omWireRefusals(),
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

    return out;
}

}
