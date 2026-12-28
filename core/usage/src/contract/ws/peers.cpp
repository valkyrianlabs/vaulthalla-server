// ws book: peer.* (core/src/protocols/ws/handler/Peers.cpp; design/peers/link.md). Linked servers.
//
// Auth levels: the management commands are "human" (a signed-in super admin, or a full-access paired device's session:
// never a scoped device, a relayed one, an agent or a share session; ops answers peer_forbidden, the router and the
// MCP catalog refuse first). "peer_pairing": the dialling server, on a pairing-only connection of the device listener
// (its key is no live device's or linked server's). "peer": only on a linked server's own Peer session, which runs
// nothing else but meta.hello and meta.contract.get.

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

WsField pcTrust() {
    return str("trust").oneOf({"api", "full", "upgrade"}).opt()
        .desc("api for read-only prices, full for normal pairing (legacy default), upgrade for a pinned API link.");
}

WsField pcHex64(std::string name) { return str(std::move(name)).desc("64 lowercase hex digits (a SHA-256 value)."); }

std::vector<std::string> pcPeerRefusals() {
    auto out = opsRefusals();
    out.emplace_back("peer_forbidden");
    return out;
}

std::vector<std::string> pcWireRefusals() { return {"denied", "invalid", "not_found", "conflict", "unauthorized"}; }

WsField pcWindowObject() {
    return object("window", "", {uinteger("owner_id"), uinteger("opened_at"), uinteger("expires_at")})
        .desc("The window (node-wide, shared with device pairing): its owner and Unix times.");
}

std::vector<WsField> pcEndpointFields() {
    return {str("host").desc("Host name or IP literal (IPv6 unbracketed)."), uinteger("port").max(65535),
            str("kind").oneOf({"loopback", "lan", "vpn", "wan", "passthrough", "manual"})};
}

std::vector<WsField> pcCardFields() {
    return {str("node_id").desc("The server's node id (1-64 printable ASCII)."),
            str("name").desc("1-64 characters."),
            strArray("attest_public_keys").desc("Its Ed25519 key-attestation public keys, current and retired (32 "
                                                "bytes each, standard base64); at most 64."),
            str("wrap_public_key").desc("Its X25519 peer wrap key (32 bytes, standard base64)."),
            uinteger("peer_protocol").min(1).max(65535), str("product_version").desc("At most 64 printable ASCII.")};
}

WsField pcCardObject(std::string name) {
    return object(std::move(name), "", pcCardFields())
        .desc("A peer card (design/peers/link.md): bound into the pairing code, field by field.");
}

std::vector<WsField> pcHealthFields() {
    return {strArray("introductions").opt().desc("Short-lived device addresses suggested via this peer."),
            objectArray("price_offers", "", {pcHex64("publisher_id"), uinteger("hops").min(1).max(16),
                                               boolean("paired")}).opt().desc("Current price routes and active price-key bindings."),
            boolean("connected").desc("Only after peer.hello answered, and only until the socket ends."),
            integer("since").nullable(), str("dialed_by").oneOf({"this_server", "peer"}).nullable(),
            str("address").nullable(), integer("rtt_ms").nullable().desc("The last peer.ping's round trip."),
            integer("peer_protocol").nullable(), str("peer_version").nullable(),
            boolean("protocol_compatible").nullable().desc("false: another major peer protocol (upgrade one)."),
            strArray("features").nullable().desc("What the peer's peer.hello said it can do (opaque_copy ...); null "
                                                 "while not connected."),
            str("tls_group").nullable().desc("The key exchange group the connection's TLS handshake negotiated "
                                             "(X25519MLKEM768 where both servers' OpenSSL offers it, else a classical "
                                             "one such as x25519)."),
            str("last_error").nullable(), integer("last_error_at").nullable(), integer("next_attempt_at").nullable()};
}

std::vector<WsField> pcProxyFields() {
    return {boolean("serve").nullable().desc("This server hands out that one's links. null: nobody here has answered yet."),
            boolean("allow").nullable().desc("That server may hand out this one's links. null: nobody here has answered yet."),
            boolean("peer_serves").nullable().desc("What that server last said about the second: it hands them out."),
            boolean("peer_allows").nullable().desc("What it last said about the first: this server may."),
            strArray("addresses").desc("Its public addresses, while it hands out this server's links."),
            strArray("asks", {"serve", "allow"}).desc("Which of this server's two it waits for an answer to: it has said yes and nobody here "
                                                      "has said anything. Answered with peer.proxy.set, true or false."),
            uinteger("speed").nullable().desc("How fast this server sends through that one: bytes a second, for everything together. null: no limit.")};
}

// How much went through, of a server or of one link.
void pcVolume(std::vector<WsField>& fields) {
    fields.push_back(uinteger("period_bytes").desc("To and from visitors, in the last `period`."));
    fields.push_back(uinteger("month_bytes").desc("In the last 30 days."));
}

std::vector<WsField> pcProxyLinkFields() {
    std::vector<WsField> f{str("id").desc("The other server's."), str("kind").oneOf({"download", "upload", "access", "package"}),
                           str("name").nullable().desc("What it is called there, asked just now and not kept here. null: it has none, or that server doesn't answer."),
                           str("address").nullable().desc("The address it was given. null: this server's first."), integer("expires_at").nullable(),
                           integer("used_at").nullable().desc("When something was last downloaded or uploaded with it."),
                           uinteger("running").desc("Downloads and uploads under way."),
                           integer("stopped_at").nullable().desc("An admin of this server has ended it here."), str("stopped_by").nullable()};
    pcVolume(f);
    return f;
}

std::vector<WsField> pcProxyServerFields() {
    std::vector<WsField> f{integer("peer").nullable().desc("null: it isn't linked any more, and links of it are still ended here."), str("node_id"),
                           str("name"), boolean("connected"), boolean("serving").desc("This server hands out its links."),
                           boolean("answered").desc("links is what it says it has given out. false: what this server remembers of those that came by."),
                           uinteger("running"), objectArray("links", "", pcProxyLinkFields())};
    pcVolume(f);
    return f;
}

// `proxy` of approving or starting a link.
WsField pcProxyChoice() {
    return object("proxy", "", {boolean("serve").opt().nullable(), boolean("allow").opt().nullable()})
        .opt()
        .nullable()
        .desc("Proxy Mirror from the start, as peer.proxy.set. Not with trust api.");
}

std::vector<WsField> pcPeerFields(const bool withHealth) {
    std::vector<WsField> f{uinteger("id"), str("node_id"), str("name"), pcHex64("spki_sha256").desc("The pin."),
                           pcHex64("next_spki_sha256").nullable().desc("A key it announced and isn't using yet."),
                           strArray("attest_public_keys"), str("wrap_public_key"),
                           objectArray("endpoints", "", pcEndpointFields()).desc("Last good first."),
                           boolean("api_only").opt(), str("introduction_address").opt().nullable(),
                           uinteger("price_pair_permissions").max(7).opt(), uinteger("price_pair_radius").max(16).opt(),
                           object("proxy_mirror", "", pcProxyFields()).opt().desc(
                               "Proxy Mirror: which of the two hands out the other's links and gifts at its public address. Each "
                               "direction takes a yes from an admin of both."),
                           str("sharing").oneOf({"identities", "full"}), integer("approved_by").nullable(),
                           str("compared_by").oneOf({"person", "desktop", "price_policy"}), uinteger("peer_protocol"),
                           str("product_version"), uinteger("linked_at"), integer("last_seen_at").nullable(),
                           integer("revoked_at").nullable(), boolean("revoked")};
    if (withHealth) f.push_back(object("health", "", pcHealthFields()));
    return f;
}

WsField pcPeerObject(const bool withHealth) { return object("peer", "", pcPeerFields(withHealth)); }

WsField pcLinkObject() {
    return object("link", "",
                  {str("link_id"), pcTrust(),
                   str("state").oneOf({"connecting", "awaiting_approval", "linked", "denied", "expired", "failed",
                                       "cancelled"}),
                   str("code").nullable().desc("Six digits, once both nonces are known: what this side shows."),
                   object("peer", "", {str("node_id"), str("name"), str("product_version"), pcHex64("spki_sha256")})
                       .nullable(),
                   integer("peer_id").nullable().desc("linked: the row written here."), str("expect_spki").nullable(),
                   str("address").nullable(), str("error").nullable(), uinteger("created_at"), uinteger("updated_at")})
        .desc("One peer.link.start attempt (kept 15 minutes after it ends).");
}

WsField pcPeerRef() {
    return str("peer").gen(gen::ref("peer", {"id"})).desc(
        "Its row id, node id, name, key (64 hex) or 8+ hex digits of its key.");
}

WsField pcRequestIdField() {
    return str("request_id").gen(gen::ref("peer.pairing_request", {"request_id"})).desc("From peer.pair.request.");
}

std::vector<WsField> pcHelloFields() {
    return {str("node_id"), str("name"), uinteger("peer_protocol").min(1).max(65535), str("product_version"),
            strArray("features").opt().desc("What the sender can do beyond peer protocol 1 (at most 32 names of "
                                            "[a-z0-9_.]; unknown ones are ignored): opaque_copy, it holds a vault as an "
                                            "opaque copy (peer.opaque.*). service_discovery adds offers to peer.ping. "
                                            "price_artifact enables catalog reads. price_standby coordinates direct scrapers.")};
}

}

std::vector<WsCommandUsage> peerCommands() {
    std::vector<WsCommandUsage> out;

    // ---- the window's side (B)

    out.push_back({
        .command = "peer.pairing.open",
        .description = "Open (or extend) a 10-minute window for linking another server; one window per node, shared "
                       "with device pairing (conflict while another is open). Answers what the other side needs: this "
                       "server's node id, name, key (its expect_spki on the brokered path) and endpoints. Creates the "
                       "peer wrap key on first use.",
        .input = "none",
        .response = {pcWindowObject(), uinteger("server_time"), str("node_id"), str("name"), pcHex64("spki_sha256"),
                     object("endpoints", "",
                            {uinteger("port").max(65535), boolean("remote"), boolean("listening"),
                             uinteger("generated_at"), objectArray("candidates", "", pcEndpointFields())})},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.pairing.close",
        .description = "Close the caller's window for linking a server; its requests expire.",
        .input = "none",
        .response = {boolean("closed")},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.pairing.pending",
        .description = "The caller's window and its confirmed link requests, each with three code_choices (random "
                       "order; one is the code the dialling server shows).",
        .input = "none",
        .response = {pcWindowObject().nullable(),
                     objectArray("requests", "",
                                 {str("request_id"), str("node_id"), str("name"), str("product_version"),
                                  uinteger("peer_protocol"), pcHex64("spki_sha256"), str("source_ip"),
                                  pcTrust(), strArray("code_choices"), uinteger("created_at"), uinteger("expires_at")}),
                     uinteger("server_time")},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.pairing.approve",
        .description = "Approve a link request with the code the dialling server shows (number matching); any other "
                       "code denies it. expect_spki (the brokered path: Desktop's pin for the dialling server) also "
                       "requires the requesting key to be that one, or the request is denied. Writes the peer row and "
                       "closes the window. A device.trust step-up in the console; none on a full-access device's "
                       "session or `vh`.",
        .payload = {pcRequestIdField(), str("code").gen(gen::ref("peer.pairing_request", {"code"})).desc("Six digits."),
                    pcHex64("expect_spki").opt().nullable(), pcTrust(), pcProxyChoice()},
        .response = {pcPeerObject(false)},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.pairing.deny",
        .description = "Decline a link request.",
        .payload = {pcRequestIdField()},
        .response = {boolean("denied")},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- the dialling side (A)

    out.push_back({
        .command = "peer.link.start",
        .description = "Dial another server whose window is open (endpoints: what its peer.pairing.open answered, or "
                       "an address) and ask to link. With expect_spki only that key completes the TLS handshake; "
                       "without it the key is trusted on first use, guarded by the code. Answers at once "
                       "(connecting); peer.link.status shows the code to compare, then the outcome. A device.trust "
                       "step-up in the console; none on a full-access device's session or `vh`.",
        .payload = {objectArray("endpoints", "", {str("host"), uinteger("port").max(65535),
                                                  str("kind").opt().nullable()})
                        .gen(gen::ref("peer.endpoint", {"endpoints"}))
                        .desc("1-32 of {host, port}, tried in order."),
                    pcHex64("expect_spki").opt().nullable(), pcTrust(), pcProxyChoice()},
        .response = {pcLinkObject()},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.link.status",
        .description = "How a peer.link.start attempt stands: connecting, awaiting_approval (with the code), linked, "
                       "denied, expired, failed (with the error) or cancelled. Ask again in 1-2 s while it runs.",
        .payload = {str("link_id").gen(gen::ref("peer.link", {"link_id"}))},
        .response = {pcLinkObject()},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.link.cancel",
        .description = "Stop a peer.link.start attempt that has not finished.",
        .payload = {str("link_id").gen(gen::ref("peer.link", {"link_id"}))},
        .response = {pcLinkObject()},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- linked servers

    out.push_back({
        .command = "peer.list",
        .description = "The linked servers with each link's health (connected, since, who dialled, round trip, the "
                       "peer's version); all: unlinked ones too.",
        .payload = {boolean("all").opt().gen(gen::boolean())},
        .response = {objectArray("peers", "", pcPeerFields(true))},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.get",
        .description = "One linked server with its link's health.",
        .payload = {pcPeerRef()},
        .response = {pcPeerObject(true)},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.introduction.set",
        .description = "Set this peer's price introductions and device permissions. Empty address withdraws address sharing. "
                       "Automatic permissions are opt-in and subject to the node's price pairing limit.",
        .payload = {pcPeerRef(), str("address").gen(gen::constant("prices.example.org:36972")),
                    uinteger("price_pair_permissions").max(7).opt().desc("Request 1, accept 2, relay 4. Omitted clears all."),
                    uinteger("price_pair_radius").max(16).opt().desc("Maximum automatic introduction distance via this peer. Defaults to 3.")},
        .response = {pcPeerObject(false)},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.proxy.set",
        .description = "Proxy Mirror: whether one of two linked servers hands out the other's share links and gifts at its public address. "
                       "One has the files, the other passes them on and stores nothing. true asks the other server when nobody there has "
                       "agreed, and answers it when it asked; false declines, and ends what runs that way. Absent or null: left alone. "
                       "Not for an API-only link. When another server asks, super admins who are signed in get the unsolicited frame "
                       "{\"command\": \"peer.proxy.asked\", \"data\": {\"peer\": id, \"name\": string, \"asks\": [\"serve\", \"allow\"]}} (no "
                       "requestId).",
        .payload = {pcPeerRef(),
                    boolean("serve").opt().nullable().desc("This server hands out that one's links, at its own public addresses "
                                                           "(sharing.public_urls; without one: proxy_no_address)."),
                    boolean("allow").opt().nullable().desc("That server may hand out this one's links, where whoever shares picks it. "
                                                           "Whoever controls it could read what passes."),
                    uinteger("speed").opt().nullable().desc("How fast this server sends through that one: bytes a second, for everything "
                                                            "together, from the next bytes on. At least 16000; 0: no limit.")},
        .response = {pcPeerObject(false)},
        .refusal_codes = [] {
            auto codes = pcPeerRefusals();
            codes.emplace_back("proxy_no_address");
            return codes;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.proxy.list",
        .description = "What this server hands out for linked ones (Proxy Mirror), for its super admins: links and gifts of other servers, "
                       "which are in no vault and on no list of its own. Asks those servers for the names, so it can take some seconds. Where there "
                       "is a quota, they get the unsolicited frame {\"command\": \"share.quota.noticed\", \"data\": {\"kind\": \"filling\" (80 %) | "
                       "\"full\" | \"refused\", \"volume\", \"left\", \"period\"}} (no requestId); refused has peer, server (its name), link_id, upload, "
                       "needs, room and reference as well.",
        .input = "none",
        .response = {str("period").oneOf({"1d", "1w", "1m"}).desc("What period_bytes covers (sharing.max_share_bandwidth_period): the last 24 "
                                                                  "hours, 7 days or 30 days."),
                     object("quota", "", {uinteger("volume"), uinteger("used").desc("By links and gifts, this server's own too."),
                                          uinteger("reserved").desc("Put aside for what is under way or broke off a moment ago."), uinteger("left")})
                         .nullable()
                         .desc("sharing.max_share_bandwidth_volume and what there is of it; null: switched off."),
                     objectArray("servers", "", pcProxyServerFields()),
                     object("own", "", [] {
                         std::vector<WsField> f;
                         pcVolume(f);
                         return f;
                     }()).desc("This server's own links and gifts.")},
        .refusal_codes = {"conflict", "denied", "invalid", "proxy_away"},
        .client_timeout = std::chrono::seconds(30),
    });

    out.push_back({
        .command = "peer.proxy.stop",
        .description = "End a link or a gift of a linked server at this one, or allow it again. What runs of it ends within seconds, and whoever "
                       "opens it is told what they are told about any link that doesn't open. It stays so until a super admin of this "
                       "server allows it again; the server it belongs to is told, and its owner can move the link. A whole server: "
                       "peer.proxy.set with serve false.",
        .payload = {str("server").gen(gen::ref("peer", {"id"})).desc("As peer; or the node id of a server that was linked."),
                    str("link_id").gen(gen::ref("proxy_link", {"id"})), boolean("stopped").gen(gen::constant("true"))},
        .response = {boolean("stopped")},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.rename",
        .description = "Rename a linked server here (1-64 characters).",
        .payload = {pcPeerRef(), str("name").gen(gen::pattern("vps-{a}{a}{a}"))},
        .response = {pcPeerObject(false)},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.unlink",
        .description = "Unlink a server: the row is revoked (kept for the audit trail), its connections close at once, "
                       "and it is told (peer.unlinked) if it is connected. Linking it again needs a new pairing.",
        .payload = {pcPeerRef()},
        .response = {pcPeerObject(false)},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- a linked server's vault role on this server (migration 162; ops/PeerPolicy.hpp)

    const auto policyObject = [] {
        return object("policy", "",
                      {object("peer", "", {uinteger("id"), str("node_id"), str("name"), boolean("revoked")}),
                       object("role", "VaultRole").nullable().desc(
                           "The default vault role, with its permissions; null: none (the link grants nothing on a "
                           "vault without its own assignment)."),
                       integer("set_by").nullable(), str("set_by_name").nullable(),
                       integer("set_at").nullable().desc("Unix seconds; null: never set.")})
            .desc("A linked server's default vault role here: it holds it on every vault mirrored over the link, "
                  "unless the vault assigns it another (role.vault.assign, subject_type peer; implicit_deny is no "
                  "access). The ceiling on what that server may submit; nothing transmits or enforces it yet.");
    };

    out.push_back({
        .command = "peer.policy.get",
        .description = "A linked server's default vault role on this server. Needs vault.roles.view on every vault "
                       "(super admins hold it).",
        .payload = {pcPeerRef()},
        .response = {policyObject()},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.policy.set",
        .description = "Set (role: a vault role's id or name) or clear (role: null) a linked server's default vault "
                       "role here. It reaches every vault mirrored over the link, whoever owns it: needs "
                       "vault.roles.assign on every vault (super admins hold it). implicit_deny is refused (no "
                       "access is a per-vault override). Audited peer.policy.set with the server's node id.",
        .payload = {pcPeerRef(),
                    anyOf("role", {"integer", "string", "null"})
                        .alternatives({alt({"integer"}).desc("A vault role's id."),
                                       alt({"string"}).desc("A vault role's name.")})
                        .gen(gen::ref("role.vault", {"id"}))
                        .desc("A vault role's id or name; null: no default.")},
        .response = {policyObject()},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.policy.account.set",
        .description = "Approve or revoke a mirror account's vault role on the core. The role applies within this "
                       "link and vault, under the linked server's ceiling.",
        .payload = {pcPeerRef(), vaultId(), uinteger("account_id").min(1).gen(gen::ref("mirror.person", {"id"})),
                    uinteger("account_created").min(1).gen(gen::ref("mirror.person", {"created"}))
                        .desc("Creation time of the account on the mirror, in Unix seconds."),
                    anyOf("role", {"integer", "string", "null"})
                        .alternatives({alt({"integer"}), alt({"string"})}).gen(gen::ref("role.vault", {"id"}))
                        .desc("Vault role id or name. Null revokes the grant.")},
        .response = {boolean("updated")},
        .refusal_codes = pcPeerRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- the dialling server, on a pairing-only connection of this server's listener

    out.push_back({
        .command = "peer.pair.request",
        .description = "Ask to link while a window is open: the dialling server's card and its commitment "
                       "SHA-256(\"vh/peer/commit/v1\" ‖ spki_A ‖ nonce_A). Answers this server's card and nonce_b. "
                       "no_pairing_window when none is open, rate_limited past 10 per minute per address or 5 per "
                       "window, conflict for a key or node already linked or a device's key.",
        .auth = "peer_pairing",
        .payload = {pcCardObject("card").gen(gen::ref("peer.card", {"card"})),
                    pcHex64("commitment").gen(gen::ref("peer.pairing_request", {"commitment"})), pcTrust(),
                    boolean("automatic").opt().desc("API-only request backed by an active local device policy and introduction.")},
        .response = {str("request_id"), pcHex64("nonce_b"), pcCardObject("card"), pcTrust(), boolean("automatic").opt(), uinteger("expires_at")},
        .refusal_codes = [] {
            auto r = pcWireRefusals();
            for (const auto* c : {"no_pairing_window", "rate_limited", "device_unknown", "peer_forbidden"}) r.emplace_back(c);
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.pair.confirm",
        .description = "Reveal nonce_a; it must match the commitment (else the request is deleted: invalid). The "
                       "request is then shown to the window's owner with three codes; the code is "
                       "UInt64BE(digest[0..8]) mod 10^6 of SHA-256(\"vh/peer/sas/v1\" ‖ spki_B ‖ spki_A ‖ nonce_A ‖ "
                       "nonce_B ‖ SHA-256(card_A) ‖ SHA-256(card_B)). The code is never sent.",
        .auth = "peer_pairing",
        .payload = {pcRequestIdField(), pcHex64("nonce_a").gen(gen::ref("peer.pairing_request", {"nonce_a"}))},
        .response = {str("state").oneOf({"pending"}), uinteger("expires_at")},
        .refusal_codes = [] {
            auto r = pcWireRefusals();
            r.emplace_back("device_unknown");
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.pair.status",
        .description = "How the link request stands; ask again in 2 s while pending. approved: this server wrote its "
                       "peer row, and the dialling server writes its own.",
        .auth = "peer_pairing",
        .payload = {pcRequestIdField()},
        .response = {str("state").oneOf({"pending", "approved", "denied", "expired"})},
        .refusal_codes = [] {
            auto r = pcWireRefusals();
            r.emplace_back("device_unknown");
            return r;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- a linked server's own session (either end of the link)

    out.push_back({
        .command = "peer.hello",
        .description = "The first request on a link: who the sender is and the peer protocol and version it speaks. "
                       "The node id must be the linked one. When both servers dialled at once, the connection the "
                       "lower node id dialled is kept and the other answers conflict and closes.",
        .auth = "peer",
        .payload = [] {
            auto f = pcHelloFields();
            for (auto& field : f) field = field.gen(gen::ref("peer.hello", {field.name}));
            return f;
        }(),
        .response = pcHelloFields(),
        .refusal_codes = pcWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.ping",
        .description = "Liveness, every 30 s from each end; three missed answers end the connection.",
        .auth = "peer",
        .input = "none",
        .response = {integer("time").desc("The answering server's clock (Unix seconds)."),
                     objectArray("services", "", {str("service").oneOf({"prices"}), pcHex64("publisher_id"),
                                                  uinteger("hops").min(1).max(16), uinteger("max_hops").min(1).max(16),
                                                  uinteger("valid_for_seconds").min(1).max(120)})
                         .opt().desc("With service_discovery, up to 32 reachability hints replacing the previous list. "
                                     "Hops include the receiving link. No publisher trust or access is granted."),
                     str("price_publisher").opt().desc("Direct price publisher's Ed25519 public SPKI."),
                     objectArray("price_pairs", "", {pcHex64("spki"), str("address"), str("publisher_id"),
                         uinteger("hops").min(1).max(16), uinteger("max_hops").min(1).max(16),
                         uinteger("valid_for_seconds").min(1).max(90)}).opt().desc("Scoped automatic pairing referrals."),
                     str("introduction_address").opt().desc("Consent to introduce this address one hop farther."),
                     objectArray("price_introductions", "", {pcHex64("publisher_id"), str("address"),
                                                              uinteger("valid_for_seconds").min(1).max(90)})
                         .opt().desc("For two-hop offers only, never forwarded."),
                     object("price_scraper", "", {pcHex64("publisher_id"), integer("started_at")})
                         .opt().desc("Direct healthy scraper and server start time in Unix seconds, with price_standby.")},
        .refusal_codes = pcWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.prices.artifact",
        .description = "Read one chunk of a signed price bundle over a negotiated price_artifact link. Verify "
                       "the complete bundle against independently trusted keys before use.",
        .auth = "peer",
        .payload = {pcHex64("publisher_id").gen(gen::constant(std::string(64, '0'))),
                    uinteger("hops").min(1).max(16).gen(gen::constant("1"))
                        .desc("Links already crossed including this one."),
                    uinteger("max_hops").min(1).max(16).gen(gen::constant("3"))
                        .desc("Total link budget including those already crossed."),
                    uinteger("offset").min(0).max(16777215).gen(gen::constant("0"))
                        .desc("Byte offset in multiples of 262144, starting at zero.")},
        .response = {uinteger("offset"), uinteger("total").min(1).max(16777216), pcHex64("sha256").desc("Whole bundle digest."),
                     str("bytes_base64").desc("Standard padded base64 of the next 262144 bytes or final remainder.")},
        .refusal_codes = pcWireRefusals(),
        .client_timeout = std::chrono::seconds(35),
    });

    out.push_back({
        .command = "peer.endpoints",
        .description = "Where the sender can be reached (its device listener's advertisement); answers the "
                       "receiver's. Each side stores what it is told.",
        .auth = "peer",
        .payload = {objectArray("endpoints", "", pcEndpointFields()).gen(gen::ref("peer.endpoint", {"endpoints"}))},
        .response = {objectArray("endpoints", "", pcEndpointFields())},
        .refusal_codes = pcWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.identity.rotate",
        .description = "The sender's next identity key, announced before it is used: signature is ECDSA P-256 / "
                       "SHA-256 (DER, base64) by its current key over \"vh/peer/rotate/v1\" ‖ next_spki ‖ "
                       "receiver_spki ‖ UInt32BE(len) ‖ node_id ‖ UInt64BE(counter). Stored as next_spki_sha256; "
                       "either key is accepted until the new one is seen. counter must exceed the last one.",
        .auth = "peer",
        .payload = {pcHex64("next_spki_sha256").gen(gen::ref("peer.rotation", {"next_spki_sha256"})),
                    uinteger("counter").min(1).gen(gen::ref("peer.rotation", {"counter"})),
                    str("signature").gen(gen::ref("peer.rotation", {"signature"}))},
        .response = {boolean("stored")},
        .refusal_codes = pcWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    const auto pcVisitor = [] {
        return object("visitor", "", {str("address"), str("user_agent")}).gen(gen::constant("{\"address\":\"203.0.113.7\",\"user_agent\":\"\"}"))
            .desc("Who came to the sender, in its words: for limits and the audit trail.");
    };
    out.push_back({
        .command = "peer.proxy.offer",
        .description = "What an admin of the sender said about the Proxy Mirror with the receiver. Said on every new link to a server whose "
                       "peer.hello names the feature proxy_mirror, and when it changes.",
        .auth = "peer",
        .payload = {boolean("serves").nullable().gen(gen::constant("true")).desc("It hands out the receiver's links; null: nobody there has answered."),
                    boolean("allows").nullable().gen(gen::constant("null")).desc("The receiver may hand out the sender's."),
                    strArray("addresses").opt().desc("Its public addresses, at most 16, when it serves."),
                    strArray("stopped").opt().desc("Ids of the receiver's links that an admin there has ended, at most 1000.")},
        .response = {boolean("noted")},
        .refusal_codes = pcWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // Which link an answer is about: the sender has no other way to know, and refuses the ones its admins have ended.
    const auto pcLinkInfo = [](const std::string& name) {
        return object(name, "", {str("id"), str("kind").oneOf({"download", "upload", "access", "package"}), str("address").nullable(),
                                 integer("expires_at").nullable()});
    };
    out.push_back({
        .command = "peer.proxy.links",
        .description = "Which links and gifts of the receiver the sender was given to hand out, for the sender's admins to look at. The names "
                       "are to be shown, not kept.",
        .auth = "peer",
        .input = "none",
        .response = {objectArray("links", "", {str("id"), str("kind").oneOf({"download", "upload", "access", "package"}), str("name").opt(),
                                               str("address").nullable(), integer("expires_at").nullable()}).desc("At most 1000, the newest first.")},
        .refusal_codes = {"invalid", "package_unavailable"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.proxy.refused",
        .description = "The sender hands out the receiver's links, has a quota for that, and had no room for a download or an upload of this one: "
                       "nothing of it began.",
        .auth = "peer",
        .payload = {str("link_id").gen(gen::constant("00000000-0000-4000-8000-000000000000")), boolean("upload").gen(gen::constant("false")),
                    uinteger("needs").gen(gen::constant("1000")), uinteger("left").gen(gen::constant("0")), uinteger("volume").gen(gen::constant("1000")),
                    str("period").oneOf({"1d", "1w", "1m"}).gen(gen::constant("1d")), integer("room").opt().nullable(),
                    str("reference").gen(gen::constant("7F3K-92QD"))},
        .response = {boolean("noted")},
        .refusal_codes = {"invalid", "package_unavailable"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.proxy.room",
        .description = "What the receiver's quota for links leaves, asked by a server whose links it hands out.",
        .auth = "peer",
        .input = "none",
        .response = {object("quota", "ShareQuota").nullable().desc("null: it has none.")},
        .refusal_codes = {"package_unavailable"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "peer.proxy.visit",
        .description = "What the page of a package or a share link of the receiver asks first, for a visitor of the sender: "
                       "package.public.<step>, or share.session.open and share.email.challenge.*, with the visitor named. Answered only "
                       "where a super admin of the receiver let the sender hand out its links, and for links given to it; anything "
                       "else is package_unavailable.",
        .auth = "peer",
        .payload = {str("step").oneOf({"open", "code", "confirm"}).gen(gen::constant("open")),
                    str("token").gen(gen::ref("package", {"public_token"})), str("session_token").opt(), str("email").opt(),
                    str("challenge_id").opt(), str("code").opt(), str("session_id").opt(),
                    str("kind").opt().oneOf({"page"}).desc("page: a share link. Absent: a package."), pcVisitor()},
        .response = {str("status").oneOf({"ready", "email_required", "challenge_created"}).opt(), str("challenge_id").opt(),
                     str("session_token").opt(), str("session_id").opt(), boolean("verified").opt(),
                     object("share", "").opt().desc("SharePublicLink."),
                     object("package", "").opt().desc("PackageForRecipient without its download_path."),
                     str("download_token").opt().desc("What the download is asked for with: the token or session_token of the request."),
                     pcLinkInfo("link")},
        .refusal_codes = {"invalid", "conflict", "proxy_busy", "package_code_refused", "package_unavailable", "share_email_unavailable"},
        .client_timeout = std::chrono::seconds(30),
    });

    out.push_back({
        .command = "peer.proxy.fetch",
        .description = "A visitor of the sender wants a download of the receiver's, or something the share page asks for (kind page: path is "
                       "one of its own HTTP lanes, or /list and /metadata for fs.list and fs.metadata). The answer says what they get. "
                       "When bytes belong to it, the receiver sends exactly those as PUT /peer/proxy/<request> on the sender's "
                       "device listener, over a connection it opens, and lets it break where it can't go on. What a visitor uploads "
                       "it gets there with GET, before it answers.",
        .auth = "peer",
        .payload = {str("request").gen(gen::constant("00112233445566778899aabbccddeeff")).desc("32 hex digits, random, for one body."),
                    str("method").oneOf({"GET", "HEAD", "POST", "PUT", "DELETE"}).gen(gen::constant("HEAD")),
                    str("kind").opt().oneOf({"share_link", "page"}).desc("share_link: the address of a link that is just a download. "
                                                                         "Absent: a package."),
                    str("token").opt().gen(gen::ref("package", {"public_token"})).desc("Without kind page."),
                    str("session").opt().desc("kind page: the visitor's share session."), str("path").opt(),
                    object("params", "").opt().desc("Of the query, as strings: entry, path, size, page, kind, variant, disposition, offset."),
                    str("body").opt().desc("JSON, at most 256 KiB."),
                    uinteger("length").opt().desc("Of the part of an upload."), str("digest").opt().desc("Its Content-Digest."),
                    str("range").opt(), str("if_range").opt(), str("if_match").opt(), str("if_none_match").opt(), pcVisitor()},
        .response = {object("head", "",
                            {uinteger("status").desc("200, 206, 303 (a share link whose page asks for an address first), 304, 404, 409 (archived), 412, 416, 429 or 503."),
                             str("filename").opt(), str("content_type").opt(), str("etag").opt(),
                             uinteger("size").opt().desc("Of the whole download."), uinteger("first").opt(), uinteger("length").opt(),
                             boolean("shown").opt().desc("The page shows it instead of saving it."), uinteger("pages").opt()})
                         .opt(),
                     object("json", "", {uinteger("status"), str("body"), str("retry_after").opt(), str("etag").opt()})
                         .opt()
                         .desc("Instead of head: an answer of a few lines."),
                     pcLinkInfo("link").opt().desc("With a head of 200 or 206, except with kind page.")},
        .refusal_codes = {"invalid", "proxy_busy", "package_unavailable"},
        .client_timeout = std::chrono::hours(6),
    });

    out.push_back({
        .command = "peer.unlinked",
        .description = "The sender unlinked the receiver: the receiver revokes its row too and the connection ends "
                       "after the answer. A courtesy: a revoked key is refused at the handshake anyway.",
        .auth = "peer",
        .input = "none",
        .response = {boolean("revoked")},
        .refusal_codes = pcWireRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
