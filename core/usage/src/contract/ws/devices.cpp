// ws book: device.* (core/src/protocols/ws/handler/Devices.cpp; protocol: docs/pairing.md in valkyrianlabs/vaulthalla-desktop).
//
// Auth levels on the device listener: "pairing" commands run on a pairing-only connection (a client key that is not a
// live device; everything else there is refused with data.code "device_unknown") and on a paired device's session;
// "device" commands only on a paired device's session. "human" commands run on a signed-in console session and on a
// paired device's session alike (a device acts as its user).

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

WsField hex64(std::string name) { return str(std::move(name)).desc("64 lowercase hex digits (a SHA-256 value)."); }

WsField deviceObject() { return object("device", "Device"); }

WsField deviceIdField() {
    return hex64("device_id")
        .gen(gen::ref("device", {"device_id"}))
        .desc("The device id: the SHA-256 of its certificate's SubjectPublicKeyInfo (64 lowercase hex digits).");
}

WsField requestIdField() {
    return str("request_id").gen(gen::ref("device.pairing_request", {"request_id"})).desc("From device.pair.request.");
}

WsField windowObject() {
    return object("window", "",
                  {uinteger("owner_id").desc("The account a device paired in it acts as."),
                   str("owner_name").nullable().desc("That account's name."),
                   uinteger("opened_by").desc("Who opened it and answers its requests: owner_id, unless a super "
                                              "admin opened it for another account."),
                   uinteger("opened_at"), uinteger("expires_at")})
        .desc("The pairing window: its account, who answers it, and Unix times.");
}

WsField mayPairForOthers() {
    return boolean("may_pair_for_others")
        .desc("Whether the signed-in account, on this session, may open a window for another account (user_id) and "
              "approve its requests into it: a super admin on the host, in the console or on a full-access device "
              "connected directly; never an agent, a scoped or a relayed device.");
}

WsField userIdField(std::string what) {
    return uinteger("user_id").min(1).opt().nullable().gen(gen::ref("user", {"id"})).desc(std::move(what));
}

WsField listenerStatus() {
    return object("status", "",
                  {boolean("enabled"), boolean("remote").desc("Every interface; else loopback only."),
                   uinteger("port").desc("The configured port (36972 by default)."), boolean("listening"),
                   str("address").nullable().desc("Where it listens, host:port; null when it does not."),
                   str("error").nullable().desc("Why it does not listen where configured (e.g. the port is taken)."),
                   hex64("server_spki_sha256").nullable().desc("The server key's SPKI hash (the pin Desktop records)."),
                   uinteger("connections").desc("Open device-listener connections.")})
        .desc("The device listener as configured and as it is.");
}

// One advertised endpoint (docs/reference/transfer-protocol.md §1.1).
std::vector<WsField> candidateFields() {
    return {str("host").desc("Host name or IP literal (IPv6 unbracketed)."), uinteger("port").max(65535),
            str("kind").oneOf({"loopback", "lan", "vpn", "wan", "passthrough"})
                .desc("Address class: loopback, RFC 1918 / ULA (lan), 100.64/10 or a VPN interface (vpn), other "
                      "global unicast (wan), a TLS passthrough (passthrough)."),
            str("source").oneOf({"interface", "mdns", "config"}),
            str("interface").opt().desc("The interface it was read from (source interface only).")};
}

WsField candidates() {
    return objectArray("candidates", "", candidateFields())
        .desc("Ordered loopback, lan, vpn, wan, passthrough; de-duplicated by (host, port); at most 32. Only loopback "
              "interface addresses while remote is off; configured names always.");
}

// The §1.1 object (device.endpoints adds node_id).
std::vector<WsField> endpointFields() {
    return {uinteger("port").max(65535).desc("The listener's port."),
            boolean("remote").desc("Remote connections on; else loopback only."),
            boolean("listening").desc("The listener is bound right now."),
            uinteger("generated_at").desc("Unix seconds: the list is computed on every call."), candidates()};
}

// A console approval request as the device sees it (auth::approval::toJson).
std::vector<WsField> deviceApprovalFields() {
    return {str("approval_id"), str("state").oneOf({"pending", "approved", "denied", "expired"}),
            str("family"), str("target").nullable(), str("summary"),
            object("device", "", {uinteger("id"), hex64("device_id"), str("name")}),
            integer("created_at").desc("Unix seconds."), integer("expires_at").desc("Unix seconds.")};
}

// The device's side answers ops::Refused codes of its own besides the generic kinds: no_pairing_window and
// rate_limited (pairing), device_unknown (the command reached a session without a device identity, or the key is not
// a live device). The router refuses device.pair.* and the device-only commands on console sessions (unauthorized).

}

std::vector<WsCommandUsage> deviceCommands() {
    std::vector<WsCommandUsage> out;

    // ---- the device's side of pairing (pairing-only connections)

    out.push_back({
        .command = "device.pair.request",
        .description = "Ask to pair this connection's key while a pairing window is open, committing to nonce_device "
                       "(SHA-256(\"vh-pair-commit-v1\" ‖ device_spki_sha256 ‖ nonce_device)). Refused with "
                       "no_pairing_window when none is open, rate_limited past 10 per minute per address or 5 per "
                       "window, conflict for a key this node knows. One live request per key: a new one replaces it.",
        .auth = "pairing",
        .payload = {str("name").gen(gen::pattern("Mac {a}{a}{a}")).desc("1-64 characters."),
                    str("platform").gen(gen::constant("macOS")).desc("\"macOS\"."),
                    str("app_version").opt().gen(gen::pattern("1.{9}.{9}")),
                    hex64("commitment").gen(gen::ref("device.pairing_request", {"commitment"})),
                    str("approval_key").opt().nullable().desc(
                        "#361: the device's approval key (a second P-256 key, never the connection's): its "
                        "SubjectPublicKeyInfo, 91 bytes of DER (uncompressed point), in standard base64. Shown with "
                        "the request (approval_key_present) and registered with the device when it is approved. "
                        "invalid for any other key; conflict for a key this node knows."),
                    str("scope").oneOf({"read", "write", "destructive"}).opt().nullable().desc(
                        "Scoped devices: the access this pairing asks for (an app pairing an AI tool asks read). "
                        "The approver decides, equal or narrower; absent: no limit beyond the account's own "
                        "(destructive), as before.")},
        .response = {str("request_id"), hex64("nonce_server"), uinteger("expires_at")},
        .refusal_codes = {"invalid", "conflict", "no_pairing_window", "rate_limited", "device_unknown", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.pair.confirm",
        .description = "Reveal nonce_device. It must match the request's commitment (else the request is deleted: "
                       "invalid); then the request is shown to the window's owner with its code. The daemon never "
                       "sends the code to the device. Same key as the request only.",
        .auth = "pairing",
        .payload = {requestIdField(), hex64("nonce_device").gen(gen::ref("device.pairing_request", {"nonce_device"}))},
        .response = {str("state").oneOf({"pending"}), uinteger("expires_at")},
        .refusal_codes = {"invalid", "not_found", "conflict", "device_unknown", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.pair.status",
        .description = "How the request stands. Answered at once (no long poll): after pending, ask again in 2 s. "
                       "Approved carries the node's id and name and the device id; the device then pins the server "
                       "key and reconnects, which makes a Device session. Same key as the request only.",
        .auth = "pairing",
        .payload = {requestIdField()},
        .response = {str("state").oneOf({"pending", "approved", "denied", "expired"}),
                     str("node_id").opt(), str("node_name").opt(), hex64("device_id").opt()},
        .refusal_codes = {"invalid", "not_found", "device_unknown", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    // ---- a paired device's own session

    out.push_back({
        .command = "device.identity.rotate",
        .description = "Replace this device's key: certificate is the new self-signed P-256 certificate (base64 DER), "
                       "signature the old key's ECDSA-P256-SHA256 (base64 DER) over \"vh-device-rotate-v1\" ‖ "
                       "new_spki_sha256 ‖ server_spki_sha256 ‖ UInt64BE(timestamp). The old key keeps working until "
                       "the first connection with the new one. A retry from the old key naming the same new key "
                       "succeeds again; another key is conflict.",
        .auth = "device",
        .payload = {str("certificate").gen(gen::ref("device.identity", {"certificate"})),
                    anyOf("timestamp", {"integer"}).gen(gen::ref("device.identity", {"timestamp"}))
                        .desc("Unix seconds, within 300 s of the node's clock."),
                    str("signature").gen(gen::ref("device.identity", {"signature"}))},
        .response = {hex64("device_id").desc("The new device id.")},
        .refusal_codes = {"invalid", "conflict", "device_unknown", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.server.identity",
        .description = "The server key's SPKI hash (the pin). A next key is never announced: a new server key means "
                       "pairing again.",
        .auth = "device",
        .input = "none",
        .response = {hex64("spki_sha256")},
        .refusal_codes = {"device_unknown", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.endpoints",
        .description = "Where this node's device listener can be reached (docs/reference/transfer-protocol.md §1.1): "
                       "interface addresses classified by range, <hostname>.local where an mDNS responder runs, and "
                       "device_server.advertise's configured names. Computed per call; never answered before a device "
                       "is paired.",
        .auth = "device",
        .input = "none",
        .response = [] {
            auto fields = endpointFields();
            fields.insert(fields.begin(), str("node_id").desc("The node id, as device.pair.status reports it."));
            return fields;
        }(),
        .refusal_codes = {"device_unknown", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    // ---- the owner's side of pairing (any signed-in user, for their own account; super admins for another)

    out.push_back({
        .command = "device.pairing.open",
        .description = "Open a 10-minute pairing window owned by the caller (reopening extends it). user_id: open it "
                       "for another account instead (one that can sign in): its devices act as that account, with its "
                       "permissions, and the caller answers its requests. Super admins only (denied), as a person "
                       "(device_scope: never an agent, a scoped or a relayed device; may_pair_for_others says "
                       "beforehand); audited device.pairing.open with the account. One window per node: conflict "
                       "while another user's is open, or the caller's own for another account. Also says what to type "
                       "into Desktop: the listener's port and whether devices on other hosts can reach it (remote), "
                       "and what the vaulthalla://pair link carries (node_id, server_spki_sha256, endpoints; "
                       "transfer-protocol.md §1.2).",
        .payload = {userIdField("Another account to pair a device into (super admins only); absent: the caller's.")},
        .response = {windowObject(), uinteger("server_time").desc("The node's clock (Unix seconds), to count down by."),
                     uinteger("port").desc("The device listener's port."),
                     boolean("remote").desc("Remote connections on; else only a Desktop on the node itself can pair."),
                     str("node_id").desc("The node id (the pairing link's node=)."),
                     hex64("server_spki_sha256").nullable()
                         .desc("The server key's SPKI hash (the pairing link's spki=); null until the listener has "
                               "loaded its identity."),
                     object("endpoints", "", endpointFields())
                         .desc("device.endpoints' answer without node_id: what the pairing link's endpoints= lists."),
                     mayPairForOthers()},
        .refusal_codes = [] {
            auto codes = opsRefusals();
            codes.emplace_back("device_scope");
            return codes;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.pairing.close",
        .description = "Close the pairing window the caller opened (for themselves or another account); its "
                       "requests expire. any: whoever's window is open (super admins only).",
        .payload = {boolean("any").opt().gen(gen::boolean())},
        .response = {boolean("closed").desc("False when no such window was open.")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.pairing.pending",
        .description = "The window the caller opened and its confirmed requests (owner_id: the account each would "
                       "act as, another one's when the window was opened for it). Each offers three code_choices "
                       "(random order): one is the code the device shows, two are decoys fixed for the request. The "
                       "real code is never returned on its own. Also answered on a paired device's session (an "
                       "already-paired Desktop approving a new one, design 8.4); approval_key_present says the request "
                       "carries an approval key. may_pair_for_others: whether this account, here, may open a window "
                       "for another account.",
        .input = "none",
        .response = {windowObject().nullable(),
                     objectArray("requests", "",
                                 {str("request_id"), uinteger("owner_id").desc("The account the device would act as."),
                                  str("name"), str("platform"), str("app_version"),
                                  str("source_ip"), hex64("device_id"), strArray("code_choices"),
                                  boolean("approval_key_present"),
                                  str("via").oneOf({"listener", "relay"}).desc(
                                      "relay: a web browser asking through the cloud relay (from the connection, never "
                                      "the platform it names); it is paired read-only."),
                                  str("requested_scope").oneOf({"read", "write", "destructive"}).opt().desc(
                                      "Scoped devices: the scope the request asked for; absent when it asked none."),
                                  uinteger("created_at"), uinteger("expires_at")}),
                     uinteger("server_time").desc("The node's clock (Unix seconds), to count down by."),
                     mayPairForOthers()},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.pairing.approve",
        .description = "Approve a request with the code the device shows (number matching). Any other code denies "
                       "the request (invalid). Creates the device for the caller's account, with the approval key the "
                       "request carried. A device.trust step-up bound to the request, its key and the chosen code: in "
                       "the console a passkey or password + TOTP; on an already-paired device its approval key "
                       "(device.approval.challenge/submit) or a console approval; `vh device pair` on the node needs "
                       "none. scope: what the device may do (default: what the request asked, else destructive); "
                       "never wider than the request asked (invalid). A scope narrower than destructive is part of the "
                       "step-up target, so an approval for one scope never pairs another. A request in a window opened "
                       "for another account pairs into that account (the device acts as it, never as the approver): "
                       "user_id must name it (invalid otherwise, and for naming an account on one's own request), the "
                       "caller must still be a super admin acting as a person (denied, device_scope), and the step-up "
                       "target ends :user:<id>. Audited device.pairing.approve with the approver and the account.",
        .payload = {requestIdField(),
                    str("code").gen(gen::ref("device.pairing_request", {"code"})).desc("Six digits (spaces allowed)."),
                    str("scope").oneOf({"read", "write", "destructive"}).opt().nullable(),
                    userIdField("The account the request pairs into, when it is not the caller's (the window's "
                                "owner_id).")},
        .response = {deviceObject()},
        .refusal_codes = [] {
            auto codes = opsRefusals();
            codes.emplace_back("device_scope");
            return codes;
        }(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.pairing.deny",
        .description = "Deny a pending request; the device is told it was declined.",
        .payload = {requestIdField()},
        .response = {boolean("denied")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- #361: device approvals (auth/approval/Approvals.hpp; docs/reference/device-approvals.md)

    out.push_back({
        .command = "device.approval.challenge",
        .description = "Start approving a step-up with this device's approval key: name the family and the target "
                       "the step_up_required refusal named. Only keys, device.trust and identity "
                       "(console_approval_required otherwise: use device.approval.request; identity takes no target, "
                       "and its answer verifies this device's sign-in for every protected vault, "
                       "design/core/identity-gates.md); approval_key_unavailable without a live approval "
                       "key. Answers a challenge (single use, 120 s, bound to this session, the family and the target) "
                       "and payload_b64, the exact bytes to sign: \"vh-device-approval-v1\" 0x00 node_id 0x00 "
                       "server_spki_sha256[32] approving_device_spki_sha256[32] challenge[32] family 0x00 target 0x00 "
                       "UInt64BE(expires_at). The device checks them against what it knows before asking for Touch ID. "
                       "At most 4 open per session (a new one replaces the oldest).",
        .auth = "device",
        .payload = {str("family").oneOf({"keys", "device.trust", "identity"}),
                    str("target").opt().gen(gen::pattern("vault.keys.import:{9}"))
                        .desc("The refusal's target (at most 256 printable ASCII characters); keys and device.trust "
                              "need it, identity takes none.")},
        .response = {str("challenge_id"), hex64("challenge"), str("payload_b64").desc("Standard base64."),
                     str("family").oneOf({"keys", "device.trust", "identity"}), str("target"),
                     uinteger("expires_at").desc("Unix seconds (also in the payload).")},
        .refusal_codes = {"invalid", "unauthorized", "device_unknown", "rate_limited", "console_approval_required",
                          "approval_key_unavailable", "recovery_cooldown", "identity_check_paused"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.approval.submit",
        .description = "Answer a challenge with the approval key's ECDSA P-256/SHA-256 signature (DER, standard base64) "
                       "over its payload. The challenge is spent whatever the answer. On success this session holds a "
                       "grant for the family and target (spent by one use, until expires_at); then resend the refused "
                       "request. invalid: the signature doesn't verify (the payload as the server computes it now: a "
                       "changed node or server key never verifies); not_found: expired, used or another session's; "
                       "approval_key_unavailable: the key was revoked.",
        .auth = "device",
        .payload = {str("challenge_id").gen(gen::pattern("{*}{*}{*}{*}{*}{*}{*}{*}")),
                    str("signature_b64").gen(gen::pattern("{A}{a}{9}{a}")).desc("DER Ecdsa-Sig-Value, standard base64.")},
        .response = {str("family").oneOf({"keys", "device.trust", "identity"}), str("target"),
                     integer("expires_at").desc("Unix seconds: the grant's end (identity: the check's, without use).")},
        .refusal_codes = {"invalid", "not_found", "unauthorized", "device_unknown", "approval_key_unavailable",
                          "recovery_cooldown", "identity_check_paused"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.approval.request",
        .description = "Ask a person to approve a step-up in the web console (any family; the one way for families "
                       "the approval key can't approve, and for a device without one). summary (1-160 characters) "
                       "is shown with the family and target. The account's console sessions get auth.approval.pending; "
                       "a person approves with a passkey (auth.approval.approve). Lives 5 minutes; at most 3 open and "
                       "10 per hour per device (rate_limited). Poll device.approval.status on this same session.",
        .auth = "device",
        .payload = {str("family").oneOf({"keys", "device.trust", "account.credentials", "identity.admin", "secrets",
                                         "settings", "data.destroy", "connector.trust", "identity"}),
                    str("target").opt().nullable().desc("The refusal's target (keys, device.trust, data.destroy)."),
                    str("summary").gen(gen::pattern("Export key {a}{a}{a}"))},
        .response = deviceApprovalFields(),
        .refusal_codes = {"invalid", "unauthorized", "device_unknown", "rate_limited", "recovery_cooldown",
                          "identity_check_paused"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.approval.status",
        .description = "How a console approval stands (pending, approved, denied, expired). Answered at once: ask again "
                       "in 2 s while pending. Once approved, the first answer leaves the grant on this session (the "
                       "same binding as a web session's: target-bound grants are spent by one use); then resend the "
                       "refused request. Only the session that asked: another is not_found.",
        .auth = "device",
        .payload = {str("approval_id").gen(gen::pattern("{*}{*}{*}{*}{*}{*}{*}{*}"))},
        .response = deviceApprovalFields(),
        .refusal_codes = {"invalid", "not_found", "unauthorized", "device_unknown"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.approval.key.register",
        .description = "Register this already-paired device's approval key (once per device): a P-256 "
                       "SubjectPublicKeyInfo, 91 bytes of DER, standard base64, not the connection's key. A "
                       "full-access device connected directly registers its first key with no approval (outside a "
                       "recovery cooldown). conflict: the device has (or had) a key (a new one is "
                       "device.approval.key.replace), or the key is known here.",
        .auth = "device",
        .payload = {str("public_key_spki_b64").gen(gen::pattern("{A}{a}{9}{a}"))},
        .response = {boolean("registered")},
        .refusal_codes = {"invalid", "conflict", "unauthorized", "device_unknown"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.approval.key.replace",
        .description = "Replace this device's approval key with a new one, authorized by a signature from the current "
                       "key (a device without one registers it instead: approval_key_unavailable). Two calls on this "
                       "session. First the new key alone (public_key_spki_b64: a P-256 SubjectPublicKeyInfo, 91 bytes "
                       "of DER, standard base64, that no device here has or had): it answers replaced false with a "
                       "challenge (single use, 120 s, this session; the limits of device.approval.challenge) and "
                       "payload_b64, device.approval.challenge's payload with family \"approval_key.replace\" and target "
                       "device.approval.key.replace:<device row>:<current key SPKI SHA-256>:<new key SPKI SHA-256>. "
                       "Then the same key with challenge_id and signature_b64, the current key's DER signature over "
                       "payload_b64: replaced true, and the new key is the device's approval key; the old one is retired "
                       "and never approves or registers again. invalid: a bad signature or a challenge for another "
                       "replacement; not_found: expired, used or another session's; conflict: the key is known here. "
                       "Never on a scoped device (device_scope) or through the relay.",
        .auth = "device",
        .payload = {str("public_key_spki_b64").gen(gen::pattern("{A}{a}{9}{a}")),
                    str("challenge_id").opt().nullable().desc("From the first call; with signature_b64."),
                    str("signature_b64").opt().nullable().desc("DER Ecdsa-Sig-Value by the current key, standard base64.")},
        .response = {boolean("replaced"),
                     str("challenge_id").opt(), hex64("challenge").opt(),
                     str("payload_b64").opt().desc("Standard base64: the exact bytes to sign."),
                     str("family").oneOf({"approval_key.replace"}).opt(), str("target").opt(),
                     uinteger("expires_at").opt().desc("Unix seconds (also in the payload)."),
                     hex64("key").opt().desc("Once replaced: the new approval key's SPKI SHA-256.")},
        .refusal_codes = {"denied", "invalid", "conflict", "not_found", "unauthorized", "device_unknown",
                          "device_scope", "rate_limited", "approval_key_unavailable"},
        .client_timeout = kDefaultTimeout,
    });

    // ---- devices

    out.push_back({
        .command = "device.list",
        .description = "The caller's devices, revoked ones included; with all, every user's (super admins only).",
        .payload = {boolean("all").opt().gen(gen::boolean())},
        .response = {objectArray("devices", "Device")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.scope.set",
        .description = "Change a device's scope (read, write or destructive). Narrowing: the device's user or a super "
                       "admin, no step-up. Widening: the device's user only, with a device.trust step-up bound to the "
                       "device and the new scope. Never from a scoped device, and never by the device for itself "
                       "(device_scope). Its live sessions close, so it reconnects under the new scope. Audited "
                       "device.scope.set.",
        .payload = {deviceIdField(), str("scope").oneOf({"read", "write", "destructive"})},
        .response = {deviceObject()},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized", "device_scope"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.rename",
        .description = "Rename a device (its user, or a super admin).",
        .payload = {deviceIdField(), str("name").gen(gen::pattern("Mac {a}{a}{a}")).desc("1-64 characters.")},
        .response = {deviceObject()},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.revoke",
        .description = "Unpair a device (its user, a super admin, or the device itself). Final: its live sessions "
                       "close at once and its key only ever gets pairing-only connections again. A scoped device may "
                       "unpair only itself (device_scope).",
        .payload = {deviceIdField()},
        .response = {deviceObject()},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized", "device_scope"},
        .client_timeout = kDefaultTimeout,
    });

    // ---- key-backup grants (#362)

    const auto grantId = [] {
        return uinteger("grant_id").gen(gen::intRange(1, 100000)).desc("From device.backup.grant.list.");
    };
    const auto grantVaults = [] {
        return intArray("vault_ids").gen(gen::ref("vault", {"id"})).desc("Vault ids (each one the caller may export).");
    };

    out.push_back({
        .command = "device.backup.grant.list",
        .description = "Key-backup grants: on a console session the caller's (every device, live first, revoked ones "
                       "after); on a paired device's session that device's only. A grant lets its device export the "
                       "keys of the vaults it names with no prompt (Desktop's background 1Password backup). A grant "
                       "whose revocation trigger holds (device revoked or idle 90 days, account deactivated or "
                       "without the Export permission) is revoked before it is listed.",
        .input = "none",
        .response = {objectArray("grants", "KeyBackupGrant")},
        .refusal_codes = {"unauthorized", "denied"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.backup.grant.create",
        .description = "Turn on key backup for vaults on one of the caller's devices: on its own session the device "
                       "itself, on a console session device_id. Needs the export encryption keys permission (or super "
                       "admin) and a device.trust approval for target device.backup.grant.create:<device row>:"
                       "<vault ids> (step_up_required names it). conflict: the device already has a grant (extend "
                       "it). During a recovery cooldown only the device re-creates the grant the recovery revoked, "
                       "with its approval key registered before the recovery, for vaults that grant named "
                       "(recovery_cooldown otherwise).",
        .payload = {grantVaults(),
                    deviceIdField().opt().nullable().desc("The device (console sessions); a device names itself.")},
        .response = {object("grant", "KeyBackupGrant")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized", "device_unknown",
                          "recovery_cooldown"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.backup.grant.extend",
        .description = "Add vaults to a live grant of the caller's (a new vault, one deliberate approval). device.trust "
                       "approval for target device.backup.grant.extend:<grant>:<vault ids>. conflict: it names them "
                       "all already, or it was revoked.",
        .payload = {grantId(), grantVaults()},
        .response = {object("grant", "KeyBackupGrant")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.backup.grant.confirm",
        .description = "Confirm a live grant: a migrated one becomes approved, a suspended one exports again. "
                       "device.trust approval for target device.backup.grant.confirm:<grant>.",
        .payload = {grantId()},
        .response = {object("grant", "KeyBackupGrant")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.backup.grant.revoke",
        .description = "Turn key backup off for a device: revokes the grant (its owner, the device itself, or a super "
                       "admin). Needs no approval. Final: a new grant is a new create.",
        .payload = {grantId()},
        .response = {object("grant", "KeyBackupGrant")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- the listener's exposure (super admins)

    out.push_back({
        .command = "device.remote.status",
        .description = "The device listener: loopback only or every interface, and whether it listens; diagnostics "
                       "say where it is bound, what devices are told, what the host firewall looks like (read-only, "
                       "null when unknown) and when a device last connected from a public address.",
        .input = "none",
        .response = {listenerStatus(),
                     object("diagnostics", "",
                            {strArray("bind").desc("Every address it listens on (\"[::]:36972\", \"127.0.0.1:36972\")."),
                             boolean("ipv6").desc("An IPv6 socket is among them."), candidates(),
                             object("firewall", "",
                                    {str("detected").oneOf({"ufw", "firewalld", "nftables", "pf", "alf", "none",
                                                            "unknown"}),
                                     boolean("active").nullable().desc("Null when it can't be told without root."),
                                     str("hint").nullable().desc("What to run so the port gets through, if known.")}),
                             uinteger("last_remote_device_at").nullable()
                                 .desc("Unix seconds of the latest Device handshake from a public (non-loopback, "
                                       "non-private) address since the daemon started; null when none."),
                             str("last_remote_device_ip").nullable()})
                         .desc("transfer-protocol.md §1.3.")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.remote.enable",
        .description = "Let devices on other hosts connect: the listener rebinds to every interface now, and stays "
                       "that way across restarts and upgrades (device_server.remote in config.yaml).",
        .input = "none",
        .response = {listenerStatus()},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "device.remote.disable",
        .description = "Back to loopback only: the listener rebinds now and device sessions from other hosts close.",
        .input = "none",
        .response = {listenerStatus()},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // ---- the Vaulthalla Cloud relay (design/cloud/relay.md; ops::cloud_relay) ----------------------------------------
    out.push_back({
        .command = "cloud.relay.status",
        .description = "The relay's local switch and the outbound connection as the service last saw it (connected only "
                       "after the relay admitted it), when it must renew, the last error and the relayed streams. Reads "
                       "the database and the service's memory, no cloud call. Super admins or the admin cloud View "
                       "permission.",
        .input = "none",
        .response = modelFields("CloudRelayStatus"),
        .refusal_codes = {"denied", "unauthorized"},
        .response_model = "CloudRelayStatus",
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "cloud.relay.enable",
        .description = "Switch the relay on for this linked server: browsers paired through the cloud relay reach it "
                       "(read only), and relayed pairing requests can arrive while a pairing window is open. The account "
                       "holder's switch at the cloud must be on too. Super admins; conflict when not linked.",
        .input = "none",
        .response = modelFields("CloudRelayStatus"),
        .refusal_codes = {"denied", "conflict", "unauthorized"},
        .response_model = "CloudRelayStatus",
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "cloud.relay.disable",
        .description = "Switch the relay off: the connection and every relayed session close at once; paired browsers "
                       "stay paired (device.revoke unpairs one). Super admins.",
        .input = "none",
        .response = modelFields("CloudRelayStatus"),
        .refusal_codes = {"denied", "unauthorized"},
        .response_model = "CloudRelayStatus",
        .client_timeout = kDefaultTimeout,
    });


    // ---- remote connectors (design/core/mcp-remote-signin.md; ops::connector) ----------------------------------------
    const auto connectorStatus = [](std::string command, std::string description, std::vector<WsField> payload,
                                    std::vector<std::string> refusals, const bool none) {
        WsCommandUsage c{.command = std::move(command), .description = std::move(description)};
        c.input = none ? "none" : "payload";
        c.payload = std::move(payload);
        c.response = modelFields("ConnectorStatus");
        c.refusal_codes = std::move(refusals);
        c.response_model = "ConnectorStatus";
        c.client_timeout = kDefaultTimeout;
        return c;
    };
    out.push_back(connectorStatus(
        "connector.status",
        "Remote connectors: the switch, the public origin hosted AI clients reach this server at, the policy "
        "(widest scope, dynamic registration, client hosts) and how many grants and clients are live. Super admins.",
        {}, {"denied", "unauthorized"}, true));
    out.push_back(connectorStatus(
        "connector.enable",
        "Switch remote connectors on at a public https origin (a host name, port 443). A connector.trust step-up "
        "bound to the origin, unless it is already on there. Super admins.",
        {str("url").gen(gen::pattern("https://vh{a}{a}{a}.example")).desc("https://<host>: the origin only.")},
        {"denied", "invalid", "unauthorized"}, false));
    out.push_back(connectorStatus(
        "connector.disable",
        "Switch remote connectors off: every grant ends at once (switch_off); turning it on again revives none. "
        "Super admins.",
        {}, {"denied", "unauthorized"}, true));
    out.push_back(connectorStatus(
        "connector.policy.update",
        "Change what grants may be given: the widest scope, dynamic client registration, and which hosts a client-id "
        "metadata document may come from (empty: any https host). A change that widens anything takes a "
        "connector.trust step-up; lowering the widest scope ends the grants above it. Super admins.",
        {str("max_scope").oneOf({"read", "write", "destructive"}).opt().nullable(),
         boolean("dcr_enabled").opt().nullable().gen(gen::boolean()),
         strArray("client_hosts").opt().nullable().desc("Host names; empty: any https host.")},
        {"denied", "invalid", "unauthorized"}, false));
    out.push_back({
        .command = "connector.grants.list",
        .description = "The caller's grants (connected apps), live first; with all, every user's (super admins).",
        .payload = {boolean("all").opt().gen(gen::boolean())},
        .response = {objectArray("grants", "ConnectorGrant")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "connector.grants.revoke",
        .description = "End a grant now (its user or a super admin), by id or a unique 8+ character prefix; or, with "
                       "all, every live grant (super admins) or one user's (user_id: that user, or a super admin). "
                       "Never asks for a step-up.",
        .payload = {str("id").opt().desc("A grant id, or a unique 8+ character prefix."),
                    boolean("all").opt().gen(gen::boolean()),
                    uinteger("user_id").opt().nullable().gen(gen::ref("user", {"id"}))},
        .response = {uinteger("revoked").desc("How many grants ended.")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "connector.clients.list",
        .description = "The clients this server knows (operator-registered, fetched client-id metadata documents, "
                       "dynamic registrations), live first. Super admins.",
        .input = "none",
        .response = {objectArray("clients", "ConnectorClient")},
        .refusal_codes = {"denied", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "connector.clients.add",
        .description = "Register a client for an app that can't publish a client-id metadata document: a name and "
                       "1-16 exact redirect URIs (https, or http to 127.0.0.1, [::1] or localhost, any port). A "
                       "connector.trust step-up bound to them. Answers the client id the app is configured with. "
                       "Super admins.",
        .payload = {str("name").gen(gen::pattern("Laptop {a}{a}{a}")).desc("1-64 characters."),
                    strArray("redirect_uris").gen(gen::constant("http://127.0.0.1/callback"))},
        .response = modelFields("ConnectorClient"),
        .refusal_codes = {"denied", "invalid", "unauthorized"},
        .response_model = "ConnectorClient",
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "connector.clients.remove",
        .description = "Remove a client (by id or a unique 8+ character prefix): it can't sign in again, and its grants "
                       "end at once (client_removed). Super admins.",
        .payload = {str("id").gen(gen::ref("connector.client", {"id"}))
                        .desc("A client id (uuid), or a unique 8+ character prefix.")},
        .response = {uinteger("grants_revoked")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
