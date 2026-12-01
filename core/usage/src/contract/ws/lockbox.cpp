// ws book: Lockbox, one-time sealed credential requests (design/core/lockbox.md "Commands";
// core/src/protocols/ws/handler/lockbox/{Lockboxes,Public}.cpp -> lockbox::Manager). Management runs in a signed-in
// console session or a paired device's session (never a share session, a scoped or relayed device, or any MCP
// surface); the two public commands run only on the lockbox page's own socket (the /ws/lockbox handshake), which runs
// nothing else.

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

// A refusal Manager sends with its own code (ops::Refused), beside the generic kinds.
std::vector<std::string> lockboxRefusals(std::vector<std::string> codes) {
    std::vector<std::string> out{"unauthorized", "denied", "not_found", "invalid"};
    out.insert(out.end(), codes.begin(), codes.end());
    return out;
}

WsField lockboxId() { return str("id").gen(gen::ref("lockbox", {"id"})).desc("The lockbox's id."); }

WsField lockboxObject() { return object("lockbox", "Lockbox"); }

WsField lockboxPublicToken() {
    return str("token").gen(gen::ref("lockbox", {"public_token"})).desc(
        "The link's token (vhl_<uuid>_<secret>), the part of the fragment before the dot.");
}

const char* const kChangedPush =
    " Every state change pushes {\"command\": \"lockbox.changed\", \"data\": {lockbox_id, state}} (no requestId) to "
    "every signed-in session of the owner, device sessions included.";

}

std::vector<WsCommandUsage> lockboxCommands() {
    std::vector<WsCommandUsage> out;

    // ---- management ----
    out.push_back({
        .command = "lockbox.create",
        .description = std::string("Create a lockbox: a template the client is asked, the opener that will hold its "
                                   "private key, and how long the link works. Whoever creates it is its opener: a "
                                   "device session may only create a device opener (bound to its own device), a "
                                   "console session only a console opener (with the wrapped key). The plaintext token "
                                   "is returned here once; the creator builds the link <origin>/lockbox#<token>."
                                   "<base64url recipient key>.") + kChangedPush,
        .payload = {str("template").gen(gen::constant(R"({"v":1,"title":"Login","from":"Ops","message":"","fields":[{"id":"pass","label":"Password","kind":"password","required":true}],"allow_extra":false,"allow_note":false})"))
                        .desc("The template as UTF-8 JSON text, at most 16 KiB, stored and served verbatim (its "
                              "SHA-256 is bound into the envelope)."),
                    object("opener", "",
                           {str("kind").oneOf({"device", "console"}),
                            str("key_sha256").desc("64 hex digits: SHA-256 of the 65-byte uncompressed recipient key."),
                            str("wrap").opt().nullable().desc("console only (required there): the private key wrapped "
                                                              "in the browser, printable ASCII, at most 4096 bytes; "
                                                              "absent for device.")})
                        .gen(gen::constant(R"({"kind":"console","key_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","wrap":"wrapped"})"))
                        .desc("Who opens it."),
                    integer("expires_in_seconds").opt().nullable().min(1).desc(
                        "How long the link works; absent: lockbox.default_expiry_days. At most lockbox.max_expiry_days.")},
        .response = {lockboxObject().desc("The new lockbox, with its template and (console) wrap."),
                     str("public_token").desc("The plaintext token, returned only here."),
                     str("public_url_path").desc("/lockbox#<token>: append .<base64url recipient key> and the origin.")},
        .refusal_codes = lockboxRefusals({"lockbox_disabled", "lockbox_template_invalid", "lockbox_opener_invalid",
                                          "lockbox_expiry_invalid", "lockbox_limit_reached"}),
        .operation = "lockbox.create",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "lockbox.list",
        .description = "Lockboxes, metadata only (no template, no wrap): your own, or everyone's with scope all "
                       "(admin.lockbox.manage_all). Expired and lost rows are settled first.",
        .payload = {str("scope").opt().oneOf({"own", "all"}).desc("Default own.")},
        .response = {objectArray("lockboxes", "Lockbox")},
        .refusal_codes = lockboxRefusals({}),
        .operation = "lockbox.list",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "lockbox.get",
        .description = "One lockbox with its template; opener_wrap only for its owner. Someone else's lockbox is "
                       "not_found unless the caller holds admin.lockbox.manage_all.",
        .payload = {lockboxId()},
        .response = {lockboxObject()},
        .refusal_codes = lockboxRefusals({}),
        .operation = "lockbox.get",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "lockbox.collect",
        .description = "The sealed envelope (LBX1, standard base64) for its opener to decrypt locally: the owner, "
                       "and for a device opener only a session of the device that created it, for a console opener "
                       "only a console session. Does not wipe it (lockbox.purge does). manage_all never collects.",
        .payload = {lockboxId()},
        .response = {lockboxObject(), str("envelope").desc("Standard base64 of the LBX1 envelope.")},
        .refusal_codes = lockboxRefusals({"lockbox_not_sealed", "lockbox_lost"}),
        .operation = "lockbox.collect",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "lockbox.purge",
        .description = std::string("The owner confirms collection: sealed -> collected, and the node wipes its "
                                   "copy of the envelope.") + kChangedPush,
        .payload = {lockboxId()},
        .response = {lockboxObject()},
        .refusal_codes = lockboxRefusals({"lockbox_not_sealed"}),
        .operation = "lockbox.purge",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "lockbox.revoke",
        .description = std::string("Open or sealed -> revoked, wiping any envelope (the owner, or "
                                   "admin.lockbox.manage_all).") + kChangedPush,
        .payload = {lockboxId()},
        .response = {lockboxObject()},
        .refusal_codes = lockboxRefusals({"lockbox_closed"}),
        .operation = "lockbox.revoke",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "lockbox.delete",
        .description = "Removes a lockbox in a terminal state (collected, revoked, expired, lost): the owner, or "
                       "admin.lockbox.manage_all. An open or sealed one is revoked first.",
        .payload = {lockboxId()},
        .response = {str("id"), boolean("deleted")},
        .refusal_codes = lockboxRefusals({"lockbox_not_terminal"}),
        .operation = "lockbox.delete",
        .client_timeout = kDefaultTimeout,
    });

    // ---- the lockbox page (public: the /ws/lockbox socket, which runs only these two) ----
    out.push_back({
        .command = "lockbox.public.open",
        .description = "Open a lockbox link. Runs only on the /ws/lockbox handshake (no cookie, no session). A valid "
                       "token for a closed lockbox answers its state without the template; an unknown token is "
                       "not_found. Rate limited per client address and token: 20 per 5 minutes (ERROR without a code, \"Rate limit "
                       "exceeded. Try again in Ns.\").",
        .auth = "public",
        .payload = {lockboxPublicToken()},
        .response = {str("lockbox_id"),
                     str("state").oneOf({"open", "sealed", "collected", "revoked", "expired", "lost"}),
                     integer("expires_at").desc("Unix seconds."),
                     str("template").opt().desc("The template exactly as stored; only while open.")},
        .refusal_codes = lockboxRefusals({"error", "lockbox_disabled"}),
        .operation = "lockbox.public.open",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "lockbox.public.submit",
        .description = "Seal the answer: the envelope the page sealed to the link's key. One time: open -> sealed in "
                       "one atomic step; a second submit, or a lockbox no longer open, is lockbox_closed; a malformed "
                       "envelope (or one for another lockbox or template) lockbox_envelope_invalid. The node "
                       "validates structure only and never decrypts. Rate limited per client address and token: 6 per "
                       "15 minutes (ERROR without a code, as lockbox.public.open).",
        .auth = "public",
        .payload = {lockboxPublicToken(),
                    str("envelope").gen(gen::constant("TEJYMQ==")).desc("Standard base64 of the LBX1 envelope.")},
        .response = {integer("sealed_at").desc("Unix seconds.")},
        .refusal_codes = lockboxRefusals({"error", "lockbox_disabled", "lockbox_closed", "lockbox_envelope_invalid"}),
        .operation = "lockbox.public.submit",
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
