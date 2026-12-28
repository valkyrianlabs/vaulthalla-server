// ws book: share link management (core/src/protocols/ws/handler/share/Links.cpp → share::Manager), the contract
// identity and the protocol handshake (core/src/protocols/ws/handler/Meta.cpp).

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

// One permission override of a share role assignment (parsePermissionOverride in share/Links.cpp).
std::vector<WsField> sharePermissionOverrideFields() {
    return {uinteger("permission_id").opt().nullable().desc("The permission by id; or name it with "
                                                            "permission_qualified (or qualified)."),
            str("permission_qualified").opt().nullable().desc("Qualified permission name."),
            str("qualified").opt().nullable().desc("Alias of permission_qualified."),
            str("effect").opt().oneOf({"allow", "deny"}).desc("Case-insensitive; default allow."),
            str("glob_path").opt().desc("Path glob the override applies to; default \"/\"."),
            str("pattern").opt().desc("Alias of glob_path."),
            boolean("enabled").opt().nullable().desc("Default true.")};
}

// A vault role for the share's principal (parseRoleAssignment in share/Links.cpp): vault_role_id or vault_role_name.
std::vector<WsField> shareRoleAssignmentFields() {
    return {uinteger("vault_role_id").opt().nullable().gen(gen::ref("role.vault", {"id"})),
            str("vault_role_name").opt().nullable(),
            objectArray("permission_overrides", "", sharePermissionOverrideFields()).opt().nullable()};
}

WsField shareLinkObject() { return object("share", "ShareLink"); }

// Absent when the link can't be one (email-validated, no download, or a folder it may not list).
WsField directUrlPath() {
    return str("direct_url_path").opt().desc("/download/link?t=<token>: append to the origin for a link that downloads "
                                             "the file (a folder: its ZIP) with no page. Returned once, like the token.");
}

// The one to send. The two others are the same link in other forms, for clients that offer them.
WsField shareUrlPath() {
    return str("url_path").desc("The address to send, behind `origin`: /download/link?t=<token> for a public download "
                                "(it starts at once), else the link's page, /share#<token>. At a linked server it names this one "
                                "(&via=<node id>, .<node id>). Returned once, like the token.");
}

WsField shareOrigin() {
    return str("origin").nullable().desc("https://… the link opens at: the linked server's that hands it out, else this server's "
                                         "sharing.public_urls (the one the link was given). null: this server has no public address, so it is whatever the "
                                         "client is using.");
}

WsField shareLinkId() { return str("id").gen(gen::ref("share", {"id"})).desc("Share link id."); }

// Typed refusals (data.code): share::Manager and the handler refuse with ops::Denied (no permission, sharing off),
// ops::NotFound (no such link) and ops::Invalid (malformed request).
std::vector<std::string> shareLinkRefusals() { return {"denied", "not_found", "invalid", "unauthorized"}; }

// A link that opens at a linked server: it doesn't hand this one's out now, or its maker may not send files that way.
std::vector<std::string> shareServerRefusals(std::vector<std::string> codes) {
    codes.insert(codes.end(), {"proxy_unavailable", "proxy_denied"});
    return codes;
}

const std::vector<std::string>& shareLinkOps() {
    static const std::vector<std::string> ops = {"metadata", "list", "preview", "download", "upload", "mkdir",
                                                 "overwrite"};
    return ops;
}

// allowed_ops: a bitmask or the operation names (parseAllowedOps in share/Links.cpp).
WsField shareLinkAllowedOps() {
    return WsField{.name = "allowed_ops", .types = {"integer", "array"}, .generator = gen::oneOf({"metadata", "list",
                                                                                                "download"})}
        .alternatives({alt({"integer"}).min(0).desc("Bitmask, bit i = the i-th of metadata, list, preview, download, "
                                                     "upload, mkdir, overwrite."),
                       WsField{.types = {"array"}, .items = "string", .item_enum = shareLinkOps()}.desc(
                           "Operation names.")})
        .desc("A bitmask or a list of operation names.");
}

// The members create and update share (update: absent leaves a field alone, null clears an optional one; create:
// null is the same as absent).
std::vector<WsField> shareLinkMutableFields() {
    return {str("name").opt().nullable(),
            str("public_label").opt().nullable(),
            str("description").opt().nullable(),
            anyOf("expires_at", {"string", "integer", "null"})
                .opt()
                .alternatives({alt({"string"}).desc("Timestamp \"YYYY-MM-DD HH:MM:SS\" or ISO-8601, UTC."),
                               alt({"integer"}).desc("Epoch seconds.")})
                .desc("When the link stops working; null: never."),
            uinteger("max_downloads").opt().nullable(),
            uinteger("max_upload_files").opt().nullable(),
            uinteger("max_upload_size_bytes").opt().nullable(),
            uinteger("max_upload_total_bytes").opt().nullable(),
            str("duplicate_policy").opt().nullable().oneOf({"reject", "rename", "overwrite"}),
            strArray("allowed_mime_types").opt().nullable(),
            strArray("blocked_mime_types").opt().nullable(),
            strArray("allowed_extensions").opt().nullable(),
            strArray("blocked_extensions").opt().nullable(),
            anyOf("metadata", {"object", "string"})
                .opt()
                .alternatives({alt({"object"}).desc("Free-form JSON metadata, stored as given."),
                               alt({"string"}).desc("JSON text, stored as-is (text that does not parse reads back as {}).")})
                .desc("The link's free-form metadata; ShareLink.metadata returns it parsed."),
            throughField(),
            boolean("notify").opt().desc("Whether you are told when a download is complete, or stays interrupted for half an hour. Default true."),
            object("public_role_assignment", "", shareRoleAssignmentFields()).opt().nullable().desc(
                "The vault role every share session gets."),
            objectArray("recipient_role_assignments", "",
                        {str("email"),
                         object("role_assignment", "", shareRoleAssignmentFields()).opt().desc(
                             "The recipient's role (required unless sent as `role`)."),
                         object("role", "", shareRoleAssignmentFields()).opt().desc("Alias of role_assignment.")})
                .opt()
                .nullable()
                .desc("Email-validated recipients with their role; on update, replaces the list.")};
}

}

std::vector<WsCommandUsage> shareCommands() {
    std::vector<WsCommandUsage> out;

    auto createPayload = std::vector<WsField>{
        vaultId(),
        uinteger("root_entry_id").gen(gen::ref("fs.entry", {"id"})),
        str("root_path").gen(gen::ref("fs.entry", {"path"})),
        str("target_type").oneOf({"file", "directory"}),
        str("link_type").oneOf({"download", "upload", "access"}),
        str("access_mode").oneOf({"public", "email_validated"}).gen(gen::constant("public")),
        shareLinkAllowedOps()};
    for (auto& f : shareLinkMutableFields()) createPayload.push_back(std::move(f));
    out.push_back({
        .command = "share.link.create",
        .description = "Create a share link on a file or directory. The public token is returned once.",
        .payload = std::move(createPayload),
        .response = {shareLinkObject(), str("public_token"), shareOrigin(), shareUrlPath(), str("public_url_path"), directUrlPath(),
                     strArray("warnings").opt().desc(
                         "A vault that needs an identity check and allows share links (design/core/identity-gates.md): "
                         "\"Share links bypass the identity check and are not recommended for protected vaults.\"")},
        .refusal_codes = [] {
            auto codes = opsRefusals();
            codes.emplace_back("identity_check_shares_not_allowed");  // a protected vault that doesn't allow them
            return shareServerRefusals(std::move(codes));
        }(),
        .operation = "shares.create",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "share.link.get",
        .description = "One share link the caller may manage (no token material).",
        .payload = {shareLinkId()},
        .response = {shareLinkObject()},
        .refusal_codes = shareLinkRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "share.link.list",
        .description = "Share links: of one vault (vault_id, needs the vault's share-management permission) or "
                       "created by the caller. offset is turned into a page when limit is given.",
        .payload = {uinteger("vault_id").opt().nullable().gen(gen::ref("vault", {"id"})),
                    str("sort").opt().nullable().desc("A column name."),
                    str("filter").opt().nullable(),
                    uinteger("limit").opt().nullable(),
                    uinteger("page").opt().nullable(),
                    uinteger("offset").opt().nullable(),
                    str("direction").opt().nullable().oneOf({"asc", "desc"}).desc("Case-insensitive.")},
        .response = {objectArray("shares", "ShareLink"),
                     strArray("warnings").opt().desc(
                         "vault_id names a vault that needs an identity check (design/core/identity-gates.md): \"Share "
                         "links bypass the identity check and are not recommended for protected vaults.\"")},
        .refusal_codes = shareLinkRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    {
        auto payload = std::vector<WsField>{shareLinkId(),
                                            str("link_type").opt().nullable().oneOf({"download", "upload", "access"}),
                                            str("access_mode").opt().nullable().oneOf({"public", "email_validated"}),
                                            shareLinkAllowedOps().opt().nullable()};
        for (auto& f : shareLinkMutableFields()) payload.push_back(std::move(f));
        out.push_back({
            .command = "share.link.update",
            .description = "Patch a share link: absent members are left alone, null clears an optional one. "
                           "recipient_role_assignments (when present) replaces the recipients. vault_id, root_entry_id, "
                           "root_path, target_type, counters and timestamps are immutable (refused).",
            .payload = std::move(payload),
            .response = [] {
                std::vector<WsField> r{shareLinkObject()};
                for (auto f : {str("public_token"), shareOrigin(), shareUrlPath(), str("public_url_path"), directUrlPath()}) r.push_back(f.opt());
                r[1] = r[1].desc("This and what follows only when `through` moved the link: a new one, returned once. The old one, at the old "
                          "address, has stopped working.");
                return r;
            }(),
            .refusal_codes = shareServerRefusals(shareLinkRefusals()),
                .client_timeout = kDefaultTimeout,
        });
    }

    out.push_back({
        .command = "share.link.rotate_token",
        .description = "Issue a new public token (returned once); the old URL and every session of the link stop "
                       "working.",
        .payload = {shareLinkId()},
        .response = {shareLinkObject(), str("public_token"), shareOrigin(), shareUrlPath(), str("public_url_path"), directUrlPath()},
        .refusal_codes = shareServerRefusals(shareLinkRefusals()),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "share.address.suggestions",
        .description = "Addresses this server probably has and nobody added yet: the domain `vh setup nginx` set up, and what passkeys are "
                       "used at. For a super admin to add to sharing.public_urls.",
        .payload = {},
        .response = {strArray("addresses")},
        .refusal_codes = {"denied", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "share.through.options",
        .description = "The \"Share through\" menu for share links and packages: this server first, then the linked servers that hand out "
                       "its links (Proxy Mirror), each with its public addresses, and why one can't be used now.",
        .payload = {uinteger("vault_id").opt().nullable().gen(gen::ref("vault", {"id"})).desc(
            "The vault the files are in: sharing them through a linked server takes a permission there.")},
        .response = {objectArray("servers", "",
                                 {str("node_id").nullable().desc("null: this server, always the first."),
                                  uinteger("peer").nullable().desc("The linked server's id (peer.*)."), str("name"),
                                  strArray("addresses").desc("The first one is the server's default. Empty for this server: its links have "
                                                             "the address the client uses, and may only open in its own network."),
                                  str("problem")
                                      .nullable()
                                      .oneOf({"update", "off", "asked", "declined", "no_address", "denied", "away"})
                                      .desc("null: links can be given to it. off: not allowed here yet (listed for super admins only). "
                                            "asked: allowed here, and nobody has answered there. declined: switched off there. "
                                            "no_address: it has none. update: its version can't. denied: the caller may not share this "
                                            "vault's files that way. away: it isn't connected; a link given to it opens once it is."),
                                  str("message").nullable().desc("The problem in words."),
                                  str("fix").nullable().oneOf({"allow", "add_address"}).desc(
                                      "What the caller could do. allow: peer.proxy.set {peer, allow: true}. add_address: a public address "
                                      "for this server (sharing.public_urls).")})},
        .refusal_codes = {"denied", "not_found", "invalid", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "share.address.check",
        .description = "Whether links open at their address: this server asks it over the internet for a number only it can answer. "
                       "For share links and packages alike. An answer holds for half a minute.",
        .payload = {str("node_id").opt().nullable().desc("A linked server; null: this one."),
                    str("address").opt().nullable().desc("Which address of that server; null: its first. Super admins may ask about one "
                                                         "this server doesn't have yet, before adding it to sharing.public_urls.")},
        .response = {str("state").oneOf({"opens", "opens_inside", "no_address", "no_name", "no_answer", "certificate", "elsewhere", "away"})
                         .desc("opens: it leads here, over a public address. opens_inside: it does, but from here that is a private "
                               "address, so outside is another matter. no_address: none is set (sharing.public_urls). no_name: the "
                               "name isn't known. no_answer: nothing answers, which many home routers do to their own address. "
                               "certificate: browsers warn. elsewhere: something else answers. away: the linked server doesn't "
                               "reach this one now."),
                     str("origin").nullable(), str("message").desc("For whoever is about to send a link.")},
        .refusal_codes = {"denied", "invalid", "unauthorized", "conflict", "proxy_away"},
        .client_timeout = std::chrono::seconds(30),
    });

    out.push_back({
        .command = "share.through.room",
        .description = "What the quota for links leaves at a linked server that hands out this one's (Proxy Mirror), so that whoever is about to give "
                       "it something bigger hears of it first. This server asks it. A server's own links have no quota. A download or an "
                       "upload there that has no room is refused before it starts; the maker of the link is told, with the unsolicited frame "
                       "{\"command\": \"share.download.refused\", \"data\": {\"share_id\", \"share_name\", \"package\", \"vault_id\", \"server\": its name, "
                       "\"refused\": ShareRefusal}} (no requestId), once an hour at most for each link.",
        .payload = {str("node_id").gen(gen::constant("0123456789abcdef")).desc("The linked server, as in share.through.options.")},
        .response = {object("quota", "ShareQuota").nullable().desc("null: it has none.")},
        .refusal_codes = {"denied", "invalid", "unauthorized", "conflict", "proxy_away"},
        .client_timeout = std::chrono::seconds(20),
    });

    out.push_back({
        .command = "share.transfer.list",
        .description = "The downloads of a share link or a package: those that run, then the latest first. For whoever may see the link.",
        .payload = {str("share_id").gen(gen::ref("share", {"id"})).desc("The link's id, or the package's."),
                    uinteger("limit").opt().desc("At most 500. Default 100. The server keeps the latest 500 of a link.")},
        .response = {objectArray("transfers", "ShareTransfer"), boolean("notify")},
        .refusal_codes = shareLinkRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "share.transfer.notices",
        .description = "What you were told about downloads of your own links and packages since a point in time, oldest first: that one is "
                       "complete, or has been interrupted for half an hour. A session that is signed in when it happens gets the "
                       "unsolicited frame {\"command\": \"share.transfer.noticed\", \"data\": {\"notice\": ShareTransferNotice}} (no "
                       "requestId). Links whose `notify` is off say nothing, and no link more than 20 times a day.",
        .payload = {integer("since").gen(gen::constant("0")).desc("Epoch seconds: the `now` of the last answer."),
                    uinteger("limit").opt().desc("At most 500. Default 100.")},
        .response = {objectArray("notices", "ShareTransferNotice"), integer("now")},
        .refusal_codes = {"denied", "invalid", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "share.link.revoke",
        .description = "Revoke a share link; its sessions end on their next request.",
        .payload = {str("id").gen(gen::ref("share", {"id"}))},
        .response = {boolean("revoked")},
        .refusal_codes = opsRefusals(),
        .operation = "shares.revoke",
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

std::vector<WsCommandUsage> metaCommands() {
    const auto contractIdentity = [](std::string name) {
        return object(std::move(name), "",
                      {uinteger("contract_version"), str("contract_hash"), str("ws_hash"), str("models_hash")});
    };
    const auto versionText = [](std::string name) {
        return str(std::move(name)).desc("At most 64 printable ASCII characters.");
    };
    return {{
        .command = "meta.hello",
        .description = "The protocol handshake, first thing after connecting (after sign-in on the web socket; "
                       "allowed where meta.contract.get is: signed-in web, paired device and pairing-only sessions, "
                       "never an unauthenticated or share session). The client says what it is and the protocol "
                       "range it speaks; the daemon answers its own name and version, the protocol version this "
                       "session now speaks (the newest both speak; kProtocolMin without a range, as for a session "
                       "that never says hello), its own range, its capabilities, every command it registers and its "
                       "contract identity. No overlap: ERROR protocol_unsupported with data {code, server_min, "
                       "server_max, server_version}. A paired device's client.version refreshes its app_version.",
        .auth = "session",
        .input = "payload",
        .payload = {object("client", "", {versionText("name").opt(), versionText("version").opt()})
                        .opt()
                        .desc("Who is connecting (\"Vaulthalla Desktop\", \"0.4.0\"): kept on the session for "
                              "the logs."),
                    object("protocol", "", {uinteger("min").opt(), uinteger("max").opt()})
                        .opt()
                        .desc("The protocol versions the client speaks; a missing bound is the server's.")},
        .response = {object("server", "", {str("name").oneOf({"vaulthalla"}), str("version")})
                         .desc("The daemon's product version (VH_VERSION)."),
                     object("protocol", "", {uinteger("version"), uinteger("min"), uinteger("max")})
                         .desc("version: what this session speaks from now on; min/max: the daemon's range."),
                     strArray("capabilities").desc("Capability names, sorted (vh_usage --json `capabilities`)."),
                     strArray("commands").desc("Every ws command this daemon registers, sorted."),
                     contractIdentity("contract").desc("What meta.contract.get answers."),
                     str("console_url").nullable().desc("https://host[:port] of the web console: email.base_url, else the first https address "
                                                        "passkeys are used at (auth.webauthn.origins), else the first of sharing.public_urls. null: none "
                                                        "is set, or nobody is signed in on this connection.")},
        .refusal_codes = {"invalid", "protocol_unsupported"},
        .client_timeout = kDefaultTimeout,
    }, {
        .command = "meta.contract.get",
        .description = "The contract this daemon was built from: contract_version, contract_hash (the whole "
                       "document vh_usage --json publishes), ws_hash (the ws command book, what the web console "
                       "is generated from) and models_hash (the model shapes the book refers to). Read-only, no "
                       "secrets; needs a signed-in session (no build fingerprinting before login).",
        .auth = "session",
        .input = "none",
        .response = {uinteger("contract_version"), str("contract_hash"), str("ws_hash"), str("models_hash")},
        .client_timeout = kDefaultTimeout,
    }};
}

}
