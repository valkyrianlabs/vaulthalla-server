// ws book: packages (design/sharing/packages.md; core/src/protocols/ws/handler/share/Packages.cpp ->
// share::packages), files and folders of one vault put together for one person, who gets them as one download. The
// package.public.* commands are the recipient's page: they run on a socket nobody is signed in on, carry the tokens
// they need, and leave the socket's session as it is.

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

std::vector<std::string> packageRefusals(std::vector<std::string> codes = {}) {
    auto out = opsRefusals();
    out.insert(out.end(), codes.begin(), codes.end());
    return out;
}

WsField packageId() { return str("id").gen(gen::ref("package", {"id"})).desc("The package's id."); }

WsField packageObject() { return object("package", "Package"); }

std::vector<WsField> packageLink() {
    return {str("origin").nullable().desc("https://… of the linked server that hands it out, else this server's sharing.public_url; null: this "
                                         "server has no public address, so it is whatever the client is using."),
            str("url_path").desc("/gift#<token>, or /gift#<token>.<node id> at a linked server: append to the origin. The token is the "
                                 "credential.")};
}

WsField packageVia() {
    return str("via").opt().desc("The node id behind the token, when the package is at a linked server: this one asks it.");
}

WsField packageKind() {
    return str("kind").opt().nullable().oneOf({"share_link"}).desc(
        "What the token opens: a share link that is just a download, shown as a package of one thing. Absent: a package.");
}

// What create and update share. update: absent leaves a field as it is.
std::vector<WsField> packageFields(const bool creating) {
    auto name = str("name").desc("Its title for the recipient, and the name of the download. 1 to 160 characters.");
    auto picks = objectArray("picks", "",
                             {uinteger("entry_id").gen(gen::ref("fs.entry", {"id"})),
                              boolean("include").gen(gen::constant("true")).desc(
                                  "true: taken in, with everything in it. false: left out again.")})
                     .gen(gen::constant("[]"))
                     .desc("At most 2000. The nearest pick on an entry's path decides: its own, else that of the closest folder "
                           "above it. What the picks come to now is written down as the package's contents, at most "
                           "50000 files and folders; what is put into a picked folder later isn't in it until picks are "
                           "sent again.");
    std::vector<WsField> out;
    out.push_back(creating ? name.gen(gen::constant("Films")) : name.opt());
    out.push_back(creating ? picks : picks.opt());
    out.push_back(str("recipient").opt().desc("Whom it is for, as they are greeted. At most 160 characters."));
    out.push_back(str("sender").opt().desc("Whom it is from. At most 160 characters."));
    out.push_back(str("message").opt().desc("Shown above the contents. At most 2000 characters."));
    out.push_back(anyOf("until", {"string", "integer", "null"})
                      .opt()
                      .alternatives({alt({"string"}).desc("Timestamp \"YYYY-MM-DD HH:MM:SS\" or ISO-8601, UTC."),
                                     alt({"integer"}).desc("Epoch seconds.")})
                      .desc("When its link stops working; null: when somebody ends it."));
    out.push_back(strArray("emails").opt().desc(
        "Who may open it, with a one-time code sent to them; none: whoever has the link. At most 50."));
    out.push_back(str("via").opt().nullable().desc("The node id of the linked server that hands it out (package.options servers): its "
                                                   "link then has that server's address. null: this server does."));
    out.push_back(boolean("notify").opt().desc("Whether you are told when a download is complete, or stays interrupted for half an hour. Default true."));
    out.push_back(boolean("draft").opt().desc(
        creating ? "true: keep it to work on; its link doesn't work yet. Default true."
                 : "false: from now on its link works. A package that was sent stays sent."));
    return out;
}

std::vector<std::string> packageSaveRefusals() {
    return packageRefusals({"share_email_unavailable", "identity_check_shares_not_allowed", "package_server_unavailable",
                            "package_server_denied"});
}

std::vector<WsField> packageSaved() {
    return {packageObject(), object("link", "", packageLink())
                                 .nullable()
                                 .desc("null while it is a draft or its server is away, and for anybody but its sender.")};
}

WsField packageToken() {
    return str("token").gen(gen::ref("package", {"public_token"})).desc("The link's token, the fragment of its address.");
}

WsField packageSessionToken() {
    return str("session_token").gen(gen::ref("package_challenge", {"session_token"}, "own")).desc("From package.public.code.");
}

std::vector<WsField> packageOpened() {
    return {str("status").oneOf({"ready", "email_required"}),
            object("package", "PackageForRecipient").opt().desc("Once ready. Nothing is told before.")};
}

}

std::vector<WsCommandUsage> packageCommands() {
    std::vector<WsCommandUsage> out;

    out.push_back({
        .command = "package.options",
        .description = "What can be done for a package: whether this server can confirm an address by email, and which linked "
                       "servers can hand one out.",
        .input = "payload",
        .response = {object("email", "",
                            {boolean("available"),
                             str("reason").nullable().oneOf({"not_configured", "disabled"}).desc(
                                 "Why not: no email delivery is set up (vh email), or the operator switched email-verified "
                                 "links off (sharing.enable_email_validated).")}),
                     str("origin").nullable().desc("This server's own public address (sharing.public_url)."),
                     objectArray("servers", "",
                                 {str("node_id"), str("name"), str("url").nullable(),
                                  boolean("share_links").desc("Share links that are just a download too (share.link.create via).")})
                         .desc("Linked servers a package can be given to: switched on on both (peer.packages.set)."),
                     intArray("server_vaults")
                         .desc("Ids of the vaults whose files the caller may send through them: that takes the permission "
                               "share.through_server on the vault's files and folders.")},
        .refusal_codes = packageRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.list",
        .description = "The caller's packages, and every package of the vaults whose sharing they manage; newest first.",
        .input = "payload",
        .response = {objectArray("packages", "Package")},
        .refusal_codes = packageRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.get",
        .description = "One package, with what was picked for it. Only its sender sees what is in it. A vault that needs an "
                       "identity check asks its sender for it.",
        .payload = {packageId()},
        .response = {packageObject(),
                     objectArray("picks", "",
                                 {uinteger("entry_id"), boolean("include"), str("name"), str("path"),
                                  str("type").oneOf({"file", "directory"}), uinteger("files"), uinteger("size_bytes")})
                         .desc("What was picked, where it is now, with all it holds now. A file that was replaced by a new one of "
                               "its name counts as picked; what was left out leaves out both, the old one and the new one."),
                     strArray("missing_paths").desc("Packed files that can't be sent any more, by their path in the package: "
                                                    "deleted, or not readable by whoever packed them. At most 100."),
                     strArray("changed_paths").desc("Those with new content since. At most 100."),
                     objectArray("moved_paths", "", {str("path").desc("In the package."), str("to").desc("In the vault, now.")})
                         .desc("Those that were moved or renamed in the vault. At most 100."),
                     uinteger("added").desc("Files in the picked folders that aren't in the package: packing it again takes them in."),
                     strArray("added_paths").desc("Where they would be in the package. At most 100.")},
        .refusal_codes = packageRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    {
        auto payload = packageFields(true);
        payload.insert(payload.begin(), vaultId());
        out.push_back({
            .command = "package.create",
            .description = "Pack files and folders of one vault. Takes, for each of them, the right to read it and to share it.",
            .payload = std::move(payload),
            .response = packageSaved(),
            .refusal_codes = packageSaveRefusals(),
            .client_timeout = std::chrono::seconds(60),
        });
    }
    {
        auto payload = packageFields(false);
        payload.insert(payload.begin(), packageId());
        out.push_back({
            .command = "package.update",
            .description = "Change a package: absent members are left alone. Its link stays the same. Sessions of people who "
                           "may no longer open it end.",
            .payload = std::move(payload),
            .response = packageSaved(),
            .refusal_codes = packageSaveRefusals(),
            .client_timeout = std::chrono::seconds(60),
        });
    }

    out.push_back({
        .command = "package.pause",
        .description = "Its link stops working, downloads that run included, until its sender resumes it (package.resume).",
        .payload = {packageId()},
        .response = {boolean("paused")},
        .refusal_codes = packageRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.resume",
        .description = "The link of a paused package works again. Its sender only, who needs the right to share the files still.",
        .payload = {packageId()},
        .response = {boolean("paused")},
        .refusal_codes = packageRefusals({"share_email_unavailable", "identity_check_shares_not_allowed", "package_server_denied"}),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.end",
        .description = "Its link stops working for good. The package stays in the list until it is deleted.",
        .payload = {packageId()},
        .response = {boolean("ended")},
        .refusal_codes = packageRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.delete",
        .description = "Delete a package and its link. The files it was made of are not touched.",
        .payload = {packageId()},
        .response = {boolean("deleted")},
        .refusal_codes = packageRefusals(),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.link",
        .description = "Its link, to copy it again. A draft's doesn't work yet.",
        .payload = {packageId()},
        .response = packageLink(),
        .refusal_codes = packageRefusals({"package_server_unavailable", "package_server_denied"}),
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.link.replace",
        .description = "Give it a new link. The old one, and every session opened with it, stop working at once.",
        .payload = {packageId()},
        .response = packageLink(),
        .refusal_codes = packageRefusals({"package_server_unavailable", "package_server_denied"}),
        .client_timeout = kDefaultTimeout,
    });

    // ---- the recipient's page (public) ----
    out.push_back({
        .command = "package.public.open",
        .description = "Open a package's link. Unknown, paused, over, ended, replaced and empty are one answer: "
                       "package_unavailable. Rate limited per client address and token: 30 per 5 minutes.",
        .auth = "public",
        .payload = {packageToken(),
                    str("session_token").opt().desc("Of somebody who confirmed their address in this browser before."), packageVia(), packageKind()},
        .response = packageOpened(),
        .refusal_codes = {"invalid", "conflict", "package_unavailable", "package_server_away"},
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "package.public.code",
        .description = "Send a one-time code to an address. The answer is the same whether or not the package is for that "
                       "address; only then is a code sent, by this server's own email. Rate limited per client address and "
                       "token: 5 per 15 minutes.",
        .auth = "public",
        .payload = {packageToken(), str("email").gen(gen::email()), packageVia(), packageKind()},
        .response = {str("challenge_id"), str("session_token").desc("Good for the package once the code is confirmed.")},
        .refusal_codes = {"invalid", "conflict", "package_unavailable", "package_server_away", "share_email_unavailable"},
        .client_timeout = std::chrono::seconds(30),
    });
    out.push_back({
        .command = "package.public.confirm",
        .description = "Confirm an address with the code that was sent to it. The session is then good for a week after it "
                       "was last used. Rate limited per client address and token: 8 per 15 minutes.",
        .auth = "public",
        .payload = {packageToken(), packageSessionToken(), str("challenge_id").gen(gen::ref("package_challenge", {"id"}, "own")),
                    str("code").gen(gen::pattern("{9}{9}{9}{9}{9}{9}")).desc("The six digits from the email."), packageVia(), packageKind()},
        .response = packageOpened(),
        .refusal_codes = {"invalid", "conflict", "package_code_refused", "package_unavailable", "package_server_away"},
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
