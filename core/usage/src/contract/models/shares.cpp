// ws models: link sharing. Share links (core/src/share/Link.cpp toManagementJson / toPublicJson, without token
// material) and the share session's view of entries (core/src/protocols/ws/handler/{fs/Storage,share/Upload}.cpp).

#include "models.hpp"

namespace vh::contract::ws::detail {

namespace {

std::vector<std::string> shareModelOps() {
    return {"metadata", "list", "preview", "download", "upload", "mkdir", "overwrite"};
}

WsField shareModelAllowedOps() {
    return uinteger("allowed_ops").desc("Bitmask of operations, bit i = the i-th of: " + [] {
        std::string out;
        for (const auto& op : shareModelOps()) out += (out.empty() ? "" : ", ") + op;
        return out;
    }() + ".");
}

WsField shareModelMetadata() {
    return object("metadata").desc("The link's free-form JSON metadata (the creator's; {} when none or unparsable).");
}

}

std::vector<WsModel> shareModels() {
    std::vector<WsModel> out;

    out.push_back(model("ShareLink",
        "A share link as its managers see it: share::Link::toManagementJson() (core/src/share/Link.cpp) without "
        "token_lookup_id, via protocols::ws::handler::share::Links::managementJson.",
        {str("id"),
         uinteger("vault_id"),
         uinteger("root_entry_id"),
         str("root_path").desc("Vault-relative path of the shared file or directory."),
         str("target_type").oneOf({"file", "directory"}),
         str("link_type").oneOf({"download", "upload", "access"}),
         str("access_mode").oneOf({"public", "email_validated"}),
         objectArray("recipients", "",
                     {str("email").nullable().desc("Null: added before the server kept addresses, and not used since."),
                      uinteger("vault_role_id")})
             .desc("Who may open an email-validated link."),
         uinteger("vault_role_id").nullable().desc("The role a public link's visitors get."),
         shareModelAllowedOps(),
         str("name").nullable(),
         str("public_label").nullable(),
         str("description").nullable(),
         uinteger("created_by").desc("User id."),
         uinteger("updated_by").nullable(),
         uinteger("revoked_by").nullable(),
         str("created_at").desc("ISO-8601 UTC."),
         str("updated_at").desc("ISO-8601 UTC."),
         str("expires_at").nullable().desc("ISO-8601 UTC; null: never."),
         str("revoked_at").nullable(),
         str("disabled_at").nullable(),
         str("last_accessed_at").nullable(),
         uinteger("access_count"),
         uinteger("download_count"),
         uinteger("upload_count"),
         uinteger("max_downloads").nullable(),
         uinteger("max_upload_files").nullable(),
         uinteger("max_upload_size_bytes").nullable(),
         uinteger("max_upload_total_bytes").nullable(),
         str("duplicate_policy").oneOf({"reject", "rename", "overwrite"}),
         strArray("allowed_mime_types"),
         strArray("blocked_mime_types"),
         strArray("allowed_extensions"),
         strArray("blocked_extensions"),
         object("through", "ShareThrough"),
         boolean("notify").desc("Whether its maker is told when a download is complete or stays interrupted."),
         object("transfers", "ShareTransfers"),
         shareModelMetadata()}));

    out.push_back(model("ShareThrough",
        "Where a share link or a package opens, and what is in the way (share::through::Standing, design/sharing/proxy-mirror.md).",
        {str("node_id").nullable().desc("The linked server that hands it out; null: this one."),
         str("name").desc("What that server is called."),
         str("address").nullable().desc("https://host[:port]. null: this server has no public address, so it is whatever its maker uses."),
         str("problem")
             .nullable()
             .oneOf({"unlinked", "update", "off", "asked", "declined", "no_address", "stopped", "denied", "address_gone", "away"})
             .desc("null: nothing. away: that server isn't connected right now, and the link opens again as soon as it is. address_gone: "
                   "the address isn't one of that server's any more. The others as in share.through.options; with them it doesn't open "
                   "there, and moving it (`through` of share.link.update, package.update) is the way out."),
         str("message").nullable().desc("The problem in words, for whoever sent it.")}));

    out.push_back(model("ShareTransfers",
        "What became of the downloads of a share link or a package, in short (design/sharing/transfers.md). A download that was "
        "interrupted and went on is one.",
        {uinteger("running"),
         uinteger("interrupted"),
         uinteger("complete"),
         object("latest", "ShareTransfer").nullable().desc("One that runs now, else the one that moved last; null: nobody downloaded it "
                                                           "since the server keeps this record (1.44)."),
         object("refused", "ShareRefusal").nullable().desc("The last download or upload that a linked server refused for its quota, in the last "
                                                           "week; null: none, or something has begun since, or the link opens elsewhere now.")}));

    out.push_back(model("ShareQuota",
        "What a server's quota leaves for the links of linked servers it hands out (sharing.max_share_bandwidth_volume in the last "
        "period). What starts has its bytes put aside, so `left` is free for something new.",
        {uinteger("volume"), uinteger("left"), str("period").oneOf({"1d", "1w", "1m"})}));

    out.push_back(model("ShareRefusal",
        "A download or an upload that never began: the linked server the link opens at (`through`) has a quota for links and gifts, and "
        "no room for it. `through.name` is whose administrator can help.",
        {integer("at"), boolean("upload"), uinteger("needs").desc("Bytes."), uinteger("left").desc("What there was left of volume."), uinteger("volume"),
         str("period").oneOf({"1d", "1w", "1m"}).desc("volume is for this long: a day, a week, a month (30 days)."),
         integer("room").nullable().desc("When there should be enough again. null: never, with that setting."),
         str("reference").desc("What the visitor was shown. That server's audit trail and log have it.")}));

    out.push_back(model("ShareTransfer",
        "One download through a share link or a package, over however many connections and visits it takes.",
        {uinteger("id"),
         str("share_id"),
         str("name").desc("What it is called where it arrives."),
         str("email").nullable().desc("The address they confirmed; null: a link that anybody may open."),
         str("user_agent").nullable(),
         uinteger("size_bytes"),
         uinteger("sent_bytes").desc("How much of it was sent. What was sent twice counts once."),
         uinteger("speed").nullable().desc("Bytes a second; null unless it runs."),
         str("state").oneOf({"running", "interrupted", "complete"}).desc(
             "complete: every byte was sent. interrupted: it stopped, and may still go on where it did."),
         str("reason").nullable().oneOf({"left", "stalled", "link_closed", "server_stopped", "unreadable"}).desc(
             "Why it is interrupted. left: the other end closed the connection, or it broke off. stalled: nothing was taken for too "
             "long. link_closed: the link was paused, ended or changed. unreadable: a file couldn't be read."),
         uinteger("resumes").desc("How often it went on after an interruption."),
         integer("started_at").desc("Epoch seconds, as all times here."),
         integer("moved_at").desc("When the last byte went out."),
         integer("ended_at").nullable().desc("When it was complete, or stopped.")}));

    out.push_back(model("ShareTransferNotice",
        "What whoever made a link is told about a download of it.",
        {uinteger("id").desc("The download's; it can be told about twice, interrupted and then complete."),
         str("kind").oneOf({"complete", "interrupted"}),
         integer("at").desc("When they were told, epoch seconds."),
         str("share_id"),
         str("share_name").desc("The link's or package's name; may be empty."),
         boolean("package"),
         uinteger("vault_id"),
         object("transfer", "ShareTransfer")}));

    out.push_back(model("SharePublicLink",
        "A share link's public view, what a share session sees: share::Link::toPublicJson() (core/src/share/Link.cpp) "
        "via protocols::ws::handler::share::Sessions::publicLinkJson.",
        {str("id"),
         str("root_path"),
         str("target_type").oneOf({"file", "directory"}),
         str("link_type").oneOf({"download", "upload", "access"}),
         str("access_mode").oneOf({"public", "email_validated"}),
         shareModelAllowedOps(),
         str("public_label").nullable(),
         str("expires_at").nullable().desc("ISO-8601 UTC; null: never."),
         shareModelMetadata(),
         uinteger("effective_allowed_ops").opt().desc(
             "Once the session is ready: the operations it may actually run (allowed_ops narrowed by the share's "
             "role and the server's policy), as a bitmask like allowed_ops.")}));

    out.push_back(model("ShareEntry",
        "A file or directory inside a share, as the share session sees it (share-relative path, no ownership): "
        "protocols::ws::handler::fs::Storage::shareEntryJson.",
        {uinteger("id"),
         str("name"),
         str("path").desc("Share-relative path (\"/\" is the share root)."),
         str("type").oneOf({"file", "directory"}),
         uinteger("size_bytes"),
         str("created_at").desc("ISO-8601 UTC."),
         str("updated_at").desc("ISO-8601 UTC."),
         uinteger("file_count").opt().desc("Directories."),
         uinteger("subdirectory_count").opt().desc("Directories."),
         str("mime_type").opt().nullable().desc("Files (always sent, null when unknown)."),
         object("preview", "PreviewPlan").opt().desc("Files; the share's capabilities still gate each lane.")}));

    out.push_back(model("ShareUploadedFile",
        "The file a finished share upload created, as the share sees it: "
        "protocols::ws::handler::share::Upload::uploadedFileJson.",
        {uinteger("id"),
         str("name"),
         str("path").desc("Share-relative path."),
         str("type").oneOf({"file"}),
         uinteger("size_bytes"),
         str("mime_type").nullable()}));

    return out;
}

}
