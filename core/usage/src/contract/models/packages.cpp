// ws models: packages (design/sharing/packages.md), serialized by protocols::ws::handler::share::Packages and
// PackageVisitor (core/src/protocols/ws/handler/share/Packages.cpp).

#include "models.hpp"

namespace vh::contract::ws::detail {

namespace {

WsField packageItems() {
    return objectArray("items", "",
                       {str("name"), str("type").oneOf({"file", "directory"}), uinteger("files").desc("Files in it; 1 for a file."),
                        uinteger("size_bytes")})
        .desc("What is at the top of the package, each with everything in it that can be sent now.");
}

}

std::vector<WsModel> packageModels() {
    std::vector<WsModel> out;

    out.push_back(model("Package",
        "A package as the people who send it, or manage sharing in its vault, see it. Never carries its token "
        "(package.link does).",
        {str("id"),
         uinteger("vault_id"),
         str("name"),
         str("recipient"),
         str("sender"),
         str("message").nullable().desc("null for somebody who isn't its sender."),
         str("state").oneOf({"draft", "active", "paused", "expired", "ended"}),
         str("until").nullable().desc("ISO-8601 UTC; null: until somebody ends it."),
         strArray("emails").desc("Who may open it with a one-time code; none: whoever has the link."),
         object("via", "", {str("node_id"), str("name"),
                            str("url").nullable().desc("null: that server doesn't hand out packages of this one at the moment.")})
             .nullable()
             .desc("The linked server whose address its link has; null: this server's own."),
         boolean("via_denied").desc("true: its sender may not send files of the vault through a linked server any more, so its link there "
                                    "doesn't open. It can be given back to this server (package.update via: null)."),
         packageItems().desc("As in PackageForRecipient; empty for somebody who isn't its sender."),
         uinteger("files"),
         uinteger("size_bytes"),
         uinteger("missing").desc("Packed files that can't be sent any more: deleted, or whoever packed them may no longer read "
                                  "them. The download goes out without them. 0 once it has ended."),
         uinteger("changed").desc("Packed files with new content since; the new content is sent. 0 for somebody who isn't its sender."),
         uinteger("moved").desc("Packed files that lie somewhere else in the vault now, or have another name there; they are sent "
                                "as they were packed. 0 for somebody who isn't its sender."),
         uinteger("opens"),
         uinteger("downloads"),
         str("last_download_at").nullable(),
         str("created_at").desc("ISO-8601 UTC."),
         str("packed_at").desc("ISO-8601 UTC: when its contents were last written down."),
         str("owner").desc("Name of the account that made it."),
         boolean("mine"),
         boolean("notify").desc("Whether its sender is told when a download is complete or stays interrupted."),
         object("transfers", "ShareTransfers")}));

    out.push_back(model("PackageForRecipient",
        "A package as the person it is for sees it: nothing about the vault, and nothing outside the package.",
        {str("name"),
         str("recipient"),
         str("sender"),
         str("message"),
         str("until").nullable().desc("ISO-8601 UTC; null: no end was set."),
         packageItems(),
         uinteger("files"),
         uinteger("size_bytes"),
         str("filename").desc("The name of the download: a ZIP, or the file itself when the package is a single file."),
         str("download_path").desc("/download/package?t=<token>, with via=<node id> for one of a linked server: append to the origin. "
                                   "Ranges continue it.")}));

    return out;
}

}
