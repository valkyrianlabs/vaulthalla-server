// ws models: fs. Filesystem entries (core/src/fs/model/{Entry,File,Directory,Symlink}.cpp to_json) and the preview
// plan files carry (core/src/preview/Plan.cpp).

#include "models.hpp"

namespace vh::contract::ws::detail {

namespace {

// fs::model::to_json(Entry): the members every entry serializes, whatever its kind.
std::vector<WsField> fsModelEntryBaseFields() {
    return {
        uinteger("id"),
        str("name"),
        str("path").desc("Vault-relative path."),
        str("abs_path").desc("The entry's path on the Vaulthalla mount (fuse path)."),
        uinteger("size_bytes"),
        boolean("is_hidden"),
        boolean("is_system"),
        str("created_at").desc("ISO-8601 UTC (\"2026-10-20T12:00:00Z\")."),
        str("updated_at").desc("ISO-8601 UTC."),
        integer("parent_id").opt().desc("Absent for the vault root."),
        integer("vault_id").opt(),
        integer("created_by").opt().desc("User id."),
        integer("last_modified_by").opt().desc("User id."),
        integer("owner_uid").opt(),
        integer("group_gid").opt(),
        uinteger("inode").opt(),
        uinteger("mode").opt().desc("POSIX mode bits."),
        str("metadata_version").desc(
            "Opaque version of the entry's own metadata (\"m<id>-<hex16>\"): a hash of vault, parent, name, mode, "
            "owner, group and updated_at, so it changes on rename, move, mode change and any updated_at change and "
            "matches again only for the same metadata. Compare for equality only."),
        str("content_version").opt().desc(
            "Files only: the strong generation ETag GET /download/content serves for the current bytes, exactly "
            "(quotes included; usable as If-Match / If-None-Match / If-Range). Changes on every content write, never "
            "on rename or move."),
    };
}

WsField fsOnDisk() {
    return boolean("on_disk").opt().desc("Files of an S3 vault: the content is on this server's disk. false: opening it "
                                         "downloads it from a bucket first.");
}
// vault::local_space::Why.
WsField localReason() {
    return str("reason").oneOf({"not_cache", "readable_names", "mirrored", "local_versioning", "buckets_changing",
                                "key_rotation", "kept", "unfinished_upload", "open", "conflict", "version_backlog",
                                "not_uploaded", "bucket_filling", "bucket_paused", "bucket_restricted", "not_published",
                                "archived", "archived_not_agreed", "changed_in_bucket", "unproven", "unreachable", "budget",
                                "snapshot", "damaged", "opened_lately", "previews", "changed", "busy"});
}
// vault::local_space::Setting: "vault" is the vault's own behaviour, "bucket" is "Only in the bucket".
WsField localSetting(const char* name) { return str(name).oneOf({"vault", "keep", "bucket"}); }
std::vector<WsField> stayFields() {
    return {localReason(),
            str("text").desc("For display."), str("remote").nullable().desc("The bucket it is about."),
            uinteger("files"), uinteger("bytes"), strArray("paths").desc("The first few."),
            boolean("waits").opt().desc("It ends by itself, as an upload does: nobody has to do anything about it.")};
}
WsField vaultKeeps() {
    return str("vault_keeps").oneOf({"what_it_needs", "unless_set", "everything"})
        .opt().desc("What the vault does with files that have no setting. what_it_needs (the sync strategy cache): they may be "
                    "freed. unless_set: it keeps them on this server, but for those set to \"bucket\". everything: it keeps "
                    "them, and settings mean nothing.");
}
void addFsLocalSetting(std::vector<WsField>& fields) {
    fields.push_back(localSetting("local_setting").opt()
        .desc("S3 vaults where settings count: what holds for it, by the nearest setting at or above it. keep: it stays on the "
              "server's disk (fs.keep.set). bucket: it is only in the bucket (fs.bucket_only.set). vault: the vault's own "
              "behaviour."));
    fields.push_back(boolean("local_setting_own").opt().desc("With local_setting: it is set on this entry itself."));
    fields.push_back(boolean("leaving").opt()
        .desc("With local_setting bucket: it is still on the server's disk and is to go; a folder: some file in it is."));
}
WsField fsKept() {
    return boolean("kept").opt().desc("S3 vaults with the sync strategy cache: a setting (fs.keep.set) keeps it on this server's disk.");
}

}

std::vector<WsModel> fsModels() {
    std::vector<WsModel> out;

    out.push_back(model("PreviewPlan",
        "How a file can be consumed, decided by the server (preview::to_json(PreviewPlan), core/src/preview/Plan.cpp).",
        {str("kind").oneOf({"rendered_image", "native_media", "client_model", "text_document", "derived_artifact",
                            "unsupported"}),
         str("renderer").oneOf({"image", "pdf", "svg", "image-native", "video", "audio", "text", "markdown", "model:glb",
                                "model:gltf", "model:stl", "model:obj", "derived:step-glb", "none"})
             .desc("The console renderer that shows the file (none: unsupported)."),
         str("requires").oneOf({"preview", "download"})
             .desc("What the viewer must be allowed: lossy server renders (preview) or the original bytes (download)."),
         boolean("thumbnail").desc("Whether GET /preview can render a thumbnail."),
         strArray("derived").opt().desc(
             "Derived artifact kinds the file can have (first = primary); absent when none. Each is fetched from "
             "GET /preview/derived?kind=<kind> (202 while queued): model-glb (STEP), poster-jpg, probe-json and "
             "transcode-h264-* (video and audio), image-meta-json (photos and camera RAWs, with the access of the "
             "preview itself: a JSON object with width and height in pixels as displayed, and when known make, model, "
             "lens, taken_at as the camera wrote it (\"YYYY:MM:DD HH:MM:SS\", no time zone), iso, exposure_time in "
             "seconds, f_number and focal_length_mm; never a location, a serial number or a person's name). A node "
             "lists only kinds it knows (older ones never list image-meta-json); "
             "one whose helper is not installed answers 503 converter_unavailable.")}));

    auto entry = fsModelEntryBaseFields();
    entry.push_back(str("type").oneOf({"file", "directory", "symlink"}));
    entry.push_back(str("mime_type").opt().nullable().desc("Files (always sent, null when unknown)."));
    entry.push_back(object("preview", "PreviewPlan").opt().desc("Files."));
    entry.push_back(uinteger("file_count").opt().desc("Directories."));
    entry.push_back(uinteger("subdirectory_count").opt().desc("Directories."));
    entry.push_back(str("target").opt().desc("Symlinks: the link target."));
    entry.push_back(boolean("contents_missing").opt().desc(
        "Files of a vault detached from its mirror whose contents never arrived (server mirror, wave 5): listed with "
        "their size, but opening one fails (mirror_contents_missing). Sent only when true."));
    entry.push_back(fsOnDisk());
    entry.push_back(fsKept());
    addFsLocalSetting(entry);
    out.push_back(model("FsEntry",
        "A directory listing's entry: fs::model::to_json(std::vector<std::shared_ptr<Entry>>) dispatches to the File, "
        "Directory or Symlink serializer (core/src/fs/model/*.cpp), so `type` says which members follow.",
        std::move(entry)));

    out.push_back(model("FsChange",
        "One change of fs.changes.list (ops::fs_changes::toJson(Change), core/src/ops/FsChanges.cpp): a journaled entry "
        "mutation (migration 115) as the caller sees it.",
        {uinteger("revision").desc("Commit-ordered; the cursor after this change."),
         str("kind").oneOf({"create", "update", "rename", "move", "delete"})
             .desc("update: content (files), target (symlinks), mode or hidden flag. A rename or move into the "
                   "caller's view reads as create, out of it as delete."),
         uinteger("entry_id").desc("The entry's id (fs_entry.id; stable across rename and move)."),
         str("type").oneOf({"file", "directory", "symlink"}).nullable()
             .desc("null when the entry was in no type table at the time."),
         uinteger("parent_id").nullable().desc("The parent folder's entry id (for delete: where it was)."),
         str("name"),
         str("path").desc("Vault path after the change (for delete: where it was)."),
         str("changed_at").desc("ISO-8601 UTC."),
         str("old_path").opt().desc("rename and move: the vault path before."),
         uinteger("old_parent_id").opt().nullable().desc("rename and move: the parent before.")}));

    out.push_back(model("FsEntryBase",
        "The listed directory or looked-up entry itself (`entry` of fs.dir.list / fs.metadata): fs::model::to_json"
        "(Entry) on the Entry base (core/src/fs/model/Entry.cpp), so it carries no type, mime_type, preview or counts "
        "(a file still carries content_version). fs.metadata adds on_disk, kept and remotes for an S3 vault.",
        [] {
            auto fields = fsModelEntryBaseFields();
            fields.push_back(fsOnDisk());
            fields.push_back(fsKept());
            addFsLocalSetting(fields);
            fields.push_back(objectArray("remotes", "FsRemoteCopy").opt()
                                 .desc("fs.metadata of a file in an S3 vault: what each of the vault's buckets has of it."));
            return fields;
        }()));

    out.push_back(model("FsRemoteCopy",
        "A file's copy in one of the vault's buckets (ops::fs::local::BucketCopy), from what the server recorded: no "
        "request goes to the bucket.",
        {uinteger("id").desc("The bucket's id (VaultRemoteInfo)."), str("name"),
         str("state").oneOf({"current", "behind", "pending", "missing"})
             .desc("current: it has the file's content. behind: an older one. pending: nothing yet, a later pass sends it. "
                   "missing: nothing, and the content is nowhere to send it from."),
         boolean("verified").desc("A checksum or a read-back proved that copy."),
         str("archive").nullable().oneOf({"readable", "archived", "restoring", "restored"}).desc("null without a copy.")}));

    out.push_back(model("FsFileCount", "A number of files and their bytes as stored (sealed).",
                        {uinteger("files"), uinteger("bytes")}));

    out.push_back(model("FsKeepView",
        "What of a path stays on this server's disk (ops::fs::local::toJson(KeepView)).",
        {str("path"), boolean("folder"),
         boolean("kept").desc("What holds for the path: its files are never freed."),
         str("from").nullable().desc("The path whose setting that is; null: nothing is set at or above it."),
         localSetting("setting").opt().desc("What holds for the path."),
         boolean("own").opt().desc("It is set on the path itself."),
         localSetting("above").opt().desc("What would hold without the path's own setting."),
         str("above_from").opt().nullable(),
         vaultKeeps(),
         objectArray("below", "", {str("path"), boolean("keep"), localSetting("setting").opt()})
             .desc("A folder: the settings under it."),
         object("leaving", "FsFileCount").opt().desc("Of on_disk: set to \"bucket\", so they are to go."),
         objectArray("stays", "", stayFields()).opt()
             .desc("Of leaving: what can't go now and why, as far as the server's records tell."),
         object("lost", "FsFileCount").opt()
             .desc("Files that are neither on this server's disk nor in a bucket, as the last sync found."),
         strArray("lost_files").opt().desc("The first few of them."),
         object("archived_ok", "", {str("at").desc("ISO-8601 UTC."), str("by").nullable().desc("The account's name.")})
             .opt().nullable()
             .desc("With the setting \"bucket\": when and by whom it was agreed that files go though their only other copies "
                   "are archived; null: nobody did."),
         object("files", "FsFileCount").desc("At the path."), object("on_disk", "FsFileCount"),
         objectArray("remotes", "FsRemoteCopy").desc("A file's; empty for a folder."),
         str("everything_stays").nullable()
             .desc("Why settings mean nothing in this vault: its files are all on this server's disk anyway.")}));

    out.push_back(model("FsKeepSet",
        "fs.keep.set and its job (ops::fs::local::toJson(KeepReport)): what keeping the path downloads, and what was done.",
        {object("view", "FsKeepView"),
         boolean("set").desc("false: only reported, as `apply` was not given."),
         object("to_fetch", "FsFileCount").desc("Files to keep that aren't on this disk and can be downloaded now."),
         objectArray("sources", "", {str("name"), uinteger("files"), uinteger("bytes"),
                                     str("cost").nullable().desc("At list prices; null when not known.")})
             .desc("to_fetch by the bucket it is read from."),
         str("currency").nullable(), str("unpriced").nullable().desc("Why a price is missing."),
         uinteger("free_space").desc("What the vault may still store on this server."),
         object("archived", "FsFileCount").desc("Only in archived copies: never downloaded or restored by this."),
         strArray("archived_files").desc("The first few."),
         object("unavailable", "FsFileCount").desc("Can't be read from any bucket now."),
         object("fetched", "FsFileCount"), uinteger("failed"),
         objectArray("failures", "", {str("path"), str("error")}).desc("The first few."),
         str("stopped").nullable().desc("Why it ended early."),
         object("left", "FsFileCount").desc("Still to download.")}));

    out.push_back(model("FsBucketOnlySet",
        "fs.bucket_only.set (ops::fs::local::toJson(BucketOnlyReport)): what setting the path to \"Only in the bucket\" is "
        "about, or did. The files leave the server's disk afterwards, by themselves.",
        {object("view", "FsKeepView").desc("With `set`: as it is now."),
         boolean("set").desc("false: only reported, as `apply` was not given."),
         object("files", "FsFileCount").desc("At the path, without what a setting below it decides."),
         object("on_disk", "FsFileCount").desc("Of those."),
         object("goes", "FsFileCount").desc("Of on_disk: may go now, as far as the server's records tell."),
         objectArray("stays", "", stayFields()).desc("Of on_disk: what can't go yet and why."),
         boolean("archived").desc("Files there are archived in every bucket, or new ones will be: opening one takes a restore, "
                                  "so `apply` asks for archived_ok, confirmed with the vault's name."),
         object("archived_files", "FsFileCount").desc("Of files: archived in every bucket now."),
         strArray("archived_conditions").desc("What reading those again takes and costs.")}));

    out.push_back(model("FsFree",
        "fs.free and its job (ops::fs::local::toJson(FreeReport)): what may leave this server's disk, what stays and why, and what was "
        "freed.",
        {object("files", "FsFileCount").desc("At the path."), object("on_disk", "FsFileCount"),
         object("goes", "FsFileCount").desc("May be freed as far as the server's records tell. The buckets are asked with "
                                            "`apply`, so fewer may go."),
         objectArray("stays", "", stayFields()),
         object("read_back", "FsFileCount").desc("Of goes: may be downloaded once first, as no checksum proves a copy yet."),
         str("read_back_cost").nullable().desc("At most, at list prices."), str("currency").nullable(),
         object("archived_only", "FsFileCount").desc("Of goes, with archived_ok: only archived copies are left."),
         strArray("archived_conditions").desc("What reading those again takes and costs."),
         object("freed", "FsFileCount"), str("stopped").nullable().desc("Why it ended early."),
         uinteger("left").desc("Files it didn't get to.")}));

    out.push_back(model("FsLocalJob",
        "A job that downloads files to this server's disk (fs.keep.set) or frees it of them (fs.free) "
        "(ops::fs::local::toJson(Job)).",
        {uinteger("id"), str("kind").oneOf({"keep", "free"}), str("path"), boolean("folder"),
         str("started_by").desc("The account's name."), str("started_at").desc("ISO-8601 UTC."),
         str("finished_at").nullable().desc("null while it runs."),
         object("done", "FsFileCount").desc("What it got to; the bytes include what of the next file has arrived."),
         object("total", "FsFileCount"),
         boolean("stopping").desc("It ends after the file it is at."),
         str("error").nullable().desc("Why it broke off, without a report. What it did before that stays done."),
         object("keep", "FsKeepSet").nullable().desc("The final report of a finished \"keep\"."),
         object("free", "FsFree").nullable().desc("The final report of a finished \"free\".")}));

    out.push_back(model("FsLocalStatus",
        "What of a vault is on this server's disk (ops::fs::local::toJson(Status)).",
        {object("cannot", "", {localReason(), str("text").desc("For display.")}).nullable()
             .desc("Why nothing in this vault can be freed now."),
         object("files", "FsFileCount").desc("The vault's."), object("on_disk", "FsFileCount"),
         object("kept", "FsFileCount").desc("Of on_disk: what settings keep."),
         uinteger("limit_bytes").nullable().desc("null: no limit."),
         vaultKeeps(),
         object("bucket_only", "",
                {str("unavailable").nullable().desc("Why no file of the vault can be set to \"Only in the bucket\"."),
                 object("files", "FsFileCount").desc("Set to it."),
                 object("leaving", "FsFileCount").desc("Of on_disk: those that are still to go."),
                 object("last_run", "",
                        {str("at").desc("ISO-8601 UTC."), object("freed", "FsFileCount"),
                         object("left", "FsFileCount").desc("It didn't get to them."),
                         objectArray("stays", "", {localReason(), str("text").desc("For display."), uinteger("files"),
                                                   uinteger("bytes"), boolean("waits")}),
                         str("stopped").nullable().desc("Why it ended early.")})
                     .nullable().desc("The last time the server took such files away, since it started.")})
             .opt().desc("\"Only in the bucket\" in this vault. Absent from a server that doesn't know it."),
         object("lost", "FsFileCount").opt()
             .desc("Files that are neither on this server's disk nor, as it knows them, in a bucket."),
         object("checked", "",
                {str("at").desc("ISO-8601 UTC."), uinteger("on_disk_bytes"),
                 objectArray("stays", "", {localReason(), uinteger("files"), uinteger("bytes")})
                     .desc("Why the limit can't be met; empty when it is, or while files are still on their way.")})
             .nullable().desc("The last check against the limit; null: none, or not checked yet.")}));

    return out;
}

}
