// ws book: fs.* (core/src/protocols/ws/handler/fs/Storage.cpp; fs.download.* and the share-session forms of
// fs.metadata / fs.list / fs.upload.* are the share handlers' native surface, handler/share/*.cpp).

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

// Typed refusals (data.code): enforcePermission() is ops::Denied, a missing vault or path ops::NotFound, a malformed
// payload ops::Invalid (handler/RequestErrors.hpp); the share-session forms add the share resolvers' kinds.
std::vector<std::string> fsReadRefusals() { return {"unauthorized", "denied", "not_found", "invalid"}; }

std::vector<std::string> fsWriteRefusals() { return {"unauthorized", "denied", "not_found", "conflict", "invalid"}; }

std::vector<WsField> fsListResponse() {
    return {str("vault").desc("The vault's name."), str("path"),
            object("entry", "FsEntryBase").desc("The listed directory itself (Entry base members only)."),
            objectArray("files", "FsEntry")};
}

std::vector<WsField> fsMoveResponse() { return {str("from"), str("to")}; }

std::vector<WsField> fsMovePayload() { return {vaultId(), vaultPath("from"), vaultPath("to")}; }

WsField fsTransferId() { return str("transfer_id").gen(gen::ref("transfer", {"id"}, "own")).desc("From fs.download.start."); }

WsField localJob() {
    return object("job", "FsLocalJob").nullable().desc("null: there is nothing to do, or none was started.");
}

WsField shareRelativePath() {
    return str("path").opt().desc("Share-relative path (the share root when absent).");
}

}

std::vector<WsCommandUsage> fsCommands() {
    using namespace std::chrono_literals;
    std::vector<WsCommandUsage> out;

    out.push_back({
        .command = "fs.dir.create",
        .description = "Create a directory (Touch on the path).",
        .payload = {vaultId(), vaultPath("path")},
        .response = {str("path")},
        .refusal_codes = fsWriteRefusals(),
        .operation = "fs.mkdir",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.dir.list",
        .description = "List a directory (List on the path). Children the caller cannot Lookup are left out, as "
                       "in FUSE readdir, and so is what they hold from child folders' size and counts and the "
                       "folder's own size.",
        .payload = {vaultId(), vaultPath("path").opt().desc("Defaults to \"/\".")},
        .response = fsListResponse(),
        .refusal_codes = fsReadRefusals(),
        .operation = "fs.list",
        .client_timeout = 30s,
    });

    out.push_back({
        .command = "fs.search",
        .description = "Find a vault's files and folders by name: every word of the query must be in the name, whatever the "
                       "case. Finds what a walk through the folders would show the caller (Lookup on the entry, List on its "
                       "folder), by name.",
        .payload = {vaultId(), str("query").gen(gen::constant("a")).desc("One to ten words."),
                    uinteger("limit").opt().desc("Default 200, at most 500.")},
        .response = {objectArray("entries", "FsEntry").desc("As fs.dir.list has them."),
                     boolean("more").desc("There is more than this.")},
        .refusal_codes = fsReadRefusals(),
        .client_timeout = 30s,
    });

    out.push_back({
        .command = "fs.metadata",
        .description = "One entry's metadata (Lookup on the path). A folder's size covers only what the caller can "
                       "Lookup, as in fs.dir.list.",
        .payload = {vaultId(), vaultPath("path").opt().desc("Defaults to \"/\".")},
        .response = {str("vault").desc("The vault's name."), str("path"),
                     object("entry", "FsEntryBase").desc("Entry base members only (no type, mime_type or preview).")},
        .variants = {{.mode = "share",
                      .description = "In a share session: share-relative paths, entries reduced to the share view.",
                      .payload = {vaultId().opt().nullable(), shareRelativePath()},
                      .response = {str("path"), object("entry", "ShareEntry")}}},
        .refusal_codes = fsWriteRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.list",
        .description = "fs.dir.list for console sessions; in a share session the share's view of the directory.",
        .payload = {vaultId(), vaultPath("path").opt().desc("Defaults to \"/\".")},
        .response = fsListResponse(),
        .variants = {{.mode = "share",
                      .description = "In a share session: share-relative paths, entries reduced to the share view.",
                      .payload = {vaultId().opt().nullable(), shareRelativePath()},
                      .response = {str("path"), object("entry", "ShareEntry"), objectArray("files", "ShareEntry")}}},
        .refusal_codes = fsWriteRefusals(),
        .operation = "fs.list",
        .client_timeout = 30s,
    });

    out.push_back({
        .command = "fs.entry.delete",
        .description = "Delete a file or directory tree (Delete on the path).",
        .payload = {vaultId(), vaultPath("path")},
        .response = {str("path")},
        .refusal_codes = fsReadRefusals(),
        .operation = "fs.delete",
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.entry.move",
        .description = "Move an entry: Move on the source; into another folder also Write (files) or Touch "
                       "(directories) at the destination, for the entry and everything it carries.",
        .payload = fsMovePayload(),
        .response = fsMoveResponse(),
        .refusal_codes = fsWriteRefusals(),
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.entry.rename",
        .description = "Rename an entry: Rename on the source; into another folder also Write (files) or Touch "
                       "(directories) at the destination, for the entry and everything it carries.",
        .payload = fsMovePayload(),
        .response = fsMoveResponse(),
        .refusal_codes = fsWriteRefusals(),
        .operation = "fs.rename",
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "fs.entry.copy",
        .description = "Copy an entry or tree: Copy on every source, Read on source files, Write (files) or Touch "
                       "(directories) at each destination, all checked before anything is written.",
        .payload = fsMovePayload(),
        .response = fsMoveResponse(),
        .refusal_codes = fsWriteRefusals(),
        .untyped_refusals = {"conflict"},
        .operation = "fs.copy",
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.entry.duplicate.check",
        .description = "Check whether a same-folder copy can be planned and authorized. This reads the vault "
                       "and its mirror state. It creates no files or operation record.",
        .payload = fsMovePayload(),
        .response = fsMoveResponse(),
        .refusal_codes = fsWriteRefusals(),
        .client_timeout = 30s,
    });

    out.push_back({
        .command = "fs.replace.check",
        .description = "Before files are uploaded into a folder: which names are taken, whether the caller may replace what is "
                       "there, and what is known of both contents, so that a person can be asked once whether to replace it, keep "
                       "both or leave it. Nothing changes. Where `comparable` is true, ask again with the file's digest: `same` "
                       "then says that its content is what is there now, or was there earlier. Replace with if_match: "
                       "content_version (and confirmed: true, when a person was asked) in POST /upload/sessions; keep both with "
                       "free_name.",
        .payload = {vaultId(), vaultPath("path").desc("The folder."),
                    objectArray("files", "",
                                {str("name").desc("Below the folder, with \"/\" for a folder of a dropped folder."),
                                 uinteger("size_bytes"),
                                 uinteger("modified_at").opt().nullable().desc("The file's own modification date, in seconds since 1970."),
                                 str("digest").opt().nullable().desc("BLAKE2b-256 of its content, 64 lower-case hex digits.")})
                        .gen(gen::constant(R"([{"name":"report.pdf","size_bytes":1024}])"))
                        .desc("At most 1000.")},
        .response = {objectArray("files", "ReplaceCheck"),
                     str("kept").oneOf({"version", "trash", "nothing"})
                         .desc("What becomes of the contents that are replaced: all kept as versions, or at least one goes to the "
                               "trash, or would and the vault has none."),
                     uinteger("kept_seconds").desc("trash: for how long."),
                     boolean("low_space").desc("This server is low on disk space, so it may leave the trash early."),
                     boolean("ask").desc("Ask before replacing. False: replace at once, because versions keep what is replaced, "
                                         "or because the caller asked not to be asked and the trash can give it back, or said so "
                                         "for this vault too."),
                     boolean("asks").desc("The caller's own choice (fs.replace.ask.set)."),
                     boolean("may_keep_versions").desc("Local versioning is off, and the caller may switch it on "
                                                       "(vault.recovery.update).")},
        .refusal_codes = {"unauthorized", "denied", "not_found", "invalid"},
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "fs.replace.ask.get",
        .description = "Whether the caller is asked before an upload of theirs replaces a file (fs.replace.check `ask`).",
        .payload = {},
        .response = {boolean("ask"),
                     objectArray("vaults", "", {uinteger("vault_id"), str("vault_name")})
                         .desc("Where the caller isn't asked even if the trash can't keep what is replaced (fs.replace.ask.set with "
                               "a vault_id), of the vaults they can open, by name.")},
        .refusal_codes = {"unauthorized", "denied"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.replace.ask.set",
        .description = "The caller's choice whether to be asked before an upload of theirs replaces a file, in every client and "
                       "vault. Without the question the replaced content still goes to the trash; where it can't (the vault has "
                       "none, or the file is too large for it), fs.replace.check still says to ask, until ask: false was sent "
                       "with that vault_id as well. ask: true without a vault_id ends both.",
        .payload = {boolean("ask").gen(gen::constant("true")),
                    vaultId().opt().nullable().desc("Only for this vault, and only where the trash can't keep what is replaced.")},
        .response = {boolean("ask")},
        .refusal_codes = {"unauthorized", "denied", "invalid"},
        .client_timeout = kDefaultTimeout,
    });

    const auto localRefusals = [](std::vector<std::string> more) {
        std::vector<std::string> out{"unauthorized", "denied", "not_found", "invalid"};
        out.insert(out.end(), more.begin(), more.end());
        return out;
    };

    out.push_back({
        .command = "fs.keep.set",
        .description = "Keep a file, or everything in a folder, of an S3 vault on this server's disk, or (keep: false) "
                       "don't, below a folder that is kept. The nearest setting above a file holds, and it stays with the entry through renames and moves. Without `apply` it only reports what would have to be "
                       "downloaded, from where and at what price. Refused (fetch_no_space) when it doesn't fit. Archived "
                       "files are named, never restored. With `apply` the setting is made and a job downloads what is "
                       "missing: this answers at once, and fs.local.job.get says how far it is. A vault runs one such "
                       "job at a time, fs.free's included (local_job_running). Needs vault Edit and Lookup on the path, "
                       "and vault sync Trigger to download.",
        .payload = {vaultId(), vaultPath("path"), boolean("keep").opt().nullable().desc("Default true."),
                    boolean("apply").opt().nullable().desc("Set it and download what is missing.")},
        .response = {object("report", "FsKeepSet").desc("Before the job; the job has the final one."), localJob()},
        .refusal_codes = localRefusals({"conflict", "fetch_no_space", "local_job_running"}),
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.keep.clear",
        .description = "Remove a path's own setting; the next one above it holds. Frees nothing. For the sync strategy cache. Needs "
                       "vault Edit and Lookup on the path.",
        .payload = {vaultId(), vaultPath("path")},
        .response = {object("view", "FsKeepView")},
        .refusal_codes = localRefusals({}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.keep.show",
        .description = "Whether a path is kept on this server's disk, by which setting, or, in a hybrid vault, how it is stored; how "
                       "much of it is on the disk, and why what is to go is still there. Needs Lookup on the path. No "
                       "request goes to a bucket.",
        .payload = {vaultId(), vaultPath("path")},
        .response = {object("view", "FsKeepView")},
        .refusal_codes = localRefusals({}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.store.set",
        .description = "Store a file or folder at the top of a hybrid vault, with everything in it, on disk or in the cloud; on "
                       "\"/\" it sets how what is added at the top later is stored. A deeper path is refused (invalid): it is "
                       "stored as its top folder is. Without `apply` it only reports. cloud: once every bucket is proven to have "
                       "a file, its copy leaves this server's disk by itself, in the background; where the bucket archives the "
                       "files or will, it needs archived_ok, which is recorded with the setting. Refused (cloud_unavailable) while "
                       "the vault's files have to stay on this server: fs.local.status says why. disk: `apply` starts a job that "
                       "downloads what isn't here, as fs.keep.set does. Needs vault Edit and Lookup on the path, and vault sync "
                       "Trigger to download. Audited fs.store.set.",
        .payload = {vaultId(), vaultPath("path"), str("where").oneOf({"disk", "cloud"}), boolean("apply").opt().nullable(),
                    boolean("archived_ok").opt().nullable()},
        .response = {object("cloud", "FsStoreInCloud").nullable().desc("With where: cloud."),
                     object("disk", "FsKeepSet").nullable().desc("With where: disk. Before the job; the job has the final one."),
                     localJob()},
        .refusal_codes = localRefusals({"cloud_unavailable", "conflict", "fetch_no_space", "local_job_running"}),
        .confirmations = {{.code = "archived_only",
                           .accept_field = "archived_ok",
                           .description = "The bucket archives files there, or will: opening one then takes a paid restore that lasts "
                                          "hours. Resend with archived_ok once the person accepts."}},
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.free",
        .description = "Delete the copies of a file, or of a folder's files, from this server's disk once it is proven that "
                       "the vault's buckets can give them back; the files stay in the vault. Without `apply` it only reports "
                       "what would go, what stays and why. archived_ok also frees files whose other copies are all archived, "
                       "confirmed with the vault's name. With `apply` a job does it: this answers at once, and "
                       "fs.local.job.get says how far it is. A vault runs one such job at a time, fs.keep.set's included "
                       "(local_job_running). A single file that has to stay is refused (not_releasable) where the server's "
                       "records say so already. For S3 vaults with the sync strategy cache, and in hybrid ones for what is "
                       "stored in the cloud. Needs vault Edit and Lookup on the path.",
        .payload = {vaultId(), vaultPath("path"), boolean("apply").opt().nullable(),
                    boolean("archived_ok").opt().nullable(),
                    str("confirm").opt().nullable().desc("The vault's name: with archived_ok and apply.")},
        .response = {object("report", "FsFree").desc("Before the job; the job has the final one."), localJob()},
        .refusal_codes = localRefusals({"conflict", "not_releasable", "local_job_running"}),
        .confirmations = {{.code = "archived_only",
                           .accept_field = "confirm",
                           .description = "The files' other copies are all archived, so opening one needs a paid restore that "
                                          "takes hours: resend with the vault's name in confirm once the person accepts."}},
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.local.status",
        .description = "How much of a vault is on this server's disk, why nothing of it can be freed if that is so, and its "
                       "limit (storage.vault.update local_limit_bytes) with the last check. Needs Lookup on the vault's top "
                       "folder. No request goes to a bucket.",
        .payload = {vaultId()},
        .response = {object("status", "FsLocalStatus")},
        .refusal_codes = localRefusals({}),
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.local.job.get",
        .description = "The vault's job of fs.keep.set, fs.store.set or fs.free (one that vh runs too): how far it is or how it ended. The "
                       "last one stays until the next begins or the server restarts, which ends a running one: start it again "
                       "then. null: none, or one about a path the caller can't Lookup. File names in it that the caller can't "
                       "Lookup are left out.",
        .payload = {vaultId()},
        .response = {localJob()},
        .refusal_codes = localRefusals({}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.local.job.stop",
        .description = "End a running job after the file it is at. What it did stays done. Needs vault Edit and Lookup on the "
                       "job's path. Audited fs.local.stop.",
        .payload = {vaultId(), uinteger("id").gen(gen::intRange(1, 1)).desc("From the job.")},
        .response = {object("job", "FsLocalJob")},
        .refusal_codes = localRefusals({"local_job_not_running"}),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.changes.list",
        .description = "What changed in a vault since a revision (the change journal, #259), oldest first; for sync "
                       "clients instead of re-listing folders. Needs List on the vault root (storage.vault.accessible"
                       ".list's browse). Only changes to entries the caller can Lookup are returned: a rename or move "
                       "into view reads as create, out of view as delete. Without `since`: the current revision and "
                       "no changes, the anchor to take before enumerating. `expired`: the cursor can't be served "
                       "(retention, an authorization change that can change what the caller sees, or a revision this "
                       "server never handed out): enumerate the vault again and continue from `revision`.",
        .payload = {vaultId(),
                    uinteger("since").opt().nullable().gen(gen::intRange(0, 0))
                        .desc("The revision of the last fs.changes.list answer (or anchor)."),
                    uinteger("limit").opt().gen(gen::intRange(1, 1000))
                        .desc("Changes to read, 1..10000 (default 1000); fewer may be returned after filtering.")},
        .response = {uinteger("vault_id"),
                     uinteger("revision").desc("The cursor for the next call."),
                     objectArray("changes", "FsChange"),
                     boolean("more").desc("More changes follow `revision`: ask again at once."),
                     boolean("expired").desc("Enumerate again; `changes` is empty.")},
        .refusal_codes = {"unauthorized", "denied", "not_found", "invalid"},
        .client_timeout = 30s,
    });

    out.push_back({
        .command = "fs.changes.subscribe",
        .description = "Follow vaults' changes by push (#260): after changes to a followed vault commit, the session "
                       "gets an unsolicited frame {\"command\": \"fs.changed\", \"data\": {\"vault_id\", "
                       "\"revision\"}} (no requestId), coalesced per vault, and calls fs.changes.list from its "
                       "cursor. Accepted for vaults the caller can follow (fs.changes.list's rule), at most 256 per "
                       "session; a vault it can no longer follow is dropped with one last event carrying "
                       "\"subscribed\": false. Events wait while the session is slow to read, coalesced, never queued "
                       "without bound. Subscriptions end with the session.",
        .payload = {intArray("vault_ids")
                        .gen(gen::ref("vault", {"id"}))
                        .desc("Vault ids to follow (added to what the session follows).")},
        .response = {intArray("vault_ids").desc("Every vault the session follows now, ascending."),
                     objectArray("refused", "", {uinteger("vault_id"),
                                                 str("code").oneOf({"denied", "not_found", "limit"})})
                         .desc("Vaults not followed, and why.")},
        .refusal_codes = {"unauthorized", "denied", "invalid"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.changes.unsubscribe",
        .description = "Stop following vaults by push (fs.changes.subscribe); without vault_ids, all of them.",
        .payload = {intArray("vault_ids").opt().nullable().desc("Absent or null: every vault.")},
        .response = {intArray("vault_ids").desc("What the session still follows.")},
        .refusal_codes = {"unauthorized", "invalid"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.upload.start",
        .description = "Start a chunked ws upload (Write on the path). The console uploads over HTTP instead "
                       "(POST /upload/session); this is the native ws transfer.",
        .payload = {vaultId(), vaultPath("path"), uinteger("size").gen(gen::intRange(0, 65536))},
        .response = {str("upload_id")},
        .variants = {{.mode = "share",
                      .description = "In a share session: the share upload surface (target resolved inside the share).",
                      .payload = {vaultId().opt().nullable(),
                                  shareRelativePath(),
                                  str("filename").opt(),
                                  uinteger("size_bytes").opt(),
                                  uinteger("size").opt(),
                                  str("mime_type").opt().nullable(),
                                  str("duplicate_policy").opt().oneOf({"reject"})},
                      .response = {str("upload_id"), str("transfer_id"), str("path"), str("filename"),
                                   uinteger("size_bytes"), uinteger("chunk_size"), str("duplicate_policy")}}},
        .refusal_codes = fsWriteRefusals(),
        .operation = "fs.write",
        .client_timeout = 30s,
    });

    out.push_back({
        .command = "fs.upload.finish",
        .description = "Finish the session's active ws upload.",
        .payload = {vaultId(), vaultPath("path")},
        .response = {str("path")},
        .variants = {{.mode = "share",
                      .description = "In a share session.",
                      .payload = {str("upload_id").opt(), str("transfer_id").opt()},
                      .response = {str("upload_id"), boolean("complete"), object("entry", "ShareUploadedFile")}}},
        .refusal_codes = fsWriteRefusals(),
        .untyped_refusals = {"conflict"},
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "fs.upload.cancel",
        .description = "Abort the session's active ws upload.",
        .payload = {},
        .response = {boolean("cancelled")},
        .variants = {{.mode = "share",
                      .description = "In a share session.",
                      .payload = {str("upload_id").opt(), str("transfer_id").opt()},
                      .response = {boolean("cancelled"), str("upload_id")}}},
        .refusal_codes = fsWriteRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    // fs.download.* is the share download surface: a console session is refused (share mode required).
    out.push_back({
        .command = "fs.download.start",
        .description = "Share sessions only: start a chunked download of a file inside the share.",
        .auth = "share",
        .payload = {shareRelativePath(), vaultId().opt().nullable()},
        .response = {str("transfer_id"), str("filename"), str("path"), uinteger("size_bytes"),
                     str("mime_type").opt().nullable(), uinteger("chunk_size")},
        .refusal_codes = fsWriteRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.download.chunk",
        .description = "Share sessions only: read the next chunk (base64).",
        .auth = "share",
        .payload = {fsTransferId(), uinteger("offset").gen(gen::intRange(0, 0)).desc("Byte offset; next_offset of the previous chunk."),
                    uinteger("length").opt()},
        .response = {str("transfer_id"), uinteger("offset"), uinteger("bytes"), str("data_base64"),
                     uinteger("next_offset"), boolean("complete")},
        .refusal_codes = fsWriteRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "fs.download.cancel",
        .description = "Share sessions only: drop a transfer.",
        .auth = "share",
        .payload = {fsTransferId()},
        .response = {boolean("cancelled"), str("transfer_id")},
        .refusal_codes = fsWriteRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
