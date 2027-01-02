// ws models: sync conflicts (#187), ops::conflicts::to_json (core/src/ops/Conflicts.cpp); live progress and parity,
// ops::sync_status::toJson and passJson (core/src/ops/SyncStatus.cpp, design/sync/progress.md).

#include "models.hpp"

#include <iterator>
#include <utility>

namespace vh::contract::ws::detail {

namespace {

WsField syncTime(std::string name) { return integer(std::move(name)).desc("Epoch seconds."); }

WsField syncTally(std::string name) { return object(std::move(name), "SyncTally"); }

WsField syncRemoteState() {
    return str("state").oneOf({"filling", "active", "paused", "removing"}).desc("Where the bucket is in its life in the vault.");
}

WsField syncRemoteAccess() {
    return str("access").oneOf({"full", "read_only", "none"}).desc("What may be done with the bucket now; nothing is sent below full.");
}

// What names one of the vault's buckets, in every answer.
std::vector<WsField> syncRemoteFields(std::vector<WsField> more) {
    std::vector<WsField> out{
        uinteger("remote_id"), str("name").desc("The bucket's name in the vault."),
        str("provider").nullable().desc("The API key's provider; null when the key is gone."),
        str("storage_tier").nullable().desc("The storage class files are written in; null: the provider's default."),
        str("bucket").nullable().desc("null for a caller who may not view the vault's settings."),
        syncRemoteState(), syncRemoteAccess()};
    out.insert(out.end(), std::make_move_iterator(more.begin()), std::make_move_iterator(more.end()));
    return out;
}

std::vector<WsField> syncVaultFields(WsField remotes) {
    return {uinteger("vault_id"), str("vault_name"),
            boolean("whole_vault").desc("Totals are over the whole vault; false: over the files the caller can see."),
            boolean("names_hidden").desc("The vault is behind an identity check this sign-in hasn't passed: no file is named."),
            std::move(remotes)};
}

}

std::vector<WsModel> syncModels() {
    std::vector<WsModel> out;

    out.push_back(model("SyncTally", "A number of files and their size.", {uinteger("files"), uinteger("bytes")}));

    out.push_back(model("SyncFile", "A file a sync pass moves.",
        {uinteger("file_id").nullable().desc("null for a download of something the vault doesn't have yet."),
         str("path").desc("Vault-relative path."),
         uinteger("bytes"),
         str("direction").oneOf({"up", "down"}),
         str("state").oneOf({"waiting", "active", "retrying", "failed"})
             .desc("retrying: a part failed in passing and is sent again (`retry`). failed: the next round takes it again."),
         uinteger("bytes_done").desc("Of `bytes`, counted inside a part too. Falls back when a part is sent again."),
         uinteger("bytes_fetched").nullable().desc(
             "Of a file that is not on this server's disk: what arrived from another of the vault's buckets, before it "
             "is sent on. null for any other."),
         uinteger("bytes_per_second").nullable().desc("Over the last few seconds; null when nothing moved."),
         syncTime("started_at").nullable(),
         syncTime("ended_at").nullable().desc("When it failed."),
         uinteger("parts_retried").desc("Parts sent again so far."),
         str("error").nullable().desc("Why it failed; without the provider's words for who doesn't see the whole vault."),
         object("retry", "",
                {uinteger("part"), uinteger("parts"), uinteger("attempt"), uinteger("attempts"), syncTime("next_try_at"),
                 str("cause").oneOf({"connection", "provider_busy"})})
             .nullable().desc("While state is retrying.")}));

    out.push_back(model("SyncTimeLeft",
        "How long the running pass still takes, as a range. Made from the speeds measured for as many files at once as "
        "will be moving, so the last large file counts at the speed of one.",
        {uinteger("low_seconds"), uinteger("high_seconds"),
         object("alone", "",
                {uinteger("files"), uinteger("bytes"), uinteger("seconds"), uinteger("bytes_per_second")})
             .nullable().desc("The end where only the last one or two large files are still moving, when that is a good "
                              "part of the time.")}));

    out.push_back(model("SyncPass",
        "One round of a bucket's sync: ops::sync_status::passJson. Of a pass that ended only the failed files are listed.",
        {str("run").desc("The sync event's run id."),
         str("trigger").oneOf({"schedule", "manual", "startup", "webhook", "retry"}),
         boolean("scoped").desc("Only the files a provider event named."),
         str("phase").oneOf({"preparing", "comparing", "transferring", "finishing"}).nullable().desc("null once it ended."),
         str("status").oneOf({"running", "success", "stalled", "error", "cancelled", "pending"}),
         str("reason").nullable().desc("Why it stopped, for a caller who may view the vault's settings."),
         object("failure", "Failure").opt().nullable().desc("The same as data (capability diag.failures)."),
         syncTime("started_at"), syncTime("ended_at").nullable(),
         syncTally("total"), syncTally("done"), syncTally("failed").desc("Shown as it happens, not when the round ends."),
         syncTally("waiting"),
         uinteger("bytes_moved").desc("Of total.bytes: finished files, and what moved of the others so far."),
         uinteger("removals").desc("Files to delete, in the bucket or here."), uinteger("removals_done"),
         uinteger("bytes_per_second").nullable().desc("Over the last half minute; null when nothing moves."),
         object("time_left", "SyncTimeLeft").nullable().desc("null until enough was measured."),
         objectArray("active", "SyncFile").desc("The files moving now (at most 64)."),
         uinteger("active_hidden").desc("Files moving now that the caller can't see."),
         objectArray("failures", "SyncFile").desc("At most 50; `failed` counts them all."),
         objectArray("next", "SyncFile").desc("The first few that wait.")}));

    out.push_back(model("SyncRemoteProgress", "What the sync of one bucket is doing: ops::sync_status::toJson.",
        syncRemoteFields(
            {object("running", "SyncPass").nullable(),
             object("last", "SyncPass").nullable().desc(
                 "The last round that did something or didn't succeed; its failures stay until a later round settles them. "
                 "Forgotten when the server restarts."),
             object("next", "",
                    {str("state").oneOf({"none", "scheduled", "after_running", "starting"}),
                     syncTime("due_at").nullable().desc("With scheduled."),
                     uinteger("after_seconds").nullable().desc("With after_running: from the end of the running round.")})
                 .desc("The next round. none: paused, or sync is off.")})));

    out.push_back(model("SyncVaultProgress", "Live sync progress of one vault, bucket by bucket: ops::sync_status::toJson.",
        syncVaultFields(objectArray("remotes", "SyncRemoteProgress"))));

    out.push_back(model("SyncRemoteParity",
        "How much of the vault one bucket holds in its current content, and how the server knows. From its own records and "
        "disk: asking makes no request to the provider.",
        syncRemoteFields(
            {syncTally("all").desc("The vault's files."), syncTally("held").desc("Up to date in the bucket."),
             object("proof", "",
                    {syncTally("listed").desc("The provider's own list named the object, at listed_at or before."),
                     syncTally("checksum").desc("The provider's answer to the upload carried the checksum of what was sent."),
                     syncTally("records").desc("Only this server's records of a finished upload say so.")})
                 .desc("What says so for each file of `held`, the strongest that applies."),
             objectArray("missing", "",
                         {str("reason").oneOf({"lost", "conflict", "failed", "unavailable", "archived", "sending",
                                               "waiting", "incoming", "in_use"}),
                          uinteger("files"), uinteger("bytes")})
                 .desc("What is not up to date, by reason; what needs somebody first."),
             syncTime("listed_at").nullable().desc("The last complete list from the provider that still says something."),
             syncTime("last_success_at").nullable().desc("When a round last ended without a failure."),
             syncTime("surveyed_at").desc("When this was worked out; answers are shared for a few seconds."),
             object("bucket_changes", "",
                    {uinteger("days").desc("put_back and followed are of the last so many days."),
                     uinteger("put_back").desc("Files put back in the bucket over what somebody changed or deleted there."),
                     uinteger("followed").desc("Changes made in the bucket and taken over."),
                     syncTime("last_at").nullable().desc("The last time either happened."),
                     uinteger("held").desc("Files that wait, as the last round left them (sync.bucket.get).")})
                 .opt().nullable()
                 .desc("What somebody else did in the bucket, and what became of it. null: the caller sees only a part of "
                       "the vault. Absent before 1.44.")})));

    out.push_back(model("SyncBucketStatus",
        "How a vault and its bucket get on: ops::bucket_rule::toJson. From the server's records: asking makes no request to the "
        "provider.",
        {uinteger("vault_id"), str("vault_name"),
         str("bucket").desc("Of several: the first that is stopped, else the first. The rest is about this one."),
         boolean("readable").desc("Its objects have their files' names, so somebody can change them by hand: the conflict policy and "
                                  "the listing apply. false: an encrypted bucket, where this server puts back what is damaged."),
         str("conflict_policy").nullable().oneOf({"auto", "keep_local", "keep_remote", "ask"}),
         uinteger("list_every_seconds").nullable().desc("How often it is listed now; 0: only on request."),
         syncTime("listed_at").nullable().desc("The last complete list from the provider."),
         syncTime("stopped_at").nullable()
             .desc("Since when the vault doesn't sync with it, as it isn't the bucket the vault knew: files that were there are gone, "
                   "and Vaulthalla's own index with them. Nothing was removed here. sync.bucket.resend uploads everything again, "
                   "vault.remote.detach disconnects it."),
         object("to_send", "", {uinteger("files"), uinteger("bytes")}).opt().nullable()
             .desc("While stopped: what sync.bucket.resend sends at the most. Absent before 1.44."),
         object("lost", "",
                {uinteger("files"), uinteger("bytes"),
                 objectArray("first", "", {str("path"), uinteger("bytes")}).desc("Up to 100 of them, by path.")}).opt().nullable()
             .desc("While stopped: files that are not on this server's disk and were in this bucket alone. Nothing here can send "
                   "them again: say so before sync.bucket.resend. Absent before 1.44."),
         object("never_sent", "", {uinteger("files"), uinteger("bytes"), syncTime("at")}).nullable()
             .desc("Files the bucket never had that an upgraded mirror began to upload, for a week."),
         syncTime("server_joined_at").nullable()
             .desc("When another server joined the vault (vh vault join), for a week: what it changes and deletes happens here, too."),
         object("not_taken", "",
                {uinteger("files"), uinteger("bytes"),
                 objectArray("first", "", {str("path"), str("reason").oneOf({"archived", "no_space", "budget", "name"}),
                                           uinteger("bytes"), syncTime("since")})
                     .desc("Up to 100 of them from offset on, by path.")})
             .desc("Objects that are not taken over, and stay in the bucket. archived: it takes a restore first; no_space: the "
                   "vault or its disk is full; budget: more than a round may download; name: no file can have that name."),
         object("changes", "",
                {uinteger("days").desc("put_back and followed are of the last so many days."), uinteger("put_back"),
                 uinteger("followed"), syncTime("last_at").nullable(), uinteger("held").desc("As the last round left them.")})
             .desc("What was changed in the bucket by hand (SyncRemoteParity.bucket_changes)."),
         uinteger("conflicts").desc("Files that changed on both sides and wait for somebody (sync.conflicts.list)."),
         boolean("names_hidden").desc("not_taken.first and lost.first are left out: the caller may not be told the vault's names.")}));

    out.push_back(model("OutsideEvent",
        "What somebody changed in a vault's bucket without Vaulthalla, together: ops::outside::toJson. The figures are of the files "
        "nobody has decided about and that the caller may see.",
        {uinteger("id"), uinteger("vault_id"), str("vault_name"), uinteger("remote_id").nullable().desc("null: the bucket was removed."),
         str("remote_name"), str("provider").nullable(),
         str("bucket").nullable().desc("null for a caller who may not view the vault's settings."),
         syncTime("started_at"), syncTime("last_at"), uinteger("files"), uinteger("changed"), uinteger("deleted"),
         uinteger("both").desc("Changed here as well; the later version won."),
         uinteger("kept_files").desc("Those whose other version this server has."),
         uinteger("kept_bytes").desc("What that takes of its disk. It counts as free space everywhere else: it goes when the room is "
                                     "needed."),
         uinteger("not_here").desc("Only the bucket had their content, so there was nothing to keep."),
         uinteger("not_fetched").desc("The bucket's version was replaced by the server's and could not be kept."),
         uinteger("let_go").desc("Kept once, until the room was needed."),
         number("share").nullable().desc("Of the vault's files, in percent."),
         boolean("large").desc("More than a tenth of the vault, and at least 20 files."),
         syncTime("ends_at").nullable().desc("What is kept goes then, as it is more than limit_bytes. null: it stays until somebody "
                                             "decides, or the room is needed."),
         boolean("held").desc("Somebody asked to keep it until they decide (sync.outside.hold)."),
         uinteger("limit_bytes").desc("What this server keeps of such versions in all vaults together "
                                      "(vaults.smart_versioning.limit_gb)."),
         boolean("can_hold"), boolean("may_decide"),
         uinteger("free_bytes").nullable().desc("What this server's disk has free. null without can_hold."),
         uinteger("trash_room_bytes").nullable().desc("What the trash can take of kept_bytes once somebody decides: the rest is gone "
                                                      "then, and nothing else leaves the trash for it. null: all of it, or the "
                                                      "caller may not decide.")}));

    const auto outsideVersion = [](std::string name) {
        return object(std::move(name), "", {uinteger("bytes"), syncTime("modified_at")}).nullable();
    };
    out.push_back(model("OutsideFiles", "A page of an event's files: ops::outside::toJson(Files).",
        {uinteger("total"), uinteger("offset"),
         objectArray("files", "",
                     {uinteger("id"), str("path"), str("what").oneOf({"changed", "deleted", "both"}),
                      str("now").oneOf({"bucket", "server"}).desc("Whose version the file has."),
                      outsideVersion("mine").desc("The last version made through Vaulthalla."),
                      outsideVersion("theirs").desc("The bucket's; null when it was deleted there."),
                      str("state").oneOf({"kept", "not_here", "not_fetched", "let_go"})
                          .desc("Of the version the file doesn't have: OutsideEvent has what they mean."),
                      uinteger("in_between").desc("Further versions from the bucket that are kept as well.")})}));

    out.push_back(model("OutsideResult", "What sync.outside.decide did: ops::outside::toJson(Report).",
        {uinteger("files").desc("Decided."), uinteger("back").desc("Of them, those that have another content than before."),
         uinteger("no_version").desc("Of them, those that stay as they are, as this server has no other version."),
         uinteger("failed"), objectArray("errors", "", {str("path"), str("error")}).desc("The first 100."),
         uinteger("left").desc("Not begun, for lack of time: send it again, with only the last so many of ids.")}));

    out.push_back(model("SyncHybridReview",
        "What a vault is as a hybrid one: ops::hybrid::toJson. From the server's records: asking makes no request to the provider.",
        {uinteger("vault_id"), str("vault_name"),
         str("from").desc("The strategy now. hybrid: it is one, and the rest is empty."),
         object("refused", "", {str("code"), str("text").desc("For display.")}).nullable().desc("Why it can't become one now."),
         objectArray("entries", "",
                     {str("path"), boolean("folder"), object("files", "FsFileCount"), object("on_disk", "FsFileCount"),
                      object("archived", "FsFileCount").desc("Of the rest: in no bucket readable at once."),
                      str("store").oneOf({"disk", "cloud"})
                          .desc("As it is stored unless sync.hybrid.convert says otherwise: cloud when no file of it is on this "
                                "server's disk."),
                      boolean("archives").desc("Its files are archived in every bucket, or new ones will be: storing it in the "
                                               "cloud asks for archived_ok."),
                      str("fetch_cost").nullable().desc("Of downloading what isn't here, at list prices; null when not known.")})
             .desc("The files and folders at the top of the vault that the caller may see."),
         uinteger("hidden").desc("And how many more there are: they are stored as proposed."),
         objectArray("settings", "", {str("path"), boolean("keep")})
             .desc("Settings of fs.keep.set that end, as a hybrid vault has none below its top."),
         uinteger("limit_bytes").nullable().desc("The limit for this server's disk, which ends."),
         boolean("asks").desc("There is something to look at: files aren't on this server's disk, or something ends. Only then does "
                              "storage.vault.update refuse the strategy hybrid (hybrid_needs_review)."),
         strArray("archived_conditions").desc("What reading archived files takes and costs."),
         str("currency").nullable(), str("unpriced").nullable().desc("Why a price is missing."),
         str("plan").desc("Names exactly this, for sync.hybrid.convert.")}));

    out.push_back(model("SyncVaultParity", "What each of a vault's buckets holds: ops::sync_status::toJson.",
        syncVaultFields(objectArray("remotes", "SyncRemoteParity"))));

    out.push_back(model("SyncMissingPage", "The files a bucket lacks: ops::sync_status::toJson(MissingPage).",
        {uinteger("vault_id"), uinteger("remote_id"), boolean("names_hidden"), uinteger("offset"),
         uinteger("total").desc("Files the bucket lacks and the caller can see."),
         objectArray("files", "",
                     {uinteger("file_id"), str("path"), uinteger("bytes"), uinteger("bytes_done").desc("While it is sent."),
                      str("reason").desc("As in SyncRemoteParity.missing."),
                      str("error").nullable().desc("Why the last try failed, as in SyncFile.")})}));

    out.push_back(model("SyncConflictSide",
        "One side of a sync conflict: the local copy or the bucket copy (sideJson in core/src/ops/Conflicts.cpp).",
        {uinteger("size_bytes"),
         str("mime_type").nullable(),
         str("content_hash").nullable(),
         str("modified_at").nullable().desc("ISO-8601 UTC; null when unknown."),
         str("etag").nullable().desc("The bucket copy's ETag; always null on the local side."),
         boolean("encrypted").nullable().desc(
             "Whether the bucket copy is Vaulthalla-encrypted; always null on the local side.")}));

    out.push_back(model("SyncConflict",
        "An open sync conflict the caller may resolve: ops::conflicts::to_json(ConflictView).",
        {uinteger("id"),
         uinteger("vault_id"),
         str("vault_name"),
         uinteger("file_id"),
         str("path").desc("Vault-relative path of the file."),
         str("name"),
         str("type").desc("The conflict type recorded by the sync pass (\"mismatch\")."),
         objectArray("reasons", "", {str("code"), str("message")}).desc("Why the two sides disagree."),
         str("created_at").nullable().desc("ISO-8601 UTC."),
         str("updated_at").nullable().desc("ISO-8601 UTC."),
         object("local", "SyncConflictSide"),
         object("remote", "SyncConflictSide"),
         boolean("can_overwrite").desc("Whether the caller holds filesystem Overwrite on the file (needed to resolve)."),
         object("preview", "PreviewPlan").desc("The plan for the file's preview sheet.")}));

    out.push_back(model("SyncConflictSummary",
        "Open sync conflicts the caller can resolve, counted: ops::conflicts::to_json(Summary).",
        {uinteger("total"),
         objectArray("vaults", "", {uinteger("vault_id"), str("vault_name"), uinteger("count")})
             .desc("Vaults with open conflicts, sorted by name.")}));

    out.push_back(model("SyncConflictResolveResult",
        "A resolve batch's outcome, item by item: ops::conflicts::to_json(ResolveResult).",
        {str("resolution").oneOf({"keep_local", "keep_remote"}),
         uinteger("resolved"),
         uinteger("failed"),
         objectArray("results", "",
                     {uinteger("conflict_id"),
                      boolean("ok"),
                      str("status").oneOf({"resolved", "denied", "not_found", "conflict", "invalid", "unavailable",
                                           "error"}),
                      str("message").nullable()})}));

    return out;
}

}
