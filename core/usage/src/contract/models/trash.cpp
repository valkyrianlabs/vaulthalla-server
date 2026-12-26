// Models: the trash (core/src/ops/Trash.cpp toJson).

#include "models.hpp"

namespace vh::contract::ws::detail {

std::vector<WsModel> trashModels() {
    std::vector<WsModel> out;

    out.push_back(model("TrashKeep",
        "How long a deleted or replaced file stays in a vault's trash (ops::trash::toJson(Keep)).",
        {uinteger("seconds").desc("0: the vault has no trash."),
         uinteger("setting_seconds").nullable().desc("The vault's own; null: it follows the server's."),
         uinteger("server_seconds"),
         uinteger("least_seconds").desc("Less can't be set in this vault."),
         str("warning").nullable().desc("What the time means for the vault's files, when it is less than a day."),
         str("managed_by").nullable().desc("A sentence without its full stop, when another server is in charge of the vault and of its "
                                           "trash: nothing can be restored, emptied or set here.")}));

    out.push_back(model("TrashItem",
        "A file in the trash (ops::trash::toJson(Listing)).",
        {uinteger("id"), str("path").desc("Where it was."), str("name"), uinteger("size_bytes"), str("trashed_at"),
         str("trashed_by").nullable().desc("The account's name. null: sync did it, or the account is gone."),
         str("cause").oneOf({"deleted", "replaced", "sync"}),
         uinteger("seconds_left").nullable().desc("null: another server ends its time."),
         boolean("name_in_use").desc("Another file has its name now: it comes back beside it."),
         boolean("earlier_content").desc("Not a file, but what a file held until it was replaced."),
         str("file").nullable().desc("earlier_content: where that file is now, which can have it back (in_place)."),
         str("content").oneOf({"here", "bucket", "archived", "gone"})
             .desc("Where its content is: on this server's disk, in a bucket, archived in one, or nowhere."),
         str("bucket").nullable().desc("The remote's name."),
         str("cost").nullable().desc("List price of the download a restore needs; null: none is needed, or it isn't known."),
         strArray("conditions").desc("archived: the wait and the cost of reading it again.")}));

    out.push_back(model("TrashListing",
        "A vault's trash (ops::trash::toJson(Listing)).",
        {object("keep", "TrashKeep"), uinteger("files").desc("All that the caller may see and that match."), uinteger("bytes"),
         uinteger("here_bytes").desc("What the vault's trash takes of this server's disk."),
         objectArray("items", "TrashItem"), uinteger("next").nullable().desc("More: list again with this as before."),
         str("currency").nullable(), str("unpriced").nullable().desc("Why a cost isn't known.")}));

    out.push_back(model("ReplaceCheck",
        "What is known before a file is uploaded over a name (ops::replace::toJson).",
        {str("name"), str("there").oneOf({"nothing", "file", "folder", "other"}),
         str("content_version").nullable().desc("What a replacement has to name (if_match)."),
         uinteger("size_bytes").nullable(), uinteger("stored_at").nullable().desc("When what is there was stored or changed here."),
         uinteger("modified_at").nullable().desc("Its own modification date; null: the client that sent it didn't say."),
         boolean("may_replace"), str("refusal").nullable().desc("Why it may not be replaced."),
         boolean("comparable").desc("A digest of the new content can tell more."),
         str("same").nullable().oneOf({"now", "earlier"}).desc("The new content is what is there, or was there earlier. null: not known to be."),
         uinteger("same_since").nullable().desc("earlier: when that content was stored."),
         boolean("older").desc("The new file's own date is before the own date of what is there."),
         str("free_name").nullable().desc("To keep both: a name that isn't taken, nor given to another file of this call.")}));

    out.push_back(model("TrashRestoreResult",
        "What trash.restore did (ops::trash::toJson(RestoreReport)).",
        {objectArray("files", "",
                     {uinteger("id"), str("path").desc("Where it was."), str("restored_to").nullable(),
                      boolean("in_place").desc("The file it was the content of has it again."),
                      str("archived").nullable().desc("It is back, but its content is archived in the bucket, in this storage "
                                                      "class, and needs a restore there before it can be read."),
                      str("error").nullable()}),
         uinteger("restored"), uinteger("failed"), intArray("left").desc("Not begun, for lack of time: ask again with these.")}));

    out.push_back(model("TrashEmptyResult",
        "What trash.empty did (ops::trash::toJson(EmptyReport)).",
        {uinteger("files"), uinteger("bytes"), uinteger("kept").desc("With all: files the caller sees but may not delete.")}));

    return out;
}

}
