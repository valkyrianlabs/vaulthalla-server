// ws book: trash.* (core/src/protocols/ws/handler/Trash.cpp → ops::trash; .claude/context/trash.md). Shapes: ops::trash::toJson.

#include "fields.hpp"

namespace vh::contract::ws::detail {

std::vector<WsCommandUsage> trashCommands() {
    using namespace std::chrono_literals;
    std::vector<WsCommandUsage> out;
    const auto ids = [] { return intArray("ids").gen(gen::ref("trash_item", {"id"})).desc("Ids of files in the vault's trash (trash.list), at most 1000."); };
    const auto confirm = [] { return boolean("confirm").opt().desc("The person confirmed."); };

    out.push_back({
        .command = "trash.list",
        .description = "The deleted and replaced files that wait in a vault's trash, the newest first: who took them away, how "
                       "much time each has left, where its content is and what bringing it back costs. Files the caller may "
                       "not look up are left out without a word. 200 at a time: go on with before set to `next`.",
        .payload = {vaultId(), vaultPath("path").opt().nullable().desc("Only what was at or below this path."),
                    uinteger("before").opt().nullable().desc("Only files with a smaller id."),
                    uinteger("limit").opt().nullable().min(1).max(200)},
        .response = {object("trash", "TrashListing")},
        .refusal_codes = opsRefusals(),
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "trash.restore",
        .description = "Puts files back where they were; folders that are gone are made again, and nothing is ever replaced: a "
                       "file whose name is in use comes back beside it. Needs Write at each old path (Touch for the folders). "
                       "Content that only a bucket has is downloaded first, except where files may stay in the bucket. What "
                       "goes wrong with one file is in its line. After 20 seconds no further file is begun: ask again with "
                       "the ids in `left`. Refused (read_only) on a vault held here as another server's copy. in_place puts "
                       "replaced content back into its file instead (Overwrite there); what the file holds now goes to the trash.",
        .payload = {vaultId(), ids(), boolean("in_place").opt()},
        .response = {object("result", "TrashRestoreResult")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized", "read_only"},
        .client_timeout = 1800s,
    });

    out.push_back({
        .command = "trash.empty",
        .description = "Deletes files in the trash for good, here and in every bucket of the vault: these ids, or everything the "
                       "caller may delete (all). Needs Delete at each old path, a confirmation (trash_empty) and a data.destroy "
                       "step-up. Refused (read_only) on a vault held here as another server's copy.",
        .payload = {vaultId(), ids().opt(), boolean("all").opt(), confirm()},
        .response = {object("result", "TrashEmptyResult")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized", "read_only"},
        .confirmations = {{.code = "trash_empty",
                           .accept_field = "confirm",
                           .description = "Says how many files go for good, and what a bucket still bills for them."}},
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "trash.keep.get",
        .description = "How long a file stays in the vault's trash. Needs the permission to view the vault's sync settings.",
        .payload = {vaultId()},
        .response = {object("keep", "TrashKeep")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "trash.keep.set",
        .description = "Sets how long a file stays in the vault's trash (seconds; null follows the server's setting, trash.keep, "
                       "as it changes), or how much of this server's disk the vault's trash may take (max_bytes; null: only the "
                       "server's limit), one of the two. A vault whose sync can replace files (cache, sync) keeps them for at "
                       "least an hour. What ends the time of files needs a confirmation (trash_keep_less) and a data.destroy "
                       "step-up. Needs the permission to edit the vault's sync settings.",
        .payload = {vaultId(), uinteger("seconds").opt().nullable().max(31536000).gen(gen::intRange(3600, 31536000)).desc("0: no trash."),
                    uinteger("max_bytes").opt().nullable(), confirm()},
        .response = {object("keep", "TrashKeep")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized", "read_only"},
        .confirmations = {{.code = "trash_keep_less",
                           .accept_field = "confirm",
                           .description = "Says what the lower setting means for the vault's files, and how many go."}},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "trash.check",
        .description = "Before files are deleted or replaced: whether they can be brought back and for how long, in words for the "
                       "person who is asked. Files that are too large for the trash are gone at once. Needs Lookup on each path.",
        .payload = {vaultId(), strArray("paths").gen(gen::path("/{a}{a}{a}{9}")).desc("Files and folders.")},
        .response = {object("check", "TrashCheck")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "trash.server.get",
        .description = "The trash of all vaults together beside the disk it is on: how large the disk is, how much of it is used and "
                       "free, what the trash takes here and in the buckets, by vault, and the server's settings for it. Needs the "
                       "permission to view system statistics.",
        .payload = {},
        .response = {object("server", "TrashServer")},
        .refusal_codes = opsRefusals(),
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "trash.server.set",
        .description = "Sets the server's trash.* in config.yaml, without a restart: how long files stay (keep, for every vault "
                       "without a time of its own), what the trash of all vaults together may take of the disk (max_size), and how "
                       "much of the disk stays free before the trash is emptied early (low_space). It counts for files that are in "
                       "the trash already: when some would go, that needs a confirmation (trash_keep_less) and a data.destroy "
                       "step-up. Super admins only.",
        .payload = {str("keep").opt().nullable().desc("90m, 2h, 7d or off."),
                    str("max_size").opt().nullable().desc("A share of the disk (5%), a size (200GB) or off."),
                    str("low_space").opt().nullable().desc("A share of the disk (10%) or a size (50GB)."), confirm()},
        .response = {object("server", "TrashServer")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized"},
        .confirmations = {{.code = "trash_keep_less",
                           .accept_field = "confirm",
                           .description = "Says how many files go with the next sync, and how much that is."}},
        .client_timeout = 60s,
    });

    return out;
}

}
