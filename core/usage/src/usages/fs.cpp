#include "usages.hpp"

using namespace vh::protocols::shell;

// `vh fs`: vault file access over the CLI socket (#229), for hosts where the vault isn't mounted (macOS: the server
// never mounts there, #262) or a script wants one file. The client moves the bytes (protocols/shell/Transfer.hpp);
// the daemon authorizes every path with the same evaluator as the web console's HTTP lanes. Finder access on macOS is
// Vaulthalla Desktop's (valkyrianlabs/vaulthalla-desktop#1), not this command's; don't grow it into a second file API.
namespace vh::protocols::shell::fs_book {

static std::shared_ptr<CommandUsage> buildBaseUsage(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    return cmd;
}

static const auto vaultPos = Positional::WithAliases("vault", "Vault ID, or name with --owner", {"id", "name"},
                                                     contract::gen::ref("vault", {"id", "name"}));
static const auto pathPos = Positional::Alias("path", "Path inside the vault (starting at /)", "path");
static const auto localPos = Positional::Alias(
    "local", "Local file to upload, read by vh (not the daemon); - reads standard input", "file");

static const auto owner = Optional::Multi("owner", "User ID or username of the vault owner (required if using name)",
                                          {"owner"}, {"id", "name"})
                             .withGen("id", contract::gen::ref("user", {"id"}))
                             .withGen("name", contract::gen::ref("user", {"name"}));
static const auto remoteOpt = Optional::Single(
    "remote", "Which of the vault's buckets, by its remote's name or ID or the bucket's name (vh vault remote list); needed "
              "only when several could be meant", "remote", "remote");
static const auto output = Optional::ManyToOne(
    "output", "Write to this local file (written by vh, atomically, only if the whole file arrived intact); - for stdout",
    {"output", "o"}, "file");
static const auto overwriteFlag = Flag::WithAliases(
    "overwrite", "Replace the file if it exists (needs the Overwrite permission on it)", {"overwrite"});

static std::shared_ptr<CommandUsage> lsCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"ls", "list"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List a directory in a vault (or show one file). Needs the List permission on the path.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh fs ls 42 /", "List the top of vault 42."},
        {"vh fs ls photos /2026 --owner alice", "List /2026 in alice's vault named 'photos'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> getCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"get", "download"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Download a file from a vault. Needs the Read permission on it. Without --output the bytes go "
                       "to stdout (not to a terminal unless you pass -o -). Exit status: 0 only if every byte "
                       "arrived and authenticated; 66 not found, 77 permission denied, 75 busy, 65 a damaged transfer.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner, output};
    cmd->examples = {
        {"vh fs get 42 /reports/q3.pdf -o q3.pdf", "Download /reports/q3.pdf from vault 42 into ./q3.pdf."},
        {"vh fs get 42 /notes.txt -o -", "Print /notes.txt to stdout."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> putCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"put", "upload"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Upload a local file into a vault, encrypted like a web upload. Needs the Write permission on "
                       "the path (missing folders are created); replacing an existing file needs --overwrite and the "
                       "Overwrite permission, and fails if the file changes meanwhile. Nothing is stored unless every "
                       "byte arrives. Put options after the positionals. Exit status: 73 if the path exists, 77 "
                       "permission denied, 66 the local file is missing, 75 busy.";
    cmd->positionals = {vaultPos, localPos, pathPos};
    cmd->optional = {owner};
    cmd->optional_flags = {overwriteFlag};
    cmd->examples = {
        {"vh fs put 42 ./q3.pdf /reports/q3.pdf", "Upload ./q3.pdf to /reports/q3.pdf in vault 42."},
        {"vh fs put 42 ./q3.pdf /reports/q3.pdf --overwrite", "Replace /reports/q3.pdf with ./q3.pdf."},
        {"vh fs put 42 - /logs/today.log", "Upload standard input."}
    };
    return cmd;
}

static const auto recursiveFlag = Flag::WithAliases(
    "recursive", "Remove a folder that isn't empty, with everything in it", {"recursive", "r"});
static const auto fromPos = Positional::Alias("from", "Path of the entry to move (starting at /)", "from");
static const auto toPos = Positional::Alias("to", "Its new path, name included (starting at /)", "to");

// rm, mkdir and mv run the console's own operations (ops::fs): the same permission check, read-only refusal on a copy
// of another server's vault, audit event and sync pass.
static std::shared_ptr<CommandUsage> rmCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"rm", "remove", "delete"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Delete a file, link or folder in a vault, as the web console does: files go to the vault's "
                       "trash (`vh trash` brings them back), folders and links are removed. A folder that isn't empty needs "
                       "--recursive. In a terminal it asks first when files can't be brought back, because the vault has "
                       "no trash or they are too large for it; a script is not asked. Put options after the positionals. "
                       "Needs the Delete permission on the path. Exit status: 66 not found, 77 permission denied, 69 the "
                       "vault is read-only here, 1 a folder that isn't empty, or not confirmed.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner};
    cmd->optional_flags = {recursiveFlag, Flag::WithAliases("yes", "Don't ask", {"yes"})};
    cmd->examples = {
        {"vh fs rm 42 /reports/old.pdf", "Move /reports/old.pdf in vault 42 to its trash."},
        {"vh fs rm 42 /drafts --recursive", "Remove the folder /drafts and everything in it."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> mkdirCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"mkdir"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Create a folder in a vault. Its parent folder must exist. Needs the Touch permission on the "
                       "path. Exit status: 73 the path exists, 66 the parent folder is missing, 77 permission denied.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner};
    cmd->examples = {{"vh fs mkdir 42 /reports/2026", "Create the folder /reports/2026 in vault 42."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> mvCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"mv", "move", "rename"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Move or rename a file, link or folder in a vault. <to> is the entry's new path; an existing "
                       "entry there is never replaced. Within one folder it needs the Rename permission, into another "
                       "the Move permission and what creating the entry there needs. Exit status: 73 <to> exists, 66 "
                       "<from> or the folder of <to> is missing, 77 permission denied.";
    cmd->positionals = {vaultPos, fromPos, toPos};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh fs mv 42 /draft.txt /final.txt", "Rename /draft.txt to /final.txt in vault 42."},
        {"vh fs mv 42 /final.txt /reports/final.txt", "Move it into /reports."}
    };
    return cmd;
}

static const auto restoreDays = Optional::ManyToOne(
    "days", "How many days the readable copy stays, 1 to 365 (default: 7)", {"days"}, "n");
static const auto restoreTier = Optional::ManyToOne(
    "tier", "Retrieval speed: standard (default) or bulk (slower and cheaper)", {"tier"}, "standard|bulk");
static const auto restoreYes = Flag::Alias("yes", "Request the restore; without it the command only reports", "yes");

static std::shared_ptr<CommandUsage> restoreCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"restore"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Make archived files readable again: files whose only copy is in the bucket in an archive storage "
                       "class (AWS GLACIER or DEEP_ARCHIVE). Without --yes nothing is requested: it lists how many files "
                       "at the path are archived, their size and how long the provider takes, and how earlier requests are "
                       "doing. With --yes it requests up to 1,000 files per run (run it again for the rest); the provider "
                       "bills the requests, the retrieval and the temporary copy. Restored files are read like any other "
                       "until the copy expires. In a vault with several buckets, a file that can be read from one of them "
                       "is only reported, unless --remote names the bucket to restore it in. Needs the Read permission on each file and, with --yes, the vault's sync "
                       "trigger permission. Exit status: 66 not found, 77 permission denied, 1 a request failed.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner, remoteOpt, restoreDays, restoreTier};
    cmd->optional_flags = {restoreYes};
    cmd->examples = {
        {"vh fs restore 42 /tapes", "Show what is archived in /tapes and what restoring it would request."},
        {"vh fs restore 42 /tapes --tier bulk --days 14 --yes",
         "Request everything archived in /tapes with bulk retrieval, readable for 14 days."},
        {"vh fs restore 42 /tapes/1987.mkv --yes", "Request one file."}
    };
    return cmd;
}

static const auto tierName = Positional::Alias(
    "tier", "A storage tier of the vault's provider (vh fs tier set names them when it doesn't know one)", "tier");
static const auto applyYes = Flag::Alias("yes", "Rewrite the objects; without it the command only reports", "yes");

static std::shared_ptr<CommandUsage> tierSetCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"set"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Store new files under a directory in this storage tier, and print what the tier costs. It holds "
                       "for everything below, except under a directory with a tier of its own, and stays with the "
                       "directory when that is renamed or moved. Files already stored keep their storage class. Needs "
                       "the permission to edit the vault.";
    cmd->positionals = {vaultPos, pathPos, tierName};
    cmd->optional = {owner, remoteOpt};
    cmd->examples = {{"vh fs tier set 42 /tapes deep_archive", "Store what is added to /tapes in S3 Glacier Deep Archive."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> tierClearCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"clear"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Remove a directory's own storage tier: new files under it take the tier of the next directory up "
                       "that has one, else the vault's. Needs the permission to edit the vault.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner, remoteOpt};
    cmd->examples = {{"vh fs tier clear 42 /tapes", "Let /tapes take the vault's storage tier again."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> tierShowCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"show"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show the storage tier new content at a path gets and where it is set (the directory itself, a "
                       "directory above it, or the vault). For a directory it lists those below with their own tier; for "
                       "a file it shows the storage class its object has now and whether that differs. It sends no "
                       "request to the bucket.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner, remoteOpt};
    cmd->examples = {{"vh fs tier show 42 /tapes", "Show the storage tier of /tapes."},
                     {"vh fs tier show 42 /tapes/1987.mkv", "Show the storage class that file has now."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> tierApplyCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"apply"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Rewrite the files already stored under a path to the storage tier each has now, with one copy "
                       "inside the bucket per file. Without --yes nothing is rewritten: it shows how many files and "
                       "bytes that is and what the provider bills for replacing them early. With --yes it rewrites up to "
                       "1,000 files per run (run it again for the rest). Archived files that aren't restored are skipped "
                       "and counted. Needs the permission to edit the vault and, with --yes, the vault's sync trigger "
                       "permission. Exit status: 66 not found, 77 permission denied, 1 stopped or a file failed.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner, remoteOpt};
    cmd->optional_flags = {applyYes};
    cmd->examples = {{"vh fs tier apply 42 /tapes", "Show what rewriting /tapes to its storage tier would send."},
                     {"vh fs tier apply 42 /tapes --yes", "Do it."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> tierCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"tier"};
    cmd->description = "Storage tiers by directory: keep part of an S3 vault in another storage class than the rest. "
                       "With several buckets they act on the one whose provider has tiers, or on that of --remote.";
    cmd->subcommands = {tierSetCmd(cmd->weak_from_this()), tierClearCmd(cmd->weak_from_this()),
                        tierShowCmd(cmd->weak_from_this()), tierApplyCmd(cmd->weak_from_this())};
    cmd->examples = {{"vh fs tier set 42 /tapes deep_archive", "Store what is added to /tapes in S3 Glacier Deep Archive."},
                     {"vh fs tier show 42 /", "Show the vault's storage tier and the directories with their own."}};
    return cmd;
}

static const auto keepYes = Flag::Alias("yes", "Set it and download what isn't on this server's disk yet; without it a "
                                               "command that would have to download only reports", "yes");
static const auto keepOff = Flag::Alias("off", "Don't keep it: its files may be freed though a folder above it is kept", "off");

static std::shared_ptr<CommandUsage> keepSetCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"set"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Keep a file, or everything in a folder, on this server's disk, whatever the vault's local limit says. "
                       "The nearest setting above a file holds, new files under a kept folder stay too, and the setting "
                       "stays with the file or folder when that is renamed or moved. When files are only in the vault's "
                       "buckets it shows how many, how much, what downloading them costs and whether they fit; --yes sets it "
                       "and downloads them, for up to five minutes per run (run it again for the rest). Archived files are "
                       "listed and never restored. For vaults with the sync strategy cache; in a hybrid vault "
                       "that is vh fs store. Needs the permission to edit "
                       "the vault and, to download, the vault's sync trigger permission. Exit status: 66 not found, 77 "
                       "permission denied, 1 it doesn't fit, stopped or a file failed.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner};
    cmd->optional_flags = {keepYes, keepOff};
    cmd->examples = {{"vh fs keep set 42 /photos", "Show what keeping /photos would download, or keep it when all is here."},
                     {"vh fs keep set 42 /photos --yes", "Keep /photos and download what is missing."},
                     {"vh fs keep set 42 /photos/raw --off", "Let /photos/raw go, inside the kept /photos."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> keepClearCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"clear"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Remove a file's or folder's own setting: the next one above it holds again, and without one its files "
                       "may be freed. Frees nothing itself. For vaults with the sync strategy cache. Needs the permission to edit "
                       "the vault.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner};
    cmd->examples = {{"vh fs keep clear 42 /photos", "Remove the setting of /photos."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> keepShowCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"show"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show whether a path is kept on this server's disk, by which setting, and how much of it is there now; in "
                       "a hybrid vault, how it is stored. "
                       "For a folder it lists the settings below it; for a file, what each of the vault's buckets has of it. "
                       "It sends no request to a bucket.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner};
    cmd->examples = {{"vh fs keep show 42 /", "Show the vault's settings and how much of it is on this server's disk."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> keepCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"keep"};
    cmd->description = "Choose what of a cache vault always stays on this server's disk (in a hybrid vault: vh fs store). This is "
                       "about the server: what Vaulthalla Desktop keeps on a Mac is set there.";
    cmd->subcommands = {keepSetCmd(cmd->weak_from_this()), keepClearCmd(cmd->weak_from_this()),
                        keepShowCmd(cmd->weak_from_this())};
    cmd->examples = {{"vh fs keep set 42 /photos --yes", "Keep /photos on this server's disk."},
                     {"vh fs keep show 42 /", "Show what is kept."}};
    return cmd;
}

static const auto freeYes = Flag::Alias("yes", "Free the files; without it the command only reports", "yes");
static const auto freeArchivedOk = Flag::Alias(
    "archived_ok", "Also free files whose other copies are all archived: opening one then needs a paid restore that takes "
                   "hours. With --yes it also needs --confirm", "archived-ok");
static const auto freeConfirm = Optional::Single("confirm", "The vault's name, to confirm --archived-ok", "confirm", "vault");

static std::shared_ptr<CommandUsage> freeCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"free"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Delete the copies of a file, or of a folder's files, from this server's disk once it is proven that "
                       "the vault's buckets can give them back. The files stay in the vault: opening one downloads it again, "
                       "whole. Without --yes nothing is deleted: it shows what would go, what stays and why. With --yes each "
                       "file is checked against every bucket right before its copy goes, for up to five minutes per run (run "
                       "it again for the rest); a copy no checksum proves is downloaded once first. For vaults with the sync "
                       "strategy cache, and in hybrid ones for what is stored in the cloud, which goes by itself too. Needs the "
                       "permission to edit the vault. Exit status: 66 not found, 77 permission denied, 1 stopped, or the file "
                       "has to stay.";
    cmd->positionals = {vaultPos, pathPos};
    cmd->optional = {owner, freeConfirm};
    cmd->optional_flags = {freeYes, freeArchivedOk};
    cmd->examples = {{"vh fs free 42 /tapes", "Show what could be freed in /tapes, and what stays and why."},
                     {"vh fs free 42 /tapes --yes", "Free it."},
                     {"vh fs free 42 /tapes --archived-ok --yes --confirm family",
                      "Also free files whose only other copies are archived."}};
    return cmd;
}

static const auto storeWhere = Positional::Alias(
    "where", "disk (on this server and in the bucket) or cloud (in the bucket only); without it the command shows how the path is "
             "stored, and without a path everything at the top of the vault", "where")
    .withGen(contract::gen::oneOf({"disk", "cloud"}));
static const auto storeYes = Flag::Alias("yes", "Set it; without it a command that would remove files from this server or "
                                                "download any only reports", "yes");
static const auto storeArchivedOk = Flag::Alias(
    "archived_ok", "Store it in the cloud though the bucket archives it, so that opening a file takes a paid restore that lasts "
                   "hours", "archived-ok");

static std::shared_ptr<CommandUsage> storeCmd(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"store"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Choose how a file or folder at the top of a hybrid vault is stored: on disk or in the cloud. Everything in "
                       "a folder is stored as the folder is. cloud: once every bucket is proven to have a file, its copy leaves "
                       "this server's disk by itself, now and for what is added later. The files stay in the vault: opening one "
                       "downloads it again, which the provider bills, and it then stays here for a day, or for a week where only "
                       "archived copies would be left. disk: everything is here, and in the bucket too; what isn't here is "
                       "downloaded, for up to five minutes per run (run it again for the rest). On / it sets how files and "
                       "folders that are added at the top later are stored. Without --yes it shows what it is about and what it "
                       "costs. For vaults with the sync strategy hybrid (vh vault sync hybrid). Needs the permission to edit the "
                       "vault and, to download, the vault's sync trigger permission. Exit status: 66 not found, 77 permission "
                       "denied, 1 it can't be done in this vault, needs --archived-ok, doesn't fit, or a file failed.";
    cmd->positionals = {vaultPos, pathPos, storeWhere};
    cmd->optional = {owner};
    cmd->optional_flags = {storeYes, storeArchivedOk};
    cmd->examples = {{"vh fs store 42", "Show how everything at the top of vault 42 is stored."},
                     {"vh fs store 42 /films cloud --yes", "Store /films in the cloud."},
                     {"vh fs store 42 /films disk --yes", "Store /films on disk again, and download it."},
                     {"vh fs store 42 / cloud --yes", "Store what is added at the top of the vault from now on in the cloud."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> base(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"fs", "files"};
    cmd->description = "Read and write vault files without a mount (bytes travel over the vh socket): the CLI file "
                       "path on macOS, where the server never mounts vaults.";
    cmd->subcommands = {lsCmd(cmd->weak_from_this()), getCmd(cmd->weak_from_this()), putCmd(cmd->weak_from_this()),
                        mkdirCmd(cmd->weak_from_this()), mvCmd(cmd->weak_from_this()), rmCmd(cmd->weak_from_this()),
                        restoreCmd(cmd->weak_from_this()), tierCmd(cmd->weak_from_this()),
                        keepCmd(cmd->weak_from_this()), storeCmd(cmd->weak_from_this()),
                        freeCmd(cmd->weak_from_this())};
    cmd->examples = {
        {"vh fs ls 42 /", "List the top of vault 42."},
        {"vh fs get 42 /a.txt -o a.txt", "Download a file."},
        {"vh fs put 42 ./a.txt /a.txt", "Upload a file."},
        {"vh fs rm 42 /a.txt", "Move a file to the vault's trash."}
    };
    return cmd;
}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "File Commands";
    book->root = base(parent);
    return book;
}

}
