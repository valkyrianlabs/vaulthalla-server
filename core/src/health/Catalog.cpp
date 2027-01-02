#include "health/Catalog.hpp"

#include <algorithm>
#include <utility>

namespace vh::health {

namespace {

Remedy open(std::string label, std::string href) {
    return {.id = "open", .label = std::move(label), .kind = "open", .href = std::move(href)};
}

// Read-only lines, as far as a line can be: what changes something is described in the explanation's steps.
Remedy shell(std::string id, std::string label, std::string line) {
    return {.id = std::move(id), .label = std::move(label), .kind = "shell", .shell = std::move(line)};
}

Remedy serverLog() {
#ifdef __APPLE__
    return shell("log", "Read the server's log", "sudo tail -n 200 /Library/Logs/Vaulthalla/server.log");
#else
    return shell("log", "Read the server's log", "sudo journalctl -u vaulthalla.service -n 200 --no-pager");
#endif
}

Remedy databaseLog() {
#ifdef __APPLE__
    return serverLog();
#else
    return shell("database", "See whether PostgreSQL runs", "systemctl status postgresql --no-pager");
#endif
}

FindingClass cls(std::string code, std::string cardId, std::string title, std::string maxSeverity, const bool notifies,
                 std::vector<Remedy> remedies, Explanation explanation) {
    return {.code = std::move(code),
            .cardId = std::move(cardId),
            .title = std::move(title),
            .maxSeverity = std::move(maxSeverity),
            .notifies = notifies,
            .remedies = std::move(remedies),
            .explanation = std::move(explanation)};
}

// The console's pages (DashboardOverview.cpp, dashboardOverviewDescriptors). Desktop maps them to its own sections.
constexpr auto kFilesystem = "/health/filesystem#fuse";
constexpr auto kStorage = "/health/storage#storage-backend";
constexpr auto kTrash = "/health/storage#trash";
constexpr auto kDatabase = "/health/storage#database";
constexpr auto kRetention = "/health/storage#retention";
constexpr auto kOperations = "/health/activity#operation-queue";
constexpr auto kSpend = "/cost#spend";
constexpr auto kCostAlerts = "/cost#budget-alerts";
constexpr auto kOverrides = "/cost#overrides";
constexpr auto kPricingSettings = "/settings#pricing";
constexpr auto kMirrors = "/linked-servers/mirrors#opaque-copies";
constexpr auto kApiKeys = "/credentials";
constexpr auto kSync = "/sync";
constexpr auto kSystem = "/health/runtime#system-health";
constexpr auto kPools = "/health/runtime#thread-pools";
constexpr auto kConnections = "/health/runtime#connections";

std::vector<FindingClass> build() {
    // `notifies`: every error, and the warnings that mean something is wrong or waits on a person. Normal work, such as
    // a queued or running operation, is no finding at all. Marks of a class removed here stay in health_finding_state,
    // where nobody can turn them back on: remove them with a migration (223, 224).
    std::vector<FindingClass> all{
        // Each check of the system is a class of its own (stats::model::systemHealthConcerns).
        cls("system.health.services", "system.health", "A background service is not running", "error", true,
            {open("Open system health", kSystem), shell("status", "Show what runs", "vh status"), serverLog()},
            {.meaning = "Vaulthalla runs its work, such as syncing, cleanup and the listeners, in background "
                        "services. At least one of them is stopped.",
             .causes = {"The service stopped after an error, which the log has.",
                        "The server is starting or shutting down."},
             .tries = {"Wait a minute and look again if the server has just started.",
                       "Read the log for the service that is named.",
                       "Restart Vaulthalla if it stays stopped."}}),
        cls("system.health.components", "system.health", "Part of the server did not start", "error", true,
            {open("Open system health", kSystem), shell("status", "Show what runs", "vh status"), serverLog()},
            {.meaning = "A part of the server that others depend on is missing, so what needs it does not work.",
             .causes = {"The server is still starting.",
                        "That part failed at start, for example since the database or a secret was not available."},
             .tries = {"Wait a minute and look again if the server has just started.",
                       "Read the first errors in the log after the last start.",
                       "Restart Vaulthalla once the cause is gone."}}),
        cls("system.health.database", "system.health", "The server has trouble with its database", "error", true,
            {open("Open system health", kSystem), databaseLog(), serverLog()},
            {.meaning = "Accounts, permissions, vaults and the list of files are in PostgreSQL. While it can't be "
                        "reached, little else works; a few lost connections alone are replaced.",
             .causes = {"PostgreSQL is stopped or restarting.",
                        "It refuses connections: too many are open, or its password or address changed.",
                        "Its disk is full."},
             .tries = {"See whether PostgreSQL runs, and start it if it doesn't.",
                       "Check that its disk has room.",
                       "Vaulthalla connects again by itself. Restart it only if it doesn't within a minute."}}),
        cls("system.health.listeners", "system.health", "A listener is not ready", "warning", true,
            {open("Open system health", kSystem), shell("status", "Show what runs", "vh status"), serverLog()},
            {.meaning = "A port that is turned on in the configuration takes no connections, so whatever uses it, "
                        "such as the console, downloads or S3 clients, can't connect.",
             .causes = {"Another program uses the port.",
                        "The address in the configuration is not one of this server's.",
                        "The server is still starting."},
             .tries = {"Read the log for the listener that is named.",
                       "Free the port or change it in the configuration, then restart Vaulthalla."}}),
        cls("system.health.fuse_missing", "system.health", "The filesystem is not mounted", "warning", true,
            {open("Open system health", kSystem), shell("status", "Show what runs", "vh status"), serverLog()},
            {.meaning = "Vaults aren't available as folders on this server. The console, the API and syncing work "
                        "without it.",
             .causes = {"FUSE is not installed or not allowed on this server.",
                        "Something else is mounted at, or was left in, the mount point.",
                        "The filesystem was unmounted by hand."},
             .tries = {"Read the log: it says why mounting failed.",
                       "Restart Vaulthalla once the cause is gone."}}),
        cls("system.health.vaults_unavailable", "system.health", "A vault can't be opened", "warning", true,
            {open("Open system health", kSystem), shell("vault", "Look at the vault", "vh vault info <vault>"),
             shell("keys", "See how each vault can be recovered", "vh vault keys status all"), serverLog()},
            {.meaning = "The vault is there but can't be used on this server. Its other vaults are not affected.",
             .causes = {"Its key can't be read on this machine, for example after moving to other hardware.",
                        "Its folder is on a disk that is not there."},
             .tries = {"Read the reason named with the vault.",
                       "Attach or mount the missing disk.",
                       "If its key is missing, import the key you saved: vh vault keys import."}}),
        cls("system.health.recovery_material", "system.health", "A vault depends on this server alone", "warning", true,
            {open("Open system health", kSystem),
             shell("keys", "See how each vault can be recovered", "vh vault keys status all")},
            {.meaning = "If this server is lost, the vault can't be decrypted: its files are encrypted and nobody "
                        "else has its key or its key backup.",
             .causes = {"The vault's key was never exported.",
                        "The vault can't put its encrypted index into its bucket, or that is turned off."},
             .tries = {"Export the key and keep it somewhere safe, away from this server: vh vault keys export "
                       "<vault>."}}),
        cls("system.health.manifest_unpublishable", "system.health", "A vault's index can't be published", "warning", true,
            {open("Open system health", kSystem),
             shell("remote", "See the bucket's access", "vh vault remote access <vault>"),
             shell("sync", "See its last syncs", "vh vault sync runs <vault>")},
            {.meaning = "The bucket can't take the vault's encrypted index in the safe way Vaulthalla needs, so "
                        "syncing with it waits.",
             .causes = {"The storage provider lacks conditional writes.",
                        "The access key may not write everything the vault needs."},
             .tries = {"Read the reason named with the vault.",
                       "Give the access key the missing permission, or move the vault to a bucket that supports it."}}),
        cls("system.health.remote_attach_failed", "system.health", "Moving a vault into a bucket failed", "warning", true,
            {open("Open system health", kSystem),
             shell("remote", "See the bucket's access", "vh vault remote access <vault>"), serverLog()},
            {.meaning = "A vault was being moved into a bucket and it stopped. Its files are still on this server.",
             .causes = {"The bucket or its access key refused.",
                        "The connection broke, or the server stopped in between."},
             .tries = {"Read the reason named with the vault.",
                       "Start the move again once it is gone."}}),
        cls("system.health.remote_detach_failed", "system.health", "Moving a vault out of its bucket failed", "warning", true,
            {open("Open system health", kSystem),
             shell("remote", "See the bucket's access", "vh vault remote access <vault>"), serverLog()},
            {.meaning = "A vault was being moved out of its bucket and it stopped. It still syncs with the bucket as "
                        "before.",
             .causes = {"This server's disk has too little room for the files.",
                        "The bucket refused, or the connection broke."},
             .tries = {"Read the reason named with the vault.",
                       "Start the move again once it is gone."}}),
        cls("system.health.remote_read_only", "system.health", "A bucket is read only", "warning", true,
            {open("Open system health", kSystem),
             shell("remote", "See the bucket's access", "vh vault remote access <vault>")},
            {.meaning = "Files can be read from the bucket, but changes made here can't be sent to it and wait on "
                        "this server.",
             .causes = {"The access key may only read.",
                        "Writing was turned off for this bucket."},
             .tries = {"See which access the bucket has.",
                       "Give the access key write permission, or turn writing on again."}}),
        cls("system.health.remote_unavailable", "system.health", "A bucket isn't used", "warning", true,
            {open("Open system health", kSystem),
             shell("remote", "See the bucket's access", "vh vault remote access <vault>")},
            {.meaning = "The bucket is paused or its access is off. Files that are only there can't be opened, and "
                        "changes wait on this server.",
             .causes = {"Somebody paused it.",
                        "Its access was turned off, or the provider refuses the access key."},
             .tries = {"See which access the bucket has and why.",
                       "Resume it, or renew its access key."}}),
        cls("system.health.account_key", "system.health", "The account's recovery key needs a decision", "warning", true,
            {open("Open system health", kSystem), shell("account", "See the account's key", "vh cloud key status")},
            {.meaning = "The recovery key of the linked Vaulthalla account can't be used as it is, until you decide "
                        "what it should be.",
             .causes = {"The key was replaced on another server or in the account.",
                        "This server was linked and the key was not confirmed yet."},
             .tries = {"See what the key's status says and follow it.",
                       "Never make a new key while an older backup still needs the old one."}}),
        cls("system.health.managed_storage", "system.health", "Managed storage needs attention", "warning", true,
            {open("Open system health", kSystem), shell("managed", "See managed storage", "vh cloud storage status")},
            {.meaning = "Storage that comes with the linked Vaulthalla account has a problem, which can stop vaults "
                        "that use it from syncing.",
             .causes = {"The storage is full or its plan ended.",
                        "The account could not be reached for a while."},
             .tries = {"Read what is named with the finding.",
                       "Free space or change the plan in the account."}}),
        cls("system.health.sealed_secrets", "system.health", "The server's sealed secrets need attention", "warning", true,
            {open("Open system health", kSystem),
             shell("secrets", "See how the secrets are sealed", "vh secrets policy")},
            {.meaning = "The server's master secrets are sealed to this machine's security chip. They aren't sealed "
                        "as the policy says, or no backup of them was made.",
             .causes = {"The policy changed and the secrets were not sealed again.",
                        "No backup was exported since they were made.",
                        "Firmware or the boot configuration changed."},
             .tries = {"See what the policy says.",
                       "Seal them again with vh secrets reseal, or save a backup with vh secrets export."}}),
        cls("system.threadpools.pressured", "system.threadpools", "Worker pools are under pressure", "warning", false,
            {open("Open thread pools", kPools), shell("load", "See this server's load", "uptime")},
            {.meaning = "More jobs wait than the pool's workers can start soon. Work still moves, only later.",
             .causes = {"Many files are uploaded, synced or previewed at once.",
                        "The disk, the database or a bucket answers slowly."},
             .tries = {"Nothing, if a large upload or sync runs: it goes away with it.",
                       "If it stays, look at the storage and database findings first."}}),
        cls("system.threadpools.saturated", "system.threadpools", "Worker pools are saturated", "error", true,
            {open("Open thread pools", kPools), shell("load", "See this server's load", "uptime"), serverLog()},
            {.meaning = "Far more jobs wait than the pool can work off, so whatever uses it is slow or seems to "
                        "hang.",
             .causes = {"Far more work arrived than this server can do.",
                        "Workers wait for a disk, database or bucket that doesn't answer."},
             .tries = {"Look at the storage and database findings first: they are often the cause.",
                       "Pause large uploads or syncs and see whether the queue shrinks.",
                       "Restart Vaulthalla if it doesn't shrink at all."}}),
        cls("system.threadpools.degraded", "system.threadpools", "A worker pool is degraded", "error", true,
            {open("Open thread pools", kPools), serverLog()},
            {.meaning = "A pool has no workers, so none of its jobs run.",
             .causes = {"The server is starting or shutting down.",
                        "The pool failed at start."},
             .tries = {"Wait a minute and look again if the server has just started.",
                       "Read the log, then restart Vaulthalla."}}),
        cls("system.connections.unauthenticated_critical", "system.connections", "Unauthenticated connections are piling up", "error", true,
            {open("Open connections", kConnections), serverLog()},
            {.meaning = "Many connections are open that never signed in. They can see nothing, but they use up room "
                        "for real ones.",
             .causes = {"A program or a scan opens connections and never signs in.",
                        "A client with an ended session keeps connecting.",
                        "A proxy keeps old connections open."},
             .tries = {"See on the connections page where they come from.",
                       "Block the address in your firewall or proxy if you don't know it."}}),
        cls("system.connections.unknown", "system.connections", "Connection state is unavailable", "warning", false,
            {open("Open connections", kConnections), serverLog()},
            {.meaning = "The server can't say how many connections are open. Whether there is a problem is unknown.",
             .causes = {"The server is starting or shutting down."},
             .tries = {"Look again in a minute.",
                       "Read the log and restart Vaulthalla if it stays."}}),
        cls("system.fuse.error_rate_high", "system.fuse", "Filesystem errors are high", "error", true,
            {open("Open the filesystem", kFilesystem), serverLog(),
             shell("disk", "See the room on the disks", "df -hx fuse.vaulthalla-fuse")},
            {.meaning = "Many reads and writes in the mounted folders fail, so programs that use them see errors. "
                        "What failed is named by its error code.",
             .causes = {"EIO: a file's content could not be read from the disk or its bucket.",
                        "ENOSPC: a disk or a vault's quota is full.",
                        "A program repeats something that can't work."},
             .tries = {"Look at the error codes that are named.",
                       "Look at the storage findings: a bucket or disk that fails shows up here, too.",
                       "Read the log for the files' errors."}}),
        cls("system.fuse.error_rate_elevated", "system.fuse", "Filesystem errors are elevated", "warning", true,
            {open("Open the filesystem", kFilesystem), serverLog(),
             shell("disk", "See the room on the disks", "df -hx fuse.vaulthalla-fuse")},
            {.meaning = "More reads and writes in the mounted folders fail than usual. What failed is named by its "
                        "error code.",
             .causes = {"EIO: a file's content could not be read from the disk or its bucket.",
                        "ENOSPC: a disk or a vault's quota is full.",
                        "A program repeats something that can't work."},
             .tries = {"Look at the error codes that are named.",
                       "Look at the storage findings: a bucket or disk that fails shows up here, too."}}),
        cls("system.storage.error_vaults", "system.storage", "A vault's storage is in error", "error", true,
            {open("Open storage", kStorage), shell("vault", "Look at the vault", "vh vault info <vault>"), serverLog()},
            {.meaning = "The storage of a vault did not start or can't be read, so its files can't be used.",
             .causes = {"Its folder is on a disk that is not there or can't be read.",
                        "The vault's settings are incomplete."},
             .tries = {"Read the reason named with the vault.",
                       "Attach the disk or repair its permissions, then restart Vaulthalla."}}),
        cls("system.storage.degraded_vaults", "system.storage", "A vault's storage is degraded", "warning", true,
            {open("Open storage", kStorage), shell("vault", "Look at the vault", "vh vault info <vault>")},
            {.meaning = "A vault works only in part: it is turned off, almost out of space, or has no bucket.",
             .causes = {"Its quota or its disk is almost full.",
                        "Somebody turned the vault off.",
                        "Its bucket was never set."},
             .tries = {"Read the reason named with the vault.",
                       "Free space or raise its quota, or turn the vault on again."}}),
        cls("system.storage.sync_failing", "system.storage", "A vault keeps failing to sync", "error", true,
            {open("Open storage", kStorage), shell("sync", "See its last syncs", "vh vault sync runs <vault>"),
             shell("remote", "See the bucket's access", "vh vault remote access <vault>")},
            {.meaning = "The last syncs of the vault all failed. Files are safe where they are, but changes may not "
                        "reach the bucket.",
             .causes = {"The access key was changed, removed or lost a permission.",
                        "The bucket can't be reached.",
                        "A budget or a limit of the provider stops it."},
             .tries = {"Read the last error of the vault's sync.",
                       "Check the bucket's access.",
                       "Repair it: the next sync goes on where this one stopped."}}),
        cls("system.storage.sync_stalling", "system.storage", "A vault's syncs keep stopping early", "warning", true,
            {open("Open storage", kStorage), shell("sync", "See why each one stopped", "vh vault sync runs <vault>"),
             shell("limits", "See its request limits", "vh vault sync info <vault>")},
            {.meaning = "The last syncs of the vault all stopped before they were done. Nothing is lost: what was left "
                        "waits on this server, but it reaches the bucket late or never.",
             .causes = {"The vault's request limit is too low for what changes, so each sync ends at it.",
                        "The bucket changed while it was synced, or refuses what the sync needs."},
             .tries = {"Read the reason named with the vault.",
                       "If it is the request limit, raise it, or let several syncs work through what waits.",
                       "Else repair what the reason names: the next sync goes on where this one stopped."}}),
        // A run without a stop reason whose silence means something (sync::Controller::tellsProgress).
        cls("system.storage.sync_stands_still", "system.storage", "A sync stands still", "warning", true,
            {open("Open storage", kStorage), shell("sync", "See the vault's syncs", "vh vault sync runs <vault>"),
             shell("fix", "End it and start the next one", "vh diag fix system.storage.sync_stands_still")},
            {.meaning = "A sync runs but hasn't moved anything for an hour or longer. The vault's other changes wait behind it.",
             .causes = {"A request or a file operation never came back.",
                        "The database or a disk stopped answering while the sync ran."},
             .tries = {"See whether the disk and the database are fine: other findings here tell.",
                       "Restart the sync. What it had sent stays sent, and the next one goes on from there."}}),
        // storage/BucketAhead.hpp: a server restored from an older backup, or a second one with a copy of its database.
        cls("system.storage.bucket_ahead", "system.storage", "A bucket is newer than this server", "error", true,
            {open("Open storage", kStorage), shell("ahead", "See the bucket's state", "vh vault sync bucket <vault>")},
            {.meaning = "The bucket holds changes this server never saw. To lose nothing, it doesn't sync until you "
                        "decide.",
             .causes = {"This server was restored from an older backup.",
                        "Another server runs with a copy of this one's database."},
             .tries = {"Make sure that no second server runs with the same database.",
                       "Then take the bucket's state in: vh vault remote catch-up all."}}),
        // The rule for bucket vaults (.claude/context/bucket-rule.md, migration 211).
        cls("system.storage.bucket_stopped", "system.storage", "A bucket isn't the one its vault knew", "error", true,
            {open("Open storage", kStorage),
             shell("bucket", "See which files and why", "vh vault sync bucket <vault>"),
             shell("remote", "See the bucket's access", "vh vault remote access <vault>")},
            {.meaning = "Under the bucket's name is something else than before: it is empty or another bucket. "
                        "Nothing is deleted here and nothing is sent until you decide.",
             .causes = {"The bucket was deleted and made again.",
                        "The address or name now leads to another bucket."},
             .tries = {"Check the bucket at your provider.",
                       "Then send everything again or disconnect the bucket."}}),
        cls("system.storage.files_unsent", "system.storage", "Files wait and aren't sent", "warning", false,
            {open("Open storage", kStorage),
             shell("bucket", "See which files and why", "vh vault sync bucket <vault>")},
            {.meaning = "Some files are only on this server, as they can't go into the bucket as they are.",
             .causes = {"Their name can't be used in the bucket.",
                        "The bucket has another file under that name."},
             .tries = {"See which files wait and why.",
                       "Rename them, or decide about the conflict."}}),
        cls("system.storage.never_sent", "system.storage", "Files are sent to their bucket for the first time", "warning", false,
            {open("Open storage", kStorage),
             shell("bucket", "See which files and why", "vh vault sync bucket <vault>")},
            {.meaning = "Files that were on this server and never in the bucket are being sent now. This is told for "
                        "a week, as it can cost money and time.",
             .causes = {"Earlier versions left these files out."},
             .tries = {"Nothing: it ends by itself."}}),
        // remote_manifest_state.joined_at (migration 215), for a week.
        cls("system.storage.server_joined", "system.storage", "Another server joined a vault", "warning", false,
            {open("Open storage", kStorage), shell("sync", "See its last syncs", "vh vault sync runs <vault>")},
            {.meaning = "Another server syncs with the same bucket now and can read and change its files. This is "
                        "told for a week.",
             .causes = {"You connected another server to this bucket.",
                        "Somebody else has the vault's key and the bucket's access."},
             .tries = {"See which servers use the vault.",
                       "If you don't know one, renew the bucket's access key and the vault's key."}}),
        // trash/Room.hpp: less of the disk is free than trash.low_space, or trash went early for it within a day; an error
        // once new files are refused (disk.keep_free).
        cls("system.storage.low_disk", "system.storage", "This server is low on disk space", "error", true,
            {open("Open storage", kTrash), shell("disk", "See the room on the disks", "df -hx fuse.vaulthalla-fuse"),
             shell("trash", "See what waits in the trash", "vh trash server")},
            {.meaning = "The disk with the vaults is almost full. The trash is emptied early to make room, and once "
                        "nothing is left to empty, new files are refused.",
             .causes = {"The vaults grew.",
                        "Something else on this server fills the disk, such as logs or backups."},
             .tries = {"See what fills the disk.",
                       "Free files that are also in a bucket: vh fs free <vault> /.",
                       "Give the server a larger disk."}}),
        // sync/Outside.hpp: somebody changed much of a bucket without Vaulthalla, or what this server kept of it has an end.
        cls("system.storage.outside_changes", "system.storage", "Files were changed outside Vaulthalla", "warning", true,
            {open("Open sync", kSync), shell("outside", "See the changes", "vh vault sync outside")},
            {.meaning = "Many files of a bucket were changed or deleted without Vaulthalla. The earlier versions are "
                        "kept for a while, so you can decide.",
             .causes = {"Somebody cleaned up or edited the bucket with another program.",
                        "A rule of the bucket deletes old files.",
                        "Someone who shouldn't have access changed it."},
             .tries = {"See what changed and when.",
                       "Keep the changes or bring the earlier versions back, before they end.",
                       "If it wasn't you, renew the bucket's access key."}}),
        // vault/LocalSpace.hpp: the vault keeps more on this disk than its limit, since what stays may not go.
        cls("system.storage.local_limit_unmet", "system.storage", "A vault's local limit can't be met", "warning", false,
            {open("Open storage", kStorage),
             shell("kept", "See what is always kept here", "vh fs keep show <vault> /")},
            {.meaning = "The vault uses more of this disk than you allowed, as the rest of its files may not leave "
                        "it.",
             .causes = {"Files are set to always stay on this server.",
                        "Files are not in the bucket yet."},
             .tries = {"See what stays and why: vh fs free <vault> / lists it, too.",
                       "Keep less on this server, or raise the limit."}}),
        // file_lost (migration 211): a sync pass found files whose content is on no disk and in no bucket.
        cls("system.storage.files_lost", "system.storage", "Files are missing from their bucket", "error", true,
            {open("Open storage", kStorage), shell("sync", "See its last syncs", "vh vault sync runs <vault>")},
            {.meaning = "The vault lists files whose content is neither on this server nor in the bucket. They can't "
                        "be opened.",
             .causes = {"They were deleted from the bucket without Vaulthalla.",
                        "A rule of the bucket removed them."},
             .tries = {"Bring them back in the bucket if it keeps versions, or from a backup, a snapshot or a "
                       "mirror.",
                       "The finding ends with the next sync that finds them."}}),
        // vault/LocalSpaceMover.hpp: files stored in the cloud that can't leave the disk until somebody does something.
        cls("system.storage.cloud_stays", "system.storage", "Files can't leave this server's disk", "warning", false,
            {open("Open storage", kStorage), shell("vault", "Look at the vault", "vh vault info <vault>")},
            {.meaning = "These files are to be in the cloud only, but their copy on this server can't be removed "
                        "yet. Nothing is at risk.",
             .causes = {"They could not be uploaded or checked yet.",
                        "Something still needs them here."},
             .tries = {"See the files and what each waits for: vh fs store <vault> / lists them."}}),
        // #554 slice E2: accepted opaque copies (this server is the key owner) not current for more than a day; a
        // warning while publishing is retried, an error once one waits on a person.
        cls("system.storage.opaque_copy_behind", "system.storage", "An opaque copy has fallen behind", "error", true,
            {open("Open mirrored vaults", kMirrors),
             shell("copies", "List the opaque copies", "vh mirror opaque list")},
            {.meaning = "The encrypted copy of a vault on a linked server is older than the vault. If this server "
                        "were lost now, the latest changes would be missing from it.",
             .causes = {"The linked server can't be reached.",
                        "It has too little room, or ended its permission."},
             .tries = {"See the copy's state and reason.",
                       "Repair the link, then send it at once: vh mirror opaque sync <link>."}}),
        // #554 slice G1: an opaque copy (this server is the key owner) removed by its host's operator; until the row is
        // swept or a new copy of the vault is linked with that server.
        cls("system.storage.opaque_copy_removed", "system.storage", "An opaque copy was removed by its host", "error", true,
            {open("Open mirrored vaults", kMirrors),
             shell("copies", "List the opaque copies", "vh mirror opaque list")},
            {.meaning = "Whoever runs the linked server removed the encrypted copy of your vault there. The vault "
                        "here is not affected, but that copy no longer protects it.",
             .causes = {"The other server's operator needed the room, or ended hosting it."},
             .tries = {"Ask the other server's operator.",
                       "Offer the vault to a linked server again if you want such a copy: vh mirror opaque offer."}}),
        // IAM Roles Anywhere (.claude/context/aws-roles-anywhere.md): AWS refuses the temporary credentials of an API key
        // or SES email (a warning while the last session still works), and certificates about to run out.
        cls("system.storage.aws_credentials_failing", "system.storage", "Vaulthalla can't sign in to AWS", "error", true,
            {open("Open storage", kStorage),
             shell("authority", "See the certificate authority", "vh aws authority show"), serverLog()},
            {.meaning = "AWS refuses the temporary credentials this server asks for with its certificate, so the "
                        "buckets or the email that use them stop, or will once the last session ends.",
             .causes = {"The role, the profile or the trust anchor was changed or removed in AWS.",
                        "The certificate ran out or was replaced.",
                        "This server's clock is wrong."},
             .tries = {"Read what AWS answered.",
                       "Compare the certificate authority with the trust anchor in AWS.",
                       "Check this server's clock."}}),
        cls("system.storage.aws_certificate_expiring", "system.storage", "An AWS certificate is about to expire", "error", true,
            {open("Open storage", kStorage),
             shell("authority", "See the certificate authority", "vh aws authority show")},
            {.meaning = "A certificate this server signs in to AWS with ends soon or has ended. After that, AWS "
                        "refuses it.",
             .causes = {"Certificates end after a fixed time, and nobody renewed this one."},
             .tries = {"For a certificate from a file, put a renewed one in its place.",
                       "For this server's own authority, replace it with vh aws authority rotate and then update the "
                       "trust anchor in AWS."}}),
        cls("system.storage.aws_access_keys", "system.storage", "AWS access keys are in use", "warning", false,
            {open("Open API keys", kApiKeys), shell("convert", "See the setup without keys", "vh aws setup")},
            {.meaning = "These connections use AWS access keys, which work until somebody deletes them. A "
                        "certificate instead gives credentials that end after an hour.",
             .causes = {"The connection was set up before Vaulthalla could sign in with a certificate."},
             .tries = {"Change the connection to certificate sign-in, then delete the access key in AWS.",
                       "Silence this if you want to keep the keys."}}),
        cls("system.storage.no_vaults", "system.storage", "No vault storage is available", "warning", true,
            {open("Open storage", kStorage), serverLog()},
            {.meaning = "The server has no vault it can use.",
             .causes = {"No vault was made yet.",
                        "The vaults failed to start."},
             .tries = {"Make a vault.",
                       "If there were some, read the log for why they didn't start."}}),
        cls("system.db.disconnected", "system.db", "The database is unreachable", "error", true,
            {open("Open the database", kDatabase), databaseLog(), serverLog()},
            {.meaning = "Accounts, permissions, vaults and the list of files are in PostgreSQL. While it can't be "
                        "reached, little else works.",
             .causes = {"PostgreSQL is stopped or restarting.",
                        "It refuses connections: too many are open, or its password or address changed.",
                        "Its disk is full."},
             .tries = {"See whether PostgreSQL runs, and start it if it doesn't.",
                       "Check that its disk has room.",
                       "Vaulthalla connects again by itself."}}),
        cls("system.db.critical", "system.db", "The database is in a critical state", "error", true,
            {open("Open the database", kDatabase), databaseLog()},
            {.meaning = "Almost no more connections are free, or a transaction has been open for a day and more. "
                        "Work that needs the database can fail.",
             .causes = {"Another program on this PostgreSQL holds many connections.",
                        "A program left a transaction open.",
                        "max_connections is too low for this server."},
             .tries = {"See which connections are open, in PostgreSQL's pg_stat_activity.",
                       "Close the program that holds them.",
                       "Raise max_connections if all of them are needed."}}),
        cls("system.db.warning", "system.db", "The database needs attention", "warning", true,
            {open("Open the database", kDatabase), databaseLog()},
            {.meaning = "The database works, but something is not as it should be: many connections, a transaction "
                        "open for long, or deadlocks.",
             .causes = {"Another program on this PostgreSQL holds many connections or a transaction.",
                        "Two jobs changed the same rows at once. A single deadlock is tried again and harmless."},
             .tries = {"See which connections are open, in PostgreSQL's pg_stat_activity.",
                       "If deadlocks come back day after day, report them with the log."}}),
        cls("system.retention.overdue", "system.retention", "Cleanup is overdue", "error", true,
            {open("Open retention", kRetention), shell("trash", "See what waits in the trash", "vh trash server"),
             serverLog()},
            {.meaning = "Much that should have been removed by its time is still there and uses room. Which backlog "
                        "it is, and how large, is named.",
             .causes = {"Cleanup fails, which the log says.",
                        "The time was shortened, and the first cleanup after it is large.",
                        "The server was off for long."},
             .tries = {"Read the log for cleanup errors.",
                       "Wait a day if the time was just changed."}}),
        cls("system.retention.warning", "system.retention", "Records are past their cleanup time", "warning", false,
            {open("Open retention", kRetention), shell("trash", "See what waits in the trash", "vh trash server")},
            {.meaning = "Something should have been removed by a cleanup a day ago or earlier, and is still there.",
             .causes = {"The time was shortened, and the next cleanup hasn't run yet. That takes up to a day.",
                        "Cleanup failed or takes longer than it should."},
             .tries = {"Wait a day after shortening a time.", "Otherwise look for failed cleanups in the server log."}}),
        cls("system.retention.unknown", "system.retention", "Retention state is unavailable", "warning", false,
            {open("Open retention", kRetention), serverLog()},
            {.meaning = "How long things are kept is not set, so whether cleanup keeps up can't be said.",
             .causes = {"A setting that is named is zero in the configuration."},
             .tries = {"Set it to the time you want, and restart Vaulthalla."}}),
        cls("system.operations.stalled", "system.operations", "An operation or upload has stalled", "error", true,
            {open("Open the operation queue", kOperations), serverLog()},
            {.meaning = "A copy, move or upload began and has not moved since.",
             .causes = {"The browser or program that uploaded was closed.",
                        "A disk or bucket doesn't answer.",
                        "The server was restarted in between."},
             .tries = {"See in the operation queue which one it is.",
                       "Start it again. An upload that was given up is removed by itself later."}}),
        cls("system.operations.failed_recent", "system.operations", "Operations failed in the last day", "warning", true,
            {open("Open the operation queue", kOperations), serverLog()},
            {.meaning = "Copies, moves or uploads failed within the last 24 hours. The latest are named with what "
                        "went wrong.",
             .causes = {"The person had no permission for the target.",
                        "The target exists already, or the disk or quota is full.",
                        "The connection broke during an upload."},
             .tries = {"Read the error that is named.",
                       "Do it again once the cause is gone. The finding ends a day after the last failure."}}),
        cls("system.pricing.blocked", "system.pricing_budget", "A budget blocked syncs", "error", true,
            {open("Open spend", kSpend), shell("budgets", "List the budgets", "vh pricing budget list")},
            {.meaning = "A sync would have cost more than its budget allows, so it did not run. The files stay on "
                        "this server until it does.",
             .causes = {"Much changed at once.",
                        "The budget is lower than what the vault needs each month."},
             .tries = {"See what the sync would have cost.",
                       "Raise the budget, or allow this one sync."}}),
        cls("system.pricing.warnings", "system.pricing_budget", "Budget warnings are waiting", "warning", true,
            {open("Review cost alerts", kCostAlerts), shell("budgets", "List the budgets", "vh pricing budget list")},
            {.meaning = "A budget came near its limit, and nobody has looked at the warning yet.",
             .causes = {"More was uploaded or downloaded than usual."},
             .tries = {"Read the warnings and acknowledge them.",
                       "Raise the budget if the use is right."}}),
        cls("system.pricing.vault_overage", "system.pricing_vaults", "A vault is heading over budget", "warning", true,
            {open("Open spend", kSpend), shell("budgets", "List the budgets", "vh pricing budget list")},
            {.meaning = "If the vault goes on as it did this month, it will cost more than its budget. This is an "
                        "estimate.",
             .causes = {"More is stored, uploaded or downloaded than when the budget was set."},
             .tries = {"See what the vault spends on.",
                       "Raise its budget, or change its storage class or how often it syncs."}}),
        cls("system.pricing.critical_alerts", "system.pricing_alerts", "Critical budget alerts are waiting", "error", true,
            {open("Review cost alerts", kCostAlerts), shell("budgets", "List the budgets", "vh pricing budget list")},
            {.meaning = "A budget is used up or almost, and nobody has looked at the alert yet. Its syncs may be "
                        "blocked.",
             .causes = {"More was uploaded or downloaded than the budget allows."},
             .tries = {"Read the alerts and acknowledge them.",
                       "Raise the budget if the use is right."}}),
        cls("system.pricing.catalog", "system.pricing_catalog", "The price catalog needs attention", "warning", true,
            {open("Review cost alerts", kCostAlerts), shell("pricing", "See the pricing status", "vh pricing status")},
            {.meaning = "Costs are estimated with a list of the providers' prices. It is old, can't be verified or "
                        "lacks a provider, so estimates and budgets may be wrong.",
             .causes = {"The source of prices could not be reached for a while.",
                        "The provider's prices aren't in the list."},
             .tries = {"See where the prices come from and how old they are.",
                       "Choose another source, or watch that provider's costs yourself."}}),
        // One per node (#547): an S3 upstream and no pricing source chosen; cleared by choosing one or by the
        // administrative switch. Waits on a person, so it notifies.
        cls("system.pricing.source_undecided", "system.pricing_catalog", "A pricing source has not been chosen", "warning", true,
            {open("Choose a pricing source", kPricingSettings),
             shell("source", "See the choices", "vh pricing source")},
            {.meaning = "This server uses a bucket, and nobody chose yet where its prices come from. Until then it "
                        "has no estimates.",
             .causes = {"The first bucket was connected and the choice was put off."},
             .tries = {"Choose Full Sovereignty or Sovereignty with Cloud Fallback."}}),
        // This node's own price bot (#547 change 4), one each per node while it is needed. Each waits on a person.
        cls("system.pricing.price_bot_unavailable", "system.pricing_catalog", "This server's own price bot cannot run", "warning", true,
            {open("Open the price catalog", kPricingSettings),
             shell("pricing", "See the pricing status", "vh pricing status")},
            {.meaning = "You chose that this server finds prices itself, and the program for it, the price bot, "
                        "can't run.",
             .causes = {"The price bot is not installed.",
                        "Its version doesn't fit this server's.",
                        "Another program already answers at its address."},
             .tries = {"Read the reason that is named.",
                       "Install or update the price bot, or choose another source."}}),
        cls("system.pricing.price_bot_crashing", "system.pricing_catalog", "This server's own price bot keeps crashing", "warning", true,
            {open("Open the price catalog", kPricingSettings),
             shell("pricing", "See the pricing status", "vh pricing status"), serverLog()},
            {.meaning = "The price bot starts and ends again and again. It is started anew, each time after a longer "
                        "wait, and prices get old meanwhile.",
             .causes = {"It can't write its folder, or its disk is full.",
                        "A fault in the price bot."},
             .tries = {"Read its last error, which is named, and the log.",
                       "Update the price bot."}}),
        cls("system.pricing.price_bot_config_refused", "system.pricing_catalog", "This server's own price bot refused its configuration", "warning", true,
            {open("Open the price catalog", kPricingSettings),
             shell("pricing", "See the pricing status", "vh pricing status")},
            {.meaning = "The price bot said that its configuration can't work, so it isn't started again until that "
                        "or the program changes.",
             .causes = {"A setting for it was changed.",
                        "Its version expects other settings."},
             .tries = {"Read what it refused, which is named.",
                       "Correct the setting, or update the price bot."}}),
        cls("system.pricing.pending_overrides", "system.pricing_overrides", "Budget override requests are waiting", "warning", true,
            {open("Review override requests", kOverrides),
             shell("budgets", "List the budgets", "vh pricing budget list")},
            {.meaning = "Somebody asked that a sync may go over its budget, and it waits until it is decided.",
             .causes = {"A budget stopped a sync, and the person could not allow it themselves."},
             .tries = {"Allow or refuse each request."}}),
    };

    // stats::model::addUnexplainedFinding: a card whose check threw or gave no result. They interrupt nobody: most often
    // the database is away, which every card needs and system.db.disconnected already tells, once.
    const std::pair<std::string, std::vector<std::pair<const char*, const char*>>> unavailable[] = {
        {kSystem, {{"system.health", "System health"}}},
        {kPools, {{"system.threadpools", "Worker pools"}}},
        {kConnections, {{"system.connections", "Connections"}}},
        {kFilesystem, {{"system.fuse", "The filesystem"}}},
        {"/health/filesystem#fs-cache", {{"system.fs_cache", "The filesystem cache"}}},
        {"/health/filesystem#http-cache", {{"system.http_cache", "The preview cache"}}},
        {kStorage, {{"system.storage", "Storage"}}},
        {kDatabase, {{"system.db", "The database"}}},
        {kRetention, {{"system.retention", "Cleanup"}}},
        {kOperations, {{"system.operations", "The operation queue"}}},
        {kSpend, {{"system.pricing_budget", "Price budgets"}, {"system.pricing_providers", "Provider spend"},
                  {"system.pricing_vaults", "Vault spend"}}},
        {kCostAlerts, {{"system.pricing_alerts", "Budget alerts"}, {"system.pricing_catalog", "The price catalog"}}},
        {kOverrides, {{"system.pricing_overrides", "Budget overrides"}}},
        {"/health/activity#trends", {{"system.trends", "Trends"}}},
    };
    for (const auto& [href, cards] : unavailable)
        for (const auto& [card, title] : cards)
            all.push_back(cls(std::string(card) + ".unavailable", card, std::string(title) + " could not be checked", "warning",
                              false, {open("Open health", href), serverLog()},
                              {.meaning = "This check gave no result, so whether something is wrong with it is unknown. What it found "
                                          "before still counts.",
                               .causes = {"The database is away, which most checks need.", "The server is starting."},
                               .tries = {"Look at the database first.", "Read the log if only this check fails."}}));
    return all;
}

}

const std::vector<FindingClass>& catalog() {
    static const std::vector<FindingClass> all = build();
    return all;
}

const FindingClass* findClass(const std::string_view code) {
    const auto& all = catalog();
    const auto it = std::ranges::find(all, code, &FindingClass::code);
    return it == all.end() ? nullptr : &*it;
}

std::vector<Remedy> remediesFor(const FindingClass& cls, const std::vector<Subject>& subjects) {
    auto out = cls.remedies;
    std::optional<std::string> vault;
    for (const auto& s : subjects) {
        if (s.kind != "vault" || s.id.empty()) continue;
        if (vault && *vault != s.id) return out;
        vault = s.id;
    }
    if (!vault) return out;
    constexpr std::string_view placeholder = "<vault>";
    for (auto& r : out)
        if (r.shell)
            if (const auto at = r.shell->find(placeholder); at != std::string::npos) r.shell->replace(at, placeholder.size(), *vault);
    return out;
}

void to_json(nlohmann::json& j, const Explanation& explanation) {
    j = nlohmann::json{{"meaning", explanation.meaning}, {"causes", explanation.causes}, {"try", explanation.tries}};
}

void to_json(nlohmann::json& j, const Remedy& remedy) {
    j = nlohmann::json{
        {"id", remedy.id},
        {"label", remedy.label},
        {"kind", remedy.kind},
        {"href", remedy.href ? nlohmann::json(*remedy.href) : nlohmann::json(nullptr)},
        {"command", remedy.command ? nlohmann::json(*remedy.command) : nlohmann::json(nullptr)},
        {"payload", remedy.payload},
        {"effect", remedy.effect ? nlohmann::json(*remedy.effect) : nlohmann::json(nullptr)},
        {"shell", remedy.shell ? nlohmann::json(*remedy.shell) : nlohmann::json(nullptr)},
    };
}

void to_json(nlohmann::json& j, const FindingClass& cls) {
    j = nlohmann::json{
        {"class", cls.code},
        {"card_id", cls.cardId},
        {"title", cls.title},
        {"max_severity", cls.maxSeverity},
        {"notifies", cls.notifies},
        {"remedies", cls.remedies},
        {"explanation", cls.explanation},
    };
}

}
