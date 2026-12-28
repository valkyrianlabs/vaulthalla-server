// ws book: sync.conflicts.* (core/src/protocols/ws/handler/SyncConflicts.cpp → ops::conflicts). Shapes:
// ops::conflicts::to_json (core/src/ops/Conflicts.cpp). Who: vault.sync.action.resolve_conflicts; resolving a file
// also needs filesystem Overwrite on it (reported per row as can_overwrite).
// sync.progress.* and sync.parity.* (core/src/protocols/ws/handler/SyncProgress.cpp → ops::sync_status;
// design/sync/progress.md). Who: whoever may view the vault (totals over all of it) or browse it (over what they see).

#include "fields.hpp"

namespace vh::contract::ws::detail {

std::vector<WsCommandUsage> syncCommands() {
    using namespace std::chrono_literals;
    std::vector<WsCommandUsage> out;

    out.push_back({
        .command = "sync.conflicts.summary",
        .description = "Open sync conflicts the caller can resolve: the total and a count per vault (vaults without "
                       "conflicts are left out), sorted by vault name.",
        .input = "none",
        .response = modelFields("SyncConflictSummary"),
        .refusal_codes = opsRefusals(),
        .response_model = "SyncConflictSummary",
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "sync.conflicts.list",
        .description = "Open sync conflicts, newest first, in every vault where the caller may resolve them, or in "
                       "one vault (vault_id: denied when the caller may not, not_found when it doesn't exist).",
        .payload = {uinteger("vault_id").opt().nullable().gen(gen::ref("vault", {"id"}))},
        .response = {objectArray("conflicts", "SyncConflict")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "sync.conflicts.resolve",
        .description = "Resolve conflicts by keeping the local or the bucket copy (also accepted: local, remote, "
                       "keep-local, keep-remote). Per item: each id gets its own status and one failure never stops "
                       "the rest. 1 to 500 ids per call.",
        .payload = {str("resolution").oneOf({"keep_local", "keep_remote"}),
                    intArray("conflict_ids")
                        .gen(gen::ref("sync_conflict", {"id"}))
                        .desc("Conflict ids (1 to 500).")},
        .response = modelFields("SyncConflictResolveResult"),
        .refusal_codes = opsRefusals(),
        .response_model = "SyncConflictResolveResult",
        .client_timeout = 600s,
    });

    const auto oneVault = [] {
        return uinteger("vault_id").opt().nullable().gen(gen::ref("vault", {"id"})).desc(
            "One vault; without it every cloud vault the caller may follow.");
    };
    const auto progressFields = [] {
        return std::vector<WsField>{integer("now").desc("The server's clock, epoch seconds: what the times in the answer are "
                                                        "compared with."),
                                    objectArray("vaults", "SyncVaultProgress")};
    };
    const std::vector<std::string> progressRefusals{"denied", "invalid", "unauthorized"};

    out.push_back({
        .command = "sync.progress.get",
        .description = "What the sync of each bucket is doing now: the running round file by file, what failed or is "
                       "retried, the time left, and when the next round is due. Files the caller can't see are never "
                       "named. Reading it asks neither the provider nor the database.",
        .payload = {oneVault()},
        .response = progressFields(),
        .refusal_codes = progressRefusals,
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "sync.progress.subscribe",
        .description = "Follow the sync by push (design/sync/progress.md): answers as sync.progress.get, then sends "
                       "unsolicited frames {\"command\": \"sync.progress.changed\", \"data\": {\"now\", \"vault\": "
                       "SyncVaultProgress}} (no requestId) for each followed vault when something moved, at most once a "
                       "second, and every 5 seconds while a round runs without news. Each frame is complete, so a missed one "
                       "costs nothing. Without vault_id every cloud vault the caller may follow, later ones included. What "
                       "the caller may see is checked again every 30 seconds; a vault they lost ends with {\"vault_id\", "
                       "\"subscribed\": false}. The subscription ends with the session.",
        .payload = {oneVault()},
        .response = progressFields(),
        .refusal_codes = progressRefusals,
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "sync.progress.unsubscribe",
        .description = "Stop following the sync of one vault, or without vault_id of all of them. Harmless when not "
                       "subscribed.",
        .payload = {oneVault()},
        .response = {boolean("subscribed").desc("Always false.")},
        .refusal_codes = {"invalid", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "sync.parity.get",
        .description = "How much of a vault each of its buckets holds in its current content, what says so for each file (the "
                       "provider's list, its checksum, or only this server's records), and what is missing and why.",
        .payload = {vaultId()},
        .response = modelFields("SyncVaultParity"),
        .refusal_codes = progressRefusals,
        .response_model = "SyncVaultParity",
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "sync.parity.missing",
        .description = "The files one bucket lacks, page by page: what needs somebody first, then what is on its way.",
        .payload = {vaultId(),
                    remoteId().desc("Which bucket (vault.remote.list); needed with several."),
                    uinteger("offset").opt().nullable(),
                    uinteger("limit").opt().nullable().min(1).max(500).desc("Default 100.")},
        .response = modelFields("SyncMissingPage"),
        .refusal_codes = opsRefusals(),
        .response_model = "SyncMissingPage",
        .client_timeout = 60s,
    });

    auto bucketRefusals = opsRefusals();
    bucketRefusals.emplace_back("bucket_not_stopped");
    std::ranges::sort(bucketRefusals);
    out.push_back({
        .command = "sync.hybrid.review",
        .description = "What a vault with a bucket is as a hybrid one: how each file and folder at its top would be stored, and what "
                       "ends. Needs vault Edit and the right to change the vault's sync settings.",
        .payload = {vaultId()},
        .response = modelFields("SyncHybridReview"),
        .refusal_codes = opsRefusals(),
        .response_model = "SyncHybridReview",
        .client_timeout = 180s,
    });

    auto hybridRefusals = opsRefusals();
    for (const auto* code : {"hybrid_conflicts", "hybrid_plan_changed", "hybrid_unavailable", "vault_replicated"})
        hybridRefusals.emplace_back(code);
    std::ranges::sort(hybridRefusals);
    hybridRefusals.erase(std::ranges::unique(hybridRefusals).begin(), hybridRefusals.end());
    out.push_back({
        .command = "sync.hybrid.convert",
        .description = "Make the vault hybrid, as reviewed. Moves no file: what is stored in the cloud from now on leaves this "
                       "server's disk later, once every bucket is proven to have it. Refused with hybrid_plan_changed when the "
                       "vault's settings or what is at its top aren't what was looked at. Audited vault.sync.hybrid.convert.",
        .payload = {vaultId(), str("plan").gen(gen::ref("sync.hybrid", {"plan"})).desc("SyncHybridReview.plan of what somebody saw."),
                    objectArray("entries", "", {str("path"), str("store").oneOf({"disk", "cloud"})}).opt().nullable()
                        .desc("What is to be stored in another way than the review proposes."),
                    boolean("archived_ok").opt().nullable()},
        .response = modelFields("SyncHybridReview"),
        .refusal_codes = hybridRefusals,
        .confirmations = {{.code = "archived_only",
                           .accept_field = "archived_ok",
                           .description = "The bucket archives files that would be stored there only: opening one then takes a paid "
                                          "restore that lasts hours. Resend with archived_ok once the person accepts."}},
        .response_model = "SyncHybridReview",
        .client_timeout = 180s,
    });

    out.push_back({
        .command = "sync.bucket.get",
        .description = "How a vault and its bucket get on: what was changed there by hand, what waits, and what is not taken over. "
                       "Needs the vault's View and its sync settings' View.",
        .payload = {vaultId(), uinteger("offset").opt().nullable().desc("Of not_taken.first; default 0.")},
        .response = modelFields("SyncBucketStatus"),
        .refusal_codes = opsRefusals(),
        .response_model = "SyncBucketStatus",
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "sync.bucket.resend",
        .description = "Take the bucket for a new one and upload every file again, once syncing with it stopped "
                       "(SyncBucketStatus.stopped_at). Needs vault Edit and the right to change the vault's sync settings. Refused "
                       "with bucket_not_stopped otherwise. Audited vault.sync.bucket.resend.",
        .payload = {vaultId(), str("bucket").opt().nullable()
                                   .desc("SyncBucketStatus.bucket as the person saw it: refused when that one isn't stopped.")},
        .response = modelFields("SyncBucketStatus"),
        .refusal_codes = bucketRefusals,
        .response_model = "SyncBucketStatus",
        .client_timeout = 60s,
    });

    const auto eventId = [] {
        return uinteger("event_id").gen(gen::ref("sync.outside", {"id"})).desc("An event (sync.outside.list).");
    };
    out.push_back({
        .command = "sync.outside.list",
        .description = "What was changed in buckets without Vaulthalla and waits for somebody's decision, the newest first, with what "
                       "this server kept of it (smart versioning: vaults whose conflict policy is auto and that keep no versions). Of "
                       "every vault, or one; files the caller may not see are left out.",
        .payload = {uinteger("vault_id").opt().nullable().gen(gen::ref("vault", {"id"}))},
        .response = {integer("now").desc("The server's clock, epoch seconds."), objectArray("events", "OutsideEvent"),
                     objectArray("often", "", {uinteger("vault_id"), str("vault_name"), uinteger("events")})
                         .desc("Vaults on auto with three such events or more in 30 days, for a caller who may change their conflict "
                               "policy: keep_local or keep_remote may fit better.")},
        .refusal_codes = opsRefusals(),
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "sync.outside.files",
        .description = "The files of one event that nobody has decided about, by path.",
        .payload = {eventId(), uinteger("offset").opt().nullable(),
                    uinteger("limit").opt().nullable().desc("At most 200, the default.")},
        .response = modelFields("OutsideFiles"),
        .refusal_codes = opsRefusals(),
        .response_model = "OutsideFiles",
        .client_timeout = 60s,
    });

    auto outsideRefusals = opsRefusals();
    outsideRefusals.insert(outsideRefusals.end(), {"outside_no_room", "outside_not_kept"});
    std::ranges::sort(outsideRefusals);
    out.push_back({
        .command = "sync.outside.decide",
        .description = "Decide which version of an event's files stays. What a decision replaces, and what was kept and isn't needed any "
                       "more, goes to the trash. Needs Overwrite on each file; the result has what went wrong per file, and those stay "
                       "open. Works for about 20 seconds and in the order of ids: while result.left isn't 0, send it again, with only the last so "
                       "many of ids. Audited sync.outside.decide.",
        .payload = {eventId(), intArray("ids").opt().nullable().desc("Some of its files (OutsideFiles.files[].id); without it all. All "
                                                                     "leaves out what was saved here again since."),
                    str("decision").oneOf({"keep", "mine", "theirs"})
                        .desc("keep: as it is now; mine: the last version made through Vaulthalla; theirs: the bucket's, where this "
                              "server's version won."),
                    boolean("confirm").opt().nullable()},
        .response = {object("result", "OutsideResult")},
        .refusal_codes = outsideRefusals,
        .confirmations = {{.code = "outside_upload",
                           .accept_field = "confirm",
                           .description = "Bringing the versions back sends 1 GiB or 1000 files and more to the bucket again. The message "
                                          "has the amount and its list price."}},
        .client_timeout = 120s,
    });

    out.push_back({
        .command = "sync.outside.hold",
        .description = "Keep what doesn't fit into this server's limit for such versions (OutsideEvent.ends_at) all the same, until "
                       "somebody decides or the room is needed. Refused with outside_no_room while the disk is low. Audited "
                       "sync.outside.hold.",
        .payload = {eventId()},
        .response = {uinteger("event_id")},
        .refusal_codes = outsideRefusals,
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
