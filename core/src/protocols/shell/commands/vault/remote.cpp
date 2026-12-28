// `vh vault remote attach | detach | status | abort`: the CLI adapter for ops::vault_remote, turning a local vault into
// an S3/R2 vault in place and back (vault/RemoteAttach.hpp, vault/RemoteDetach.hpp, design/storage/attach-remote.md).
// `add | list | set | remove | access`: its buckets, one by one (design/storage/several-buckets.md).

#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "CommandUsage.hpp"

#include "fs/ops/file.hpp"
#include "ops/Error.hpp"
#include "ops/VaultRemote.hpp"
#include "vault/model/Vault.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <fmt/ranges.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <ctime>
#include <string>
#include <vector>

namespace vh::protocols::shell::commands::vault {

namespace remote_cli {

namespace vrops = vh::ops::vault_remote;
namespace ra = vh::vault::remote;
namespace rd = vh::vault::remote::detach;

std::string when(const std::time_t t) {
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    return std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", &tm) ? std::string(buf) : std::string("-");
}

std::string detachText(const vrops::Status& s) {
    const auto& r = *s.detach;
    const auto removal = r.removal();
    std::string out = removal ? "  removal of remote " + removal->name + "\n" : "  detach\n";
    out += fmt::format("  state:         {}\n", rd::to_string(r.state));
    out += fmt::format("  bucket:        {} (left in place)\n", r.bucket);
    out += fmt::format("  started:       {} (attempt {})\n", when(r.started_at), r.attempts + 1);
    if (s.progress && rd::beforeCutover(r.state)) {
        const auto& p = *s.progress;
        out += fmt::format("  files:         {} of {} held and verified here ({} of {})\n", p.files_done, p.files_total,
                           vh::fs::ops::bytesToSize(p.bytes_done), vh::fs::ops::bytesToSize(p.bytes_total));
    }
    if (s.detach_items.files_fetched)
        out += fmt::format("  fetched:       {} file(s) from the bucket\n", s.detach_items.files_fetched);
    if (s.detach_items.files_failed) out += fmt::format("  failed files:  {}\n", s.detach_items.files_failed);
    if (s.detach_items.envelopes)
        out += fmt::format("  envelopes:     {} held in the database ({} copied from the bucket)\n",
                           s.detach_items.envelopes, s.detach_items.envelopes_copied);
    if (r.lost && r.lost->contains("files") && !r.lost->at("files").empty()) {
        constexpr size_t kNamed = 20;
        const auto& files = r.lost->at("files");
        out += fmt::format("  lost:          {} file(s) that only the bucket had\n", files.size());
        for (size_t i = 0; i < std::min(files.size(), kNamed); ++i)
            out += "                 " + files[i].value("path", std::string{}) + "\n";
        if (files.size() > kNamed) out += fmt::format("                 and {} more\n", files.size() - kNamed);
    }
    if (r.estimate) {
        const auto e = rd::estimateFromJson(*r.estimate);
        if (r.mode != rd::Mode::InPlace)
            out += fmt::format("  estimate:      {} file(s) to fetch ({})\n", e.files_remote_only,
                               vh::fs::ops::bytesToSize(e.bytes_remote_only));
        if (e.history_in_bucket_only)
            out += fmt::format("  history:       {} earlier version(s) are kept only in the bucket's history\n",
                               e.history_in_bucket_only);
        if (e.trash_without_local_copy)
            out += fmt::format("  trash:         {} trashed file(s) have no local copy (their objects stay in the "
                               "bucket)\n", e.trash_without_local_copy);
    }
    if (r.verified_at) out += fmt::format("  verified:      {}\n", when(*r.verified_at));
    if (r.cutover_at) out += fmt::format("  cut over:      {}\n", when(*r.cutover_at));
    if (r.done_at) out += fmt::format("  done:          {}\n", when(*r.done_at));
    if (r.abort_requested_at && !r.aborted_at) out += fmt::format("  abort asked:   {}\n", when(*r.abort_requested_at));
    if (r.aborted_at) out += fmt::format("  aborted:       {}\n", when(*r.aborted_at));
    if (r.last_error) out += "  last error:    " + *r.last_error + "\n";
    if (removal) {
        const auto name = "remote " + removal->name;
        switch (r.state) {
        case rd::State::Failed:
            return out + "  Nothing was removed: the vault still uses " + name + ", which syncs as before. Start the removal "
                         "again to resume it, or abort it.\n";
        case rd::State::Aborted:
            return out + "  The removal was aborted: the vault still uses " + name + "; the local copies it fetched stay.\n";
        case rd::State::Done:
        case rd::State::Cutover:
            return out + "  The vault no longer uses " + name + ". The bucket and the objects in it were left in place.\n";
        default:
            return out + "  Until it is removed, " + name + " only serves the files that are read from it.\n";
        }
    }
    switch (r.state) {
    case rd::State::Failed:
        out += "  The vault is still an S3 vault and syncs as before. Start the detach again to resume it, or abort "
               "it.\n";
        break;
    case rd::State::Aborted:
        out += "  The detach was aborted: the vault is still an S3 vault; the local copies it fetched stay.\n";
        break;
    case rd::State::Done:
        out += "  The vault is a local vault; its bucket and the objects in it were left in place.\n";
        break;
    case rd::State::Cutover:
        out += "  The vault is a local vault; its engine is being switched over.\n";
        break;
    default:
        out += "  The vault stays an S3 vault and in use until the cutover.\n";
    }
    return out;
}

std::string accessText(const vh::storage::remote_access::State& a) {
    namespace rac = vh::storage::remote_access;
    std::string out = fmt::format("{}", a.mode == rac::Mode::Full       ? "full"
                                                         : a.mode == rac::Mode::ReadOnly ? "read-only (no uploads, "
                                                                                           "deletes or manifest "
                                                                                           "publish; local changes wait)"
                                                                                         : "none (no request to the "
                                                                                           "bucket; remote-only files "
                                                                                           "are unavailable)");
    if (a.reason) out += " — " + *a.reason;
    if (a.set_by) out += fmt::format(" (set by {}{})", *a.set_by, a.set_at ? ", " + when(*a.set_at) : std::string{});
    return out;
}

// `named`: the caller asked about one of several buckets.
std::string statusText(const vrops::Status& s, const bool named = false) {
    std::string out = fmt::format("vault {} ({}): {} vault, remote {}\n", s.vault_id, s.vault_name, s.type, s.remote);
    if (named || s.remotes.size() > 1) {
        for (const auto& r : s.remotes)
            out += fmt::format("  remote {}: bucket {}, {}, access {}\n", r.remote.name, r.remote.bucket,
                               vh::vault::model::to_string(r.remote.state), accessText(r.access));
    } else if (s.access && (s.access->mode != vh::storage::remote_access::Mode::Full || s.access->set_by)) {
        out += "  access:        " + accessText(*s.access) + "\n";
    }
    // An unfinished detach is what matters now; a finished one is shown after the attach it undid.
    const bool detachFirst = s.detach && (rd::running(s.detach->state) || s.detach->state == rd::State::Failed);
    if (detachFirst) return out + detachText(s);
    if (!s.attach) return s.detach ? out + detachText(s) : out;
    const auto& a = *s.attach;
    out += fmt::format("  state:         {}\n", ra::to_string(a.state));
    out += fmt::format("  bucket:        {} (API key {}{})\n", a.bucket,
                       a.api_key_id ? std::to_string(*a.api_key_id) : std::string("deleted"),
                       a.storage_tier_id ? ", storage tier " + *a.storage_tier_id : std::string{});
    if (a.manifest_publish) out += fmt::format("  publish mode:  {}\n", *a.manifest_publish);
    out += fmt::format("  started:       {} (attempt {})\n", when(a.started_at), a.attempts + 1);
    if (s.progress) {
        const auto& p = *s.progress;
        out += fmt::format("  files:         {} of {} sent ({} of {})\n", p.files_done, p.files_total,
                           vh::fs::ops::bytesToSize(p.bytes_done), vh::fs::ops::bytesToSize(p.bytes_total));
        if (p.bytes_per_second)
            out += fmt::format("  rate:          {}/s{}\n", vh::fs::ops::bytesToSize(*p.bytes_per_second),
                               p.eta_seconds ? fmt::format(", about {} s left", *p.eta_seconds) : std::string{});
        if (p.passes) out += fmt::format("  catch-up:      {} pass(es)\n", p.passes);
    }
    if (s.items.files_failed) out += fmt::format("  failed files:  {}\n", s.items.files_failed);
    if (a.estimate) {
        const auto e = ra::estimateFromJson(*a.estimate);
        out += fmt::format("  estimate:      {} PUT request(s), {} to upload; {}\n", e.put_requests,
                           vh::fs::ops::bytesToSize(e.upload_bytes),
                           e.priced ? "estimated cost " + e.estimated_cost.value_or("?") : std::string("not priced"));
    }
    if (a.verified_at) out += fmt::format("  verified:      {}\n", when(*a.verified_at));
    if (a.cutover_at) out += fmt::format("  cut over:      {}\n", when(*a.cutover_at));
    if (a.done_at) out += fmt::format("  done:          {}\n", when(*a.done_at));
    if (a.first_pass) out += fmt::format("  first pass:    {}\n", a.first_pass->value("status", std::string("?")));
    if (a.abort_requested_at && !a.aborted_at) out += fmt::format("  abort asked:   {}\n", when(*a.abort_requested_at));
    if (a.aborted_at) out += fmt::format("  aborted:       {}\n", when(*a.aborted_at));
    if (a.rotation_queued_at) out += "  a key rotation is queued until the attach has ended\n";
    if (a.last_error) out += "  last error:    " + *a.last_error + "\n";
    switch (a.state) {
    case ra::State::Failed:
        out += "  The vault is still local and untouched. Start the attach again with the same API key and bucket to "
               "resume it, or abort it (vh vault remote abort) to delete what it uploaded.\n";
        break;
    case ra::State::Aborted:
        out += "  The attach was aborted: what it uploaded was deleted, and the vault was never changed.\n";
        break;
    case ra::State::Done:
        break;
    case ra::State::Cutover:
        out += "  The vault now uses its bucket; its first sync pass is running.\n";
        break;
    default:
        out += "  The vault stays local and in use until the cutover.\n";
    }
    if (s.detach) out += detachText(s);
    return out;
}

CommandResult attachCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote attach";
    const auto book = resolveUsage({"vault", "remote", "attach"});
    validatePositionals(call, book);
    // Where a vault's data goes is decided by a person (the MCP catalog excludes this command; this is the same rule
    // for an agent that reaches the shell another way).
    if (AgentCallScope::active())
        return invalid(std::string(ERR) + ": attaching remote storage to a vault is not available to agents");
    const bool json = hasFlag(call, book->resolveFlag("json_output")->aliases);
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto keyId = apiKeyIdFromOption(call);
        if (!keyId) return invalid(std::string(ERR) + ": --api-key is required");
        const auto bucket = optVal(call, "bucket");
        if (!bucket || bucket->empty()) return invalid(std::string(ERR) + ": --bucket is required");
        const auto status = vrops::attach(
            call.user, {.vault_id = lookup.ptr->id, .api_key_id = *keyId, .bucket = *bucket,
                        .storage_tier = optVal(call, std::vector<std::string>{"storage-tier", "storage-class"}),
                        .accept_unpriced = hasFlag(call, "accept-unpriced"),
                        .pricing_source = pricingSourceAnswer(call)});
        if (json) return ok(vrops::toJson(status).dump(4));
        return ok("Attach started: the vault's files are uploaded in the background while it stays in use.\n" +
                  statusText(status) +
                  (status.attach ? storageTierNotes(*keyId, status.attach->storage_tier_id) : std::string{}) + "Follow it with: vh vault remote status " + std::to_string(status.vault_id) + "\n");
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

CommandResult detachCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote detach";
    const auto book = resolveUsage({"vault", "remote", "detach"});
    validatePositionals(call, book);
    // Where a vault's data is kept is decided by a person (the MCP catalog excludes this command).
    if (AgentCallScope::active())
        return invalid(std::string(ERR) + ": detaching a vault's remote storage is not available to agents");
    const bool json = hasFlag(call, book->resolveFlag("json_output")->aliases);
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto confirm = optVal(call, "confirm");
        if (!confirm)
            return invalid(std::string(ERR) + ": --confirm <vault name> is required: a detach makes the vault local "
                                              "and it stops using its bucket");
        const auto status = vrops::detach(call.user, {.vault_id = lookup.ptr->id, .confirm = *confirm});
        if (json) return ok(vrops::toJson(status).dump(4));
        return ok("Detach started: every file is fetched where it has no local copy and verified in the background "
                  "while the vault stays in use; the bucket is left in place.\n" + statusText(status) +
                  "Follow it with: vh vault remote status " + std::to_string(status.vault_id) + "\n");
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

CommandResult accessCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote access";
    const auto book = resolveUsage({"vault", "remote", "access"});
    validatePositionals(call, book);
    if (AgentCallScope::active())
        return invalid(std::string(ERR) + ": setting a vault's remote access is not available to agents");
    const bool json = hasFlag(call, book->resolveFlag("json_output")->aliases);
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        auto text = optVal(call, "set");
        if (!text) return invalid(std::string(ERR) + ": --set <full|read-only|none> is required");
        std::ranges::replace(*text, '-', '_');
        const auto mode = vh::storage::remote_access::modeFromString(*text);
        if (!mode) return invalid(std::string(ERR) + ": --set takes full, read-only or none");
        const auto status = vrops::setAccess(call.user, {.vault_id = lookup.ptr->id, .mode = *mode,
                                                         .reason = optVal(call, "reason"),
                                                         .remote = remoteFromOption(call), .all = hasFlag(call, "all")});
        if (json) return ok(vrops::toJson(status).dump(4));
        return ok("Remote access set.\n" + statusText(status));
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

std::string counted(const uint64_t files, const uint64_t bytes) {
    return fmt::format("{} file(s) ({})", files, vh::fs::ops::bytesToSize(bytes));
}

std::string priced(const vh::vault::remotes::FillEstimate& e, const std::optional<std::string>& cost) {
    return cost ? fmt::format("; about {} {}", *cost, e.currency) : std::string("; not priced");
}

std::string estimateText(const vrops::AddResult& r) {
    const auto& e = r.estimate;
    std::string out = fmt::format("  bucket:        {} ({}{}), empty\n  vault holds:   {}\n", r.bucket, r.provider,
                                  r.storage_tier ? ", storage tier " + *r.storage_tier : std::string{},
                                  counted(e.files, e.bytes));
    out += fmt::format("  upload:        {}{}\n", counted(e.upload.files, e.upload.bytes), priced(e, e.upload.cost));
    out += fmt::format("    from disk:   {}\n", counted(e.disk.files, e.disk.bytes));
    for (const auto& s : e.fetched)
        out += fmt::format("    download:    {} from remote {} (bucket {}) first, which its provider bills{}\n",
                           counted(s.part.files, s.part.bytes), s.name, s.bucket, priced(e, s.part.cost));
    if (e.check.files)
        out += fmt::format("  read back:     up to {} from the new bucket, to check it\n", counted(e.check.files, e.check.bytes));
    if (e.waiting_for_restore.files)
        out += fmt::format("  archived:      {} wait: restore them first (vh fs restore); the bucket stays filling until "
                           "then\n", counted(e.waiting_for_restore.files, e.waiting_for_restore.bytes));
    if (e.source_unavailable)
        out += fmt::format("  unreadable:    {} file(s): the bucket that has them can't be read now\n", e.source_unavailable);
    if (e.missing) out += fmt::format("  missing:       {} file(s) are neither on disk nor in a bucket\n", e.missing);
    if (e.unpriced) out += "  not priced:    " + *e.unpriced + "\n";
    else out += "  Prices are list prices for requests and transfer, without any free tier. Keeping the files in a "
                "second bucket is billed by its provider every month on top.\n";
    return out;
}

CommandResult addCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote add";
    const auto book = resolveUsage({"vault", "remote", "add"});
    validatePositionals(call, book);
    // As attach: where a vault's data goes is decided by a person.
    if (AgentCallScope::active())
        return invalid(std::string(ERR) + ": adding a bucket to a vault is not available to agents");
    const bool json = hasFlag(call, book->resolveFlag("json_output")->aliases);
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto keyId = apiKeyIdFromOption(call);
        if (!keyId) return invalid(std::string(ERR) + ": --api-key is required");
        const auto bucket = optVal(call, "bucket");
        if (!bucket || bucket->empty()) return invalid(std::string(ERR) + ": --bucket is required");
        const auto result = vrops::add(
            call.user, {.vault_id = lookup.ptr->id, .api_key_id = *keyId, .bucket = *bucket, .name = optVal(call, "name"),
                        .storage_tier = optVal(call, std::vector<std::string>{"storage-tier", "storage-class"}),
                        .start = hasFlag(call, "yes")});
        if (json) return ok(vrops::toJson(result).dump(4));
        const auto subject = fmt::format("vault '{}' (ID {})", result.vault_name, result.vault_id);
        const auto syncOff = result.sync_enabled ? std::string{}
                                                 : "The vault's sync is turned off: the bucket is not filled until it is on.\n";
        if (!result.added)
            return ok("Adding a bucket to " + subject + ":\n" + estimateText(result) + oldVersionsNote(*keyId) + syncOff +
                      "Nothing was changed. Add --yes to start.\n");
        return ok(fmt::format("Added remote '{}' to {}. The vault's sync fills it in the background while the vault stays "
                              "in use.\n", result.added->remote.name, subject) +
                  estimateText(result) + storageTierNotes(*keyId, result.storage_tier) + oldVersionsNote(*keyId) + syncOff +
                  "Follow it with: vh vault remote list " + std::to_string(result.vault_id) + "\n");
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

uint64_t lacking(const vh::vault::remotes::FillStatus& f) {
    return f.pending_files + f.waiting_for_restore + f.source_unavailable + f.missing;
}

// How many of the vault's files the bucket holds.
std::string filesText(const vrops::RemoteInfo& info) {
    if (!info.fill) return "-";
    const auto lacks = lacking(*info.fill);
    return lacks ? fmt::format("{} of {}", info.fill->files - lacks, info.fill->files) : fmt::format("all {}", info.fill->files);
}

// What it doesn't hold yet, and what that waits for.
std::string lacksText(const vh::vault::remotes::FillStatus& f) {
    std::vector<std::string> parts;
    if (f.pending_files) parts.push_back(counted(f.pending_files, f.pending_bytes) + " to send");
    if (f.waiting_for_restore) parts.push_back(counted(f.waiting_for_restore, f.waiting_bytes) + " wait for a restore");
    if (f.source_unavailable) parts.push_back(fmt::format("{} file(s) can't be read from another bucket now", f.source_unavailable));
    if (f.missing) parts.push_back(fmt::format("{} file(s) have no copy", f.missing));
    return fmt::format("{}", fmt::join(parts, "; "));
}

std::string remotesText(const vrops::RemoteList& list) {
    if (list.remotes.empty())
        return fmt::format("vault '{}' (ID {}) is a local vault: it has no remote.\n", list.vault_name, list.vault_id);
    Table tbl({{"ID", Align::Right, 2, 8, false, false},
               {"NAME", Align::Left, 4, 32, false, false},
               {"PROVIDER", Align::Left, 8, 24, false, false},
               {"BUCKET", Align::Left, 6, 64, false, false},
               {"TIER", Align::Left, 4, 24, false, false},
               {"STATE", Align::Left, 5, 10, false, false},
               {"READ", Align::Left, 4, 8, false, false},
               {"FILES", Align::Left, 5, 24, false, false}}, term_width());
    std::string notes;
    for (const auto& info : list.remotes) {
        const auto& r = info.remote;
        tbl.add_row({std::to_string(r.id), r.name, info.provider.empty() ? "-" : info.provider, r.bucket,
                     r.storage_tier_id.value_or("default"), std::string(vh::vault::model::to_string(r.state)),
                     r.read_rank ? std::to_string(*r.read_rank) : std::string("by price"), filesText(info)});
        if (info.fill && lacking(*info.fill)) notes += fmt::format("{}: {}\n", r.name, lacksText(*info.fill));
        if (info.access.mode != vh::storage::remote_access::Mode::Full)
            notes += fmt::format("{}: access {}\n", r.name, accessText(info.access));
        if (info.fill && info.fill->last_error) notes += fmt::format("{}: last pass: {}\n", r.name, *info.fill->last_error);
        if (r.state == vh::vault::model::RemoteState::Paused)
            notes += fmt::format("{0}: paused, no request goes to it; its uploads and deletes wait. Resume it with: vh vault "
                                 "remote set {1} {0} --resume\n", r.name, list.vault_id);
    }
    return fmt::format("vault '{}' (ID {}):\n", list.vault_name, list.vault_id) + tbl.render() + notes;
}

CommandResult listCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote list";
    const auto book = resolveUsage({"vault", "remote", "list"});
    validatePositionals(call, book);
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto list = vrops::list(call.user, lookup.ptr->id);
        if (hasFlag(call, book->resolveFlag("json_output")->aliases)) return ok(vrops::toJson(list).dump(4));
        return ok(remotesText(list));
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

CommandResult setCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote set";
    const auto book = resolveUsage({"vault", "remote", "set"});
    validatePositionals(call, book);
    if (AgentCallScope::active())
        return invalid(std::string(ERR) + ": changing a vault's buckets is not available to agents");
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const bool pause = hasFlag(call, "pause"), resume = hasFlag(call, "resume");
        if (pause && resume) return invalid(std::string(ERR) + ": --pause and --resume are mutually exclusive");
        vrops::SetRequest request{.vault_id = lookup.ptr->id, .remote = call.positionals[1], .read_rank = {}, .paused = {},
                                  .storage_tier = optVal(call, "tier")};
        if (pause || resume) request.paused = pause;
        if (const auto text = optVal(call, "read-rank")) {
            const auto rank = parseUInt(*text);
            if (*text != "auto" && (!rank || *rank > 1000))
                return invalid(std::string(ERR) + ": --read-rank takes 0 to 1000 (the lowest is read first) or auto");
            request.read_rank = *text == "auto" ? std::optional<int>{} : std::make_optional(static_cast<int>(*rank));
        }
        const auto info = vrops::set(call.user, request);
        if (hasFlag(call, book->resolveFlag("json_output")->aliases)) return ok(vrops::toJson(info).dump(4));
        std::string notes;
        if (request.paused)
            notes += pause ? "No request goes to the bucket until it is resumed: its uploads and deletes wait, and files are "
                             "read from this server or the vault's other buckets. vh status lists it.\n"
                           : "Its pass was started: it catches up on what waited.\n";
        if (request.storage_tier)
            notes += storageTierNotes(info.remote.api_key_id, info.remote.storage_tier_id) +
                     fmt::format("The tier applies to files uploaded from now on; vh fs tier apply {} / --remote {} rewrites "
                                 "the ones already there.\n", lookup.ptr->id, info.remote.name);
        return ok(fmt::format("Remote '{}' of vault '{}' (ID {}): {}, storage tier {}, read {}.\n", info.remote.name,
                              lookup.ptr->name, lookup.ptr->id, vh::vault::model::to_string(info.remote.state),
                              info.remote.storage_tier_id.value_or("provider default"),
                              info.remote.read_rank ? "rank " + std::to_string(*info.remote.read_rank) : "by price") + notes);
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

std::string planText(const vrops::RemoveResult& r) {
    using Part = vh::vault::remotes::RemovalPlan::Part;
    const auto& p = r.plan;
    const auto part = [](const Part& x) {
        return fmt::format("{}: {}{}", counted(x.files, x.bytes), fmt::join(x.paths, ", "),
                           x.files > x.paths.size() ? ", ..." : "");
    };
    std::string out = fmt::format("  bucket:        {}, left as it is with everything in it\n  vault holds:   {}, {} of them "
                                  "in this bucket\n", r.remote.bucket, counted(p.files, p.bytes), p.held);
    if (p.disk_only.files)
        out += fmt::format("  on disk only:  {} until the other buckets have them\n", counted(p.disk_only.files, p.disk_only.bytes));
    if (p.only_copy.files) {
        out += "  only here:     " + part(p.only_copy) + "\n";
        out += fmt::format("    download:    {}{}\n", counted(p.only_copy.files, p.only_copy.bytes),
                           p.fetch_cost ? fmt::format(", which its provider bills; about {} {} (list price)", *p.fetch_cost, p.currency)
                                        : "; not priced: " + p.unpriced.value_or("the price isn't known"));
    }
    if (p.only_archived.files) out += "  archived only: " + part(p.only_archived) + "\n";
    if (p.trash.files) out += "  trash:         " + part(p.trash) + "\n";
    if (p.versions) out += fmt::format("  history:       {} earlier version(s) only this bucket has\n", p.versions);
    return out;
}

CommandResult removeCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote remove";
    const auto book = resolveUsage({"vault", "remote", "remove"});
    validatePositionals(call, book);
    // As detach: where a vault's data is kept is decided by a person.
    if (AgentCallScope::active())
        return invalid(std::string(ERR) + ": taking a bucket away from a vault is not available to agents");
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto result = vrops::remove(call.user, {.vault_id = lookup.ptr->id, .remote = call.positionals[1],
                                                      .fetch_first = hasFlag(call, "fetch-first"),
                                                      .archived_ok = hasFlag(call, "archived-ok"),
                                                      .confirm = optVal(call, "confirm")});
        if (hasFlag(call, book->resolveFlag("json_output")->aliases)) return ok(vrops::toJson(result).dump(4));
        const auto subject = fmt::format("remote '{}' from vault '{}' (ID {})", result.remote.name, result.vault_name,
                                         result.vault_id);
        if (result.started)
            return ok("Removing " + subject + ". The bucket gets no more uploads or deletes, and is left as it is.\n" +
                      planText(result) + "Follow it with: vh vault remote status " + std::to_string(result.vault_id) + "\n");
        auto out = "Removing " + subject + ":\n" + planText(result);
        for (const auto& b : result.blockers) out += "Not possible like this: " + b.text + ".\n";
        if (result.blockers.empty()) out += "Add --confirm " + result.vault_name + " to remove it.\n";
        return ok(out + "Nothing was changed.\n");
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

std::string catchUpText(const vrops::CatchUpResult& r) {
    std::string out;
    for (const auto& b : r.buckets) {
        const auto& p = b.plan;
        out += vh::storage::bucket_ahead::message(b.found) + "\n";
        if (r.buckets.size() > 1) out += fmt::format("  remote:            {} (bucket {})\n", b.remote.name, b.remote.bucket);
        if (!p.stop) {
            out += fmt::format("  come in:           {}, {} folder(s)\n  replaced here:     {} file(s)\n"
                               "  to the trash here: {} file(s) deleted there since, {} folder(s) removed\n"
                               "  moved or renamed:  {}\n", counted(p.files_new, p.bytes_new), p.folders_new, p.files_changed,
                               p.files_deleted, p.folders_deleted, p.moved);
            if (p.conflicts) out += fmt::format("  changed on both:   {}\n", p.conflicts);
            if (p.union_base)
                out += "  This server can't tell what the bucket held when it was backed up, so nothing is deleted here.\n";
        }
        for (const auto& x : b.blockers) out += "Not possible like this: " + x.text + ".\n";
    }
    return out;
}

// Every vault of the server with one answer. ops::Error is the caller's to catch.
CommandResult catchUpAll(const CommandCall& call, const bool json) {
    const auto confirm = optVal(call, "confirm");
    if (confirm && *confirm != "all") return invalid("vault remote catch-up: for every vault the confirmation is --confirm all");
    if (!std::holds_alternative<std::monostate>(remoteFromOption(call)))
        return invalid("vault remote catch-up: --remote goes with one vault");
    const auto result = vrops::catchUpAll(call.user, {.other_server_off = hasFlag(call, "other-server-off"),
                                                      .confirm = confirm.has_value()});
    if (json) return ok(vrops::toJson(result).dump(4));
    std::string out, started;
    std::size_t possible = 0;
    for (const auto& v : result.vaults) {
        if (v.started) {
            started += fmt::format("  {} (ID {})\n", v.vault_name, v.vault_id);
            continue;
        }
        out += fmt::format("Vault '{}' (ID {}):\n{}", v.vault_name, v.vault_id, catchUpText(v));
        if (std::ranges::all_of(v.buckets, [](const auto& b) { return b.blockers.empty(); })) ++possible;
    }
    for (const auto& u : result.unasked) out += fmt::format("Vault '{}' (ID {}) is left out: {}.\n", u.vault_name, u.vault_id, u.why);
    if (result.started)
        return ok("These vaults take in the state of their buckets now, and go on syncing after that:\n" + started + out);
    if (result.vaults.empty())
        return ok(out + "No bucket that was asked holds anything under this server's name that this server doesn't know. There "
                        "is nothing to decide.\n");
    if (possible > 0) out += fmt::format("Add --confirm all to take in {} vault(s).\n", possible);
    return ok(out + "Nothing was changed.\n");
}

CommandResult catchUpCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote catch-up";
    const auto book = resolveUsage({"vault", "remote", "catch-up"});
    validatePositionals(call, book);
    if (AgentCallScope::active())
        return invalid(std::string(ERR) + ": which server goes on with a bucket is not available to agents");
    try {
        if (call.positionals[0] == "all") return catchUpAll(call, hasFlag(call, book->resolveFlag("json_output")->aliases));
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto result = vrops::catchUp(call.user, {.vault_id = lookup.ptr->id, .remote = remoteFromOption(call),
                                                       .other_server_off = hasFlag(call, "other-server-off"),
                                                       .confirm = optVal(call, "confirm")});
        if (hasFlag(call, book->resolveFlag("json_output")->aliases)) return ok(vrops::toJson(result).dump(4));
        if (result.buckets.empty())
            return ok(fmt::format("Vault '{}' (ID {}): its bucket holds nothing under this server's name that this server doesn't "
                                  "know. There is nothing to decide.\n", result.vault_name, result.vault_id));
        if (result.started)
            return ok(fmt::format("Vault '{}' (ID {}) takes in the state of its bucket now, and goes on syncing after that. "
                                  "Follow it with: vh vault sync info {}\n", result.vault_name, result.vault_id, result.vault_id));
        auto out = catchUpText(result);
        if (std::ranges::all_of(result.buckets, [](const auto& b) { return b.blockers.empty(); }))
            out += fmt::format("Add --confirm {} to take it in.\n", result.vault_name);
        return ok(out + "Nothing was changed.\n");
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

CommandResult statusCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote status";
    const auto book = resolveUsage({"vault", "remote", "status"});
    validatePositionals(call, book);
    const bool json = hasFlag(call, book->resolveFlag("json_output")->aliases);
    try {
        std::optional<unsigned int> vaultId;
        if (call.positionals[0] != "all") {
            const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
            if (!lookup || !lookup.ptr) return invalid(lookup.error);
            vaultId = lookup.ptr->id;
        }
        const auto which = remoteFromOption(call);
        const bool named = !std::holds_alternative<std::monostate>(which);
        const auto statuses = vrops::status(call.user, vaultId, which);
        if (json) {
            nlohmann::json out = nlohmann::json::array();
            for (const auto& s : statuses) out.push_back(vrops::toJson(s));
            return ok(nlohmann::json{{"vaults", out}}.dump(4));
        }
        if (statuses.empty()) return ok("No vault has a remote attach or detach.");
        std::string out;
        for (const auto& s : statuses) out += statusText(s, named);
        return ok(out);
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

CommandResult abortCmd(const CommandCall& call) {
    constexpr const auto* ERR = "vault remote abort";
    const auto book = resolveUsage({"vault", "remote", "abort"});
    validatePositionals(call, book);
    const bool json = hasFlag(call, book->resolveFlag("json_output")->aliases);
    try {
        const auto lookup = resolveVault(call, call.positionals[0], book, ERR);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto confirm = optVal(call, "confirm");
        if (!confirm)
            return invalid(std::string(ERR) + ": --confirm <vault name> is required: aborting an attach deletes what it "
                                              "uploaded to the bucket");
        const auto status = vrops::abort(call.user, {.vault_id = lookup.ptr->id, .confirm = *confirm});
        if (json) return ok(vrops::toJson(status).dump(4));
        if (status.detach && status.detach->abort_requested_at && !status.detach->aborted_at)
            return ok(fmt::format("Abort requested: the {} stops and the vault keeps its bucket; the local copies it fetched "
                                  "stay.\n", status.detach->removal() ? "removal" : "detach") + statusText(status));
        return ok("Abort requested: the objects the attach uploaded are deleted from the bucket in the background; "
                  "the vault was never changed.\n" + statusText(status));
    } catch (const vh::ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

}

CommandResult handle_vault_remote(const CommandCall& call) {
    namespace d = remote_cli;
    if (call.positionals.empty() || hasKey(call, "help") || hasKey(call, "h")) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    const bool known = isCommandMatch({"vault", "remote", "attach"}, sub) ||
                       isCommandMatch({"vault", "remote", "detach"}, sub) ||
                       isCommandMatch({"vault", "remote", "add"}, sub) ||
                       isCommandMatch({"vault", "remote", "list"}, sub) ||
                       isCommandMatch({"vault", "remote", "set"}, sub) ||
                       isCommandMatch({"vault", "remote", "remove"}, sub) ||
                       isCommandMatch({"vault", "remote", "access"}, sub) ||
                       isCommandMatch({"vault", "remote", "status"}, sub) ||
                       isCommandMatch({"vault", "remote", "abort"}, sub) ||
                       isCommandMatch({"vault", "remote", "catch-up"}, sub);
    if (!known) return invalid(call.constructFullArgs(), "Unknown vault remote subcommand: '" + std::string(sub) + "'");
    if (subcall.positionals.empty()) return usage(subcall.constructFullArgs());
    if (isCommandMatch({"vault", "remote", "attach"}, sub)) return d::attachCmd(subcall);
    if (isCommandMatch({"vault", "remote", "detach"}, sub)) return d::detachCmd(subcall);
    if (isCommandMatch({"vault", "remote", "add"}, sub)) return d::addCmd(subcall);
    if (isCommandMatch({"vault", "remote", "list"}, sub)) return d::listCmd(subcall);
    if (isCommandMatch({"vault", "remote", "set"}, sub)) return d::setCmd(subcall);
    if (isCommandMatch({"vault", "remote", "remove"}, sub)) return d::removeCmd(subcall);
    if (isCommandMatch({"vault", "remote", "access"}, sub)) return d::accessCmd(subcall);
    if (isCommandMatch({"vault", "remote", "status"}, sub)) return d::statusCmd(subcall);
    if (isCommandMatch({"vault", "remote", "catch-up"}, sub)) return d::catchUpCmd(subcall);
    return d::abortCmd(subcall);
}

}
