// `vh trash …`: what is in a vault's trash, back out of it, gone for good, and how long it stays (ops::trash, as ws trash.*).

#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/commands/recovery.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "config/util.hpp"
#include "db/encoding/timestamp.hpp"
#include "fs/ops/file.hpp"
#include "ops/Trash.hpp"
#include "runtime/Deps.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <optional>
#include <string>
#include <vector>

namespace vh::protocols::shell::commands::trash_cli {

namespace tr = vh::ops::trash;

std::string count(const int64_t n, const char* unit) { return fmt::format("{} {}{}", n, unit, n == 1 ? "" : "s"); }

// "23 hours", "2 days", "5 minutes"; the time left is rounded down to what it says.
std::string timeText(const int64_t seconds) {
    if (seconds >= 2 * 86400) return count(seconds / 86400, "day");
    if (seconds >= 3600) return count(seconds / 3600, "hour");
    return seconds >= 60 ? count(seconds / 60, "minute") : seconds > 0 ? "less than a minute" : "none";
}

// "90m", "12h", "7d", "off"; "default" is nullopt. Throws ops::Invalid.
std::optional<int64_t> parseTime(const std::string& text) {
    if (text == "default") return std::nullopt;
    if (text == "off") return 0;
    int64_t n = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
    const std::string unit(end, text.data() + text.size());
    const int64_t factor = unit == "m" ? 60 : unit == "h" ? 3600 : unit == "d" ? 86400 : 0;
    if (ec != std::errc{} || n < 1 || n > 1'000'000 || !factor)
        throw ops::Invalid("'" + text + "' is no time: give minutes, hours or days (90m, 12h, 7d), off, or default");
    return n * factor;
}

vh::config::DiskShare parseShare(const std::string& text) {
    try {
        return vh::config::parseDiskShare(text);
    } catch (const std::invalid_argument& e) {
        throw ops::Invalid(e.what());
    }
}

std::string sentence(std::string text) {
    if (!text.empty() && !text.ends_with('.')) text += '.';
    return text;
}

std::string format(const tr::Keep& k) {
    std::string out = k.seconds ? "Deleted and replaced files stay in the trash for " + timeText(k.seconds)
                                : std::string("This vault's trash is off");
    out += k.setting ? " (set for this vault).\n" : " (this server's setting: vh trash server).\n";
    if (k.managed_by) return sentence(*k.managed_by) + "\n";
    if (!k.warning.empty()) out += sentence(k.warning) + "\n";
    if (k.limit_bytes)
        out += "It takes up to " + vh::fs::ops::bytesToSize(*k.limit_bytes) + " of this server's disk" +
               (k.max_bytes == k.limit_bytes ? "" : ", all vaults together") + ". A larger file isn't kept.\n";
    if (k.least_seconds) out += "At least " + timeText(k.least_seconds) + " in this vault, as it has a bucket.\n";
    if (k.bucket_seconds > k.seconds)
        out += "What somebody replaces or deletes in the bucket itself is kept here for " + timeText(k.bucket_seconds) + ".\n";
    return out;
}

std::string contentText(const tr::Item& i, const std::string& currency) {
    if (i.content == "here") return "this server";
    if (i.content == "managed") return "the server in charge";
    const auto bucket = "bucket " + i.bucket.value_or("?");
    if (i.content == "archived") return bucket + ", archived";
    return i.cost ? bucket + " (" + *i.cost + " " + currency + " to download)" : bucket;
}

std::string format(const tr::Listing& l) {
    if (l.items.empty()) return "The trash is empty.\n" + format(l.keep);
    Table table({{"ID", Align::Right}, {"SIZE", Align::Right}, {"DELETED", Align::Left}, {"TIME LEFT", Align::Left},
                 {"BY", Align::Left}, {"CONTENT", Align::Left}, {"WHAT", Align::Left}, {"PATH", Align::Left}}, term_width());
    std::vector<std::string> notes;
    for (const auto& i : l.items) {
        table.add_row({std::to_string(i.id), vh::fs::ops::bytesToSize(i.size_bytes), vh::db::encoding::timestampToString(i.trashed_at),
                       i.seconds_left ? timeText(*i.seconds_left) : i.undecided ? "you decide" : "-",
                       i.trashed_by.value_or(i.cause == "sync" ? "sync" : "-"), contentText(i, l.currency),
                       i.earlier_content ? "old content" : "file", i.path});
        for (const auto& c : i.conditions)
            if (std::ranges::find(notes, c) == notes.end()) notes.push_back(c);
    }
    auto out = table.render() + fmt::format("{} in the trash, {}; {} on this server's disk", count(static_cast<int64_t>(l.files), "file"),
                                            vh::fs::ops::bytesToSize(l.bytes), vh::fs::ops::bytesToSize(l.here_bytes)) +
               (l.bucket_bytes ? ", " + vh::fs::ops::bytesToSize(l.bucket_bytes) + " in the vault's buckets" : "") + ".\n";
    if (l.undecided_bytes)
        out += fmt::format("{} of it were changed in a bucket without Vaulthalla, and stay until you decide or the room is needed: "
                           "vh vault sync outside\n", vh::fs::ops::bytesToSize(l.undecided_bytes));
    if (l.next) out += fmt::format("More: --before {}\n", *l.next);
    if (!notes.empty()) {
        out += "Archived content can be read only after a restore in the bucket (vh fs restore, once the file is back):\n";
        for (const auto& n : notes) out += "  " + n + "\n";
    }
    if (l.unpriced) out += "Costs aren't known: " + sentence(*l.unpriced) + "\n";
    return out + format(l.keep);
}

std::string format(const tr::Server& s) {
    const auto size = [](const uint64_t n) { return vh::fs::ops::bytesToSize(n); };
    std::string out;
    if (s.disk) {
        out += fmt::format("Disk:   {}, {} used, {} free\n", size(s.disk->size_bytes), size(s.disk->used_bytes), size(s.disk->free_bytes));
        if (!s.disk->warning.empty()) out += "        " + s.disk->warning + "\n";
        if (s.disk->low)
            out += fmt::format("        The oldest files leave the trash early until {} are free again.\n", size(s.disk->low_below_bytes));
    } else out += "Disk:   not known\n";
    out += fmt::format("Trash:  {} on this disk{}, {} in {}\n", size(s.here_bytes),
                       s.bucket_bytes ? ", " + size(s.bucket_bytes) + " in buckets" : "", count(static_cast<int64_t>(s.files), "file"),
                       count(static_cast<int64_t>(s.vaults.size()), "vault"));
    if (s.undecided_bytes)
        out += fmt::format("        {} of it wait for a decision (vh vault sync outside) and go when the room is needed\n",
                           size(s.undecided_bytes));
    out += fmt::format("Keep:   {} (--keep), in vaults without a time of their own\n", s.keep);
    out += fmt::format("Limit:  {}{} (--max-size), all vaults together\n", s.max_size,
                       s.limit_bytes && s.max_size.ends_with('%') ? ", which is " + size(*s.limit_bytes) : "");
    out += fmt::format("Low:    emptied early while less than {} of the disk is free (--low-space)\n", s.low_space);
    if (s.vaults.empty()) return out;
    Table table({{"VAULT", Align::Left}, {"FILES", Align::Right}, {"ON THIS DISK", Align::Right}, {"IN BUCKETS", Align::Right},
                 {"KEEP", Align::Left}}, term_width());
    for (const auto& v : s.vaults)
        table.add_row({v.name, std::to_string(v.files), size(v.here_bytes), v.bucket_bytes ? size(v.bucket_bytes) : "-",
                       v.managed ? "the server in charge decides" : timeText(v.keep_seconds) + (v.own ? "" : " (server)")});
    return out + "\n" + table.render();
}

std::string format(const tr::RestoreReport& r) {
    std::string out;
    for (const auto& f : r.files) {
        if (f.error) out += "Not restored: " + f.path + ": " + *f.error + "\n";
        else if (f.in_place) out += *f.restored_to + " has its earlier content again. What it held until now is in the trash.\n";
        else if (*f.restored_to != f.path) out += "Restored " + f.path + " as " + *f.restored_to + ", as another file has its name.\n";
        else out += "Restored " + f.path + "\n";
        if (f.archived)
            out += "  Its content is archived in the bucket (" + *f.archived + "). Ask for it with vh fs restore, which takes hours "
                   "and is billed.\n";
    }
    return out;
}

std::vector<uint32_t> idsFrom(const CommandCall& call, const std::size_t first) {
    std::vector<uint32_t> ids;
    for (std::size_t i = first; i < call.positionals.size(); ++i) {
        uint32_t id = 0;
        const auto& text = call.positionals[i];
        const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), id);
        if (ec != std::errc{} || end != text.data() + text.size() || !id)
            throw ops::Invalid("'" + text + "' is no id of a trashed file (vh trash list)");
        ids.push_back(id);
    }
    return ids;
}

CommandResult list(const CommandCall& call) {
    const auto usage = resolveUsage({"trash", "list"});
    if (call.positionals.empty() || call.positionals.size() > 2) return invalid("trash list: expected <vault> [path]");
    const bool json = hasFlag(call, "json");
    return runOp("trash list", [&] {
        tr::Ask ask;
        if (call.positionals.size() == 2) ask.under = call.positionals[1];
        if (const auto before = optVal(call, "before")) {
            const auto id = parseUInt(*before);
            if (!id) throw ops::Invalid("--before takes the id of a trashed file");
            ask.before = *id;
        }
        return tr::list(call.user, recovery_cli::vaultIdFrom(call, usage, "trash list"), ask);
    }, [&](const tr::Listing& l) { return json ? tr::toJson(l).dump(2) + "\n" : format(l); });
}

CommandResult restore(const CommandCall& call) {
    const auto usage = resolveUsage({"trash", "restore"});
    if (call.positionals.size() < 2) return invalid("trash restore: expected <vault> <id>…");
    const bool json = hasFlag(call, "json"), inPlace = hasFlag(call, "in-place");
    try {
        const auto vaultId = recovery_cli::vaultIdFrom(call, usage, "trash restore");
        auto left = idsFrom(call, 1);
        tr::RestoreReport all;
        while (!left.empty()) {
            auto part = tr::restore(call.user, vaultId, left, inPlace);
            left = std::move(part.left);
            all.restored += part.restored;
            all.failed += part.failed;
            for (auto& f : part.files) all.files.push_back(std::move(f));
        }
        auto text = json ? tr::toJson(all).dump(2) + "\n" : format(all);
        return all.failed ? CommandResult{1, std::move(text), {}} : ok(std::move(text));
    } catch (const ops::Error& e) {
        return invalid(std::string("trash restore: ") + e.what());
    }
}

CommandResult empty(const CommandCall& call) {
    const auto usage = resolveUsage({"trash", "empty"});
    const bool all = hasFlag(call, "all");
    if (call.positionals.empty() || (all ? call.positionals.size() != 1 : call.positionals.size() < 2))
        return invalid("trash empty: expected <vault> <id>…, or <vault> --all");
    if (AgentCallScope::active()) return invalid("trash empty: deleting files for good is not available to agents");
    return recovery_cli::runConfirmedText(call, "trash empty", tr::EMPTY_CONFIRM, "DELETE", [&](const bool confirmed) {
        const auto r = tr::empty(call.user, recovery_cli::vaultIdFrom(call, usage, "trash empty"),
                                 {.ids = idsFrom(call, 1), .all = all, .confirm = confirmed});
        auto out = r.files ? "Deleted " + count(static_cast<int64_t>(r.files), "file") + " for good, " +
                                 vh::fs::ops::bytesToSize(r.bytes) + ".\n"
                           : std::string("Nothing to delete.\n");
        if (r.kept) out += count(static_cast<int64_t>(r.kept), "file") + " stayed, as you may not delete them.\n";
        if (r.undecided)
            out += count(static_cast<int64_t>(r.undecided), "file") + " stayed, as nobody has decided about them: vh vault sync outside\n";
        return out;
    });
}

CommandResult keep(const CommandCall& call) {
    const auto usage = resolveUsage({"trash", "keep"});
    if (call.positionals.empty() || call.positionals.size() > 2) return invalid("trash keep: expected <vault> [time]");
    const bool json = hasFlag(call, "json");
    const auto text = [&](const tr::Keep& k) { return json ? tr::toJson(k).dump(2) + "\n" : format(k); };
    const auto size = optVal(call, "max-size");
    if (size && call.positionals.size() == 2) return invalid("trash keep: give a time or --max-size, one at a time");
    if (!size && call.positionals.size() == 1)
        return runOp("trash keep", [&] { return tr::keep(call.user, recovery_cli::vaultIdFrom(call, usage, "trash keep")); }, text);
    if (AgentCallScope::active()) return invalid("trash keep: changing how long files stay is not available to agents");
    return recovery_cli::runConfirmedText(call, "trash keep", tr::KEEP_CONFIRM, "SHORTEN", [&](const bool confirmed) {
        const auto vaultId = recovery_cli::vaultIdFrom(call, usage, "trash keep");
        if (!size) return text(tr::setKeep(call.user, vaultId, parseTime(call.positionals[1]), confirmed));
        std::optional<uint64_t> bytes;
        if (*size != "default") {
            const auto share = parseShare(*size);
            if (!share.bytes) throw ops::Invalid("--max-size of a vault is a size (20GB), or default");
            bytes = share.bytes;
        }
        return text(tr::setMaxBytes(call.user, vaultId, bytes, confirmed));
    });
}

CommandResult server(const CommandCall& call) {
    if (!call.positionals.empty()) return invalid("trash server: takes options only");
    const bool json = hasFlag(call, "json");
    const auto text = [&](const tr::Server& s) { return json ? tr::toJson(s).dump(2) + "\n" : format(s); };
    tr::ServerChange change{.keep = optVal(call, "keep"), .max_size = optVal(call, "max-size"), .low_space = optVal(call, "low-space")};
    if (!change.keep && !change.max_size && !change.low_space)
        return runOp("trash server", [&] { return tr::server(call.user); }, text);
    if (AgentCallScope::active()) return invalid("trash server: changing the trash is not available to agents");
    return recovery_cli::runConfirmedText(call, "trash server", tr::KEEP_CONFIRM, "SHORTEN", [&](const bool confirmed) {
        change.confirm = confirmed;
        return text(tr::setServer(call.user, change));
    });
}

CommandResult handle(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"trash", "list"}, sub)) return list(subcall);
    if (isCommandMatch({"trash", "restore"}, sub)) return restore(subcall);
    if (isCommandMatch({"trash", "empty"}, sub)) return empty(subcall);
    if (isCommandMatch({"trash", "keep"}, sub)) return keep(subcall);
    if (isCommandMatch({"trash", "server"}, sub)) return server(subcall);
    return invalid(call.constructFullArgs(), "Unknown trash subcommand: '" + std::string(sub) + "'");
}

}

void vh::protocols::shell::commands::registerTrashCommands(const std::shared_ptr<Router>& r) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    r->registerCommand(usageManager->resolve("trash"), trash_cli::handle);
}
