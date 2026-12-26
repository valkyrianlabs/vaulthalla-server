// `vh trash …`: what is in a vault's trash, back out of it, gone for good, and how long it stays (ops::trash, as ws trash.*).

#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/commands/recovery.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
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

std::string sentence(std::string text) {
    if (!text.empty() && !text.ends_with('.')) text += '.';
    return text;
}

std::string format(const tr::Keep& k) {
    std::string out = k.seconds ? "Deleted and replaced files stay in the trash for " + timeText(k.seconds)
                                : std::string("This vault's trash is off");
    out += k.setting ? " (set for this vault).\n" : " (this server's setting, trash.keep_hours in config.yaml).\n";
    if (k.managed_by) return sentence(*k.managed_by) + "\n";
    if (!k.warning.empty()) out += sentence(k.warning) + "\n";
    if (k.least_seconds) out += "At least " + timeText(k.least_seconds) + " in this vault, as sync itself can replace a file.\n";
    return out;
}

std::string contentText(const tr::Item& i, const std::string& currency) {
    if (i.content == "here") return "this server";
    if (i.content == "gone") return "gone";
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
                       i.seconds_left ? timeText(*i.seconds_left) : "-",
                       i.trashed_by.value_or(i.cause == "sync" ? "sync" : "-"), contentText(i, l.currency),
                       i.earlier_content ? "old content" : "file", i.path});
        for (const auto& c : i.conditions)
            if (std::ranges::find(notes, c) == notes.end()) notes.push_back(c);
    }
    auto out = table.render() + fmt::format("{} in the trash, {}; {} of it on this server's disk.\n",
                                            count(static_cast<int64_t>(l.files), "file"), vh::fs::ops::bytesToSize(l.bytes),
                                            vh::fs::ops::bytesToSize(l.here_bytes));
    if (l.next) out += fmt::format("More: --before {}\n", *l.next);
    if (!notes.empty()) {
        out += "Archived content can be read only after a restore in the bucket (vh fs restore, once the file is back):\n";
        for (const auto& n : notes) out += "  " + n + "\n";
    }
    if (l.unpriced) out += "Costs aren't known: " + sentence(*l.unpriced) + "\n";
    return out + format(l.keep);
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
        return out;
    });
}

CommandResult keep(const CommandCall& call) {
    const auto usage = resolveUsage({"trash", "keep"});
    if (call.positionals.empty() || call.positionals.size() > 2) return invalid("trash keep: expected <vault> [time]");
    const bool json = hasFlag(call, "json");
    const auto text = [&](const tr::Keep& k) { return json ? tr::toJson(k).dump(2) + "\n" : format(k); };
    if (call.positionals.size() == 1)
        return runOp("trash keep", [&] { return tr::keep(call.user, recovery_cli::vaultIdFrom(call, usage, "trash keep")); }, text);
    if (AgentCallScope::active()) return invalid("trash keep: changing how long files stay is not available to agents");
    return recovery_cli::runConfirmedText(call, "trash keep", tr::KEEP_CONFIRM, "SHORTEN", [&](const bool confirmed) {
        return text(tr::setKeep(call.user, recovery_cli::vaultIdFrom(call, usage, "trash keep"), parseTime(call.positionals[1]), confirmed));
    });
}

CommandResult handle(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"trash", "list"}, sub)) return list(subcall);
    if (isCommandMatch({"trash", "restore"}, sub)) return restore(subcall);
    if (isCommandMatch({"trash", "empty"}, sub)) return empty(subcall);
    if (isCommandMatch({"trash", "keep"}, sub)) return keep(subcall);
    return invalid(call.constructFullArgs(), "Unknown trash subcommand: '" + std::string(sub) + "'");
}

}

void vh::protocols::shell::commands::registerTrashCommands(const std::shared_ptr<Router>& r) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    r->registerCommand(usageManager->resolve("trash"), trash_cli::handle);
}
