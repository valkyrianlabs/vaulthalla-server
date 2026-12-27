// `vh vault sync outside …`: what was changed in a bucket without Vaulthalla, and which version stays (ops::outside, as ws
// sync.outside.*).

#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/commands/recovery.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "db/encoding/timestamp.hpp"
#include "fs/ops/file.hpp"
#include "ops/Outside.hpp"
#include "CommandUsage.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vh::protocols::shell::commands::outside_cli {

namespace op = vh::ops::outside;

std::string count(const uint64_t n, const char* unit = "file") { return fmt::format("{} {}{}", n, unit, n == 1 ? "" : "s"); }
std::string size(const uint64_t bytes) { return vh::fs::ops::bytesToSize(bytes); }

uint64_t idFrom(const std::string& text, const char* what) {
    uint64_t id = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), id);
    if (ec != std::errc{} || end != text.data() + text.size() || !id) throw ops::Invalid(fmt::format("'{}' is no id of {}", text, what));
    return id;
}

std::string leftText(const std::time_t until) {
    const auto left = std::max<std::time_t>(0, until - std::time(nullptr));
    return left >= 2 * 3600 ? count(static_cast<uint64_t>(left / 3600), "hour") : count(static_cast<uint64_t>((left + 59) / 60), "minute");
}

std::string format(const op::Event& e) {
    auto out = fmt::format("Event {}: vault '{}' (ID {}), bucket {}, {}\n  {} changed there, not through Vaulthalla", e.id, e.vault_name,
                           e.vault_id, e.remote_name, vh::db::encoding::timestampToString(e.last_at), count(e.files));
    if (e.share) out += fmt::format(", {}% of the vault", std::max(1L, std::lround(*e.share)));
    std::vector<std::string> kinds;
    if (e.changed) kinds.push_back(fmt::format("{} with new content", e.changed));
    if (e.deleted) kinds.push_back(fmt::format("{} deleted", e.deleted));
    if (e.both) kinds.push_back(fmt::format("{} changed here as well, where the later version won", e.both));
    out += ":";
    for (std::size_t i = 0; i < kinds.size(); ++i) out += (i ? ", " : " ") + kinds[i];
    out += "\n";
    if (e.kept_files) {
        out += fmt::format("  This server has the other version of {} ({}). ", count(e.kept_files), size(e.kept_bytes));
        out += e.ends_at ? fmt::format("It is gone in {}, as that is more than the {} kept for such changes.\n", leftText(*e.ends_at),
                                       size(e.limit_bytes))
                         : std::string("It stays until somebody decides, or until the room is needed.\n");
    } else out += "  This server has no other version of them.\n";
    if (e.not_here) out += fmt::format("  Of {} only the bucket had the content.\n", count(e.not_here));
    if (e.not_fetched) out += fmt::format("  Of {} the bucket's version could not be kept.\n", count(e.not_fetched));
    if (e.let_go) out += fmt::format("  Of {} the kept version had to go, as the room was needed. The file stays as it is.\n", count(e.let_go));
    if (e.trash_room_bytes)
        out += *e.trash_room_bytes ? fmt::format("  Only {} of that fit into the trash: if you keep the changes, the rest is gone.\n", size(*e.trash_room_bytes))
                                   : std::string("  The trash has no room for them: if you keep the changes, they are gone.\n");
    if (e.free_bytes)
        out += fmt::format("  Until you decide they take {} here. This server has {} free.\n", size(e.kept_bytes), size(*e.free_bytes));
    if (e.may_decide) {
        out += fmt::format("  Look:                 vh vault sync outside show {0}\n"
                           "  Keep the changes:     vh vault sync outside keep {0}\n", e.id);
        if (e.kept_files) out += fmt::format("  Bring yours back:     vh vault sync outside mine {}\n", e.id);
        if (e.can_hold) out += fmt::format("  Keep until I decide:  vh vault sync outside hold {}\n", e.id);
    }
    return out;
}

// 2026-12-27 00:39Z
std::string minute(const std::time_t at) {
    auto s = vh::db::encoding::timestampToString(at).substr(0, 16) + "Z";
    if (const auto t = s.find('T'); t != std::string::npos) s[t] = ' ';
    return s;
}

std::string format(const op::Files& f, const uint64_t event) {
    Table table({{"ID", Align::Right}, {"WHAT", Align::Left}, {"IT HAS", Align::Left}, {"YOURS", Align::Left}, {"THE BUCKET'S", Align::Left},
                 {"THE OTHER ONE", Align::Left}, {.header = "PATH", .min = 32, .ellipsize_middle = true}}, term_width());
    const auto version = [](const std::optional<op::File::Version>& v) {
        return v ? size(v->bytes) + ", " + minute(v->modified_at) : std::string("-");
    };
    for (const auto& i : f.files)
        table.add_row({std::to_string(i.id), i.what == "both" ? "changed on both sides" : i.what, i.now == "server" ? "yours" : "the bucket's",
                       version(i.mine), version(i.theirs),
                       i.state == "kept"          ? i.in_between ? fmt::format("kept, and {} in between", i.in_between) : std::string("kept")
                       : i.state == "not_here"    ? "never was here"
                       : i.state == "not_fetched" ? "could not be kept"
                                                  : "gone, for lack of room",
                       i.path});
    auto out = table.render();
    if (const auto end = f.offset + f.files.size(); end < f.total)
        out += fmt::format("{} more: vh vault sync outside show {} --offset {}\n", f.total - end, event, end);
    return out;
}

std::string format(const op::Report& r, const op::Decision decision) {
    std::string out;
    if (decision == op::Decision::Keep) out = count(r.files) + (r.files == 1 ? " stays" : " stay") + " as " + (r.files == 1 ? "it is" : "they are") + ".\n";
    else {
        out = fmt::format("{} {} {} version again. What {} held until now is in the trash.\n", count(r.back), r.back == 1 ? "has" : "have",
                          decision == op::Decision::Mine ? "your" : "the bucket's", r.back == 1 ? "it" : "they");
        if (!r.back) out = "No file was changed.\n";
        if (r.no_version) out += fmt::format("{} {} as {}, as this server has no other version.\n", count(r.no_version),
                                             r.no_version == 1 ? "stays" : "stay", r.no_version == 1 ? "it is" : "they are");
    }
    if (decision == op::Decision::Keep && r.files) out += "What was kept of them waits in the trash, as far as it fits there.\n";
    for (const auto& e : r.errors) out += "Not decided: " + e.path + ": " + e.error + "\n";
    if (r.failed > r.errors.size()) out += fmt::format("and {} more\n", r.failed - r.errors.size());
    return out;
}

CommandResult list(const CommandCall& call) {
    const auto usage = resolveUsage({"vault", "sync", "outside", "list"});
    if (call.positionals.size() > 1) return invalid("vault sync outside list: expected at most one vault");
    const bool json = hasFlag(call, "json");
    return runOp("vault sync outside list", [&] {
        std::optional<uint32_t> vaultId;
        if (!call.positionals.empty()) vaultId = recovery_cli::vaultIdFrom(call, usage, "vault sync outside list");
        return op::list(call.user, vaultId);
    }, [&](const std::vector<op::Event>& events) {
        if (json) {
            auto out = nlohmann::json::array();
            for (const auto& e : events) out.push_back(op::toJson(e));
            return out.dump(2) + "\n";
        }
        if (events.empty()) return std::string("Nothing was changed outside Vaulthalla that waits for a decision.\n");
        std::string out;
        for (const auto& e : events) out += (out.empty() ? "" : "\n") + format(e);
        return out;
    });
}

CommandResult show(const CommandCall& call) {
    if (call.positionals.size() != 1) return invalid("vault sync outside show: expected <event>");
    const bool json = hasFlag(call, "json");
    uint64_t event = 0;
    return runOp("vault sync outside show", [&] {
        event = idFrom(call.positionals[0], "an event (vh vault sync outside list)");
        uint64_t offset = 0;
        if (const auto o = optVal(call, "offset")) {
            const auto n = parseUInt(*o);
            if (!n) throw ops::Invalid("--offset takes a number");
            offset = *n;
        }
        return op::files(call.user, event, offset);
    }, [&](const op::Files& f) { return json ? op::toJson(f).dump(2) + "\n" : format(f, event); });
}

CommandResult decide(const CommandCall& call, const op::Decision decision, const std::string& name) {
    const auto prefix = "vault sync outside " + name;
    if (call.positionals.empty()) return invalid(prefix + ": expected <event> [file…]");
    const bool json = hasFlag(call, "json");
    bool failed = false;
    auto result = recovery_cli::runConfirmedText(call, prefix, op::UPLOAD_CONFIRM, "UPLOAD", [&](const bool confirmed) {
        const auto event = idFrom(call.positionals[0], "an event (vh vault sync outside list)");
        op::Ask ask{.decision = decision, .confirm = confirmed};
        for (std::size_t i = 1; i < call.positionals.size(); ++i)
            ask.ids.push_back(idFrom(call.positionals[i], "a changed file (vh vault sync outside show)"));
        // An answer takes about 20 seconds at most; the rest is asked for again.
        auto all = op::decide(call.user, event, ask);
        for (auto open = ask.ids; all.left;) {
            ask.confirm = true;   // of the whole, above
            if (!open.empty()) {
                open.erase(open.begin(), open.end() - static_cast<std::ptrdiff_t>(all.left));
                ask.ids = open;
            }
            const auto more = op::decide(call.user, event, ask);
            all.files += more.files;
            all.back += more.back;
            all.no_version += more.no_version;
            if (ask.ids.empty()) {   // all of the event: what failed before was tried again
                all.failed = more.failed;
                all.errors = more.errors;
            } else {
                all.failed += more.failed;
                all.errors.insert(all.errors.end(), more.errors.begin(), more.errors.end());
            }
            const bool stuck = !more.files;
            all.left = more.left;
            if (stuck) break;
        }
        failed = all.failed || all.left;
        return json ? op::toJson(all).dump(2) + "\n" : format(all, decision);
    });
    if (failed && result.exit_code == 0) result.exit_code = 1;
    return result;
}

CommandResult hold(const CommandCall& call) {
    if (call.positionals.size() != 1) return invalid("vault sync outside hold: expected <event>");
    return runOp("vault sync outside hold", [&] {
        op::hold(call.user, idFrom(call.positionals[0], "an event (vh vault sync outside list)"));
    }, [] { return std::string("Kept until somebody decides, or until the room is needed.\n"); });
}

}

vh::protocols::shell::CommandResult vh::protocols::shell::commands::vault::handle_vault_sync_outside(const CommandCall& call) {
    namespace cli = outside_cli;
    if (call.positionals.empty()) return cli::list(call);
    const auto [sub, subcall] = descend(call);
    const auto is = [&](const char* name) { return isCommandMatch({"vault", "sync", "outside", name}, sub); };
    if (is("list")) return cli::list(subcall);
    if (is("show")) return cli::show(subcall);
    if (is("keep")) return cli::decide(subcall, vh::ops::outside::Decision::Keep, "keep");
    if (is("mine")) return cli::decide(subcall, vh::ops::outside::Decision::Mine, "mine");
    if (is("theirs")) return cli::decide(subcall, vh::ops::outside::Decision::Theirs, "theirs");
    if (is("hold")) return cli::hold(subcall);
    return invalid(call.constructFullArgs(), "vault sync outside: unknown subcommand: '" + std::string(sub) + "'");
}
