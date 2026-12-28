// `vh vault opaque list | info | dump`: the CLI adapter for ops::opaque_vaults (#553; .claude/context/opaque-vaults.md).
// The read-outs of the opaque vaults hosted here, and the dump, streamed to the vh client in the transfer frames of
// `vh fs get` (protocols/shell/Transfer.hpp): the client writes the archive where the person said, never the daemon.

#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/Transfer.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "CommandUsage.hpp"

#include "ops/Error.hpp"
#include "ops/OpaqueVaults.hpp"
#include "units/Size.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <ctime>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace vh::protocols::shell::commands::vault {

namespace opaque_cli {

namespace opq = vh::vault::opaque;
namespace tx = ::vh::protocols::shell::transfer;

std::string when(const std::time_t t) {
    if (t <= 0) return "-";
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", &tm);
    return buf;
}

std::string bytesText(const uint64_t b) { return fmt::format("{} ({} bytes)", units::sizeText(b), b); }

std::string generationText(const opq::Readout& r) {
    if (!r.last_generation) return "none yet";
    return fmt::format("{}, received {}", r.last_generation->generation, when(r.last_generation->received_at));
}

std::string infoText(const opq::Readout& r) {
    std::string out = fmt::format("opaque vault {}: {}\n", r.vault_id, r.display_name);
    out += fmt::format("  vault uid:         {}\n", vl::keykit::toBase32(r.vault_uid));
    out += fmt::format("  storage used:      {}\n", bytesText(r.storage_bytes));
    out += fmt::format("  objects:           {}{}\n", r.object_count,
                       r.staged_count ? fmt::format(" ({} not in a manifest generation yet)", r.staged_count) : "");
    out += fmt::format("  key owner:         node {}\n", r.owner.node_id);
    out += fmt::format("  key fingerprint:   {}\n", r.owner.key_fingerprint);
    out += fmt::format("  last generation:   {}\n", generationText(r));
    out += fmt::format("  generations kept:  {}{}\n", r.retention.effective,
                       r.retention.effective == r.retention.owner
                           ? std::string()
                           : fmt::format(" (key owner asks for {}; this server's ceiling is lower)", r.retention.owner));
    out += fmt::format("  hosted since:      {}\n", when(r.created_at));
    // #554 retention (mirror/opaque/Retention.hpp): a closed copy is discarded at its date, or held.
    if (r.closed_at)
        out += fmt::format("  closed:            {}; {}\n", when(*r.closed_at),
                           r.discard_at ? "discarded at " + when(*r.discard_at) + " (its retention ends)"
                                        : std::string("held with no deadline (vh mirror opaque retain)"));
    out += "This server holds no usable keys for it: `vh vault opaque dump " + std::to_string(r.vault_id) +
           " <file>` saves it as ciphertext for its key owner.\n";
    return out;
}

std::string listText(const std::vector<opq::Readout>& rows) {
    if (rows.empty()) return "This server hosts no opaque vaults.\n";
    Table table({{"ID", Align::Right, 2, 8, false, false},
                 {"Name", Align::Left, 4, 40, false, false},
                 {"Stored", Align::Right, 4, 12, false, false},
                 {"Objects", Align::Right, 4, 10, false, false},
                 {"Last generation", Align::Left, 8, 32, false, false},
                 {"Key owner", Align::Left, 8, 40, false, true}});
    for (const auto& r : rows)
        table.add_row({std::to_string(r.vault_id), r.display_name, units::sizeText(r.storage_bytes),
                       std::to_string(r.object_count), generationText(r), r.owner.node_id});
    return table.render();
}

bool wantsJson(const CommandCall& call, const std::string& leaf) {
    return hasFlag(call, resolveUsage({"vault", "opaque", leaf})->resolveFlag("json_output")->aliases);
}

std::optional<uint32_t> vaultArg(const CommandCall& call) {
    if (call.positionals.empty()) return std::nullopt;
    const auto id = parseUInt(call.positionals[0]);
    if (!id || *id == 0) return std::nullopt;
    return static_cast<uint32_t>(*id);
}

constexpr auto kVaultArgError = "the opaque vault is its number (vh vault opaque list)";

CommandResult list(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"vault", "opaque", "list"}));
    const auto json = wantsJson(call, "list");
    return runOp("vault opaque list", [&] { return ops::opaque_vaults::list(call.user); },
                 [&](const std::vector<opq::Readout>& rows) {
                     return json ? nlohmann::json{{"opaque_vaults", rows}}.dump(2) + "\n" : listText(rows);
                 });
}

CommandResult info(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"vault", "opaque", "info"}));
    const auto json = wantsJson(call, "info");
    const auto id = vaultArg(call);
    if (!id) return invalid(std::string("vault opaque info: ") + kVaultArgError);
    return runOp("vault opaque info", [&] { return ops::opaque_vaults::get(call.user, *id); },
                 [&](const opq::Readout& r) {
                     return json ? nlohmann::json{{"opaque_vault", r}}.dump(2) + "\n" : infoText(r);
                 });
}

// The client stopped reading (or went away): the dump is abandoned.
struct ClientGone : std::runtime_error {
    ClientGone() : std::runtime_error("the client stopped reading") {}
};

CommandResult dumpFail(const int code, const std::string& msg) { return {code, "", "vault opaque dump: " + msg}; }

// The archive, in data frames of at most tx::kChunkBytes: the store's pieces are gathered first.
CommandResult dump(const CommandCall& call) {
    const auto usage = resolveUsage({"vault", "opaque", "dump"});
    if (call.positionals.size() != usage->positionals.size())
        return dumpFail(tx::exitcode::kUsage, "usage: vh vault opaque dump <vault> <dest|->");
    if (!call.transfer)
        return dumpFail(tx::exitcode::kUsage, "this vh client can't receive files; use the vh that came with the daemon");
    const auto id = vaultArg(call);
    if (!id) return dumpFail(tx::exitcode::kUsage, kVaultArgError);

    const int fd = call.transfer->fd;
    std::vector<std::uint8_t> pending;
    pending.reserve(tx::kChunkBytes);
    uint64_t seq = 0;
    const auto flush = [&] {
        if (pending.empty()) return;
        if (!SocketIO::send_json(fd, {{"type", "data"}, {"seq", seq}, {"b64", tx::encode(pending)}}))
            throw ClientGone();
        ++seq;
        pending.clear();
    };
    const opq::DumpSink sink{
        .begin = [&](const uint64_t size) {
            if (!SocketIO::send_json(fd, {{"type", "transfer"}, {"size", size}})) throw ClientGone();
        },
        .write = [&](std::span<const uint8_t> bytes) {
            while (!bytes.empty()) {
                const auto take = std::min(bytes.size(), tx::kChunkBytes - pending.size());
                pending.insert(pending.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(take));
                bytes = bytes.subspan(take);
                if (pending.size() == tx::kChunkBytes) flush();
            }
        },
    };
    try {
        const auto result = ops::opaque_vaults::dump(call.user, *id, sink);
        flush();
        const auto damaged = result.damaged_objects.size() + result.damaged_generations.size();
        if (damaged == 0) return {0, "", ""};
        // The archive is whole and says which; the person hears it too.
        return {0, "", fmt::format("vault opaque dump: {} held object(s) or manifest generation(s) no longer match "
                                   "their record; they are in the archive as they are, marked damaged in {}\n",
                                   damaged, opq::kDumpIndexName)};
    } catch (const ClientGone&) {
        return dumpFail(tx::exitcode::kTempFail, "the client went away; nothing was kept");
    } catch (const ops::Denied& e) {
        return dumpFail(tx::exitcode::kNoPerm, e.what());
    } catch (const ops::NotFound& e) {
        return dumpFail(tx::exitcode::kNoInput, e.what());
    } catch (const ops::Error& e) {
        return dumpFail(1, e.what());
    }
}

}

CommandResult handle_vault_opaque(const CommandCall& call) {
    if (call.positionals.empty() || hasKey(call, "help") || hasKey(call, "h")) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"vault", "opaque", "list"}, sub)) return opaque_cli::list(subcall);
    if (isCommandMatch({"vault", "opaque", "info"}, sub)) return opaque_cli::info(subcall);
    if (isCommandMatch({"vault", "opaque", "dump"}, sub)) return opaque_cli::dump(subcall);
    return invalid(call.constructFullArgs(), "Unknown vault opaque subcommand: '" + std::string(sub) + "'");
}

}
