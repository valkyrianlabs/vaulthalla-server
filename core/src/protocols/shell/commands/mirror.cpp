#include "protocols/shell/commands/all.hpp"

#include "mirror/copy/Copy.hpp"
#include "ops/Error.hpp"
#include "ops/MirrorLeave.hpp"
#include "ops/Mirrors.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "ops/Peers.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/Transfer.hpp"
#include "storage/PlaintextReader.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "runtime/Deps.hpp"
#include "units/Size.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <ctime>
#include <functional>
#include <optional>
#include <utility>

// `vh mirror ...` (design/peers/mirror.md): parsing and rendering only. Who may, and what changes, is ops::mirrors.
// Minimal by design (wave 3): the polished CLI, the console and Desktop come later.
namespace vh::protocols::shell::commands {

// Named, not anonymous: the unity build joins this file with the other command files of this namespace.
namespace mirror_cli {
namespace {

namespace mirrors = ::vh::ops::mirrors;

std::string mirrorPretty(const nlohmann::json& j) {
    auto out = j.dump(4);
    out.push_back('\n');
    return out;
}

// Like runOp, with a refusal's stable code in front of its sentence ("mirror add: legacy_content: ...").
template <class Op, class Format>
CommandResult runMirrorOp(const std::string& prefix, Op&& op, Format&& format) {
    try {
        return ok(std::invoke(std::forward<Format>(format), std::invoke(std::forward<Op>(op))));
    } catch (const ops::Refused& e) {
        return invalid(prefix + ": " + e.code + ": " + e.what());
    } catch (const ops::Error& e) {
        return invalid(prefix + ": " + e.what());
    }
}

std::string offerLine(const mirrors::Offer& o) {
    return fmt::format("offer {}  vault \"{}\" ({} file(s), {}) from linked server {}  {} ({}){}\n", o.id, o.name,
                       o.file_count, units::sizeText(o.size_bytes), o.peer_id, o.state, mirrors::toJson(o).value("step", ""),
                       o.reason ? " " + *o.reason : std::string());
}

std::string keyedDays(const nlohmann::json& v, const char* none) {
    return v.is_number() ? fmt::format("{} day(s)", v.get<int64_t>()) : std::string(none);
}

std::string keyedWhen(const nlohmann::json& v) {
    if (!v.is_number()) return "-";
    const auto at = static_cast<std::time_t>(v.get<int64_t>());
    char when[32] = {};
    std::tm tm{};
    if (gmtime_r(&at, &tm)) (void)std::strftime(when, sizeof when, "%Y-%m-%d %H:%M UTC", &tm);
    return when;
}

// How long the copy is kept once orphaned (#554, mirror/retention/Retention.hpp), from the row's `retain`.
std::string keyedRetainText(const nlohmann::json& r) {
    if (!r.is_object()) return {};
    std::string out;
    if (r.value("side", std::string()) == "core") {
        const auto source = r["ask_source"].is_string() ? r["ask_source"].get<std::string>() : std::string("default");
        out += fmt::format("  once orphaned there: {} the mirror node to keep it {}{}{}\n",
                           source == "at_end" ? "the cancel asked" : "asks",
                           keyedDays(r["ask_days"], "for no set time (no ask)"),
                           source == "mirror" ? " (this mirror's ask)" : source == "server" ? " (the linked server's ask)" : "",
                           r["told"].is_boolean() && !r["told"].get<bool>() ? ", not acknowledged yet" : "");
        if (r["holder"].is_object()) {
            const auto& h = r["holder"];
            out += fmt::format("  the mirror node reports: it {} a mirror it is asked to remove; it keeps an orphaned copy "
                               "{}, then {} it\n",
                               h.value("keep_removed", false) ? "keeps" : "removes",
                               keyedDays(h["days"], "until someone removes it"),
                               h.value("at_end", std::string("hold")) == "discard" ? "removes" : "holds");
        }
        if (r["discard_at"].is_number())
            out += fmt::format("  the mirror node removes its orphaned copy at {}\n", keyedWhen(r["discard_at"]));
        else if (r.value("held", false))
            out += "  the mirror node holds its orphaned copy with no deadline\n";
        return out;
    }
    out += fmt::format("  its core asks to keep it {} once orphaned\n",
                       keyedDays(r["core_ask_days"], "for no set time (no ask)"));
    if (r["policy"].is_object()) {
        const auto& p = r["policy"];
        const auto& src = p["sources"];
        out += fmt::format("  this server {} it if its core asks to remove it ({}); keeps it {} once orphaned ({}), then "
                           "{} it ({})\n",
                           p.value("keep_removed", false) ? "keeps" : "removes",
                           src.value("keep_removed", std::string("default")),
                           keyedDays(p["days"], "until someone removes it"),
                           p["own_days"].is_number()
                               ? fmt::format("own {} from {}, the longer of it and the ask", keyedDays(p["own_days"], ""),
                                             src.value("own_days", std::string("default")))
                               : std::string("the core's ask"),
                           p.value("at_end", std::string("hold")) == "discard" ? "removes" : "holds",
                           src.value("at_end", std::string("default")));
        if (p["discard_at"].is_number())
            out += fmt::format("  orphaned: the retention sweeper removes it at {}\n", keyedWhen(p["discard_at"]));
        else if (p.value("held", false))
            out += "  orphaned: held with no deadline (vh mirror detach, relink or cancel ends it)\n";
    }
    return out;
}

std::string mirroredText(const mirrors::Mirrored& m) {
    const auto j = mirrors::toJson(m);
    std::string out = fmt::format("vault {} \"{}\": {}", m.vault_id, m.vault_name, m.role);
    if (m.peer) out += fmt::format(" with linked server {} (\"{}\", node {})", m.peer->id, m.peer->name, m.peer->node_id);
    out += "\n";
    if (m.row) {
        out += fmt::format("  term {}, last seq {}, state {}\n", m.row->term, m.row->last_seq, m.row->state);
        if (m.row->role != "core")
            out += m.row->grant ? fmt::format("  granted: '{}' by {}\n", m.row->grant->role_name, m.row->grant->granted_by_node)
                                : std::string("  granted: nothing yet (nobody here has access)\n");
    }
    if (m.start)
        out += fmt::format("  start: offer {} {} ({}){}\n", m.start->id, m.start->state, j["start"].value("step", ""),
                           m.start->reason ? ", " + *m.start->reason : std::string());
    if (m.start && m.start->side == "core" && m.start->state == "cancelled")
        out += fmt::format("  ended here{}; the linked server's copy: {}\n",
                           m.start->remove_copy ? " (its removal asked)" : "",
                           m.start->copy_outcome.value_or(m.start->notify ? "not told yet" : "unknown"));
    if (const auto deleting = j.value("deleting", nlohmann::json(nullptr)); deleting.is_object()) {
        const auto at = static_cast<std::time_t>(deleting.value("purge_after", int64_t{0}));
        char when[32] = {};
        std::tm tm{};
        if (gmtime_r(&at, &tm)) (void)std::strftime(when, sizeof when, "%Y-%m-%d %H:%M UTC", &tm);
        const auto copy = deleting.value("copy", std::string("leave"));
        out += m.row && m.row->role == "core"
                   ? fmt::format("  being deleted: purged {}; then the linked server's copy is {} (vh vault restore {} "
                                 "keeps the mirror)\n",
                                 when, copy == "remove" ? "removed (unless it keeps removed vaults)" : "left, orphaned",
                                 m.vault_id)
                   : fmt::format("  its core is deleting it: read-only here until {}, then {} (unless the core restores "
                                 "it; vh mirror detach keeps it as this server's)\n",
                                 when, deleting.value("here", copy == "remove" ? std::string("removed")
                                                                               : std::string("kept as an orphaned copy")));
    }
    if (m.row && m.row->role == "orphaned")
        out += fmt::format("  an orphaned copy: its core ended the mirror and this server kept the copy, read-only. Two "
                           "things can be done with it: keep it as this server's own vault (vh mirror detach {}), or "
                           "remove it with its keys (vh mirror cancel {})\n",
                           m.vault_id, m.vault_id);
    if (m.detached && m.detached->side == "mirror")
        out += fmt::format("  detached here at ({}, {}){}: a standalone vault now. It still shares its uid and keys with "
                           "the original on linked server {}; the re-key pass is recommended\n",
                           m.detached->fork.term, m.detached->fork.seq,
                           m.detached->missing ? fmt::format(", {} file(s) whose contents never arrived", m.detached->missing)
                                               : std::string(),
                           m.detached->peer_id);
    else if (m.detached)
        out += fmt::format("  linked server {} detached its copy of this vault at ({}, {}); the mirror ended here. Both "
                           "servers hold its keys: a key rotation here is recommended\n",
                           m.detached->peer_id, m.detached->fork.term, m.detached->fork.seq);
    out += keyedRetainText(j.value("retain", nlohmann::json(nullptr)));
    return out;
}

CommandResult handleAdd(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "add"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault) return invalid("mirror add: the vault is its number (vh vault list)");
    const auto to = optVal(call, "to");
    if (!to) return invalid("mirror add: --to <linked server> is required");
    return runMirrorOp("mirror add",
                       [&] { return mirrors::add(call.user, {.vault_id = static_cast<uint32_t>(*vault), .peer = *to}); },
                       [&](const mirrors::Offer& o) {
                           return json ? mirrorPretty(mirrors::toJson(o))
                                       : fmt::format("Offered vault {} to linked server {} (offer {}). It starts once "
                                                     "that server accepts (vh mirror info {}).\n",
                                                     *vault, o.peer_id, o.id, *vault);
                       });
}

std::string utcTime(const std::time_t at) {
    char when[32] = {};
    std::tm tm{};
    if (gmtime_r(&at, &tm)) (void)std::strftime(when, sizeof when, "%Y-%m-%d %H:%M UTC", &tm);
    return when;
}

// A linked server's relink of a vault here, as `vh mirror pending` and `vh mirror relink <vault>` show it.
std::string relinkRequestText(const nlohmann::json& q) {
    const auto& h = q.value("handshake", nlohmann::json::object());
    const auto peer = q.contains("peer") && q["peer"].is_object() ? q["peer"].value("name", std::string("?")) : std::string("?");
    const auto vault = q.value("vault_id", uint64_t{0});
    const auto phase = q.value("phase", std::string{});
    const auto asked = q.value("asked_by", std::string{});
    std::string out = fmt::format("relink  vault {} \"{}\"  asked by linked server '{}'{}  {}\n", vault,
                                  q.value("vault_name", std::string{}), peer, asked.empty() ? "" : " (" + asked + ")", phase);
    if (phase == "requested") {
        out += "  " + h.value("discloses", std::string{}) + "\n";
        out += fmt::format("  vh mirror relink {} --accept | --decline\n", vault);
    } else if (phase == "accepted") {
        out += fmt::format("  accepted{}: it may compare the two trees; the outcome it proposes waits for approval here\n",
                           h.contains("accepted_by") && h["accepted_by"].is_string()
                               ? " by " + h["accepted_by"].get<std::string>() : std::string{});
    } else if (phase == "proposed") {
        out += "  " + h.value("outcome", std::string{}) + "\n";
        out += fmt::format("  vh mirror relink {} --approve --confirm <name> | --decline\n", vault);
    } else if (phase == "approved") {
        out += fmt::format("  approved{}: the other server carries it out\n",
                           h.contains("approved_by") && h["approved_by"].is_string()
                               ? " by " + h["approved_by"].get<std::string>() : std::string{});
    }
    if (h.contains("expires_at") && h["expires_at"].is_number_integer())
        out += fmt::format("  expires {}\n", utcTime(static_cast<std::time_t>(h["expires_at"].get<int64_t>())));
    return out;
}

CommandResult handlePending(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "pending"}));
    const auto json = hasFlag(call, "json");
    return runMirrorOp("mirror pending",
                       [&] { return std::pair{mirrors::pending(call.user), mirrors::relinkPending(call.user)}; },
                       [&](const std::pair<std::vector<mirrors::Offer>, nlohmann::json>& both) {
                           const auto& [list, relinks] = both;
                           if (json) {
                               nlohmann::json offers = nlohmann::json::array();
                               for (const auto& o : list) offers.push_back(mirrors::toJson(o));
                               return mirrorPretty({{"offers", std::move(offers)}, {"relinks", relinks}});
                           }
                           if (list.empty() && relinks.empty()) return std::string("No offers or relinks wait here.\n");
                           std::string out;
                           for (const auto& o : list) out += offerLine(o);
                           for (const auto& q : relinks) out += relinkRequestText(q);
                           return out;
                       });
}

CommandResult handleDecision(const CommandCall& call, const bool acceptIt) {
    const auto* name = acceptIt ? "accept" : "decline";
    validatePositionals(call, resolveUsage({"mirror", name}));
    const auto json = hasFlag(call, "json");
    const auto& ref = call.positionals.at(0);
    return runMirrorOp(std::string("mirror ") + name,
                       [&] { return acceptIt ? mirrors::accept(call.user, ref) : mirrors::decline(call.user, ref); },
                       [&](const mirrors::Offer& o) {
                           return json ? mirrorPretty(mirrors::toJson(o))
                                       : fmt::format("Offer {} {}.\n", o.id, acceptIt ? "accepted: the keys come next"
                                                                                      : "declined");
                       });
}

CommandResult handleCancel(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "cancel"}));
    const auto json = hasFlag(call, "json");
    mirrors::CancelRequest req;
    if (const auto v = parseUInt(call.positionals.at(0)); v && *v > 0) req.vault_id = static_cast<uint32_t>(*v);
    req.offer = optVal(call, "offer");
    req.remove_copy = hasFlag(call, "remove-copy");
    return runMirrorOp("mirror cancel", [&] { return mirrors::cancel(call.user, req); },
                       [&](const mirrors::Cancelled& c) {
                           if (json) return mirrorPretty(mirrors::toJson(c));
                           if (c.side == "core")
                               return fmt::format("Ended the mirror of vault {} here. The linked server is told (when "
                                                  "it is reachable){}; vh mirror info {} shows what it did.\n",
                                                  c.vault_id.value_or(0),
                                                  c.remove_copy ? " and asked to remove its copy"
                                                                : " and keeps its copy, orphaned",
                                                  c.vault_id.value_or(0));
                           return std::string(c.removed ? "Cancelled: the vault and its keys were removed here; the core "
                                                          "is told.\n"
                                                        : "Cancelled; the core is told.\n");
                       });
}

CommandResult handleList(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "list"}));
    const auto json = hasFlag(call, "json");
    return runMirrorOp("mirror list", [&] { return mirrors::list(call.user); },
                       [&](const std::vector<mirrors::Mirrored>& list) {
                           if (json) {
                               nlohmann::json vaults = nlohmann::json::array();
                               for (const auto& m : list) vaults.push_back(mirrors::toJson(m));
                               return mirrorPretty({{"vaults", std::move(vaults)}});
                           }
                           if (list.empty()) return std::string("No mirrored vaults and no starts here.\n");
                           std::string out;
                           for (const auto& m : list) out += mirroredText(m);
                           return out;
                       });
}

CommandResult handleInfo(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "info"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault) return invalid("mirror info: the vault is its number (vh vault list)");
    return runMirrorOp("mirror info", [&] { return mirrors::get(call.user, static_cast<uint32_t>(*vault)); },
                       [&](const mirrors::Mirrored& m) {
                           if (json) return mirrorPretty({{"vault", mirrors::toJson(m)}});
                           // What to do next when the vault waits on the other server (a switch, a take over).
                           const auto j = mirrors::toJson(m);
                           auto text = mirroredText(m);
                           if (j.contains("advice") && j["advice"].is_string())
                               text += "  " + j["advice"].get<std::string>() + "\n";
                           return text;
                       });
}

CommandResult handleAcceptAll(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "accept-all"}));
    const auto json = hasFlag(call, "json");
    const auto& peerRef = call.positionals.at(0);
    const auto& state = call.positionals.at(1);
    if (state != "on" && state != "off") return invalid("mirror accept-all: the state is on or off");
    return runMirrorOp("mirror accept-all", [&] { return mirrors::setAcceptAll(call.user, peerRef, state == "on"); },
                       [&](const ::vh::db::query::mirror::AcceptVaults& a) {
                           if (json) return mirrorPretty(mirrors::toJson(a, ::vh::ops::peers::resolveRef(peerRef)));
                           return std::string(a.enabled ? "Every vault that server offers is accepted here now.\n"
                                                        : "Offers from that server wait for a super admin here.\n");
                       });
}

CommandResult handleMirrorAll(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "mirror-all"}));
    const auto json = hasFlag(call, "json");
    const auto& peerRef = call.positionals.at(0);
    const auto& state = call.positionals.at(1);
    if (state != "on" && state != "off") return invalid("mirror mirror-all: the state is on or off");
    return runMirrorOp("mirror mirror-all", [&] { return mirrors::setMirrorAll(call.user, peerRef, state == "on"); },
                       [&](const ::vh::db::query::mirror::AcceptVaults& a) {
                           if (json) return mirrorPretty(mirrors::toJson(a, ::vh::ops::peers::resolveRef(peerRef)));
                           return std::string(a.enabled
                                                  ? "Every vault of this server that is not mirrored yet, and each new "
                                                    "one, is offered to that server now.\n"
                                                  : "Vaults are offered to that server only with vh mirror add now.\n");
                       });
}

CommandResult handleKeep(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "keep-removed"}));
    const auto json = hasFlag(call, "json");
    const auto& peerRef = call.positionals.at(0);
    const auto& state = call.positionals.at(1);
    if (state != "on" && state != "off") return invalid("mirror keep-removed: the state is on or off");
    return runMirrorOp("mirror keep-removed", [&] { return mirrors::setKeepRemoved(call.user, peerRef, state == "on"); },
                       [&](const ::vh::db::query::mirror::AcceptVaults& a) {
                           if (json) return mirrorPretty(mirrors::toJson(a, ::vh::ops::peers::resolveRef(peerRef)));
                           return std::string(a.enabled ? "Vaults that server removes are kept here, orphaned.\n"
                                                        : "Vaults that server removes are removed here when it asks.\n");
                       });
}

std::string heldLine(const ::vh::db::query::mirror::HeldChange& h) {
    return fmt::format("{} {}  vault {}  {} {}{}  {} ({}: {}){}\n", h.kind == "conflict" ? "conflict" : "held", h.id,
                       h.vault_id, h.op, h.path.value_or("?"), h.copy_name ? " -> " + *h.copy_name : std::string(),
                       h.state, h.reason_code, h.reason, h.kind == "held" && h.state == "open"
                                                             ? fmt::format("  (vh mirror retry|discard {})", h.id)
                                                             : std::string());
}

CommandResult handleHeld(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "held"}));
    const auto json = hasFlag(call, "json");
    std::optional<uint32_t> vault;
    if (const auto v = optVal(call, "vault")) {
        const auto n = parseUInt(*v);
        if (!n || *n == 0) return invalid("mirror held: --vault is the vault's number (vh vault list)");
        vault = static_cast<uint32_t>(*n);
    }
    return runMirrorOp("mirror held", [&] { return mirrors::held(call.user, vault, hasFlag(call, "all")); },
                       [&](const std::vector<::vh::db::query::mirror::HeldChange>& list) {
                           if (json) {
                               nlohmann::json out = nlohmann::json::array();
                               for (const auto& h : list) out.push_back(mirrors::toJson(h));
                               return mirrorPretty({{"held", std::move(out)}});
                           }
                           if (list.empty()) return std::string("No held changes and no conflict copies.\n");
                           std::string out;
                           for (const auto& h : list) out += heldLine(h);
                           return out;
                       });
}

CommandResult handleHeldDecision(const CommandCall& call, const bool retryIt) {
    const char* name = retryIt ? "retry" : "discard";
    validatePositionals(call, resolveUsage({"mirror", name}));
    const auto json = hasFlag(call, "json");
    const auto id = parseUInt(call.positionals.at(0));
    if (!id || *id == 0) return invalid(std::string("mirror ") + name + ": the held change is its number (vh mirror held)");
    return runMirrorOp(std::string("mirror ") + name,
                       [&] {
                           return retryIt ? mirrors::retryHeld(call.user, *id) : mirrors::discardHeld(call.user, *id);
                       },
                       [&](const ::vh::db::query::mirror::HeldChange& h) {
                           if (json) return mirrorPretty({{"held", mirrors::toJson(h)}});
                           return std::string(retryIt ? "Sent to the core again.\n" : "Discarded.\n");
                       });
}

// ---- leaving a mirror (wave 5 piece A; ops/MirrorLeave.hpp)

std::string detachPreviewText(const ::vh::mirror::leave::Preview& p) {
    std::string out = fmt::format("vault {} \"{}\": {} copy of linked server {}, {}{}\n", p.vault_id, p.vault_name, p.role,
                                  p.peer ? p.peer->node_id : std::string("?"), p.state,
                                  p.stop_reason ? " (" + *p.stop_reason + ")" : std::string());
    out += fmt::format("  applied through ({}, {}); confirmed by the core: {}; digest there: {}\n", p.applied.term,
                       p.applied.seq,
                       p.confirmed ? fmt::format("({}, {})", p.confirmed->term, p.confirmed->seq) : std::string("nothing yet"),
                       !p.digest_matched ? std::string("not compared yet") : *p.digest_matched ? "matched" : "differed");
    if (!p.copy_finished)
        out += fmt::format("  the first copy is not finished: {} of the core's {} entries are here\n", p.copy_cursor,
                           p.baseline_rows);
    out += fmt::format("  {} pending change(s) become ordinary changes here; {} held change(s) stay listed\n",
                       p.pending_changes, p.held_changes);
    if (p.missing.empty()) out += "  every file's contents are here\n";
    else {
        out += fmt::format("  {} file(s) whose contents are not here (they stay listed, marked missing; opening one "
                           "fails):\n", p.missing.size());
        for (const auto& m : p.missing) out += fmt::format("    {}  ({})\n", m.path, units::sizeText(m.size_bytes));
    }
    return out;
}

std::string copyText(const ::vh::mirror::copy::Job& j) {
    std::string out = fmt::format("copy {} of vault {} into \"{}\"{}: {}, {} of {} entries, {} of {}{}\n", j.id,
                                  j.source_vault_id ? std::to_string(*j.source_vault_id) : std::string("(removed)"),
                                  j.name, j.vault_id ? fmt::format(" (vault {})", *j.vault_id) : std::string(), j.state,
                                  j.entries_done, j.entries_total, units::sizeText(j.bytes_done), units::sizeText(j.bytes_total),
                                  j.error ? ": " + *j.error : std::string());
    if (!j.skipped.empty()) {
        out += fmt::format("  {} file(s) left out:\n", j.skipped.size());
        for (const auto& s : j.skipped) out += fmt::format("    {}  ({}, {})\n", s.path, units::sizeText(s.size_bytes), s.reason);
    }
    return out;
}

CommandResult handleDetachCopy(const CommandCall& call, const uint32_t vaultId, const bool json) {
    const auto render = [json](const char* key, const std::optional<::vh::mirror::copy::Job>& j, const std::string& lead) {
        if (json) return mirrorPretty({{key, j ? ::vh::mirror::copy::toJson(*j) : nlohmann::json(nullptr)}});
        return j ? lead + copyText(*j) : std::string("No copy of this vault was written here.\n");
    };
    if (hasFlag(call, "status"))
        return runMirrorOp("mirror detach", [&] { return mirrors::copyStatus(call.user, vaultId); },
                           [&](const std::optional<::vh::mirror::copy::Job>& j) { return render("copy", j, ""); });
    if (hasFlag(call, "cancel"))
        return runMirrorOp("mirror detach", [&] { return mirrors::cancelCopy(call.user, vaultId); },
                           [&](const ::vh::mirror::copy::Job& j) {
                               return render("copy", j, "Cancel asked: the partial vault is removed.\n");
                           });
    return runMirrorOp("mirror detach",
                       [&] {
                           return mirrors::detachCopy(call.user, {.vault_id = vaultId, .name = optVal(call, "name"),
                                                                  .owner = optVal(call, "owner")});
                       },
                       [&](const ::vh::mirror::copy::Job& j) {
                           return render("copy", j, fmt::format("Copying vault {} into a new vault in the background (vh "
                                                                "mirror detach {} --copy --status shows how far it is); "
                                                                "the held copy stays as it is.\n", vaultId, vaultId));
                       });
}

CommandResult handleDetach(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "detach"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault || *vault == 0) return invalid("mirror detach: the vault is its number (vh vault list)");
    const auto vaultId = static_cast<uint32_t>(*vault);
    const bool copy = hasFlag(call, "copy");
    if (!copy && (hasFlag(call, "status") || hasFlag(call, "cancel") || optVal(call, "name")))
        return invalid("mirror detach: --name, --status and --cancel go with --copy");
    if (copy && hasFlag(call, "status") && hasFlag(call, "cancel"))
        return invalid("mirror detach: --status or --cancel, not both");
    if (copy && !hasFlag(call, "dry-run")) return handleDetachCopy(call, vaultId, json);
    if (hasFlag(call, "dry-run"))
        return runMirrorOp("mirror detach", [&] { return mirrors::detachPreview(call.user, vaultId); },
                           [&](const ::vh::mirror::leave::Preview& p) {
                               return json ? mirrorPretty({{"preview", ::vh::mirror::leave::toJson(p)}})
                                           : detachPreviewText(p) + "Nothing changed (--dry-run).\n";
                           });
    return runMirrorOp("mirror detach",
                       [&] { return mirrors::detach(call.user, {.vault_id = vaultId, .owner = optVal(call, "owner")}); },
                       [&](const ::vh::mirror::leave::Detached& d) {
                           if (json) return mirrorPretty({{"detached", ::vh::mirror::leave::toJson(d)}});
                           return fmt::format("Detached vault {}: it is a standalone vault on this server now, owned by "
                                              "account {}{}. {}It still shares its uid and keys with the original: the "
                                              "re-key pass is recommended.\n",
                                              vaultId, d.owner_id,
                                              d.missing ? fmt::format(" ({} file(s) whose contents never arrived are "
                                                                      "marked missing)", d.missing)
                                                        : std::string(),
                                              d.core_told_later ? "The core is told when it is reachable. " : "");
                       });
}

CommandResult handleVersions(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "versions"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault || *vault == 0) return invalid("mirror versions: the vault is its number (vh vault list)");
    const auto& state = call.positionals.at(1);
    if (state != "on" && state != "off") return invalid("mirror versions: the state is on or off");
    mirrors::VersionsRequest req{.vault_id = static_cast<uint32_t>(*vault), .enabled = state == "on"};
    const auto number = [&](const char* flag) -> std::optional<uint64_t> {
        const auto v = optVal(call, flag);
        if (!v) return std::nullopt;
        const auto n = parseUInt(*v);
        if (!n) throw ops::Invalid(std::string("--") + flag + " is a number (0: no limit of that kind)");
        return static_cast<uint64_t>(*n);
    };
    try {
        if (const auto n = number("keep-last")) req.keep_last = static_cast<unsigned int>(std::min<uint64_t>(*n, 100000));
        if (const auto n = number("max-age-days")) req.max_age_days = static_cast<unsigned int>(std::min<uint64_t>(*n, 100000));
        for (const auto* flag : {"quota", "quota-bytes"})
            if (const auto v = optVal(call, flag)) {
                const auto size = units::parseSize(*v);
                if (!size) throw ops::Invalid(std::string("--") + flag + " is a size such as 500MB or 20GB (0: no limit)");
                req.quota_bytes = size->bytes;
            }
    } catch (const ops::Error& e) {
        return invalid(std::string("mirror versions: ") + e.what());
    }
    return runMirrorOp("mirror versions", [&] { return mirrors::setVersions(call.user, req); },
                       [&](const ::vh::mirror::versions::Setting& s) {
                           if (json) return mirrorPretty({{"versions", mirrors::toJson(s)}});
                           if (!s.policy.enabled) return std::string("This server keeps no versions of what the core "
                                                                     "replaces or deletes in that vault.\n");
                           return fmt::format("This server keeps versions of what the core replaces or deletes in vault "
                                              "{}: {}{}{}.\n", *vault,
                                              s.policy.keep_last ? fmt::format("the last {} per file", *s.policy.keep_last)
                                                                 : std::string("no count limit"),
                                              s.policy.max_age_days ? fmt::format(", for {} days", *s.policy.max_age_days)
                                                                    : std::string(),
                                              s.policy.quota_bytes ? ", at most " + units::sizeText(*s.policy.quota_bytes)
                                                                   : std::string());
                       });
}

// `vh mirror save <id> <dest>`: the person's version of a held write, streamed to the client's file (the
// transfer frames of `vh fs get`; the client writes <dest>, "-" is stdout). Nothing in the vault changes.
CommandResult heldGetFail(const int code, const std::string& msg) { return {code, "", "mirror save: " + msg}; }

CommandResult handleHeldGet(const CommandCall& call) {
    namespace tx = ::vh::protocols::shell::transfer;
    const auto usage = resolveUsage({"mirror", "save"});
    if (call.positionals.size() != usage->positionals.size())
        return heldGetFail(tx::exitcode::kUsage, "usage: vh mirror save <id> <dest|->");
    if (!call.transfer)
        return heldGetFail(tx::exitcode::kUsage, "this vh client can't receive files; use the vh that came with the daemon");
    const auto id = parseUInt(call.positionals.at(0));
    if (!id || *id == 0) return heldGetFail(tx::exitcode::kUsage, "the held change is its number (vh mirror held)");
    mirrors::HeldContent content;
    try {
        content = mirrors::heldContent(call.user, *id);
    } catch (const ops::Denied& e) {
        return heldGetFail(tx::exitcode::kNoPerm, e.what());
    } catch (const ops::NotFound& e) {
        return heldGetFail(tx::exitcode::kNoInput, e.what());
    } catch (const ops::Refused& e) {
        return heldGetFail(1, e.code + ": " + e.what());
    } catch (const ops::Error& e) {
        return heldGetFail(1, e.what());
    }
    const int fd = call.transfer->fd;
    if (!SocketIO::send_json(fd, {{"type", "transfer"}, {"size", content.size}}))
        return heldGetFail(tx::exitcode::kTempFail, "the client went away");
    std::vector<std::uint8_t> chunk(tx::kChunkBytes);
    std::uint64_t offset = 0, seq = 0;
    while (offset < content.size) {
        const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), content.size - offset));
        const auto n = content.reader->read(offset, std::span(chunk.data(), want));
        if (n == 0) return heldGetFail(1, "the held version is shorter than its recorded size");
        if (!SocketIO::send_json(fd, {{"type", "data"}, {"seq", seq}, {"b64", tx::encode(std::span(chunk.data(), n))}}))
            return heldGetFail(tx::exitcode::kTempFail, "the client stopped reading");
        offset += n;
        ++seq;
    }
    try {
        content.reader->requireAuthenticated();
    } catch (const std::exception&) {
        return heldGetFail(1, "the held version failed its integrity check; discard what was received");
    }
    return {0, "", ""};
}

CommandResult handleResync(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "resync"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault || *vault == 0) return invalid("mirror resync: the vault is its number (vh vault list)");
    return runMirrorOp("mirror resync", [&] { return mirrors::resync(call.user, static_cast<uint32_t>(*vault)); },
                       [&](const nlohmann::json& r) {
                           if (json) return mirrorPretty(r);
                           return fmt::format("Vault {}'s copy starts over from its core's tree ({} entries); {} pending "
                                              "change(s) kept as held (vh mirror held).\n",
                                              *vault, r.value("entries", int64_t{0}), r.value("held", uint64_t{0}));
                       });
}

CommandResult handleSwitch(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "switch"}));
    const auto json = hasFlag(call, "json");
    const auto acceptNoAccess = hasFlag(call, "accept-no-access");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault || *vault == 0) return invalid("mirror switch: the vault is its number (vh vault list)");
    return runMirrorOp(
        "mirror switch", [&] { return mirrors::switchRole(call.user, static_cast<uint32_t>(*vault), acceptNoAccess); },
        [&](const nlohmann::json& r) {
            if (json) return mirrorPretty(r);
            const auto text = [&](const char* key, const std::string& fallback) {
                return r.contains(key) && r[key].is_string() ? r[key].get<std::string>() : fallback;
            };
            const auto outcome = text("outcome", "");
            const auto role = text("role", "-");
            // The old core's role on the vault on the new core: what its people may do there afterwards.
            const auto peerRole = r.contains("peer_role") && r["peer_role"].is_object()
                                      ? r["peer_role"].value("role_name", std::string("?"))
                                      : std::string{};
            const auto access = text("peer_access", "none");
            const auto oldCore = text("side", "core") == "core" ? std::string("this server") : std::string("the old core");
            const auto roleLine =
                peerRole.empty() ? fmt::format("{} holds no role on the vault on its new core (no access)", oldCore)
                                 : fmt::format("{} holds role '{}' on the vault on its new core ({})", oldCore, peerRole,
                                               access);
            if (outcome == "switched")
                return fmt::format("Vault {} switched: this server is its {} now (term {}){}; {}.\n", *vault, role,
                                   r.value("role_term", int64_t{0}),
                                   r.value("told", true) ? "" : ", the other server has not confirmed yet", roleLine);
            if (outcome == "abandoned") {
                const auto why = r.contains("detail") && r["detail"].is_object() && r["detail"].contains("why") &&
                                         r["detail"]["why"].is_string()
                                     ? ": " + r["detail"]["why"].get<std::string>()
                                     : std::string{};
                return fmt::format("Vault {}'s switch was abandoned ({}{}); nothing changed, this server is still its "
                                   "{}.\n",
                                   *vault, text("reason", "abandoned"), why, role);
            }
            return fmt::format("Vault {}'s switch is still running (vh mirror info {} shows it).\n", *vault, *vault);
        });
}

CommandResult handleTakeover(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "takeover"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault || *vault == 0) return invalid("mirror takeover: the vault is its number (vh vault list)");
    const auto confirm = optVal(call, "confirm");
    if (!confirm || confirm->empty()) return invalid("mirror takeover: type the vault's name with --confirm <name>");
    return runMirrorOp(
        "mirror takeover",
        [&] { return mirrors::takeover(call.user, static_cast<uint32_t>(*vault), *confirm, optVal(call, "owner")); },
        [&](const nlohmann::json& r) {
            if (json) return mirrorPretty(r);
            const auto fork = r.value("fork", nlohmann::json::object());
            return fmt::format("This server is vault {}'s core now (term {}; fork point ({}, {})), owned here by "
                               "account {}. {} pending change(s) became ordinary changes here, {} held change(s) stay "
                               "listed, {} file(s) whose contents never arrived. Warning: {}.\n",
                               *vault, r.value("term", uint64_t{0}), fork.value("term", uint64_t{0}),
                               fork.value("seq", uint64_t{0}), r.value("owner_id", 0u), r.value("pending_made_local", 0u),
                               r.value("held", 0u), r.value("contents_missing", 0u), r.value("warning", std::string{}));
        });
}

// ---- relink ---------------------------------------------------------------------------------------------------------------

std::string relinkSideName(const nlohmann::json& st, const std::string& fallback) {
    if (!st.is_object()) return fallback;
    return st.value("status", std::string("?"));
}

std::string relinkSummaryText(const uint32_t vaultId, const nlohmann::json& r) {
    if (!r.contains("relink") || r["relink"].is_null()) return fmt::format("Vault {} has no relink here.\n", vaultId);
    const auto& rl = r["relink"];
    const auto& c = r.value("counts", nlohmann::json::object());
    const auto n = [&](const char* k) { return c.value(k, uint64_t{0}); };
    const auto peer = r.contains("peer") && r["peer"].is_object() ? r["peer"].value("name", std::string("?")) : std::string("?");
    std::string out = fmt::format("Vault {} and server '{}': relink {} ({}).\n", vaultId, peer, rl.value("id", uint64_t{0}),
                                  rl.value("phase", std::string{}));
    const auto& h = r.value("handshake", nlohmann::json::object());
    const auto waiting = h.contains("waiting_for") && h["waiting_for"].is_string() ? h["waiting_for"].get<std::string>()
                                                                                  : std::string{};
    const auto phase = rl.value("phase", std::string{});
    if (rl.value("side", std::string{}) == "responder") {
        if (phase == "requested") out += "  " + h.value("discloses", std::string{}) + "\n  --accept or --decline it.\n";
        else if (phase == "proposed") out += "  " + h.value("outcome", std::string{}) + "\n  --approve --confirm <name> or --decline it.\n";
        else if (phase == "accepted") out += "  Accepted: the other server compares and proposes an outcome, approved here.\n";
        else if (phase == "approved") out += "  Approved here: the other server carries it out.\n";
        if (phase == "requested" || phase == "accepted" || phase == "proposed" || phase == "approved") return out;
    } else if (waiting == "other_admin") {
        out += phase == "requested"
                   ? "  Waiting for the other server's admin to accept the request (vh mirror pending there); run this "
                     "again once they have.\n"
                   : "  Awaiting the other server's approval of the outcome (vh mirror pending there); it is carried out "
                     "once they approve.\n";
        if (phase == "requested") return out;
    } else if (phase == "accepted") {
        out += "  The other server accepted: compare again (vh mirror relink <vault> --with <server>).\n";
        return out;
    }
    out += fmt::format("  this server: {}; the other: {}\n", relinkSideName(r["this"], "?"), relinkSideName(r["theirs"], "?"));
    out += fmt::format("  drifted: {} (only here {}, only there {}, changed here {}, there {}, on both {}, differs {}); "
                       "{} the same\n",
                       n("total"), n("only_this"), n("only_theirs"), n("changed_this"), n("changed_theirs"),
                       n("changed_both"), n("differs"), n("same"));
    if (r.contains("keys") && r["keys"].is_object() && !r["keys"].value("match", false))
        out += "  keys: the two servers do not hold the same keys\n";
    const auto& p = r.value("plan", nlohmann::json::object());
    const auto core = p.value("core", std::string("this"));
    out += fmt::format("  plan: {} becomes the core; unset entries take {}\n",
                       core == "this" ? std::string("this server") : "'" + peer + "'",
                       p.contains("default_choice") && p["default_choice"].is_string()
                           ? p["default_choice"].get<std::string>()
                           : std::string("the core's version"));
    for (const auto* side : {"this", "theirs"}) {
        const auto g = p.value(side, nlohmann::json::object());
        out += fmt::format("    {}: takes {}, keeps {} as held, gains {} conflict cop{}\n",
                           std::string(side) == "this" ? std::string("this server") : "'" + peer + "'",
                           g.value("takes", uint64_t{0}), g.value("keeps_held", uint64_t{0}),
                           g.value("conflict_copies", uint64_t{0}), g.value("conflict_copies", uint64_t{0}) == 1 ? "y" : "ies");
    }
    for (const auto& b : r.value("blockers", nlohmann::json::array()))
        out += fmt::format("  refused now: {}: {}\n", b.value("code", std::string{}), b.value("message", std::string{}));
    if (rl.contains("error") && rl["error"].is_string()) out += "  " + rl["error"].get<std::string>() + "\n";
    return out;
}

std::string relinkEntriesText(const nlohmann::json& page) {
    std::string out;
    for (const auto& e : page.value("entries", nlohmann::json::array())) {
        std::string aspects;
        for (const auto& a : e.value("aspects", nlohmann::json::array())) aspects += (aspects.empty() ? "" : ",") + a.get<std::string>();
        out += fmt::format("  {}  {:<14} {:<22} -> {:<6} {}{}\n", e.value("uid", std::string{}),
                           e.value("kind", std::string{}), aspects.empty() ? std::string("-") : aspects,
                           e.value("resolution", std::string{}), e.value("path", std::string{}),
                           e.contains("outcome") && e["outcome"].is_string() ? " [" + e["outcome"].get<std::string>() + "]"
                                                                             : std::string{});
    }
    out += fmt::format("{} of {} entr{} shown.\n", page.value("entries", nlohmann::json::array()).size(),
                       page.value("total", uint64_t{0}), page.value("total", uint64_t{0}) == 1 ? "y" : "ies");
    return out;
}

// "uid=this,kind:changed_theirs=theirs,all=both"
std::optional<::vh::mirror::relink::PlanEdit> relinkChoices(const std::string& spec, std::string& error) {
    ::vh::mirror::relink::PlanEdit edit;
    std::size_t at = 0;
    while (at <= spec.size()) {
        const auto comma = spec.find(',', at);
        const auto item = spec.substr(at, comma == std::string::npos ? std::string::npos : comma - at);
        at = comma == std::string::npos ? spec.size() + 1 : comma + 1;
        if (item.empty()) continue;
        const auto eq = item.find('=');
        if (eq == std::string::npos) {
            error = "each choice is <uid|kind:<kind>|all>=<this|theirs|both|default>: " + item;
            return std::nullopt;
        }
        const auto what = item.substr(0, eq);
        const auto value = item.substr(eq + 1);
        if (value != "this" && value != "theirs" && value != "both" && value != "default") {
            error = "a choice is this, theirs, both or default: " + value;
            return std::nullopt;
        }
        const std::optional<std::string> choice = value == "default" ? std::nullopt : std::optional<std::string>(value);
        if (what == "all") edit.by_kind.push_back({.kind = "", .choice = choice});
        else if (what.starts_with("kind:")) edit.by_kind.push_back({.kind = what.substr(5), .choice = choice});
        else edit.set.push_back({.uid = what, .choice = choice});
    }
    return edit;
}

CommandResult handleRelink(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "relink"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault || *vault == 0) return invalid("mirror relink: the vault is its number (vh vault list)");
    const auto vaultId = static_cast<uint32_t>(*vault);
    const auto with = optVal(call, "with");
    const auto keep = optVal(call, "keep");
    const auto confirm = optVal(call, "confirm");
    const auto choose = optVal(call, "choose");
    const auto core = optVal(call, "core");
    const auto def = optVal(call, "default");
    const auto show = optVal(call, "show");
    const auto offsetText = optVal(call, "offset");
    const auto offset = offsetText ? parseUInt(*offsetText) : std::optional<unsigned int>(0);
    if (!offset) return invalid("mirror relink: --offset is a number");
    const auto render = [&](const nlohmann::json& r) { return json ? mirrorPretty(r) : relinkSummaryText(vaultId, r); };
    const auto listing = [&](const std::string& kind) {
        return runMirrorOp("mirror relink", [&] { return mirrors::relinkEntries(call.user, vaultId, kind, *offset, 100); },
                           [&](const nlohmann::json& p) { return json ? mirrorPretty(p) : relinkEntriesText(p); });
    };

    // The other side: a linked server asked to relink this vault.
    if (hasFlag(call, "accept") || hasFlag(call, "decline") || hasFlag(call, "approve")) {
        const auto asked = [&](const nlohmann::json& q) { return json ? mirrorPretty(q) : relinkRequestText(q); };
        if (hasFlag(call, "decline"))
            return runMirrorOp("mirror relink", [&] { return mirrors::relinkDecline(call.user, vaultId); }, asked);
        if (hasFlag(call, "accept"))
            return runMirrorOp("mirror relink", [&] { return mirrors::relinkAccept(call.user, vaultId); }, asked);
        if (!confirm || confirm->empty()) return invalid("mirror relink: type the vault's name with --confirm <name>");
        return runMirrorOp("mirror relink", [&] { return mirrors::relinkApprove(call.user, vaultId, *confirm); }, asked);
    }
    if (keep) {
        if (!with) return invalid("mirror relink: --keep needs --with <server>");
        if (!confirm || confirm->empty()) return invalid("mirror relink: type the vault's name with --confirm <name>");
        return runMirrorOp("mirror relink",
                           [&] { return mirrors::relinkApply(call.user, vaultId, *confirm, *keep, *with); }, render);
    }
    if (hasFlag(call, "discard")) {
        ::vh::mirror::relink::PlanEdit edit;
        edit.discard = true;
        return runMirrorOp("mirror relink", [&] { return mirrors::relinkPlan(call.user, vaultId, edit); }, render);
    }
    if (choose || core || def) {
        ::vh::mirror::relink::PlanEdit edit;
        if (choose) {
            std::string error;
            const auto parsed = relinkChoices(*choose, error);
            if (!parsed) return invalid("mirror relink: " + error);
            edit = *parsed;
        }
        edit.core = core;
        if (def) edit.default_choice = *def == "core" ? std::string{} : *def;
        const auto planned = runMirrorOp("mirror relink", [&] { return mirrors::relinkPlan(call.user, vaultId, edit); },
                                         render);
        if (planned.exit_code != 0 || !hasFlag(call, "apply")) return planned;
    }
    if (hasFlag(call, "apply")) {
        if (!confirm || confirm->empty()) return invalid("mirror relink: type the vault's name with --confirm <name>");
        return runMirrorOp("mirror relink", [&] { return mirrors::relinkApply(call.user, vaultId, *confirm, "", ""); },
                           render);
    }
    if (show) return listing(*show == "all" ? std::string{} : *show);
    if (hasFlag(call, "status") || !with)
        return runMirrorOp("mirror relink", [&] { return mirrors::relinkStatus(call.user, vaultId); }, render);
    auto compared = runMirrorOp("mirror relink", [&] { return mirrors::relinkCompare(call.user, vaultId, *with); }, render);
    if (compared.exit_code != 0 || !hasFlag(call, "review") || json) return compared;
    auto list = listing("");
    if (list.exit_code != 0) return list;
    compared.stdout_text += list.stdout_text;
    compared.stdout_text += "Choose with --choose <uid>=this|theirs|both, then --apply --confirm <name>.\n";
    return compared;
}

// ---- vh mirror opaque ... (#554 slices B+C, E; ops::opaque_mirrors): the offer handshake and publishing.

namespace opaque_mirrors = ::vh::ops::opaque_mirrors;

std::string utcText(const int64_t t) {
    if (t <= 0) return "-";
    const auto tt = static_cast<std::time_t>(t);
    std::tm tm{};
    gmtime_r(&tt, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", &tm);
    return buf;
}

std::string daysText(const nlohmann::json& v, const char* none) {
    return v.is_number() ? fmt::format("{} day(s)", v.get<int64_t>()) : std::string(none);
}

// How long the copy is kept once its link ends (#554, mirror/opaque/Retention.hpp), from the row's `retain`.
std::string opaqueRetainText(const opaque_mirrors::OpaqueLink& l, const nlohmann::json& r) {
    if (!r.is_object()) return {};
    std::string out;
    if (l.side == "core") {
        const auto source = r.value("ask_source", std::string("default"));
        out += fmt::format("  once its link ends: asks the holder to keep it {}{}{}\n",
                           daysText(r["ask_days"], "for no set time (no ask)"),
                           source == "copy" ? " (this copy's ask)" : source == "server" ? " (the linked server's ask)" : "",
                           r.value("told", false) || l.state != "linked" ? "" : ", not told yet");
        if (r["holder"].is_object()) {
            const auto& h = r["holder"];
            out += fmt::format("  the holder reports: {}; it keeps a closed copy {}, then {} it\n",
                               h.value("keep_removed", false) ? "it keeps copies it is asked to remove"
                                                              : "it removes a copy it is asked to remove",
                               daysText(h["days"], "until someone removes it"),
                               h.value("at_end", std::string("hold")) == "discard" ? "discards" : "holds");
        }
        if (r["discard_at"].is_number())
            out += fmt::format("  the holder discards the copy at {}\n", utcText(r["discard_at"].get<int64_t>()));
        else if (r.value("held", false))
            out += "  the holder holds the copy with no deadline\n";
        return out;
    }
    out += fmt::format("  its key owner asks to keep it {} once its link ends\n",
                       daysText(r["owner_ask_days"], "for no set time (no ask)"));
    if (r["policy"].is_object()) {
        const auto& p = r["policy"];
        const auto& src = p["sources"];
        out += fmt::format("  this server {} it if its owner asks to remove it ({}); keeps it {} once closed ({}), then "
                           "{} it ({})\n",
                           p.value("keep_removed", false) ? "keeps" : "removes",
                           src.value("keep_removed", std::string("default")),
                           daysText(p["days"], "until someone removes it"),
                           p["own_days"].is_number()
                               ? fmt::format("own {} from {}, the longer of it and the ask",
                                             daysText(p["own_days"], ""), src.value("own_days", std::string("default")))
                               : std::string("the owner's ask"),
                           p.value("at_end", std::string("hold")) == "discard" ? "discards" : "holds",
                           src.value("at_end", std::string("default")));
        if (p["discard_at"].is_number())
            out += fmt::format("  closed: the retention sweeper discards it at {}\n",
                               utcText(p["discard_at"].get<int64_t>()));
        else if (p.value("held", false))
            out += "  closed: held with no deadline (a claim, vh vault recover --from-held, or vh mirror opaque remove "
                   "ends it)\n";
    }
    return out;
}

std::string opaqueLinkText(const opaque_mirrors::OpaqueLink& l) {
    const auto j = opaque_mirrors::toJson(l);
    const auto peer = j["peer"].is_object() ? fmt::format("'{}' (node {})", j["peer"].value("name", std::string("?")),
                                                          j["peer"].value("node_id", std::string("?")))
                                            : fmt::format("{}", l.peer_id);
    std::string out = fmt::format("link {}  \"{}\"  {} {}  {}{}\n", l.id, l.display_name,
                                  l.side == "core" ? "offered to" : "offered by", peer, l.state,
                                  l.reason ? " (" + *l.reason + ")" : std::string());
    out += fmt::format("  vault {} uid {}, {} when offered, keep {} manifest generation(s){}\n",
                       l.vault_id ? std::to_string(*l.vault_id) : std::string("-"), j.value("vault_uid", std::string()),
                       units::sizeText(l.size_bytes), l.retention, l.retention_override ? " (this offer's)" : "");
    out += fmt::format("  key owner: node {}, key fingerprint {}\n", l.owner_node_id, l.owner_key_fingerprint);
    if (l.state == "pending")
        out += fmt::format("  it would hold ciphertext, sizes, hashes, the display name and the key owner's node id and "
                           "key fingerprint, and no usable keys, names or paths. vh mirror opaque accept {} | "
                           "decline {}\n",
                           l.id, l.id);
    else if (l.state == "offered")
        out += "  waiting for a super admin there" + std::string(l.notify ? " (not told yet)" : "") + "\n";
    else if (l.state == "linked" && l.side == "host")
        out += fmt::format("  linked: this server holds the copy as ciphertext only (vh vault opaque info {}; vh mirror "
                           "opaque remove {} deletes it)\n",
                           l.vault_id.value_or(0), l.id);
    else if (l.state == "ending")
        out += fmt::format("  ending ({}): nothing is published to it; the linked server is told{}\n",
                           l.remove_copy.value_or(false) ? "the copy is to be removed there" : "the copy is to be kept "
                                                                                                 "there",
                           l.notify ? " when it is reachable" : "");
    else if (l.state == "ended" && l.side == "core") {
        if (l.reason && *l.reason == "host_removed")
            out += "  ended: the linked server's operator removed the copy; nothing is published to it. Offer the vault "
                   "again for a new copy\n";
        else if (l.reason && (*l.reason == "unlinked" || *l.reason == "unlinked_before_told"))
            out += "  ended: the servers were unlinked; the copy there stays until its operator removes it\n";
        else
            out += fmt::format("  ended; the copy there: {}\n", l.copy_outcome.value_or("unknown"));
    } else if (l.state == "ended" && l.side == "host")
        out += fmt::format("  ended: the copy is kept here, closed (nothing reads or writes it); vh vault opaque dump {} "
                           "saves it, vh vault recover --from-held {} --kit <kit> claims it as a vault here, vh mirror "
                           "opaque remove {} deletes it\n",
                           l.vault_id.value_or(0), l.vault_id.value_or(0), l.id);
    else if (l.state == "removed" && l.reason && *l.reason == "claimed")
        out += "  claimed: the copy was restored here as a vault with its recovery material; it is no longer held as "
               "an opaque copy\n";
    else if (l.state == "removed" && l.reason && *l.reason == "rebound")
        out += "  re-bound: the linked server that claimed the copy keeps it as its own opaque copy, under a new link "
               "(still held here)\n";
    else if (l.state == "removed")
        out += "  removed: the copy is deleted here\n";
    else if (l.state == "linked" && j["publish"].is_object()) {
        const auto& p = j["publish"];
        const auto num = [](const nlohmann::json& v) { return v.is_number() ? std::to_string(v.get<uint64_t>()) : "-"; };
        const auto state = p.value("state", std::string("never"));
        out += fmt::format("  publish: {}{}", state == "never" ? std::string("never published") : state,
                           p["reason"].is_string() ? " (" + p["reason"].get<std::string>() + ")" : std::string());
        if (p["detail"].is_string() && state != "current") out += ": " + p["detail"].get<std::string>();
        out += "\n";
        // The publisher service's schedule (#554 slice E2): when it tries again, or that it waits on a person.
        if (p["next_attempt_at"].is_number())
            out += fmt::format("  next attempt at {} ({} failed attempt(s) in a row{})\n",
                               p["next_attempt_at"].get<int64_t>(), num(p["attempts"]),
                               p["behind_since"].is_number()
                                   ? fmt::format(", not current since {}", p["behind_since"].get<int64_t>())
                                   : std::string());
        else if (state == "failed") {
            out += fmt::format("  not retried on its own: vh mirror opaque sync {} tries again once the cause is fixed\n",
                               l.id);
            const auto reason = p.value("reason", nlohmann::json(nullptr));
            if (reason.is_string() && (reason == "host_chain_rolled_back" || reason == "host_chain_diverged" ||
                                       reason == "host_copy_missing"))
                out += fmt::format("  to replace the copy: vh mirror opaque end {} --remove-copy, then offer the vault "
                                   "again\n",
                                   l.id);
        }
        out += fmt::format("  generation {} of {} sent{}; {} object(s), {} byte(s) sent; copy holds {} object(s), {} "
                           "byte(s); keeps {} generation(s)\n",
                           num(p["generation"]), num(p["chain_generation"]),
                           p["published_at"].is_number() ? fmt::format(" (last at {})", p["published_at"].get<int64_t>())
                                                         : std::string(),
                           num(p["objects_sent"]), num(p["bytes_sent"]), num(p["objects_held"]), num(p["bytes_held"]),
                           num(p["retention"]));
        out += "  version and snapshot history are not included: the copy holds the vault's current files only\n";
        if (p["incomplete_through"].is_number()) {
            const auto through = p["incomplete_through"].get<uint64_t>();
            if (p["generation"].is_number() && p["generation"].get<uint64_t>() <= through)
                out += fmt::format("  the copy's generations up to {} may lack content this server did not send it: "
                                   "none it holds is restorable in full until the next sync completes its newest\n",
                                   through);
            else
                out += fmt::format("  the copy's generations up to {} lack content this server no longer had when "
                                   "they were sent: only generation {} and later are restorable in full from it\n",
                                   through, through + 1);
        }
    }
    if (l.side == "core" && l.purge_copy)
        out += fmt::format("  the vault is being deleted: its purge {} this copy\n",
                           *l.purge_copy == "remove" ? "removes" : "keeps");
    if (l.state != "removed" && l.state != "declined" && l.state != "cancelled" && l.state != "expired" &&
        l.state != "failed" && !(l.side == "core" && l.state == "ended" && l.copy_outcome != std::optional<std::string>("kept")))
        out += opaqueRetainText(l, j["retain"]);
    if (l.last_error) out += "  last error: " + *l.last_error + "\n";
    return out;
}

// A linked server's retention settings here (vh mirror opaque retain-default).
std::string opaqueRetainDefaultText(const nlohmann::json& j) {
    const auto& peer = j["peer"];
    std::string out = fmt::format("Opaque copy retention for linked server '{}' (node {}):\n",
                                  peer.value("name", std::string("?")), peer.value("node_id", std::string("?")));
    out += fmt::format("  this server asks it to keep this server's copies {} once their link ends\n",
                       daysText(j["ask_days"], "for no set time (no ask)"));
    out += fmt::format("  copies held here for it: {} a copy it asks to remove; own retention {}; when the retention "
                       "ends, {} the copy\n",
                       j.value("keep_removed", false) ? "keep" : "remove",
                       daysText(j["own_days"], "none (its ask decides)"),
                       j.value("at_end", std::string("hold")) == "discard" ? "discard" : "hold");
    return out;
}

// The --ask, --keep-removed, --days and --at-end options of retain and retain-default (ops::Invalid for a bad value).
vh::mirror::opaque::retention::Change retainChange(const CommandCall& call) {
    namespace rt = vh::mirror::opaque::retention;
    rt::Change c;
    if (const auto v = optVal(call, "ask")) c.ask = rt::daysFrom(*v, "--ask", false);
    if (const auto v = optVal(call, "keep-removed")) c.keep_removed = rt::keepFrom(*v);
    if (const auto v = optVal(call, "days")) c.own_days = rt::daysFrom(*v, "--days", true);
    if (const auto v = optVal(call, "at-end")) c.at_end = rt::atEndFrom(*v);
    return c;
}

std::string opaqueLinksJson(const std::string& key, const std::vector<opaque_mirrors::OpaqueLink>& list) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& l : list) arr.push_back(opaque_mirrors::toJson(l));
    return mirrorPretty({{key, std::move(arr)}});
}

std::string opaqueLinksText(const std::vector<opaque_mirrors::OpaqueLink>& list, const std::string& none) {
    if (list.empty()) return none;
    std::string out;
    for (const auto& l : list) out += opaqueLinkText(l);
    return out;
}

CommandResult handleOpaque(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    const auto is = [&](const char* name) { return isCommandMatch({"mirror", "opaque", name}, sub); };
    const auto json = hasFlag(subcall, "json");
    const auto single = [&](const char* name, auto&& op, auto&& sentence) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", name}));
        return runMirrorOp(std::string("mirror opaque ") + name, op, [&](const opaque_mirrors::OpaqueLink& l) {
            return json ? mirrorPretty({{"link", opaque_mirrors::toJson(l)}}) : sentence(l);
        });
    };
    if (is("offer")) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", "offer"}));
        const auto vault = parseUInt(subcall.positionals.at(0));
        if (!vault || *vault == 0) return invalid("mirror opaque offer: the vault is its number (vh vault list)");
        const auto to = optVal(subcall, "to");
        if (!to) return invalid("mirror opaque offer: --to <linked server> is required");
        std::optional<uint32_t> retention;
        if (const auto r = optVal(subcall, "retention")) {
            const auto n = parseUInt(*r);
            if (!n || *n < 1 || *n > 1000) return invalid("mirror opaque offer: --retention is 1 to 1000");
            retention = static_cast<uint32_t>(*n);
        }
        return single("offer",
                      [&] {
                          return opaque_mirrors::offer(subcall.user, {.vault_id = static_cast<uint32_t>(*vault),
                                                                      .peer = *to, .retention = retention});
                      },
                      [&](const opaque_mirrors::OpaqueLink& l) {
                          return fmt::format("Offered vault {} to linked server {} as an opaque copy (link {}, keep {} "
                                             "manifest generation(s)). A super admin there accepts or declines it "
                                             "(vh mirror opaque info {}); once accepted, this server publishes to it "
                                             "(at once, then after every change; vh mirror opaque sync {} for now).\n",
                                             *vault, l.peer_id, l.id, l.retention, *vault, l.id);
                      });
    }
    if (is("cancel"))
        return single("cancel", [&] { return opaque_mirrors::cancel(subcall.user, subcall.positionals.at(0)); },
                      [](const opaque_mirrors::OpaqueLink& l) {
                          return fmt::format("Cancelled opaque copy offer {}; the linked server is told (when it is "
                                             "reachable) and removes it there.\n", l.id);
                      });
    if (is("end")) {
        const bool removeCopy = hasFlag(subcall, "remove-copy"), keepCopy = hasFlag(subcall, "keep-copy");
        if (removeCopy == keepCopy)
            return invalid("mirror opaque end: say what happens to the copy on the server that holds it: exactly one of "
                           "--remove-copy or --keep-copy");
        return single("end", [&] { return opaque_mirrors::end(subcall.user, subcall.positionals.at(0), removeCopy); },
                      [](const opaque_mirrors::OpaqueLink& l) {
                          if (l.state == "ending")
                              return fmt::format("Ended opaque copy {}: nothing is published to it any more. The linked "
                                                 "server is told when it is reachable, and then {} the copy.\n",
                                                 l.id, l.remove_copy.value_or(false) ? "removes" : "keeps (closed)");
                          return fmt::format("Opaque copy {} is {} already{}.\n", l.id, l.state,
                                             l.copy_outcome ? "; the copy there: " + *l.copy_outcome : std::string());
                      });
    }
    if (is("remove"))
        return single("remove", [&] { return opaque_mirrors::remove(subcall.user, subcall.positionals.at(0)); },
                      [](const opaque_mirrors::OpaqueLink& l) {
                          return fmt::format("Removed opaque copy {}: its ciphertext is deleted here{}.\n", l.id,
                                             l.notify ? "; its key owner is told" : "");
                      });
    if (is("accept"))
        return single("accept", [&] { return opaque_mirrors::accept(subcall.user, subcall.positionals.at(0)); },
                      [](const opaque_mirrors::OpaqueLink& l) {
                          return fmt::format("Accepted: opaque vault {} holds linked server node {}'s vault as "
                                             "ciphertext only (vh vault opaque info {}); its key owner publishes to it.\n",
                                             l.vault_id.value_or(0), l.owner_node_id, l.vault_id.value_or(0));
                      });
    if (is("decline"))
        return single("decline", [&] { return opaque_mirrors::decline(subcall.user, subcall.positionals.at(0)); },
                      [](const opaque_mirrors::OpaqueLink& l) {
                          return fmt::format("Declined opaque copy offer {}; the linked server is told.\n", l.id);
                      });
    if (is("info")) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", "info"}));
        const auto vault = parseUInt(subcall.positionals.at(0));
        if (!vault || *vault == 0) return invalid("mirror opaque info: the vault is its number (vh vault list)");
        return runMirrorOp("mirror opaque info",
                           [&] { return opaque_mirrors::status(subcall.user, static_cast<uint32_t>(*vault)); },
                           [&](const std::vector<opaque_mirrors::OpaqueLink>& list) {
                               return json ? opaqueLinksJson("links", list)
                                           : opaqueLinksText(list, "Vault " + std::to_string(*vault) +
                                                                       " has no opaque copies.\n");
                           });
    }
    if (is("sync"))
        return single("sync", [&] { return opaque_mirrors::sync(subcall.user, subcall.positionals.at(0)); },
                      [](const opaque_mirrors::OpaqueLink& l) { return opaqueLinkText(l); });
    if (is("list")) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", "list"}));
        return runMirrorOp("mirror opaque list", [&] { return opaque_mirrors::list(subcall.user); },
                           [&](const std::vector<opaque_mirrors::OpaqueLink>& list) {
                               return json ? opaqueLinksJson("links", list)
                                           : opaqueLinksText(list, "No opaque copy offers or links here.\n");
                           });
    }
    if (is("pending")) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", "pending"}));
        return runMirrorOp("mirror opaque pending", [&] { return opaque_mirrors::pending(subcall.user); },
                           [&](const std::vector<opaque_mirrors::OpaqueLink>& list) {
                               return json ? opaqueLinksJson("offers", list)
                                           : opaqueLinksText(list, "No opaque copy offers wait here.\n");
                           });
    }
    if (is("retain")) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", "retain"}));
        const auto ref = subcall.positionals.at(0);
        return runMirrorOp(
            "mirror opaque retain",
            [&] {
                const auto change = retainChange(subcall);
                if (change.empty()) {
                    // Showing it: the row as the list shows it (the same people).
                    for (const auto& l : opaque_mirrors::list(subcall.user))
                        if (std::to_string(l.id) == ref || l.link_uid == ref) return l;
                    throw ::vh::ops::NotFound("no opaque copy offer or link '" + ref + "' (vh mirror opaque list)");
                }
                return opaque_mirrors::retain(subcall.user, ref, change);
            },
            [&](const opaque_mirrors::OpaqueLink& l) {
                return json ? mirrorPretty({{"link", opaque_mirrors::toJson(l)}}) : opaqueLinkText(l);
            });
    }
    if (is("retain-default")) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", "retain-default"}));
        const auto server = subcall.positionals.at(0);
        return runMirrorOp(
            "mirror opaque retain-default",
            [&] {
                const auto change = retainChange(subcall);
                return change.empty() ? opaque_mirrors::retainDefault(subcall.user, server)
                                      : opaque_mirrors::setRetainDefault(subcall.user, server, change);
            },
            [&](const ::vh::db::query::mirror::OpaquePeerRetention& settings) {
                const auto j = opaque_mirrors::toJson(settings, ::vh::ops::peers::resolveRef(server));
                return json ? mirrorPretty({{"settings", j}}) : opaqueRetainDefaultText(j);
            });
    }
    if (is("orphans")) {
        validatePositionals(subcall, resolveUsage({"mirror", "opaque", "orphans"}));
        const auto server = subcall.positionals.at(0);
        return runMirrorOp(
            "mirror opaque orphans", [&] { return opaque_mirrors::orphans(subcall.user, server); },
            [&](const std::vector<vh::mirror::opaque::orphans::Orphan>& list) {
                if (json) {
                    nlohmann::json out = nlohmann::json::array();
                    for (const auto& o : list) out.push_back(vh::mirror::opaque::orphans::toJson(o));
                    return mirrorPretty({{"orphans", std::move(out)}});
                }
                if (list.empty()) return "Linked server " + server + " shows no orphaned opaque copies.\n";
                std::string text = "Orphaned opaque copies on linked server " + server + ":\n";
                for (const auto& o : list) {
                    text += fmt::format("  copy {}  \"{}\"  {}, {} object(s), {} manifest generation(s), former key "
                                        "owner {}; {}\n",
                                        o.copy, o.display_name, units::sizeText(o.size_bytes), o.objects, o.generations, o.owner_node_id,
                                        o.kit_claimable
                                            ? fmt::format("claim it over the link: vh vault recover --from-orphan {}:{} "
                                                          "--kit <file> (or --export <file>)",
                                                          server, o.copy)
                                        : o.claimable ? fmt::format("claim it over the link: vh vault recover "
                                                                  "--from-orphan {}:{} --export <file> (it holds no "
                                                                  "claim envelope, so a kit alone can't)",
                                                                  server, o.copy)
                                                    : std::string("published before claim verifiers: a super admin "
                                                                  "there claims it in place or dumps it"));
                    text += o.discard_at ? fmt::format("    that server discards it at {} (its retention ends)\n",
                                                       utcText(static_cast<int64_t>(*o.discard_at)))
                                         : std::string("    held there with no deadline\n");
                }
                return text;
            });
    }
    return invalid(call.constructFullArgs(), "Unknown mirror opaque subcommand: '" + std::string(sub) + "'");
}

// A linked server's keyed mirror retention settings here (vh mirror retain-default).
std::string keyedRetainDefaultText(const nlohmann::json& j) {
    const auto& peer = j["peer"];
    std::string out = fmt::format("Mirror retention for linked server '{}' (node {}):\n",
                                  peer.value("name", std::string("?")), peer.value("node_id", std::string("?")));
    out += fmt::format("  this server asks it to keep this server's mirrors {} once orphaned\n",
                       keyedDays(j["ask_days"], "for no set time (no ask)"));
    out += fmt::format("  mirrors held here for it: {} a mirror it asks to remove; own retention {}; when the retention "
                       "ends, {} the orphaned copy\n",
                       j.value("keep_removed", false) ? "keep" : "remove",
                       keyedDays(j["own_days"], "none (its ask decides)"),
                       j.value("at_end", std::string("hold")) == "discard" ? "remove" : "hold");
    return out;
}

CommandResult handleRetain(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "retain"}));
    const auto json = hasFlag(call, "json");
    const auto vault = parseUInt(call.positionals.at(0));
    if (!vault) return invalid("mirror retain: the vault is its number (vh vault list)");
    const auto vaultId = static_cast<uint32_t>(*vault);
    return runMirrorOp(
        "mirror retain",
        [&] {
            const auto change = retainChange(call);
            return change.empty() ? mirrors::get(call.user, vaultId) : mirrors::retain(call.user, vaultId, change);
        },
        [&](const mirrors::Mirrored& m) {
            if (json) return mirrorPretty({{"vault", mirrors::toJson(m)}});
            const auto text = keyedRetainText(mirrors::toJson(m).value("retain", nlohmann::json(nullptr)));
            return fmt::format("vault {} \"{}\": {}\n", m.vault_id, m.vault_name, m.role) +
                   (text.empty() ? std::string("  not mirrored here: nothing to keep\n") : text);
        });
}

CommandResult handleRetainDefault(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"mirror", "retain-default"}));
    const auto json = hasFlag(call, "json");
    const auto& server = call.positionals.at(0);
    return runMirrorOp(
        "mirror retain-default",
        [&] {
            const auto change = retainChange(call);
            return change.empty() ? mirrors::retainDefault(call.user, server)
                                  : mirrors::setRetainDefault(call.user, server, change);
        },
        [&](const ::vh::db::query::mirror::MirrorPeerRetention& settings) {
            const auto j = mirrors::toJson(settings, ::vh::ops::peers::resolveRef(server));
            return json ? mirrorPretty({{"settings", j}}) : keyedRetainDefaultText(j);
        });
}

CommandResult handleMirror(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    const auto is = [&](const char* name) { return isCommandMatch({"mirror", name}, sub); };
    if (is("add")) return handleAdd(subcall);
    if (is("pending")) return handlePending(subcall);
    if (is("accept")) return handleDecision(subcall, true);
    if (is("decline")) return handleDecision(subcall, false);
    if (is("cancel")) return handleCancel(subcall);
    if (is("list")) return handleList(subcall);
    if (is("info")) return handleInfo(subcall);
    if (is("accept-all")) return handleAcceptAll(subcall);
    if (is("mirror-all")) return handleMirrorAll(subcall);
    if (is("keep-removed")) return handleKeep(subcall);
    if (is("retain")) return handleRetain(subcall);
    if (is("retain-default")) return handleRetainDefault(subcall);
    if (is("held")) return handleHeld(subcall);
    if (is("save")) return handleHeldGet(subcall);
    if (is("discard")) return handleHeldDecision(subcall, false);
    if (is("retry")) return handleHeldDecision(subcall, true);
    if (is("detach")) return handleDetach(subcall);
    if (is("versions")) return handleVersions(subcall);
    if (is("resync")) return handleResync(subcall);
    if (is("switch")) return handleSwitch(subcall);
    if (is("takeover")) return handleTakeover(subcall);
    if (is("relink")) return handleRelink(subcall);
    if (is("opaque")) return handleOpaque(subcall);
    return invalid(call.constructFullArgs(), "Unknown mirror subcommand: '" + std::string(sub) + "'");
}

}
}

void registerMirrorCommands(const std::shared_ptr<Router>& r) {
    r->registerCommand(runtime::Deps::get().shellUsageManager->resolve("mirror"), mirror_cli::handleMirror);
}

}
