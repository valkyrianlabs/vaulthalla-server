#include "protocols/shell/commands/all.hpp"

#include "config/Registry.hpp"
#include "db/encoding/timestamp.hpp"
#include "device/Crypto.hpp"
#include "ops/Error.hpp"
#include "ops/PeerPolicy.hpp"
#include "ops/Peers.hpp"
#include "ops/ProxyMirror.hpp"
#include "peer/Links.hpp"
#include "peer/Peer.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "rbac/role/Vault.hpp"
#include "runtime/Deps.hpp"
#include "units/Size.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <ctime>
#include <set>
#include <thread>

// `vh peer ...` (design/peers/link.md): parsing and rendering only. Who may, and what changes, is ops::peers.
namespace vh::protocols::shell::commands {

// Named, not anonymous: the unity build joins this file with the other command files of this namespace.
namespace peer_cli {
namespace {

namespace peers = ::vh::ops::peers;
using vh::peer::Record;

std::string clock(const std::time_t t) {
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[32]{};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &tm);
    return buf;
}

std::string pretty(const nlohmann::json& j) {
    auto out = j.dump(4);
    out.push_back('\n');
    return out;
}

std::string codes(const std::array<std::string, 3>& choices) {
    return fmt::format("[1] {}   [2] {}   [3] {}", vh::device::crypto::displayCode(choices[0]),
                       vh::device::crypto::displayCode(choices[1]), vh::device::crypto::displayCode(choices[2]));
}

std::string trustLabel(const std::string& trust) {
    if (trust == "api") return "API only - low trust (read-only prices)";
    return trust == "upgrade" ? "Upgrade to full trust" : "Full trust";
}

std::string describeRequest(const vh::peer::PendingLink& r) {
    return fmt::format("Link request {} from server \"{}\" (node {}, Vaulthalla {}) at {}\n  key {}\n", r.request_id,
                       r.name, r.node_id, r.product_version.empty() ? "?" : r.product_version, r.source_ip,
                       r.spki_sha256) + "  " + trustLabel(r.trust) + "\n";
}

std::string healthText(const vh::peer::Health& h) {
    if (h.connected)
        return fmt::format("connected since {} ({} dialled{}{}{})", clock(h.since.value_or(0)),
                           h.dialed_by == "peer" ? "it" : "this server", h.rtt_ms ? fmt::format(", {} ms", *h.rtt_ms) : "",
                           h.tls_group ? ", key exchange " + *h.tls_group : std::string(),
                           h.protocol_compatible == false ? ", other protocol: upgrade one of them" : "");
    std::string out = "not connected";
    if (h.last_error) out += ": " + *h.last_error;
    if (h.next_attempt_at) out += " (next try " + clock(*h.next_attempt_at) + ")";
    return out;
}

nlohmann::json linkedJson(const peers::Linked& l) {
    nlohmann::json j = l.record;
    j["health"] = vh::peer::toJson(l.health);
    return j;
}

nlohmann::json pendingJson(const peers::PendingLinks& list) {
    nlohmann::json requests = nlohmann::json::array();
    for (const auto& r : list.requests)
        requests.push_back({{"request_id", r.request_id}, {"node_id", r.node_id}, {"name", r.name},
                            {"product_version", r.product_version}, {"spki_sha256", r.spki_sha256},
                            {"trust", r.trust}, {"source_ip", r.source_ip}, {"code_choices", r.code_choices},
                            {"created_at", static_cast<int64_t>(r.created_at)},
                            {"expires_at", static_cast<int64_t>(r.expires_at)}});
    return {{"window", list.window ? nlohmann::json{{"expires_at", static_cast<int64_t>(list.window->expires_at)}}
                                   : nlohmann::json(nullptr)},
            {"requests", std::move(requests)}};
}

struct Choice {
    enum class Kind { Approve, Deny, Skip } kind = Kind::Skip;
    std::string code{};
};

Choice askForCode(SocketIO& io, const vh::peer::PendingLink& r) {
    const auto answer = io.prompt(fmt::format("Which code does the other server show?  {}\n(1-3 or the code; d = deny, "
                                              "Enter = skip):",
                                              codes(r.code_choices)),
                                  "");
    std::string trimmed;
    for (const char c : answer)
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') trimmed.push_back(c);
    if (trimmed.empty() || trimmed == "s" || trimmed == "S") return {};
    if (trimmed == "d" || trimmed == "D") return {.kind = Choice::Kind::Deny};
    if (trimmed == "1" || trimmed == "2" || trimmed == "3")
        return {.kind = Choice::Kind::Approve, .code = r.code_choices[static_cast<std::size_t>(trimmed[0] - '1')]};
    return {.kind = Choice::Kind::Approve, .code = trimmed};
}

std::string windowText(const peers::OpenWindow& w) {
    std::string out = fmt::format("Window for linking a server open until {}.\nThis server: \"{}\", node {}\n  key {}\n",
                                  clock(w.window.expires_at), w.name, w.node_id, w.spki_sha256);
    if (w.endpoints.candidates.empty()) out += "  (the device listener advertises no address yet)\n";
    for (const auto& c : w.endpoints.candidates)
        out += fmt::format("  reachable at {}:{} ({})\n",
                           c.host.find(':') != std::string::npos ? "[" + c.host + "]" : c.host, c.port,
                           protocols::device::endpoints::to_string(c.kind));
    out += "On the other server run `vh peer link <address>`, then pick the code it shows here.\n";
    return out;
}

nlohmann::json windowJson(const peers::OpenWindow& w) {
    nlohmann::json candidates = nlohmann::json::array();
    for (const auto& c : w.endpoints.candidates)
        candidates.push_back({{"host", c.host}, {"port", c.port},
                              {"kind", std::string(protocols::device::endpoints::to_string(c.kind))}});
    return {{"window", {{"opened_at", static_cast<int64_t>(w.window.opened_at)},
                        {"expires_at", static_cast<int64_t>(w.window.expires_at)}}},
            {"node_id", w.node_id}, {"name", w.name}, {"spki_sha256", w.spki_sha256},
            {"port", w.endpoints.port}, {"listening", w.endpoints.listening}, {"candidates", std::move(candidates)}};
}

// Interactive `vh peer pair`: wait for requests and settle each by number matching; ends on the first link, when the
// window closes, or when the client hangs up.
CommandResult waitAndApprove(const CommandCall& call) {
    auto& io = *call.io;
    std::set<std::string> seen;
    io.print("Waiting for the other server... (Ctrl-C to stop)\n");
    for (;;) {
        if (!io.peerConnected()) {
            try {
                (void)peers::closeWindow(call.user);
            } catch (const ops::Error&) {
            }
            return invalid("peer pair: stopped");
        }
        peers::PendingLinks list;
        try {
            list = peers::pending(call.user);
        } catch (const ops::Error& e) {
            return invalid(std::string("peer pair: ") + e.what());
        }
        if (!list.window) return invalid("peer pair: the window closed (it lasts 10 minutes); run `vh peer pair` again");
        for (const auto& r : list.requests) {
            if (!seen.insert(r.request_id).second) continue;
            io.print(describeRequest(r));
            const auto choice = askForCode(io, r);
            try {
                if (choice.kind == Choice::Kind::Deny) {
                    peers::deny(call.user, r.request_id);
                    io.print("Denied.\n");
                } else if (choice.kind == Choice::Kind::Approve) {
                    const auto row = peers::approve(call.user, r.request_id, choice.code, std::nullopt, r.trust);
                    return ok(fmt::format("Linked: \"{}\" (node {}, peer {}).\n", row.name, row.node_id, row.id));
                } else {
                    io.print("Skipped; approve it later with `vh peer approve " + r.request_id + "`.\n");
                }
            } catch (const ops::Error& e) {
                io.print(std::string("Not linked: ") + e.what() + "\n");
            }
        }
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

CommandResult handlePair(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "pair"}));
    const bool json = hasFlag(call, "json");
    if (hasFlag(call, "close"))
        return runOp("peer pair", [&] { return peers::closeWindow(call.user); }, [&](const bool closed) {
            if (json) return pretty({{"closed", closed}});
            return std::string(closed ? "Window closed; its requests expired.\n" : "No window of yours was open.\n");
        });
    peers::OpenWindow opened;
    try {
        opened = peers::openWindow(call.user);
    } catch (const ops::Error& e) {
        return invalid(std::string("peer pair: ") + e.what());
    }
    if (json) return ok(pretty(windowJson(opened)));
    if (!call.io) return ok(windowText(opened) + "Approve it with `vh peer pending`, then `vh peer approve <request> --code <code>`.\n");
    call.io->print(windowText(opened));
    return waitAndApprove(call);
}

CommandResult handlePending(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "pending"}));
    const bool json = hasFlag(call, "json");
    return runOp("peer pending", [&] { return peers::pending(call.user); }, [&](const peers::PendingLinks& list) {
        if (json) return pretty(pendingJson(list));
        if (!list.window) return std::string("No window of yours is open (`vh peer pair` opens one).\n");
        std::string out = fmt::format("Window open until {}.\n", clock(list.window->expires_at));
        if (list.requests.empty()) return out + "No server has asked to link yet.\n";
        for (const auto& r : list.requests) out += describeRequest(r) + "  codes " + codes(r.code_choices) + "\n";
        return out;
    });
}

CommandResult handleApprove(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "approve"}));
    const auto& requestId = call.positionals.at(0);
    const auto fingerprint = optVal(call, "fingerprint");
    auto trust = optVal(call, "trust");
    auto code = optVal(call, "code");
    if (!code) {
        if (!call.io) return invalid("peer approve: --code is required when not interactive");
        peers::PendingLinks list;
        try {
            list = peers::pending(call.user);
        } catch (const ops::Error& e) {
            return invalid(std::string("peer approve: ") + e.what());
        }
        const auto it = std::ranges::find(list.requests, requestId, &vh::peer::PendingLink::request_id);
        if (it == list.requests.end())
            return invalid("peer approve: no pending link request '" + requestId + "' (it may have expired)");
        call.io->print(describeRequest(*it));
        const auto choice = askForCode(*call.io, *it);
        if (choice.kind == Choice::Kind::Skip) return invalid("peer approve: nothing approved");
        if (choice.kind == Choice::Kind::Deny)
            return runOp("peer approve", [&] { peers::deny(call.user, requestId); }, [] { return std::string("Denied.\n"); });
        if (!trust) trust = it->trust;
        code = choice.code;
    }
    return runOp("peer approve", [&] { return peers::approve(call.user, requestId, *code, fingerprint, trust.value_or("full")); },
                 [](const Record& r) { return fmt::format("Linked: \"{}\" (node {}, peer {}).\n", r.name, r.node_id, r.id); });
}

CommandResult handleDeny(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "deny"}));
    return runOp("peer deny", [&] { peers::deny(call.user, call.positionals.at(0)); },
                 [] { return std::string("Denied.\n"); });
}

std::string attemptText(const vh::peer::LinkAttempt& a) {
    std::string out;
    if (a.peer_card)
        out += fmt::format("Server \"{}\" (node {}, Vaulthalla {}) at {}\n  key {}\n", a.peer_card->name,
                           a.peer_card->node_id, a.peer_card->product_version, a.address, a.peer_spki_sha256);
    out += trustLabel(a.trust) + "\n";
    if (a.code) out += fmt::format("Code: {}  (pick it on the other server)\n", vh::device::crypto::displayCode(*a.code));
    return out;
}

CommandResult handleLink(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "link"}));
    const bool json = hasFlag(call, "json");
    const auto port = config::Registry::get().device_server.port;
    const auto endpoint = vh::peer::parseAddress(call.positionals.at(0), port == 0 ? 36972 : port);
    const auto trust = optVal(call, "trust").value_or("full");
    if (trust != "upgrade" && !endpoint) return invalid("peer link: '" + call.positionals.at(0) + "' is not host, host:port or [v6]:port");
    const auto fingerprint = optVal(call, "fingerprint");
    vh::peer::LinkAttempt a;
    try {
        if (trust == "upgrade") {
            const auto row = peers::get(call.user, call.positionals.at(0)).record;
            if (fingerprint && *fingerprint != row.spki_sha256) return invalid("peer link: pin mismatch");
            a = peers::linkStart(call.user, row.endpoints, row.spki_sha256, trust);
        } else {
            a = peers::linkStart(call.user, {*endpoint}, fingerprint, trust);
        }
        // Until there is a code to show (or it failed): a few seconds at most.
        for (int i = 0; i < 300 && !a.code && !a.finished(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            a = peers::linkStatus(call.user, a.id);
        }
    } catch (const ops::Error& e) {
        return invalid(std::string("peer link: ") + e.what());
    }
    if (a.finished() && a.state != "linked")
        return invalid(fmt::format("peer link: {}{}", a.state, a.error.empty() ? "" : ": " + a.error));
    if (json || !call.io) return ok(json ? pretty(vh::peer::toJson(a)) : attemptText(a) + "Waiting for its approval (`vh peer list` shows the link once made).\n");
    call.io->print(attemptText(a) + "Waiting for the other server's approval... (Ctrl-C to cancel)\n");
    for (;;) {
        if (!call.io->peerConnected()) {
            try {
                (void)peers::linkCancel(call.user, a.id);
            } catch (const ops::Error&) {
            }
            return invalid("peer link: cancelled");
        }
        std::this_thread::sleep_for(std::chrono::seconds(1));
        try {
            a = peers::linkStatus(call.user, a.id);
        } catch (const ops::Error& e) {
            return invalid(std::string("peer link: ") + e.what());
        }
        if (!a.finished()) continue;
        if (a.state == "linked")
            return ok(fmt::format("Linked: \"{}\" (node {}, peer {}).\n", a.peer_card ? a.peer_card->name : "?",
                                  a.peer_card ? a.peer_card->node_id : "?", a.peer_id.value_or(0)));
        return invalid(fmt::format("peer link: {}{}", a.state, a.error.empty() ? "" : ": " + a.error));
    }
}

CommandResult handleList(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "list"}));
    const bool json = hasFlag(call, "json");
    const bool all = hasFlag(call, "all");
    return runOp("peer list", [&] { return peers::list(call.user, all); }, [&](const std::vector<peers::Linked>& list) {
        if (json) {
            nlohmann::json out = nlohmann::json::array();
            for (const auto& l : list) out.push_back(linkedJson(l));
            return pretty({{"peers", std::move(out)}});
        }
        if (list.empty()) return std::string("No linked servers.\n");
        Table table({{.header = "#", .align = Align::Right}, {.header = "Name"}, {.header = "Node"}, {.header = "Key"},
                     {.header = "Version"}, {.header = "Trust"}, {.header = "Link"}});
        for (const auto& l : list)
            table.add_row({std::to_string(l.record.id), l.record.name, l.record.node_id, l.record.shortId(),
                           l.record.product_version, l.record.api_only ? "API only - low trust" : "Full trust",
                           l.record.revoked() ? "unlinked " + clock(*l.record.revoked_at) : healthText(l.health)});
        auto out = table.render();
        for (const auto& l : list)
            for (const auto& address : l.health.introductions)
                out += fmt::format("\nThis server trusts {}, which links to {}. Join the two circles to reduce scraping? "
                                   "Verify the address and compare codes with the operator. Run vh peer link {} --trust api\n",
                                   l.record.name, address, address);
        return out;
    });
}

std::string proxyText(const vh::peer::ProxyMirror& p) {
    const auto direction = [](const bool here, const std::optional<bool>& mine, const std::optional<bool>& theirs, const std::string& on) {
        if (mine.value_or(false) && theirs.value_or(false)) return on;
        if (mine.value_or(false)) return std::string(theirs ? "switched on here, off there" : "switched on here, waiting for an admin there");
        if (theirs.value_or(false) && !mine) return std::string("asked for: answer with --") + (here ? "serve" : "allow") + " on or off";
        return std::string("off");
    };
    std::string at;
    for (const auto& address : p.addresses) at += (at.empty() ? ", at " : ", ") + address;
    return fmt::format("  proxy mirror  this server hands out its links: {}\n                it hands out this server's links: {}\n{}",
                       direction(true, p.serve, p.peer_allows, "on"), direction(false, p.allow, p.peer_serves, "on" + at),
                       p.speed ? "                as fast as " + units::rateText(*p.speed) + "\n" : std::string{});
}

[[nodiscard]] std::string periodName(const std::string& period) { return period == "1w" ? "7 days" : period == "1m" ? "30 days" : "24 hours"; }

// `vh peer proxy-mirror <server> --links`
CommandResult listProxyLinks(const CommandCall& call, const std::string& ref) {
    return runOp("peer proxy-mirror", [&] {
        const auto wanted = peers::get(call.user, ref).record.node_id;
        auto all = ops::proxy_mirror::list(call.user);
        std::erase_if(all.servers, [&](const auto& server) { return server.node_id != wanted; });
        return all;
    }, [](const ops::proxy_mirror::Overview& all) {
        if (all.servers.empty()) return std::string("This server hands out no links for it. Switch it on with --serve on.\n");
        const auto& server = all.servers.front();
        const auto day = [](const std::optional<std::time_t>& time) { return time ? clock(*time) : std::string("-"); };
        Table table({{.header = "Link"}, {.header = "Kind"}, {.header = "Name"}, {.header = "Until"}, {.header = "Last used"}, {.header = "Running"},
                     {.header = periodName(all.period)}, {.header = "30 days"}, {.header = "State"}});
        for (const auto& l : server.links)
            table.add_row({l.info.id, l.info.kind, l.info.name.empty() ? "?" : l.info.name, day(l.info.expires_at), day(l.used_at), std::to_string(l.running),
                           units::sizeText(l.volume.period), units::sizeText(l.volume.month),
                           l.stopped_at ? "ended here by " + l.stopped_by : "works"});
        std::string out = fmt::format("{}: {} in {}, {} in 30 days{}\n", server.name, units::sizeText(server.volume.period), periodName(all.period),
                                      units::sizeText(server.volume.month), server.answered ? "" : ". It doesn't answer: these are the links that came by");
        if (all.quota)
            out += fmt::format("Quota for all links and gifts: {} of {} used, {} left\n", units::sizeText(all.quota->used + all.quota->reserved),
                               units::sizeText(all.quota->volume), units::sizeText(all.quota->left()));
        return out + table.render();
    });
}

CommandResult handleInfo(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "info"}));
    const bool json = hasFlag(call, "json");
    return runOp("peer info", [&] { return peers::get(call.user, call.positionals.at(0)); }, [&](const peers::Linked& l) {
        if (json) return pretty(linkedJson(l));
        const auto& r = l.record;
        std::string out = fmt::format("Linked server {}: \"{}\"\n  node        {}\n  key         {}\n", r.id, r.name, r.node_id,
                                      r.spki_sha256);
        if (r.next_spki_sha256) out += fmt::format("  next key    {} (announced)\n", *r.next_spki_sha256);
        out += fmt::format("  version     {} (peer protocol {})\n  linked      {} (pairing method {})\n",
                           r.product_version.empty() ? "?" : r.product_version, r.peer_protocol, clock(r.linked_at),
                           r.compared_by);
        out += fmt::format("  sharing     {}\n  link        {}\n", r.api_only ? "API only - low trust" : "Full trust / " + r.sharing,
                           r.revoked() ? "unlinked " + clock(*r.revoked_at) : healthText(l.health));
        out += fmt::format("  price links request={}, accept={}, relay={}, radius={}\n",
                           bool(r.price_pair_permissions & 1), bool(r.price_pair_permissions & 2),
                           bool(r.price_pair_permissions & 4), r.price_pair_radius);
        for (const auto& offer : l.health.price_offers)
            out += fmt::format("  prices      {} ({} hops, {})\n", offer.at("publisher_id").get<std::string>(),
                               offer.at("hops").get<uint32_t>(), offer.at("paired").get<bool>() ? "paired" : "discovered");
        if (r.introduction_address) out += "  introduces  " + *r.introduction_address + "\n";
        if (r.proxy.serve || r.proxy.allow || r.proxy.peer_serves || r.proxy.peer_allows) out += proxyText(r.proxy);
        for (const auto& e : r.endpoints) out += fmt::format("  endpoint    {} ({})\n", vh::peer::toString(e), e.kind);
        return out;
    });
}

CommandResult handleProxyMirror(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "proxy-mirror"}));
    vh::peer::ProxySwitches changes;
    for (const auto& [name, into] : {std::pair{"serve", &changes.serve}, std::pair{"allow", &changes.allow}})
        if (const auto value = optVal(call, name)) {
            if (*value != "on" && *value != "off") return invalid(std::string("peer proxy-mirror: --") + name + " is on or off");
            *into = *value == "on";
        }
    if (const auto value = optVal(call, "speed")) {
        const auto size = units::parseSize(*value);
        if (*value != "off" && !size) return invalid("peer proxy-mirror: --speed is a size such as 5MB, or off");
        changes.speed = *value == "off" ? 0 : size->bytes;
    }
    if (hasFlag(call, "links")) return listProxyLinks(call, call.positionals.at(0));
    const auto stop = optVal(call, "stop"), allow = optVal(call, "allow-link");
    if (stop && allow) return invalid("peer proxy-mirror: use --stop or --allow-link, not both");
    if (const auto& link = stop ? stop : allow)
        return runOp("peer proxy-mirror", [&] {
            ops::proxy_mirror::setStopped(call.user, call.positionals.at(0), *link, stop.has_value());
            return *link;
        }, [&](const std::string& id) { return stop ? "Link " + id + " is ended here.\n" : "Link " + id + " works here again.\n"; });
    return runOp("peer proxy-mirror", [&] {
        const auto& ref = call.positionals.at(0);
        return changes.serve || changes.allow || changes.speed ? peers::setProxy(call.user, ref, changes) : peers::get(call.user, ref).record;
    }, [](const Record& r) { return fmt::format("Linked server {}: \"{}\"\n{}", r.id, r.name, proxyText(r.proxy)); });
}

CommandResult handleIntroduce(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "introduce"}));
    const auto& address = call.positionals.at(1);
    const uint32_t permissions = (hasFlag(call, "request") ? 1u : 0u) | (hasFlag(call, "accept") ? 2u : 0u) |
                                 (hasFlag(call, "relay") ? 4u : 0u);
    if (address == "off" && permissions) return invalid("peer introduce: use private or a device address with grants");
    uint32_t radius = 3;
    if (const auto n = optVal(call, "radius")) {
        const auto end = n->data() + n->size();
        const auto result = std::from_chars(n->data(), end, radius);
        if (result.ec != std::errc{} || result.ptr != end || radius > config::DiscoveryConfig::kMaxHops)
            return invalid("peer introduce: --radius must be 0 to 16");
    }
    return runOp("peer introduce", [&] {
        return peers::introduce(call.user, call.positionals.at(0),
                                address == "off" || address == "private" ? "" : address, permissions, radius);
    }, [](const Record& r) {
        return fmt::format("Introduction address: {}\nPrice permissions: {}, radius: {}\n",
                           r.introduction_address.value_or("off"), r.price_pair_permissions, r.price_pair_radius);
    });
}

CommandResult handleRename(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "rename"}));
    return runOp("peer rename", [&] { return peers::rename(call.user, call.positionals.at(0), call.positionals.at(1)); },
                 [](const Record& r) { return fmt::format("Renamed: linked server {} is \"{}\".\n", r.id, r.name); });
}

CommandResult handleUnlink(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "unlink"}));
    return runOp("peer unlink", [&] { return peers::unlink(call.user, call.positionals.at(0)); },
                 [](const Record& r) {
                     return fmt::format("Unlinked: \"{}\" (node {}). Linking it again needs a new pairing.\n", r.name,
                                        r.node_id);
                 });
}

std::string policyText(const ::vh::ops::peer_policy::LinkPolicy& p) {
    std::string out = fmt::format("Linked server {} (\"{}\", node {}){}: default vault role {}\n", p.peer.id, p.peer.name,
                                  p.peer.node_id, p.peer.revoked() ? ", unlinked" : "",
                                  p.role ? "'" + p.role->name + "'" : std::string("none"));
    if (p.set_at)
        out += fmt::format("  set by {} at {}\n", p.set_by_name.empty() ? std::string("(a removed account)") : p.set_by_name,
                           clock(*p.set_at));
    out += "  It holds this role on every vault mirrored with it, unless the vault assigns it another (`vh vault role "
           "list <vault>`).\n";
    return out;
}

CommandResult handlePolicyShow(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "policy", "show"}));
    const bool json = hasFlag(call, "json");
    return runOp("peer policy show", [&] { return ::vh::ops::peer_policy::get(call.user, call.positionals.at(0)); },
                 [&](const ::vh::ops::peer_policy::LinkPolicy& p) {
                     return json ? pretty(::vh::ops::peer_policy::toJson(p)) : policyText(p);
                 });
}

CommandResult handlePolicySet(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"peer", "policy", "set"}));
    const auto& roleArg = call.positionals.at(1);
    std::optional<::vh::ops::roles::Ref> role;
    if (roleArg != "none") {
        if (const auto id = parseUInt(roleArg)) role = static_cast<unsigned int>(*id);
        else role = roleArg;
    }
    return runOp("peer policy set", [&] { return ::vh::ops::peer_policy::set(call.user, call.positionals.at(0), role); },
                 [](const ::vh::ops::peer_policy::LinkPolicy& p) { return policyText(p); });
}

CommandResult handlePolicy(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    const auto is = [&](const char* name) { return isCommandMatch({"peer", "policy", name}, sub); };
    if (is("show")) return handlePolicyShow(subcall);
    if (is("set")) return handlePolicySet(subcall);
    if (is("account-set")) {
        validatePositionals(subcall, resolveUsage({"peer", "policy", "account-set"}));
        const auto& args = subcall.positionals;
        const auto vaultId = parseUInt(args.at(1));
        const auto accountId = parseUInt(args.at(2));
        if (!vaultId || !accountId) return invalid(subcall.constructFullArgs(), "vault and account must be positive IDs");
        return runOp("peer policy account-set", [&] {
            const auto created = parseUInt(args.at(3));
            const auto accountCreated = created ? static_cast<std::time_t>(*created)
                                                : db::encoding::parsePostgresTimestamp(args.at(3));
            std::optional<::vh::ops::roles::Ref> role;
            if (const auto& value = args.at(4); value != "none") {
                if (const auto id = parseUInt(value)) role = *id;
                else role = value;
            }
            ::vh::ops::peer_policy::setAccountRole(subcall.user, args.at(0), *vaultId, *accountId, accountCreated, role);
            return std::string("Updated linked account role.\n");
        }, [](const std::string& result) { return result; });
    }
    return invalid(call.constructFullArgs(), "Unknown peer policy subcommand: '" + std::string(sub) + "'");
}

CommandResult handlePeer(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    const auto is = [&](const char* name) { return isCommandMatch({"peer", name}, sub); };
    if (is("pair")) return handlePair(subcall);
    if (is("pending")) return handlePending(subcall);
    if (is("approve")) return handleApprove(subcall);
    if (is("deny")) return handleDeny(subcall);
    if (is("link")) return handleLink(subcall);
    if (is("list")) return handleList(subcall);
    if (is("info")) return handleInfo(subcall);
    if (is("publisher-key")) {
        validatePositionals(subcall, resolveUsage({"peer", "publisher-key"}));
        return runOp("peer publisher-key", [&] { return peers::pricePublisherKey(subcall.user); },
                     [](const std::string& pem) { return pem; });
    }
    if (is("introduce")) return handleIntroduce(subcall);
    if (is("proxy-mirror")) return handleProxyMirror(subcall);
    if (is("rename")) return handleRename(subcall);
    if (is("unlink")) return handleUnlink(subcall);
    if (is("policy")) return handlePolicy(subcall);
    return invalid(call.constructFullArgs(), "Unknown peer subcommand: '" + std::string(sub) + "'");
}

}
}

void registerPeerCommands(const std::shared_ptr<Router>& r) {
    r->registerCommand(runtime::Deps::get().shellUsageManager->resolve("peer"), peer_cli::handlePeer);
}

}
