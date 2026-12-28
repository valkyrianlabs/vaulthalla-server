// `vh share …`: links to files and folders, by the calls ws share.link.* makes (protocols/ws/handler/share/Links), and where they
// can open (share/Through.hpp).

#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/commands/recovery.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/Table.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/lineHelpers.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/query/fs/Entry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "ops/Actor.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "protocols/ws/handler/share/Links.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "runtime/Deps.hpp"
#include "share/Through.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

namespace vh::protocols::shell::commands::share_cli {

using nlohmann::json;
using Links = ws::handler::share::Links;
namespace through = vh::share::through;

std::string lower(std::string text) {
    std::ranges::transform(text, text.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}

std::string host(std::string address) {
    address = lower(std::move(address));
    if (address.starts_with("https://")) address.erase(0, 8);
    while (address.ends_with('/')) address.pop_back();
    return address;
}

// What --through means: "here", a server by name, node id or number, or one address of either.
through::Place placeOf(const CommandCall& call, const std::string& text, const std::optional<uint32_t> vaultId) {
    const auto wanted = lower(text);
    const auto options = through::options(call.user, vaultId);
    if (wanted == "here") return {};
    std::vector<through::Place> found;
    for (const auto& server : options) {
        for (const auto& address : server.addresses)
            if (host(address) == host(text)) found.push_back({.server = server.node_id, .address = address});
        if (lower(server.name) == wanted || (server.node_id && *server.node_id == text)) found.push_back({.server = server.node_id});
    }
    if (found.size() == 1) return found.front();
    throw ops::Invalid(found.empty() ? "No server and no address is called '" + text + "'. `vh share servers` lists them"
                                     : "'" + text + "' could be more than one server. Give an address of it: `vh share servers`");
}

// "12h", "7d", "never", as what share.link.create takes.
json endFrom(const std::string& text) {
    if (text == "never") return nullptr;
    int64_t n = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
    const std::string unit(end, text.data() + text.size());
    const int64_t factor = unit == "h" ? 3600 : unit == "d" ? 86400 : 0;
    if (ec != std::errc{} || n < 1 || n > 100'000 || !factor) throw ops::Invalid("'" + text + "' is no time: give hours or days (12h, 7d), or never");
    return std::time(nullptr) + n * factor;
}

// "a@example.com, b@example.com"
std::vector<std::string> addressesFrom(const std::string& text) {
    std::vector<std::string> out;
    for (std::size_t at = 0; at <= text.size();) {
        const auto comma = std::min(text.find(',', at), text.size());
        auto part = text.substr(at, comma - at);
        std::erase_if(part, [](const unsigned char c) { return std::isspace(c); });
        if (!part.empty()) out.push_back(std::move(part));
        at = comma + 1;
    }
    return out;
}

std::string addressText(const json& made) {
    const auto& origin = made.at("origin");
    return (origin.is_string() ? origin.get<std::string>() : std::string()) + made.at("url_path").get<std::string>();
}

// The new link, and what whoever sends it should know.
std::string formatMade(const json& made) {
    auto out = addressText(made) + "\n";
    const auto& at = made.at("share").at("through");
    if (made.at("origin").is_null())
        out += "This server has no public address: put the one you use in front of it. It may only open in your network. An admin can add "
               "one under Settings, Sharing.\n";
    else if (at.at("node_id").is_string())
        out += "It opens at " + at.at("name").get<std::string>() + ", which passes the files on and keeps nothing. Whoever runs that server "
               "could read them.\n";
    if (at.at("message").is_string()) out += at.at("message").get<std::string>() + "\n";
    return out + "The address is shown only now.\n";
}

std::string stateOf(const json& share) {
    if (!share.value("revoked_at", json()).is_null()) return "ended";
    if (!share.value("disabled_at", json()).is_null()) return "disabled";
    const auto end = share.value("expires_at", json());
    if (!end.is_string()) return "no end";
    return end.get<std::string>();
}

[[nodiscard]] bool isOver(const json& share) {
    const auto end = share.value("expires_at", json());
    return !share.value("revoked_at", json()).is_null() || !share.value("disabled_at", json()).is_null() ||
           (end.is_string() && db::encoding::parsePostgresTimestamp(end.get<std::string>()) <= std::time(nullptr));
}

std::string opensAt(const json& at) {
    const auto address = at.at("address").is_string() ? host(at.at("address").get<std::string>()) : std::string("this server");
    return at.at("problem").is_string() ? address + " (" + at.at("problem").get<std::string>() + ")" : address;
}

std::string formatList(const json& shares) {
    if (shares.empty()) return "No links.\n";
    Table table({{"ID", Align::Left}, {"GIVES", Align::Left}, {"OPENS AT", Align::Left}, {"UNTIL", Align::Left}, {"PATH", Align::Left}}, term_width());
    std::vector<std::string> notes;
    for (const auto& s : shares) {
        const auto& at = s.at("through");
        table.add_row({s.at("id").get<std::string>().substr(0, 8), s.at("link_type").get<std::string>(), opensAt(at), stateOf(s),
                       s.at("root_path").get<std::string>()});
        if (at.at("message").is_string() && std::ranges::find(notes, at.at("message").get<std::string>()) == notes.end())
            notes.push_back(at.at("message").get<std::string>());
    }
    auto out = table.render();
    for (const auto& note : notes) out += note + "\n";
    return out;
}

// A link by its id or how that starts, among those the caller may manage.
json linkFrom(const CommandCall& call) {
    const auto text = lower(call.positionals.at(0));
    if (text.size() < 8) throw ops::Invalid("Give at least the first 8 characters of the link's id (vh share list)");
    if (text.size() >= 36) return Links::getFor({{"id", text}}, call.user).at("share");
    json found;
    const auto all = Links::listFor(json::object(), call.user);
    for (const auto& share : all.at("shares"))
        if (share.at("id").get<std::string>().starts_with(text)) {
            if (!found.is_null()) throw ops::Invalid("More than one link starts with '" + text + "'. Give more of its id");
            found = share;
        }
    if (found.is_null()) throw ops::NotFound("None of your links starts with '" + text + "' (vh share list). For somebody else's, give the whole id");
    return found;
}

std::string pretty(const json& value) { return value.dump(2) + "\n"; }

std::optional<uint32_t> vaultOf(const CommandCall& call, const std::string& command) {
    if (call.positionals.empty()) return std::nullopt;
    return recovery_cli::vaultIdFrom(call, resolveUsage({"share", command}), "share " + command);
}

CommandResult servers(const CommandCall& call) {
    if (call.positionals.size() > 1) return invalid("share servers: expected [vault]");
    const bool asJson = hasFlag(call, "json");
    return runOp("share servers", [&] { return through::options(call.user, vaultOf(call, "servers")); }, [&](const std::vector<through::Option>& all) {
        if (asJson) {
            auto out = json::array();
            for (const auto& option : all) out.push_back(through::toJson(option));
            return pretty({{"servers", std::move(out)}});
        }
        Table table({{"SERVER", Align::Left}, {"ADDRESS", Align::Left}, {"NOW", Align::Left}}, term_width());
        for (const auto& o : all) {
            const auto name = o.node_id ? o.name : o.name + " (here)";
            const auto now = o.message.empty() ? std::string("links open there") : o.message;
            if (o.addresses.empty()) table.add_row({name, "-", o.node_id ? now : "only in your network"});
            for (const auto& address : o.addresses) table.add_row({name, host(address), now});
        }
        return table.render();
    });
}

CommandResult create(const CommandCall& call) {
    if (call.positionals.size() != 2) return invalid("share create: expected <vault> <path>");
    const bool asJson = hasFlag(call, "json");
    return runOp("share create", [&] {
        const auto vaultId = *vaultOf(call, "create");
        const auto type = optVal(call, "type").value_or("download");
        if (type != "download" && type != "browse" && type != "upload") throw ops::Invalid("--type is download, browse or upload");
        const auto path = std::filesystem::path(call.positionals[1]).lexically_normal();
        using Action = vh::rbac::permission::vault::FilesystemAction;
        const auto nothing = [&] { return ops::NotFound("There is nothing at " + path.string()); };
        if (ops::fs::check(ops::Actor(call.user), vaultId, path, Action::Lookup) != ops::fs::Access::Allowed) throw nothing();
        const auto entry = db::query::fs::Entry::getFSEntryByPath(vaultId, path);
        if (!entry) throw nothing();
        const bool folder = !std::dynamic_pointer_cast<vh::fs::model::File>(entry);
        if (type == "upload" && !folder) throw ops::Invalid("People can only upload into a folder");
        auto ops = type == "upload" ? json{"upload"} : folder ? json{"metadata", "list", "download"} : json{"metadata", "download"};
        if (type == "browse") ops.push_back("preview");
        const json role{{"vault_role_name", type == "upload" ? "share_upload_dropbox" : type == "browse" ? "share_browse_download" : "share_download_only"}};
        const auto label = optVal(call, "name").value_or(path.filename().string());
        auto people = json::array();
        for (const auto& email : addressesFrom(optVal(call, "email").value_or(""))) people.push_back({{"email", email}, {"role_assignment", role}});
        json payload{{"vault_id", vaultId}, {"root_entry_id", entry->id}, {"root_path", path.string()},
                     {"target_type", folder ? "directory" : "file"}, {"link_type", type == "browse" ? "access" : type},
                     {"access_mode", people.empty() ? "public" : "email_validated"}, {"allowed_ops", ops},
                     {"name", label.empty() ? json(nullptr) : json(label)}, {"public_label", label.empty() ? json(nullptr) : json(label)},
                     {"expires_at", endFrom(optVal(call, "expires").value_or("30d"))}, {"notify", true}, {"duplicate_policy", "reject"},
                     {"public_role_assignment", role}, {"recipient_role_assignments", people}};
        if (const auto max = optVal(call, "max-downloads")) {
            const auto n = parseUInt(*max);
            if (!n || !*n) throw ops::Invalid("--max-downloads is a number, 1 or more");
            payload["max_downloads"] = *n;
        }
        const auto place = placeOf(call, optVal(call, "through").value_or("here"), vaultId);
        payload["through"] = {{"node_id", place.server}, {"address", place.address}};
        return Links::createFor(payload, call.user);
    }, [&](const json& made) { return asJson ? pretty(made) : formatMade(made); });
}

CommandResult list(const CommandCall& call) {
    if (call.positionals.size() > 1) return invalid("share list: expected [vault]");
    const bool asJson = hasFlag(call, "json"), all = hasFlag(call, "all");
    return runOp("share list", [&] {
        const auto vaultId = vaultOf(call, "list");
        auto shares = Links::listFor(vaultId ? json{{"vault_id", *vaultId}} : json::object(), call.user).at("shares");
        if (!all) std::erase_if(shares.get_ref<json::array_t&>(), isOver);
        return shares;
    }, [&](const json& shares) { return asJson ? pretty({{"shares", shares}}) : formatList(shares); });
}

CommandResult moveLink(const CommandCall& call) {
    const auto wanted = optVal(call, "through");
    if (call.positionals.size() != 1 || !wanted) return invalid("share move: expected <link> --through <server|address>");
    const bool asJson = hasFlag(call, "json");
    return recovery_cli::runConfirmedText(call, "share move", "share_move", "MOVE", [&](const bool confirmed) {
        const auto share = linkFrom(call);
        const auto place = placeOf(call, *wanted, share.at("vault_id").get<uint32_t>());
        if (!confirmed)
            throw ops::NeedsConfirmation("share_move", "The link to " + share.at("root_path").get<std::string>() + " gets a new address. The one "
                                         "you sent stops working at once.");
        const auto moved = Links::updateFor({{"id", share.at("id")}, {"through", {{"node_id", place.server}, {"address", place.address}}}}, call.user);
        if (asJson) return pretty(moved);
        return moved.contains("url_path") ? formatMade(moved) : std::string("It opens there already. Nothing was changed.\n");
    });
}

CommandResult endLink(const CommandCall& call) {
    if (call.positionals.size() != 1) return invalid("share end: expected <link>");
    return recovery_cli::runConfirmedText(call, "share end", "share_end", "END", [&](const bool confirmed) {
        const auto share = linkFrom(call);
        const auto path = share.at("root_path").get<std::string>();
        if (!confirmed) throw ops::NeedsConfirmation("share_end", "The link to " + path + " stops working at once and can't be brought back.");
        (void)Links::revokeFor({{"id", share.at("id")}}, call.user);
        return "The link to " + path + " has ended.\n";
    });
}

CommandResult handle(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    if (AgentCallScope::active()) return invalid("share: what people without an account can open is decided by a human");
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"share", "servers"}, sub)) return servers(subcall);
    if (isCommandMatch({"share", "create"}, sub)) return create(subcall);
    if (isCommandMatch({"share", "list"}, sub)) return list(subcall);
    if (isCommandMatch({"share", "move"}, sub)) return moveLink(subcall);
    if (isCommandMatch({"share", "end"}, sub)) return endLink(subcall);
    return invalid(call.constructFullArgs(), "Unknown share subcommand: '" + std::string(sub) + "'");
}

}

namespace vh::protocols::shell::commands {

void registerShareCommands(const std::shared_ptr<Router>& r) {
    r->registerCommand(runtime::Deps::get().shellUsageManager->resolve("share"), share_cli::handle);
}

}
