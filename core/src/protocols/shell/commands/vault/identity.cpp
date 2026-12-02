// `vh vault identity status | set`: the CLI adapter for ops::vault_identity (design/core/identity-gates.md).

#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "CommandUsage.hpp"

#include "auth/identity/Gate.hpp"
#include "ops/Error.hpp"
#include "ops/VaultIdentity.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <optional>
#include <string>

namespace vh::protocols::shell::commands::vault {

namespace identity_cli {

namespace viops = vh::ops::vault_identity;

std::optional<bool> onOff(const CommandCall& call, const std::string& key) {
    const auto v = optVal(call, key);
    if (!v) return std::nullopt;
    if (*v == "on" || *v == "true" || *v == "yes") return true;
    if (*v == "off" || *v == "false" || *v == "no") return false;
    throw vh::ops::Invalid("--" + key + " takes on or off");
}

std::string text(const viops::Result& r) {
    const auto j = viops::toJson(r);
    const auto& ic = j.at("identity_check");
    std::string out = fmt::format("vault {} ({})\n", r.vault->id, r.vault->name);
    const auto by = ic.at("by").is_null() ? std::string("off")
                    : ic.at("by") == "node" ? std::string("on (auth.identity_check.all_vaults)")
                                            : std::string("on");
    out += fmt::format("  identity check:  {}\n", by);
    out += fmt::format("  S3 gateway:      {}\n", r.vault->identity_allow_s3 ? "allowed" : "refused while protected");
    out += fmt::format("  share links:     {}\n", r.vault->identity_allow_shares ? "allowed" : "refused while protected");
    if (!r.s3_credentials.empty()) {
        out += "  cut off: S3 gateway credentials\n";
        for (const auto& c : r.s3_credentials) out += fmt::format("    {} ({})\n", c.name, c.access_key);
    }
    if (!r.share_links.empty()) {
        out += "  cut off: share links\n";
        for (const auto& l : r.share_links) out += fmt::format("    {}{}\n", l.id, l.name ? " (" + *l.name + ")" : "");
    }
    for (const auto& w : r.warnings) out += "warning: " + w + "\n";
    return out;
}

CommandResult run(const CommandCall& call, const std::string& sub) {
    const auto usage = resolveUsage({"vault", "identity", sub});
    validatePositionals(call, usage);
    const bool json = hasFlag(call, usage->resolveFlag("json_output")->aliases);
    const auto err = "vault identity " + sub;
    try {
        const auto lookup = resolveVault(call, call.positionals[0], usage, err);
        if (!lookup || !lookup.ptr) return invalid(lookup.error);
        const auto result = sub == "set"
                                ? viops::set(call.user, {.vault_id = lookup.ptr->id,
                                                         .required = onOff(call, "required"),
                                                         .allow_s3 = onOff(call, "allow-s3"),
                                                         .allow_shares = onOff(call, "allow-shares")})
                                : viops::status(call.user, lookup.ptr->id);
        if (json) return ok(viops::toJson(result).dump(4));
        return ok(text(result));
    } catch (const vh::ops::Error& e) {
        return invalid(err + ": " + e.what());
    }
}

}

CommandResult handle_vault_identity(const CommandCall& call) {
    if (call.positionals.empty() || hasKey(call, "help") || hasKey(call, "h")) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    if (subcall.positionals.empty()) return usage(subcall.constructFullArgs());
    if (isCommandMatch({"vault", "identity", "status"}, sub)) return identity_cli::run(subcall, "status");
    if (isCommandMatch({"vault", "identity", "set"}, sub)) return identity_cli::run(subcall, "set");
    return invalid(call.constructFullArgs(), "Unknown vault identity subcommand: '" + std::string(sub) + "'");
}

}
