// `vh aws ...`: the CLI adapter for ops::aws_authority.

#include "aws/Setup.hpp"
#include "ops/AwsAuthority.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/rolesAnywhere.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <string>

namespace vh::protocols::shell::commands::aws_cli {

namespace {

namespace auth = vh::ops::aws_authority;

std::string authorityBlock(const std::string& title, const nlohmann::json& info) {
    return title + "\n  name:        " + info.at("common_name").get<std::string>() +
           "\n  SHA-256:     " + info.at("fingerprint").get<std::string>() +
           "\n  valid until: " + info.at("not_after").get<std::string>() + "\n";
}

std::string pemOf(const auth::Status& status) {
    return (status.active ? status.active->certificate_pem : std::string{}) +
           (status.next ? status.next->certificate_pem : std::string{});
}

std::string statusText(const auth::Status& status) {
    const nlohmann::json j = status;
    if (!status.active)
        return "This server has no AWS certificate yet; vh aws setup <key name> makes one and prints how to use it.\n";
    auto out = authorityBlock("AWS certificate authority", j.at("active"));
    if (status.next)
        out += authorityBlock("\nNew AWS certificate authority (waiting for vh aws authority confirm)", j.at("next"));
    out += "\nUsed by: ";
    std::string users;
    for (const auto& name : status.used_by) users += (users.empty() ? "" : ", ") + name;
    out += (users.empty() ? "nothing yet; vh aws setup <key name> prints how to start" : users) + "\n";
    return out + "\n" + pemOf(status);
}

std::string rotationText(const auth::Status& status) {
    std::string out = "A new AWS certificate authority is ready. The old one stays in use until you confirm.\n\n";
    if (status.trust_anchors.empty())
        out += "Nothing signs in with it yet, so no trust anchor needs a change.\n";
    else
        out += "1. In a shell signed in to AWS, give the trust anchor both certificates:\n\n" +
               auth::trustAnchorCommands(status);
    out += "\n2. Then switch over (AWS is asked first): vh aws authority confirm\n"
           "   To keep the old certificate instead: vh aws authority cancel\n";
    return out;
}

std::string confirmedText(const auth::Status& status) {
    std::string out = "The new AWS certificate authority is in use.\n";
    if (!status.trust_anchors.empty())
        out += "\nTake the old certificate out of the trust anchor when convenient:\n\n" + auth::trustAnchorCommands(status);
    return out;
}

template <class Text>
CommandResult statusCommand(const CommandCall& call, const std::string& name, auth::Status (*op)(const ops::Actor&),
                            Text&& text) {
    validatePositionals(call, resolveUsage({"aws", "authority", name}));
    return runOp("aws authority " + name, [&] { return op(call.user); }, [&](const auth::Status& status) {
        return hasFlag(call, "json") ? nlohmann::json(status).dump(4) + "\n" : text(status);
    });
}

CommandResult handleRemove(const CommandCall& call) {
    validatePositionals(call, resolveUsage({"aws", "authority", "remove"}));
    const std::string err = "aws authority remove";
    const auto run = [&](const bool confirmed) {
        return runOp(err, [&] { auth::remove(call.user, confirmed); },
                     [] { return std::string("The AWS certificate authority was removed.\n"); });
    };
    if (hasFlag(call, "yes")) return run(true);
    try {
        auth::remove(call.user, false);
    } catch (const ops::NeedsConfirmation& e) {
        if (!call.io) return invalid(err + ": " + e.what() + "\nRe-run in a terminal, or with --yes.");
        if (!call.io->confirm(std::string(e.what()) + " [no]", true))
            return invalid(err + ": cancelled; nothing was changed");
        return run(true);
    } catch (const ops::Error& e) {
        return invalid(err + ": " + e.what());
    }
    return ok("The AWS certificate authority was removed.\n");
}

CommandResult handleAuthority(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    const auto is = [&](const char* name) { return isCommandMatch({"aws", "authority", name}, sub); };
    if (is("show"))
        return statusCommand(subcall, "show", &auth::get, [&](const auth::Status& status) {
            return hasFlag(subcall, "pem") ? pemOf(status) : statusText(status);
        });
    if (is("rotate")) return statusCommand(subcall, "rotate", &auth::rotate, &rotationText);
    if (is("confirm")) return statusCommand(subcall, "confirm", &auth::confirm, &confirmedText);
    if (is("cancel"))
        return statusCommand(subcall, "cancel", &auth::cancel, [](const auth::Status&) {
            return std::string("The new certificate authority was dropped; the old one stays in use.\n");
        });
    if (is("remove")) return handleRemove(subcall);
    return invalid(call.constructFullArgs(), "Unknown aws authority subcommand: '" + std::string(sub) + "'");
}

CommandResult handleSetup(const CommandCall& call) {
    if (hasFlag(call, "template")) return ok(vh::aws::setup::stackTemplate());
    const bool email = hasKey(call, "email");
    if (call.positionals.size() != (email ? 0U : 1U))
        return invalid(call.constructFullArgs(), "aws setup: name an API key, or use --email");
    auth::SetupRequest req{.email = email, .region = optVal(call, std::string("region")),
                           .bucket = optVal(call, std::string("bucket")),
                           .create_bucket = hasFlag(call, "create-bucket")};
    if (!email) {
        if (const auto id = parseUInt(call.positionals[0])) req.key = *id;
        else req.key = call.positionals[0];
    }
    return runOp("aws setup", [&] { return auth::setup(call.user, req); }, [&](const auth::Setup& s) {
        if (hasFlag(call, "json")) return nlohmann::json(s).dump(4) + "\n";
        if (hasFlag(call, "commands") || s.console_url.empty()) return s.commands;
        return setupSteps(s, req.email || req.bucket.has_value()) + "\nThen run, with that code:\n\n" + s.finish +
               "\n\nTo use the AWS CLI instead of the link, add --commands.\n";
    });
}

CommandResult handleAws(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [sub, subcall] = descend(call);
    if (isCommandMatch({"aws", "setup"}, sub)) return handleSetup(subcall);
    if (isCommandMatch({"aws", "authority"}, sub)) return handleAuthority(subcall);
    return invalid(call.constructFullArgs(), "Unknown aws subcommand: '" + std::string(sub) + "'");
}

}

}

void vh::protocols::shell::commands::registerAwsCommands(const std::shared_ptr<Router>& r) {
    r->registerCommand(runtime::Deps::get().shellUsageManager->resolve("aws"), aws_cli::handleAws);
}
