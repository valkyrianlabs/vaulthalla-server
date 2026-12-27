// ws book: settings.* (core/src/protocols/ws/handler/Settings.cpp → ops::config). Shapes: the config::Config
// serializers (core/src/config/Config.cpp, to_json).

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

// The top-level sections of the settings document (the Settings model), each a merge patch of its section model.
std::vector<WsField> settingsPatchSections() {
    std::vector<WsField> out;
    for (const auto& section : modelFields("Settings"))
        out.push_back(section.opt().patch().desc("Partial section: only the members to change."));
    return out;
}

WsField setupGuideOrigin() {
    return str("origin").opt().nullable().desc("The console's own address (\"https://files.example.com\"); passkeys "
                                               "need it. Other clients leave it out.");
}

std::vector<WsField> setupGuideState() {
    return {str("status").oneOf(setupGuideStatuses()), str("question").nullable().desc("Where it was left.")};
}

std::vector<WsCommandUsage> setupGuideCommands() {
    std::vector<WsCommandUsage> out;
    out.push_back({
        .command = "setup.guide.get",
        .description = "The first-time setup guide: its steps, questions and choices, what is set now and what is still open. "
                       "Super admins only.",
        .payload = {setupGuideOrigin()},
        .response = {object("guide", "SetupGuide")},
        .refusal_codes = {"denied", "invalid", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "setup.guide.state",
        .description = "Whether the setup guide should be shown, and where it was left. Super admins only.",
        .input = "none",
        .response = setupGuideState(),
        .refusal_codes = {"denied", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "setup.guide.answer",
        .description = "Save one answer of the setup guide and return the guide. Changes only the setting the question is "
                       "about. Super admins only.",
        .payload = {str("question").gen(gen::constant("idle")).desc("A question's id."),
                    str("choice").gen(gen::constant("minutes_30")).desc("One of its choices' ids."),
                    str("value").opt().nullable().desc("cost_warning: the amount a month in US dollars (\"10\")."),
                    setupGuideOrigin(), boolean("confirm").opt().nullable().desc("The person confirmed.")},
        .response = {object("guide", "SetupGuide")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized"},
        .confirmations = {{.code = "trash_keep_less",
                           .accept_field = "confirm",
                           .description = "The trash question: says how many files in the trash go with the next sync, and how much "
                                          "that is."}},
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "setup.guide.recommended",
        .description = "Give every question nobody has answered yet its recommended setting. Leaves protections that are on "
                       "as they are and creates no vault. Super admins only.",
        .payload = {setupGuideOrigin()},
        .response = {object("guide", "SetupGuide")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "setup.guide.update",
        .description = "Remember where the setup guide was left. A finished guide stays finished. Super admins only.",
        .payload = {str("status").oneOf({"started", "later", "dismissed", "finished"}),
                    str("question").opt().nullable().desc("The question to go on with.")},
        .response = setupGuideState(),
        .refusal_codes = {"denied", "invalid", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    return out;
}

}

std::vector<WsCommandUsage> settingsCommands() {
    std::vector<WsCommandUsage> out;

    out.push_back({
        .command = "settings.get",
        .description = "The daemon's whole settings document (config.yaml as JSON, without secrets). Super admins only.",
        .input = "none",
        .response = {object("settings", "Settings")},
        .refusal_codes = {"denied", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "settings.policy.get",
        .description = "What any signed-in user may know of the server policy: the sharing switches and the vault "
                       "defaults (vaults.s3.*).",
        .input = "none",
        .response = {object("policy", "", {object("sharing", "SharingConfig"), object("vaults", "VaultsConfig")})},
        .refusal_codes = {"unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "settings.update",
        .description = "Change settings with a JSON merge patch (RFC 7386) onto the current document: send only the "
                       "members that change; null removes an optional key. The merged document is validated as a "
                       "whole and saved (a s3_gateway.enabled change restarts the gateway). Super admins only; "
                       "preview.derive.helper_dir can't be changed here.",
        .payload = settingsPatchSections(),
        .response = {object("settings", "Settings")},
        .refusal_codes = {"denied", "invalid", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });

    for (auto& c : setupGuideCommands()) out.push_back(std::move(c));
    return out;
}

}
