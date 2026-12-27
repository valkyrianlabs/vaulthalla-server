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

std::vector<WsField> settingsChangeOf() {
    return {str("part").gen(gen::constant("idle")).desc("A part's id (settings.change.get)."),
            uinteger("vault_id").opt().nullable().desc("Only for this vault; absent for the whole server."), setupGuideOrigin()};
}

std::vector<WsField> settingsChangeTo() {
    auto out = settingsChangeOf();
    out.push_back(str("choice").gen(gen::constant("minutes_30")).desc("One of the question's choices' ids."));
    out.push_back(str("value").opt().nullable().desc("cost_warning: the amount a month in US dollars (\"10\")."));
    return out;
}

std::vector<WsConfirmation> settingsChangeConfirmations() {
    return {{.code = "trash_keep_less",
             .accept_field = "confirm",
             .description = "Files in the trash would go sooner: says how many, and how much that is."}};
}

std::vector<WsCommandUsage> settingsChangeCommands() {
    std::vector<WsCommandUsage> out;
    out.push_back({
        .command = "settings.change.get",
        .description = "What can be changed step by step: topics, settings with what is set, and the vaults with their own. "
                       "Super admins only.",
        .payload = {setupGuideOrigin()},
        .response = {objectArray("topics", "SettingsChangeTopic"), objectArray("parts", "SettingsChangePart"),
                     objectArray("vaults", "SettingsChangeVault")},
        .refusal_codes = {"denied", "invalid", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "settings.change.question",
        .description = "The question about one setting, with its choices and what is set. Super admins only.",
        .payload = settingsChangeOf(),
        .response = {object("question", "SetupGuideQuestion")},
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    std::vector<WsField> review{str("part"), uinteger("vault_id").nullable(), str("from"), str("to"),
                                boolean("same").desc("It is set already.")};
    review.push_back(str("gone").nullable().desc("Less time in the trash: what that means for the files in it, in words. "
                                                 "Whoever has read it saves with settings.change.save's confirm."));
    review.push_back(strArray("effects").desc("What else happens because of it, in words."));
    out.push_back({
        .command = "settings.change.review",
        .description = "What a change would do, before it is saved. Changes nothing. Super admins only.",
        .payload = settingsChangeTo(),
        .response = std::move(review),
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized"},
        .client_timeout = kDefaultTimeout,
    });
    auto save = settingsChangeTo();
    save.push_back(boolean("confirm").opt().nullable().desc("The person has read what goes for good."));
    out.push_back({
        .command = "settings.change.save",
        .description = "Save one change. The same rights and confirmations as changing it on the Settings page or in the vault's "
                       "settings. Super admins only.",
        .payload = std::move(save),
        .response = modelFields("SettingsChanged"),
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized"},
        .confirmations = settingsChangeConfirmations(),
        .response_model = "SettingsChanged",
        .client_timeout = kDefaultTimeout,
    });
    out.push_back({
        .command = "settings.change.undo",
        .description = "Set again what was set before a save: only by whoever saved it, and only while nobody has changed it since. "
                       "Super admins only.",
        .payload = {str("undo").gen(gen::constant("00000000000000000000000000000000")).desc("What settings.change.save returned."),
                    boolean("confirm").opt().nullable().desc("The person has read what goes for good.")},
        .response = modelFields("SettingsChanged"),
        .refusal_codes = {"denied", "invalid", "not_found", "conflict", "unauthorized"},
        .confirmations = settingsChangeConfirmations(),
        .response_model = "SettingsChanged",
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

    for (auto& c : settingsChangeCommands()) out.push_back(std::move(c));
    for (auto& c : setupGuideCommands()) out.push_back(std::move(c));
    return out;
}

}
