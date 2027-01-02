#pragma once

#include "ops/Actor.hpp"
#include "config/Config.hpp"

#include <functional>
#include <optional>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

// Daemon settings writes, shared by ws settings.update / email.config.update, `vh email ...` and
// `vh s3-gateway enable|disable`. One validation (the web used to clamp or accept what the CLI refused, and
// settings.update skipped email validation entirely) and one apply step: saving, publishing to the registry, and
// restarting the S3 gateway when s3_gateway.enabled changes (settings.update used to flip the key and leave the
// gateway as it was).
//
// Every one of them ends in one place (commit in Config.cpp), which also records the change in the audit trail: who, which settings, from
// what to what, over which channel, and whether it works now or after a restart. Each changed setting is told once. Most are
// `ops.config`; the sign-in policy (`auth.mfa.policy.change`), email (`email.settings.change`), the trash (`trash.server.set`) and the
// setup guide's answers (`setup.guide.change`) have actions of their own. A save that changes nothing leaves no event, a refused one an
// `ops.config` event with the outcome denied or failure and no value. What asks for a step-up or a confirmation isn't a refusal:
// auth::stepup records the former.
namespace vh::ops::config {

using Config = vh::config::Config;

// The whole settings document (config::Config's JSON form) with the caller's edits applied. Super admin only.
Config saveSettings(const Actor& actor, const nlohmann::json& settings);

// email.config.update: `patch`'s email and operator_emails sections merge-patched onto the current settings; anything
// else in it is ignored. Super admin only. A full-access paired device connected directly confirms it with its own
// session (auth::stepup::requireForEmailSettings), except a new email.resend.endpoint: the stored API key is sent there,
// so whoever chooses it can read a key nobody is ever shown. That takes the settings step-up like every other setting.
Config saveEmailSettings(const Actor& actor, const nlohmann::json& patch);

// The setup guide's answers (ops::setup_guide): `set` changes the current settings, `questions` names the questions
// answered (audit). Super admin only. Only the guide's own keys may differ afterwards (setup_guide::isGuideKey), whatever
// the caller did. A full-access paired device connected directly confirms it with its own session
// (auth::stepup::requireForSetupGuide), except an answer that weakens the sign-in policy (auth::mfa::policy::weakenings)
// or changes anything about passkeys, whose address the client names: those take the settings step-up everywhere.
Config saveGuideSettings(const Actor& actor, const std::string& questions, const std::function<void(Config&)>& set);

// `vh s3-gateway enable|disable`: admin.s3_gateway.manage_service.
Config setGatewayEnabled(const Actor& actor, bool enabled);

// `vh device remote enable|disable` (ws device.remote.*): device_server.remote, super admins only (it changes the
// daemon's network exposure; there is no device permission, D3). The device listener rebinds at once.
Config setDeviceRemote(const Actor& actor, bool enabled);

// pricing.source_policy (`vh pricing source set`, ws pricing.source.set, the first-S3-upstream question): super
// admins only. Undecided is not a choice (Invalid). Persists in config.yaml; the catalog service applies it at once.
Config setPricingSourcePolicy(const Actor& actor, vh::config::PricingSourcePolicy policy);

// trash.* (ops::trash::setServer, which says first what goes). Not part of saveSettings: a document that leaves it out, or a
// client from before it, changes nothing there.
void setTrash(const Actor& actor, const vh::config::TrashConfig& trash);

// The credentials email is sent with. They are kept sealed, not in config.yaml, and are settings all the same: super admins only, the
// secrets step-up, and an event that names them without a value. One that is given can't be empty (Invalid).
struct EmailSecrets {
    std::optional<std::string> resend_api_key{}, ses_access_key_id{}, ses_secret_access_key{};
};
void setEmailSecrets(const Actor& actor, const EmailSecrets& secrets);

// What a saved change says in the audit trail and in `vh health events`, one per section of config.yaml that differs, by the settings'
// names there: "sharing.enable_anonymous from on to off", "device_server: port from 36972 to 40000, remote from off to on". A setting
// that config.yaml's encoders mark (config::untold) is "email.from (changed, its value is not told)", and a password inside an address
// is left out.
struct ToldChange {
    std::string settings;   // comma separated, for the event's details
    std::string text;
    std::string after_restart;   // those of `settings` that the server reads only when it starts
};
[[nodiscard]] std::vector<ToldChange> changesInWords(const Config& was, const Config& now);

// The settings of config.yaml that aren't at their defaults, by name. Super admins only, as the settings themselves.
struct Setting {
    std::string name{};
    std::string value{}, usual{};   // in words, as changesInWords has them; `usual` is "" when it isn't told
    bool told{};                    // false: a secret, an address or the like (config::untold), of which only whether it is set is said
    bool atStart{};                 // read only when the server starts
};
[[nodiscard]] std::vector<Setting> differingSettings(const Actor& actor);
[[nodiscard]] std::vector<Setting> settingsNotDefault(const Config& now);   // without the check

// For checks that come before one of the writes above: refuses everybody but super admins, and records it. `settings` says what was to
// be changed.
void requireMayChange(const Actor& actor, const std::string& settings, const std::string& text = "only super admins may change settings");
// Runs a write and records its refusal before that goes on to the caller. `settings` is asked for only then.
void recordRefusal(const Actor& actor, const std::function<std::string()>& settings, const std::function<void()>& write);

// The one place, with any change: tests only.
Config commitForTesting(const Actor& actor, const Config& next);
// Called instead of restarting the S3 gateway of this process; none: it is restarted.
void setGatewayRestartForTesting(std::function<void()> restart);

// Refuses an invalid document (throws ops::Invalid) without touching anything. preview.derive.helper_dir is
// read-only: a document that changes it is invalid (config.yaml only).
void validateSettings(const nlohmann::json& settings);

}
