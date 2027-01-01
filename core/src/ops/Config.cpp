#include "ops/Config.hpp"
#include "ops/SetupGuide.hpp"
#include "audit/Trail.hpp"
#include "auth/mfa/Policy.hpp"
#include "auth/session/Assurance.hpp"
#include "auth/stepup/StepUp.hpp"
#include "auth/identity/Gate.hpp"
#include "device/Peer.hpp"
#include "aws/Sessions.hpp"
#include "crypto/secrets/Manager.hpp"
#include "email/providers/SesProvider.hpp"
#include "notifications/AccountSecurity.hpp"

#include "config/File.hpp"
#include "config/Registry.hpp"
#include "config/config_yaml.hpp"
#include "db/query/s3/Gateway.hpp"
#include "email/Message.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "peer/Links.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "rbac/permission/admin/S3Gateway.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "protocols/device/Service.hpp"
#include "protocols/ws/LogRedaction.hpp"
#include "protocols/ws/Session.hpp"
#include "runtime/Deps.hpp"
#include "runtime/Manager.hpp"
#include "storage/s3/pricing/PriceCatalogService.hpp"

#include <paths.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <cctype>
#include <string>
#include <utility>
#include <vector>

namespace vh::ops::config {

namespace {

std::string lower(std::string value) {
    std::ranges::transform(value, value.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

const nlohmann::json* at(const nlohmann::json& doc, std::initializer_list<const char*> path) {
    const nlohmann::json* node = &doc;
    for (const auto* key : path) {
        if (!node->is_object() || !node->contains(key)) return nullptr;
        node = &node->at(key);
    }
    return node;
}

// Numbers the config loader would clamp: an API write must say what it means.
void requireRange(const nlohmann::json& doc, std::initializer_list<const char*> path, const int64_t min, const int64_t max,
                  const std::string& name) {
    const auto* node = at(doc, path);
    if (!node || node->is_null()) return;
    if (!node->is_number_integer() || node->get<int64_t>() < min || node->get<int64_t>() > max)
        throw Invalid(name + " must be an integer from " + std::to_string(min) +
                      (max == INT64_MAX ? " up" : " to " + std::to_string(max)));
}

void requireNonEmpty(const nlohmann::json& doc, std::initializer_list<const char*> path, const std::string& name) {
    const auto* node = at(doc, path);
    if (node && node->is_string() && node->get<std::string>().empty()) throw Invalid(name + " cannot be empty");
}

void requireAddress(const std::string& value, const std::string& name) {
    try {
        (void)email::parseAddress(value);
    } catch (const std::exception& e) {
        throw Invalid(name + ": " + e.what());
    }
}

void validateSes(const vh::config::SesEmailConfig& ses) {
    if (ses.auth != aws::AuthMode::RolesAnywhere) return;
    if (!ses.roles_anywhere)
        throw Invalid("email.ses.roles_anywhere needs the trust anchor, profile and role when email.ses.auth is "
                      "roles_anywhere");
    if (const auto problem = aws::problemWith(*ses.roles_anywhere)) throw Invalid("email.ses.roles_anywhere: " + *problem);
}

bool sesUsesRolesAnywhere(const vh::config::SesEmailConfig& ses) {
    return ses.auth == aws::AuthMode::RolesAnywhere && ses.roles_anywhere;
}

// A new or changed Roles Anywhere configuration of SES email has to get a session before it is saved.
void requireSesSession(const vh::config::SesEmailConfig& from, const vh::config::SesEmailConfig& to) {
    if ((paths::testMode && !aws::sessionsReplacedForTesting()) || !sesUsesRolesAnywhere(to)) return;
    if (sesUsesRolesAnywhere(from) && from.roles_anywhere == to.roles_anywhere) return;
    try {
        aws::sessions().establish(aws::emailRolesAnywhere(*to.roles_anywhere), aws::kEmailLabel);
    } catch (const aws::SessionError& e) {
        throw Invalid(e.what());
    }
}

// SES email changed how it signs in: the old session is dropped, and so is an access key Roles Anywhere has replaced.
void sesSignInChanged(const Actor& actor, const vh::config::SesEmailConfig& from, const vh::config::SesEmailConfig& to) {
    if (sesUsesRolesAnywhere(from) && (!sesUsesRolesAnywhere(to) || from.roles_anywhere != to.roles_anywhere))
        aws::sessions().forget(aws::emailRolesAnywhere(*from.roles_anywhere));
    if (from.auth == to.auth) return;
    if (const auto& secrets = runtime::Deps::get().secretsManager; secrets && sesUsesRolesAnywhere(to)) {
        secrets->removeSecret(email::providers::SesProvider::kAccessKeySecret);
        secrets->removeSecret(email::providers::SesProvider::kSecretKeySecret);
    }
    log::Registry::audit()->info("[ops::config] {} changed SES email from {} to {}", actor->name(),
                                 aws::to_string(from.auth), aws::to_string(to.auth));
}

void validateEmail(const Config& cfg) {
    validateSes(cfg.email.ses);
    requireAddress(cfg.email.from, "email.from");
    if (cfg.email.reply_to) requireAddress(*cfg.email.reply_to, "email.reply_to");
    for (const auto* group : {&cfg.operator_emails.recipients.alerts, &cfg.operator_emails.recipients.weekly,
                              &cfg.operator_emails.recipients.security})
        for (const auto& recipient : *group) requireAddress(recipient, "operator_emails.recipients");

    static constexpr std::array days{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"};
    if (std::ranges::find(days, lower(cfg.operator_emails.weekly_digest.weekday)) == days.end())
        throw Invalid("operator_emails.weekly_digest.weekday must be sunday through saturday");
    static constexpr std::array severities{"info", "warning", "critical"};
    if (std::ranges::find(severities, lower(cfg.operator_emails.alerting.min_severity)) == severities.end())
        throw Invalid("operator_emails.alerting.min_severity must be info, warning, or critical");
}

// The settings document applied to the current configuration. It doesn't carry everything (lockbox, mount, secrets, cloud
// and several vaults groups are missing), and what it doesn't name stays as it is.
Config withSettings(const nlohmann::json& settings) {
    auto next = vh::config::Registry::get();
    settings.get_to(next);
    return next;
}

// Less time takes something away for good: vaults deleted from now on, and at once the older part of the audit trail.
bool guideKeepsLess(const Config& was, const Config& next) {
    return next.vaults.retention_window < was.vaults.retention_window ||
           next.auditing.trail.retention_days < was.auditing.trail.retention_days;
}

// A value of config.yaml as a sentence has it.
std::string valueInWords(const std::optional<YAML::Node>& value) {
    if (!value || value->IsNull()) return "not set";
    if (value->IsScalar()) {
        const auto& text = value->Scalar();
        return text == "true" ? "on" : text == "false" ? "off" : text.empty() ? "not set" : text;
    }
    if (value->size() == 0) return "none";
    std::string out;
    if (value->IsMap())
        for (const auto& entry : *value) out += (out.empty() ? "" : " ") + entry.first.Scalar() + " " + valueInWords(entry.second);
    else
        for (const auto& entry : *value) out += (out.empty() ? "" : " + ") + valueInWords(entry);
    return out;
}

// What was saved, by whom. The sections it is about are told nowhere else.
void tellChanges(const Actor& actor, const Config& was, const Config& now) {
    for (const auto& change : changesInWords(was, now))
        vh::audit::record({.action = "ops.config", .actor_id = actor->id, .actor = actor->name(), .details = {{"changed", change.settings}}},
                          "[ops::config] " + actor->name() + " changed " + change.text);
}

// `restartGateway`: restart it even if s3_gateway.enabled is unchanged (the explicit enable/disable commands).
// `trash`: the only one that changes trash.*; everybody else keeps what config.yaml has, also after an edit by hand.
Config commit(const Actor& actor, Config next, const bool restartGateway = false, const vh::config::TrashConfig* trash = nullptr) {
    next.trash = trash ? *trash : vh::config::Registry::trash(true);
    const auto was = vh::config::Registry::get();
    const bool sharingChanged = nlohmann::json(was.sharing) != nlohmann::json(next.sharing);
    try {
        vh::config::Registry::save(next);
    } catch (const vh::config::file::SaveError& e) {
        throw Error(e.what());
    }
    tellChanges(actor, was, next);
    // Share principals cached under the old switches (HTTP access, 15 s) must not outlive them.
    if (sharingChanged) {
        rbac::bumpPolicyEpoch();
        // The linked servers whose links go out here have to know its addresses.
        if (const auto links = vh::peer::linkService()) links->offerProxyToAll();
    }
    if (restartGateway || next.s3_gateway.enabled != was.s3_gateway.enabled) {
        auto& runtime = runtime::Manager::instance();
        // Only a daemon that runs the gateway restarts it; elsewhere the change applies on the next start.
        if (runtime.getS3GatewayService()) runtime.restartService("S3GatewayService");
        if (next.s3_gateway.enabled == was.s3_gateway.enabled)
            log::Registry::audit()->info("[ops::config] {} asked for the S3 gateway to be {}, as it was", actor->name(),
                                         next.s3_gateway.enabled ? "on" : "off");
    }
    // The price catalog service picks up a new source policy, switch or source at once (#547).
    if (next.pricing != was.pricing || next.discovery != was.discovery) vh::storage::s3::pricing::notifyPricingConfigChanged();
    // The device listener rebinds in place (remote connections on/off); nothing else restarts.
    if (nlohmann::json(next.device_server) != nlohmann::json(was.device_server)) {
        if (const auto deviceServer = runtime::Manager::instance().getDeviceServer()) (void)deviceServer->applyConfig();
    }
    return next;
}

}

std::vector<ToldChange> changesInWords(const Config& was, const Config& now) {
    const auto before = vh::config::writableSections(was);
    const auto all = vh::config::file::changes(before, vh::config::writableSections(now));
    std::vector<ToldChange> out;
    for (const auto* section : {"sharing", "discovery", "pricing", "device_server", "s3_gateway"}) {
        ToldChange told;
        std::vector<std::string> parts;
        for (const auto& change : all) {
            if (change.path.size() < 2 || change.path.front() != section) continue;
            told.settings += (told.settings.empty() ? "" : ",") + change.name();
            const auto name = change.name().substr(change.path.front().size() + 1);
            parts.push_back(protocols::ws::isSensitiveLogKey(change.path.back())
                                ? name + " (its value is not told)"
                                : name + " from " + valueInWords(vh::config::file::at(before, change.path)) + " to " +
                                      valueInWords(change.value));
        }
        if (parts.empty()) continue;
        told.text = section + std::string(parts.size() == 1 ? "." : ": ");
        for (std::size_t i = 0; i < parts.size(); ++i) told.text += (i == 0 ? "" : ", ") + parts[i];
        out.push_back(std::move(told));
    }
    return out;
}

void validateSettings(const nlohmann::json& settings) {
    if (!settings.is_object()) throw Invalid("settings must be an object of sections");
    requireRange(settings, {"operator_emails", "weekly_digest", "hour_local"}, 0, 23, "operator_emails.weekly_digest.hour_local");
    requireRange(settings, {"operator_emails", "alerting", "dedupe_window_minutes"}, 1, INT64_MAX,
                 "operator_emails.alerting.dedupe_window_minutes");
    requireRange(settings, {"operator_emails", "alerting", "repeat_after_hours"}, 1, INT64_MAX,
                 "operator_emails.alerting.repeat_after_hours");
    requireRange(settings, {"operator_emails", "alerting", "health_poll_seconds"}, 15, INT64_MAX,
                 "operator_emails.alerting.health_poll_seconds");
    // Both servers refuse connections past these caps; there is no "unlimited" value.
    requireRange(settings, {"websocket_server", "max_connections"}, 1, 1'000'000, "websocket_server.max_connections");
    requireRange(settings, {"http_preview_server", "max_connections"}, 1, 1'000'000,
                 "http_preview_server.max_connections");
    requireNonEmpty(settings, {"operator_emails", "weekly_digest", "timezone"}, "operator_emails.weekly_digest.timezone");
    requireNonEmpty(settings, {"email", "resend", "endpoint"}, "email.resend.endpoint");
    requireNonEmpty(settings, {"email", "ses", "region"}, "email.ses.region");
    try {
        const auto next = withSettings(settings);
        // A default that names no profile would fail every CreateBucket of the credentials that follow it.
        if (const auto& profile = next.s3_gateway.default_upstream_profile;
            !profile.empty() && profile != vh::config::Registry::get().s3_gateway.default_upstream_profile &&
            !db::query::s3::Gateway::getUpstreamProfileByName(profile))
            throw Invalid("s3_gateway.default_upstream_profile: there is no upstream profile named '" + profile +
                          "' (vh s3-gateway upstream list)");
        validateEmail(next);
        // Which executables the daemon runs is not a console/CLI setting: the operator edits config.yaml (and the
        // runner only executes root-owned helpers in root-owned directories either way).
        if (next.preview.derive.helper_dir != vh::config::Registry::get().preview.derive.helper_dir)
            throw Invalid("preview.derive.helper_dir cannot be changed here; set it in /etc/vaulthalla/config.yaml");
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Invalid(std::string("invalid settings: ") + e.what());
    }
}

namespace {

std::string mfaPolicyJoined(const std::vector<std::string>& items) {
    std::string out;
    for (const auto& i : items) out += (out.empty() ? "" : ",") + i;
    return out;
}

// auth.mfa / auth.webauthn changed (#360, design 7.1): the sessions are re-judged at next use (policy epoch), the
// change is audited as auth.mfa.policy.change, and a weakening is mailed to the security recipients.
void recordMfaPolicyChange(const Actor& actor, const vh::config::AuthConfig& from, const vh::config::AuthConfig& to) {
    if (!auth::mfa::policy::policyChanged(from, to)) return;
    auth::session::assurance::policyChanged();
    const auto weakened = auth::mfa::policy::weakenings(from, to);
    vh::audit::record({.action = "auth.mfa.policy.change", .actor_id = actor->id, .actor = actor->name(),
                       .details = {{"from", from.mfa.policy}, {"to", to.mfa.policy},
                                   {"admin_webauthn_only", to.mfa.admin_webauthn_only},
                                   {"admin_device_bound_only", to.mfa.admin_device_bound_only},
                                   {"rp_id_changed", from.webauthn.rp_id != to.webauthn.rp_id},
                                   {"weakened", mfaPolicyJoined(weakened)}}},
                      "[ops::config] " + actor->name() + " changed the MFA policy: " + from.mfa.policy + " -> " +
                          to.mfa.policy + (weakened.empty() ? "" : " (weakened: " + mfaPolicyJoined(weakened) + ")"),
                      weakened.empty() ? spdlog::level::info : spdlog::level::warn);
    if (weakened.empty()) return;
    std::vector<std::pair<std::string, std::string>> facts{
        {"Changed by", actor->name()},
        {"Policy", from.mfa.policy + " -> " + to.mfa.policy},
        {"Admins: passkeys only", std::string(from.mfa.admin_webauthn_only ? "on" : "off") + " -> " +
                                      (to.mfa.admin_webauthn_only ? "on" : "off")},
        {"Admins: device-bound passkeys only", std::string(from.mfa.admin_device_bound_only ? "on" : "off") + " -> " +
                                                   (to.mfa.admin_device_bound_only ? "on" : "off")},
        {"Weakened", mfaPolicyJoined(weakened)}};
    if (from.webauthn.rp_id != to.webauthn.rp_id)
        facts.emplace_back("Passkey relying party", from.webauthn.rp_id + " -> " + to.webauthn.rp_id);
    notifications::account::send({
        .event = "mfa.policy_weakened",
        .title = "MFA policy weakened",
        .summary = "The server's multi-factor sign-in policy was changed so that it protects less than before.",
        .facts = std::move(facts),
        .advice = "If nobody meant to do this, restore the setting in Settings > Security and review the audit trail.",
        .to_user = false,
    });
}

// The settings that differ, as dotted names; a list counts as one setting.
void changedSettings(const nlohmann::json& from, const nlohmann::json& to, const std::string& name,
                     std::vector<std::string>& out) {
    if (!from.is_object() || !to.is_object()) {
        if (from != to) out.push_back(name);
        return;
    }
    for (const auto& [key, value] : to.items())
        changedSettings(from.contains(key) ? from.at(key) : nlohmann::json(), value, name + "." + key, out);
    for (const auto& [key, value] : from.items())
        if (!to.contains(key)) changedSettings(value, nlohmann::json(), name + "." + key, out);
}

// Whether a security notice reaches the security recipients (notifications/AccountSecurity.hpp, OperatorEmailService).
bool securityNoticesOn(const vh::config::EmailConfig& email, const vh::config::OperatorEmailsConfig& operators) {
    return email.enabled && email.provider != vh::config::EmailProviderKind::None && operators.enabled &&
           operators.security_alerts.enabled && !operators.recipients.security.empty();
}

int64_t missingFrom(const std::vector<std::string>& some, const std::vector<std::string>& all) {
    return std::ranges::count_if(some, [&](const std::string& s) { return std::ranges::find(all, s) == all.end(); });
}

// The email settings changed, on whichever surface: who, over which channel and from which paired device, which
// settings by name, and what became of the security notices. Never an address or a key.
void recordEmailChange(const Actor& actor, const vh::config::EmailConfig& emailWas,
                       const vh::config::OperatorEmailsConfig& operatorsWere, const Config& now) {
    std::vector<std::string> changed;
    changedSettings(emailWas, now.email, "email", changed);
    changedSettings(operatorsWere, now.operator_emails, "operator_emails", changed);
    if (changed.empty()) return;

    std::string names;
    for (const auto& name : changed) names += (names.empty() ? "" : ",") + name;
    const auto& security = now.operator_emails.recipients.security;
    const auto& securityWas = operatorsWere.recipients.security;
    const auto removed = missingFrom(securityWas, security);
    const bool on = securityNoticesOn(now.email, now.operator_emails);
    const bool quieter = removed > 0 || (!on && securityNoticesOn(emailWas, operatorsWere));

    nlohmann::json details{{"changed", names}, {"security_notices", on},
                           {"security_recipients_added", missingFrom(security, securityWas)},
                           {"security_recipients_removed", removed}};
    std::string from;
    if (const auto* scope = auth::stepup::Scope::current()) {
        details["channel"] = std::string(auth::stepup::to_string(scope->channel()));
        if (const auto& peer = scope->session() ? scope->session()->devicePeer() : nullptr; peer && peer->deviceRowId) {
            details["device"] = *peer->deviceRowId;
            from = " from the paired device " + peer->shortId();
        }
    }
    vh::audit::record({.action = "email.settings.change", .actor_id = actor->id, .actor = actor->name(),
                       .details = std::move(details)},
                      "[ops::config] " + actor->name() + " changed the email settings" + from + ": " + names +
                          (on ? "" : " (no security recipient is notified now)"),
                      quieter ? spdlog::level::warn : spdlog::level::info);
}

}

Config saveSettings(const Actor& actor, const nlohmann::json& settings) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
    validateSettings(settings);
    auth::stepup::require(auth::stepup::Family::Settings);
    const auto before = vh::config::Registry::get().auth;
    const auto emailBefore = vh::config::Registry::get().email;
    const auto operatorsBefore = vh::config::Registry::get().operator_emails;
    auto next = withSettings(settings);
    // design/core/identity-gates.md: switching the node-wide identity check off needs a verified session.
    if (before.identity_check.all_vaults && !next.auth.identity_check.all_vaults)
        auth::identity::requireVerifiedForChange(std::nullopt);
    requireSesSession(emailBefore.ses, next.email.ses);
    auto out = commit(actor, std::move(next));
    sesSignInChanged(actor, emailBefore.ses, out.email.ses);
    recordMfaPolicyChange(actor, before, out.auth);
    recordEmailChange(actor, emailBefore, operatorsBefore, out);
    return out;
}

Config saveEmailSettings(const Actor& actor, const nlohmann::json& patch) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
    if (!patch.is_object()) throw Invalid("email settings must be an object of sections");
    nlohmann::json settings = vh::config::Registry::get();
    for (const auto* section : {"email", "operator_emails"})
        if (patch.contains(section)) settings[section].merge_patch(patch.at(section));
    validateSettings(settings);
    const Config asked(settings);
    if (asked.email.resend.endpoint != vh::config::Registry::get().email.resend.endpoint)
        auth::stepup::require(auth::stepup::Family::Settings);
    else
        auth::stepup::requireForEmailSettings();
    requireSesSession(vh::config::Registry::get().email.ses, asked.email.ses);
    // Only the two sections, on the settings as they are now: asking AWS takes seconds, and what someone else changed
    // meanwhile stays.
    auto next = vh::config::Registry::get();
    const auto emailBefore = std::exchange(next.email, asked.email);
    const auto operatorsBefore = std::exchange(next.operator_emails, asked.operator_emails);
    auto out = commit(actor, next);
    sesSignInChanged(actor, emailBefore.ses, out.email.ses);
    recordEmailChange(actor, emailBefore, operatorsBefore, out);
    return out;
}

void setTrash(const Actor& actor, const vh::config::TrashConfig& trash) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
    vh::config::validateTrash(trash);
    (void)commit(actor, vh::config::Registry::get(), false, &trash);
}

Config saveGuideSettings(const Actor& actor, const std::string& questions, const std::function<void(Config&)>& set) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
    const auto was = vh::config::Registry::get();
    auto next = was;
    set(next);
    std::string changed;
    for (const auto& change : vh::config::file::changes(vh::config::writableSections(was), vh::config::writableSections(next))) {
        if (!setup_guide::isGuideKey(change.name()))
            throw std::logic_error("the setup guide may not change " + change.name());
        changed += (changed.empty() ? "" : ",") + change.name();
    }
    if (changed.empty()) return was;
    validateSettings(nlohmann::json(next));
    // The address passkeys belong to comes from the client: a device doesn't get to choose it on its session alone.
    const bool passkeysChange = was.auth.webauthn.rp_id != next.auth.webauthn.rp_id || was.auth.webauthn.origins != next.auth.webauthn.origins;
    if (!passkeysChange && !guideKeepsLess(was, next) && auth::mfa::policy::weakenings(was.auth, next.auth).empty())
        auth::stepup::requireForSetupGuide();
    else
        auth::stepup::require(auth::stepup::Family::Settings);
    auto out = commit(actor, next);
    recordMfaPolicyChange(actor, was.auth, out.auth);

    nlohmann::json details{{"questions", questions}, {"changed", changed}};
    if (const auto* scope = auth::stepup::Scope::current()) {
        details["channel"] = std::string(auth::stepup::to_string(scope->channel()));
        if (const auto& peer = scope->session() ? scope->session()->devicePeer() : nullptr; peer && peer->deviceRowId)
            details["device"] = *peer->deviceRowId;
    }
    vh::audit::record({.action = "setup.guide.change", .actor_id = actor->id, .actor = actor->name(), .details = details},
                      "[ops::config] " + actor->name() + " changed settings in the setup guide: " + changed);
    return out;
}

Config setDeviceRemote(const Actor& actor, const bool enabled) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may turn remote device connections on or off");
    auto next = vh::config::Registry::get();
    if (enabled && !next.device_server.remote)
        auth::stepup::require(auth::stepup::Family::DeviceTrust, std::string("device.remote.enable"));
    next.device_server.remote = enabled;
    return commit(actor, next);
}

Config setPricingSourcePolicy(const Actor& actor, const vh::config::PricingSourcePolicy policy) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may choose the pricing source");
    if (policy == vh::config::PricingSourcePolicy::Undecided)
        throw Invalid("choose sovereign or cloud-fallback; a pricing source cannot be un-chosen");
    auto next = vh::config::Registry::get();
    if (next.pricing.source_policy == policy) return next;
    next.pricing.source_policy = policy;
    return commit(actor, next);
}

Config setGatewayEnabled(const Actor& actor, const bool enabled) {
    requireActor(actor);
    using Perm = rbac::permission::admin::S3GatewayPermissions;
    if (!actor->isSuperAdmin() && !rbac::resolver::Admin::has<Perm>({.user = actor, .permission = Perm::ManageService}))
        throw Denied("admin.s3_gateway.manage_service is required to enable or disable the S3 gateway");
    auto next = vh::config::Registry::get();
    next.s3_gateway.enabled = enabled;
    return commit(actor, next, true);
}

}
