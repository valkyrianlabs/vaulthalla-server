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
#include "email/providers/ResendProvider.hpp"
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
#include "protocols/ws/Session.hpp"
#include "runtime/Deps.hpp"
#include "runtime/Manager.hpp"
#include "storage/s3/pricing/PriceCatalogService.hpp"

#include <fmt/format.h>

#include <paths.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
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

bool isUnset(const std::optional<YAML::Node>& value) {
    return !value || value->IsNull() || (value->IsScalar() ? value->Scalar().empty() : value->size() == 0);
}

// "https://name:password@host": an address is told, what is in it to sign in with isn't.
std::string withoutUserinfo(std::string text) {
    const auto scheme = text.find("://");
    if (scheme == std::string::npos) return text;
    const auto begin = scheme + 3;
    const auto at = text.find_last_of('@', text.find_first_of("/?#", begin));
    return at == std::string::npos || at < begin ? text : text.replace(begin, at - begin, "(not told)");
}

// A value of config.yaml as a sentence has it.
std::string valueInWords(const std::optional<YAML::Node>& value) {
    if (!value || value->IsNull()) return "not set";
    if (vh::config::isUntold(*value)) return "(not told)";
    if (value->IsScalar()) {
        const auto& text = value->Scalar();
        return text == "true" ? "on" : text == "false" ? "off" : text.empty() ? "not set" : withoutUserinfo(text);
    }
    if (value->size() == 0) return "none";
    std::string out;
    if (value->IsMap())
        for (const auto& entry : *value) out += (out.empty() ? "" : " ") + entry.first.Scalar() + " " + valueInWords(entry.second);
    else
        for (const auto& entry : *value) out += (out.empty() ? "" : " + ") + valueInWords(entry);
    return out;
}

std::string untoldInWords(const bool wasSet, const bool isSet) {
    return isSet ? std::string(wasSet ? "(changed" : "(set") + ", its value is not told)" : "(cleared)";
}

// What the server reads once when it starts. The console says the same of those it shows (web/src/features/settings/schema.ts).
bool waitsForRestart(const std::string& name) {
    static constexpr std::array<std::string_view, 22> kAtStart{
        "websocket_server.enabled", "websocket_server.host", "websocket_server.port",
        "http_preview_server.enabled", "http_preview_server.host", "http_preview_server.port",
        "database.", "logging.", "lockbox.", "auditing.audit_log.",
        "auditing.trail.syslog", "auditing.trail.syslog_facility", "services.db_sweeper.",
        "services.connection_lifecycle_manager.unauthenticated_timeout_seconds",
        "services.connection_lifecycle_manager.sweep_interval_seconds", "sync.worker_threads", "sync.max_concurrent_passes",
        "transfer.commit_workers", "preview.media.integrity", "preview.media.remote", "preview.derive.failure_ttl_hours",
        "preview.derive.max_concurrency"};
    return std::ranges::any_of(kAtStart, [&](const std::string_view key) {
        return key.ends_with('.') ? name.starts_with(key) : name == key;
    });
}

// One setting that differs, by its name in config.yaml and in words: "from on to off", "(set, its value is not told)".
struct ChangedSetting {
    std::string name;
    std::string words;
    bool atStart{};
    [[nodiscard]] std::string section() const { return name.substr(0, name.find('.')); }
};

std::vector<ChangedSetting> changedSettings(const Config& was, const Config& now) {
    const auto before = vh::config::markedSections(was);
    // The gateway listens where it did until it is started again, which switching it on does.
    const bool gatewayStays = was.s3_gateway.enabled && now.s3_gateway.enabled;
    std::vector<ChangedSetting> out;
    for (const auto& change : vh::config::file::changes(before, vh::config::markedSections(now))) {
        const auto old = vh::config::file::at(before, change.path);
        const bool hidden = (old && vh::config::isUntold(*old)) || (change.value && vh::config::isUntold(*change.value));
        const auto name = change.name();
        out.push_back({.name = name,
                       .words = hidden ? untoldInWords(!isUnset(old), !isUnset(change.value))
                                       : "from " + valueInWords(old) + " to " + valueInWords(change.value),
                       .atStart = waitsForRestart(name) ||
                                  (gatewayStays && (name == "s3_gateway.host" || name == "s3_gateway.port"))});
    }
    return out;
}

// Of one section or, with full names, of any.
ToldChange told(const std::vector<ChangedSetting>& settings, const std::string& section = {}) {
    ToldChange out;
    std::string words;
    for (const auto& s : settings) {
        out.settings += (out.settings.empty() ? "" : ",") + s.name;
        if (s.atStart) out.after_restart += (out.after_restart.empty() ? "" : ",") + s.name;
        words += (words.empty() ? "" : ", ") + (section.empty() ? s.name : s.name.substr(section.size() + 1)) + " " + s.words;
    }
    out.text = (section.empty() ? "" : section + (settings.size() == 1 ? "." : ": ")) + words;
    return out;
}

std::vector<ToldChange> toldBySection(const std::vector<ChangedSetting>& settings) {
    std::vector<std::pair<std::string, std::vector<ChangedSetting>>> sections;
    for (const auto& s : settings) {
        if (sections.empty() || sections.back().first != s.section()) sections.push_back({s.section(), {}});
        sections.back().second.push_back(s);
    }
    std::vector<ToldChange> out;
    for (const auto& [section, changed] : sections) out.push_back(told(changed, section));
    return out;
}

// Over which channel (console: web, `vh`: host, Desktop: device, an AI app: agent) and from which paired device. The words for a
// message, when it was a device.
std::string addChannel(nlohmann::json& details) {
    const auto* scope = auth::stepup::Scope::current();
    if (!scope) return {};
    details["channel"] = std::string(auth::stepup::to_string(scope->channel()));
    const auto& peer = scope->session() ? scope->session()->devicePeer() : nullptr;
    if (!peer || !peer->deviceRowId) return {};
    details["device"] = *peer->deviceRowId;
    return " from the paired device " + peer->shortId();
}

// Whether what was saved works already, for the details and the message.
std::string addEffect(nlohmann::json& details, const ToldChange& change) {
    details["effect"] = change.after_restart.empty() ? "now" : "after_restart";
    if (change.after_restart.empty()) return {};
    details["after_restart"] = change.after_restart;
    if (change.after_restart == change.settings) return " (works after a restart)";
    return " (after a restart: " + change.after_restart + ")";
}

void recordChange(const Actor& actor, const std::string& action, const std::string& what, const ToldChange& change,
                  nlohmann::json details = nlohmann::json::object()) {
    details["changed"] = change.settings;
    addChannel(details);
    const auto effect = addEffect(details, change);
    vh::audit::record({.action = action, .actor_id = actor->id, .actor = actor->name(), .details = std::move(details)},
                      "[ops::config] " + actor->name() + " " + what + change.text + effect);
}

std::string mfaPolicyJoined(const std::vector<std::string>& items) {
    std::string out;
    for (const auto& i : items) out += (out.empty() ? "" : ",") + i;
    return out;
}

// auth.mfa / auth.webauthn changed (#360, design 7.1): the sessions are re-judged at next use (policy epoch), the
// change is audited as auth.mfa.policy.change, and a weakening is mailed to the security recipients.
void recordMfaPolicyChange(const Actor& actor, const vh::config::AuthConfig& from, const vh::config::AuthConfig& to,
                           const ToldChange& change) {
    auth::session::assurance::policyChanged();
    const auto weakened = auth::mfa::policy::weakenings(from, to);
    nlohmann::json details{{"from", from.mfa.policy}, {"to", to.mfa.policy},
                           {"admin_webauthn_only", to.mfa.admin_webauthn_only},
                           {"admin_device_bound_only", to.mfa.admin_device_bound_only},
                           {"rp_id_changed", from.webauthn.rp_id != to.webauthn.rp_id},
                           {"weakened", mfaPolicyJoined(weakened)}, {"changed", change.settings}};
    addChannel(details);
    (void)addEffect(details, change);
    vh::audit::record({.action = "auth.mfa.policy.change", .actor_id = actor->id, .actor = actor->name(), .details = std::move(details)},
                      "[ops::config] " + actor->name() + " changed the MFA policy: " + change.text +
                          (weakened.empty() ? "" : " (weakened: " + mfaPolicyJoined(weakened) + ")"),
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

// Whether a security notice reaches the security recipients (notifications/AccountSecurity.hpp, OperatorEmailService).
bool securityNoticesOn(const vh::config::EmailConfig& email, const vh::config::OperatorEmailsConfig& operators) {
    return email.enabled && email.provider != vh::config::EmailProviderKind::None && operators.enabled &&
           operators.security_alerts.enabled && !operators.recipients.security.empty();
}

int64_t missingFrom(const std::vector<std::string>& some, const std::vector<std::string>& all) {
    return std::ranges::count_if(some, [&](const std::string& s) { return std::ranges::find(all, s) == all.end(); });
}

// The email settings changed, on whichever surface: who, over which channel and from which paired device, which
// settings, and what became of the security notices. Never an address or a key.
void recordEmailChange(const Actor& actor, const Config& was, const Config& now, const ToldChange& change) {
    const auto& security = now.operator_emails.recipients.security;
    const auto& securityWas = was.operator_emails.recipients.security;
    const auto removed = missingFrom(securityWas, security);
    const bool on = securityNoticesOn(now.email, now.operator_emails);
    const bool quieter = removed > 0 || (!on && securityNoticesOn(was.email, was.operator_emails));

    nlohmann::json details{{"changed", change.settings}, {"security_notices", on},
                           {"security_recipients_added", missingFrom(security, securityWas)},
                           {"security_recipients_removed", removed}};
    const auto from = addChannel(details);
    (void)addEffect(details, change);
    vh::audit::record({.action = "email.settings.change", .actor_id = actor->id, .actor = actor->name(),
                       .details = std::move(details)},
                      "[ops::config] " + actor->name() + " changed the email settings" + from + ": " + change.text +
                          (on ? "" : " (no security recipient is notified now)"),
                      quieter ? spdlog::level::warn : spdlog::level::info);
}

void recordTrashChange(const Actor& actor, const vh::config::TrashConfig& was, const vh::config::TrashConfig& now, const ToldChange& change) {
    const auto text = [](const vh::config::TrashConfig& c) {
        return fmt::format("keep {}, max_size {}, low_space {}", vh::config::keepTimeToString(c.keep),
                           vh::config::diskShareToString(c.max_size), vh::config::diskShareToString(c.low_space));
    };
    nlohmann::json details{{"from", text(was)}, {"to", text(now)}, {"changed", change.settings}};
    addChannel(details);
    (void)addEffect(details, change);
    vh::audit::record({.action = "trash.server.set", .actor_id = actor->id, .actor = actor->name(), .details = std::move(details)},
                      "[trash] " + actor->name() + " set the trash of this server: " + text(was) + " -> " + text(now));
}

// The settings auth::mfa::policy::policyChanged compares.
bool isSignInPolicy(const std::string& name) {
    static constexpr std::array<std::string_view, 4> kPolicy{"auth.mfa.policy", "auth.mfa.admin_webauthn_only",
                                                             "auth.mfa.admin_device_bound_only", "auth.webauthn.rp_id"};
    return std::ranges::find(kPolicy, name) != kPolicy.end();
}

std::vector<ChangedSetting> takeOut(std::vector<ChangedSetting>& from, const std::function<bool(const ChangedSetting&)>& which) {
    std::vector<ChangedSetting> out;
    std::ranges::copy_if(from, std::back_inserter(out), which);
    std::erase_if(from, which);
    return out;
}

// Everything that was saved, by whom, each setting once. What no event of its own takes is told by section, so a new section is, too.
// `questions`: the setup guide's, whose one event has all of an answer.
void recordSave(const Actor& actor, const Config& was, const Config& now, const std::string& questions) {
    auto changed = changedSettings(was, now);
    const auto email = takeOut(changed, [](const auto& s) { return s.section() == "email" || s.section() == "operator_emails"; });
    if (!email.empty()) recordEmailChange(actor, was, now, told(email));
    const auto trash = takeOut(changed, [](const auto& s) { return s.section() == "trash"; });
    if (!trash.empty()) recordTrashChange(actor, was.trash, now.trash, told(trash));

    auto rest = changed;
    const auto policy = takeOut(rest, [](const auto& s) { return isSignInPolicy(s.name); });
    if (!policy.empty()) recordMfaPolicyChange(actor, was.auth, now.auth, told(policy));
    if (!questions.empty() && !changed.empty())
        return recordChange(actor, "setup.guide.change", "changed in the setup guide ", told(changed), {{"questions", questions}});
    for (const auto& change : toldBySection(rest)) recordChange(actor, "ops.config", "changed ", change);
}

// The credentials email is sent with, by the names of EmailSecrets: what happened to each.
void recordEmailSecrets(const Actor& actor, const std::vector<ChangedSetting>& changed) {
    if (changed.empty()) return;
    const auto& now = vh::config::Registry::get();
    recordEmailChange(actor, now, now, told(changed));
}

// SES email changed how it signs in: the old session is dropped, and so is an access key Roles Anywhere has replaced.
void sesSignInChanged(const Actor& actor, const vh::config::SesEmailConfig& from, const vh::config::SesEmailConfig& to) {
    using Ses = email::providers::SesProvider;
    if (sesUsesRolesAnywhere(from) && (!sesUsesRolesAnywhere(to) || from.roles_anywhere != to.roles_anywhere))
        aws::sessions().forget(aws::emailRolesAnywhere(*from.roles_anywhere));
    if (from.auth == to.auth) return;
    const auto& secrets = runtime::Deps::get().secretsManager;
    if (!secrets || !sesUsesRolesAnywhere(to)) return;
    std::vector<ChangedSetting> cleared;
    for (const auto& [key, name] : {std::pair{Ses::kAccessKeySecret, "email.ses.access_key_id"},
                                    std::pair{Ses::kSecretKeySecret, "email.ses.secret_access_key"}}) {
        if (!secrets->hasSecret(key)) continue;
        secrets->removeSecret(key);
        cleared.push_back({.name = name, .words = untoldInWords(true, false)});
    }
    recordEmailSecrets(actor, cleared);
}

// Saved, but what it is for could not be put to work.
void recordNoEffect(const Actor& actor, const std::string& section, const std::string& why) {
    nlohmann::json details{{"section", section}, {"effect", "failed"}};
    addChannel(details);
    vh::audit::record({.action = "ops.config", .outcome = vh::audit::Outcome::Failure, .actor_id = actor->id, .actor = actor->name(),
                       .details = std::move(details)},
                      "[ops::config] what " + actor->name() + " changed in " + section + " is saved but doesn't work yet: " + why,
                      spdlog::level::warn);
}

struct Save {
    bool restartGateway = false;   // restart it even if s3_gateway.enabled is unchanged (the explicit enable/disable commands)
    const vh::config::TrashConfig* trash = nullptr;   // the only one that changes trash.*; everybody else keeps what config.yaml has,
                                                      // also after an edit by hand
    std::string questions{};   // the setup guide's
};

// The one way a setting is saved, and the one place that records it.
Config commit(const Actor& actor, Config next, const Save& how = {}) {
    next.trash = how.trash ? *how.trash : vh::config::Registry::trash(true);
    const auto was = vh::config::Registry::get();
    const bool sharingChanged = nlohmann::json(was.sharing) != nlohmann::json(next.sharing);
    try {
        vh::config::Registry::save(next);
    } catch (const vh::config::file::SaveError& e) {
        throw Error(e.what());
    }
    recordSave(actor, was, next, how.questions);
    sesSignInChanged(actor, was.email.ses, next.email.ses);
    // Share principals cached under the old switches (HTTP access, 15 s) must not outlive them.
    if (sharingChanged) {
        rbac::bumpPolicyEpoch();
        // The linked servers whose links go out here have to know its addresses.
        if (const auto links = vh::peer::linkService()) links->offerProxyToAll();
    }
    if (how.restartGateway || next.s3_gateway.enabled != was.s3_gateway.enabled) {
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
        if (const auto deviceServer = runtime::Manager::instance().getDeviceServer())
            if (const auto status = deviceServer->applyConfig(); status.error) recordNoEffect(actor, "device_server", *status.error);
    }
    return next;
}

// The settings a document asks to change, as the settings JSON names them; only names the server knows.
void askedSettings(const nlohmann::json& now, const nlohmann::json& asked, const std::string& name, std::string& out) {
    if (now == asked) return;
    if (!now.is_object() || !asked.is_object()) {
        if (!name.empty()) out += (out.empty() ? "" : ",") + name;
        return;
    }
    for (const auto& [key, value] : asked.items())
        if (now.contains(key)) askedSettings(now.at(key), value, name.empty() ? key : name + "." + key, out);
}

// Names only: what was wrong with a value may quote it, and the caller is told.
void refused(const Actor& actor, const std::string& settings, const vh::audit::Outcome outcome, const std::string& code,
             const std::string& why) {
    nlohmann::json details{{"asked", settings}, {"code", code}};
    const auto from = addChannel(details);
    const auto who = actor ? actor->name() : std::string("somebody who isn't signed in");
    vh::audit::record({.action = "ops.config", .outcome = outcome, .actor_id = actor ? std::optional<uint32_t>(actor->id) : std::nullopt,
                       .actor = actor ? actor->name() : std::string{}, .details = std::move(details)},
                      "[ops::config] " + who + " could not change " + (settings.empty() ? "settings" : settings) + from + ": " + why,
                      spdlog::level::warn);
}

}

std::vector<ToldChange> changesInWords(const Config& was, const Config& now) { return toldBySection(changedSettings(was, now)); }

Config commitForTesting(const Actor& actor, const Config& next) {
    const auto trash = next.trash;
    return commit(actor, next, {.trash = &trash});
}

void requireMayChange(const Actor& actor, const std::string& settings, const std::string& text) {
    if (actor && actor->isSuperAdmin()) return;
    refused(actor, settings, vh::audit::Outcome::Denied, "denied", "not allowed");
    requireActor(actor);
    throw Denied(text);
}

void recordRefusal(const Actor& actor, const std::function<std::string()>& settings, const std::function<void()>& write) {
    const auto tell = [&](const vh::audit::Outcome outcome, const std::string& code, const std::string& why) {
        std::string names;
        try {
            names = settings();
        } catch (const std::exception&) {
            names.clear();   // what was asked can't even be read
        }
        refused(actor, names, outcome, code, why);
    };
    using vh::audit::Outcome;
    try {
        write();
    } catch (const Denied&) {
        tell(Outcome::Denied, "denied", "not allowed");
        throw;
    } catch (const Refused&) {
        throw;   // asks for a step-up or an identity check: recorded where it is asked for
    } catch (const NeedsConfirmation&) {
        throw;
    } catch (const Invalid&) {
        tell(Outcome::Failure, "invalid", "a value isn't valid");
        throw;
    } catch (const Error&) {
        tell(Outcome::Failure, "not_saved", "it was not saved");
        throw;
    } catch (const std::exception&) {
        tell(Outcome::Failure, "fault", "something went wrong");
        throw;
    }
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

Config saveSettings(const Actor& actor, const nlohmann::json& settings) {
    Config out;
    const auto asked = [&] {
        std::string names;
        askedSettings(vh::config::Registry::get(), settings, "", names);
        return names;
    };
    recordRefusal(actor, asked, [&] {
        requireActor(actor);
        if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
        validateSettings(settings);
        auth::stepup::require(auth::stepup::Family::Settings);
        const auto was = vh::config::Registry::get();
        auto next = withSettings(settings);
        // design/core/identity-gates.md: switching the node-wide identity check off needs a verified session.
        if (was.auth.identity_check.all_vaults && !next.auth.identity_check.all_vaults)
            auth::identity::requireVerifiedForChange(std::nullopt);
        requireSesSession(was.email.ses, next.email.ses);
        out = commit(actor, std::move(next));
    });
    return out;
}

Config saveEmailSettings(const Actor& actor, const nlohmann::json& patch) {
    Config out;
    nlohmann::json settings = vh::config::Registry::get();
    const auto asked = [&] {
        std::string names;
        for (const auto* section : {"email", "operator_emails"})
            if (patch.is_object() && patch.contains(section)) askedSettings(settings.at(section), patch.at(section), section, names);
        return names.empty() ? std::string("email") : names;
    };
    recordRefusal(actor, asked, [&] {
        requireActor(actor);
        if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
        if (!patch.is_object()) throw Invalid("email.config.update payload must be an object");
        auto merged = settings;
        for (const auto* section : {"email", "operator_emails"})
            if (patch.contains(section)) merged[section].merge_patch(patch.at(section));
        validateSettings(merged);
        const Config wanted(merged);
        if (wanted.email.resend.endpoint != vh::config::Registry::get().email.resend.endpoint)
            auth::stepup::require(auth::stepup::Family::Settings);
        else
            auth::stepup::requireForEmailSettings();
        requireSesSession(vh::config::Registry::get().email.ses, wanted.email.ses);
        // Only the two sections, on the settings as they are now: asking AWS takes seconds, and what someone else changed
        // meanwhile stays.
        auto next = vh::config::Registry::get();
        next.email = wanted.email;
        next.operator_emails = wanted.operator_emails;
        out = commit(actor, next);
    });
    return out;
}

void setEmailSecrets(const Actor& actor, const EmailSecrets& secrets) {
    using email::providers::ResendProvider;
    using email::providers::SesProvider;
    struct One {
        const char* key;
        std::string name;
        const std::optional<std::string>& value;
    };
    const std::array<One, 3> all{{{ResendProvider::kApiKeySecret, "email.resend.api_key", secrets.resend_api_key},
                                  {SesProvider::kAccessKeySecret, "email.ses.access_key_id", secrets.ses_access_key_id},
                                  {SesProvider::kSecretKeySecret, "email.ses.secret_access_key", secrets.ses_secret_access_key}}};
    const auto asked = [&] {
        std::string names;
        for (const auto& s : all)
            if (s.value) names += (names.empty() ? "" : ",") + s.name;
        return names;
    };
    recordRefusal(actor, asked, [&] {
        requireActor(actor);
        if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
        for (const auto& s : all)
            if (s.value && s.value->empty()) throw Invalid(s.name + " cannot be empty");
        const auto& manager = runtime::Deps::get().secretsManager;
        if (!manager) throw std::runtime_error("secrets manager is unavailable");
        auth::stepup::require(auth::stepup::Family::Secrets);   // #359: a provider credential
        std::vector<ChangedSetting> changed;
        for (const auto& s : all) {
            if (!s.value) continue;
            const bool had = manager->hasSecret(s.key);
            try {
                if (had && manager->getSecret(s.key) == s.value) continue;
            } catch (const std::exception&) {
                // What is stored can't be opened any more: the new one replaces it.
            }
            manager->setSecret(s.key, *s.value);
            changed.push_back({.name = s.name, .words = untoldInWords(had, true)});
        }
        recordEmailSecrets(actor, changed);
    });
}

void setTrash(const Actor& actor, const vh::config::TrashConfig& trash) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
    vh::config::validateTrash(trash);
    (void)commit(actor, vh::config::Registry::get(), {.trash = &trash});
}

Config saveGuideSettings(const Actor& actor, const std::string& questions, const std::function<void(Config&)>& set) {
    Config out;
    std::string changed;
    recordRefusal(actor, [&] { return changed; }, [&] {
        requireActor(actor);
        if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
        const auto was = vh::config::Registry::get();
        auto next = was;
        set(next);
        for (const auto& change : changedSettings(was, next)) {
            if (!setup_guide::isGuideKey(change.name)) throw std::logic_error("the setup guide may not change " + change.name);
            changed += (changed.empty() ? "" : ",") + change.name;
        }
        if (changed.empty()) {
            out = was;
            return;
        }
        validateSettings(nlohmann::json(next));
        // The address passkeys belong to comes from the client: a device doesn't get to choose it on its session alone.
        const bool passkeysChange = was.auth.webauthn.rp_id != next.auth.webauthn.rp_id || was.auth.webauthn.origins != next.auth.webauthn.origins;
        if (!passkeysChange && !guideKeepsLess(was, next) && auth::mfa::policy::weakenings(was.auth, next.auth).empty())
            auth::stepup::requireForSetupGuide();
        else
            auth::stepup::require(auth::stepup::Family::Settings);
        out = commit(actor, next, {.questions = questions});
    });
    return out;
}

Config setDeviceRemote(const Actor& actor, const bool enabled) {
    Config out;
    recordRefusal(actor, [] { return std::string("device_server.remote"); }, [&] {
        requireActor(actor);
        if (!actor->isSuperAdmin()) throw Denied("only super admins may turn remote device connections on or off");
        auto next = vh::config::Registry::get();
        if (enabled && !next.device_server.remote)
            auth::stepup::require(auth::stepup::Family::DeviceTrust, std::string("device.remote.enable"));
        next.device_server.remote = enabled;
        out = commit(actor, next);
    });
    return out;
}

Config setPricingSourcePolicy(const Actor& actor, const vh::config::PricingSourcePolicy policy) {
    Config out;
    recordRefusal(actor, [] { return std::string("pricing.source_policy"); }, [&] {
        requireActor(actor);
        if (!actor->isSuperAdmin()) throw Denied("only super admins may choose the pricing source");
        if (policy == vh::config::PricingSourcePolicy::Undecided)
            throw Invalid("choose sovereign or cloud-fallback; a pricing source cannot be un-chosen");
        out = vh::config::Registry::get();
        if (out.pricing.source_policy == policy) return;
        out.pricing.source_policy = policy;
        out = commit(actor, out);
    });
    return out;
}

Config setGatewayEnabled(const Actor& actor, const bool enabled) {
    Config out;
    recordRefusal(actor, [] { return std::string("s3_gateway.enabled"); }, [&] {
        requireActor(actor);
        using Perm = rbac::permission::admin::S3GatewayPermissions;
        if (!actor->isSuperAdmin() && !rbac::resolver::Admin::has<Perm>({.user = actor, .permission = Perm::ManageService}))
            throw Denied("admin.s3_gateway.manage_service is required to enable or disable the S3 gateway");
        auto next = vh::config::Registry::get();
        next.s3_gateway.enabled = enabled;
        out = commit(actor, next, {.restartGateway = true});
    });
    return out;
}

}
