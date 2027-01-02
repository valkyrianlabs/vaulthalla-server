// The setup guide without a server: every key of config.yaml is sorted, the texts hold together, and each choice writes its
// own setting and nothing else.

#include "config/Config.hpp"
#include "config/File.hpp"
#include "config/config_yaml.hpp"
#include "ops/SetupGuide.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace vh::test_setup_guide {

namespace guide = ops::setup_guide;
namespace file = config::file;
using config::Config;
using json = nlohmann::json;

// Said in the guide without being asked: the texts of questions and the list of open things name them.
const std::vector<std::string> kSaid{"auth.refresh_token_expiry_days", "email.enabled"};

// Only in the documentation (docs/reference/configuration.md). Spelled out key by key on purpose: a new key must fail here,
// so that somebody decides whether a new administrator should be asked about it, told about it, or neither.
const std::vector<std::string> kReference{
    // Addresses, ports, connections
    "websocket_server.enabled", "websocket_server.host", "websocket_server.port", "websocket_server.max_connections",
    "websocket_server.allowed_origins", "http_preview_server.enabled", "http_preview_server.host",
    "http_preview_server.port", "http_preview_server.max_connections", "http_preview_server.max_preview_size",
    "device_server.enabled", "device_server.port", "device_server.max_connections",
    "device_server.advertise.interfaces", "device_server.advertise.include_ipv6",
    "device_server.advertise.exclude_interfaces", "device_server.advertise.hostnames",
    "device_server.advertise.public", "services.connection_lifecycle_manager.unauthenticated_timeout_seconds",
    "services.connection_lifecycle_manager.sweep_interval_seconds", "services.db_sweeper.sweep_interval_minutes",
    // Database
    "database.host", "database.port", "database.name", "database.user", "database.pool_size",
    // Uploads, fine tuning
    "transfer.part_default_bytes", "transfer.part_min_bytes", "transfer.max_part_bytes",
    "transfer.max_parts_in_flight", "transfer.max_session_files", "transfer.commit_workers",
    "transfer.session_max_age_hours",
    // S3 gateway, once it is on
    "s3_gateway.host", "s3_gateway.port", "s3_gateway.max_connections", "s3_gateway.max_body_size",
    "s3_gateway.require_sigv4", "s3_gateway.allow_path_style", "s3_gateway.allow_virtual_hosted_style",
    "s3_gateway.default_bucket_mode", "s3_gateway.default_api_exclusive", "s3_gateway.default_upstream_profile",
    "s3_gateway.reapply_upstream_profile_changes", "s3_gateway.multipart.min_part_size",
    "s3_gateway.multipart.abort_after_days", "s3_gateway.synthetic_local_request_cost_usd.list",
    "s3_gateway.synthetic_local_request_cost_usd.head", "s3_gateway.synthetic_local_request_cost_usd.get",
    "s3_gateway.synthetic_local_request_cost_usd.put", "s3_gateway.synthetic_local_request_cost_usd.delete",
    "s3_gateway.synthetic_local_request_cost_usd.copy", "s3_gateway.synthetic_local_request_cost_usd.downloaded_gb",
    "s3_gateway.synthetic_local_request_cost_usd.uploaded_gb",
    // Sign-in, fine tuning
    "auth.access_token_expiry_minutes", "auth.webauthn.rp_name", "auth.mfa.admin_webauthn_only",
    "auth.mfa.admin_device_bound_only", "auth.mfa.step_up_ttl_seconds", "auth.identity_check.idle_seconds",
    "lockbox.default_expiry_days", "lockbox.max_expiry_days", "lockbox.sealed_retention_days",
    "lockbox.max_active_per_user",
    // Keys and startup
    "secrets.tpm_pcr_policy", "secrets.allow_development_file_backend", "dev.enabled",
    // Sync and vault upkeep
    "sync.event_audit_retention_days", "sync.event_audit_max_entries", "sync.worker_threads",
    "sync.max_concurrent_passes", "sync.replicas.experimental", "vaults.format_conversion.enabled",
    "vaults.format_conversion.max_mib_per_second", "vaults.format_conversion.max_cpu_percent",
    "vaults.format_conversion.pass_interval", "vaults.layout_migration.cleanup_wait_days",
    "vaults.remote_attach.max_passes", "vaults.read_grants.max_per_vault", "vaults.read_grants.gateway_endpoint",
    "vaults.opaque.max_retained_generations", "vaults.opaque.retained_generations", "vaults.smart_versioning.limit_gb",
    // The quota for what is handed out for linked servers, once there is one
    "sharing.enable_max_share_bandwidth", "sharing.max_share_bandwidth_period", "sharing.max_share_bandwidth_volume",
    // Prices and other servers
    "pricing.enabled", "pricing.storage_rates_api.base_url", "pricing.storage_rates_api.timeout_ms",
    "pricing.storage_rates_api.signature_public_key_path", "pricing.storage_rates_api.fallback_artifact_base_urls",
    "discovery.max_hops", "discovery.accept_max_hops", "discovery.price_max_hops", "discovery.price_autodiscovery",
    "discovery.price_pair_max_hops", "cloud.storage.poll_minutes", "cloud.storage.default_retention_days",
    "cloud.storage.ended_grace_hours",
    // Previews, fine tuning
    "caching.thumbnails.formats", "caching.thumbnails.sizes", "caching.thumbnails.expiry_days",
    "preview.max_render_pixels", "preview.media.integrity", "preview.media.hwaccel", "preview.derive.helper_dir",
    "preview.derive.max_concurrency", "preview.derive.max_queue", "preview.derive.max_ram",
    "preview.derive.max_cpu_seconds", "preview.derive.wall_timeout_seconds", "preview.derive.max_output",
    "preview.derive.failure_ttl_hours", "preview.text.max_edit_bytes",
    // Statistics, logs, history
    "stats_snapshots.enabled", "stats_snapshots.runtime_interval_seconds",
    "stats_snapshots.gauge_observation_interval_seconds", "stats_snapshots.vault_interval_seconds",
    "stats_snapshots.rollup_5m_retention_days", "auditing.audit_log.retention_days",
    "auditing.audit_log.rotate_size", "auditing.audit_log.rotate_interval", "auditing.audit_log.compression",
    "auditing.audit_log.strict_retention", "auditing.trail.head_interval_minutes", "auditing.trail.syslog",
    "auditing.trail.syslog_facility", "auditing.encryption_waivers.retention_days",
    "logging.log_levels.console_log_level", "logging.log_levels.file_log_level",
    "logging.log_levels.subsystem_levels.auth", "logging.log_levels.subsystem_levels.cloud",
    "logging.log_levels.subsystem_levels.crypto", "logging.log_levels.subsystem_levels.db",
    "logging.log_levels.subsystem_levels.filesystem", "logging.log_levels.subsystem_levels.fuse",
    "logging.log_levels.subsystem_levels.http", "logging.log_levels.subsystem_levels.runtime",
    "logging.log_levels.subsystem_levels.shell", "logging.log_levels.subsystem_levels.storage",
    "logging.log_levels.subsystem_levels.sync", "logging.log_levels.subsystem_levels.thumb",
    "logging.log_levels.subsystem_levels.types", "logging.log_levels.subsystem_levels.vaulthalla",
    "logging.log_levels.subsystem_levels.websocket",
    // Email, once it is on
    "email.provider", "email.from", "email.reply_to", "email.base_url", "email.resend.endpoint", "email.ses.region",
    "email.ses.endpoint", "email.ses.auth", "email.ses.roles_anywhere", "operator_emails.enabled",
    "operator_emails.recipients.alerts", "operator_emails.recipients.weekly", "operator_emails.recipients.security",
    "operator_emails.alerting.enabled", "operator_emails.alerting.min_severity",
    "operator_emails.alerting.dedupe_window_minutes", "operator_emails.alerting.repeat_after_hours",
    "operator_emails.alerting.health_poll_seconds", "operator_emails.alerting.send_recovery",
    "operator_emails.weekly_digest.enabled", "operator_emails.weekly_digest.weekday",
    "operator_emails.weekly_digest.hour_local", "operator_emails.weekly_digest.timezone",
    "operator_emails.security_alerts.enabled", "operator_emails.security_alerts.admin_role_changes",
    // One switch per fix, beside the one for all
    "fixes.rules.outage_cleared", "fixes.rules.sign_in_again", "fixes.rules.plan_again", "fixes.rules.use_region", "fixes.rules.restart_sync",
    // Vault defaults
    "vaults.s3.default_remote_sync_strategy", "vaults.s3.default_remote_conflict_policy",
    "auditing.files_trashed.retention_days",
};

void leaves(const YAML::Node& node, const std::string& name, std::set<std::string>& out) {
    if (!node.IsMap() || node.size() == 0) {
        if (!name.empty()) out.insert(name);
        return;
    }
    for (const auto& member : node) {
        const auto key = member.first.as<std::string>();
        leaves(member.second, name.empty() ? key : name + "." + key, out);
    }
}

// What the shipped file names and what the daemon can write. Settings that are only written once somebody uses them are
// switched on here; one the daemon reads but never writes has to be named. Add to both when you add such a key.
std::set<std::string> everyKey() {
    std::set<std::string> out;
    leaves(YAML::Load(file::read(std::filesystem::path(VH_TEST_ASSETS_DIR).parent_path().parent_path() / "deploy" / "config" /
                                 "config.yaml")),
           "", out);
    Config used;
    used.websocket.allowed_origins = {"https://files.example.com"};
    used.email.ses.roles_anywhere = aws::RolesAnywhere{};
    leaves(config::writableSections(used), "", out);
    // The Roles Anywhere block is one setting.
    std::erase_if(out, [](const std::string& key) { return key.starts_with("email.ses.roles_anywhere."); });
    out.insert({"email.ses.roles_anywhere", "mount.mode"});
    return out;
}

TEST(SetupGuide, EveryKeyOfTheConfigIsSortedOnce) {
    std::map<std::string, int> sorted;
    for (const auto& q : guide::questions()) for (const auto& key : q.keys) ++sorted[key];
    for (const auto& step : guide::steps()) for (const auto& f : step.facts) for (const auto& key : f.keys) ++sorted[key];
    for (const auto& f : guide::facts()) for (const auto& key : f.keys) ++sorted[key];
    for (const auto& key : kSaid) ++sorted[key];
    for (const auto& key : kReference) ++sorted[key];

    const auto known = everyKey();
    for (const auto& key : known)
        EXPECT_TRUE(sorted.contains(key)) << key << " is new: make it a question or a fact of the setup guide "
                                             "(core/src/ops/SetupGuideList.cpp), or add it to kReference here";
    for (const auto& [key, times] : sorted) {
        EXPECT_EQ(times, 1) << key << " is sorted more than once";
        EXPECT_TRUE(known.contains(key)) << key << " is no longer in config.yaml: take it out of the guide";
    }
}

TEST(SetupGuide, TheListHoldsTogether) {
    std::set<std::string> ids, stepIds;
    for (const auto& step : guide::steps()) EXPECT_TRUE(stepIds.insert(step.id).second);
    for (const auto& q : guide::questions()) {
        SCOPED_TRACE(q.id);
        EXPECT_TRUE(ids.insert(q.id).second);
        EXPECT_LE(q.id.size(), 32u) << "setup_guide.question is VARCHAR(32)";
        EXPECT_TRUE(stepIds.contains(q.step));
        for (const auto& text : {q.name, q.title, q.text, q.keep_in_mind}) EXPECT_FALSE(text.empty());
        EXPECT_GE(q.choices.size(), 2u);
        EXPECT_LE(q.choices.size(), 4u);
        std::set<std::string> choices;
        for (const auto& c : q.choices) {
            EXPECT_TRUE(choices.insert(c.id).second);
            for (const auto& text : {c.title, c.text, c.answer}) EXPECT_FALSE(text.empty());
        }
        EXPECT_TRUE(q.recommended.empty() || choices.contains(q.recommended));
    }
    EXPECT_THROW((void)guide::question("nonsense"), ops::Invalid);
}

TEST(SetupGuide, AChoiceWritesItsOwnKeysAndReadsBackAsItself) {
    for (const auto& q : guide::questions()) {
        if (!q.set) continue;
        for (const auto& from : q.choices)
            for (const auto& to : q.choices) {
                SCOPED_TRACE(q.id + ": " + from.id + " -> " + to.id);
                Config was;
                q.set(was, from.id);
                EXPECT_EQ(q.now(was), from.id);
                auto next = was;
                q.set(next, to.id);
                EXPECT_EQ(q.now(next), to.id);
                for (const auto& change : file::changes(config::writableSections(was), config::writableSections(next)))
                    EXPECT_NE(std::ranges::find(q.keys, change.name()), q.keys.end()) << "it also changes " << change.name();
            }
    }
}

// A new server starts with what the guide recommends, except where only the person can decide.
TEST(SetupGuide, AFreshConfigIsWhatTheGuideRecommends) {
    guide::Situation fresh;
    fresh.passkey_host = "files.example.com";
    std::set<std::string> changed;
    for (const auto& q : guide::questions())
        if (guide::recommendedChange(q, fresh)) changed.insert(q.id);
    EXPECT_EQ(changed, (std::set<std::string>{"passkeys", "prices", "cost_warning"}));
}

TEST(SetupGuide, RecommendedNeverLowersAProtection) {
    guide::Situation strict;
    strict.config.trash.keep = std::chrono::days(30);
    strict.config.vaults.retention_window = std::chrono::days(30);
    strict.config.auth.mfa.policy = "all";
    strict.config.auth.webauthn.rp_id = "old.example.com";
    strict.config.auth.webauthn.origins = {"https://old.example.com"};
    strict.config.services.connection_lifecycle_manager.idle_timeout_minutes = 5;
    strict.config.device_server.remote = true;
    strict.config.sharing.enabled = false;
    strict.config.pricing.source_policy = config::PricingSourcePolicy::SovereignWithCloudFallback;
    strict.config.auditing.trail.retention_days = std::chrono::days(3650);
    strict.passkey_host = "files.example.com";
    strict.vaults = 1;
    strict.versions.emplace();
    strict.versions->enabled = true;
    strict.versions->keep_last = 50;
    strict.warn_above = "5";
    for (const auto& q : guide::questions()) EXPECT_FALSE(guide::recommendedChange(q, strict)) << q.id;

    guide::Situation loose;
    loose.config.trash.keep = std::chrono::seconds(0);
    loose.config.vaults.retention_window = std::chrono::minutes(5);
    loose.config.auth.mfa.policy = "optional";
    loose.config.services.connection_lifecycle_manager.idle_timeout_minutes = 0;
    EXPECT_EQ(guide::recommendedChange(guide::question("trash"), loose), "day");
    EXPECT_EQ(guide::recommendedChange(guide::question("deleted_vaults"), loose), "day");
    EXPECT_EQ(guide::recommendedChange(guide::question("second_step"), loose), "admins");
    EXPECT_EQ(guide::recommendedChange(guide::question("idle"), loose), "minutes_30");
}

const json& questionIn(const json& shown, const std::string& id) {
    for (const auto& step : shown.at("steps"))
        for (const auto& q : step.at("questions"))
            if (q.at("id") == id) return q;
    throw std::out_of_range(id);
}

const json& choiceIn(const json& question, const std::string& id) {
    for (const auto& c : question.at("choices"))
        if (c.at("id") == id) return c;
    throw std::out_of_range(id);
}

TEST(SetupGuide, ShowsWhatIsSetAndFillsInTheTexts) {
    guide::Situation now;
    now.config.vaults.retention_window = std::chrono::hours(6);
    now.config.device_server.port = 40000;
    now.vaults = 1;
    now.vault_id = 7;
    now.vault_name = "Family";
    now.vault_has_bucket = true;
    now.keys_exist = true;
    now.versions = recovery::LocalVersioningPolicy{};
    now.warn_above = "12.5";
    const auto shown = guide::render(now, {.status = "later", .question = "idle", .answers = {{"deleted_vaults", "day"}, {"vault", "bucket"}}});

    EXPECT_EQ(shown.at("status"), "later");
    EXPECT_EQ(shown.at("question"), "idle");
    EXPECT_EQ(shown.at("total"), guide::questions().size());
    EXPECT_EQ(shown.at("answered"), 2) ;
    for (const auto* name : {"{host}", "{signin_days}", "{device_port}", "{amount}", "{vault}", "{your_vault}"})
        EXPECT_EQ(shown.dump().find(name), std::string::npos) << name << " wasn't filled in";

    // A value the guide doesn't offer is shown as it is, never as a choice.
    EXPECT_EQ(questionIn(shown, "deleted_vaults").at("current"), "");
    EXPECT_EQ(questionIn(shown, "deleted_vaults").at("answer"), "6 hours");
    EXPECT_EQ(questionIn(shown, "vault").at("answer"), "Family, in a bucket as well");
    EXPECT_EQ(questionIn(shown, "cost_warning").at("answer"), "Above 12.5 dollars a month");
    EXPECT_NE(choiceIn(questionIn(shown, "desktop"), "yes").at("text").get<std::string>().find("40000"), std::string::npos);
    EXPECT_NE(choiceIn(questionIn(shown, "passkeys"), "yes").at("unavailable"), "");

    std::vector<std::string> open;
    for (const auto& item : shown.at("open")) open.push_back(item.at("id"));
    EXPECT_EQ(open, (std::vector<std::string>{"keys", "backup", "email"}));
}

// Clicking Continue all the way: a new server gets the recommendations, one that was in use keeps what it has.
TEST(SetupGuide, OpensWithWhatIsSetOnAServerThatWasInUse) {
    guide::Situation now;
    now.passkey_host = "files.example.com";
    now.config.auth.mfa.policy = "optional";
    for (const auto& q : guide::questions()) {
        SCOPED_TRACE(q.id);
        EXPECT_EQ(guide::preselected(q, {.fresh = false}, now), guide::current(q, now).first);
        if (q.id != "keys" && q.id != "versions") {
            EXPECT_EQ(guide::preselected(q, {.fresh = true}, now), q.recommended);
        }
        const auto set = guide::current(q, now).first;
        if (!set.empty()) {
            EXPECT_EQ(guide::preselected(q, {.fresh = true, .answers = {{q.id, set}}}, now), set) << "answered";
        }
    }
    EXPECT_EQ(guide::preselected(guide::question("keys"), {.answers = {{"keys", "command"}}}, now), "command");
}

// A new install comes with one vault: it still has to be looked at. Several mean that somebody has been here before.
TEST(SetupGuide, TheVaultQuestionKnowsTheVaultThatIsThere) {
    const auto& q = guide::question("vault");
    guide::Situation now;
    EXPECT_FALSE(guide::answered(q, {}, now));
    EXPECT_EQ(guide::current(q, now).first, "");
    now.vaults = 1;
    now.vault_id = 1;
    now.vault_name = "Admin Default Vault";
    EXPECT_FALSE(guide::answered(q, {}, now));
    EXPECT_EQ(guide::current(q, now).first, "disk");
    EXPECT_EQ(guide::unavailable(q, "bucket", now), "");
    EXPECT_NE(questionIn(guide::render(now, {}), "vault").at("text").get<std::string>().find("“Admin Default Vault”"), std::string::npos);
    now.vaults = 3;
    now.vault_id.reset();
    EXPECT_TRUE(guide::answered(q, {}, now));
    EXPECT_NE(guide::unavailable(q, "disk", now), "");
}

// Somebody chose it: the guide shows it, counts it and never asks anyone to give it up.
TEST(SetupGuide, AValueOfItsOwnIsAnsweredAndStays) {
    guide::Situation now;
    now.vaults = 2;
    now.config.trash.keep = std::chrono::hours(12);
    now.config.vaults.retention_window = std::chrono::hours(6);
    now.config.caching.max_size_bytes = 5 * units::kGB;
    now.config.services.connection_lifecycle_manager.idle_timeout_minutes = 45;
    now.config.auditing.trail.retention_days = std::chrono::days(400);
    for (const auto* id : {"trash", "deleted_vaults", "previews", "idle", "history", "versions"}) {
        SCOPED_TRACE(id);
        const auto& q = guide::question(id);
        EXPECT_TRUE(guide::answered(q, {}, now));
        // An answer from before the file was edited doesn't come back.
        for (const auto& c : q.choices) EXPECT_EQ(guide::preselected(q, {.answers = {{q.id, c.id}}}, now), "");
    }
    // With several vaults, too, every question can be answered.
    json answers = json::object();
    for (const auto& q : guide::questions())
        if (!guide::answered(q, {}, now)) answers[q.id] = q.choices.front().id;
    const auto shown = guide::render(now, {.status = "started", .answers = answers});
    EXPECT_EQ(shown.at("answered"), shown.at("total"));
}

TEST(SetupGuide, LeavesABudgetAloneThatIsMoreThanAWarning) {
    const auto& q = guide::question("cost_warning");
    guide::Situation now;
    now.warn_above = "20";
    EXPECT_EQ(guide::unavailable(q, "off", now), "");
    now.budget_limits = true;
    EXPECT_NE(guide::unavailable(q, "off", now), "");
    EXPECT_EQ(guide::unavailable(q, "on", now), "");
    guide::Situation euros;
    euros.budget_other = "Above 50 EUR a month";
    EXPECT_EQ(guide::current(q, euros), (std::pair<std::string, std::string>{"", "Above 50 EUR a month"}));
    for (const auto& c : q.choices) EXPECT_NE(guide::unavailable(q, c.id, euros), "");
    EXPECT_TRUE(guide::answered(q, {}, euros));
    EXPECT_FALSE(guide::recommendedChange(q, euros));
}

TEST(SetupGuide, AServerOnAMacDoesNotOfferToLookPricesUp) {
    guide::Situation mac;
    mac.looks_up_prices = false;
    const auto& q = guide::question("prices");
    EXPECT_NE(guide::unavailable(q, "self", mac), "");
    EXPECT_EQ(guide::unavailable(q, "cloud", mac), "");
    EXPECT_FALSE(guide::recommendedChange(q, mac));
}

TEST(SetupGuide, PasskeysNeedANameWithHttps) {
    EXPECT_EQ(guide::passkeyHost("https://files.example.com"), "files.example.com");
    EXPECT_EQ(guide::passkeyHost("https://files.example.com:8443"), "files.example.com");
    for (const auto* origin : {"http://files.example.com", "https://192.0.2.7", "https://192.0.2.7:8443", "https://[2001:db8::1]",
                               "https://", "", "files.example.com", "https://files.example.com/console"})
        EXPECT_EQ(guide::passkeyHost(origin), "") << origin;
}

}
