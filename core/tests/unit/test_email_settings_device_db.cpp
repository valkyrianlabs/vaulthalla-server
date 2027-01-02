// vh-test-tier: db-only
// email.config.update from a paired Mac (Cooper, 2026-12-26; ops::config::saveEmailSettings), DB-backed, through the ws
// handlers under each caller's own step-up scope: a full-access device connected directly changes the email settings on
// its account's rights and leaves an audit record naming the device and the settings, never an address; no other setting
// goes through that door, not even one that changed while AWS was asked, nor the address the stored Resend key is sent to; scoped and relayed devices, agents and
// accounts that aren't super admins are refused; the console steps up as before; the recovery cooldown still holds.
#include "../helpers/aws_sessions.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/parity.hpp"
#include "../helpers/terminal.hpp"
#include "../helpers/web_session.hpp"

#include "audit/Trail.hpp"
#include "auth/mfa/Recovery.hpp"
#include "config/Registry.hpp"
#include "crypto/secrets/Manager.hpp"
#include "db/Transactions.hpp"
#include "device/ServerIdentity.hpp"
#include "email/providers/ResendProvider.hpp"
#include "email/providers/SesProvider.hpp"
#include "ops/Config.hpp"
#include "ops/Error.hpp"
#include "protocols/device/Service.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/handler/Email.hpp"
#include "protocols/ws/handler/Settings.hpp"
#include "runtime/Deps.hpp"
#include "runtime/Manager.hpp"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <pqxx/pqxx>

#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vh::ops::config::test_email_settings_device_db {

using namespace vh::test::web;
namespace h = protocols::ws::handler;
namespace stepup = auth::stepup;

class EmailSettingsDeviceDb : public vh::test::db::Suite {
protected:
    AuthRuntime auth_{{.level = auth::mfa::policy::Level::Optional}};

    static void SetUpTestSuite() {
        if (!setUpDbSuite("email_settings_device")) return;
        // Saves go to a private copy, never the tree's config.yaml.
        previousConfigPath = paths::configPath;
        if (std::filesystem::exists(previousConfigPath))
            std::filesystem::copy_file(previousConfigPath, root / "config.yaml",
                                       std::filesystem::copy_options::overwrite_existing);
        paths::configPath = root / "config.yaml";
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        paths::configPath = previousConfigPath;
        tearDownDbSuite();
    }
    inline static std::filesystem::path previousConfigPath;

    static json current() { return vh::config::Registry::get(); }

    static json withoutEmail(json settings) {
        settings.erase("email");
        settings.erase("operator_emails");
        return settings;
    }

    static json setup() {
        return {{"email", {{"enabled", true}, {"provider", "resend"}, {"from", "Vault <vault@mail.test>"}}},
                {"operator_emails",
                 {{"enabled", true},
                  {"recipients", {{"alerts", {"ops@mail.test"}}, {"security", {"ops@mail.test", "night@mail.test"}}}}}}};
    }

    static Answer update(const SessionPtr& s, const json& patch) {
        return run(s, [&] { return h::Email::updateConfig(patch, s); });
    }

    // The details of `user`'s newest `action`, or null.
    static json lastAudit(const UserPtr& user, const std::string& action) {
        EXPECT_TRUE(vh::audit::Trail::instance()->flushNow());
        return db::Transactions::exec("email settings audit", [&](pqxx::work& txn) {
            const auto rows = txn.exec("SELECT details FROM audit_event WHERE actor_id = $1 AND action = $2 "
                                       "ORDER BY seq DESC LIMIT 1",
                                       pqxx::params{user->id, action});
            return rows.empty() ? json() : json::parse(rows.front().front().as<std::string>());
        });
    }

    static Paired device(const UserPtr& user, const std::string& scope, const bool relayed, const bool pairedViaRelay) {
        auto d = pairedDevice(user);
        d.session->close();
        d.peer->scope = scope;
        d.peer->relayed = relayed;
        d.peer->pairedViaRelay = pairedViaRelay;
        d.session = reconnect(d, user);
        return d;
    }
};

TEST_F(EmailSettingsDeviceDb, AFullAccessMacChangesThemOnItsOwnSessionAndLeavesATrace) {
    const auto admin = newUser("super_admin");
    const auto mac = pairedDevice(admin);
    const auto before = current();

    auto patch = setup();
    patch["websocket_server"] = {{"max_connections", 5}};  // ignored: not an email section
    patch["auth"] = {{"mfa", {{"policy", "off"}}}};
    const auto saved = update(mac.session, patch);
    ASSERT_TRUE(saved.ok) << saved.code << " " << saved.message;
    EXPECT_EQ(current().at("email").at("provider"), "resend");
    EXPECT_EQ(current().at("operator_emails").at("recipients").at("security"), json({"ops@mail.test", "night@mail.test"}));
    EXPECT_EQ(withoutEmail(current()), withoutEmail(before)) << "another setting changed through email.config.update";
    EXPECT_TRUE(mac.session->stepUp().grants().empty());

    const auto grant = lastAudit(admin, "auth.stepup.grant");
    EXPECT_EQ(grant.value("method", ""), "device_session");
    EXPECT_EQ(grant.value("family", ""), "settings");
    EXPECT_EQ(grant.value("target", ""), "email.config.update");
    auto change = lastAudit(admin, "email.settings.change");
    ASSERT_TRUE(change.is_object());
    EXPECT_EQ(change.at("device"), mac.row.id);
    EXPECT_EQ(change.at("channel"), "device");
    EXPECT_EQ(change.at("changed"), "email.enabled,email.provider,email.from,operator_emails.recipients.alerts,"
                                    "operator_emails.recipients.security");
    EXPECT_EQ(change.at("security_notices"), true);
    EXPECT_EQ(change.at("security_recipients_added"), 2);
    EXPECT_EQ(change.at("security_recipients_removed"), 0);
    EXPECT_EQ(change.dump().find('@'), std::string::npos) << "addresses don't belong in the trail: " << change.dump();

    // Fewer security notices: allowed, and the trail says so.
    ASSERT_TRUE(update(mac.session, {{"operator_emails", {{"security_alerts", {{"enabled", false}}},
                                                          {"recipients", {{"security", {"ops@mail.test"}}}}}}}).ok);
    change = lastAudit(admin, "email.settings.change");
    EXPECT_EQ(change.at("changed"), "operator_emails.recipients.security,operator_emails.security_alerts.enabled");
    EXPECT_EQ(change.at("security_notices"), false);
    EXPECT_EQ(change.at("security_recipients_removed"), 1);
    mac.session->close();
}

TEST_F(EmailSettingsDeviceDb, NoOtherSettingGoesThroughThatDoor) {
    const auto admin = newUser("super_admin");
    const auto mac = pairedDevice(admin);
    const auto before = current();
    const auto refused = [&](const Answer& a, const std::string& what) {
        EXPECT_EQ(a.code, "step_up_required") << what;
        EXPECT_EQ(a.data.value("family", ""), "settings") << what;
        EXPECT_EQ(a.data.value("methods", json()), json({"console_approval"})) << what;
        EXPECT_EQ(current(), before) << what << " changed the settings";
    };
    for (const auto& [what, patch] : std::vector<std::pair<std::string, json>>{
             {"settings.update with another setting", {{"websocket_server", {{"max_connections", 5}}}}},
             {"settings.update with the same email settings", setup()}})
        refused(run(mac.session, [&] { return h::Settings::update(patch, mac.session); }), what);

    // The stored Resend key is sent to this address: choosing it would be a way to read the key.
    auto patch = setup();
    patch["email"]["resend"] = {{"endpoint", "https://elsewhere.test/emails"}};
    refused(update(mac.session, patch), "a new Resend endpoint");
    EXPECT_TRUE(lastAudit(admin, "email.settings.change").is_null());

    patch["email"]["resend"] = before.at("email").at("resend");
    const auto same = update(mac.session, patch);
    EXPECT_TRUE(same.ok) << "the endpoint it already has: " << same.code << " " << same.message;
    mac.session->close();
}

// Saving an SES sign-in asks AWS for a session first, which takes seconds. A save that wrote back the settings as they
// were before would undo what someone else changed meanwhile.
TEST_F(EmailSettingsDeviceDb, WhatChangedWhileAwsWasAskedStays) {
    const auto admin = newUser("super_admin");
    const auto mac = pairedDevice(admin);
    vh::test::aws_sessions::Fake aws;
    aws.identity = [&](const vh::aws::RolesAnywhere& c, const vl::sigv4::TimePoint at) {
        auto cfg = vh::config::Registry::get();
        cfg.websocket.max_connections = 77;
        vh::config::Registry::set(cfg);
        return aws.certificates.issue(c.subject.empty() ? "email" : c.subject, at);
    };
    const auto roles = vh::test::aws_sessions::config("email");
    auto patch = setup();
    patch["email"]["provider"] = "ses";
    patch["email"]["ses"] = {{"auth", "roles_anywhere"},
                             {"roles_anywhere", {{"trust_anchor_arn", roles.trust_anchor_arn},
                                                 {"profile_arn", roles.profile_arn}, {"role_arn", roles.role_arn}}}};
    const auto saved = update(mac.session, patch);
    ASSERT_TRUE(saved.ok) << saved.code << " " << saved.message;
    ASSERT_FALSE(aws.requests.empty()) << "AWS wasn't asked";
    EXPECT_EQ(current().at("email").at("ses").at("auth"), "roles_anywhere");
    EXPECT_EQ(current().at("websocket_server").at("max_connections"), 77);
    mac.session->close();
}

// Roles Anywhere replaces the stored access key: the trail says it was cleared, and nothing of it.
TEST_F(EmailSettingsDeviceDb, AClearedSecretIsToldAsClearedWithoutItsValue) {
    const auto admin = newUser("super_admin");
    const auto mac = pairedDevice(admin);
    const vh::test::aws_sessions::Fake aws;
    auto keys = vh::config::Registry::get();
    keys.email.ses.auth = vh::aws::AuthMode::AccessKey;
    keys.email.ses.roles_anywhere.reset();
    vh::config::Registry::set(keys);
    setEmailSecrets(admin, {.ses_access_key_id = "AKIAWASHERE", .ses_secret_access_key = "hunter2-hunter2"});
    EXPECT_EQ(lastAudit(admin, "email.settings.change").value("changed", ""), "email.ses.access_key_id,email.ses.secret_access_key");

    const auto roles = vh::test::aws_sessions::config("email");
    const auto saved = update(mac.session, {{"email", {{"ses", {{"auth", "roles_anywhere"},
                                                                {"roles_anywhere", {{"trust_anchor_arn", roles.trust_anchor_arn},
                                                                                    {"profile_arn", roles.profile_arn},
                                                                                    {"role_arn", roles.role_arn}}}}}}}});
    ASSERT_TRUE(saved.ok) << saved.code << " " << saved.message;
    using Ses = email::providers::SesProvider;
    EXPECT_FALSE(runtime::Deps::get().secretsManager->hasSecret(Ses::kAccessKeySecret));
    EXPECT_FALSE(runtime::Deps::get().secretsManager->hasSecret(Ses::kSecretKeySecret));
    EXPECT_TRUE(vh::audit::Trail::instance()->flushNow());
    const auto told = db::Transactions::exec("cleared secret", [&](pqxx::work& txn) {
        std::vector<std::string> out;
        for (const auto& row : txn.exec("SELECT message, details FROM audit_event WHERE actor_id = $1 ORDER BY seq", pqxx::params{admin->id}))
            out.push_back(row[0].as<std::string>() + row[1].as<std::string>());
        return out;
    });
    int cleared = 0;
    for (const auto& event : told) {
        EXPECT_EQ(event.find("AKIAWASHERE"), std::string::npos) << event;
        EXPECT_EQ(event.find("hunter2"), std::string::npos) << event;
        if (event.find("email.ses.access_key_id (cleared), email.ses.secret_access_key (cleared)") != std::string::npos) ++cleared;
    }
    EXPECT_EQ(cleared, 1);
    mac.session->close();
}

// `vh email provider resend set` and `ses set`: with --yes the key is still asked for, and without a terminal read.
TEST_F(EmailSettingsDeviceDb, AProviderKeyIsTypedOrReadAlsoWithYes) {
    using test::terminal::At;
    const auto admin = newUser("super_admin");
    const auto router = vh::test::parity::shellRouter();
    protocols::shell::commands::registerEmailCommands(router);
    const auto& secrets = runtime::Deps::get().secretsManager;
    const auto vh = [&](const std::string& line, const std::vector<std::string>& answers, const At at) {
        const auto seen = test::terminal::run([&](const protocols::shell::CommandCall& call) {
            return router->executeLine(line, admin, call.io, std::nullopt, std::nullopt, call.secrets);
        }, {}, answers, at);
        EXPECT_TRUE(seen.result);
        for (const auto& secret : answers) {
            const auto all = seen.text + (seen.result ? seen.result->stdout_text + seen.result->stderr_text : "");
            EXPECT_EQ(all.find(secret), std::string::npos) << line;
        }
        return seen;
    };
    constexpr auto* kResend = email::providers::ResendProvider::kApiKeySecret;
    EXPECT_EQ(vh("email provider resend set", {"re_first"}, At::Terminal).result->exit_code, 0);
    EXPECT_EQ(secrets->getSecret(kResend), "re_first");
    EXPECT_EQ(vh("email provider resend set --yes", {"re_second"}, At::TerminalWithoutQuestions).result->exit_code, 0);
    EXPECT_EQ(secrets->getSecret(kResend), "re_second");
    EXPECT_EQ(vh("email provider resend set --yes", {"re_third"}, At::Pipe).result->exit_code, 0);
    EXPECT_EQ(secrets->getSecret(kResend), "re_third");

    // A stored one isn't replaced without a yes, and nobody is there to ask.
    const auto stored = vh("email provider resend set", {"re_fourth"}, At::Pipe);
    EXPECT_NE(stored.result->exit_code, 0);
    EXPECT_EQ(stored.asked, 0u);
    EXPECT_NE(stored.result->stderr_text.find("already stored; add --yes to replace it"), std::string::npos) << stored.result->stderr_text;
    EXPECT_EQ(secrets->getSecret(kResend), "re_third");
    // No client to read from, such as one that turned questions off.
    const auto none = router->executeLine("email provider resend set --yes", admin);
    EXPECT_NE(none.stderr_text.find("on standard input: vh email provider resend set"), std::string::npos) << none.stderr_text;

    const auto ses = vh("email provider ses set --access --secret --yes", {"AKIAEXAMPLE", "a-secret-access-key"}, At::Pipe);
    EXPECT_EQ(ses.result->exit_code, 0) << ses.result->stderr_text;
    using Ses = email::providers::SesProvider;
    EXPECT_EQ(secrets->getSecret(Ses::kAccessKeySecret), "AKIAEXAMPLE");
    EXPECT_EQ(secrets->getSecret(Ses::kSecretKeySecret), "a-secret-access-key");
    for (const auto* line : {"email provider resend set --yes --api-key re_argument", "email provider ses set --yes --secret --access AKIAARGUMENT",
                             "email provider ses set --yes --access --secret a-secret-argument"}) {
        const auto refused = vh(line, {"re_piped", "piped"}, At::Pipe);
        EXPECT_NE(refused.result->exit_code, 0) << line;
        EXPECT_EQ(refused.asked, 0u) << line;
        EXPECT_NE(refused.result->stderr_text.find(" takes no value"), std::string::npos) << refused.result->stderr_text;
        EXPECT_EQ(refused.result->stderr_text.find("argument"), std::string::npos) << refused.result->stderr_text;
    }
    EXPECT_EQ(secrets->getSecret(kResend), "re_third");
    EXPECT_EQ(secrets->getSecret(Ses::kAccessKeySecret), "AKIAEXAMPLE");
    EXPECT_EQ(secrets->getSecret(Ses::kSecretKeySecret), "a-secret-access-key");
    const auto which = vh("email provider ses set --yes", {"AKIAOTHER"}, At::Pipe);
    EXPECT_EQ(which.asked, 0u);
    EXPECT_NE(which.result->stderr_text.find("--access --secret"), std::string::npos) << which.result->stderr_text;
}

// Saved, and the port is somebody else's: the change is told, and that it doesn't work yet.
TEST_F(EmailSettingsDeviceDb, AListenerThatCantTakeItsNewPortIsTold) {
    const auto admin = newUser("super_admin");
    boost::asio::io_context io;
    const boost::asio::ip::tcp::acceptor taken(io, {boost::asio::ip::address_v4::loopback(), 0});
    const auto before = vh::config::Registry::get();
    auto cfg = before;
    cfg.device_server.enabled = false;
    vh::config::Registry::set(cfg);
    const auto listener = runtime::Manager::instance().getDeviceServer();
    const auto identity = vh::device::currentServerIdentity();
    listener->setIdentityForTesting(vh::device::ServerIdentity::generate());
    listener->start();

    cfg.device_server.enabled = true;
    cfg.device_server.port = taken.local_endpoint().port();
    cfg.device_server.remote = false;
    (void)commitForTesting(admin, cfg);
    EXPECT_TRUE(listener->listenerStatus().error);
    listener->stop();
    listener->setIdentityForTesting(identity);
    // Stopped, it wants no port: the next change of device_server must not be told as one that doesn't work.
    EXPECT_FALSE(listener->listenerStatus().error) << *listener->listenerStatus().error;
    cfg.device_server.enabled = false;
    (void)commitForTesting(admin, cfg);
    vh::config::Registry::set(before);

    EXPECT_TRUE(vh::audit::Trail::instance()->flushNow());
    const auto told = db::Transactions::exec("listener event", [&](pqxx::work& txn) {
        std::vector<std::vector<std::string>> out;
        for (const auto& row : txn.exec("SELECT outcome, message, details FROM audit_event WHERE actor_id = $1 AND action = 'ops.config' "
                                        "ORDER BY seq", pqxx::params{admin->id}))
            out.push_back({row[0].as<std::string>(), row[1].as<std::string>(), row[2].as<std::string>()});
        return out;
    });
    ASSERT_EQ(told.size(), 3u);
    EXPECT_EQ(told[0][0], "success");
    EXPECT_NE(told[0][1].find("changed device_server: enabled from off to on, port from "), std::string::npos) << told[0][1];
    EXPECT_EQ(told[1][0], "failure");
    EXPECT_NE(told[1][1].find("changed in device_server is saved but doesn't work yet: "), std::string::npos) << told[1][1];
    const auto details = json::parse(told[1][2]);
    EXPECT_EQ(details.at("section"), "device_server");
    EXPECT_EQ(details.at("effect"), "failed");
    EXPECT_EQ(told[2][0], "success");
    EXPECT_NE(told[2][1].find("device_server.enabled from on to off"), std::string::npos) << told[2][1];
}

TEST_F(EmailSettingsDeviceDb, EveryOtherCallerIsHeldToWhatItWas) {
    const auto admin = newUser("super_admin");
    const auto before = current();
    for (const auto& d : {device(admin, "write", false, false), device(admin, "read", false, false),
                          device(admin, "destructive", true, false), device(admin, "destructive", false, true)}) {
        const auto what = d.peer->scope + (d.peer->relayed ? " relayed" : "") +
                          (d.peer->pairedViaRelay ? " paired through the relay" : "");
        EXPECT_EQ(update(d.session, setup()).code, "step_up_required") << what;
        d.session->close();
    }
    {
        const stepup::Scope agent(stepup::Channel::Agent);
        EXPECT_THROW((void)saveEmailSettings(admin, setup()), ops::StepUpRequired) << "an agent";
    }
    // The account's own right decides first: a full-access Mac of someone who isn't a super admin.
    const auto plain = newUser("unprivileged");
    const auto theirMac = pairedDevice(plain);
    EXPECT_EQ(update(theirMac.session, setup()).code, "denied");
    {
        const stepup::Scope scope(theirMac.session);
        EXPECT_THROW((void)saveEmailSettings(plain, setup()), ops::Denied);
    }
    theirMac.session->close();
    {   // A recovery cooldown holds a Mac back like any settings change.
        const auth::mfa::recovery::CooldownSourceForTesting cooling(
            [](uint32_t) { return std::optional<int64_t>(4102444800); });  // 2100-01-01
        const auto mac = pairedDevice(admin);
        EXPECT_EQ(update(mac.session, setup()).code, "recovery_cooldown");
        mac.session->close();
    }
    EXPECT_EQ(current(), before);

    // The console steps up, then saves; its record names no device.
    const auto web = connect();
    ASSERT_TRUE(login(admin, web).ok);
    const auto asked = update(web, setup());
    EXPECT_EQ(asked.code, "step_up_required");
    EXPECT_EQ(asked.data.value("family", ""), "settings");
    EXPECT_EQ(current(), before);
    web->stepUp().addGrant(grantFor(web, stepup::Family::Settings));
    const auto saved = update(web, setup());
    ASSERT_TRUE(saved.ok) << saved.code << " " << saved.message;
    auto change = lastAudit(admin, "email.settings.change");
    EXPECT_EQ(change.at("channel"), "web");
    EXPECT_FALSE(change.contains("device"));

    // `vh email ...` saves the whole document: recorded too, and a save that changes no email setting isn't.
    {
        const stepup::Scope host(stepup::Channel::Host);
        auto settings = current();
        settings["email"]["enabled"] = false;
        (void)saveSettings(admin, settings);
        change = lastAudit(admin, "email.settings.change");
        EXPECT_EQ(change.at("channel"), "host");
        EXPECT_EQ(change.at("changed"), "email.enabled");
        settings["websocket_server"]["max_connections"] = 77;
        (void)saveSettings(admin, settings);
        EXPECT_EQ(lastAudit(admin, "email.settings.change"), change);
    }
}

}
