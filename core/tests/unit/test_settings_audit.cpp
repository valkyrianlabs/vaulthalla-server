// Every change of a setting leaves an event in the audit trail (ops::config, one place: commit). These tests walk every setting the
// server has, so a section or a setting that is added later can't be forgotten: it is told, or a test here fails.

#include "../helpers/config_leaves.hpp"
#include "../helpers/identities.hpp"
#include "config/Config.hpp"
#include "config/File.hpp"
#include "config/Registry.hpp"
#include "config/config_yaml.hpp"
#include "log/Registry.hpp"
#include "notifications/AccountSecurity.hpp"
#include "ops/Config.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/LogRedaction.hpp"
#include "rbac/role/Admin.hpp"
#include "runtime/Deps.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <spdlog/sinks/ostream_sink.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_settings_audit {

namespace fs = std::filesystem;
namespace file = config::file;
namespace ops_config = ops::config;
using json = nlohmann::json;
using config::Config;
using test::config_leaves::eachLeaf;

// Defaults, and a value for what the encoders leave out when it is empty.
Config everything() {
    Config c;
    c.websocket.allowed_origins = {"https://console.example.com"};
    c.email.ses.roles_anywhere = aws::RolesAnywhere{.trust_anchor_arn = "arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/a",
                                                    .profile_arn = "arn:aws:rolesanywhere:us-east-1:123456789012:profile/b",
                                                    .role_arn = "arn:aws:iam::123456789012:role/c",
                                                    .source = aws::CertificateSource::Files,
                                                    .certificate_path = "/etc/vaulthalla/ses.pem",
                                                    .private_key_path = "/etc/vaulthalla/ses.key",
                                                    .chain_path = "/etc/vaulthalla/ses-chain.pem"};
    c.auth.webauthn.rp_id = "example.com";
    c.auth.webauthn.origins = {"https://files.example.com"};
    return c;
}

// Values one of which every setting takes: of its own kind first, then words that mean something somewhere.
std::vector<YAML::Node> candidates(const YAML::Node& value) {
    std::vector<YAML::Node> out{test::config_leaves::other(value)};
    for (const auto* text : {"/etc/vaulthalla/other.pem", "files.example.com", "[{host: nas.example.com, port: 443, kind: wan}]", "[https://a.example.com, https://b.example.com]", "[256, 1024]", "1", "2", "3", "400", "5000", "2h", "3d", "1w",
                             "8MiB", "20GB", "7%", "optional", "all", "sovereign", "strict", "ranged", "off", "software", "full", "ids",
                             "none", "gzip", "debug", "trace", "error", "cache", "mirror", "ask", "keep_local", "remote", "upstream",
                             "resend", "ses", "critical", "friday", "Europe/Berlin", "local3", "roles_anywhere", "access_key", "file",
                             "another@example.com", "https://other.example.com", "other.example.com", "0.5"})
        out.push_back(YAML::Load(text));
    return out;
}

// `base` with that one setting changed, or nothing when no candidate does it.
std::optional<Config> changedAt(const Config& base, const YAML::Node& before, const std::vector<std::string>& path, const YAML::Node& value) {
    for (const auto& candidate : candidates(value)) {
        auto tree = YAML::Clone(before);
        file::put(tree, {path, candidate});
        // Only its section is read: the others are as they were.
        YAML::Node section(YAML::NodeType::Map);
        section[path.front()] = tree[path.front()];
        try {
            const auto read = config::writableSections(config::configFromText(YAML::Dump(section)))[path.front()];
            if (const auto made = file::changes(before[path.front()], read);
                made.size() != 1 || made.front().path != std::vector<std::string>(path.begin() + 1, path.end()))
                continue;
            auto next = config::configFromText(YAML::Dump(tree));
            next.trash = path.front() == "trash" ? next.trash : base.trash;
            return next;
        } catch (const std::exception&) {
            // not a value this setting takes
        }
    }
    return std::nullopt;
}

struct OneChange {
    std::vector<std::string> path;
    std::string name;
    Config next;
};

// These two can't change by themselves: one is always 60, the other comes and goes with its paths (below).
const std::set<std::string> kNotAlone{"stats_snapshots.runtime_interval_seconds", "email.ses.roles_anywhere.certificate_source"};

// Every setting of every section, each changed by itself. Made once: it reads a few thousand configurations.
const std::vector<OneChange>& eachChanged() {
    static const auto all = [] {
        const auto base = everything();
        const auto before = config::writableSections(base);
        std::vector<OneChange> out;
        eachLeaf(before, {}, [&](const auto& path, const YAML::Node& value) {
            const auto name = file::Change{path, {}}.name();
            if (kNotAlone.contains(name)) return;
            auto next = changedAt(base, before, path, value);
            EXPECT_TRUE(next) << "no value of candidates() changes " << name << ": add one it takes";
            if (next) out.push_back({path, name, std::move(*next)});
        });
        return out;
    }();
    return all;
}

TEST(SettingsAudit, AChangeOfAnySettingOfAnySectionIsToldOnce) {
    const auto base = everything();
    std::set<std::string> sections;
    for (const auto& change : eachChanged()) {
        SCOPED_TRACE(change.name);
        const auto told = ops_config::changesInWords(base, change.next);
        ASSERT_EQ(told.size(), 1u);
        EXPECT_EQ(told.front().settings, change.name);
        EXPECT_TRUE(told.front().text.starts_with(change.name + " ")) << told.front().text;
        sections.insert(change.path.front());
    }
    EXPECT_GT(eachChanged().size(), 190u);
    for (const auto& section : config::writableSections(base)) EXPECT_TRUE(sections.contains(section.first.Scalar()));

    auto managed = base;
    auto& roles = *managed.email.ses.roles_anywhere;
    roles.source = aws::CertificateSource::Managed;
    roles.certificate_path = roles.private_key_path = roles.chain_path = "";
    EXPECT_NE(ops_config::changesInWords(base, managed).front().settings.find("certificate_source"), std::string::npos);
}

// What settings.update takes is the JSON document. A member of it that config.yaml's encoders don't know would change the running server
// without a word, and be gone after a restart.
TEST(SettingsAudit, WhatTheSettingsDocumentCanChangeIsToldToo) {
    const auto base = everything();
    const json document = base;
    int tried = 0;
    const auto walk = [&](const auto& self, const json& node, const json::json_pointer& at) -> void {
        if (node.is_object() && !node.empty()) {
            for (const auto& [key, child] : node.items()) self(self, child, at / key);
            return;
        }
        for (const auto& candidate : candidates(YAML::Load(node.dump()))) {
            auto asked = document;
            auto next = base;
            try {
                const auto text = candidate.IsScalar() ? candidate.Scalar() : std::string();
                asked[at] = node.is_string() || node.is_null() ? json(text)
                            : candidate.IsSequence()           ? json(candidate.as<std::vector<std::string>>())
                                                               : json::parse(text);
                asked.get_to(next);
            } catch (const std::exception&) {
                continue;
            }
            if (json(next) == document) continue;
            EXPECT_FALSE(ops_config::changesInWords(base, next).empty()) << at.to_string() << " = " << asked[at].dump();
            ++tried;
            return;
        }
    };
    walk(walk, document, json::json_pointer());
    EXPECT_GT(tried, 120);
    for (const auto& [section, value] : document.items())
        EXPECT_TRUE(config::writableSections(base)[section]) << section << " is in the settings document and not in config.yaml";
}

// ---- what is not told ------------------------------------------------------------------------------------------------

std::set<std::string> untoldSettings() {
    std::set<std::string> out;
    eachLeaf(config::markedSections(everything()), {}, [&](const auto& path, const YAML::Node& value) {
        if (config::isUntold(value)) out.insert(file::Change{path, {}}.name());
    });
    return out;
}

TEST(SettingsAudit, AnUntoldSettingIsNamedWithoutItsValue) {
    const auto untold = untoldSettings();
    EXPECT_EQ(untold, (std::set<std::string>{"email.from", "email.reply_to", "operator_emails.recipients.alerts",
                                             "operator_emails.recipients.security", "operator_emails.recipients.weekly"}));
    const Config was;
    auto now = was;
    now.email.reply_to = "first@example.com";
    auto told = ops_config::changesInWords(was, now);
    ASSERT_EQ(told.size(), 1u);
    EXPECT_EQ(told.front().text, "email.reply_to (set, its value is not told)");
    auto again = now;
    again.email.reply_to = "second@example.com";
    EXPECT_EQ(ops_config::changesInWords(now, again).front().text, "email.reply_to (its value is not told)");
    EXPECT_EQ(ops_config::changesInWords(again, was).front().text, "email.reply_to (cleared)");
}

// The mark decides, for any setting: whoever adds a secret to the schema writes untold() and is done. It never reaches the file.
TEST(SettingsAudit, TheMarkStaysOutOfConfigYaml) {
    const auto marked = config::untold(std::string("hunter2"));
    EXPECT_TRUE(config::isUntold(marked));
    EXPECT_EQ(marked.Scalar(), "hunter2");
    EXPECT_FALSE(config::isUntold(YAML::Node("hunter2")));
    eachLeaf(config::writableSections(everything()), {}, [](const auto& path, const YAML::Node& value) {
        EXPECT_FALSE(config::isUntold(value)) << file::Change{path, {}}.name();
    });
    EXPECT_EQ(YAML::Dump(config::writableSections(everything())).find("untold"), std::string::npos);
}

// A reminder, not the rule: a new setting that sounds like a secret is marked in config_yaml.hpp, or named here as harmless.
TEST(SettingsAudit, WhatSoundsLikeASecretIsMarkedOrKnownToBeNone) {
    const std::set<std::string> harmless{
        "auth.access_token_expiry_minutes", "auth.refresh_token_expiry_days",   // how long, not what
        "pricing.storage_rates_api.signature_public_key_path",                   // where a public key is
        "email.ses.roles_anywhere.private_key_path",                             // where a key is, not the key
    };
    const auto untold = untoldSettings();
    eachLeaf(config::writableSections(everything()), {}, [&](const auto& path, const YAML::Node&) {
        const auto name = file::Change{path, {}}.name();
        if (protocols::ws::isSensitiveLogKey(path.back())) {
            EXPECT_TRUE(untold.contains(name) || harmless.contains(name)) << name;
        }
    });
}

TEST(SettingsAudit, AnOrdinaryValueIsToldWhateverItsNameSoundsLike) {
    const Config was;
    auto now = was;
    now.auth.access_token_expiry_minutes = 45;
    now.pricing.storage_rates_api.signature_public_key_path = "/etc/vaulthalla/prices.pem";
    const auto told = ops_config::changesInWords(was, now);
    ASSERT_EQ(told.size(), 2u);
    EXPECT_EQ(told[0].text, "auth.access_token_expiry_minutes from 60 to 45");
    EXPECT_EQ(told[1].text, "pricing.storage_rates_api.signature_public_key_path from not set to /etc/vaulthalla/prices.pem");
}

TEST(SettingsAudit, APasswordInAnAddressIsLeftOut) {
    const Config was;
    auto now = was;
    now.pricing.storage_rates_api.base_url = "https://me:hunter2@prices.example.com/v1?to=a@b";
    now.pricing.storage_rates_api.fallback_artifact_base_urls = {"https://hunter2@mirror.example.com", "https://plain.example.com/@x"};
    const auto told = ops_config::changesInWords(was, now);
    ASSERT_EQ(told.size(), 1u);
    EXPECT_EQ(told.front().text.find("hunter2"), std::string::npos) << told.front().text;
    for (const auto* part : {"https://(not told)@prices.example.com/v1?to=a@b", "https://(not told)@mirror.example.com",
                             "https://plain.example.com/@x"})
        EXPECT_NE(told.front().text.find(part), std::string::npos) << part << "\n" << told.front().text;
}

// ---- what is written -------------------------------------------------------------------------------------------------

// Saves go to a file of this test; the audit log's lines are kept (each one is an event of the trail: audit/Trail.hpp).
class SettingsAuditWrites : public ::testing::Test {
protected:
    void SetUp() override {
        root = fs::temp_directory_path() / ("vh-settings-audit-" + std::to_string(::getpid()));
        fs::create_directories(root / "state");
        previousPath = paths::configPath;
        previousBacking = paths::backingPath;
        paths::backingPath = root / "state";
        previous = config::Registry::get();
        // No stored secrets: with the SES keys an earlier suite left there, a change of email.ses.auth also clears them, and tells it.
        previousSecrets = std::exchange(runtime::Deps::get().secretsManager, nullptr);
        start();
        notifications::account::setSinkForTesting([](const auto&) {});
        ops_config::setGatewayRestartForTesting([this] { ++gatewayRestarts; });
        sink = std::make_shared<spdlog::sinks::ostream_sink_mt>(lines);
        sink->set_pattern("%v");
        log::Registry::audit()->sinks().push_back(sink);
    }
    void TearDown() override {
        std::erase(log::Registry::audit()->sinks(), sink);
        notifications::account::setSinkForTesting(nullptr);
        ops_config::setGatewayRestartForTesting(nullptr);
        paths::configPath = previousPath;
        paths::backingPath = previousBacking;
        config::Registry::set(previous);
        runtime::Deps::get().secretsManager = previousSecrets;
        fs::remove_all(root);
    }
    // A daemon that has just read its file: a small one, so that a save is quick.
    static void start() {
        const auto base = everything();
        YAML::Node few(YAML::NodeType::Map);
        for (const auto& change : file::changes(config::writableSections(Config{}), config::writableSections(base))) file::put(few, change);
        few["sync"]["event_audit_max_entries"] = 5000;
        static int n = 0;
        paths::configPath = paths::getBackingPath().parent_path() / ("config-" + std::to_string(++n) + ".yaml");
        std::ofstream(paths::configPath) << YAML::Dump(few) << "\n";
        config::Registry::set(config::loadConfig(paths::configPath.string()));
    }
    // What was recorded since the last call.
    std::vector<std::string> recorded() {
        std::vector<std::string> out;
        std::istringstream in(lines.str());
        for (std::string line; std::getline(in, line);) out.push_back(line);
        lines.str("");
        return out;
    }

    ops::Actor admin = test::identities::detachedUser(9301, "settings_admin", std::make_shared<rbac::role::Admin>(rbac::role::Admin::SuperAdmin()));
    fs::path root, previousPath, previousBacking;
    Config previous;
    decltype(runtime::Deps::secretsManager) previousSecrets;
    int gatewayRestarts = 0;
    std::ostringstream lines;
    spdlog::sink_ptr sink;
};

// Every setting of the sections whose events have several makers, and one of every group elsewhere: what the words are made of is the
// same for all of a section, and the walk above has each of them.
TEST_F(SettingsAuditWrites, EverySectionLeavesItsEventWhenItIsSaved) {
    const std::set<std::string> whole{"auth", "email", "operator_emails", "trash"};
    const auto untold = untoldSettings();
    std::set<std::string> groups, sections;
    for (const auto& change : eachChanged()) {
        const bool first = groups.insert(change.path.front() + "." + (change.path.size() > 2 ? change.path[1] : "")).second;
        if (!first && !whole.contains(change.path.front())) continue;
        sections.insert(change.path.front());
        SCOPED_TRACE(change.name);
        start();
        (void)recorded();
        (void)ops_config::commitForTesting(admin, change.next);
        const auto told = recorded();
        ASSERT_EQ(told.size(), 1u) << "one change, one event";
        const auto& line = told.front();
        EXPECT_NE(line.find("settings_admin"), std::string::npos) << line;
        // The trash has words of its own: "set the trash of this server: keep 1d, ... -> keep 2h, ...".
        EXPECT_NE(line.find(change.path.front() == "trash" ? change.path.back() : change.name), std::string::npos) << line;
        if (untold.contains(change.name)) {
            EXPECT_NE(line.find("its value is not told"), std::string::npos) << line;
            EXPECT_EQ(line.find('@'), std::string::npos) << line;
        }
    }
    for (const auto& section : config::writableSections(everything())) EXPECT_TRUE(sections.contains(section.first.Scalar()));
}

TEST_F(SettingsAuditWrites, ASaveThatChangesNothingLeavesNone) {
    (void)ops_config::commitForTesting(admin, config::Registry::get());
    (void)ops_config::saveSettings(admin, json(config::Registry::get()));
    EXPECT_EQ(recorded(), std::vector<std::string>{});
}

// `vh s3-gateway enable` starts a gateway again that is on already, which changes no setting.
TEST_F(SettingsAuditWrites, SwitchingTheGatewayToWhatItIsLeavesNoEvent) {
    (void)ops_config::setGatewayEnabled(admin, false);
    EXPECT_EQ(recorded(), std::vector<std::string>{});
    (void)ops_config::setGatewayEnabled(admin, true);
    EXPECT_EQ(recorded(), std::vector<std::string>{"[ops::config] settings_admin changed s3_gateway.enabled from off to on"});
    (void)ops_config::setGatewayEnabled(admin, true);
    EXPECT_EQ(recorded(), std::vector<std::string>{});
    EXPECT_EQ(gatewayRestarts, 3);
}

TEST_F(SettingsAuditWrites, WhatWaitsForARestartSaysSo) {
    auto next = config::Registry::get();
    next.database.pool_size = 40;
    next.sync.worker_threads = 8;
    next.sync.event_audit_retention_days = 60;
    next.caching.max_size_bytes = 20 * units::kGB;
    (void)ops_config::commitForTesting(admin, next);
    auto told = recorded();
    std::ranges::sort(told);
    EXPECT_EQ(told, (std::vector<std::string>{
                        "[ops::config] settings_admin changed caching.max_size from 10GB to 20GB",
                        "[ops::config] settings_admin changed database.pool_size from 24 to 40 (works after a restart)",
                        "[ops::config] settings_admin changed sync: event_audit_retention_days from 30 to 60, worker_threads from 0 to 8 "
                        "(after a restart: sync.worker_threads)"}));
}

// Switching the gateway on starts it where it is to listen; one that runs stays where it was.
TEST(SettingsAudit, AGatewayThatRunsListensElsewhereOnlyAfterARestart) {
    Config was;
    auto now = was;
    now.s3_gateway.port = 39001;
    EXPECT_EQ(ops_config::changesInWords(was, now).front().after_restart, "");
    was.s3_gateway.enabled = now.s3_gateway.enabled = true;
    EXPECT_EQ(ops_config::changesInWords(was, now).front().after_restart, "s3_gateway.port");
    was.s3_gateway.enabled = false;
    EXPECT_EQ(ops_config::changesInWords(was, now).front().after_restart, "");
}

TEST_F(SettingsAuditWrites, ARefusedChangeNamesTheSettingAndNoValue) {
    const auto plain = test::identities::detachedUser(9302, "plain", std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()));
    json settings = config::Registry::get();
    settings["sync"]["event_audit_max_entries"] = 7777;
    EXPECT_THROW((void)ops_config::saveSettings(plain, settings), ops::Denied);
    EXPECT_EQ(recorded(), std::vector<std::string>{"[ops::config] plain could not change sync.event_audit_max_entries: not allowed"});

    settings = config::Registry::get();
    settings["email"]["from"] = "nobody@@broken";
    EXPECT_THROW((void)ops_config::saveSettings(admin, settings), ops::Invalid);
    EXPECT_EQ(recorded(), std::vector<std::string>{"[ops::config] settings_admin could not change email.from: a value isn't valid"});

    // The file says something else than what was saved last: nothing is saved.
    auto next = config::Registry::get();
    next.dev.enabled = true;
    (void)ops_config::commitForTesting(admin, next);
    (void)recorded();
    auto text = file::read(paths::configPath);
    const std::string was = "event_audit_max_entries: 5000";
    ASSERT_NE(text.find(was), std::string::npos);
    std::ofstream(paths::configPath) << text.replace(text.find(was), was.size(), "event_audit_max_entries: 6000");
    settings = config::Registry::get();
    settings["sync"]["event_audit_max_entries"] = 7777;
    EXPECT_THROW((void)ops_config::saveSettings(admin, settings), ops::Error);
    EXPECT_EQ(recorded(), std::vector<std::string>{"[ops::config] settings_admin could not change sync.event_audit_max_entries: it was not saved"});
}

}
