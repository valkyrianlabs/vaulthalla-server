// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Every change of a vault's settings leaves one event in the audit trail (ops/VaultSettings.hpp), and `vh secrets set` one that names
// the secret. The walks below go over what the tables and the ws contract really have, so a setting that is added later is told, or
// a test here fails.

#include "../helpers/vault_buckets.hpp"

#include "Contract.hpp"
#include "config/Config.hpp"
#include "crypto/secrets/Manager.hpp"
#include "db/query/vault/Settings.hpp"
#include "ops/Audit.hpp"
#include "ops/Health.hpp"
#include "ops/MasterSecrets.hpp"
#include "ops/Recovery.hpp"
#include "ops/Trash.hpp"
#include "ops/VaultIdentity.hpp"
#include "ops/VaultSettings.hpp"

#include <ctime>
#include <set>

namespace vh::test_vault_settings_audit {

using namespace vh::test_buckets;
namespace settings = ops::vault_settings;
using Stored = db::query::vault::Settings;

class VaultSettingsAudit : public VaultBucketsTest {
protected:
    void SetUp() override {
        VaultBucketsTest::SetUp();
        if (!IsSkipped()) start = static_cast<std::uint64_t>(std::time(nullptr));
    }

    std::uint64_t start{};

    static std::string who(const Fixture& f) { return superUser->name() + " changed vault '" + f.name + "' (" + f.id() + "): "; }

    // The events of a vault's settings, oldest first.
    static std::vector<audit::Record> eventsOf(const uint32_t vault, const UserPtr& reader = superUser) {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        static const std::set<std::string> kActions{"vault.settings.change", "vault.identity.set", "vault.recovery.set", "trash.keep.set",
                                                    "vault.remote.set"};
        std::vector<audit::Record> out;
        for (const auto& e : ops::audit::list(reader, {}, 1000).events)
            if (e.vault_id == vault && kActions.contains(e.action)) out.push_back(e);
        std::ranges::reverse(out);
        return out;
    }
    // The config_changed events of the vault in Health, as JSON.
    [[nodiscard]] std::vector<json> timelineOf(const uint32_t vault, const UserPtr& reader = superUser) const {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        std::vector<json> out;
        const auto timeline = ops::health::events(reader, {.since = start - 5, .limit = 500});
        for (const auto& e : timeline.at("events"))
            if (e.at("kind") == "config_changed" && e.contains("vault_id") && e.at("vault_id") == vault) out.push_back(e);
        return out;
    }

    // One change: one event, in the trail and in Health, that ends in `text`. The same again: none.
    void toldOnce(const Fixture& f, const std::string& text, const std::string& names, const std::function<void()>& change,
                  const std::string& action = std::string(settings::kChange)) const {
        SCOPED_TRACE(text);
        const auto before = eventsOf(f.vault).size();
        ASSERT_NO_THROW(change());
        const auto events = eventsOf(f.vault);
        ASSERT_EQ(events.size(), before + 1);
        const auto& e = events.back();
        EXPECT_EQ(e.action, action);
        EXPECT_EQ(e.outcome, "success");
        EXPECT_EQ(e.actor, superUser->name());
        EXPECT_NE(e.message.find(who(f) + text), std::string::npos) << e.message;
        EXPECT_EQ(json::parse(e.details).at("changed"), names);
        const auto untagged = e.message.substr(e.message.find("] ") + 2);   // Health leaves the log's tag out
        std::size_t shown = 0;
        for (const auto& t : timelineOf(f.vault)) shown += t.at("message") == untagged ? 1 : 0;
        EXPECT_EQ(shown, 1u);
        try {
            change();
        } catch (const std::exception&) {
            return;   // refused now: said by another test
        }
        EXPECT_EQ(eventsOf(f.vault).size(), before + 1) << "nothing changed the second time: " << eventsOf(f.vault).back().message;
    }

    static std::shared_ptr<protocols::ws::Session> session(const UserPtr& user = superUser) { return test::parity::ws(user); }
    static void patch(const Fixture& f, const json& members) {
        (void)f.engine();
        auto payload = members;
        payload["id"] = f.vault;
        (void)WsVaults::update(payload, session());
    }
    static void line(const std::string& text) {
        const auto [code, out] = cli(text);
        EXPECT_EQ(code, 0) << text << ": " << out;
        if (code) throw std::runtime_error(out);
    }

    static ops::recovery::Update limits(const std::optional<bool> enabled, const unsigned int keepLast) {
        vh::recovery::LocalVersioningPatch patch;
        patch.enabled = enabled;
        patch.keep_last = keepLast;
        ops::recovery::Update out;
        out.local_versioning = patch;
        return out;
    }

    // Reads the audit trail and Health, and may see no vault.
    static UserPtr auditorWithoutVaults() {
        auto role = rbac::role::Admin::Auditor(9311);
        role.vaults = rbac::permission::admin::Vaults::None();
        role.vGlobals = rbac::permission::admin::VaultGlobals::NoneIfBound(9311);
        return test::identities::detachedUser(9311, "no_vaults", std::make_shared<rbac::role::Admin>(role));
    }
};

// ---- the tables -----------------------------------------------------------------------------------------------------

TEST_F(VaultSettingsAudit, EveryColumnIsASettingWithANameOrSaidToBeNone) {
    std::set<std::string> columns;
    db::Transactions::exec("test columns", [&](pqxx::work& txn) {
        for (const auto table : Stored::kTables)
            for (const auto& r : txn.exec("SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' "
                                          "AND table_name = $1", pqxx::params{std::string(table)}))
                columns.insert(std::string(table) + "." + r[0].as<std::string>());
    });
    ASSERT_GT(columns.size(), 60u);
    std::set<std::string> known;
    for (const auto& field : settings::fields()) EXPECT_TRUE(known.insert(std::string(field.column)).second) << field.column;
    for (const auto column : settings::noSettings()) EXPECT_TRUE(known.insert(std::string(column)).second) << column << " is twice there";
    for (const auto& column : columns)
        EXPECT_TRUE(known.contains(column)) << column << " is new: give it a name and a kind in ops/VaultSettings.cpp's kFields, or say "
                                            << "in kNoSettings that it is no setting";
    for (const auto& column : known) EXPECT_TRUE(columns.contains(column)) << column << " is gone from the tables";
}

// A table of its own for a new setting would be missed by the walk over the columns.
TEST_F(VaultSettingsAudit, EveryTableWithOneRowAVaultIsKnown) {
    const std::set<std::string> noSettings{
        // Changed by operations with events of their own.
        "cloud_account_policy_vault", "cloud_recovery_vault", "mirror_vault", "opaque_vault", "s3_gateway_bucket", "vault_cloud_storage",
        "vault_deletion", "vault_keys", "vault_layout_migration", "vault_remote_attach", "vault_remote_detach",
        // What the server keeps for itself.
        "manifest_apply_report", "mirror_base_mark", "opaque_chain", "vault_usage"};
    std::set<std::string> tables;
    db::Transactions::exec("test tables", [&](pqxx::work& txn) {
        for (const auto& r : txn.exec(
                 "SELECT DISTINCT c.conrelid::regclass::text FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid "
                 "AND a.attnum = c.conkey[1] WHERE c.contype IN ('p', 'u') AND array_length(c.conkey, 1) = 1 AND a.attname = 'vault_id'"))
            tables.insert(r[0].as<std::string>());
    });
    ASSERT_TRUE(tables.contains("vault_recovery_policy"));
    std::string unknown;
    for (const auto& table : tables)
        if (!std::ranges::contains(Stored::kTables, table) && !noSettings.contains(table)) unknown += table + " ";
    EXPECT_EQ(unknown, "") << "tables with one row a vault: settings (Settings::kTables), or named here as none";
}

// Each setting changed alone, as stored: told once, by its name, from what to what.
TEST_F(VaultSettingsAudit, EverySettingIsToldByItsNameFromWhatToWhat) {
    const auto f = fixture();
    const auto stored = Stored::all(f.vault);
    for (const auto& field : settings::fields()) {
        SCOPED_TRACE(std::string(field.column));
        const auto dot = field.column.find('.');
        const std::string table(field.column.substr(0, dot)), column(field.column.substr(dot + 1));
        auto was = stored, now = stored;
        auto& from = table == "vault_remote" ? was.at(table).at(0)[column] : was.at(table)[column];
        auto& to = table == "vault_remote" ? now.at(table).at(0)[column] : now.at(table)[column];
        switch (field.kind) {
            case settings::Kind::Switch: from = false, to = true; break;
            case settings::Kind::Text:
            case settings::Kind::Word: from = "one", to = "two"; break;
            case settings::Kind::Secret: from = "hunter1", to = "hunter2"; break;
            case settings::Kind::State: from = "active", to = "paused"; break;
            default: from = 3600, to = 7200; break;
        }
        const auto told = settings::changes(was, now);
        EXPECT_EQ(told.settings, field.name);
        EXPECT_TRUE(told.text.starts_with(std::string(field.name) + " ")) << told.text;
        if (field.kind == settings::Kind::Secret) {
            EXPECT_EQ(told.text.find("hunter"), std::string::npos) << told.text;
        } else {
            EXPECT_NE(told.text.find(" from "), std::string::npos) << told.text;
            EXPECT_NE(told.text.find(" to "), std::string::npos) << told.text;
        }
        EXPECT_TRUE(settings::changes(now, now).settings.empty());
    }
}

TEST_F(VaultSettingsAudit, AColumnNobodyNamedIsToldWithoutItsValue) {
    const auto f = fixture();
    auto was = Stored::all(f.vault), now = was;
    was["s3"]["access_token"] = nullptr;
    now["s3"]["access_token"] = "hunter2";
    EXPECT_EQ(settings::changes(was, now).text, "access_token (set, its value is not told)");
    EXPECT_EQ(settings::changes(now, was).text, "access_token (cleared)");
    was["s3"]["access_token"] = "hunter1";
    EXPECT_EQ(settings::changes(was, now).text, "access_token (its value is not told)") << "the event begins with 'changed'";
}

TEST_F(VaultSettingsAudit, FromAndToCanBeToldApartWhateverIsInThem) {
    const auto f = fixture();
    auto was = Stored::all(f.vault), now = was;
    was["vault"]["description"] = "a' to 'b";
    now["vault"]["description"] = R"(Bob's C:\)";
    EXPECT_EQ(settings::changes(was, now).text, R"(description from 'a\' to \'b' to 'Bob\'s C:\\')");
}

// As the person wrote it, or in days: never "1w" for 7d.
TEST_F(VaultSettingsAudit, AWeekIsToldInDays) {
    const auto f = fixture();
    toldOnce(f, "trash.keep from the server's to 7d", "trash.keep",
             [&] { (void)ops::trash::setKeep(superUser, f.vault, 7 * 86400, true); }, "trash.keep.set");
    toldOnce(f, "trash.keep from 7d to 14d", "trash.keep",
             [&] { (void)ops::trash::setKeep(superUser, f.vault, 14 * 86400, true); }, "trash.keep.set");
    EXPECT_EQ(config::keepTimeToString(std::chrono::days(7)), "7d") << "the server's own, in its event and in `vh trash`";
}

TEST_F(VaultSettingsAudit, SomebodysWordsStayOnOneLineAndShort) {
    const auto f = fixture();
    auto was = Stored::all(f.vault), now = was;
    was["vault"]["description"] = "";
    std::string text = "one\ntwo ";
    for (int i = 0; i < 200; ++i) text += "ü";
    now["vault"]["description"] = text;
    const auto told = settings::changes(was, now).text;
    EXPECT_TRUE(told.starts_with("description from not set to 'one two ü")) << told;
    EXPECT_TRUE(told.ends_with("ü…'")) << told;
    EXPECT_LT(told.size(), 180u);
    EXPECT_NO_THROW((void)json(told).dump()) << "not cut inside a character";
}

// ---- the console ----------------------------------------------------------------------------------------------------

// Every member storage.vault.update takes, as the contract has them.
TEST_F(VaultSettingsAudit, EveryFieldOfAVaultUpdateLeavesOneEvent) {
    const auto f = fixture();
    const auto other = test::identities::createUser("vsa_" + tag(), db::query::rbac::role::Admin::get("super_admin"));
    const auto was = Stored::all(f.vault);
    const auto interval = was.at("sync").at("interval").get<int64_t>();
    line("vault sync set " + f.id() + " --sync-strategy cache");

    struct Case {
        json members;
        std::string names, text;
    };
    const auto sync = [](const char* member, const json& value) { return json{{"sync", {{member, value}}}}; };
    const auto budget = [](const char* member, const json& value) {
        return json{{"sync", {{"s3_request_budget", {{member, value}}}}}};
    };
    std::map<std::string, Case> cases{
        {"name", {{{"name", f.name + "-new"}}, "name", "name from '" + f.name + "' to '" + f.name + "-new'"}},
        {"description", {{{"description", "my files"}}, "description", "to 'my files'"}},
        {"quota", {{{"quota", 20'000'000'000}}, "quota", "quota from "}},
        {"owner_id", {{{"owner_id", other->id}}, "owner", "owner from " + superUser->name() + " to " + other->name()}},
        {"slug", {{{"slug", "vsa-" + tag()}}, "slug", "slug from "}},
        {"fuse_name", {{{"fuse_name", "vsa_" + tag()}}, "fuse_name", "fuse_name from "}},
        {"is_active", {{{"is_active", false}}, "is_active", "is_active from on to off"}},
        {"storage_tier_id", {{{"storage_tier_id", "standard_ia"}}, "storage_tier", "to standard_ia"}},
        {"local_limit_bytes", {{{"local_limit_bytes", 5'000'000'000}}, "local_limit", "local_limit from not set to "}},
        {"sync.interval", {sync("interval", interval + 60), "sync.interval", "sync.interval from "}},
        {"sync.enabled", {sync("enabled", false), "sync.enabled", "sync.enabled from on to off"}},
        {"sync.conflict_policy", {sync("conflict_policy", "keep_remote"), "sync.conflict_policy", "to keep_remote"}},
        {"sync.list_every_seconds", {sync("list_every_seconds", 7200), "sync.list_every", "sync.list_every from automatic to 2h"}},
        {"sync.max_remote_index_age_seconds",
         {sync("max_remote_index_age_seconds", 172800), "sync.max_remote_index_age", "sync.max_remote_index_age from "}},
        {"sync.strategy", {sync("strategy", "mirror"), "sync.strategy", "sync.strategy from cache to mirror"}},
    };
    for (const auto* kind : {"list", "head", "get", "put", "copy", "delete"}) {
        const auto member = std::string(kind) + "_requests";
        cases["sync.s3_request_budget." + member] = {budget(member.c_str(), 4321), "sync.s3_request_budget." + member, " to 4321"};
    }
    cases["sync.s3_request_budget.downloaded_bytes"] = {budget("downloaded_bytes", 1'000'000'000), "sync.s3_request_budget.downloaded_bytes",
                                                        "sync.s3_request_budget.downloaded_bytes from "};
    // In tests of their own below, or no settings.
    const std::set<std::string> elsewhere{"id", "type", "api_key_id", "bucket", "encrypt_upstream", "accept_encryption_waiver"};

    const auto& commands = contract::ws::commands();
    const auto command = std::ranges::find(commands, "storage.vault.update", &contract::WsCommandUsage::command);
    ASSERT_NE(command, commands.end());
    std::vector<std::string> members;
    const std::function<void(const std::vector<contract::WsField>&, const std::string&)> walk = [&](const auto& fields, const auto& of) {
        for (const auto& field : fields) {
            if (field.fields.empty()) members.push_back(of + field.name);
            else walk(field.fields, of + field.name + ".");
        }
    };
    walk(command->payload, "");
    ASSERT_GE(members.size(), 20u);

    std::string name = f.name;
    for (const auto& member : members) {
        if (elsewhere.contains(member)) continue;
        SCOPED_TRACE(member);
        ASSERT_TRUE(cases.contains(member)) << "storage.vault.update takes " << member << " now: change it here too";
        const auto& c = cases.at(member);
        const auto before = eventsOf(f.vault).size();
        ASSERT_NO_THROW(patch(f, c.members));
        auto events = eventsOf(f.vault);
        ASSERT_EQ(events.size(), before + 1);
        const auto& e = events.back();
        EXPECT_EQ(e.action, settings::kChange);
        EXPECT_TRUE(e.message.starts_with("[ops::vaults] " + superUser->name() + " changed vault '" + name + "' (" + f.id() + "): " +
                                          c.names + " from ")) << e.message;
        EXPECT_NE(e.message.find(c.text), std::string::npos) << e.message;
        EXPECT_EQ(json::parse(e.details).at("changed"), c.names);
        EXPECT_EQ(timelineOf(f.vault).size(), before + 1);
        ASSERT_NO_THROW(patch(f, c.members));
        EXPECT_EQ(eventsOf(f.vault).size(), before + 1) << "the same again";
        if (member == "name") name += "-new";
    }
}

TEST_F(VaultSettingsAudit, AnotherBucketAndKeyAreToldAndNoCredential) {
    const auto f = fixture();
    storage::bucket_capability::setControllerFactoryForTesting({});
    const auto keyA = f.remote("aws").api_key_id;
    auto key = std::make_shared<vault::model::APIKey>(superUser->id, "vsa_" + tag(), vault::model::S3Provider::AWS, "AKIAVSATELLNOBODY000",
                                                      "vsa-secret-tell-nobody-00000000000000000", "us-east-1", "https://s3.amazonaws.com");
    const auto other = runtime::Deps::get().apiKeyManager->addAPIKey(key);
    settings::record(superUser, f.vault, [&](settings::Event&) {
        db::Transactions::exec("test rebind", [&](pqxx::work& txn) {
            txn.exec("UPDATE vault_remote SET api_key_id = $2, bucket = 'vsa-other' WHERE vault_id = $1", pqxx::params{f.vault, other});
        });
    });
    const auto events = eventsOf(f.vault);
    ASSERT_FALSE(events.empty());
    EXPECT_NE(events.back().message.find("api_key from number " + std::to_string(keyA) + " to number " + std::to_string(other) +
                                         ", bucket from " + f.bucketA + " to vsa-other"), std::string::npos) << events.back().message;
    for (const auto& e : events)
        for (const auto* value : {"AKIAVSATELLNOBODY000", "vsa-secret-tell-nobody"})
            EXPECT_EQ((e.message + e.details).find(value), std::string::npos);
}

TEST_F(VaultSettingsAudit, SeveralSettingsInOneSaveAreOneEvent) {
    const auto f = fixture();
    line("vault sync set " + f.id() + " --sync-strategy cache");   // the fixture's engine and its row differ
    toldOnce(f, "description from ", "description,quota,sync.enabled",
             [&] { patch(f, {{"description", "several"}, {"quota", 30'000'000'000}, {"sync", {{"enabled", false}}}}); });
}

// Half of a save that fails is saved all the same.
TEST_F(VaultSettingsAudit, WhatASaveThatFailsHasChangedIsTold) {
    const auto f = fixture();
    EXPECT_THROW(settings::record(superUser, f.vault, [&](settings::Event&) {
        db::Transactions::exec("test half", [&](pqxx::work& txn) {
            txn.exec("UPDATE vault SET description = 'half' WHERE id = $1", pqxx::params{f.vault});
        });
        throw std::runtime_error("the rest failed");
    }), std::runtime_error);
    const auto events = eventsOf(f.vault);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_TRUE(events.back().message.ends_with("to 'half'")) << events.back().message;
}

// ---- `vh` and the operations beside storage.vault.update ------------------------------------------------------------

TEST_F(VaultSettingsAudit, TheCommandLineLeavesTheSameEvents) {
    const auto f = fixture();
    toldOnce(f, "description from ", "description", [&] { line("vault update " + f.id() + " --desc from-vh"); });
    toldOnce(f, "sync.interval from ", "sync.interval", [&] { line("vault sync set " + f.id() + " --interval 47m"); });
    {
        const auth::stepup::Scope host(auth::stepup::Channel::Host);
        line("vault sync set " + f.id() + " --interval 48m");
    }
    const auto events = eventsOf(f.vault);
    ASSERT_FALSE(events.empty());
    const auto& last = events.back();
    EXPECT_TRUE(last.message.ends_with("sync.interval from 47m to 48m")) << last.message;
    EXPECT_EQ(json::parse(last.details).at("channel"), "host");
    EXPECT_EQ(json::parse(last.details).at("effect"), "now");
    toldOnce(f, "name from '" + f.name + "' to '" + f.name + "-vh'", "name",
             [&] { line("vault set " + f.id() + " --name " + f.name + "-vh"); });
}

TEST_F(VaultSettingsAudit, TrashRecoveryIdentityAndRemoteSettingsAreToldTheSameWay) {
    const auto f = withTwo();
    toldOnce(f, "trash.keep from the server's to 90d", "trash.keep",
             [&] { (void)ops::trash::setKeep(superUser, f.vault, 90 * 86400, true); }, "trash.keep.set");
    toldOnce(f, "trash.max_size from not set to ", "trash.max_size",
             [&] { (void)ops::trash::setMaxBytes(superUser, f.vault, 7'000'000'000, true); }, "trash.keep.set");
    toldOnce(f, "recovery.local_versioning from off to on, recovery.keep_last from not set to 5",
             "recovery.local_versioning,recovery.keep_last", [&] {
                 (void)ops::recovery::update(superUser, f.vault, limits(true, 5));
             }, "vault.recovery.set");
    toldOnce(f, "identity_check.required from off to on", "identity_check.required",
             [&] { (void)ops::vault_identity::set(superUser, {.vault_id = f.vault, .required = true}); }, "vault.identity.set");
    toldOnce(f, "remote b2.read_rank from by price to 1", "remote b2.read_rank",
             [&] { line("vault remote set " + f.id() + " b2 --read-rank 1"); }, "vault.remote.set");
    toldOnce(f, "remote b2.state from in use to paused", "remote b2.state",
             [&] { line("vault remote set " + f.id() + " b2 --pause"); }, "vault.remote.set");
}

// ---- refused --------------------------------------------------------------------------------------------------------

TEST_F(VaultSettingsAudit, ARefusedChangeIsToldWithoutAnyValue) {
    const auto f = fixture();
    const auto plain = test::identities::detachedUser(9312, "vsa_plain", std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()));
    const auto refused = [&](const UserPtr& actor, const std::string& names, const std::string& why, const std::string& outcome,
                             const std::function<void()>& change, const std::string& action = std::string(settings::kChange)) {
        SCOPED_TRACE(names);
        const auto before = eventsOf(f.vault).size();
        EXPECT_THROW(change(), std::exception);
        const auto events = eventsOf(f.vault);
        ASSERT_EQ(events.size(), before + 1);
        const auto& e = events.back();
        EXPECT_EQ(e.action, action);
        EXPECT_EQ(e.outcome, outcome);
        EXPECT_TRUE(e.message.ends_with(actor->name() + " could not change " + names + " of vault '" + f.name + "' (" + f.id() + "): " + why))
            << e.message;
        EXPECT_EQ((e.message + e.details).find("tell-nobody"), std::string::npos);
        EXPECT_EQ(json::parse(e.details).at("asked"), names);
    };
    refused(plain, "description,quota", "not allowed", "denied",
            [&] { (void)ops::vaults::update(plain, {.id = f.vault, .description = "tell-nobody", .quota = 1}); });
    refused(plain, "sync.interval", "not allowed", "denied",
            [&] { (void)ops::vaults::updateSync(plain, f.vault, {.interval = std::chrono::seconds(61)}); });
    refused(superUser, "slug", "a value isn't valid", "failure",
            [&] { (void)ops::vaults::update(superUser, {.id = f.vault, .slug = "Tell/tell-nobody"}); });
    refused(plain, "trash.keep", "not allowed", "denied", [&] { (void)ops::trash::setKeep(plain, f.vault, 86400 * 9, true); },
            "trash.keep.set");
    refused(plain, "recovery.keep_last", "not allowed", "denied", [&] {
        (void)ops::recovery::update(plain, f.vault, limits(std::nullopt, 9));
    }, "vault.recovery.set");
    refused(plain, "identity_check.required", "not allowed", "denied",
            [&] { (void)ops::vault_identity::set(plain, {.vault_id = f.vault, .required = true}); }, "vault.identity.set");
    refused(plain, "read_rank", "not allowed", "denied",
            [&] { ops::vault_remote::SetRequest r;
                r.vault_id = f.vault;
                r.read_rank = std::optional<int>(1);
                (void)ops::vault_remote::set(plain, r); }, "vault.remote.set");
    EXPECT_TRUE(timelineOf(f.vault).empty()) << "what was refused changed nothing";
}

// ---- who sees them --------------------------------------------------------------------------------------------------

// The trail is whole for whoever may read it (admin.audits.view), as for every other event of a vault.
TEST_F(VaultSettingsAudit, AnAuditorWithoutAViewOfTheVaultSeesItsEvents) {
    const auto f = fixture();
    patch(f, {{"description", "for the auditor too"}});
    (void)ops::trash::setKeep(superUser, f.vault, 91 * 86400, true);

    const auto auditor = auditorWithoutVaults();
    ASSERT_TRUE(ops::audit::canView(auditor));
    ASSERT_THROW((void)ops::vaults::get(auditor, f.vault), ops::Denied);
    EXPECT_EQ(eventsOf(f.vault, auditor).size(), 2u);
    EXPECT_EQ(timelineOf(f.vault, auditor).size(), 2u);
}

// ---- `vh secrets set` ------------------------------------------------------------------------------------------------

TEST_F(VaultSettingsAudit, ASecretThatIsSetIsNamedAndNeverItsValue) {
    auto& deps = runtime::Deps::get();
    const auto previous = std::exchange(deps.secretsManager, crypto::secrets::Manager::createForTesting({}));
    const auto file = root / "vsa_secret";
    const auto write = [&](const std::string& text) { std::ofstream(file, std::ios::trunc) << text; };
    const auto set = [&](const std::string& name, const UserPtr& user = superUser) {
        const auth::stepup::Scope host(auth::stepup::Channel::Host);
        return cli("secrets set " + name + " " + file.string(), user).first;
    };
    const auto plain = test::identities::detachedUser(9314, "vsa_nobody", std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()));
    write("first-tell-nobody-0123456789abcdef0123456789");
    EXPECT_EQ(set("jwt-secret"), 0);
    EXPECT_EQ(set("jwt-secret"), 0);   // the same again
    EXPECT_NE(set("jwt-secret", plain), 0);
    write("second-tell-nobody-0123456789abcdef012345678");
    EXPECT_EQ(set("jwt-secret"), 0);
    EXPECT_NE(set("db-password"), 0);
    EXPECT_NE(set("tell-nobody"), 0);   // no such secret: what was typed isn't repeated
    write("");
    EXPECT_NE(set("jwt-secret"), 0);
    ASSERT_TRUE(audit::Trail::instance()->flushNow());
    deps.secretsManager = previous;

    std::vector<std::string> told;
    for (const auto& e : ops::audit::list(superUser, {}, 1000).events) {
        EXPECT_EQ((e.message + e.details).find("tell-nobody"), std::string::npos) << e.message;
        if (e.action != "secrets.set") continue;
        told.push_back(e.outcome + ": " + e.message.substr(e.message.find("] ") + 2));
        if (e.outcome == "success") {
            EXPECT_EQ(json::parse(e.details).at("secret"), "jwt-secret");
            EXPECT_EQ(json::parse(e.details).at("channel"), "host");
        }
    }
    std::ranges::reverse(told);
    const auto& me = superUser->name();
    EXPECT_EQ(told, (std::vector<std::string>{"success: " + me + " changed jwt-secret (set, its value is not told)",
                                              "denied: vsa_nobody could not change jwt-secret: not allowed",
                                              "success: " + me + " changed jwt-secret (its value is not told)",
                                              "failure: " + me + " could not change db-password: it isn't changed this way",
                                              "failure: " + me + " could not change jwt-secret: a value isn't valid"}));
    std::size_t shown = 0;
    const auto timeline = ops::health::events(superUser, {.since = start - 5, .limit = 500});
    for (const auto& e : timeline.at("events")) shown += e.at("kind") == "config_changed" && e.at("action") == "secrets.set" ? 1 : 0;
    EXPECT_EQ(shown, 2u);
}

}
