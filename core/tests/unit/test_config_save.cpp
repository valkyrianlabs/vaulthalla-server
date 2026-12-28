// Saving a setting (config::Registry::save, ops::config): what the console and `vh` change lands in config.yaml as that
// one value. The operator's file is theirs: comments, unknown keys and hand edits survive, and settings the console
// doesn't show keep their values.

#include "config/Config.hpp"
#include "config/File.hpp"
#include "config/Registry.hpp"
#include "config/config_yaml.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace vh::test_config_save {

namespace fs = std::filesystem;
namespace file = config::file;
using json = nlohmann::json;
using config::Config;

std::string shippedText() {
    return file::read(fs::path(VH_TEST_ASSETS_DIR).parent_path().parent_path() / "deploy" / "config" / "config.yaml");
}

std::vector<std::string> linesOf(const std::string& text) {
    std::vector<std::string> out{""};
    for (const char c : text) {
        if (c == '\n') out.emplace_back();
        else out.back() += c;
    }
    return out;
}

// Lines of `a` and `b` that are not in the other at the same place, when both have as many lines.
std::vector<std::string> changedLines(const std::string& a, const std::string& b) {
    const auto x = linesOf(a), y = linesOf(b);
    if (x.size() != y.size()) return {"the number of lines changed"};
    std::vector<std::string> out;
    for (std::size_t i = 0; i < x.size(); ++i)
        if (x[i] != y[i]) out.push_back(y[i]);
    return out;
}

std::string commentOf(const std::string& line) {
    const auto at = line.find(" #");
    return at == std::string::npos ? "" : line.substr(at + 1);
}

// Every scalar and list the daemon may write, by path.
void eachLeaf(const YAML::Node& node, const std::vector<std::string>& path,
              const std::function<void(const std::vector<std::string>&, const YAML::Node&)>& visit) {
    if (!node.IsMap()) return visit(path, node);
    for (const auto& entry : node) {
        auto next = path;
        next.push_back(entry.first.Scalar());
        eachLeaf(entry.second, next, visit);
    }
}

// Another valid-looking value of the same kind.
YAML::Node other(const YAML::Node& value) {
    if (value.IsNull()) return YAML::Node("sovereign");
    if (value.IsSequence()) return YAML::Load("[one, two]");
    const auto text = value.Scalar();
    if (text == "true" || text == "false") return YAML::Node(text == "true" ? "false" : "true");
    try {
        std::size_t used = 0;
        const auto number = std::stoll(text, &used);
        if (used == text.size()) return YAML::Node(number + 1);
    } catch (const std::exception&) {
    }
    return YAML::Node("another");
}

TEST(ConfigSaveShipped, EveryKeyOfTheShippedFileChangesExactlyItsOwnLine) {
    const auto text = shippedText();
    const auto raw = YAML::Load(text);
    int inFile = 0, added = 0;
    eachLeaf(config::writableSections(config::configFromText(text)), {}, [&](const auto& path, const YAML::Node& value) {
        const file::Change change{path, other(value)};
        SCOPED_TRACE(change.name());
        const auto out = file::apply(text, {change});
        EXPECT_TRUE(file::same(file::at(YAML::Load(out), path), change.value));
        if (file::at(raw, path)) {
            ++inFile;
            const auto lines = changedLines(text, out);
            ASSERT_EQ(lines.size(), 1u);
            EXPECT_NE(lines.front().find(path.back() + ":"), std::string::npos) << lines.front();
            const auto& before = linesOf(text);
            const auto& after = linesOf(out);
            for (std::size_t i = 0; i < before.size(); ++i)
                if (before[i] != after[i]) {
                    EXPECT_EQ(commentOf(before[i]), commentOf(after[i]));
                }
        } else {
            // Not in the file: only new lines. Taking them away again gives the file back.
            ++added;
            const auto before = linesOf(text), after = linesOf(out);
            std::size_t kept = 0;
            for (const auto& line : after)
                if (kept < before.size() && line == before[kept]) ++kept;
            EXPECT_EQ(kept, before.size());
            EXPECT_LE(after.size() - before.size(), path.size() + 1);
        }
    });
    EXPECT_GT(inFile, 120);
    EXPECT_GT(added, 20) << "email, operator_emails, preview and the log levels are not in the shipped file";
}

class ConfigSaveTest : public ::testing::Test {
protected:
    void SetUp() override {
        root = fs::temp_directory_path() / ("vh-config-save-" + std::to_string(::getpid()));
        fs::create_directories(root);
        previousPath = paths::configPath;
        previousBacking = paths::backingPath;
        paths::backingPath = root / "state";   // never this machine's own
        previous = config::Registry::get();
        start(shippedText());
    }
    void TearDown() override {
        paths::configPath = previousPath;
        paths::backingPath = previousBacking;
        config::Registry::set(previous);
        fs::remove_all(root);
    }
    // A daemon that has just read this file.
    void start(const std::string& text) {
        static int n = 0;
        paths::configPath = root / ("config-" + std::to_string(++n) + ".yaml");
        std::ofstream(paths::configPath) << text;
        config::Registry::set(config::loadConfig(paths::configPath.string()));
    }
    static std::string onDisk() { return file::read(paths::configPath); }
    static Config reloaded() { return config::loadConfig(paths::configPath.string()); }
    static void save(const std::function<void(Config&)>& edit) {
        auto next = config::Registry::get();
        edit(next);
        config::Registry::save(next);
    }
    static std::string refused(const std::function<void(Config&)>& edit) {
        try {
            save(edit);
        } catch (const file::SaveError& e) {
            return e.what();
        }
        return "";
    }
    fs::path root, previousPath, previousBacking;
    Config previous;
};

TEST_F(ConfigSaveTest, EverySectionTakesAChangeAndNothingElseMoves) {
    const std::map<std::string, std::function<void(Config&)>> edits{
        {"websocket_server", [](Config& c) { c.websocket.max_connections = 77; }},
        {"http_preview_server", [](Config& c) { c.http_preview.max_preview_size_bytes = 64u << 20; }},
        {"s3_gateway", [](Config& c) { c.s3_gateway.multipart.abort_after_days = 9; }},
        {"device_server", [](Config& c) { c.device_server.remote = true; }},
        {"transfer", [](Config& c) { c.transfer.http.max_part_bytes = 95000000; }},
        {"database", [](Config& c) { c.database.pool_size = 40; }},
        {"auth", [](Config& c) { c.auth.mfa.policy = "all"; }},
        {"sync", [](Config& c) { c.sync.event_audit_max_entries = 9000; }},
        {"discovery", [](Config& c) { c.discovery.max_hops = 1; }},
        {"pricing", [](Config& c) { c.pricing.source_policy = config::PricingSourcePolicy::Sovereign; }},
        {"services", [](Config& c) { c.services.connection_lifecycle_manager.idle_timeout_minutes = 0; }},
        {"stats_snapshots", [](Config& c) { c.stats_snapshots.retention_days = 31; }},
        {"sharing", [](Config& c) { c.sharing.enable_anonymous = false; }},
        {"lockbox", [](Config& c) { c.lockbox.max_active_per_user = 5; }},
        {"disk", [](Config& c) { c.disk.keep_free = config::parseDiskShare("20GB"); }},
        {"trash", [](Config& c) { c.trash.max_size = config::parseDiskShare("200GB"); }},
        {"vaults", [](Config& c) { c.vaults.retention_window = std::chrono::hours(48); }},
        {"caching", [](Config& c) { c.caching.thumbnails.sizes = {128, 256, 1024}; }},
        {"logging", [](Config& c) { c.logging.file_paths = config::LogFilePaths::Full; }},
        {"auditing", [](Config& c) { c.auditing.trail.syslog = true; }},
        {"dev", [](Config& c) { c.dev.enabled = true; }},
        // Not in the shipped file: added at its end.
        {"email", [](Config& c) { c.email.reply_to = "ops@example.com"; }},
        {"operator_emails", [](Config& c) { c.operator_emails.recipients.alerts = {"ops@example.com"}; }},
        {"preview", [](Config& c) { c.preview.text.max_edit_bytes = 4096; }},
    };
    const auto shipped = shippedText();
    for (const auto& entry : config::writableSections(Config{}))
        EXPECT_TRUE(edits.contains(entry.first.Scalar())) << entry.first.Scalar() << " needs a case here";
    for (const auto& [section, edit] : edits) {
        SCOPED_TRACE(section);
        start(shipped);
        save(edit);
        const auto text = onDisk();
        if (YAML::Load(shipped)[section]) EXPECT_EQ(changedLines(shipped, text).size(), 1u);
        else EXPECT_TRUE(text.starts_with(shipped + "\n" + section + ":\n")) << text.substr(shipped.size());
        EXPECT_TRUE(file::same(config::writableSections(reloaded()), config::writableSections(config::Registry::get())))
            << "a restart has to give the same settings";
        save([](Config&) {});
        EXPECT_EQ(onDisk(), text) << "saving again changes nothing";
    }
}

TEST_F(ConfigSaveTest, AFileWithOnlyAFewKeysStaysSmall) {
    start("# mine\ndatabase:\n  host: db.example.com # over there\nsomebody_elses: {x: 1}\n");
    save([](Config& c) {
        c.database.port = 5433;
        c.sharing.enabled = false;
        c.auth.mfa.policy = "all";
    });
    EXPECT_EQ(onDisk(), "# mine\ndatabase:\n  host: db.example.com # over there\n  port: 5433\nsomebody_elses: {x: 1}\n"
                        "\nauth:\n  mfa:\n    policy: all\n\nsharing:\n  enabled: false\n");
    start("");
    save([](Config& c) { c.dev.enabled = true; });
    EXPECT_EQ(onDisk(), "dev:\n  enabled: true\n");
}

TEST_F(ConfigSaveTest, OldSpellingsStayAndTheNewOneWins) {
    start("sharing:\n  enable_public_links: true\nauth:\n  token_expiry_minutes: 30\ns3_gateway:\n"
          "  default_remote_sync_strategy: sync\nhttp_preview_server:\n  max_preview_size_bytes: 1048576\n");
    save([](Config& c) {
        c.sharing.enable_email_validated = false;
        c.auth.access_token_expiry_minutes = 45;
        c.vaults.s3.default_remote_sync_strategy = "mirror";
        c.http_preview.max_preview_size_bytes = 2u << 20;
    });
    const auto now = reloaded();
    EXPECT_FALSE(now.sharing.enable_email_validated);
    EXPECT_EQ(now.auth.access_token_expiry_minutes, 45);
    EXPECT_EQ(now.vaults.s3.default_remote_sync_strategy, "mirror");
    EXPECT_EQ(now.http_preview.max_preview_size_bytes, 2u << 20);
    save([](Config& c) { c.http_preview.max_preview_size_bytes = 1000; });
    EXPECT_EQ(reloaded().http_preview.max_preview_size_bytes, 1000u);
    save([](Config& c) { c.http_preview.max_preview_size_bytes = 100u << 20; });
    EXPECT_EQ(reloaded().http_preview.max_preview_size_bytes, 100u << 20);
}

// The sizes of a config.yaml from when "GB" was 1024 * 1024 * 1024 bytes. Nobody's limit changes with the upgrade, the file
// stays as it is, and a size that somebody sets counts in 1000 under its new name, whatever the others do.
TEST_F(ConfigSaveTest, LimitsFromBeforeSizesCountedIn1000KeepTheirBytes) {
    const std::string old = "http_preview_server:\n  max_preview_size_mb: 512\ns3_gateway:\n  max_body_size_mb: 5120\n"
                            "  multipart:\n    min_part_size_mb: 8\ncaching:\n  max_size_mb: 25600       # ours\npreview:\n"
                            "  derive:\n    max_ram_mb: 4096\n    max_output_mb: 100\nauditing:\n  audit_log:\n"
                            "    rotate_max_size: 50M     # a day\n    max_retained_logs_size: 25GB\n";
    start(old);
    const auto expectOld = [](const Config& c) {
        EXPECT_EQ(c.http_preview.max_preview_size_bytes, 512 * units::kMiB);
        EXPECT_EQ(c.s3_gateway.max_body_size_bytes, 5 * units::kGiB);
        EXPECT_EQ(c.s3_gateway.multipart.min_part_size_bytes, 8 * units::kMiB);
        EXPECT_EQ(c.caching.max_size_bytes, 25 * units::kGiB);
        EXPECT_EQ(c.preview.derive.max_ram_bytes, 4 * units::kGiB);
        EXPECT_EQ(c.preview.derive.max_output_bytes, 100 * units::kMiB);
        EXPECT_EQ(c.auditing.audit_log.rotate_size_bytes, 50 * units::kMiB);
        EXPECT_EQ(c.auditing.audit_log.max_total_size_bytes, 25 * units::kGiB);
    };
    expectOld(reloaded());
    save([](Config& c) { c.dev.enabled = true; });
    EXPECT_EQ(onDisk(), old + "\ndev:\n  enabled: true\n");
    expectOld(reloaded());

    save([](Config& c) { c.caching.max_size_bytes = 25 * units::kGB; });
    auto text = old + "\ndev:\n  enabled: true\n";
    text.replace(text.find("max_size_mb: 25600       #"), 26, "max_size: 25GB           #");
    EXPECT_EQ(onDisk(), text);
    EXPECT_EQ(reloaded().caching.max_size_bytes, 25'000'000'000u);
    EXPECT_EQ(reloaded().auditing.audit_log.max_total_size_bytes, 25 * units::kGiB);

    // Written by hand: both ways to count, and never a number that says neither.
    EXPECT_EQ(config::configFromText("caching: {max_size: 25GiB}").caching.max_size_bytes, 25 * units::kGiB);
    EXPECT_EQ(config::configFromText("caching: {max_size: 1.5 TB}").caching.max_size_bytes, 1'500'000'000'000u);
    EXPECT_EQ(config::configFromText("caching: {max_size: 25GB, max_size_mb: 1}").caching.max_size_bytes, 25 * units::kGB);
    EXPECT_THROW((void)config::configFromText("caching: {max_size: 10240}"), std::invalid_argument);
}

TEST_F(ConfigSaveTest, AHandEditIsKeptAndOnlyTheSameSettingIsRefused) {
    save([](Config& c) { c.dev.enabled = true; });
    auto text = onDisk();
    const auto put = [&text](const std::string& from, const std::string& to) { text.replace(text.find(from), from.size(), to); };
    put("retention_window: 1d ", "retention_window: 3h ");
    put("max_active_per_user: 100 ", "max_active_per_user: 6   # mine ");
    std::ofstream(paths::configPath) << text;

    save([](Config& c) { c.sharing.enabled = false; });
    EXPECT_EQ(changedLines(text, onDisk()).size(), 1u);
    EXPECT_EQ(reloaded().lockbox.max_active_per_user, 6u);

    const auto before = onDisk();
    const auto why = refused([](Config& c) { c.vaults.retention_window = std::chrono::hours(48); });
    EXPECT_NE(why.find("vaults.retention_window"), std::string::npos) << why;
    EXPECT_EQ(onDisk(), before);
    EXPECT_EQ(config::Registry::get().vaults.retention_window, std::chrono::hours(24)) << "nothing half applied";
    // Asking for what the file already says is no conflict.
    save([](Config& c) { c.vaults.retention_window = std::chrono::hours(3); });
    EXPECT_EQ(onDisk(), before);
    save([](Config& c) { c.vaults.retention_window = std::chrono::hours(4); });
    EXPECT_EQ(reloaded().vaults.retention_window, std::chrono::hours(4)) << "and from then on it is the server's again";
}

TEST_F(ConfigSaveTest, AFileWithAnErrorOrAValueItCouldNotStartWithIsRefused) {
    const auto text = onDisk();
    std::ofstream(paths::configPath) << text << "broken: [\n";
    EXPECT_NE(refused([](Config& c) { c.dev.enabled = true; }).find("repair it first"), std::string::npos);
    EXPECT_EQ(onDisk(), text + "broken: [\n");
    std::ofstream(paths::configPath) << text;
    EXPECT_NE(refused([](Config& c) { c.auth.mfa.policy = "sometimes"; }).find("could not start"), std::string::npos);
    EXPECT_EQ(onDisk(), text);
    EXPECT_EQ(config::Registry::get().auth.mfa.policy, "admins");
}

// trash.* is the one section whose edits by hand count while the server runs (Registry::trash): no save may refuse or lose one.
TEST_F(ConfigSaveTest, AnEditOfTheTrashByHandIsTakenOverAndCanBeChangedAgain) {
    const auto edit = [](const std::string& from, const std::string& to) {
        auto text = onDisk();
        const auto at = text.find(from);
        ASSERT_NE(at, std::string::npos) << from;
        const auto was = fs::last_write_time(paths::configPath);
        std::ofstream(paths::configPath) << text.replace(at, from.size(), to);
        fs::last_write_time(paths::configPath, was + std::chrono::seconds(1));
    };
    edit("keep: 24h", "keep: 2h");
    EXPECT_EQ(config::Registry::trash(true).keep, std::chrono::hours(2));
    save([](Config& c) { c.trash.keep = std::chrono::hours(3); });
    EXPECT_EQ(reloaded().trash.keep, std::chrono::hours(3));
    const auto text = onDisk();
    const auto at = text.find("keep: 3h ");
    ASSERT_NE(at, std::string::npos);
    EXPECT_NE(text.substr(at, text.find('\n', at) - at).find("# 90m, 2h"), std::string::npos) << "the comment stays";

    // Not seen yet when another setting is saved: it stays, and counts from the next look on.
    edit("keep: 3h", "keep: 4h");
    save([](Config& c) { c.dev.enabled = true; });
    EXPECT_EQ(reloaded().trash.keep, std::chrono::hours(4));
    EXPECT_EQ(config::Registry::trash(true).keep, std::chrono::hours(4));
}

TEST_F(ConfigSaveTest, AMissingFileIsWrittenAgainWithEverythingThatIsNotADefault) {
    save([](Config& c) { c.vaults.retention_window = std::chrono::hours(48); });
    const auto full = config::writableSections(config::Registry::get());
    fs::remove(paths::configPath);
    save([](Config& c) { c.dev.enabled = true; });
    EXPECT_EQ(reloaded().vaults.retention_window, std::chrono::hours(48));
    EXPECT_EQ(file::changes(full, config::writableSections(reloaded())).size(), 1u);
}

// The console sends the settings document it was given. Applying it has to leave everything it doesn't carry alone:
// every save used to put lockbox, mount, secrets, cloud and most vaults groups back to their defaults.
TEST(ConfigSaveSettings, TheSettingsDocumentTakesNothingAway) {
    Config base;
    base.mount.mode = "disabled";
    base.secrets.require_hardware = true;
    base.cloud.storage_poll_minutes = 7;
    int tried = 0;
    const auto defaults = config::writableSections(base);
    eachLeaf(defaults, {}, [&](const auto& path, const YAML::Node& value) {
        auto tree = YAML::Clone(defaults);
        file::put(tree, {path, other(value)});
        Config changed;
        try {
            changed = config::configFromText(YAML::Dump(tree));
        } catch (const std::exception&) {
            return;   // not a value this key takes
        }
        const auto wanted = config::writableSections(changed);
        if (file::same(wanted, defaults)) return;
        ++tried;
        auto next = changed;
        json(changed).get_to(next);
        for (const auto& lost : file::changes(wanted, config::writableSections(next)))
            ADD_FAILURE() << lost.name() << " is lost when " << file::Change{path, {}}.name() << " is set";
    });
    EXPECT_GT(tried, 100);
    auto next = base;
    json(base).get_to(next);
    EXPECT_EQ(next.mount.mode, "disabled");
    EXPECT_TRUE(next.secrets.require_hardware);
    EXPECT_EQ(next.cloud.storage_poll_minutes, 7u);
}

}
